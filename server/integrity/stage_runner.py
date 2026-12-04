#!/usr/bin/env python3
"""Trusted target-side repair staging runner with idempotent receipt submission.

Runs outside tenant workloads on a dedicated provisioned staging mount.
It never changes Kubernetes objects or activates a repo. Expected identity
must be independently provided by the trusted allocator/host configuration.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import time
import tempfile
import tarfile
import xml.etree.ElementTree as ET

from authorized_rebuild import verify_ticket, execute
from git_integrity import IntegrityError, atomic_json
from physical_scrub import scrub
from recovery_crypto import RecoveryError, read, decode, sign, canonical, digest, verify
from recovery_witness import require, identifier, TENANT
from witness_client import Client
from startup_mounts import fd_mount_id, local_tree
from contextlib import ExitStack


def validate_mount(root, expected_dev):
    path = Path(root)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and path.is_dir() and os.path.ismount(path), "staging_mount_not_verified")
    st = path.stat()
    require(str(os.major(st.st_dev)) + ":" + str(os.minor(st.st_dev)) == expected_dev,
            "staging_device_mismatch")
    require(st.st_uid == os.getuid() and st.st_mode & 0o022 == 0,
            "insecure_staging_mount")
    return path


def get_ticket(api, identity, operation):
    status = api.call({"action":"status","tenant":identity["tenant"]})
    repair = status.get("repair")
    require(repair and repair["operation"] == operation
            and status["generation"] == identity["generation"]
            and repair["targetRole"] == identity["target_role"]
            and repair["targetPvcUid"] == identity["target_pvc_uid"],
            "witness_target_or_generation_mismatch")
    if repair["state"] == "staged_verified":
        return None
    result = api.call({"action":"ticket","tenant":identity["tenant"],"operation":operation})
    require(result.get("activationAllowed") is False, "unexpected_activation")
    return base64.b64decode(result["ticket"],validate=True), base64.b64decode(result["signature"],validate=True)


def validate_contents(root, operation):
    # Fresh filesystem or attempts from this exact witness operation only.
    # Never delete, reuse or overwrite other content.
    for entry in root.iterdir():
        if entry.name == "lost+found":
            require(entry.is_dir() and not entry.is_symlink() and not any(entry.iterdir()),
                    "unexpected_staging_content")
        elif entry.name == ".gtmd-stage.lock":
            require(entry.is_file() and not entry.is_symlink(), "unexpected_staging_content")
        else:
            require(re.fullmatch(re.escape(operation) + r"-[1-9][0-9]*", entry.name)
                    and entry.is_dir() and not entry.is_symlink(), "unexpected_staging_content")


def prepare_recorded_sync(api, identity, operation, root, cfg, age_key, timeout,
                          witness_public, engine_version, *, live_root=None, live_pvc_uid=None, verify_only=False):
    from sync_state import prepare_checkpoint
    require(identity["target_role"] == "sync", "sync_state_requires_sync_role")
    status = api.call({"action":"status","tenant":identity["tenant"]})
    repair = status["repair"]
    require(repair is not None and status["generation"] == identity["generation"] and repair["operation"] == operation
            and repair["targetRole"] == "sync" and repair["targetPvcUid"] == identity["target_pvc_uid"]
            and repair["state"] == "staged_verified" and status["writerFence"]["phase"] == "frozen",
            "sync_state_repair_not_verified")
    plan=status["writerFence"]["freeze"].get("plan") or {}
    require(plan.get("targetLivePvcUid")==live_pvc_uid
            and (live_root is None)==(live_pvc_uid is None), "sync_live_plan_mismatch")
    ticket, receipt = repair["ticket"], repair["receipt"]
    require(ticket["tenant"] == identity["tenant"] and ticket["generation"] == identity["generation"]
            and ticket["targetPvcUid"] == identity["target_pvc_uid"] and ticket["targetRole"] == "sync"
            and ticket["targetCloud"] == identity["target_cloud"]
            and re.fullmatch(re.escape(operation)+r"-[1-9][0-9]*", ticket["operation"])
            and receipt["ticketSha256"] == hashlib.sha256(canonical(ticket)).hexdigest()
            and receipt["operation"] == ticket["operation"] and receipt["physicalScrub"] is True
            and receipt["activationAllowed"] is False and receipt["state"] == "staged_verified",
            "sync_state_receipt_mismatch")
    attempt = root/ticket["operation"]
    require(attempt.is_dir() and not attempt.is_symlink()
            and (attempt/"repository.git").is_dir() and not (attempt/"repository.git").is_symlink()
            and (attempt/"receipt.json").is_file() and not (attempt/"receipt.json").is_symlink()
            and decode(read(attempt/"receipt.json")) == receipt, "sync_state_local_receipt_mismatch")
    local_tree(root,attempt,reason="staging_external_state")
    anchor=verify(status["anchor"],witness_public)
    require(anchor.get("schema")==1 and anchor.get("kind")=="generation"
            and anchor.get("tenant")==identity["tenant"]
            and anchor.get("generation")==identity["generation"]
            and digest(anchor)==status["anchorDigest"]==repair["anchorDigest"]
            and anchor.get("refsDigest")==digest(ticket["refs"])
            and status["refs"]==ticket["refs"]
            and set(status["writerFence"]["freeze"]["proofs"])=={"sync","history"},
            "sync_checkpoint_repair_anchor_mismatch")
    extra={"verify_only":True} if verify_only else {}
    if live_root is not None:
        extra={"live_attempt":Path(live_root)/ticket["operation"],
               "live_pvc_uid":live_pvc_uid,**extra}
    result=prepare_checkpoint(attempt/"repository.git",attempt/"sync-state",
                              ticket["refs"],cfg,age_key,anchor,engine_version,timeout,**extra)
    require(api.call({"action":"status","tenant":identity["tenant"]})==status,
            "sync_checkpoint_repair_state_changed")
    return result


def run(api, identity, operation, root, witness_public, target_key, timeout=86400,
        allow_local_test_source=False, guard=None, sync_config=None, sync_age_key=None,
        sync_engine_version=None, live_root=None, verify_only=False):
    require(identifier(operation) and TENANT.fullmatch(identity["tenant"]), "invalid_operation")
    root = Path(root)
    require((sync_config is None and sync_age_key is None and sync_engine_version is None)
            or (sync_config is not None and sync_age_key is not None
                and sync_engine_version is not None and identity["target_role"]=="sync"),
            "invalid_sync_state_request")
    require(guard is not None or allow_local_test_source, "verified_staging_binding_required")
    # Hold the mount open throughout the job: ordinary unmount is busy.
    # No writes before the first real binding check. A privileged lazy
    # unmount remains outside the trusted-host guarantee.
    live_root=Path(live_root) if live_root is not None else None
    require(live_root is None or (guard is not None and identity["target_role"]=="sync"
            and root!=live_root and root not in live_root.parents and live_root not in root.parents),
            "invalid_live_staging_root")
    require(not verify_only or (guard is not None and live_root is not None
            and sync_config is not None), "prepared_sync_pair_verification_required")
    roots=[root]+([live_root] if live_root is not None else [])
    binding=None
    with ExitStack() as stack:
        root_fds=[]
        for path in roots:
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            root_fds.append(fd)
        def check():
            nonlocal binding
            if guard is not None:
                observed=guard()
                require(("live" in observed)==(live_root is not None), "staging_live_inventory_required")
                mounts=[observed]+([observed["live"]] if live_root is not None else [])
                for path,fd,m in zip(roots,root_fds,mounts):
                    require(Path(m["mount"])==path, "staging_mount_path_mismatch")
                    validate_mount(path,m["device"])
                    require(type(m.get("mountId")) is int and m["mountId"]>0,
                            "staging_mount_identity_missing")
                    require(m["mountId"]==fd_mount_id(fd), "staging_mount_changed")
                if live_root is not None:
                    require(mounts[0]["device"]!=mounts[1]["device"]
                            and mounts[0]["mountId"]!=mounts[1]["mountId"]
                            and identifier(mounts[1].get("pvcUid")), "staging_live_mount_alias")
                if binding is None:
                    binding=observed
                require(observed==binding, "staging_mount_changed")
            for path,fd in zip(roots,root_fds):
                pinned,current=os.fstat(fd),path.stat(follow_symlinks=False)
                require((pinned.st_dev,pinned.st_ino)==(current.st_dev,current.st_ino),
                        "staging_mount_changed")
        check()
        # Hold both mount FDs and both locks until the operation ends.
        for path,root_fd in zip(roots,root_fds):
            flags=os.O_NOFOLLOW|os.O_CLOEXEC
            flags |= os.O_RDONLY if verify_only else os.O_CREAT|os.O_RDWR
            try:
                fd=os.open(".gtmd-stage.lock",flags,0o600,dir_fd=root_fd)
            except FileNotFoundError:
                raise RecoveryError("prepared_sync_stage_lock_missing") from None
            stack.callback(os.close,fd)
            lock=os.fstat(fd)
            require(stat.S_ISREG(lock.st_mode) and lock.st_uid==os.getuid()
                    and not lock.st_mode&0o077, "insecure_stage_lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            validate_contents(path,operation)
        # Explicit verification never requests a ticket, even if staging
        # is incomplete. Share the existing recorded-checkpoint path.
        pair = None if verify_only else get_ticket(api,identity,operation)
        if pair is None:
            if sync_config is not None:
                check()
                result = prepare_recorded_sync(api, identity, operation, root, sync_config,
                                               sync_age_key, timeout, witness_public, sync_engine_version,
                                               live_root=live_root,
                                               live_pvc_uid=binding["live"]["pvcUid"] if live_root else None,
                                               verify_only=verify_only)
                check()
                return result
            return {"state":"already_recorded","activationAllowed":False}
        raw,sig = pair
        with tempfile.TemporaryDirectory() as d:
            ticket_path, sig_path = Path(d)/"ticket",Path(d)/"signature"
            ticket_path.write_bytes(raw)
            sig_path.write_bytes(sig)
            ticket,digest = verify_ticket(ticket_path,sig_path,witness_public,
                    **identity,allow_local_test_source=allow_local_test_source,
                    allow_expired_for_receipt=True)
        require(ticket["operation"].startswith(operation+"-"),"ticket_operation_mismatch")
        check()
        destination=root/ticket["operation"]
        receipt_path=destination/"receipt.json"
        if destination.exists() or destination.is_symlink():
            require(destination.is_dir() and not destination.is_symlink()
                    and receipt_path.is_file() and not receipt_path.is_symlink(),
                    "incomplete_staging_requires_new_attempt")
            local_tree(root,destination,reason="staging_external_state")
            receipt=decode(read(receipt_path))
            require(receipt.get("ticketSha256")==digest
                    and receipt.get("operation")==ticket["operation"]
                    and receipt.get("tenant")==ticket["tenant"]
                    and receipt.get("targetPvcUid")==ticket["targetPvcUid"]
                    and receipt.get("generation")==ticket["generation"]
                    and receipt.get("activationAllowed") is False
                    and receipt.get("physicalScrub") is True,
                    "existing_receipt_mismatch")
            # Do not blindly sign an existing receipt after restart. Re-read
            # and verify the staged contents against the authenticated ticket.
            scrub(destination/"repository.git",timeout,ticket["refs"])
        else:
            require(time.time() < ticket["expiresUnix"], "ticket_expired_before_execution")
            receipt=execute(ticket,digest,destination,timeout,physical=True)
        require(receipt.get("state")=="staged_verified","invalid_receipt")
        local_tree(root,destination,reason="staging_external_state")
        check()
        return api.call({"action":"receipt","tenant":identity["tenant"],
                         "operation":operation,"evidence":sign(receipt,target_key)})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("endpoint","ca","cert","tls-key","tenant","target-role","target-cloud",
              "target-pvc-uid","operation","witness-public",
              "binding-inventory","storage-inventory","repair-class","kube-endpoint","kube-ca","kube-token"):
        p.add_argument("--"+k,required=True)
    p.add_argument("--target-key",help="Required for staging receipt signing, not verification")
    p.add_argument("--live-binding-inventory", help="Required second trusted binding for a paired Sync repair")
    p.add_argument("--sync-inventory", help="Optional one-shot offline Sync state after recorded Git receipt")
    p.add_argument("--sync-age-key", help="One-shot infrastructure checkpoint decryption key")
    p.add_argument("--sync-engine-version", help="Exact version token of the pinned Syncthing binary")
    p.add_argument("--verify-prepared-sync",action="store_true",
                   help="Reverify an existing paired checkpoint; no ticket, restore, receipt or activation")
    p.add_argument("--generation",type=int,required=True)
    p.add_argument("--timeout",type=int,default=86400)
    a=p.parse_args()
    try:
        from stage_mount_guard import configuration, verify_binding
        from controller import inventory
        from local_lvm_fence import Lvm
        from kube_client import Kube, ApiError
        require(os.geteuid() == 0, "trusted_host_root_required")
        require(a.verify_prepared_sync or a.target_key is not None,"target_signing_key_required")
        signing_files=() if a.verify_prepared_sync else (a.target_key,)
        for path in (a.binding_inventory, a.storage_inventory, a.witness_public,
                     a.ca, a.cert, a.tls_key, a.kube_ca, a.kube_token,*signing_files):
            st = Path(path).lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                    "host_trust_file_not_root_owned")
        for path in (a.tls_key, a.kube_token,*signing_files):
            require(not Path(path).stat().st_mode & 0o077, "insecure_host_credential")
        host = configuration(decode(read(a.binding_inventory)))
        live_host=None
        if a.live_binding_inventory:
            st=Path(a.live_binding_inventory).lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                    "host_trust_file_not_root_owned")
            live_host=configuration(decode(read(a.live_binding_inventory)))
        storage = inventory(decode(read(a.storage_inventory)))
        identity={k:getattr(a,k) for k in ("tenant","generation","target_role","target_cloud","target_pvc_uid")}
        witness = Client(a.endpoint,a.ca,a.cert,a.tls_key)
        kube = Kube(a.kube_endpoint,a.kube_ca,a.kube_token)
        lvm = Lvm()
        machine = Path("/etc/machine-id").read_text().strip()
        def guard():
            try:
                return verify_binding(kube,witness,a.witness_public,storage,a.repair_class,
                                      host,identity,a.operation,lvm,machine,live_inventory=live_host)
            except ApiError as exc:
                raise RecoveryError("staging_kubernetes_http_" + str(exc.code)) from None
        require(bool(a.sync_inventory) == bool(a.sync_age_key) == bool(a.sync_engine_version),
                "sync_inventory_key_and_version_required")
        sync_config = None
        if a.sync_inventory:
            for path in (a.sync_inventory,a.sync_age_key):
                st = Path(path).lstat()
                require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077,
                        "insecure_sync_restore_file")
            sync_config = decode(read(a.sync_inventory))
        result=run(witness,identity,a.operation,Path(host["mount"]),
                   a.witness_public,None if a.verify_prepared_sync else a.target_key,a.timeout,guard=guard,
                   sync_config=sync_config,sync_age_key=a.sync_age_key,sync_engine_version=a.sync_engine_version,
                   live_root=Path(live_host["mount"]) if live_host else None,
                   verify_only=a.verify_prepared_sync)
        print(json.dumps(result,separators=(",",":")))
    except (RecoveryError,IntegrityError,OSError,ValueError,KeyError,TypeError,AttributeError,ImportError,subprocess.SubprocessError,tarfile.TarError,ET.ParseError,EOFError) as exc:
        print(json.dumps({"event":"gtmd_stage_runner","state":"failed",
            "reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError)) else type(exc).__name__}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
