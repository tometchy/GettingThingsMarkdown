#!/usr/bin/env python3
"""One-shot host publication of the startup record for an enrolled Sync pod.

Uses the existing independent inventory, LVM binding verifier and current
witness anchor. No new daemon, database, lease or authorization. Must run
before the workload is allowed to start; no mutation of tenant data.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from recovery_crypto import RecoveryError, read, decode, digest, verify
from recovery_witness import account_watermark
from sync_identity import require, validate_config
from sync_startup import configuration, identity_bytes
from history_startup import configuration as history_configuration, REPO as HISTORY_REPO, DB as HISTORY_DB, local_path, verify_database
from git_integrity import refs, scan, IntegrityError, git
from sync_checkpoint import read_at_anchor, initial_summary
from sync_checkpoint_state import describe_archive, verify_state
from local_lvm_fence import Lvm, configuration as lvm_configuration
from lvm_mount_binding import bound_mounts, verify_mount
from startup_mounts import local_tree
from kube_client import Kube, ApiError
from witness_client import Client


def current(api, public, cfg, *, initial_account=False, claims=None):
    s=api.call({"action":"status","tenant":cfg["tenant"]})
    f=s.get("writerFence")
    require(f and f["phase"]=="open" and f["writers"][cfg["role"]]==cfg["identity"]
            and s["repair"] is None and s.get("providerHandoff") is None
            and s["generation"]>0, "startup_writer_not_open_or_enrolled")
    if initial_account:
        # The new mode cannot replace the independent identity required
        # on recovery or publish after a writer permit has been issued.
        enrollment=s.get("accountEnrollment") or {}
        allocation=enrollment.get("allocations",{}).get("sync",{})
        alias=s.get("accountBootstrapAlias")
        require(cfg["role"]=="sync" and f["epoch"]==1 and f.get("leases")=={}
                and s.get("challenge") is None and isinstance(alias,str)
                and alias==enrollment.get("alias")==allocation.get("alias")
                and allocation.get("schema")==2 and allocation.get("tenant")==cfg["tenant"]
                and allocation.get("role")=="sync"
                and allocation.get("nodeUid")==cfg["identity"]["nodeUid"]
                and {allocation.get("pvcUid"),allocation.get("livePvcUid")}==set(cfg["identity"]["pvcUids"]),
                "startup_initial_account_enrollment_mismatch")
        if claims is not None:
            require(claims=={"data":allocation["pvcUid"],"files":allocation["livePvcUid"]},
                    "startup_initial_account_claim_mapping_mismatch")
        require(account_watermark(s.get("accountWatermark"),public,cfg["tenant"]) is not None,
                "startup_initial_account_watermark_missing")
    anchor=verify(s["anchor"],public)
    require(anchor["schema"]==1 and anchor["kind"]=="generation"
            and anchor["tenant"]==cfg["tenant"] and anchor["generation"]==s["generation"]
            and digest(anchor)==s["anchorDigest"], "startup_current_anchor_mismatch")
    return f["epoch"],s["anchor"],anchor


def build(kube, witness, public, cfg, expected, node, root, machine, lvm,
          mountinfo="/proc/self/mountinfo", *, age_key, engine_version, initial_account=False):
    cfg=lvm_configuration(cfg)
    require(cfg["role"]=="sync" and machine==cfg["machineId"]
            and len(cfg["identity"]["pvcUids"])==2, "startup_host_or_role_mismatch")
    # The existing recovery path still requires its independently recorded
    # expected identity. Initial account publication may instead derive the
    # identity from the exact anchored, decrypted empty native checkpoint.
    require((initial_account and expected is None) or (not initial_account
            and isinstance(expected,dict) and set(expected)=={"deviceId","folderId","identitySha256"}),
            "invalid_expected_sync_identity")
    epoch,envelope,anchor=current(witness,public,cfg,initial_account=initial_account)
    def sample():
        paths=bound_mounts(kube,cfg,node,root)
        ns="/api/v1/namespaces/"+cfg["tenant"]+"/persistentvolumeclaims/"
        # Resolve names separately from the independently enrolled UID set.
        ids={kind:kube.get(ns+claim)["metadata"]["uid"]
             for kind,claim in (("data","sync-data"),("files","sync-live"))}
        require(set(ids.values())==set(paths) and len(set(ids.values()))==2,
                "startup_claim_mapping_mismatch")
        raw=Path(mountinfo).read_text()
        observations={kind:verify_mount(paths[uid],lvm.inspect(cfg,uid),raw)
                      for kind,uid in ids.items()}
        repo=paths[ids["data"]]/"git"
        require(repo.is_dir() and not repo.is_symlink()
                and repo.stat().st_dev==paths[ids["data"]].stat().st_dev,
                "startup_repository_path_mismatch")
        local_tree(paths[ids["data"]], repo)
        manifest=refs(repo)
        require(digest(manifest)==anchor["refsDigest"],"startup_refs_not_current_anchor")
        return paths,ids,observations,manifest
    first=sample()
    paths,ids,observations,manifest=first
    data,files=paths[ids["data"]],paths[ids["files"]]
    home=data/"syncthing"
    local_tree(data,home,reason="startup_state_path_mismatch")
    scan(data/"git",manifest,120)
    payload=read_at_anchor(data/"git",anchor,manifest,cfg["tenant"],engine_version,age_key)
    if initial_account:
        require(not git(data/"git","ls-tree","-r",manifest["refs/heads/main"],capture=True,timeout=120),
                "startup_initial_account_main_not_empty")
        summary=initial_summary(payload,engine_version)
        expected={k:summary[k] for k in ("deviceId","folderId","identitySha256")}
        checkpoint={k:summary[k] for k in ("engineVersion","homeDigest","markerDigest","filesDigest")}
    else:
        checkpoint=describe_archive(payload,engine_version)
    verify_state(home,files,checkpoint)
    # The archive comparison includes all identity files. Check the
    # independently supplied recovery identity against those SAME bytes
    # before publishing, not only after the writer pod is created.
    values=identity_bytes(home)
    require({n:hashlib.sha256(v).hexdigest() for n,v in values.items()}
            ==expected["identitySha256"],"startup_checkpoint_identity_mismatch")
    validate_config(values["config.xml"],expected)
    require(first==sample(),"startup_binding_changed")
    require(current(witness,public,cfg,initial_account=initial_account,claims=ids)==(epoch,envelope,anchor),
            "startup_anchor_or_epoch_changed")
    mounts={kind: observation["device"] for kind,observation in observations.items()}
    return configuration({"schema":1,"tenant":cfg["tenant"],"role":"sync",
                          "identity":cfg["identity"],"epoch":epoch,"mounts":mounts,
                          "refs":manifest,"anchor":envelope,"checkpoint":checkpoint,**expected})


def build_history(kube, witness, public, cfg, node, root, machine, lvm,
                  mountinfo="/proc/self/mountinfo"):
    cfg=lvm_configuration(cfg)
    require(cfg["role"]=="history" and machine==cfg["machineId"]
            and len(cfg["identity"]["pvcUids"])==1,"startup_host_or_role_mismatch")
    epoch,envelope,anchor=current(witness,public,cfg)
    def sample():
        paths=bound_mounts(kube,cfg,node,root)
        ns="/api/v1/namespaces/"+cfg["tenant"]+"/persistentvolumeclaims/history-data"
        uid=kube.get(ns)["metadata"]["uid"]
        require(set(paths)=={uid},"startup_claim_mapping_mismatch")
        path=paths[uid]
        observation=verify_mount(path,lvm.inspect(cfg,uid),Path(mountinfo).read_text())
        repo=local_path(path,HISTORY_REPO,True)
        local_tree(path,repo,reason="history_startup_external_state")
        local_path(path,HISTORY_DB,False)
        manifest=refs(repo)
        require(digest(manifest)==anchor["refsDigest"],"startup_refs_not_current_anchor")
        return path,observation,manifest
    first=sample()
    verify_database(first[0])
    require(first==sample(),"startup_binding_changed")
    require(current(witness,public,cfg)==(epoch,envelope,anchor),"startup_anchor_or_epoch_changed")
    _,observation,manifest=first
    device=observation["device"]
    return history_configuration({"schema":1,"tenant":cfg["tenant"],"role":"history",
                                  "identity":cfg["identity"],"epoch":epoch,"mounts":{"data":device},
                                  "refs":manifest,"anchor":envelope})


def publish(directory, record):
    directory=Path(directory)
    s=directory.lstat()
    require(directory.is_absolute() and directory.resolve(strict=True)==directory
            and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
            "untrusted_startup_directory")
    path=directory/"startup.json"
    # One record per enrolled startup directory. A retry may repeat the
    # exact same observation but cannot silently replace a previous record.
    if path.exists() or path.is_symlink():
        st=path.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
                and decode(read(path))==record,"conflicting_startup_record")
        return
    fd,tmp=tempfile.mkstemp(prefix=".startup-",dir=directory)
    try:
        with os.fdopen(fd,"w") as stream:
            json.dump(record,stream,separators=(",",":"))
            stream.flush()
            os.fchmod(stream.fileno(),0o644)
            os.fsync(stream.fileno())
        # Atomic creation without overwriting a record installed by another
        # host invocation. Retry will check exact identity instead.
        os.link(tmp,path,follow_symlinks=False)
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def publish_initial(tenant, role, witness_public, record):
    """Fixed root-owned, read-only-in-Pod trust path, no private keys.

    Publish the witness public key and existing strict record BEFORE signing
    the host proof. Missing or changed files never silently overwrite.
    """
    from account_workload import TRUST_ROOT
    from recovery_witness import TENANT, ROLES
    from recovery_crypto import public_der
    require(TENANT.fullmatch(tenant) and role in ROLES
            and record["tenant"]==tenant and record["role"]==role,
            "startup_trust_identity_mismatch")
    directory=Path(TRUST_ROOT)/tenant/role
    for part in reversed((directory,*directory.parents)):
        if not part.exists() and not part.is_symlink():
            part.mkdir(mode=0o755)
            # Host SSH services may run with umask 077. No private file is
            # installed here; the unprivileged writer must read public data.
            part.chmod(0o755)
            fd=os.open(part.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        st=part.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0
                and not st.st_mode&0o022 and part.resolve(strict=True)==part,
                "untrusted_startup_directory")
    require(directory.stat().st_mode&0o005==0o005,"startup_trust_not_readable")
    require(set(p.name for p in directory.iterdir())<={"startup.json","witness.pub"},
            "unexpected_initial_startup_files")
    public=directory/"witness.pub"
    if not public.exists() and not public.is_symlink():
        data=read(witness_public,4096)
        public_der(witness_public)
        fd,tmp=tempfile.mkstemp(prefix=".witness-",dir=directory)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(),0o644)
                os.fsync(stream.fileno())
            os.link(tmp,public,follow_symlinks=False)
        finally:
            Path(tmp).unlink(missing_ok=True)
    from startup_mounts import trusted_file
    require(public_der(trusted_file(public))==public_der(witness_public),
            "startup_witness_public_key_mismatch")
    publish(directory,record)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return directory


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","node-name","mount-root","permit-directory",
                  "kube-endpoint","kube-ca","kube-token","witness-endpoint",
                  "witness-ca","witness-cert","witness-key","witness-public"):
        p.add_argument("--"+field,required=True)
    identity_input=p.add_mutually_exclusive_group()
    identity_input.add_argument("--expected-identity",help="Independent identity record for recovery")
    identity_input.add_argument("--initial-account-checkpoint",action="store_true",
                                help="Derive the identity from an anchored empty native checkpoint")
    p.add_argument("--checkpoint-age-key",help="One-shot trusted host key, never mounted into Sync")
    p.add_argument("--checkpoint-engine-version",help="Exact Syncthing --version token, including v if present")
    p.add_argument("--role",choices=("sync","history"),default="sync")
    p.add_argument("--apply-development-publish",action="store_true")
    a=p.parse_args()
    try:
        require(os.geteuid()==0,"trusted_host_root_required")
        require((a.expected_identity is not None or a.initial_account_checkpoint)==(a.role=="sync")
                and (a.checkpoint_age_key is not None)==(a.role=="sync")
                and (a.checkpoint_engine_version is not None)==(a.role=="sync"),
                "unexpected_or_missing_sync_checkpoint_inputs")
        for path in (a.inventory,a.kube_ca,a.kube_token,a.witness_ca,
                     a.witness_cert,a.witness_key,a.witness_public,
                     *([a.expected_identity] if a.expected_identity else []),
                     *([a.checkpoint_age_key] if a.checkpoint_age_key else [])):
            s=Path(path).lstat()
            require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
                    "host_trust_file_not_root_owned")
        for path in (a.kube_token,a.witness_key,*([a.checkpoint_age_key] if a.checkpoint_age_key else [])):
            require(not Path(path).stat().st_mode&0o077,"insecure_host_credential")
        args=(Kube(a.kube_endpoint,a.kube_ca,a.kube_token),
              Client(a.witness_endpoint,a.witness_ca,a.witness_cert,a.witness_key),
              a.witness_public,decode(read(a.inventory)))
        tail=(a.node_name,a.mount_root,Path("/etc/machine-id").read_text().strip(),Lvm())
        result=(build(*args,decode(read(a.expected_identity)) if a.expected_identity else None,*tail,
                      age_key=a.checkpoint_age_key,engine_version=a.checkpoint_engine_version,
                      initial_account=a.initial_account_checkpoint) if a.role=="sync"
                else build_history(*args,*tail))
        if a.apply_development_publish:
            publish(a.permit_directory,result)
        print(json.dumps({"state":"startup_record_published" if a.apply_development_publish
                          else "startup_record_verified","activationAllowed":False}))
    except (RecoveryError,IntegrityError,ApiError,OSError,ValueError,KeyError,TypeError,
            AttributeError,ET.ParseError,subprocess.SubprocessError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__,"activationAllowed":False}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
