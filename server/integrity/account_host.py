#!/usr/bin/env python3
"""One-shot trusted host bootstrap of the final repository for ONE role.

No writer permit, API writes or private replica key. Explicit development
volume preparation can create a new linear LV in a pinned single-PV VG.
The host owns the pinned inventory and authority key; the public API must
never be allowed to select these files or execute this command directly.
"""
import argparse
import base64
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

from account_allocator import reconcile, reservation_guard
from account_alias import check_alias
from account_volume import prepare_volume
from recovery_binding import size
from anchored_git import command, git
from controller import inventory
from host_runtime_fence import Cri, CID
from kube_client import ApiError, Kube
from local_lvm_fence import Lvm, host_lock
from recovery_crypto import RecoveryError, decode, public_der, read, sign
from recovery_witness import require, TENANT
from stage_mount_guard import verify_pv, verify_target, volume_configuration
from startup_mounts import fd_mount_id, local_tree, mount_entries, trusted_file
from witness_client import Client

# Same directories and identity as the existing tenant StatefulSets.
REPOSITORY = {"sync": "git", "history": "git/repositories/archive/history.git"}
UID = 1000


def runtime_empty(cri, tenant):
    pods, containers = cri.list()
    ids = set()
    for pod in pods:
        sid = pod["id"]
        require(isinstance(sid, str) and CID.fullmatch(sid) and sid not in ids,
                "invalid_or_duplicate_sandbox_id")
        ids.add(sid)
        require(pod["metadata"]["namespace"] != tenant, "account_runtime_writer_present")
    for c in containers:
        require(c["podSandboxId"] in ids, "runtime_container_without_sandbox")
        require((c.get("labels") or {}).get("io.kubernetes.pod.namespace") != tenant,
                "account_runtime_writer_present")


def empty_children(path, allowed):
    require(path.is_dir() and not path.is_symlink()
            and all(child.name in allowed for child in path.iterdir()),
            "account_volume_not_empty")


def empty_repo(root, repo):
    """Check a native empty bare repository before invoking Git on it.

    No existing commits, hidden objects, refs, hooks, includes or alternate
    object databases are accepted, including unreachable objects.
    """
    local_tree(root, repo)
    empty_children(repo, {"HEAD", "config", "refs", "objects"})
    for p in (repo/"HEAD", repo/"config"):
        s = p.stat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= 4096,
                "account_repo_file_invalid")
    require((repo/"HEAD").read_bytes() == b"ref: refs/heads/main\n", "account_repo_head_mismatch")
    # Inspect only this file, explicitly disable includes; never load an
    # untrusted repo configuration for native operations.
    cfg = command(["git", "config", "--file", str(repo/"config"), "--no-includes", "--list"],
                  env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
                  operation="account_repo_config")
    require(cfg in (b"core.repositoryformatversion=0\ncore.filemode=true\ncore.bare=true\n",
                    b"core.repositoryformatversion=0\ncore.filemode=false\ncore.bare=true\n"),
            "account_repo_config_invalid")
    for d, allowed in (("refs", {"heads","tags"}), ("refs/heads", set()), ("refs/tags", set()),
                       ("objects", {"pack","info"}), ("objects/pack", set()), ("objects/info", set())):
        empty_children(repo/d, allowed)
    require(git(repo, "rev-parse", "--is-bare-repository").strip() == b"true"
            and not git(repo, "for-each-ref")
            and not git(repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"),
            "account_repo_not_empty")
    git(repo, "fsck", "--full", "--strict")


def prepare_repository(root, role, check):
    path = root
    parts = Path(REPOSITORY[role]).parts
    for i, part in enumerate(parts):
        empty_children(path, {part, "lost+found"} if i == 0 else {part})
        if i == 0 and ((path/"lost+found").exists() or (path/"lost+found").is_symlink()):
            empty_children(path/"lost+found", set())
        child = path/part
        check()
        if not child.exists() and not child.is_symlink():
            child.mkdir(mode=0o750)
            os.chown(child, UID, UID)
        local_tree(root, child)
        require(child.stat().st_uid == UID and child.stat().st_gid == UID,
                "account_repo_owner_mismatch")
        path = child
    if not any(path.iterdir()):
        check()
        command(["git", "init", "--bare", "--template=", "--initial-branch=main", str(path)],
                env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM":"1", "GIT_CONFIG_GLOBAL":os.devnull},
                operation="account_repo_init")
        for base, dirs, files in os.walk(path):
            for entry in dirs+files:
                os.chown(Path(base)/entry, UID, UID, follow_symlinks=False)
    empty_repo(root, path)
    # Persist the native initialization before emitting the evidence.
    for base, dirs, files in os.walk(path, topdown=False):
        for entry in dirs+files:
            st = (Path(base)/entry).lstat()
            require(st.st_uid == UID and st.st_gid == UID and not st.st_mode&0o022,
                    "account_repo_owner_mismatch")
        for entry in files:
            fd = os.open(Path(base)/entry, os.O_RDONLY|os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        fd = os.open(base, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    for p in path.parents:
        if p == root.parent:
            break
        fd = os.open(p, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    check()
    return path


def enroll_role(kube, witness, storage, cfg, lvm, cri, machine_id, authority_key, replica_public,
                *, clock=time.time, prepare_volumes=False):
    require(isinstance(cfg, dict) and set(cfg) == {"tenant", "alias", "role", "storageClass",
            "clouds", "requests", "volumes", "sourceUrl"}, "invalid_account_host_inventory")
    tenant, alias, role = cfg["tenant"], cfg["alias"], cfg["role"]
    require(role in REPOSITORY, "invalid_account_host_role")
    primary = role+"-data"
    expected = {primary}
    if role == "sync" and "sync-live" in cfg["requests"]:
        expected.add("sync-live")
    require(set(cfg["volumes"]) == expected, "account_host_volume_set_mismatch")
    volumes = {}
    pending = set()
    for claim, v in cfg["volumes"].items():
        if prepare_volumes and v.get("lvUuid") is None:
            # Validate the closed inventory before any native operation;
            # only the newly discovered LV UUID may be filled locally.
            volume_configuration({**v,"lvUuid":"000000-0000-0000-0000-0000-0000-0000"})
            volumes[claim] = dict(v)
            pending.add(claim)
        else:
            volumes[claim] = volume_configuration(v)
    require(all(v["tenant"] == tenant and v["role"] == role and v["machineId"] == machine_id
                and v["nodeName"] == volumes[primary]["nodeName"] for v in volumes.values()),
            "account_host_identity_mismatch")
    require(len({v["mount"] for v in volumes.values()}) == len(volumes), "account_host_mount_alias")
    u = urlsplit(cfg["sourceUrl"])
    require(u.scheme == "https" and u.hostname and not u.username and not u.password
            and not u.query and not u.fragment and u.path.endswith("/repo.git"),
            "invalid_account_source_url")
    replica = public_der(replica_public)
    require(replica != public_der(authority_key, True), "account_authority_is_replica_key")
    cloud = cfg["clouds"][role]
    node = storage[1].get(volumes[primary]["nodeName"])
    require(node and node["cloud"] == cloud, "account_host_node_mismatch")
    initial = reservation_guard(witness, tenant, alias, clock())

    def check_allocation():
        result = reconcile(kube, witness, storage, cfg["storageClass"], tenant, alias,
                           cfg["clouds"], cfg["requests"], apply=False, clock=clock)
        require(result["state"] == "allocated" and not result["activationAllowed"],
                "account_final_allocation_not_verified")
        require(reservation_guard(witness, tenant, alias, clock()) == initial,
                "account_reservation_changed_during_allocation")
        runtime_empty(cri, tenant)
        for claim, v in volumes.items():
            require(result["bindings"][claim] == {"pvcUid":v["pvcUid"], "pvUid":v["pvUid"],
                    "nodeUid":node["uid"], "cloud":cloud}, "account_host_binding_mismatch")
            verify_pv(kube, storage, {"target_cloud":cloud}, v)
        return result

    observed = check_allocation()
    for claim in sorted(pending):
        v = volumes[claim]
        def capacity():
            pv = verify_pv(kube,storage,{"target_cloud":cloud},v)
            return size(pv["spec"]["capacity"]["storage"])
        expected_capacity = capacity()
        def guard():
            require(check_allocation() == observed and capacity() == expected_capacity,
                    "account_host_binding_changed")
        volumes[claim] = prepare_volume(lvm,v,expected_capacity,guard)

    with ExitStack() as stack:
        fds = {}
        for claim, v in sorted(volumes.items()):
            fd = os.open(v["mount"], os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
            fds[claim] = fd
        def check():
            result = check_allocation()
            require(result == observed, "account_host_binding_changed")
            raw = Path("/proc/self/mountinfo").read_text()
            entries = mount_entries(raw)
            for claim, v in volumes.items():
                mounted = verify_target(kube, storage, {"target_cloud":cloud}, v, lvm, raw)
                require(sum(e["device"] == mounted["device"] for e in entries) == 1
                        and mounted["mountId"] == fd_mount_id(fds[claim])
                        and os.fstat(fds[claim]).st_ino == Path(v["mount"]).stat().st_ino,
                        "account_host_mount_alias")
            return result
        observed = check()
        if "sync-live" in volumes:
            root = Path(volumes["sync-live"]["mount"])
            empty_children(root, {"lost+found"})
            if (root/"lost+found").exists() or (root/"lost+found").is_symlink():
                empty_children(root/"lost+found", set())
        prepare_repository(Path(volumes[primary]["mount"]), role, check)
        require(check() == observed, "account_host_binding_changed")
        payload = {"schema":1, "kind":"account_repo_allocation", "tenant":tenant, "alias":alias,
                   "role":role, "cloud":cloud, "pvcUid":volumes[primary]["pvcUid"],
                   "nodeUid":node["uid"], "publicKeyDer":base64.b64encode(replica).decode(),
                   "sourceUrl":cfg["sourceUrl"], "issuedUnix":int(clock()),
                   "emptyBareGit":True, "writersAbsent":True}
        proof = sign(payload, authority_key)
        require(check() == observed, "account_host_binding_changed")
        return proof


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","authority-key","cri-socket",
                  "kube-endpoint","kube-ca","kube-token","witness-endpoint","witness-ca",
                  "witness-cert","witness-key"):
        p.add_argument("--"+field, required=True)
    host = p.add_mutually_exclusive_group(required=True)
    host.add_argument("--host-inventory")
    host.add_argument("--host-inventory-root")
    public = p.add_mutually_exclusive_group(required=True)
    public.add_argument("--replica-public")
    public.add_argument("--replica-public-root")
    p.add_argument("--prepare-development-volumes", action="store_true")
    p.add_argument("--apply-development-enrollment", action="store_true", required=True)
    a = p.parse_args()
    try:
        require(os.geteuid() == 0, "trusted_host_root_required")
        request = None
        if a.host_inventory_root:
            require(a.replica_public_root is not None, "account_host_public_root_required")
            request = decode(sys.stdin.buffer.read(4097))
            require(isinstance(request,dict) and set(request) == {"tenant","alias"}
                    and isinstance(request["tenant"],str) and TENANT.fullmatch(request["tenant"]),
                    "invalid_account_host_request")
            check_alias(request["alias"])
            a.host_inventory = str(Path(a.host_inventory_root)/(request["tenant"]+".json"))
            a.replica_public = str(Path(a.replica_public_root)/(request["tenant"]+".pem"))
        else:
            require(a.replica_public is not None, "account_host_public_file_required")
        paths = (a.inventory,a.host_inventory,a.authority_key,a.replica_public,a.kube_ca,
                 a.kube_token,a.witness_ca,a.witness_cert,a.witness_key)
        for path in paths:
            p = trusted_file(path)
            require(p.is_absolute() and p == p.resolve(strict=True)
                    and all(parent.stat().st_uid == 0 and not parent.stat().st_mode&0o022
                            for parent in p.parents), "untrusted_account_host_directory")
        cfg = decode(read(a.host_inventory))
        if request is not None:
            require(all(cfg[k] == request[k] for k in request), "account_host_request_mismatch")
        require(all(Path(v["mount"]) not in Path(path).parents
                    for v in cfg["volumes"].values() for path in paths),
                "account_trust_file_on_tenant_volume")
        for path in (a.authority_key,a.kube_token,a.witness_key):
            require(not Path(path).stat().st_mode & 0o077, "insecure_host_credential")
        with host_lock():
            proof = enroll_role(Kube(a.kube_endpoint,a.kube_ca,a.kube_token),
                Client(a.witness_endpoint,a.witness_ca,a.witness_cert,a.witness_key),
                inventory(decode(read(a.inventory))), cfg, Lvm(),
                Cri(a.cri_socket), Path("/etc/machine-id").read_text().strip(),
                a.authority_key,a.replica_public,prepare_volumes=a.prepare_development_volumes)
        print(json.dumps(proof, separators=(",",":")))
    except (RecoveryError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError,
            RuntimeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,RecoveryError)
                          else type(exc).__name__,"activationAllowed":False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
