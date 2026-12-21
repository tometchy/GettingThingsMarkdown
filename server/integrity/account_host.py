#!/usr/bin/env python3
"""One-shot trusted host bootstrap of the final repository for ONE role.

No writer permit or API writes. One role's local key never leaves its host.
Explicit development
volume preparation can create a new linear LV in a pinned single-PV VG.
The host owns the pinned pool inventory and authority key; the public API must
never be allowed to select these files or execute this command directly.
"""
import argparse
import base64
from contextlib import ExitStack, contextmanager
import errno
import fcntl
import hashlib
import json
import select
import signal
import shutil
import threading
import os
import re
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from urllib.error import URLError
from urllib.parse import urlsplit

from account_allocator import ROLES, reconcile, reservation_guard
from account_alias import check_alias
from account_volume import prepare_volume, verify_mount_aliases
from recovery_binding import size
from anchored_git import command, git, current, encrypt
from controller import inventory
from host_runtime_fence import Cri, CID
from kube_client import ApiError, Kube
from local_lvm_fence import Lvm, host_lock
from recovery_crypto import RecoveryError, MAX, canonical, age_recipient, valid_age_recipient, decode, digest, fingerprint, public_der, read, sign, verify
from recovery_witness import require, TENANT
from stage_mount_guard import verify_pv, verify_target, volume_configuration
from startup_mounts import fd_mount_id, local_tree, mount_entries, trusted_file
from witness_client import Client
from git_integrity import IntegrityError, complete_repo, refs, scan
from history_startup import verify_database
from history_metadata_rebuild import verify_runtime_hooks
from sync_startup import identity_bytes
from sync_identity import DEVICE_ID, validate_config
from sync_checkpoint_state import verify_state
from worktree_integrity import verify as verify_worktree
from tenant_config import bootstrap_guard, bootstrap_trust, bootstrap_source, bootstrap_target, load, update_context, update_source, update_target
from recovery_source import make_source, tls_context, verify_bootstrap_source

# Same directories and identity as the existing tenant StatefulSets.
REPOSITORY = {"sync": "git", "history": "git/repositories/archive/history.git"}
UID = 1000
SYNC_FOLDER = "notes"  # Existing ControlPlane TenantNames.FolderId.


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


def account_runtime_view(cri,tenant,role,ids,phase):
    """Only the exact consumed Pod may be present on this role host."""
    pods,containers=cri.list()
    sandboxes={}
    local=set()
    for pod in pods:
        m=pod["metadata"]
        sid=pod["id"]
        require(CID.fullmatch(sid) and sid not in sandboxes,
                "invalid_or_duplicate_sandbox_id")
        sandboxes[sid]=pod
        if m["namespace"]==tenant or m["uid"]==ids["podUid"]:
            require(phase=="scheduled" and m["namespace"]==tenant
                    and m["name"]==role+"-0" and m["uid"]==ids["podUid"]
                    and pod["state"] in ("SANDBOX_READY","SANDBOX_NOTREADY"),
                    "account_live_runtime_identity_mismatch")
            local.add(sid)
    require(sum(sandboxes[s]["state"]=="SANDBOX_READY" for s in local)<=1,
            "account_live_runtime_identity_mismatch")
    running=[]
    seen=set()
    for c in containers:
        sid=c["podSandboxId"]
        cid=c["id"]
        require(sid in sandboxes and CID.fullmatch(cid) and cid not in seen,
                "runtime_container_without_sandbox")
        seen.add(cid)
        labels=c.get("labels") or {}
        if sid in local or labels.get("io.kubernetes.pod.namespace")==tenant or labels.get("io.kubernetes.pod.uid")==ids["podUid"]:
            require(sid in local and c["metadata"]["name"]==role
                    and labels.get("io.kubernetes.pod.uid")==ids["podUid"]
                    and labels.get("io.kubernetes.pod.namespace")==tenant
                    and labels.get("io.kubernetes.pod.name")==role+"-0"
                    and c["state"] in ("CONTAINER_CREATED","CONTAINER_RUNNING","CONTAINER_EXITED"),
                    "account_live_runtime_identity_mismatch")
            # The signed first admitted Pod has restartPolicy Never.
            # An exited original task is not still waiting for a scheduler;
            # do not renew it, mask a dead writer or admit a replacement.
            require(c["state"]!="CONTAINER_EXITED","account_live_writer_terminated")
            if c["state"]=="CONTAINER_RUNNING":
                require(sandboxes[sid]["state"]=="SANDBOX_READY","account_live_runtime_identity_mismatch")
                running.append(cid)
    require(len(running)<=1,"account_live_runtime_identity_mismatch")
    return running[0] if running else None


def verify_account_runtime(cri,cid,ids,role,devices,directory):
    """Check actual CRI task mount namespace, not Pod readiness or spec."""
    raw=decode(cri.run("inspect","-o","json",cid))
    require(raw["status"]["id"]==cid and raw["status"]["state"]=="CONTAINER_RUNNING",
            "account_live_runtime_changed")
    pid=raw["info"]["pid"]
    require(type(pid) is int and pid>1,"account_live_runtime_changed")
    process=cri.proc_root/str(pid)
    ns=(process/"ns/mnt").stat().st_ino
    cgroup=(process/"cgroup").read_text()
    uid_pattern=r"pod"+"[-_]".join(re.escape(p) for p in ids["podUid"].split("-"))+r"(?=\.slice|/|$)"
    require(re.search(uid_pattern,cgroup) and cid in cgroup,
            "account_live_runtime_identity_mismatch")
    rows=mount_entries((process/"mountinfo").read_text())
    root="/data" if role=="sync" else "/var/lib/gitea"
    mounts={root:devices["data"]}
    if role=="sync":
        mounts[root+"/files"]=devices["files"]
    for path,device in mounts.items():
        matches=[m for m in rows if m["path"]==path]
        require(len(matches)==1 and matches[0]["device"]==device and matches[0]["root"]=="/"
                and matches[0]["filesystem"] in ("ext4","xfs") and "rw" in matches[0]["options"]
                and "rw" in matches[0]["super"]
                and sum(m["device"]==device for m in rows)==1,
                "account_live_runtime_mount_mismatch")
    require(not any(m["path"].startswith(root+"/") and m["path"] not in mounts for m in rows),
            "account_live_runtime_mount_mismatch")
    path="/run/gtmd-writer-fence"
    trust=[m for m in rows if m["path"]==path]
    actual=(process/"root"/path.lstrip("/")).stat()
    expected=directory.stat()
    require(len(trust)==1 and "ro" in trust[0]["options"]
            and (actual.st_dev,actual.st_ino)==(expected.st_dev,expected.st_ino)
            and not any(m["path"].startswith(path+"/") for m in rows),
            "account_live_runtime_trust_mismatch")
    require((process/"ns/mnt").stat().st_ino==ns and (process/"cgroup").read_text()==cgroup
            and decode(cri.run("inspect","-o","json",cid))["info"]["pid"]==pid,
            "account_live_runtime_changed")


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
    repository_config(repo)
    for d, allowed in (("refs", {"heads","tags"}), ("refs/heads", set()), ("refs/tags", set()),
                       ("objects", {"pack","info"}), ("objects/pack", set()), ("objects/info", set())):
        empty_children(repo/d, allowed)
    require(git(repo, "rev-parse", "--is-bare-repository").strip() == b"true"
            and not git(repo, "for-each-ref")
            and not git(repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"),
            "account_repo_not_empty")
    git(repo, "fsck", "--full", "--strict")


def repository_config(repo):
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


def check_live_root(volumes, *, bound_only):
    """No user data or unknown paths are allowed before writer admission."""
    root = Path(volumes["sync-live"]["mount"])
    st = root.stat()
    require(not st.st_mode & 0o022, "account_mount_path_untrusted")
    if st.st_uid == 0:
        empty_children(root, {"lost+found"})
        if (root/"lost+found").exists() or (root/"lost+found").is_symlink():
            empty_children(root/"lost+found", set())
    else:
        require(bound_only and st.st_uid == st.st_gid == UID,
                "account_live_owner_requires_enrollment")
        empty_children(root, {".stfolder"})
        local_tree(root, root/".stfolder")
        data = Path(volumes["sync-data"]["mount"])
        home = data/"syncthing"
        local_tree(data, home)
        identity_bytes(home)
    # This is a path/content guard only, never evidence of a checkpoint
    # or permission to enroll/start a writer.


def check_sync_runtime_root(root, *, initially_empty=False):
    """Pinned worker-private scratch/status directory on the existing data LV."""
    path=root/".gtmd-runtime"
    local_tree(root,path,reason="account_sync_runtime_directory_invalid")
    st=path.stat()
    require(root.stat().st_uid==0 and not root.stat().st_mode&0o022
            and st.st_uid==st.st_gid==UID and stat.S_IMODE(st.st_mode)==0o700,
            "account_sync_runtime_directory_invalid")
    if initially_empty:
        empty_children(path,set())


def check_history_root(root, *, bound_only):
    """Only a completed pre-writer promotion may have a worker-owned root."""
    st=root.stat()
    if st.st_uid==0:
        return
    require(bound_only and st.st_uid==st.st_gid==UID and not st.st_mode&0o022,
            "account_history_root_owner_invalid")
    empty_children(root,{"git","data","custom","lost+found"})
    for name,allowed in (("data",{"gitea.db"}),("custom",set())):
        path=root/name
        local_tree(root,path)
        empty_children(path,allowed)
        require(path.stat().st_uid==path.stat().st_gid==UID,
                "account_history_metadata_owner_invalid")
    db=root/"data"/"gitea.db"
    s=db.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1
            and s.st_uid==s.st_gid==UID and not s.st_mode&0o022,
            "account_history_metadata_owner_invalid")
    verify_runtime_hooks(root/REPOSITORY["history"])


@contextmanager
def locked_role(kube, witness, storage, cfg, lvm, cri, machine_id,
                *, clock=time.time, prepare_volumes=False, enrolled=None, bound_only=False, gated_plan=None, writer_ids=None):
    """The same native allocation/mount checks and pinned FDs for enrollment and Git."""

    require(not bound_only or enrolled is not None, "account_bound_requires_enrollment")
    require(gated_plan is None or bound_only, "account_gated_requires_bound_allocation")
    require(writer_ids is None or gated_plan is not None, "account_live_plan_required")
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
            volume_configuration(v,allow_unallocated=True)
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
    cloud = cfg["clouds"][role]
    node = storage[1].get(volumes[primary]["nodeName"])
    require(node and node["cloud"] == cloud, "account_host_node_mismatch")
    initial = reservation_guard(witness, tenant, alias, clock(), bound_only=bound_only)
    enrollment = enrolled() if enrolled else None

    def check_allocation():
        result = reconcile(kube, witness, storage, cfg["storageClass"], tenant, alias,
                           cfg["clouds"], cfg["requests"], apply=False, clock=clock, bound_only=bound_only, gated_plan=gated_plan, released=writer_ids is not None)
        require(result["state"] == "allocated" and not result["activationAllowed"],
                "account_final_allocation_not_verified")
        require(reservation_guard(witness, tenant, alias, clock(), bound_only=bound_only) == initial,
                "account_reservation_changed_during_allocation")
        if writer_ids is None:
            runtime_empty(cri, tenant)
        else:
            from account_workload import paired_workloads
            ids,phases=paired_workloads(kube,tenant,gated_plan,released=True)
            require(ids==writer_ids,"account_live_identity_mismatch")
            account_runtime_view(cri,tenant,role,ids[role],phases[role])
        if enrolled:
            state = enrolled()
            require(state.get("accountEnrollment") == enrollment.get("accountEnrollment")
                    and state["trustDigest"] == enrollment["trustDigest"],
                    "account_enrollment_changed")
            claim = state["accountEnrollment"]["allocations"][role]
            require(all(claim.get(k) == val for k, val in {
                "tenant":tenant, "alias":alias, "role":role, "cloud":cloud,
                "pvcUid":volumes[primary]["pvcUid"], "nodeUid":node["uid"],
                "sourceUrl":cfg["sourceUrl"]}.items()), "account_enrolled_binding_mismatch")
            live = volumes.get("sync-live")
            require(claim.get("livePvcUid") == (live["pvcUid"] if live else None)
                    and (live is None or claim.get("schema") == 2),
                    "account_enrolled_binding_mismatch")
        for claim, v in volumes.items():
            require(result["bindings"][claim] == {"pvcUid":v["pvcUid"], "pvUid":v["pvUid"],
                    "nodeUid":node["uid"], "cloud":cloud}, "account_host_binding_mismatch")
            verify_pv(kube, storage, {"target_cloud":cloud}, v)
        return result

    def writer_alias(v):
        if writer_ids is None:
            return None
        return Path("/var/lib/kubelet/pods")/writer_ids[role]["podUid"]/"volumes/kubernetes.io~local-volume"/v["pvName"]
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
        volumes[claim] = prepare_volume(lvm,v,expected_capacity,guard,
                                       existing_only=enrolled is not None,
                                       allow_sync_live_owner=claim=="sync-live" and bound_only,
                                       allow_history_owner=claim=="history-data" and bound_only,
                                       existing_writer_alias=writer_alias(v))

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
            devices={}
            for claim, v in volumes.items():
                mounted = verify_target(kube, storage, {"target_cloud":cloud}, v, lvm, raw)
                verify_mount_aliases(entries,mounted,v["mount"],writer_alias(v))
                require(mounted["mountId"] == fd_mount_id(fds[claim])
                        and os.fstat(fds[claim]).st_ino == Path(v["mount"]).stat().st_ino,
                        "account_host_mount_alias")
                devices[claim]=mounted["device"]
            require(len(set(devices.values()))==len(devices),"account_host_mount_alias")
            return {**result,"mountDevices":devices} if gated_plan is not None else result
        check()
        def check_pre_writer_layout():
            if writer_ids is not None:
                return
            if "sync-live" in volumes:
                check_live_root(volumes, bound_only=bound_only)
            if role=="history":
                check_history_root(Path(volumes[primary]["mount"]),bound_only=bound_only)
        check_pre_writer_layout()
        yield volumes, node, check
        check()
        check_pre_writer_layout()


def enroll_role(kube, witness, storage, cfg, lvm, cri, machine_id, authority_key, replica_public,
                *, age_public, clock=time.time, prepare_volumes=False):
    require(valid_age_recipient(age_public), "invalid_account_age_recipient")
    replica = public_der(replica_public)
    require(replica != public_der(authority_key, True), "account_authority_is_replica_key")
    tenant, alias, role = cfg["tenant"], cfg["alias"], cfg["role"]
    primary = role+"-data"
    with locked_role(kube,witness,storage,cfg,lvm,cri,machine_id,clock=clock,
                     prepare_volumes=prepare_volumes) as (volumes,node,check):
        prepare_repository(Path(volumes[primary]["mount"]), role, check)
        observed = check()
        payload = {"schema":1, "kind":"account_repo_allocation", "tenant":tenant, "alias":alias,
                   "role":role, "cloud":cfg["clouds"][role], "pvcUid":volumes[primary]["pvcUid"],
                   "nodeUid":node["uid"], "publicKeyDer":base64.b64encode(replica).decode(),
                   "sourceUrl":cfg["sourceUrl"], "ageRecipient":age_public, "issuedUnix":int(clock()),
                   "emptyBareGit":True, "writersAbsent":True}
        if "sync-live" in volumes:
            payload.update(schema=2, livePvcUid=volumes["sync-live"]["pvcUid"])
        proof = sign(payload, authority_key)
        require(check() == observed, "account_host_binding_changed")
        return proof


def pool_node(pool,storage,machine_id):
    require(isinstance(pool,dict) and set(pool) == {"role","machineId","nodeName",
            "storageClass","clouds","requests","slots","sourceUrlTemplate"}
            and isinstance(pool["slots"],dict), "invalid_account_pool_inventory")
    role=pool["role"]
    node=storage[1].get(pool["nodeName"])
    require(role in REPOSITORY and node and pool["machineId"]==machine_id
            and node["cloud"]==pool["clouds"][role], "account_host_identity_mismatch")
    return node


def pool_config(kube, witness, storage, pool, request, machine_id, *, clock=time.time, gated_plan=None, released=False):
    """Derive one role's exact final bindings from the native binder.

    The host's preconfigured PV slot table pins paths and VG UUIDs. The
    coordinator and mutable Kubernetes objects cannot choose a host path
    or key. No per-tenant inventory file needs to be written.
    """
    node=pool_node(pool,storage,machine_id)
    role, tenant, alias = pool["role"], request["tenant"], request["alias"]
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant), "invalid_account_tenant")
    check_alias(alias)
    template=pool["sourceUrlTemplate"]
    require(isinstance(template,str) and template.count("{tenant}")==1
            and "{" not in template.replace("{tenant}","")
            and "}" not in template.replace("{tenant}",""), "invalid_account_source_url")
    source=template.replace("{tenant}",tenant)
    u=urlsplit(source)
    require(u.scheme=="https" and u.hostname and not u.username and not u.password
            and not u.query and not u.fragment and u.path.endswith("/repo.git"),
            "invalid_account_source_url")
    allocation = reconcile(kube,witness,storage,pool["storageClass"],tenant,alias,
                           pool["clouds"],pool["requests"],apply=False,clock=clock,
                           bound_only=request.get("action") in ("read","update-source","update-target","checkpoint-source","checkpoint-target","checkpoint-read","handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup","handoff-permit","handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"), gated_plan=gated_plan,released=released)
    require(allocation["state"] == "allocated" and allocation["activationAllowed"] is False,
            "account_final_allocation_not_verified")
    volumes={}
    for claim, binding in allocation["bindings"].items():
        if ROLES[claim] != role:
            continue
        require(binding["nodeUid"] == node["uid"] and binding["cloud"] == node["cloud"],
                "account_host_node_mismatch")
        slot=pool["slots"].get(binding["pvUid"])
        require(isinstance(slot,dict) and set(slot)=={"pvName","mount","vgName","vgUuid"},
                "account_pool_slot_not_pinned")
        v=volume_configuration({**slot,"tenant":tenant,"role":role,"machineId":machine_id,
                "nodeName":pool["nodeName"],"pvUid":binding["pvUid"],"pvcUid":binding["pvcUid"],
                "lvUuid":None},allow_unallocated=True)
        verify_pv(kube,storage,{"target_cloud":node["cloud"]},v)
        volumes[claim]=v
    require(set(volumes) == {c for c in pool["requests"] if ROLES[c]==role},
            "account_host_volume_set_mismatch")
    return {"tenant":tenant,"alias":alias,"role":role,"storageClass":pool["storageClass"],
            "clouds":pool["clouds"],"requests":pool["requests"],"volumes":volumes,
            "sourceUrl":source}


def trusted_key_root(value):
    p=Path(value)
    require(p.is_absolute() and p==p.resolve(strict=True) and p.is_dir()
            and p.stat().st_uid==0 and not p.stat().st_mode&0o077
            and all(parent.stat().st_uid==0 and not parent.stat().st_mode&0o022
                    for parent in p.parents), "untrusted_account_replica_key_root")
    return p


def local_identity(root, tenant, suffix, generator, validate, reason):
    """Publish a validated local identity once; never overwrite existing keys."""
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant), "invalid_account_tenant")
    root=trusted_key_root(root)
    target=root/(tenant+suffix)
    if not target.exists() and not target.is_symlink():
        with tempfile.NamedTemporaryFile(dir=root,prefix=".identity-",delete=False) as tmp:
            path=Path(tmp.name)
            try:
                result=subprocess.run(generator, stdin=subprocess.DEVNULL,stdout=tmp,
                    stderr=subprocess.DEVNULL,env={"PATH":os.defpath,"LC_ALL":"C"},timeout=30)
                require(result.returncode==0,reason)
                tmp.flush()
                os.fsync(tmp.fileno())
                validate(path)
                os.link(path,target,follow_symlinks=False)
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            finally:
                path.unlink()
    p=trusted_file(target)
    require(p.stat().st_nlink==1 and not p.stat().st_mode&0o077,reason)
    return validate(p)


def local_replica_public(root,tenant):
    return local_identity(root,tenant,".pem",["openssl","genpkey","-algorithm","ED25519"],
                          lambda p:public_der(p,True),"insecure_account_replica_key")


def local_age_recipient(root,tenant):
    # Separate native X25519 identity; only its public recipient is returned.
    return local_identity(root,tenant,".age",["age-keygen"],age_recipient,
                          "insecure_account_age_identity")


def existing_identity(root, tenant, suffix):
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant), "invalid_account_tenant")
    p = trusted_file(trusted_key_root(root)/(tenant+suffix))
    require(p.stat().st_nlink == 1 and not p.stat().st_mode & 0o077,
            "insecure_account_existing_identity")
    return p


def check_repository(root, repo, *, publish_owner=False):
    # The enrollment initialized this repository with an empty template.
    # Retry must never load substituted Git configuration or external files.
    local_tree(root,repo)
    repository_config(repo)
    complete_repo(repo)
    require(repo.stat().st_uid==UID and repo.stat().st_gid==UID
            and not repo.stat().st_mode&0o022,"account_repo_owner_mismatch")
    for base, dirs, names in os.walk(repo,topdown=False):
        for name in dirs+names:
            path=Path(base)/name
            st=path.lstat()
            require(st.st_uid in (0,UID) and st.st_gid in (0,UID)
                    and not st.st_mode&0o022
                    and (stat.S_ISDIR(st.st_mode) or st.st_nlink==1),
                    "account_repo_owner_mismatch")
            if publish_owner:
                os.chown(path,UID,UID,follow_symlinks=False)
        if publish_owner:
            # Git fetch does not itself promise fsync of every transferred
            # object; persist files, directory entries and ownership before
            # allowing the signed scan to leave this host.
            for path in [Path(base)/name for name in names]+[Path(base)]:
                fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)


@contextmanager
def bootstrap_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
                   config_public,witness_public,*,config_signing=None,routing_key=None,
                   clock=time.time,prepare_volumes=True,sync_image=None):
    """Stage/receive on the actual enrolled final mount, under the shared guard.

    No caller-controlled path or recipient. Only this role's existing private
    identities are loaded. The source remains locked until the export ends.
    """
    tenant,alias,role=cfg["tenant"],cfg["alias"],cfg["role"]
    fields={"tenant","alias","action","challenge"}
    updating=request.get("action") in ("update-source","update-target")
    checkpointing=request.get("action") in ("checkpoint-source","checkpoint-target")
    prefix="checkpoint" if checkpointing else ("update" if updating else "bootstrap")
    resume=request.get("resume") is True
    source_fields=({"resume"} if resume else {"technical","account"}) | (
        {"expectedVersion","previousDigest"} if updating else set())
    if checkpointing:
        fields.add("engineVersion")
        source_fields=set()
    require((not resume or role=="sync") and request.get("tenant")==tenant and request.get("alias")==alias
            and request.get("action")==prefix+("-source" if role=="sync" else "-target")
            and set(request)==fields|(source_fields if role=="sync" else {"sourceProof"}),
            "invalid_account_bootstrap_request")
    if updating or checkpointing:
        ch,_,_,roles,guard=update_context(witness,witness_public,request["challenge"],tenant,clock,
            purpose="account_sync_checkpoint" if checkpointing else "account_pre_enrollment")
        def enrolled():
            guard()
            return witness.call({"action":"status","tenant":tenant})
    else:
        ch,enrolled=bootstrap_guard(witness,witness_public,request["challenge"],tenant,clock)
        roles=bootstrap_trust(enrolled(),ch)
    require(ch["alias"]==alias,"bootstrap_challenge_mismatch")
    replica=existing_identity(key_root,tenant,".pem")
    age=existing_identity(key_root,tenant,".age")
    require(fingerprint(replica,True)==roles[role]["fingerprint"]
            and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
    with locked_role(kube,witness,storage,cfg,lvm,cri,machine_id,clock=clock,
                     prepare_volumes=prepare_volumes,enrolled=enrolled,bound_only=updating or checkpointing) as (volumes,_,check):
        root=Path(volumes[role+"-data"]["mount"])
        repo=root/REPOSITORY[role]
        check_repository(root,repo)
        check()
        if checkpointing:
            from sync_checkpoint import initial_source, initial_target
            version=request["engineVersion"]
            require(isinstance(version,str) and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),
                    "checkpoint_engine_version_invalid")
            if role=="sync":
                require(set(volumes)=={"sync-data","sync-live"} and isinstance(sync_image,str)
                        and re.fullmatch(r"sha256:[0-9a-f]{64}",sync_image),"checkpoint_requires_paired_enrollment")
                home=root/"syncthing"
                files=Path(volumes["sync-live"]["mount"])
                native=native_sync_candidate(sync_image,home,files,verify_only=True)
                proof=initial_source(repo,witness,witness_public,request["challenge"],tenant,
                    config_public,age,replica,version,home,files,native,check,clock=clock)
            else:
                proof=initial_target(repo,witness,witness_public,request["challenge"],tenant,
                    config_public,age,replica,version,request["sourceProof"],check,clock=clock)
        elif updating and role=="sync":
            proof=update_source(repo,witness,witness_public,request["challenge"],tenant,config_public,
                config_signing,age,replica,request["expectedVersion"],request["previousDigest"],
                request.get("technical"),request.get("account"),clock=clock,resume=resume)
        elif updating:
            proof=update_target(repo,witness,witness_public,request["challenge"],tenant,config_public,
                age,replica,request["sourceProof"],clock=clock)
        elif role=="sync":
            proof=bootstrap_source(repo,witness,witness_public,request["challenge"],tenant,
                config_public,config_signing,age,replica,[v["ageRecipient"] for v in roles.values()],
                routing_key,request.get("technical"),request.get("account"),clock=clock,resume=resume)
        else:
            proof=bootstrap_target(repo,witness,witness_public,request["challenge"],tenant,
                config_public,age,replica,request["sourceProof"],clock=clock)
        check_repository(root,repo,publish_owner=True)
        check()
        yield proof,repo,check
        check()


@contextmanager
def committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public,
                   *,clock=time.time,prepare_volumes=True,account_challenge=None,gated_plan=None):
    """Reuse the exact committed pre-writer mount and signed witness guard."""
    tenant,alias,role=cfg["tenant"],cfg["alias"],cfg["role"]
    def snapshot():
        return current(witness,witness_public,tenant,include_account_watermark=True,
                       account_challenge=account_challenge,clock=clock)
    anchored=snapshot()
    require(anchored[1]["accountBootstrapAlias"]==alias,"account_read_alias_mismatch")
    def enrolled():
        state=witness.call({"action":"status","tenant":tenant})
        require(state.get("tenant")==tenant and state.get("writerFence") is None
                and state.get("activationAllowed") is False
                and state.get("accountBootstrapAlias")==alias
                and snapshot()==anchored,"account_read_state_changed")
        return state
    roles=bootstrap_trust(enrolled(),{"tenant":tenant,"alias":alias})
    with locked_role(kube,witness,storage,cfg,lvm,cri,machine_id,clock=clock,
                     prepare_volumes=prepare_volumes,enrolled=enrolled,bound_only=True,gated_plan=gated_plan) as (volumes,_,check):
        root=Path(volumes[role+"-data"]["mount"])
        repo=root/REPOSITORY[role]
        check_repository(root,repo)
        def read_current(age):
            record=load(repo,witness,witness_public,tenant,config_public,age,
                        account_challenge=account_challenge,clock=clock)
            require(record["recipients"]==sorted(v["ageRecipient"] for v in roles.values()),
                    "bootstrap_enrolled_recipients_mismatch")
            check()
            return record
        check()
        yield roles,read_current,check
        check()


def read_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
              config_public,witness_public,*,clock=time.time,prepare_volumes=True):
    """Private SSH read of the exact committed pre-writer snapshot on one role."""
    tenant,alias,role=cfg["tenant"],cfg["alias"],cfg["role"]
    base={"tenant":tenant,"alias":alias,"action":"read"}
    challenge=request.get("challenge")
    require(request==base or (isinstance(challenge,dict) and request=={**base,"challenge":challenge}),
            "invalid_account_read_request")
    with committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public,
                        clock=clock,prepare_volumes=prepare_volumes,
                        account_challenge=challenge) as (roles,read_current,_):
        replica=existing_identity(key_root,tenant,".pem")
        age=existing_identity(key_root,tenant,".age")
        require(fingerprint(replica,True)==roles[role]["fingerprint"]
                and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
        return read_current(age)


@contextmanager
def pinned_live_repository(root,role):
    """Pin each component without following data-writer-controlled symlinks."""
    def open_path(stack):
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
        fd=os.open(root,flags)
        stack.callback(os.close,fd)
        mount=fd_mount_id(fd)
        dev=os.fstat(fd).st_dev
        for part in Path(REPOSITORY[role]).parts:
            fd=os.open(part,flags,dir_fd=fd)
            stack.callback(os.close,fd)
            require(fd_mount_id(fd)==mount and os.fstat(fd).st_dev==dev,
                    "account_live_repository_path_mismatch")
        st=os.fstat(fd)
        require(st.st_uid==UID and st.st_gid==UID and not st.st_mode&0o022,
                "account_live_repository_path_mismatch")
        return fd,(dev,st.st_ino,mount)
    with ExitStack() as stack:
        try:
            fd,identity=open_path(stack)
        except OSError as exc:
            raise RecoveryError("account_live_repository_path_mismatch") from exc
        yield fd
        # Reject directory substitution during the read; never re-open a
        # path component as root using a writer-controlled symlink.
        try:
            with ExitStack() as verify_stack:
                _,actual=open_path(verify_stack)
                require(actual==identity,"account_live_repository_path_mismatch")
        except OSError as exc:
            raise RecoveryError("account_live_repository_path_mismatch") from exc


def live_git_read(repo_fd,*args):
    """Never invoke root Git on a repository writable by the data process."""
    require(args and args[0] in ("symbolic-ref","rev-parse","ls-tree","rev-list","log","cat-file","for-each-ref"),
            "account_live_git_read_only")
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent",
         "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,"GIT_COMMON_DIR":".",
         "GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0"}
    command=["/usr/bin/setpriv","--reuid=1000","--regid=1000","--clear-groups",
             "--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all",
             "/usr/bin/git","--no-pager","--git-dir=.","--bare","-c","protocol.allow=never",
             "-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false",*args]
    # Enter the pinned directory before dropping privileges. Git uses a
    # relative path, so the role UID needs no access through root-owned
    # pool ancestors. Explicit GIT_COMMON_DIR=. with --bare uses the
    # pinned directory as the common Git object/ref store and ignores
    # the container-only core.worktree. --work-tree=. alone canonicalizes
    # through inaccessible host ancestors on Git 2.56. Both Git 2.47
    # and 2.56 support this bare/common-dir combination. None of the
    # allowed commands uses a worktree or mutates it. The directory FD
    # is not inherited by Git.
    deadline=time.monotonic()+15
    with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL,env=env,cwd=f"/proc/self/fd/{repo_fd}") as proc:
        data=bytearray()
        try:
            while True:
                left=deadline-time.monotonic()
                require(left>0 and bool(select.select([proc.stdout],[],[],left)[0]),
                        "account_live_git_read_failed")
                part=os.read(proc.stdout.fileno(),min(65536,MAX+1-len(data)))
                if not part:
                    break
                data.extend(part)
                require(len(data)<=MAX,"account_live_git_read_failed")
            require(deadline>time.monotonic(),"account_live_git_read_failed")
            code=proc.wait(timeout=max(0.01,deadline-time.monotonic()))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    if args[0]=="symbolic-ref" and code==1 and not data:
        return b""
    require(code==0,"account_live_git_read_failed")
    return bytes(data)



LIVE_SCAN_REJECTIONS=frozenset((
    "live_bind_failed","live_readonly_remount_failed","live_bind_identity_failed",
    "live_bind_io_failed","live_role_exec_failed",
    "invalid_manifest","invalid_pinned_repository","external_or_incomplete_object_store",
    "repository_missing","partial_clone","symbolic_ref","invalid_ref","protected_ref_changed",
    "main_missing","manifest_mismatch","pack_index_mismatch","refs_changed_during_scan",
    "packs_changed_during_scan","vault_not_initial_creation","scan_timeout",
    "git_for-each-ref_failed","git_merge-base_failed","git_fsck_failed","git_verify-pack_failed",
    "git_ls-tree_failed","git_rev-list_failed","git_cat-file_failed","git_-c_failed","OSError","ValueError",
    "invalid_retention_roots","unsafe_retention_path","retention_root_not_commit","symbolic_retention_ref",
    "retention_ref_conflict","retention_root_not_installed","logical_history_measure_failed",
    "PermissionError","FileNotFoundError",
))


def pinned_repo_operation(repo_fd,action,request,seconds):
    """Run one closed role-UID operation on a private bind of the held FD.

    Full scan is read-only. Only the exact authenticated retention-root CAS
    may use a private writable bind, with the original data role's UID.
    No root Git, access through protected ancestors, or extra data copy.
    """
    require(action in ("scan-live-append","install-live-retention-root","measure-live-history"),"account_live_append_scan_failed")
    readonly=action!="install-live-retention-root"
    require(type(seconds) is int and 0<seconds<=25,"account_live_append_scan_timeout")
    limits="import resource\nresource.setrlimit(resource.RLIMIT_AS,(384*1024*1024,384*1024*1024))\n"
    if action=="measure-live-history":
        limits+="resource.setrlimit(resource.RLIMIT_FSIZE,(64*1024*1024,64*1024*1024))\n"
        meter=read(host_file(str(Path(__file__).resolve().parents[1]/"sync/logical_history.py"))).decode("utf-8")
        script=limits+"""import json,sys,subprocess
ns={'__name__':'gtmd_logical_history'}
exec(compile("""+repr(meter)+""",'<logical-history>','exec'),ns)
try:
    raw=sys.stdin.buffer.read(4*1024*1024+1)
    if len(raw)>4*1024*1024: raise ValueError()
    result=ns['measure_anchored'](json.loads(raw),int(sys.argv[3]))
    print(json.dumps(result))
except (ValueError,OSError,TimeoutError,subprocess.SubprocessError):
    print(json.dumps({'event':'gtmd_git_integrity','state':'failed','reason':'logical_history_measure_failed'}))
    raise SystemExit(1)
"""
    else:
        scanner=read(host_file(str(Path(__file__).resolve().with_name("git_integrity.py")))).decode("utf-8")
        script=limits+scanner
    # No shell, no request-controlled path, no new data copy. The FD is
    # closed before exec and both the source and child bind are verified.
    bootstrap="""import ctypes,json,os,sys
fd,target,seconds,script,action=int(sys.argv[1]),sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[5]
readonly=action!="install-live-retention-root"
if action not in ("scan-live-append","install-live-retention-root","measure-live-history"): raise SystemExit(1)
def blocked(reason):
    print(json.dumps({"event":"gtmd_git_integrity","state":"failed","reason":reason}),flush=True)
    raise SystemExit(1)
# After unshare, an inherited FD still belongs to the *parent* mount
# namespace. Linux rejects binding that foreign vfsmount (EINVAL).
# Open the kernel-reported path in this private clone, component-wise
# without symlinks, then prove it is exactly the original held inode.
# Use that newly pinned local FD, not a mutable pathname, as bind source.
libc=ctypes.CDLL(None,use_errno=True)
libc.mount.argtypes=(ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p)
MS_BIND,MS_REMOUNT,MS_RDONLY,MS_NOSUID,MS_NODEV,MS_NOEXEC=4096,32,1,2,4,8
try:
    expected=os.fstat(fd)
    path=os.readlink("/proc/self/fd/"+str(fd))
    parts=path.split("/")[1:]
    if not path.startswith("/") or not parts or any(p in ("",".","..") for p in parts) or path.endswith(" (deleted)"):
        blocked("live_bind_identity_failed")
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    local=os.open("/",flags)
    for part in parts:
        nxt=os.open(part,flags,dir_fd=local)
        os.close(local)
        local=nxt
    actual=os.fstat(local)
    if (actual.st_dev,actual.st_ino,actual.st_uid,actual.st_gid,actual.st_mode)!=(expected.st_dev,expected.st_ino,expected.st_uid,expected.st_gid,expected.st_mode):
        blocked("live_bind_identity_failed")
    os.fchdir(local)
    if libc.mount(b".",os.fsencode(target),None,MS_BIND,None)!=0:
        blocked("live_bind_failed")
    if libc.mount(None,os.fsencode(target),None,MS_BIND|MS_REMOUNT|MS_NOSUID|MS_NODEV|MS_NOEXEC|(MS_RDONLY if readonly else 0),None)!=0:
        blocked("live_readonly_remount_failed")
    actual=os.stat(target)
    flags=os.statvfs(target).f_flag
    required=os.ST_NOSUID|os.ST_NODEV|os.ST_NOEXEC
    if ((actual.st_dev,actual.st_ino)!=(expected.st_dev,expected.st_ino)
            or flags & required != required or bool(flags & os.ST_RDONLY)!=readonly):
        blocked("live_bind_identity_failed")
    os.chdir(target)
    os.close(local)
    os.close(fd)
except OSError:
    blocked("live_bind_io_failed")
cmd=['/usr/bin/setpriv','--reuid=1000','--regid=1000','--clear-groups','--no-new-privs',
     '--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all',
     '/usr/bin/python3','-I','-B','-c',script,action,'--timeout',seconds]
try:
    os.execv(cmd[0],cmd)
except OSError:
    blocked("live_role_exec_failed")
"""
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"}
    tmp=Path(tempfile.mkdtemp(prefix="gtmd-live-read-" if readonly else "gtmd-live-retention-",dir="/run"))
    target=tmp/"repo"
    try:
        tmp.chmod(0o755)
        target.mkdir(mode=0o755)
        cmd=["/usr/bin/unshare","--mount","--propagation","private","/usr/bin/python3","-I","-B","-c",bootstrap,
             str(repo_fd),str(target),str(seconds),script,action]
        with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              pass_fds=(repo_fd,),env=env,start_new_session=True) as proc:
            try:
                raw,_=proc.communicate(canonical(request),timeout=seconds+3)
            except subprocess.TimeoutExpired as exc:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()
                raise RecoveryError("account_live_append_scan_timeout") from exc
            require(len(raw)<=MAX,"account_live_append_scan_failed")
            if proc.returncode:
                # Decode only a fixed scanner failure vocabulary. Neither
                # arbitrary stdout, stderr, paths, nor Git arguments may
                # cross the privileged boundary or appear in logs.
                code="account_live_append_scan_failed"
                try:
                    detail=decode(raw)
                    reason=detail.get("reason") if isinstance(detail,dict) and set(detail)=={"event","state","reason"} and detail["event"]=="gtmd_git_integrity" and detail["state"]=="failed" else None
                    if reason in LIVE_SCAN_REJECTIONS:
                        code+="_"+reason
                except (RecoveryError,TypeError):
                    pass
                raise RecoveryError(code)
    finally:
        # NEVER recursively clean this directory. If a propagation bug
        # left a mount here, leave it intact and fail closed for the host
        # operator. rmdir cannot unlink a live mounted repository tree.
        try:
            require(not os.path.ismount(target),"account_live_append_scan_mount_leaked")
            target.rmdir()
            tmp.rmdir()
        except OSError as exc:
            raise RecoveryError("account_live_append_scan_mount_leaked") from exc
    return decode(raw)


def scan_live_repository(repo_fd,previous,seconds,authorized_roots=None):
    from recovery_witness import refmap
    return refmap(pinned_repo_operation(repo_fd,"scan-live-append",
                  {"previous":previous,"retentionRoots":authorized_roots or {}},seconds))


VAULT_REF="refs/heads/gtm-vault"


from tenant_config import vault_ciphertext, vault_entitled


def read_anchored_vault(repo,manifest,created):
    def head():
        require(live_git_read(repo,"symbolic-ref","-q",VAULT_REF)==b"","account_vault_ref_changed")
        return live_git_read(repo,"rev-parse","--verify",VAULT_REF).decode().strip()
    oid=head()
    require(oid==manifest[VAULT_REF],"account_vault_ref_changed")
    tree=live_git_read(repo,"ls-tree","-r",oid)
    if not created:
        require(not tree,"account_vault_ref_changed")
        body=None
    else:
        fields=tree.rstrip(b"\n").split(b" ",2)
        require(len(fields)==3 and fields[:2]==[b"100644",b"blob"] and fields[2].endswith(b"\tvault.enc")
                and re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}",fields[2].split(b"\t")[0]),"account_vault_ref_changed")
        blob=fields[2].split(b"\t")[0].decode()
        require(tree==b"100644 blob "+blob.encode()+b"\tvault.enc\n","account_vault_ref_changed")
        require(live_git_read(repo,"cat-file","-s",blob).strip()==b"141","account_vault_ref_changed")
        body=vault_ciphertext(base64.b64encode(live_git_read(repo,"cat-file","blob",blob)).decode())
    require(head()==oid,"account_vault_ref_changed")
    return {"head":oid,"ciphertext":body}


def private_vault_create(cri,task,key,ciphertext,verify_running):
    """Only the original local Sync task's loopback vault API. No Pod exec,
    public network access, generic REST proxy, secret arguments or root Git."""
    first=decode(cri.run("inspect","-o","json",task))
    pid=first["info"]["pid"]
    require(first["status"]["id"]==task and first["status"]["state"]=="CONTAINER_RUNNING"
            and type(pid) is int and pid>1,"account_live_runtime_changed")
    path=cri.proc_root/str(pid)/"ns/net"
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
    try:
        permit,observed=verify_running()
        require(observed==task and decode(cri.run("inspect","-o","json",task))["info"]["pid"]==pid
                and path.stat().st_ino==os.fstat(fd).st_ino,"account_live_runtime_changed")
        require(permit["payload"]["expiresUnix"]>time.time()+15,"account_vault_lease_expiring")
        script="""import json,os,sys,urllib.request,urllib.error
try: os.close(int(sys.argv[1]))
except OSError: pass
request=json.load(sys.stdin)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
r=urllib.request.Request('http://127.0.0.1:8385/vault',data=json.dumps({'ciphertext':request['ciphertext']}).encode(),
 headers={'X-API-Key':request['key'],'Content-Type':'application/json'})
try:
    response=opener.open(r,timeout=10)
except urllib.error.HTTPError as ex:
    response=ex
with response:
    body=response.read(1025)
    if len(body)>1024: raise ValueError('oversized response')
    print(json.dumps({'status':response.status,'body':json.loads(body) if response.status==200 else None}))
"""
        cmd=["/usr/bin/nsenter","--net=/proc/self/fd/"+str(fd),"/usr/bin/setpriv","--reuid=1000","--regid=1000",
             "--clear-groups","--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all",
             "/usr/bin/python3","-I","-B","-c",script,str(fd)]
        p=subprocess.run(cmd,input=canonical({"key":key,"ciphertext":ciphertext}),stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,pass_fds=(fd,),timeout=12,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        require(p.returncode==0 and len(p.stdout)<=2048,"account_vault_worker_unavailable")
        value=decode(p.stdout)
        require(set(value)=={"status","body"},"account_vault_worker_unavailable")
        if value["status"]==409:
            require(value["body"] is None,"account_vault_worker_unavailable")
            return {"state":"conflict"}
        require(value=={"status":200,"body":{"ciphertext":ciphertext,"replicated":True}},"account_vault_worker_unavailable")
        return {"state":"replicated"}
    finally:
        os.close(fd)


def read_live_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
                   config_public,public,plan,*,clock=time.time):
    """Read the already committed account from the exact running role.

    Do not scan mutable main or use a pre-writer/frozen bypass. Account ref
    and signed watermark stay fixed; no mutation or routing authorization.
    """
    from tenant_config import live_account_snapshot,load_live_account
    from account_workload import TRUST_ROOT,paired_workloads
    from writer_guard import Guard
    tenant,role,alias=cfg["tenant"],cfg["role"],cfg["alias"]
    def enrolled():
        state=witness.call({"action":"status","tenant":tenant})
        require(initial_permit_plan(state,public,request)==plan,"account_initial_permit_not_current")
        return state
    def snapshot():
        return live_account_snapshot(enrolled(),public,tenant,alias,request["consumptionDigest"])
    anchored=snapshot()
    receipt=anchored[1]["receipt"]
    ids=receipt["writers"]
    roles=bootstrap_trust(enrolled(),{"tenant":tenant,"alias":alias})
    replica=existing_identity(key_root,tenant,".pem")
    age=existing_identity(key_root,tenant,".age")
    require(fingerprint(replica,True)==roles[role]["fingerprint"]
            and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
    with locked_role(kube,witness,storage,cfg,lvm,cri,machine_id,clock=clock,
                     prepare_volumes=True,enrolled=enrolled,bound_only=True,gated_plan=plan,
                     writer_ids=ids) as (volumes,_,check):
        directory=Path(TRUST_ROOT)/tenant/role
        require(directory.resolve(strict=True)==directory
                and all(p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in (directory,*directory.parents)),
                "untrusted_startup_directory")
        record=decode(read(trusted_file(directory/"startup.json")))
        require(digest(record)==receipt["startupDigests"][role] and record["identity"]==ids[role]
                and public_der(trusted_file(directory/"witness.pub"))==public_der(public),
                "account_initial_startup_record_changed")
        def verify_running():
            observed=check()
            expected={"data":observed["mountDevices"][role+"-data"]}
            if role=="sync":
                expected["files"]=observed["mountDevices"]["sync-live"]
            pair,phases=paired_workloads(kube,tenant,plan,released=True)
            require(pair==ids and record["mounts"]==expected,"account_live_identity_mismatch")
            task=account_runtime_view(cri,tenant,role,ids[role],phases[role])
            require(task is not None,"account_live_writer_not_running")
            verify_account_runtime(cri,task,ids[role],role,expected,directory)
            permit=decode(read(trusted_file(directory/"permit.json")))
            Guard(tenant,role,ids[role],public,wall=clock).check(permit)
            current=enrolled()
            require(current["writerFence"]["leases"][role]["envelope"]==permit,
                    "account_live_permit_changed")
            if current.get("accountLiveAnchor") is not None:
                live=verify(current["accountLiveAnchor"],public)
                require(live["runtimeIds"][role]==task,"account_live_runtime_changed")
            require(snapshot()==anchored,"account_live_snapshot_changed")
            return permit,task
        permit,task=verify_running()
        root=Path(volumes[role+"-data"]["mount"])
        with pinned_live_repository(root,role) as repo:
            value=load_live_account(repo,snapshot,tenant,config_public,age,live_git_read)
            require(value["recipients"]==sorted(v["ageRecipient"] for v in roles.values()),
                    "bootstrap_enrolled_recipients_mismatch")
            if request["action"] in ("handoff-vault-read","handoff-vault-create"):
                require(type(request["expectedVersion"]) is int and value["version"]==request["expectedVersion"]
                        and digest(value)==request["previousDigest"] and value["account"]["emailVerifiedUnix"] is not None,
                        "account_vault_account_changed")
                state=enrolled()
                created=verify(state["accountLiveAnchor"],public)["vaultCreated"] if state.get("accountLiveAnchor") else False
                if request["action"]=="handoff-vault-read":
                    vault=read_anchored_vault(repo,state["refs"],created)
                else:
                    require(role=="sync" and not created and vault_entitled(value["account"],clock()),"account_vault_not_authorized")
                    from sync_checkpoint import read_bound_checkpoint,initial_identity,initial_runtime_credentials
                    ciphertext=vault_ciphertext(request["ciphertext"])
                    initial=verify(record["anchor"],public)
                    version=record["checkpoint"]["engineVersion"]
                    payload=read_bound_checkpoint(repo,initial,record["refs"],tenant,version,age,git_read=live_git_read)
                    summary,xml=initial_identity(payload,version)
                    require(digest(summary)==receipt["checkpointDigest"] and summary["identitySha256"]==record["identitySha256"],
                            "account_vault_account_changed")
                    credentials=initial_runtime_credentials(xml,value["technical"])
                    require(digest(credentials)==plan["runtimeCredentialsDigest"],"account_runtime_credentials_mismatch")
                    vault=private_vault_create(cri,task,credentials["api-key"],ciphertext,verify_running)
            if request["action"]=="handoff-history-accounting":
                state=enrolled()
                require(type(request["expectedVersion"]) is int and value["version"]==request["expectedVersion"]
                        and digest(value)==request["previousDigest"] and value["account"]["emailVerifiedUnix"] is not None
                        and type(request["expectedGeneration"]) is int and state["generation"]==request["expectedGeneration"]
                        and state["anchorDigest"]==request["expectedAnchorDigest"]
                        and anchored[0]["refsDigest"]==digest(state["refs"]),
                        "account_history_accounting_not_current")
                seconds=min(25,int(permit["payload"]["expiresUnix"]-clock()-10))
                require(seconds>0,"account_live_append_scan_timeout")
                measurement=pinned_repo_operation(repo,"measure-live-history",state["refs"],seconds)
                from tenant_config import validate_history_measurement
                validate_history_measurement(measurement,state["refs"])
            if request["action"]=="handoff-retention-install":
                from retention_protection import inspect_ticket
                ticket=inspect_ticket(request["ticket"],public,tenant,int(clock()))
                state=enrolled()
                ch=state["challenge"]
                require((ch is None or (ch.get("purpose")=="account_live_append"
                        and ch.get("retentionRefs",{}).get(ticket["ref"])==ticket["oid"]))
                        and ticket["sourceGeneration"]<=state["generation"]
                        and (ticket["sourceGeneration"]<state["generation"]
                             or ticket["sourceAnchorDigest"]==state["anchorDigest"]),
                        "account_retention_ticket_not_current")
                seconds=min(25,int(ticket["expiresUnix"]-clock()-5),
                            int(permit["payload"]["expiresUnix"]-clock()-10))
                require(seconds>0,"account_live_append_scan_timeout")
                root=pinned_repo_operation(repo,"install-live-retention-root",
                                           {"ref":ticket["ref"],"oid":ticket["oid"]},seconds)
                require(isinstance(root,dict) and set(root)=={"ref","oid","alreadyPresent"}
                        and root["ref"]==ticket["ref"] and root["oid"]==ticket["oid"]
                        and type(root["alreadyPresent"]) is bool,"account_retention_root_not_installed")
            if request["action"]=="handoff-live-scan":
                ch=verify(request["challenge"],public)
                seconds=min(25,int(ch["expiresUnix"]-clock()-5),int(permit["payload"]["expiresUnix"]-clock()-10))
                require(seconds>0,"account_live_append_scan_timeout")
                manifest=scan_live_repository(repo,ch["previousRefs"],seconds,ch.get("retentionRefs",{}))
        final_permit,final_task=verify_running()
        require(final_task==task,"account_live_runtime_changed")
        if request["action"] in ("handoff-vault-read","handoff-vault-create"):
            return vault
        if request["action"]=="handoff-history-accounting":
            return sign({"schema":1,"kind":"account_history_accounting","tenant":tenant,"role":role,
                "generation":state["generation"],"anchorDigest":state["anchorDigest"],
                "refsDigest":digest(state["refs"]),"accountVersion":value["version"],"accountDigest":digest(value),
                "consumptionDigest":request["consumptionDigest"],"startupDigest":digest(record),
                "permit":final_permit,"runtimeId":final_task,"verifiedUnix":int(clock()),"measurement":measurement},replica)
        if request["action"]=="handoff-retention-install":
            require(ticket["issuedUnix"]<=clock()<ticket["expiresUnix"],
                    "account_retention_ticket_not_current")
            return sign({"schema":1,"kind":"account_retention_root_installed","tenant":tenant,"role":role,
                "ticketDigest":digest(request["ticket"]),"consumptionDigest":request["consumptionDigest"],
                "startupDigest":digest(record),"permit":final_permit,"runtimeId":final_task,
                "verifiedUnix":int(clock()),**root},replica)
        if request["action"]=="handoff-live-scan":
            require(ch["issuedUnix"]<=clock()<ch["expiresUnix"],"account_live_append_challenge_required")
            return sign({"schema":1,"kind":"replica_scan","tenant":tenant,"role":role,
                "cloud":roles[role]["cloud"],"challengeDigest":digest(ch),"refs":manifest,
                "verifiedUnix":int(clock()),"appendOnlyVerified":True,
                "consumptionDigest":request["consumptionDigest"],"startupDigest":digest(record),"permit":final_permit,"runtimeId":final_task},replica)
        return value



def read_checkpoint_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
                         config_public,witness_public,sync_image,*,clock=time.time,history_image=None,gated_plan=None):
    """Exact checkpoint read; optional promotion is an explicit LOCAL operation only."""
    require(history_image is None or (cfg["role"]=="history"
            and re.fullmatch(r"sha256:[0-9a-f]{64}",history_image)),
            "account_history_image_or_role_invalid")
    from sync_checkpoint import read_at_anchor, initial_identity, initial_runtime_credentials
    tenant,alias,role=cfg["tenant"],cfg["alias"],cfg["role"]
    close=request.get("action")=="handoff-close"
    admission=request.get("action")=="handoff-admission"
    runtime_config=request.get("action")=="handoff-runtime-config"
    startup=request.get("action")=="handoff-startup"
    require(startup==(gated_plan is not None),"account_startup_gated_plan_required")
    fields={"tenant","alias","action","generation","engineVersion"}
    if close or admission:
        fields.add("receiptDigest")
    if admission:
        fields.add("plan")
    if startup:
        fields.add("reservationDigest")
    require(set(request)==fields
            and (not (close or admission) or (isinstance(request["receiptDigest"],str) and re.fullmatch(r"[a-f0-9]{64}",request["receiptDigest"])))
            and request["tenant"]==tenant and request["alias"]==alias
            and request["action"] in ("checkpoint-read","handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup")
            and type(request["generation"]) is int and request["generation"]>1
            and isinstance(request["engineVersion"],str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",request["engineVersion"]),
            "invalid_checkpoint_read_request")
    with committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public,
                        clock=clock,gated_plan=gated_plan) as (roles,read_current,check):
        replica=existing_identity(key_root,tenant,".pem")
        age=existing_identity(key_root,tenant,".age")
        require(fingerprint(replica,True)==roles[role]["fingerprint"]
                and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
        account=read_current(age)
        anchor,snap=current(witness,witness_public,tenant,include_account_watermark=True,clock=clock)
        require(snap["generation"]==request["generation"] and account["generation"]<snap["generation"]
                and account["account"]["emailVerifiedUnix"] is not None
                and digest(account)==snap["accountWatermark"]["recordDigest"],
                "checkpoint_generation_conflict")
        root=Path(cfg["volumes"][role+"-data"]["mount"])
        repo=root/REPOSITORY[role]
        require(not git(repo,"ls-tree","-r",snap["refs"]["refs/heads/main"]),
                "account_sync_requires_empty_main")
        payload=read_at_anchor(repo,anchor,snap["refs"],tenant,request["engineVersion"],age)
        summary,config_xml=initial_identity(payload,request["engineVersion"])
        if role=="sync":
            require(set(cfg["volumes"])=={"sync-data","sync-live"} and isinstance(sync_image,str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}",sync_image),"checkpoint_requires_paired_enrollment")
            home=root/"syncthing"
            files=Path(cfg["volumes"]["sync-live"]["mount"])
            native=native_sync_candidate(sync_image,home,files,verify_only=True)
            require(all(summary[k]==native[k] for k in ("deviceId","folderId","identitySha256"))
                    and all(summary[k]==v for k,v in native["checkpoint"].items()),
                    "checkpoint_native_identity_changed")
        check()
        require(current(witness,witness_public,tenant,include_account_watermark=True,clock=clock)==(anchor,snap),
                "checkpoint_state_changed")
        if request["action"] in ("handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup"):
            from writer_fence import account_handoff_binding,account_handoff_receipt,account_admission_plan
            require(history_image is None,"account_handoff_read_only")
            if role=="history":
                require(root.stat().st_uid==UID,"account_history_not_promoted")
                check_history_root(root,bound_only=True)
                verify_database(root)
                scan(repo,snap["refs"],120)
                require(read_current(age)==account,"checkpoint_state_changed")
            state=witness.call({"action":"status","tenant":tenant})
            binding=account_handoff_binding(state,witness_public)
            require(binding["tenant"]==tenant and binding["alias"]==alias
                    and binding["generation"]==snap["generation"]
                    and binding["anchorDigest"]==digest(anchor)
                    and binding["refsDigest"]==digest(snap["refs"])
                    and binding["checkpointDigest"]==digest(summary)
                    and state.get("writerFence") is None and state["challenge"] is None
                    and state["repair"] is None,"account_handoff_checkpoint_mismatch")
            check()
            require(witness.call({"action":"status","tenant":tenant})==state,
                    "checkpoint_state_changed")
            if runtime_config:
                require(state.get("accountAdmission") is None
                        and state.get("accountHandoff") is not None,"account_runtime_config_not_current")
                account_handoff_receipt(state,witness_public)
                # Private pinned SSH stdout ONLY; the same credentials must
                # independently match on both hosts before Secret projection.
                return {"generation":snap["generation"],"anchorDigest":digest(anchor),
                        "recordDigest":digest(account),"checkpointDigest":digest(summary),
                        "credentials":initial_runtime_credentials(config_xml,account["technical"])}
            if startup:
                from account_workload import gated_identities
                from writer_fence import account_admission_reservation
                reservation=account_admission_reservation(state,witness_public)
                require(reservation["plan"]==gated_plan
                        and digest(state["accountAdmission"])==request["reservationDigest"],
                        "account_startup_reservation_mismatch")
                require(gated_plan["runtimeCredentialsDigest"]==digest(initial_runtime_credentials(config_xml,account["technical"])),
                        "account_runtime_credentials_mismatch")
                identities=gated_identities(kube,tenant,gated_plan)
                observed=check()
                require(observed["namespaceUid"]==gated_plan["namespaceUid"]
                        and {name:{k:value[k] for k in ("pvcUid","pvUid")}
                             for name,value in observed["bindings"].items() if name in cfg["volumes"]}
                        ==gated_plan["roles"][role]["claims"],"account_startup_binding_mismatch")
                # locked_role has independently validated the native LV UUID, tags and
                # exact mount ID under pinned FDs. Sample the mount devices from
                # those same paths (not from the Pod or coordinator).
                mounts={"data":observed["mountDevices"][role+"-data"]}
                if role=="sync":
                    mounts["files"]=observed["mountDevices"]["sync-live"]
                record={"schema":1,"tenant":tenant,"role":role,"identity":identities[role],
                        "epoch":1,"mounts":mounts,"refs":snap["refs"],"anchor":state["anchor"]}
                if role=="sync":
                    from sync_startup import configuration
                    check_sync_runtime_root(root,initially_empty=True)
                    record.update({k:summary[k] for k in ("deviceId","folderId","identitySha256")})
                    record["checkpoint"]={k:summary[k] for k in ("engineVersion","homeDigest","markerDigest","filesDigest")}
                else:
                    from history_startup import configuration
                configuration(record)
                from sync_startup_record import publish_initial
                from account_workload import TRUST_ROOT
                destination=Path(TRUST_ROOT)/tenant/role
                require(all(destination!=Path(v["mount"]) and destination not in Path(v["mount"]).parents
                            and Path(v["mount"]) not in destination.parents for v in cfg["volumes"].values()),
                        "startup_trust_on_tenant_volume")
                require(check()==observed,"account_startup_mount_changed")
                require(witness.call({"action":"status","tenant":tenant})==state
                        and gated_identities(kube,tenant,gated_plan)==identities,
                        "account_startup_state_changed")
                publish_initial(tenant,role,witness_public,record)
                require(check()==observed,"account_startup_mount_changed")
                require(witness.call({"action":"status","tenant":tenant})==state
                        and gated_identities(kube,tenant,gated_plan)==identities,
                        "account_startup_state_changed")
                return sign({"schema":1,"kind":"account_admission_role_startup",**binding,
                             "role":role,"reservationDigest":request["reservationDigest"],
                             "planDigest":reservation["planDigest"],
                             "allocationDigest":digest(state["accountEnrollment"]["allocations"][role]),
                             "startup":record,"checkpointSummary":summary,
                             "verifiedUnix":int(clock())},replica)
            require(state.get("accountAdmission") is None,"account_admission_already_reserved")
            extra={}
            if close or admission:
                require(state.get("accountHandoff") is not None and digest(state["accountHandoff"])==request["receiptDigest"],
                        "account_admission_receipt_conflict" if admission else "account_handoff_close_conflict")
                account_handoff_receipt(state,witness_public)
                extra={"kind":"account_handoff_role_closed","receiptDigest":request["receiptDigest"]}
            if admission:
                plan=account_admission_plan(state,request["plan"])
                require(plan["runtimeCredentialsDigest"]==digest(initial_runtime_credentials(config_xml,account["technical"])),
                        "account_runtime_credentials_mismatch")
                observed=check()
                expected={name:{k:value[k] for k in ("pvcUid","pvUid")}
                          for name,value in observed["bindings"].items() if name in cfg["volumes"]}
                require(observed["namespaceUid"]==plan["namespaceUid"]
                        and expected==plan["roles"][role]["claims"],
                        "account_admission_plan_binding_mismatch")
                require(witness.call({"action":"status","tenant":tenant})==state,
                        "checkpoint_state_changed")
                extra.update(kind="account_handoff_role_admission",planDigest=digest(plan))
            return sign({"schema":1,"kind":"account_handoff_role_ready",**binding,"role":role,**extra,
                         "allocationDigest":digest(state["accountEnrollment"]["allocations"][role]),
                         "nativeReady":True,"verifiedUnix":int(clock())},replica)
        result={"generation":snap["generation"],"refsDigest":digest(snap["refs"]),
                "recordDigest":digest(account),"checkpoint":summary,"activationAllowed":False}
        if history_image is not None:
            promote_history_candidate(history_image,root,repo,snap["refs"],
                                      account,age,read_current,check)
            require(current(witness,witness_public,tenant,include_account_watermark=True,clock=clock)==(anchor,snap),
                    "checkpoint_state_changed")
            result["state"]="account_history_metadata_promoted"
        return result


def initial_permit_plan(state,public,request):
    from writer_fence import first_account_writer_state
    fields={"tenant","alias","action","consumptionDigest"}
    if request.get("action")=="handoff-live-scan": fields.add("challenge")
    if request.get("action") in ("handoff-vault-read","handoff-vault-create"):
        fields.update({"expectedVersion","previousDigest"})
    if request.get("action")=="handoff-vault-create": fields.add("ciphertext")
    if request.get("action")=="handoff-retention-install": fields.add("ticket")
    if request.get("action")=="handoff-history-accounting":
        fields.update({"expectedVersion","previousDigest","expectedGeneration","expectedAnchorDigest"})
    require(set(request)==fields and request["action"] in ("handoff-permit","handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"),
            "invalid_account_initial_permit_request")
    if request["action"]=="handoff-live-scan":
        from writer_fence import live_append_challenge_matches
        ch=verify(request["challenge"],public)
        require(ch==state["challenge"] and live_append_challenge_matches(state,ch,request["consumptionDigest"]),
                "account_live_append_challenge_required")
    return first_account_writer_state(state,public,request["tenant"],request["alias"],
                                      request["consumptionDigest"])["plan"]


def publish_initial_permit(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
                           public,gated_plan,*,clock=time.time):
    """Strict first epoch permits, using the existing host key and publisher.

    Reconcile a lost issuance ACK from the signed witness lease. Never take
    the coordinator's word for a permit or start a writer here.
    """
    from account_workload import TRUST_ROOT,paired_workloads
    from writer_fence import account_admission_consumed
    from writer_guard import Guard
    from writer_permit_agent import renew,publish_permit
    tenant,role=cfg["tenant"],cfg["role"]
    def enrolled():
        status=witness.call({"action":"status","tenant":tenant})
        require(initial_permit_plan(status,public,request)==gated_plan,
                "account_initial_permit_not_current")
        return status
    initial=enrolled()
    released=request["action"]=="handoff-renew"
    receipt=account_admission_consumed(initial,public)
    ids=receipt["writers"]
    roles=bootstrap_trust(initial,{"tenant":tenant,"alias":cfg["alias"]})
    key=existing_identity(key_root,tenant,".pem")
    require(fingerprint(key,True)==roles[role]["fingerprint"],"bootstrap_local_identity_mismatch")
    with locked_role(kube,witness,storage,cfg,lvm,cri,machine_id,clock=clock,
                     prepare_volumes=True,enrolled=enrolled,bound_only=True,gated_plan=gated_plan,
                     writer_ids=ids if released else None) as (_,__,check):
        directory=Path(TRUST_ROOT)/tenant/role
        require(directory.resolve(strict=True)==directory
                and all(p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in (directory,*directory.parents)),
                "untrusted_startup_directory")
        record=decode(read(trusted_file(directory/"startup.json")))
        require(digest(record)==receipt["startupDigests"][role] and record["identity"]==ids[role]
                and public_der(trusted_file(directory/"witness.pub"))==public_der(public),
                "account_initial_startup_record_changed")
        require(set(p.name for p in directory.iterdir())<={"startup.json","witness.pub","permit.json"},
                "unexpected_initial_startup_files")
        observed=check()
        expected={"data":observed["mountDevices"][role+"-data"]}
        if role=="sync":
            expected["files"]=observed["mountDevices"]["sync-live"]
        def verify_runtime():
            actual,phases=paired_workloads(kube,tenant,gated_plan,released=released)
            require(record["mounts"]==expected and actual==ids,
                    "account_initial_startup_record_changed")
            running=account_runtime_view(cri,tenant,role,ids[role],phases[role]) if released else None
            if running is not None:
                verify_account_runtime(cri,running,ids[role],role,record["mounts"],directory)
                current=enrolled()
                if current.get("accountLiveAnchor") is not None:
                    require(verify(current["accountLiveAnchor"],public)["runtimeIds"][role]==running,
                            "account_live_runtime_changed")
            else:
                require(enrolled()["generation"]==receipt["generation"],"account_initial_startup_record_changed")
                # A non-running writer can only start from the original
                # anchored refs; strict in-container preflight checks the
                # rest of the stopped native state before starting services.
                repo=Path(cfg["volumes"][role+"-data"]["mount"])/REPOSITORY[role]
                if released:
                    # Even a stopped task may have changed its Git config
                    # during previous live execution. Never use root Git
                    # on any released role, including restart diagnosis.
                    with pinned_live_repository(Path(cfg["volumes"][role+"-data"]["mount"]),role) as fd:
                        lines=live_git_read(fd,"for-each-ref","--format=%(refname) %(objectname)").decode().splitlines()
                    require(len(lines)==len(record["refs"]) and
                            set(lines)=={name+" "+oid for name,oid in record["refs"].items()},
                            "account_initial_startup_record_changed")
                else:
                    require(refs(repo)==record["refs"],"account_initial_startup_record_changed")
            return running is not None
        verify_runtime()
        guard=Guard(tenant,role,ids[role],public,wall=clock)
        previous=enrolled()["writerFence"]["leases"].get(role)
        # Reuse a still-fresh signed lease if its response was lost. Never
        # extend a lease locally, including an exact retry.
        if previous is not None and previous["expiresUnix"]>clock()+20:
            envelope=previous["envelope"]
            guard.check(envelope)
            publish_permit(directory/"permit.json",envelope)
        else:
            renew(witness,tenant,role,ids[role],1,key,public,directory/"permit.json",
                  now=int(clock()),initial_account=True)
            envelope=decode(read(trusted_file(directory/"permit.json")))
            guard.check(envelope)
        confirmed=enrolled()["writerFence"]["leases"].get(role)
        require(confirmed and confirmed["envelope"]==envelope and check()==observed
                and paired_workloads(kube,tenant,gated_plan,released=released)[0]==ids,
                "account_initial_permit_publication_uncertain")
        running=verify_runtime()
        return sign({"schema":1,"kind":"account_initial_permit_published","tenant":tenant,"role":role,
                     "consumptionDigest":request["consumptionDigest"],"startupDigest":digest(record),
                     "permitDigest":digest(envelope),"expiresUnix":confirmed["expiresUnix"],
                     "verifiedUnix":int(clock()),**({"runtimeVerified":running} if released else {})},key)


def native_sync_candidate(image, home, files, *, verify_only=False):
    """One native receiver in an isolated container, with NO Git or host keys."""
    mode="ro" if verify_only else "rw"
    result = subprocess.run(["/usr/bin/podman","run","--rm","--pull=never",
        "--network=none","--read-only","--image-volume=ignore","--cap-drop=ALL",
        "--security-opt=no-new-privileges","--user=1000:1000","--workdir=/",
        "--env=HOME=/tmp","--tmpfs=/tmp:rw,nosuid,nodev,size=128m,mode=1777","--log-driver=none",
        "--timeout=180",
        "--mount","type=bind,src="+str(home)+",dst=/data/syncthing,"+mode,
        "--mount","type=bind,src="+str(files)+",dst=/data/files,"+mode,
        "--entrypoint","python3",image,"-B","/usr/local/bin/account_sync_prepare.py",
        *(["--verify"] if verify_only else [])],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=210,check=False,
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LC_ALL":"C"})
    if result.returncode:
        if result.returncode in (125,126,127):
            raise RecoveryError("account_sync_podman_exit_"+str(result.returncode))
        try:
            blocked=decode(result.stdout)
        except RecoveryError:
            blocked=None
        if (isinstance(blocked,dict) and set(blocked)=={"state","reason","activationAllowed"}
                and blocked["state"]=="blocked" and blocked["activationAllowed"] is False
                and blocked["reason"] in {"account_sync_native_generate","account_sync_native_config",
                    "account_sync_native_scan","account_sync_native_shutdown","account_sync_native_checkpoint"}):
            raise RecoveryError(blocked["reason"])
        raise RecoveryError("account_sync_native_preparation_failed")
    value=decode(result.stdout)
    require(isinstance(value,dict) and set(value)=={"state","deviceId","folderId",
            "identitySha256","checkpoint","activationAllowed"}
            and value["state"]==("account_sync_native_verified" if verify_only else "account_sync_native_stopped")
            and value["activationAllowed"] is False and value["folderId"]==SYNC_FOLDER
            and isinstance(value["deviceId"],str) and DEVICE_ID.fullmatch(value["deviceId"]),
            "account_sync_native_preparation_failed")
    return value


def prepare_sync_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,
                      config_public,witness_public,image):
    """Create the initial native Sync state on the two enrolled final PVCs.

    Do not stage a Git ref, commit an anchor, publish a route or enroll a
    writer here. A failed/partial initialization must never regenerate a
    native identity. The next handoff must independently seal the state.
    """
    tenant,role=cfg["tenant"],cfg["role"]
    require(role=="sync" and re.fullmatch(r"sha256:[0-9a-f]{64}",image),
            "account_sync_image_or_role_invalid")
    require(set(cfg["volumes"])=={"sync-data","sync-live"},
            "account_sync_pair_required")
    with committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public) as (roles,read_current,check):
        replica=existing_identity(key_root,tenant,".pem")
        age=existing_identity(key_root,tenant,".age")
        require(fingerprint(replica,True)==roles[role]["fingerprint"]
                and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
        record=read_current(age)
        require(record["account"]["emailVerifiedUnix"] is not None,"account_sync_email_unverified")
        data=Path(cfg["volumes"]["sync-data"]["mount"])
        files=Path(cfg["volumes"]["sync-live"]["mount"])
        repo=data/REPOSITORY[role]
        home=data/"syncthing"
        manifest=refs(repo)
        require(not git(repo,"ls-tree","-r",manifest["refs/heads/main"]),
                "account_sync_requires_empty_main")
        runtime=data/".gtmd-runtime"
        require(not home.exists() and not home.is_symlink() and files.stat().st_uid==0
                and not runtime.exists() and not runtime.is_symlink(),"account_sync_stage_exists")
        for root in (data,files):
            free=os.statvfs(root)
            require(free.f_bavail*free.f_frsize>=32*1024*1024,
                    "account_sync_insufficient_space")
        check()
        # The guard holds the exact mounted LV FDs and has verified absence
        # of workloads. Remove only the empty ext4-created directory; never
        # erase an unexpected file or change the underlying mountpoint.
        lost=files/"lost+found"
        if lost.exists():
            empty_children(lost,set())
            lost.rmdir()
        empty_children(files,set())
        home.mkdir(mode=0o700)
        os.chown(home,UID,UID)
        os.chmod(files,0o700)
        os.chown(files,UID,UID)
        check()
        result=native_sync_candidate(image,home,files)
        check()
        local_tree(data,home)
        empty_children(files,{".stfolder"})
        local_tree(files,files/".stfolder")
        values=identity_bytes(home)
        require({n:hashlib.sha256(v).hexdigest() for n,v in values.items()}==result["identitySha256"],
                "account_sync_identity_changed")
        try:
            validate_config(values["config.xml"],result)
        except (ET.ParseError,UnicodeError):
            raise RecoveryError("account_sync_invalid_native_config") from None
        verify_state(home,files,result["checkpoint"],120)
        require(verify_worktree(repo,files,manifest["refs/heads/main"],120,sync_marker=True)["files"]==0,
                "account_sync_requires_empty_main")
        # No worker owns the entire data root. Only this empty sibling of
        # Git and the native home is writable for the existing runtime
        # status, local quota cache and transient alternate-index files.
        runtime.mkdir(mode=0o700)
        os.chown(runtime,UID,UID)
        check_sync_runtime_root(data,initially_empty=True)
        for root in (data,files):
            command(["sync","-f",str(root)], operation="account_sync_fsync")
        check()
        require(read_current(age)==record and refs(repo)==manifest,"account_sync_snapshot_changed")
        return {**result,"state":"account_sync_candidate_prepared","version":record["version"],
                "recordDigest":digest(record),"refsDigest":digest(manifest)}


def native_history_candidate(image,source,stage,payload,*,refresh=False):
    """Run the same one-shot native preparation; expose only bounded reason codes."""
    result=subprocess.run(["/usr/bin/podman","run","--rm","--pull=never",
        "--network=none","--read-only","--image-volume=ignore","--cap-drop=ALL",
        "--security-opt=no-new-privileges","--user=1000:1000","--workdir=/",
        "--env=HOME=/tmp","--tmpfs=/tmp:rw,nosuid,nodev,size=128m,mode=1777","--log-driver=none",
        "--timeout=240","--interactive",
        # Podman 5.7 rejects uid/gid tmpfs options. Only UID 1000 runs in
        # this isolated container; app.ini is created with mode 0600.
        *(["--tmpfs=/etc/gitea:rw,nosuid,nodev,noexec,size=8m,mode=1777,notmpcopyup"] if refresh else []),
        "--mount","type=bind,src="+str(source)+",dst=/source.git,ro",
        "--mount","type=bind,src="+str(stage)+",dst="+("/var/lib/gitea" if refresh else "/stage")+",rw",
        "--entrypoint","python3",image,"-B","/usr/local/bin/history_metadata_rebuild.py",
        "--refresh-account-candidate" if refresh else "--prepare-account-candidate"],input=canonical(payload),stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=270,check=False,
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root","LC_ALL":"C"})
    if result.returncode:
        # Podman reserves 125/126/127 for runtime/exec failure. Never relay
        # arbitrary stderr or stdout from the image, even on failure.
        if result.returncode in (125,126,127):
            raise RecoveryError("account_history_podman_exit_"+str(result.returncode))
        try:
            blocked=decode(result.stdout)
        except RecoveryError:
            blocked=None
        if (isinstance(blocked,dict) and set(blocked)=={"state","reason","activationAllowed"}
                and blocked["state"]=="blocked" and blocked["activationAllowed"] is False
                and isinstance(blocked["reason"],str)
                and re.fullmatch(r"account_history_native_l[1-9][0-9]{0,4}_(?:validation|git|process|timeout|io(?:_(?:eperm|eacces|enoent|erofs|eio|enospc|einval|esrch))?|other)",blocked["reason"])):
            raise RecoveryError(blocked["reason"])
        raise RecoveryError("account_history_native_preparation_failed")
    require(decode(result.stdout)=={
        "state":"history_metadata_refreshed_runtime" if refresh else "history_metadata_rebuilt_isolated",
        "refs":len(payload["manifest"]),"activationAllowed":False},
        "account_history_native_preparation_failed")


def promote_history_candidate(image,root,source,manifest,record,age,read_current,check):
    """Install only native metadata and hooks; never replace the enrolled Git."""
    stage=root/".gtmd-history-bootstrap"
    candidate=stage/"history"
    if root.stat().st_uid==UID:
        # Completion is read back, not a second promotion or authorization.
        check_history_root(root,bound_only=True)
        verify_database(root)
        scan(source,manifest,120)
        require(read_current(age)==record,"account_history_snapshot_changed")
        check()
        return
    require(root.stat().st_uid==0,"account_history_root_owner_invalid")
    empty_children(root,{"git","lost+found",".gtmd-history-bootstrap"})
    local_tree(root,stage)
    verify_database(candidate)
    require(not (source/"hooks").exists() and not (source/"hooks").is_symlink(),
            "account_history_promotion_target_exists")
    def identity(p):
        s=p.stat()
        return [s.st_dev,s.st_ino]
    payload={"manifest":manifest,"passwords":record["technical"]["historyPasswords"],
             "sourceIdentity":identity(source),"stageIdentity":identity(candidate)}
    check()
    native_history_candidate(image,source,candidate,payload,refresh=True)
    check()
    require(identity(source)==payload["sourceIdentity"] and identity(candidate)==payload["stageIdentity"],
            "account_history_mount_changed")
    local_tree(root,stage)
    verify_database(candidate)
    verify_runtime_hooks(candidate/REPOSITORY["history"])
    require(refs(source)==manifest and read_current(age)==record,
            "account_history_snapshot_changed")
    check()
    # Do not import disposable configuration, secret keys, log, Git
    # config, object store or loopback URL. Keep the original Git inode.
    # An interrupted install before the last owner change fails closed.
    for name in ("data","custom"):
        path=root/name
        path.mkdir(mode=0o700)
        os.chown(path,UID,UID)
    (candidate/"data"/"gitea.db").rename(root/"data"/"gitea.db")
    (candidate/REPOSITORY["history"]/"hooks").rename(source/"hooks")
    check_repository(root,source)
    verify_database(root)
    verify_runtime_hooks(source)
    scan(source,manifest,120)
    require(identity(source)==payload["sourceIdentity"] and read_current(age)==record,
            "account_history_snapshot_changed")
    check()
    command(["sync","-f",str(root)],operation="account_history_fsync")
    # Only the verified disposable stage is removed; all authoritative
    # Git objects and refs stay in place. No third permanent Git copy.
    shutil.rmtree(stage)
    check()
    os.chown(root,UID,UID)
    os.chmod(root,0o750)
    command(["sync","-f",str(root)],operation="account_history_fsync")
    check_history_root(root,bound_only=True)
    check()


def prepare_history_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,
                         config_public,witness_public,image):
    """Prepare native Gitea on the allocated History PVC, without promotion."""
    tenant,role=cfg["tenant"],cfg["role"]
    require(role=="history" and re.fullmatch(r"sha256:[0-9a-f]{64}",image),
            "account_history_image_or_role_invalid")
    with committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public) as (roles,read_current,check):
        replica=existing_identity(key_root,tenant,".pem")
        age=existing_identity(key_root,tenant,".age")
        require(fingerprint(replica,True)==roles[role]["fingerprint"]
                and age_recipient(age)==roles[role]["ageRecipient"],"bootstrap_local_identity_mismatch")
        record=read_current(age)
        require(record["account"]["emailVerifiedUnix"] is not None,"account_history_email_unverified")
        root=Path(cfg["volumes"]["history-data"]["mount"])
        source=root/REPOSITORY[role]
        manifest=refs(source)
        require(not git(source,"ls-tree","-r",manifest["refs/heads/main"]),
                "account_history_requires_empty_main")
        # A temporary small bootstrap copy, never a third live data replica.
        require(sum(p.stat().st_size for p in source.rglob("*") if p.is_file())<=4*1024*1024,
                "account_history_bootstrap_too_large")
        free=os.statvfs(root)
        require(free.f_bavail*free.f_frsize>=32*1024*1024,"account_history_insufficient_space")
        stage=root/".gtmd-history-bootstrap"
        require(not stage.exists() and not stage.is_symlink(),"account_history_stage_exists")
        empty_children(root,{"git","lost+found"})
        require(root.stat().st_uid==0,"account_history_root_owner_invalid")
        check()
        stage.mkdir(mode=0o700)
        os.chown(stage,UID,UID)
        def identity(p):
            s=p.stat()
            return [s.st_dev,s.st_ino]
        payload={"manifest":manifest,"passwords":record["technical"]["historyPasswords"],
                 "sourceIdentity":identity(source),"stageIdentity":identity(stage)}
        native_history_candidate(image,source,stage,payload)
        check()
        require(identity(source)==payload["sourceIdentity"] and identity(stage)==payload["stageIdentity"],
                "account_history_mount_changed")
        local_tree(root,stage)
        candidate=stage/"history"
        scan(candidate/REPOSITORY[role],manifest,120)
        verify_database(candidate)
        require(read_current(age)==record and refs(source)==manifest,"account_history_snapshot_changed")
        return {"state":"account_history_candidate_prepared","version":record["version"],
                "recordDigest":digest(record),"refsDigest":digest(manifest),"activationAllowed":False}


def role_identity_operation(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,
                            config_public,witness_public,bundle,*,recipients=(),recovery_identity=None,
                            clock=time.time,prepare_volumes=True):
    """Local root-only export or missing-key restore on the SAME enrolled host.

    No remote SSH action, new role, trust change, writer permit or plaintext
    bundle on disk. Two independent recovery recipients, neither a replica
    identity. The two local keys are checked against the live committed
    enrollment and actual signed Git before any restore. Never overwrite.
    Caller holds the existing host lock.
    """
    require(os.geteuid()==0,"trusted_host_root_required")
    tenant,alias,role=cfg["tenant"],cfg["alias"],cfg["role"]
    root=trusted_key_root(key_root)
    path=Path(bundle)
    require(path.is_absolute() and path.parent==trusted_key_root(path.parent)
            and path.parent!=root and root not in path.parents,
            "account_identity_backup_path_invalid")
    mounts=[Path(v["mount"]) for v in cfg["volumes"].values()]
    require(all(path!=m and m not in path.parents for m in mounts),
            "account_trust_file_on_tenant_volume")
    restoring=recovery_identity is not None
    if restoring:
        require(not recipients,"account_identity_backup_mode_invalid")
        path=host_file(path,private=True)
        recovery_identity=host_file(recovery_identity,private=True)
        require(all(recovery_identity!=m and m not in recovery_identity.parents for m in mounts),
                "account_trust_file_on_tenant_volume")
    else:
        require(not path.exists() and not path.is_symlink(),"account_identity_backup_exists")
    with committed_role(kube,witness,storage,cfg,lvm,cri,machine_id,config_public,witness_public,
                        clock=clock,prepare_volumes=prepare_volumes) as (roles,read_current,check):
        entry=roles[role]
        expected={"schema":1,"kind":"account_role_identities","tenant":tenant,"alias":alias,
                  "role":role,"fingerprint":entry["fingerprint"],"ageRecipient":entry["ageRecipient"]}
        replica_ages={v["ageRecipient"] for v in roles.values()}
        validators={".pem":lambda p:fingerprint(p,True)==entry["fingerprint"],
                    ".age":lambda p:age_recipient(p)==entry["ageRecipient"]}
        def verify_key(p,suffix):
            require(validators[suffix](p),"account_identity_backup_key_mismatch")
        if not restoring:
            require(len(recipients)==2 and len(set(recipients))==2
                    and all(valid_age_recipient(x) and x not in replica_ages for x in recipients),
                    "account_identity_backup_recipients_invalid")
            keys={}
            for suffix in validators:
                p=existing_identity(root,tenant,suffix)
                verify_key(p,suffix)
                keys[suffix]=base64.b64encode(read(p,4096)).decode()
            read_current(existing_identity(root,tenant,".age"))
            cipher=encrypt(canonical({**expected,"keys":keys}),recipients)
            require(len(cipher)<=65536,"account_identity_backup_too_large")
            with tempfile.NamedTemporaryFile(dir=path.parent,prefix=".role-backup-",delete=False) as out:
                candidate=Path(out.name)
                try:
                    out.write(cipher)
                    out.flush()
                    os.fsync(out.fileno())
                    check()
                    os.link(candidate,path,follow_symlinks=False)
                    candidate.unlink()
                    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                finally:
                    candidate.unlink(missing_ok=True)
            return "account_role_identities_exported"
        require(age_recipient(recovery_identity) not in replica_ages,
                "account_identity_backup_recipients_invalid")
        raw=command(["age","-d","-i",str(recovery_identity)],data=read(path,65536))
        data=decode(raw)
        require(isinstance(data,dict) and set(data)==set(expected)|{"keys"}
                and all(data[k]==v for k,v in expected.items())
                and isinstance(data["keys"],dict) and set(data["keys"])==set(validators),
                "account_identity_backup_binding_mismatch")
        # Validate both candidates and any existing identity BEFORE publishing
        # either missing key. Only the role's own root-owned key directory is
        # used; a crash between publications leaves a safe, exact partial retry.
        with tempfile.TemporaryDirectory(dir=root,prefix=".restore-role-") as directory:
            staged={}
            missing=[]
            for suffix in validators:
                candidate=Path(directory)/("identity"+suffix)
                value=base64.b64decode(data["keys"][suffix],validate=True)
                require(0<len(value)<=4096,"account_identity_backup_key_invalid")
                fd=os.open(candidate,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as out:
                    out.write(value)
                    out.flush()
                    os.fsync(out.fileno())
                verify_key(candidate,suffix)
                staged[suffix]=candidate
                target=root/(tenant+suffix)
                if target.exists() or target.is_symlink():
                    verify_key(existing_identity(root,tenant,suffix),suffix)
                else:
                    missing.append(suffix)
            read_current(staged[".age"])
            for suffix in missing:
                check()
                os.link(staged[suffix],root/(tenant+suffix),follow_symlinks=False)
                staged[suffix].unlink()
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            for suffix in validators:
                verify_key(existing_identity(root,tenant,suffix),suffix)
            read_current(existing_identity(root,tenant,".age"))
        return "account_role_identities_restored"

def host_paths_outside_volumes(cfg,paths,key_root):
    for v in cfg["volumes"].values():
        mount=Path(v["mount"])
        require(all(mount!=Path(path) and mount not in Path(path).parents for path in paths),
                "account_trust_file_on_tenant_volume")
        if key_root is not None:
            require(key_root!=mount and key_root not in mount.parents and mount not in key_root.parents,
                    "account_trust_file_on_tenant_volume")


def restore_committed_mounts(kube,witness,storage,pool,lvm,cri,machine_id,key_root,
                             transport_cfg,paths=(),*,clock=time.time):
    """One local boot pass over pinned primary PV slots, never an allocator.

    An unbound, uncommitted, live-writer or transitional tenant is not a
    candidate. For each committed pre-writer role use the SAME guarded
    existing-only LV/remount and actual signed Git read as an SSH request.
    Never mount from fstab, create an LV, or authorize a writer here.
    Caller holds the host lock; no additional durable state or daemon.
    """
    pool_node(pool,storage,machine_id)
    key_root=trusted_key_root(key_root)
    role=pool["role"]
    candidates={}
    for pv in kube.list("/api/v1/persistentvolumes"):
        meta=pv.get("metadata",{})
        uid=meta.get("uid")
        if uid not in pool["slots"]:
            continue
        slot=pool["slots"][uid]
        require(isinstance(slot,dict) and set(slot)=={"pvName","mount","vgName","vgUuid"}
                and meta.get("name")==slot["pvName"] and not meta.get("deletionTimestamp"),
                "account_boot_pool_slot_mismatch")
        claim=pv.get("spec",{}).get("claimRef") or {}
        if pv.get("status",{}).get("phase")!="Bound" or claim.get("name")!=role+"-data":
            continue
        tenant=claim.get("namespace")
        require(isinstance(tenant,str) and TENANT.fullmatch(tenant)
                and isinstance(claim.get("uid"),str) and tenant not in candidates,
                "account_boot_claim_mismatch")
        candidates[tenant]=(uid,claim["uid"])
    verified=skipped=0
    for tenant,binding in sorted(candidates.items()):
        state=witness.call({"action":"status","tenant":tenant},missing_ok=True)
        if state is None:
            skipped+=1
            continue
        require(isinstance(state,dict) and state.get("tenant")==tenant,
                "account_boot_status_mismatch")
        # No boot-time permission for pending bootstrap, live accounts,
        # repair, handoff, or an in-flight candidate/anchor.
        if (state.get("activationAllowed") is not False or state.get("writerFence") is not None
                or state.get("accountBootstrapAlias") is None
                or state.get("accountWatermark") is None or state.get("challenge") is not None
                or state.get("repair") is not None or state.get("providerHandoff") is not None):
            skipped+=1
            continue
        request={"tenant":tenant,"alias":state["accountBootstrapAlias"],"action":"read"}
        cfg=pool_config(kube,witness,storage,pool,request,machine_id,clock=clock)
        primary=cfg["volumes"][role+"-data"]
        require((primary["pvUid"],primary["pvcUid"])==binding,"account_boot_claim_changed")
        host_paths_outside_volumes(cfg,paths,key_root)
        transport=bootstrap_transport(transport_cfg,role,cfg["volumes"])
        read_role(kube,witness,storage,cfg,lvm,cri,machine_id,key_root,request,
                  transport["configPublic"],transport["witnessPublic"],clock=clock)
        verified+=1
    return {"state":"account_boot_mounts_checked","verified":verified,"skipped":skipped,
            "activationAllowed":False}


def host_file(value, *, private=False):
    p=trusted_file(value)
    require(p.is_absolute() and p==p.resolve(strict=True)
            and all(parent.stat().st_uid==0 and not parent.stat().st_mode&0o022
                    for parent in p.parents), "untrusted_account_host_directory")
    require(not private or not p.stat().st_mode&0o077,"insecure_host_credential")
    return p


def bootstrap_transport(value,role,volumes):
    common={"witnessPublic","configPublic","tlsCert","tlsKey","tlsCa"}
    source={"configSigning","routingKey","bind","targetFingerprint"}
    expected=common|(source if role=="sync" else set())
    require(isinstance(value,dict) and (set(value)==expected or
            (role=="sync" and set(value)==expected|{"syncImage"}
             and isinstance(value["syncImage"],str) and re.fullmatch(r"sha256:[0-9a-f]{64}",value["syncImage"]))),
            "invalid_account_bootstrap_inventory")
    for field in common|({"configSigning","routingKey"} if role=="sync" else set()):
        p=host_file(value[field],private=field in ("tlsKey","configSigning","routingKey"))
        require(all(p!=Path(v["mount"]) and Path(v["mount"]) not in p.parents
                    for v in volumes.values()),"account_trust_file_on_tenant_volume")
    return value


def serve_bootstrap(repo, proof, check, cfg, witness, request, transport):
    # This is the existing upload-pack only server, on the exclusively locked
    # final RW mount (no other writers/admission), not a new resident service.
    # Check the host and witness again for each request and before its final ACK.
    if request["action"] in ("update-source","checkpoint-source"):
        # update_source already verified the exact candidate under this same lock.
        check()
        path,expected=repo,proof["payload"]["refs"]
    else:
        path,expected=verify_bootstrap_source(repo,witness,transport["witnessPublic"],
            request["challenge"],cfg["tenant"],proof,readonly=False)
    url=urlsplit(cfg["sourceUrl"])
    ch=verify(request["challenge"],transport["witnessPublic"])
    tls=tls_context(transport["tlsCert"],transport["tlsKey"],transport["tlsCa"])
    with make_source((transport["bind"],url.port or 443),tls,path,expected,
                     {transport["targetFingerprint"]},120,repo_path=url.path,guard=check) as server:
        server.daemon_threads=False
        thread=threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            print(json.dumps(proof,separators=(",",":")),flush=True)
            remaining=min(180,ch["expiresUnix"]-time.time())
            require(remaining>0 and select.select([sys.stdin.fileno()],[],[],remaining)[0]
                    and os.read(sys.stdin.fileno(),1)==b"", "account_source_session_not_closed")
        finally:
            server.shutdown()
            thread.join()
    check()


# Only static source module names, a bounded source line and a fixed errno
# category may leave the role host. Never expose the exception's text,
# filenames, command, URL, credentials or account payload.
IO_MODULES = frozenset((
    "account_host", "account_volume", "account_allocator", "local_lvm_fence", "startup_mounts", "stage_mount_guard",
    "lvm_mount_binding", "host_runtime_fence", "kube_client", "witness_client", "recovery_crypto", "recovery_source",
    "anchored_git", "tenant_config", "git_integrity", "controller", "recovery_binding", "recovery_witness",
    "sync_startup_record","writer_permit_agent",
))
IO_KINDS = frozenset((
    "eacces", "enoent", "eperm", "eio", "ebusy", "eagain", "etimedout",
    "econnrefused", "econnreset", "enospc", "erofs", "einval", "epipe", "enodev",
    "estale", "emfile", "enomem", "tls", "timeout", "unknown",
))


def host_io_reason(exc):
    location = None
    tb = exc.__traceback__
    while tb is not None:
        module = Path(tb.tb_frame.f_code.co_filename).stem
        if module in IO_MODULES and 0 < tb.tb_lineno <= 99999:
            location = (module, tb.tb_lineno)
        tb = tb.tb_next
    if location is None:
        return "account_host_io_failed"
    cause = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(cause, ssl.SSLError):
        kind = "tls"
    elif isinstance(cause, TimeoutError):
        kind = "timeout"
    elif isinstance(cause, OSError):
        kind = errno.errorcode.get(cause.errno, "unknown").lower()
        if kind not in IO_KINDS:
            kind = "unknown"
    else:
        kind = "unknown"
    module, line = location
    return f"account_host_io_failed_{module}_l{line}_{kind}"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","authority-key","cri-socket",
                  "kube-endpoint","kube-ca","kube-token","witness-endpoint","witness-ca",
                  "witness-cert","witness-key"):
        p.add_argument("--"+field, required=True)
    host = p.add_mutually_exclusive_group(required=True)
    host.add_argument("--host-inventory")
    host.add_argument("--pool-inventory")
    public = p.add_mutually_exclusive_group(required=True)
    public.add_argument("--replica-public")
    public.add_argument("--replica-key-root")
    p.add_argument("--age-recipient", help="Public recipient for explicit development fixture only")
    p.add_argument("--bootstrap-inventory", help="Root-owned role-local bootstrap transport and trust files")
    identity_operation=p.add_mutually_exclusive_group()
    identity_operation.add_argument("--backup-role-identities")
    identity_operation.add_argument("--restore-role-identities")
    identity_operation.add_argument("--restore-committed-mounts",action="store_true")
    identity_operation.add_argument("--prepare-history-image",help="Local root-only preparation using an already installed immutable Podman image ID")
    identity_operation.add_argument("--prepare-sync-image",help="Local root-only paired Sync preparation using an installed immutable image ID")
    identity_operation.add_argument("--promote-history-image",help="Local root-only checkpoint-bound promotion using an installed immutable image ID")
    p.add_argument("--backup-recipient",action="append",default=[])
    p.add_argument("--recovery-identity")
    p.add_argument("--prepare-development-volumes", action="store_true")
    p.add_argument("--apply-development-enrollment", action="store_true", required=True)
    a = p.parse_args()
    try:
        require(os.geteuid() == 0, "trusted_host_root_required")
        request = None
        identity_operation=a.backup_role_identities or a.restore_role_identities
        require((identity_operation is not None and a.pool_inventory and a.bootstrap_inventory
                 and ((a.backup_role_identities and len(a.backup_recipient)==2 and not a.recovery_identity)
                      or (a.restore_role_identities and a.recovery_identity and not a.backup_recipient)))
                or (identity_operation is None and not a.backup_recipient and not a.recovery_identity),
                "account_identity_backup_mode_invalid")
        require(not (a.restore_committed_mounts or a.prepare_history_image or a.prepare_sync_image or a.promote_history_image) or (a.pool_inventory and a.bootstrap_inventory),
                "account_boot_requires_pool")
        if a.pool_inventory:
            require(not os.environ.get("SSH_ORIGINAL_COMMAND"),"account_ssh_command_not_allowed")
            require(a.replica_key_root is not None and a.prepare_development_volumes and a.age_recipient is None,
                    "account_pool_requires_local_key_root_and_preparation")
            if not a.restore_committed_mounts:
                raw=sys.stdin.buffer.readline(MAX+1)
                require(len(raw)<=MAX,"invalid_account_host_request")
                request = decode(raw)
                require(isinstance(request,dict)
                        and (set(request)=={"tenant","alias"} or (a.bootstrap_inventory and
                             request.get("action") in ("bootstrap-source","bootstrap-target","read","update-source","update-target","checkpoint-source","checkpoint-target","checkpoint-read","handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup","handoff-permit","handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting")))
                        and isinstance(request["tenant"],str) and TENANT.fullmatch(request["tenant"]),
                        "invalid_account_host_request")
                check_alias(request["alias"])
                if a.promote_history_image:
                    require(request.get("action")=="checkpoint-read",
                            "account_history_promotion_requires_checkpoint")
                if identity_operation or a.prepare_history_image or a.prepare_sync_image:
                    require(set(request)=={"tenant","alias"},"invalid_account_identity_backup_request")
                    # Only a local operator can select these CLI flags. The SSH
                    # installer fixes argv and cannot invoke identity export/restore.
                    request={**request,"action":"read"}
            key_root=trusted_key_root(a.replica_key_root)
        else:
            require(a.replica_public is not None and valid_age_recipient(a.age_recipient),
                    "account_host_public_file_required")
        paths = (a.inventory,a.pool_inventory or a.host_inventory,a.authority_key,a.kube_ca,
                 a.kube_token,a.witness_ca,a.witness_cert,a.witness_key)
        if a.replica_public:
            paths+=(a.replica_public,)
        if a.bootstrap_inventory:
            require(a.pool_inventory is not None,"account_bootstrap_requires_pool")
            paths+=(a.bootstrap_inventory,)
        for path in paths:
            p = trusted_file(path)
            require(p.is_absolute() and p == p.resolve(strict=True)
                    and all(parent.stat().st_uid == 0 and not parent.stat().st_mode&0o022
                            for parent in p.parents), "untrusted_account_host_directory")
        for path in (a.authority_key,a.kube_token,a.witness_key):
            require(not Path(path).stat().st_mode & 0o077, "insecure_host_credential")
        with host_lock():
            kube=Kube(a.kube_endpoint,a.kube_ca,a.kube_token)
            witness=Client(a.witness_endpoint,a.witness_ca,a.witness_cert,a.witness_key)
            storage=inventory(decode(read(a.inventory)))
            machine=Path("/etc/machine-id").read_text().strip()
            cri=Cri(a.cri_socket)
            if a.restore_committed_mounts:
                result=restore_committed_mounts(kube,witness,storage,decode(read(a.pool_inventory)),
                    Lvm(),cri,machine,key_root,decode(read(a.bootstrap_inventory)),paths)
                print(json.dumps(result,separators=(",",":")))
                return 0
            gated_plan=None
            if request and request.get("action") in ("handoff-startup","handoff-permit","handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"):
                # Authenticate the reservation before any exception to the
                # empty API namespace guard. The host still requires empty CRI.
                from writer_fence import account_admission_reservation
                public=host_file(decode(read(a.bootstrap_inventory))["witnessPublic"])
                state=witness.call({"action":"status","tenant":request["tenant"]})
                if request["action"]=="handoff-startup":
                    reserved=account_admission_reservation(state,public)
                    require(reserved["alias"]==request["alias"]
                            and digest(state["accountAdmission"])==request.get("reservationDigest"),
                            "account_startup_reservation_mismatch")
                    gated_plan=reserved["plan"]
                else:
                    gated_plan=initial_permit_plan(state,public,request)
            cfg=pool_config(kube,witness,storage,decode(read(a.pool_inventory)),request,machine,
                            gated_plan=gated_plan,released=request.get("action") in ("handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting")) if request else decode(read(a.host_inventory))
            host_paths_outside_volumes(cfg,paths,key_root if request else None)
            if request:
                if request.get("action") not in ("handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"):
                    runtime_empty(cri,cfg["tenant"])
                reservation_guard(witness,cfg["tenant"],cfg["alias"],time.time(),
                                  bound_only=request.get("action") in ("read","update-source","update-target","checkpoint-source","checkpoint-target","checkpoint-read","handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup","handoff-permit","handoff-renew","read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"))
                if "action" in request:
                    transport=bootstrap_transport(decode(read(a.bootstrap_inventory)),cfg["role"],cfg["volumes"])
                    if a.prepare_history_image or a.prepare_sync_image:
                        prepare,image=(prepare_history_role,a.prepare_history_image) if a.prepare_history_image else (prepare_sync_role,a.prepare_sync_image)
                        result=prepare(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,
                            transport["configPublic"],transport["witnessPublic"],image)
                        print(json.dumps(result,separators=(",",":")))
                        return 0
                    if identity_operation:
                        result=role_identity_operation(kube,witness,storage,cfg,Lvm(),cri,machine,
                            key_root,transport["configPublic"],transport["witnessPublic"],
                            identity_operation,recipients=a.backup_recipient,
                            recovery_identity=a.recovery_identity)
                        print(json.dumps({"state":result,"activationAllowed":False}))
                        return 0
                    if request["action"] in ("read-live","handoff-live-scan","handoff-vault-read","handoff-vault-create","handoff-retention-install","handoff-history-accounting"):
                        record=read_live_role(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,request,
                            transport["configPublic"],transport["witnessPublic"],gated_plan)
                        print(json.dumps(record,separators=(",",":")),flush=True)
                        return 0
                    if request["action"] in ("handoff-permit","handoff-renew"):
                        result=publish_initial_permit(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,
                            request,transport["witnessPublic"],gated_plan)
                        print(json.dumps(result,separators=(",",":")),flush=True)
                        return 0
                    if request["action"] in ("checkpoint-read","handoff-ready","handoff-close","handoff-admission","handoff-runtime-config","handoff-startup"):
                        result=read_checkpoint_role(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,request,
                            transport["configPublic"],transport["witnessPublic"],transport.get("syncImage"),
                            history_image=a.promote_history_image,gated_plan=gated_plan)
                        print(json.dumps(result,separators=(",",":")),flush=True)
                        return 0
                    if request["action"]=="read":
                        record=read_role(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,request,
                                         transport["configPublic"],transport["witnessPublic"])
                        # Private pinned SSH stdout only; never log this snapshot.
                        print(json.dumps(record,separators=(",",":")),flush=True)
                        return 0
                    if cfg["role"]=="history":
                        for name in ("GIT_SSL_CAPATH","GIT_ASKPASS"):
                            os.environ.pop(name,None)
                        os.environ.update(GIT_SSL_CAINFO=transport["tlsCa"],GIT_SSL_CERT=transport["tlsCert"],
                                          GIT_SSL_KEY=transport["tlsKey"])
                    with bootstrap_role(kube,witness,storage,cfg,Lvm(),cri,machine,key_root,request,
                            transport["configPublic"],transport["witnessPublic"],
                            config_signing=transport.get("configSigning"),sync_image=transport.get("syncImage"),
                            routing_key=read(transport["routingKey"]) if cfg["role"]=="sync" else None) as (proof,repo,check):
                        if cfg["role"]=="sync":
                            serve_bootstrap(repo,proof,check,cfg,witness,request,transport)
                    if cfg["role"]=="history":
                        print(json.dumps(proof,separators=(",",":")),flush=True)
                    return 0
                replica_public=local_replica_public(key_root,cfg["tenant"])
                age_public=local_age_recipient(key_root,cfg["tenant"])
            else:
                replica_public=a.replica_public
                age_public=a.age_recipient
            proof = enroll_role(kube,witness,storage,cfg,Lvm(),cri,machine,
                a.authority_key,replica_public,age_public=age_public,
                prepare_volumes=a.prepare_development_volumes)
        print(json.dumps(proof, separators=(",",":")))
    except (RecoveryError,IntegrityError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError,
            RuntimeError,subprocess.SubprocessError) as exc:
        # Only fixed codes leave this private interface; do not include
        # CalledProcessError.cmd/stderr, URLs, paths or account fields.
        if isinstance(exc,(RecoveryError,IntegrityError,ApiError)):
            reason=str(exc)
        elif isinstance(exc,subprocess.TimeoutExpired):
            reason="account_host_timeout"
        elif isinstance(exc,subprocess.CalledProcessError):
            binary=exc.cmd[0] if isinstance(exc.cmd,(list,tuple)) and exc.cmd else None
            reason=({"/usr/bin/crictl":"account_host_native_cri_failed",
                     "/usr/sbin/lvm":"account_host_native_lvm_failed"}
                    .get(binary,"account_host_native_failed"))
        elif isinstance(exc,OSError):
            reason=host_io_reason(exc)
        else:
            reason="account_host_invalid_value"
        print(json.dumps({"state":"blocked","reason":reason,"activationAllowed":False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
