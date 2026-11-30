#!/usr/bin/env python3
"""Fail closed before Gitea setup, migration or serving an enrolled History.

Only an already reconstructed repository and local Gitea metadata are
accepted. This is not metadata reconstruction or cutover authorization.
"""
import json
import os
from pathlib import Path
import re
import stat
import time

from recovery_crypto import RecoveryError, decode, read, digest, verify
from writer_guard import Guard
from git_integrity import IntegrityError, git, scan, refs, OID
from startup_mounts import require, check_mount, mount_entries, trusted_file

TENANT = re.compile(r"gtm-[a-f0-9]{32}\Z")
UID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
DEVICE = re.compile(r"[1-9][0-9]*:[0-9]+\Z")
REQUIRED = {"refs/heads/"+x for x in ("main","gtm-tenant","gtm-vault","gtm-mail")}
REPO = Path("git/repositories/archive/history.git")
DB = Path("data/gitea.db")


def configuration(cfg):
    require(isinstance(cfg,dict) and set(cfg)=={
        "schema","tenant","role","identity","epoch","mounts","refs","anchor"},
        "invalid_history_startup_record")
    require(type(cfg["schema"]) is int and cfg["schema"]==1 and cfg["role"]=="history"
            and isinstance(cfg["tenant"],str) and TENANT.fullmatch(cfg["tenant"])
            and type(cfg["epoch"]) is int and cfg["epoch"]>0,"invalid_history_startup_identity")
    ids=cfg["identity"]
    require(isinstance(ids,dict) and set(ids)=={"podUid","nodeUid","pvcUids"}
            and isinstance(ids["pvcUids"],list) and len(ids["pvcUids"])==1
            and all(isinstance(x,str) and UID.fullmatch(x) for x in
                    [ids["podUid"],ids["nodeUid"],*ids["pvcUids"]]),"invalid_history_startup_writer")
    mounts=cfg["mounts"]
    require(isinstance(mounts,dict) and set(mounts)=={"data"}
            and isinstance(mounts["data"],str) and DEVICE.fullmatch(mounts["data"]),
            "invalid_history_startup_mount")
    expected=cfg["refs"]
    require(isinstance(expected,dict) and REQUIRED<=set(expected)
            and all(isinstance(k,str) and k.startswith("refs/") and not k.startswith("refs/replace/")
                    and isinstance(v,str) and OID.fullmatch(v) for k,v in expected.items())
            and len({len(v) for v in expected.values()})==1,"invalid_history_startup_refs")
    return cfg


def local_path(root, relative, directory):
    p=root/relative
    require(p.resolve(strict=True)==p and p.stat().st_dev==root.stat().st_dev
            and (p.is_dir() if directory else p.is_file() and p.stat().st_size>0),
            "history_startup_state_path_mismatch")
    return p


def preflight(root,trust,tenant,identity,*,timeout=86400,mountinfo="/proc/self/mountinfo"):
    root,trust=Path(root),Path(trust)
    started=time.monotonic()
    def remaining():
        budget=timeout-(time.monotonic()-started)
        require(budget>0,"startup_timeout")
        return budget
    def mounts():
        entries=mount_entries(Path(mountinfo).read_text())
        check_mount(trust,entries,readonly=True)
        return entries
    entries=mounts()
    cfg=configuration(decode(read(trusted_file(trust/"startup.json"))))
    require(cfg["tenant"]==tenant and cfg["identity"]==identity,"startup_enrollment_mismatch")
    def authorization():
        key=trusted_file(trust/"witness.pub")
        anchor=verify(cfg["anchor"],key)
        require(isinstance(anchor,dict) and anchor.get("schema")==1 and anchor.get("kind")=="generation"
                and anchor.get("tenant")==tenant and type(anchor.get("generation")) is int
                and anchor["generation"]>0 and anchor.get("refsDigest")==digest(cfg["refs"]),
                "startup_anchor_mismatch")
        guard=Guard(tenant,"history",identity,key)
        guard.check(decode(read(trusted_file(trust/"permit.json"))))
        require(guard.epoch==cfg["epoch"],"startup_epoch_mismatch")
    def paths(entries):
        check_mount(root,entries,cfg["mounts"]["data"])
        require(not any(m["path"].startswith(str(root)+"/") for m in entries),
                "unexpected_nested_startup_mount")
        repo=local_path(root,REPO,True)
        local_path(root,DB,False)
        # Do not allow Git to follow a separate object store, ref or config.
        for base,dirs,names in os.walk(repo,followlinks=False):
            for name in dirs+names:
                s=(Path(base)/name).lstat()
                require(s.st_dev==root.stat().st_dev and
                        (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)),
                        "history_startup_external_state")
        return repo
    def manifest(repo):
        require(git(repo,"rev-parse","--is-bare-repository",capture=True,timeout=min(60,remaining())).strip()=="true",
                "history_startup_not_bare")
        require(git(repo,"symbolic-ref","HEAD",capture=True,timeout=min(60,remaining())).strip()=="refs/heads/main",
                "startup_head_not_main")
        require(not git(repo,"for-each-ref","--format=%(symref)",capture=True,
                        timeout=min(60,remaining())).strip(),"history_startup_symbolic_ref")
        require(refs(repo,min(60,remaining()))==cfg["refs"],"startup_refs_mismatch")
    authorization()
    repo=paths(entries)
    manifest(repo)
    scan(repo,cfg["refs"],remaining())
    require(paths(mounts())==repo,"startup_binding_changed")
    manifest(repo)
    require(configuration(decode(read(trusted_file(trust/"startup.json"))))==cfg,
            "startup_inventory_changed")
    authorization()
    return {"state":"history_startup_preflight_verified","activationAuthorizedByPreflight":False}


def main():
    try:
        require(os.environ.get("GTM_WRITER_FENCE_MODE")=="required","startup_requires_writer_guard")
        require(os.environ.get("GTM_RECOVERY_LAYOUT")=="git-only"
                and os.environ.get("GTM_WORM_BACKUP_ENABLED","false")=="false"
                and os.environ.get("GITEA__server__LFS_START_SERVER","false")=="false",
                "startup_requires_canonical_git")
        identity={"podUid":os.environ["GTM_FENCE_POD_UID"],
                  "nodeUid":os.environ["GTM_FENCE_NODE_UID"],
                  "pvcUids":sorted(os.environ["GTM_FENCE_PVC_UIDS"].split(","))}
        print(json.dumps(preflight("/var/lib/gitea","/run/gtmd-writer-fence",
                                   os.environ["GTM_FENCE_TENANT"],identity)),flush=True)
    except (RecoveryError,IntegrityError,OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        print(json.dumps({"event":"gtmd_history_startup","state":"blocked",
                          "reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__}),flush=True)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
