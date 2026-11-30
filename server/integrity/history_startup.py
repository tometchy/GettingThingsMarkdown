#!/usr/bin/env python3
"""Fail closed before Gitea setup, migration or serving an enrolled History.

Only an already reconstructed repository and local Gitea metadata are
accepted. This is not metadata reconstruction or cutover authorization.
"""
import json
import os
from pathlib import Path
import re
import sqlite3
import time

from recovery_crypto import RecoveryError, decode, read, digest, verify
from writer_guard import Guard
from git_integrity import IntegrityError, git, scan, refs, OID
from startup_mounts import require, check_mount, mount_entries, trusted_file, reject_nested, local_tree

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


def verify_database(root, timeout=60):
    """Validate a clean stopped Gitea SQLite file, without creating sidecars.

    Native SQLite performs the check. Never ignore a journal/WAL on a dirty
    database: preserve the state and reconstruct or investigate offline.
    """
    db=local_path(root,DB,False)
    local_tree(root,db.parent,reason="history_startup_external_state")
    require(not any(Path(str(db)+suffix).exists() or Path(str(db)+suffix).is_symlink()
                    for suffix in ("-wal","-shm","-journal")),
            "history_startup_database_not_clean")
    deadline=time.monotonic()+timeout
    before=db.stat()
    try:
        # immutable read-only is safe only for a stopped DB with no journals.
        with sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1",uri=True) as conn:
            conn.set_progress_handler(lambda: int(time.monotonic()>=deadline),1000)
            require(conn.execute("PRAGMA integrity_check").fetchall()==[("ok",)],
                    "history_startup_database_integrity_failed")
            tables={r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('user','repository','collaboration')")}
            require(tables=={"user","repository","collaboration"},
                    "history_startup_database_schema_missing")
    except sqlite3.Error:
        raise RecoveryError("history_startup_database_unreadable") from None
    after=db.stat()
    require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
            ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
            and not any(Path(str(db)+suffix).exists() or Path(str(db)+suffix).is_symlink()
                        for suffix in ("-wal","-shm","-journal")),
            "history_startup_database_changed")


def preflight(root,trust,tenant,identity,*,timeout=86400,mountinfo="/proc/self/mountinfo"):
    root,trust=Path(root),Path(trust)
    started=time.monotonic()
    def remaining():
        budget=timeout-(time.monotonic()-started)
        require(budget>0,"startup_timeout")
        return budget
    def mounts():
        entries=mount_entries(Path(mountinfo).read_text())
        observed=check_mount(trust,entries,readonly=True)
        reject_nested(trust,entries)
        return entries,observed
    entries,trust_mount=mounts()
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
        observed=check_mount(root,entries,cfg["mounts"]["data"])
        reject_nested(root,entries)
        repo=local_path(root,REPO,True)
        local_path(root,DB,False)
        local_tree(root,repo,reason="history_startup_external_state")
        return repo,observed
    def manifest(repo):
        require(git(repo,"rev-parse","--is-bare-repository",capture=True,timeout=min(60,remaining())).strip()=="true",
                "history_startup_not_bare")
        require(git(repo,"symbolic-ref","HEAD",capture=True,timeout=min(60,remaining())).strip()=="refs/heads/main",
                "startup_head_not_main")
        require(not git(repo,"for-each-ref","--format=%(symref)",capture=True,
                        timeout=min(60,remaining())).strip(),"history_startup_symbolic_ref")
        require(refs(repo,min(60,remaining()))==cfg["refs"],"startup_refs_mismatch")
    authorization()
    repo,observed=paths(entries)
    manifest(repo)
    scan(repo,cfg["refs"],remaining())
    verify_database(root,remaining())
    latest,latest_trust=mounts()
    require(latest_trust==trust_mount,"startup_trust_mount_changed")
    require(paths(latest)==(repo,observed),"startup_binding_changed")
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
