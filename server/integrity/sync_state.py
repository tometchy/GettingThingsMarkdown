#!/usr/bin/env python3
"""Offline Sync state from the already verified Git replica.

No network fetch, new repository, Syncthing serve, user-data decryption or
live writes. The only decrypted secret is the infrastructure identity.
"""
import gzip
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import time

from git_integrity import git, refs, IntegrityError, atomic_json
from worktree_integrity import verify, rows
from recovery_crypto import decode, read
from recovery_witness import require
from physical_scrub import scrub
from sync_identity import DEVICE_ID, validate_config, verify_device
from sync_checkpoint_state import parse_archive, verify_state, engine_version
from sync_checkpoint import read_at_anchor
from recovery_crypto import digest
from startup_mounts import local_tree

MAX_IDENTITY = 4 * 1024 * 1024
IDENTITY_FILES = {"config.xml", "cert.pem", "key.pem"}
BRANCHES = {"refs/heads/gtm-tenant", "refs/heads/gtm-recovery"}


def command(args, timeout, *, data=None, output=None, env=None):
    try:
        p = subprocess.run(args, input=data, stdout=output if output is not None else subprocess.PIPE,
                           stderr=subprocess.DEVNULL, check=True, timeout=timeout, env=env)
        return p.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise IntegrityError("offline_restore_command_failed") from exc


def config(raw):
    require(isinstance(raw, dict) and set(raw) == {"deviceId", "folderId", "identityRef"}
            and isinstance(raw["deviceId"], str) and DEVICE_ID.fullmatch(raw["deviceId"])
            and isinstance(raw["folderId"], str) and 0 < len(raw["folderId"]) <= 128
            and raw["identityRef"] in BRANCHES, "invalid_sync_restore_inventory")
    return raw


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise IntegrityError("sync_restore_timeout")
    return value


def identity_bundle(repo, manifest, cfg, age_key, deadline):
    require(cfg["identityRef"] in manifest, "identity_ref_not_anchored")
    obj = manifest[cfg["identityRef"]] + ":identity.tar.gz.age"
    require(git(repo, "cat-file", "-t", obj, capture=True, timeout=remaining(deadline)).strip() == "blob",
            "identity_not_blob")
    count = int(git(repo, "cat-file", "-s", obj, capture=True, timeout=remaining(deadline)).strip())
    require(0 < count <= MAX_IDENTITY, "identity_bundle_too_large")
    with tempfile.TemporaryFile() as encrypted:
        git(repo, "cat-file", "blob", obj, output=encrypted, timeout=remaining(deadline))
        require(encrypted.tell() == count, "identity_blob_size_mismatch")
        encrypted.seek(0)
        # age output cannot exceed bounded ciphertext except for the
        # subsequent gzip layer, which is individually bounded below.
        try:
            p = subprocess.run(["age", "-d", "-i", str(age_key)], stdin=encrypted,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               check=True, timeout=remaining(deadline))
        except (OSError, subprocess.SubprocessError) as exc:
            raise IntegrityError("identity_decryption_failed") from exc
    require(0 < len(p.stdout) <= MAX_IDENTITY, "identity_bundle_too_large")
    result = {}
    # Stream archive members. Never extract tar paths or trust file modes.
    with gzip.GzipFile(fileobj=io.BytesIO(p.stdout)) as compressed:
        tar_bytes = compressed.read(2*MAX_IDENTITY+1)
    require(len(tar_bytes) <= 2*MAX_IDENTITY, "identity_archive_expansion_limit")
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
        for member in archive:
            require(member.name in IDENTITY_FILES and member.name not in result
                    and member.isfile() and 0 < member.size <= MAX_IDENTITY
                    and sum(map(len, result.values())) + member.size <= MAX_IDENTITY,
                    "invalid_identity_archive_member")
            f = archive.extractfile(member)
            require(f is not None, "identity_archive_missing_bytes")
            data = f.read(member.size+1)
            require(len(data) == member.size, "identity_archive_size_mismatch")
            result[member.name] = data
    require(set(result) == IDENTITY_FILES, "identity_archive_incomplete")
    return result


def verify_identity(home, bundle, cfg, deadline):
    require(home.is_dir() and not home.is_symlink(), "invalid_identity_directory")
    require({p.name for p in home.iterdir()} == IDENTITY_FILES, "unexpected_identity_contents")
    for name, expected in bundle.items():
        path = home/name
        s = path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and not s.st_mode & 0o077
                and s.st_size == len(expected) and path.read_bytes() == expected,
                "restored_identity_mismatch")
    validate_config(bundle["config.xml"], cfg)
    verify_device(home, cfg, min(30, remaining(deadline)))

def check_tree_capacity(repo, parent, main, deadline, identity_bytes, extra_entries=0,
                        *, capacity_error="insufficient_sync_staging_capacity"):
    # One streamed tree traversal before checkout: reject unsafe entries
    # and conservatively budget filesystem blocks/inodes. Shared ancestors
    # may be counted repeatedly; fail closed instead of risking ENOSPC.
    fs = os.statvfs(parent)
    block = fs.f_frsize
    require(block > 0, "invalid_staging_filesystem")
    blocks = (identity_bytes+block-1)//block + 32 + extra_entries
    inodes = 16 + extra_entries
    # A native-home-only volume has no Git checkout to budget.
    if main is not None:
        with tempfile.TemporaryFile() as listing:
            git(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", main, output=listing,
                timeout=remaining(deadline))
            listing.seek(0)
            for entry in rows(listing):
                remaining(deadline)
                meta, sep, path = entry.partition(b"\t")
                bits = meta.split()
                parts = path.lower().split(b"/")
                require(sep and len(bits) == 4 and bits[0] in (b"100644", b"100755")
                        and bits[1] == b"blob" and bits[3].isdigit()
                        and all(p not in (b"", b".", b"..", b".git",
                        b".stfolder", b".stversions", b".stignore") and not p.startswith(b".syncthing.")
                        for p in parts), "unsafe_sync_tree_entry")
                blocks += max(1,(int(bits[3])+block-1)//block) + len(parts)
                inodes += len(parts)
    # Small additional reserve for metadata and the ready marker; this
    # estimate is not a substitute for actual quota enforcement.
    reserve = max((16*1024*1024+block-1)//block, blocks//20)
    require(blocks+reserve <= fs.f_bavail and (not fs.f_files or inodes <= fs.f_favail),
            capacity_error)


def restore_files(repo, files, main, deadline):
    # Use a disposable Git index, not a second clone or live repo index.
    # The tree was checked before any state was written. Post-check raw
    # blob hashes catch any Git checkout transformation.
    files.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="gtmd-sync-index-") as d:
        env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_INDEX_FILE=str(Path(d)/"index"), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS="1",
                   GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
        base = ["git", "--git-dir", str(repo), "--work-tree", str(files),
                "-c", "core.autocrlf=false", "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.allow=never", "-c", "gc.auto=0",
                "-c", "maintenance.auto=false"]
        command(base+["read-tree",main], remaining(deadline), env=env)
        command(base+["checkout-index","--all","--prefix="+str(files)+"/"],
                remaining(deadline), env=env)


def prepare(repo, dest, manifest, raw_cfg, age_key, timeout=86400):
    cfg = config(raw_cfg)
    repo, dest = Path(repo).resolve(strict=True), Path(dest)
    deadline = time.monotonic()+timeout
    require(not dest.is_symlink() and dest.is_absolute()
            and dest.parent.resolve(strict=True) == dest.parent
            and repo.parent == dest.parent and repo.name == "repository.git"
            and dest.name == "sync-state", "invalid_sync_staging_path")
    require(refs(repo, min(60, remaining(deadline))) == manifest, "sync_manifest_mismatch")
    main = manifest["refs/heads/main"]
    # The source is already scrubbed by the stage runner. Verify again when
    # resuming this independently triggered operation.
    scrub(repo, remaining(deadline), manifest)
    bundle = identity_bundle(repo, manifest, cfg, age_key, deadline)
    validate_config(bundle["config.xml"], cfg)
    marker = dest/"ready.json"
    identity = {"schema":1, "kind":"offline_sync_state", "main":main,
                "identityRef":cfg["identityRef"], "identityCommit":manifest[cfg["identityRef"]],
                "deviceId":cfg["deviceId"], "folderId":cfg["folderId"], "activationAllowed":False}
    if dest.exists():
        require(dest.is_dir() and not dest.is_symlink() and marker.is_file()
                and not marker.is_symlink() and decode(read(marker)) == identity
                and {p.name for p in dest.iterdir()} == {"files","syncthing","ready.json"},
                "incomplete_or_conflicting_sync_state")
    else:
        check_tree_capacity(repo, dest.parent, main, deadline, sum(map(len,bundle.values())))
        dest.mkdir(mode=0o700)
        home = dest/"syncthing"
        home.mkdir(mode=0o700)
        for name, data in bundle.items():
            fd = os.open(home/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        verify_identity(home,bundle,cfg,deadline)
        restore_files(repo,dest/"files",main,deadline)
    verify_identity(dest/"syncthing",bundle,cfg,deadline)
    require((dest/"files").is_dir() and not (dest/"files").is_symlink(), "invalid_sync_files_directory")
    checked = verify(repo,dest/"files",main,remaining(deadline))
    # Identity-only diagnostic. Never fabricate an index or enable peers.
    # Strict startup requires the separate current native checkpoint.
    require(refs(repo,min(60,remaining(deadline))) == manifest, "sync_manifest_changed")
    if not marker.exists():
        atomic_json(marker,identity)
    return {"state":"sync_state_prepared","files":checked["files"],
            "verifiedBytes":checked["verifiedBytes"],"deviceIdVerified":True,
            "activationAllowed":False}


def fsync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def restore_checkpoint_tree(repo, home, files, main, parsed, deadline):
    """Populate only new paths; the bounded archive was validated in full.

    Native Git supplies user ciphertext; the archive supplies only native
    home, marker and metadata. No extractall, chown, special modes or links.
    Failed writes stay in isolation, never automatically removed or reused.
    Separate parents must be distinct filesystems. The caller must pin and
    authenticate both target mounts before/after this primitive; no physical
    PVC identity, authorization or activation is inferred from st_dev.
    """
    raw, metadata, expected=parsed
    repo=Path(repo).resolve(strict=True)
    home,files=Path(home),Path(files)
    require(home.is_absolute() and files.is_absolute() and home!=files
            and home not in files.parents and files not in home.parents
            and all(path.parent.resolve(strict=True)==path.parent
                    and path.parent.is_dir() and repo not in path.parents
                    and path!=repo and path not in repo.parents
                    and not path.exists() and not path.is_symlink()
                    for path in (home,files)),
            "checkpoint_restore_requires_new_paths")
    split=home.parent!=files.parent
    if split:
        # Distinct filesystem devices, not merely two directories on one
        # disk. This is a layout check, NOT independent PVC/LV enrollment.
        require(home.parent not in files.parent.parents
                and files.parent not in home.parent.parents
                and home.parent.stat().st_dev!=files.parent.stat().st_dev,
                "checkpoint_restore_split_volumes_required")
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
        members=[m for m in archive if "/" in m.name]
    if split:
        native=[m for m in members if m.name.startswith("home/")]
        marker_members=[m for m in members if m.name.startswith("marker/")]
        # Both independent budgets must pass BEFORE creating either tree.
        # Per-entry block reserve accounts for rounding, dirs and metadata.
        check_tree_capacity(repo,home.parent,None,deadline,
                            sum(m.size for m in native),len(native),
                            capacity_error="insufficient_sync_home_capacity")
        check_tree_capacity(repo,files.parent,main,deadline,
                            sum(m.size for m in marker_members),
                            len(metadata)+len(marker_members),
                            capacity_error="insufficient_sync_live_capacity")
    else:
        check_tree_capacity(repo,home.parent,main,deadline,len(raw),
                            len(metadata)+len(members))
    restore_files(repo,files,main,deadline)
    home.mkdir(mode=0o700)
    marker=files/".stfolder"
    marker.mkdir(mode=0o700)
    destinations={"home":home,"marker":marker}
    modes=[]
    # Validation and extraction operate on exactly the same immutable bytes.
    # Parent directories are created privately before any modes are applied.
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
        for member in sorted(members,key=lambda m:m.name.count("/")):
            remaining(deadline)
            group,_,name=member.name.partition("/")
            path=destinations[group]/name
            if member.isdir():
                path.mkdir(mode=0o700)
            else:
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as stream:
                    source=archive.extractfile(member)
                    while True:
                        remaining(deadline)
                        chunk=source.read(1024*1024)
                        if not chunk:
                            break
                        stream.write(chunk)
                    stream.flush()
                    os.fchmod(stream.fileno(),member.mode)
                    os.fsync(stream.fileno())
            if member.isdir():
                modes.append((path,member.mode))
    for name,row in sorted(metadata.items(),key=lambda item:item[0].count("/")):
        remaining(deadline)
        path=files/name
        if row[0]:
            path.mkdir(mode=0o700,exist_ok=True)
            require(path.is_dir() and not path.is_symlink(),"checkpoint_restore_directory_mismatch")
        else:
            require(path.is_file() and not path.is_symlink(),"checkpoint_restore_file_missing")
    # Validate raw Git before trusting metadata to change modes.
    checked=verify(repo,files,main,remaining(deadline),sync_marker=True)
    for name,(directory,mode,mtime,sha) in sorted(
            metadata.items(),key=lambda item:item[0].count("/"),reverse=True):
        remaining(deadline)
        path=files/name
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|
                   (os.O_DIRECTORY if directory else 0))
        try:
            os.fchmod(fd,mode)
            os.utime(fd,ns=(mtime,mtime))
            os.fsync(fd)
        finally:
            os.close(fd)
    for path,mode in reversed(modes):
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fchmod(fd,mode)
            os.fsync(fd)
        finally:
            os.close(fd)
    for path in dict.fromkeys((home,marker,files,home.parent,files.parent)):
        fsync_directory(path)
    verify_state(home,files,expected,remaining(deadline))
    return checked


def prepare_checkpoint(repo,dest,manifest,raw_cfg,age_key,anchor,version,timeout=86400, *,
                       live_attempt=None,live_pvc_uid=None,verify_only=False):
    """Restore a checkpoint from the authenticated repair generation.

    Caller must authenticate and recheck current witness and physical
    staging binding. This never grants activation or starts Syncthing.
    """
    cfg=config(raw_cfg)
    repo,dest=Path(repo).resolve(strict=True),Path(dest)
    deadline=time.monotonic()+timeout
    require(dest.is_absolute() and not dest.is_symlink()
            and dest.parent.resolve(strict=True)==dest.parent
            and repo.parent==dest.parent and repo.name=="repository.git"
            and dest.name=="sync-state","invalid_sync_staging_path")
    split=live_attempt is not None
    require(split==(live_pvc_uid is not None),"invalid_sync_live_staging_path")
    if split:
        from recovery_witness import identifier
        live_attempt=Path(live_attempt)
        require(identifier(live_pvc_uid) and live_attempt.is_absolute()
                and live_attempt.name==repo.parent.name
                and live_attempt.parent.resolve(strict=True)==live_attempt.parent
                and live_attempt.parent.is_dir() and not live_attempt.is_symlink()
                and live_attempt.parent.stat().st_dev!=dest.parent.stat().st_dev
                and live_attempt.parent not in dest.parents
                and dest.parent not in live_attempt.parents,
                "invalid_sync_live_staging_path")
    files=(live_attempt if split else dest)/"files"
    if verify_only:
        require(split and dest.is_dir() and live_attempt.is_dir()
                and (dest/"ready.json").is_file() and not (dest/"ready.json").is_symlink(),
                "prepared_sync_checkpoint_required")
    require(refs(repo)==manifest,"sync_manifest_mismatch")
    scrub(repo,remaining(deadline),manifest)
    require(engine_version()==version,"checkpoint_engine_version_mismatch")
    payload=read_at_anchor(repo,anchor,manifest,anchor["tenant"],version,age_key)
    parsed=parse_archive(payload,version)
    expected=parsed[2]
    main=manifest["refs/heads/main"]
    ready=dest/"ready.json"
    record={"schema":2,"kind":"offline_sync_checkpoint","anchorDigest":digest(anchor),
            "main":main,"checkpoint":expected,"deviceId":cfg["deviceId"],
            "folderId":cfg["folderId"],"activationAllowed":False}
    if split:
        record.update(schema=3,targetLivePvcUid=live_pvc_uid)
    if dest.exists() or (split and live_attempt.exists()):
        names={"syncthing","ready.json"} if split else {"files","syncthing","ready.json"}
        require(dest.is_dir() and ready.is_file() and not ready.is_symlink()
                and decode(read(ready))==record
                and {p.name for p in dest.iterdir()}==names,
                "incomplete_or_conflicting_sync_state")
        local_tree(dest.parent,dest,reason="checkpoint_unsafe_local_state")
        if split:
            require(live_attempt.is_dir() and {p.name for p in live_attempt.iterdir()}=={"files"},
                    "incomplete_or_conflicting_sync_state")
            local_tree(live_attempt.parent,live_attempt,reason="checkpoint_unsafe_local_state")
    else:
        require(not verify_only,"prepared_sync_checkpoint_required")
        dest.mkdir(mode=0o700)
        if split:
            live_attempt.mkdir(mode=0o700)
            fsync_directory(live_attempt.parent)
        restore_checkpoint_tree(repo,dest/"syncthing",files,main,parsed,deadline)
    home=dest/"syncthing"
    validate_config((home/"config.xml").read_bytes(),cfg)
    verify_device(home,cfg,min(30,remaining(deadline)))
    require(not (home/"key.pem").stat().st_mode&0o077,"insecure_checkpoint_identity_key")
    checked=verify(repo,files,main,remaining(deadline),sync_marker=True)
    verify_state(home,files,expected,remaining(deadline))
    require(refs(repo)==manifest,"sync_manifest_changed")
    if verify_only:
        require(ready.is_file() and not ready.is_symlink() and decode(read(ready))==record,
                "prepared_sync_checkpoint_changed")
    elif not ready.exists():
        atomic_json(ready,record)
        fsync_directory(dest)
        fsync_directory(dest.parent)
    return {"state":"sync_checkpoint_reverified" if verify_only else "sync_checkpoint_prepared","files":checked["files"],
            "verifiedBytes":checked["verifiedBytes"],"deviceIdVerified":True,
            "checkpointBytesVerified":True,"nativeIndexVerified":False,"activationAllowed":False}
