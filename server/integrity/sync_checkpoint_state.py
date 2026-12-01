"""Read-only comparison of a stopped native Sync checkpoint and its restored files.

No extraction, native engine startup, key publication or data writes. Only
the trusted host decrypts the Git blob; the pod receives compact digests
in its existing root-owned startup record. The format is development-only.
"""
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import time

from recovery_crypto import MAX, RecoveryError, decode, digest
from startup_mounts import require
from worktree_integrity import hash_file, signature

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_COMPRESSED = 32 * 1024 * 1024
MAX_ENTRIES = 20000
HASH = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"[A-Za-z0-9._+-]{1,80}\Z")
SQLITE = b"SQLite format 3\0"


def relative(name):
    return isinstance(name,str) and bool(name) and all(
        p not in ("",".","..") for p in name.split("/")) and "\x00" not in name


def parents_exist(rows):
    for name in rows:
        parent = name.rpartition("/")[0]
        require(not parent or (parent in rows and rows[parent][0] is True),
                "checkpoint_missing_parent")


def description(value):
    require(isinstance(value,dict) and set(value)=={
        "engineVersion","homeDigest","markerDigest","filesDigest"}
        and isinstance(value["engineVersion"],str) and VERSION.fullmatch(value["engineVersion"])
        and all(isinstance(value[k],str) and HASH.fullmatch(value[k])
                for k in ("homeDigest","markerDigest","filesDigest")),
        "invalid_startup_checkpoint")
    return value


def metadata_rows(raw):
    rows = decode(raw)
    require(isinstance(rows,dict) and len(rows)<=MAX_ENTRIES,"checkpoint_metadata_limit")
    result = {}
    for name,row in rows.items():
        require(relative(name) and all(
                    p.lower() not in (".git",".gitmodules",".gitattributes",".gitignore",
                                      ".stfolder",".stversions",".stignore")
                    and not p.lower().startswith(".syncthing.") for p in name.split("/"))
                and isinstance(row,list) and len(row)==5 and type(row[0]) is bool
                and type(row[1]) is int and 0<=row[1]<=0o777
                and type(row[2]) is int and type(row[3]) is int
                and (row[4] is None if row[0] else
                     isinstance(row[4],str) and HASH.fullmatch(row[4])),
                "checkpoint_invalid_file_metadata")
        # Access time changes merely by verification; mtime, mode, directory
        # scaffolding and raw data hash must still match.
        result[name] = [row[0],row[1],row[3],row[4]]
    parents_exist(result)
    return result


def parse_archive(payload, version):
    require(isinstance(payload,bytes) and 0<len(payload)<=MAX_COMPRESSED,
            "checkpoint_archive_size")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as compressed:
            raw=compressed.read(MAX_ARCHIVE+1)
        require(len(raw)<=MAX_ARCHIVE,"checkpoint_archive_expansion_limit")
        groups={"home":{},"marker":{}}
        roots=set()
        seen=set()
        metadata=None
        databases=set()
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as archive:
            for member in archive:
                name=member.name
                require(relative(name) and name not in seen and len(seen)<MAX_ENTRIES
                        and (member.isfile() or member.isdir())
                        and 0<=member.mode<=0o777 and not member.issparse(),
                        "checkpoint_unsafe_archive_member")
                seen.add(name)
                root,_,child=name.partition("/")
                if name=="metadata.json":
                    require(member.isfile() and 0<member.size<=MAX,
                            "checkpoint_invalid_file_metadata")
                    metadata=metadata_rows(archive.extractfile(member).read())
                    continue
                require(root in groups,"checkpoint_unknown_archive_root")
                if not child:
                    require(member.isdir(),"checkpoint_archive_root_not_directory")
                    roots.add(root)
                    continue
                if member.isdir():
                    groups[root][child]=[True,member.mode,None,None]
                else:
                    # No path is ever passed to tar.extract or to the disk.
                    data=archive.extractfile(member).read()
                    require(len(data)==member.size,"checkpoint_archive_truncated")
                    groups[root][child]=[False,member.mode,None,hashlib.sha256(data).hexdigest()]
                    if root=="home" and child.startswith("index-v2/") and child.endswith(".db"):
                        require(data.startswith(SQLITE),"checkpoint_index_not_sqlite")
                        databases.add(child)
        require(roots==set(groups) and metadata is not None,"checkpoint_archive_incomplete")
        for group in groups.values():
            parents_exist(group)
        require(all(name in groups["home"] and groups["home"][name][0] is False
                    for name in ("config.xml","cert.pem","key.pem"))
                and "index-v2/main.db" in databases
                and any(re.fullmatch(r"index-v2/folder\.[^/]+\.db",name) for name in databases),
                "checkpoint_native_index_missing")
        expected=description({"engineVersion":version,"homeDigest":digest(groups["home"]),
                              "markerDigest":digest(groups["marker"]),
                              "filesDigest":digest(metadata)})
        return raw, metadata, expected
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise RecoveryError("checkpoint_invalid_archive") from None


def describe_archive(payload, version):
    return parse_archive(payload,version)[2]


def tree_digest(root, deadline, *, live=False):
    root=Path(root)
    require(root.is_dir() and root.resolve(strict=True)==root,"checkpoint_state_path_invalid")
    device=root.stat().st_dev
    result={}
    total=0
    for base,dirs,files in os.walk(root,followlinks=False,
            onerror=lambda exc: (_ for _ in ()).throw(exc)):
        base=Path(base)
        require(time.monotonic()<deadline,"checkpoint_state_timeout")
        if live and base==root:
            require(".stfolder" in dirs,"checkpoint_marker_missing")
            dirs.remove(".stfolder")
        for name in dirs+files:
            path=base/name
            rel=path.relative_to(root).as_posix()
            s=path.lstat()
            directory=stat.S_ISDIR(s.st_mode)
            require(relative(rel) and (not live or ".stfolder" not in rel.split("/"))
                    and s.st_dev==device and (directory or stat.S_ISREG(s.st_mode))
                    and (directory or s.st_nlink==1) and not s.st_mode&0o7000
                    and len(result)<MAX_ENTRIES,"checkpoint_unsafe_local_state")
            sha=None
            if not directory:
                total+=s.st_size
                require(live or total<=MAX_ARCHIVE,"checkpoint_native_state_limit")
                sha,_=hash_file(path,"sha256",deadline,raw=True)
                require(signature(s)==signature(path.lstat()),"checkpoint_local_state_changed")
            result[rel]=[directory,stat.S_IMODE(s.st_mode),s.st_mtime_ns if live else None,sha]
    return digest(result)


def verify_state(home, files, expected, timeout=86400):
    expected=description(expected)
    deadline=time.monotonic()+timeout
    require(tree_digest(home,deadline)==expected["homeDigest"],"checkpoint_home_mismatch")
    require(tree_digest(Path(files)/".stfolder",deadline)==expected["markerDigest"],
            "checkpoint_marker_mismatch")
    require(tree_digest(files,deadline,live=True)==expected["filesDigest"],
            "checkpoint_files_metadata_mismatch")


def engine_version():
    try:
        version=subprocess.check_output(["syncthing","--version"],stderr=subprocess.DEVNULL,
                                        timeout=30).decode("ascii").split()[1]
    except (OSError,subprocess.SubprocessError,UnicodeError,IndexError):
        raise RecoveryError("checkpoint_engine_version_unavailable") from None
    require(VERSION.fullmatch(version),"checkpoint_engine_version_unavailable")
    return version


def verify_for_startup(home, files, expected, timeout=86400):
    require(engine_version()==expected["engineVersion"],"checkpoint_engine_version_mismatch")
    verify_state(home,files,expected,timeout)
