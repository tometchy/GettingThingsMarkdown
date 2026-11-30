"""Shared read-only startup mount and host trust-file checks."""
import os
from pathlib import Path
import re
import stat

from recovery_crypto import RecoveryError


def require(condition, reason):
    if not condition:
        raise RecoveryError(reason)


def unescape(s):
    return re.sub(r"\\(040|011|012|134)",lambda m:chr(int(m.group(1),8)),s)


def mount_entries(raw):
    rows=[]
    for line in raw.splitlines():
        left,right=line.split(" - ",1)
        a,b=left.split(),right.split()
        require(len(a)>=6 and len(b)==3,"invalid_startup_mountinfo")
        rows.append({"device":a[2],"root":unescape(a[3]),"path":unescape(a[4]),
                     "options":a[5].split(","),"super":b[2].split(","),"filesystem":b[0]})
    return rows


def check_mount(path, entries, device=None, readonly=False):
    path=Path(path)
    require(path.is_absolute() and path.resolve(strict=True)==path and path.is_dir(),
            "invalid_startup_mount_path")
    matches=[m for m in entries if m["path"]==str(path)]
    require(len(matches)==1,"missing_or_stacked_startup_mount")
    m=matches[0]
    st=path.stat()
    actual=str(os.major(st.st_dev))+":"+str(os.minor(st.st_dev))
    require(m["device"]==actual,"startup_mount_device_mismatch")
    if readonly:
        require("ro" in m["options"] and os.statvfs(path).f_flag&os.ST_RDONLY,
                "startup_trust_mount_not_read_only")
    else:
        require(actual==device and m["root"]=="/" and m["filesystem"] in ("ext4","xfs")
                and "rw" in m["options"] and "rw" in m["super"]
                and not os.statvfs(path).f_flag&os.ST_RDONLY, "startup_data_mount_mismatch")
    return m


def trusted_file(path):
    path=Path(path)
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
            "untrusted_startup_file")
    return path


