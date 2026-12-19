"""Native creation/mount of a final, reserved PVC's linear LV.

Called by account_host under the existing host lock and repeated allocation
guard. Never format an existing LV, even if an interrupted creation left
it blank. No removal, forced mount, fallback VG or recovery override.
"""
from decimal import Decimal, InvalidOperation
import os
from pathlib import Path
import stat
import subprocess
import time

from recovery_crypto import decode
from recovery_witness import require
from local_lvm_fence import FIELDS
from lvm_mount_binding import verify_mount
from startup_mounts import mount_entries, reject_nested


def native(*args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=120,
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})


def rows(lvm, command, report, *args):
    result = decode(lvm.run(command, "--reportformat", "json", *args))["report"]
    require(len(result) == 1 and isinstance(result[0][report], list),
            "account_lvm_report_invalid")
    return result[0][report]


def mount_view():
    return mount_entries(Path("/proc/self/mountinfo").read_text())


def prepare_volume(lvm, volume, capacity, guard, *, existing_only=False,
                   allow_sync_live_owner=False, allow_history_owner=False,
                   existing_writer_alias=None):
    """Use only the trusted PV slot's exact single-PV VG, path and PVC UID.

    A missing LV may be created; retry finds it by exact name, tags and
    VG UUID, then validates the native LV UUID, size and ext4 UUID.
    The filesystem UUID is the Kubernetes PVC UUID. No mkfs on retry.
    """
    v = dict(volume)
    require(v["lvUuid"] is None and type(capacity) is int and capacity > 0,
            "account_volume_creation_not_requested")
    pvc, vg, path = v["pvcUid"], v["vgName"], Path(v["mount"])
    name = "pvc-" + pvc
    require(not allow_sync_live_owner or (existing_only and v["role"] == "sync"),
            "account_live_owner_requires_enrollment")
    require(not allow_history_owner or (existing_only and v["role"] == "history"),
            "account_history_owner_requires_enrollment")
    require(path.is_dir() and path.resolve(strict=True) == path
            and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
                    for p in path.parents), "account_mount_path_untrusted")
    def check_root(mounted):
        st = path.stat()
        # The underlying mountpoint must ALWAYS be root-owned. Only the
        # exact enrolled live or promoted History filesystem may have a
        # worker-owned root; the host checks native layout after binding.
        require(not st.st_mode & 0o022 and (st.st_uid == 0 or
                (mounted and (allow_sync_live_owner or allow_history_owner)
                 and st.st_uid == st.st_gid == 1000)),
                "account_mount_path_untrusted")
    require(existing_writer_alias is None or existing_only, "account_live_mount_requires_enrollment")
    initial_mounts = mount_view()
    reject_nested(path, initial_mounts)
    at_path = [m for m in initial_mounts if m["path"] == str(path)]
    require(len(at_path) <= 1, "account_host_mount_alias")
    check_root(bool(at_path))
    require(existing_writer_alias is None or len(at_path)==1, "account_live_mount_missing")
    if not at_path:
        require(not any(path.iterdir()), "account_mountpoint_not_empty")
    def inspect_vg():
        groups = rows(lvm, "vgs", "vg", "-o", "vg_name,vg_uuid,pv_count",
                      "--select", "vg_name=" + vg)
        require(len(groups) == 1 and groups[0] == {
            "vg_name":vg,"vg_uuid":v["vgUuid"],"pv_count":"1"},
            "account_pool_vg_mismatch")
    def inspect_lv():
        return rows(lvm, "lvs", "seg", "--segments", "--units", "b", "--nosuffix",
                    "-o", FIELDS + ",lv_size", "--select",
                    "vg_name=" + vg + " && lv_name=" + name)
    guard()
    inspect_vg()
    found = inspect_lv()
    created = not found
    if created:
        require(not existing_only, "account_enrolled_lv_missing")
        require(not at_path, "account_mount_without_lv")
        guard()
        inspect_vg()
        lvm.run("lvcreate", "--type", "linear", "--size", str(capacity)+"B",
                "--name", name, "--zero", "y", "--yes",
                "--addtag", "gtmd.tenant."+v["tenant"],
                "--addtag", "gtmd.role."+v["role"],
                "--addtag", "gtmd.pvc."+pvc, vg)
        found = inspect_lv()
    require(len(found) == 1, "account_lv_size_or_segments_mismatch")
    try:
        actual_size = Decimal(found[0]["lv_size"])
    except InvalidOperation:
        require(False,"account_lv_size_or_segments_mismatch")
    require(actual_size.is_finite() and actual_size >= capacity,
            "account_lv_size_or_segments_mismatch")
    v["lvUuid"] = found[0]["lv_uuid"]
    from stage_mount_guard import volume_configuration
    volume_configuration(v)
    cfg = {"tenant":v["tenant"],"role":v["role"],
           "volumes":{pvc:{k:v[k] for k in ("vgName","vgUuid","lvUuid")}}}
    state = lvm.inspect(cfg, pvc)
    require(not state["readOnly"] and not state["activationSkip"], "account_lv_restricted")
    if not state["active"]:
        require(existing_writer_alias is None, "account_live_mount_missing")
        require(not at_path and not state["open"], "account_lv_not_available")
        guard()
        from local_lvm_fence import selector
        lvm.run("lvchange", "--activate", "y", "--select", selector(pvc, cfg["volumes"][pvc]))
        state = lvm.inspect(cfg, pvc)
    require(state["active"] and not state["readOnly"] and not state["activationSkip"],
            "account_lv_not_available")
    dev = Path("/dev") / vg / name
    # A verified active kernel mapping does not guarantee that udev has
    # published the named /dev/VG/LV link (e.g. isolated mount namespaces).
    # Repair only this exact LV's device node using native LVM, not a
    # guessed /dev/dm-N, another VG or hand-made mknod.
    deadline = time.monotonic() + 1
    while not dev.exists() and time.monotonic() < deadline:
        time.sleep(.2)
    if not dev.exists():
        require(existing_writer_alias is None, "account_live_mount_missing")
        guard()
        require(lvm.inspect(cfg,pvc) == state, "account_lv_changed_before_device_node")
        lvm.run("vgmknodes", vg+"/"+name)
        require(lvm.inspect(cfg,pvc) == state, "account_lv_changed_before_device_node")
        deadline = time.monotonic() + 10
        while not dev.exists() and time.monotonic() < deadline:
            time.sleep(.2)
    def check_device():
        try:
            s = dev.stat()
        except FileNotFoundError:
            require(False, "account_lv_device_path_missing")
        require(stat.S_ISBLK(s.st_mode) and
                str(os.major(s.st_rdev))+":"+str(os.minor(s.st_rdev)) == state["device"],
                "account_lv_device_mismatch")
    check_device()
    def fs():
        check_device()
        result = native("blkid", "-p", "-o", "export", str(dev))
        if result.returncode == 2:
            return {}
        require(result.returncode == 0, "account_lv_filesystem_probe_failed")
        return dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
    if created:
        # Only the successful lvcreate in THIS invocation permits mkfs.
        require(not state["open"] and not fs()
                and not any(m["device"] == state["device"] for m in mount_view()),
                "account_new_lv_not_blank")
        guard()
        require(lvm.inspect(cfg,pvc) == state, "account_lv_changed_before_format")
        check_device()
        require(native("mkfs.ext4", "-q", "-U", pvc, str(dev)).returncode == 0,
                "account_lv_format_failed")
    filesystem = fs()
    require(filesystem.get("TYPE") == "ext4" and filesystem.get("UUID") == pvc,
            "account_lv_filesystem_mismatch")
    guard()
    mounts = mount_view()
    if not any(m["path"] == str(path) for m in mounts):
        reject_nested(path,mounts)
        require(not any(m["device"] == state["device"] for m in mounts)
                and not lvm.inspect(cfg,pvc)["open"] and not any(path.iterdir()),
                "account_mountpoint_or_lv_busy")
        check_device()
        require(native("mount", "-t", "ext4", "-o", "nosuid,nodev",
                       str(dev), str(path)).returncode == 0, "account_lv_mount_failed")
    mounts = mount_view()
    mounted = verify_mount(path,lvm.inspect(cfg,pvc),Path("/proc/self/mountinfo").read_text())
    verify_mount_aliases(mounts, mounted, path, existing_writer_alias)
    check_root(True)
    guard()
    return v


def verify_mount_aliases(entries, mounted, path, writer_alias=None):
    """Only native local-volume bind for the exact consumed Pod may coexist.

    The independent in-container check verifies the actual mount separately.
    Ordinary pre-writer and staging callers retain the one-mount invariant.
    """
    rows=[m for m in entries if m["device"]==mounted["device"]]
    allowed={str(path)}
    if writer_alias is not None:
        allowed.add(str(writer_alias))
    require(len(rows)==len({m["path"] for m in rows})
            and str(path) in {m["path"] for m in rows}
            and {m["path"] for m in rows}<=allowed
            and all(m["root"]=="/" and m["filesystem"] in ("ext4","xfs")
                    and "rw" in m["options"] and "rw" in m["super"] for m in rows),
            "account_host_mount_alias")
