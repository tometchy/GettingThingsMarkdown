#!/usr/bin/env python3
"""Revalidate an allocated target against the actual host mount before staging.

Reuse the existing allocator in read-only mode, LVM identity checks and
mountinfo parser. No new service, storage allocation, mount action or key.
"""
from pathlib import Path

from controller import mapping, metadata, name
from recovery_crypto import RecoveryError
from recovery_witness import require, TENANT, identifier, ROLES
from host_runtime_fence import UID
from local_lvm_fence import MACHINE, VG, LVM_UUID
from lvm_mount_binding import verify_mount
from startup_mounts import mount_entries
from repair_allocator import reconcile as inspect_allocation


def volume_configuration(value, *, allow_unallocated=False):
    require(isinstance(value, dict) and set(value) == {
        "tenant", "role", "machineId", "nodeName", "pvName", "pvUid",
        "pvcUid", "mount", "vgName", "vgUuid", "lvUuid"}, "invalid_stage_binding_inventory")
    require(isinstance(value["tenant"], str) and TENANT.fullmatch(value["tenant"])
            and value["role"] in ROLES
            and isinstance(value["machineId"], str) and MACHINE.fullmatch(value["machineId"])
            and name(value["nodeName"]) and name(value["pvName"])
            and all(isinstance(value[k], str) and UID.fullmatch(value[k]) for k in ("pvUid", "pvcUid"))
            and isinstance(value["vgName"], str) and VG.fullmatch(value["vgName"])
            and isinstance(value["vgUuid"], str) and LVM_UUID.fullmatch(value["vgUuid"])
            and ((allow_unallocated and value["lvUuid"] is None)
                 or (isinstance(value["lvUuid"], str) and LVM_UUID.fullmatch(value["lvUuid"])))
            and isinstance(value["mount"], str) and Path(value["mount"]).is_absolute()
            and Path(value["mount"]) != Path("/"), "invalid_stage_binding_inventory")
    return value


def configuration(value):
    require(isinstance(value, dict) and identifier(value.get("incident")), "invalid_stage_binding_inventory")
    volume_configuration({k: v for k, v in value.items() if k != "incident"})
    return value


def verify_binding(kube, witness, public, storage_inventory, repair_class, host_inventory,
                   identity, operation, lvm, machine_id, mountinfo="/proc/self/mountinfo", *, live_inventory=None):
    cfg = configuration(host_inventory)
    require(machine_id == cfg["machineId"] and cfg["tenant"] == identity["tenant"]
            and cfg["role"] == identity["target_role"] and cfg["pvcUid"] == identity["target_pvc_uid"],
            "staging_host_or_target_identity_mismatch")
    # Read-only: check native binding, old enrolled PVC, current signed freeze,
    # exact incident, pinned PV UID, target health and failure domain.
    result = inspect_allocation(kube, witness, public, storage_inventory, repair_class,
                                cfg["tenant"], cfg["incident"], cfg["role"], apply=False)
    require(result["state"] == "allocated" and result["targetPvcUid"] == cfg["pvcUid"]
            and result["targetPV"] == cfg["pvName"] and result["activationAllowed"] is False,
            "staging_allocation_not_verified")
    live = configuration(live_inventory) if live_inventory is not None else None
    require((live is not None) == ("targetLivePvcUid" in result),
            "staging_live_inventory_required")
    if live is not None:
        require(cfg["role"] == "sync"
                and all(live[k] == cfg[k] for k in ("tenant","role","incident","machineId","nodeName"))
                and live["pvcUid"] == result["targetLivePvcUid"]
                and live["pvName"] == result["targetLivePV"]
                and all(live[k] != cfg[k] for k in ("pvcUid","pvUid","pvName","lvUuid","mount")),
                "staging_live_target_identity_mismatch")
        primary_path,live_path=Path(cfg["mount"]),Path(live["mount"])
        require(primary_path not in live_path.parents and live_path not in primary_path.parents,
                "staging_live_target_identity_mismatch")
    status = witness.call({"tenant": cfg["tenant"], "action": "status"})
    repair = status.get("repair")
    require(status["generation"] == identity["generation"] and repair
            and repair["operation"] == operation and repair["targetPvcUid"] == cfg["pvcUid"]
            and repair["targetRole"] == cfg["role"]
            and repair["state"] in ("authorized", "ticket_issued", "staged_verified")
            and status["writerFence"]["phase"] == "frozen", "staging_repair_not_current")
    if live is not None:
        plan=status["writerFence"]["freeze"].get("plan")
        require(plan == {"targetRole":"sync","targetPvcUid":cfg["pvcUid"],
                         "targetLivePvcUid":live["pvcUid"],"generation":identity["generation"],
                         "anchorDigest":status["anchorDigest"]},
                "staging_live_plan_mismatch")
    raw=Path(mountinfo).read_text()
    primary=verify_target(kube,storage_inventory,identity,cfg,lvm,raw)
    if live is not None:
        other=verify_target(kube,storage_inventory,identity,live,lvm,raw)
        entries=mount_entries(raw)
        require(primary["device"]!=other["device"] and primary["mountId"]!=other["mountId"]
                and all(sum(e["device"]==m["device"] for e in entries)==1
                        for m in (primary,other)), "staging_live_mount_alias")
        require(witness.call({"tenant":cfg["tenant"],"action":"status"})==status,
                "staging_pair_witness_changed")
        primary["live"]={**other,"pvcUid":live["pvcUid"]}
    return primary


def verify_pv(kube, storage_inventory, identity, cfg):
    pv = kube.get("/api/v1/persistentvolumes/" + cfg["pvName"])
    where = mapping(pv, storage_inventory[1])
    node = storage_inventory[1].get(cfg["nodeName"])
    require(node and node["cloud"] == identity["target_cloud"] and where
            and where[0] == cfg["nodeName"] and metadata(pv).get("uid") == cfg["pvUid"]
            and metadata(pv).get("name") == cfg["pvName"]
            and not metadata(pv).get("deletionTimestamp")
            and pv["spec"]["local"]["path"] == cfg["mount"]
            and pv["spec"]["claimRef"]["uid"] == cfg["pvcUid"]
            and pv["status"]["phase"] == "Bound", "staging_pv_or_host_mapping_mismatch")
    return pv


def verify_target(kube, storage_inventory, identity, cfg, lvm, raw):
    verify_pv(kube, storage_inventory, identity, cfg)
    # The trusted host has already provisioned/tagged the exact LV for this
    # PVC. Never derive a device from a mutable major:minor alone.
    lv_cfg = {"tenant": cfg["tenant"], "role": cfg["role"],
              "volumes": {cfg["pvcUid"]: {k: cfg[k] for k in ("vgName", "vgUuid", "lvUuid")}}}
    state = lvm.inspect(lv_cfg, cfg["pvcUid"])
    mounted = verify_mount(Path(cfg["mount"]), state, raw)
    return {"mount": cfg["mount"], **mounted}
