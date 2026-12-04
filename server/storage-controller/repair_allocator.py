#!/usr/bin/env python3
"""One-shot repair allocation using the native static Kubernetes PV binder.

No PV mutation, dynamic provisioning, new database, daemon, pod, deletion,
or activation. Freeze first; reserve the isolated staging claim(s) per incident.
The existing witness stores the immutable target UID set after binding.
"""
import argparse
import json
from pathlib import Path, PurePosixPath
import time

from controller import inventory, mapping, report_states, metadata, ident, name, reserve_patch
from recovery_binding import bound, size
from kube_client import Kube, ApiError
from recovery_crypto import RecoveryError, digest, decode, read, verify
from recovery_witness import require, TENANT, ROLES, identifier
from writer_fence import identity
from witness_client import Client

NAMESPACE = "gtm-recovery"
SPARE = "gtmd.io/repair-spare"
PREFIX = "gtmd.io/"


def get_optional(api, path):
    try:
        return api.get(path)
    except ApiError as exc:
        if exc.code != 404:
            raise
        return None


def claim_path(tenant, claim):
    return "/api/v1/namespaces/" + tenant + "/persistentvolumeclaims/" + claim


def freeze_status(witness, public, tenant, incident, apply):
    def call(action, **fields):
        return witness.call({"tenant": tenant, "action": action, **fields})
    s = call("status")
    f = s.get("writerFence")
    require(f and f["phase"] in ("open", "freezing", "frozen"), "writer_fencing_not_enrolled")
    if f["phase"] == "open":
        if not apply:
            return None, s
        # Before touching storage or waiting for capacity.
        call("freeze-writers", incident=incident)
        s = call("status")
        f = s["writerFence"]
    envelope = call("resume-freeze")
    ch = verify(envelope, public)
    require(ch["schema"] == 1 and ch["kind"] == "writer_freeze"
            and ch["tenant"] == tenant and ch["incident"] == incident
            and ch["epoch"] == f["epoch"] and ch == f["freeze"]["challenge"]
            and f["phase"] in ("freezing", "frozen")
            and set(ch["writers"]) == set(ROLES)
            and all(identity(v) == f["writers"][role] for role, v in ch["writers"].items()),
            "active_freeze_identity_mismatch")
    return ch, s


def source_context(api, config, tenant, role, ch, *, live=False):
    classes, nodes = config
    enrolled = ch["writers"][role]
    other = ch["writers"]["history" if role == "sync" else "sync"]
    old_nodes = [n for n in nodes.values() if n["uid"] == enrolled["nodeUid"]]
    other_nodes = [n for n in nodes.values() if n["uid"] == other["nodeUid"]]
    require(len(old_nodes) == len(other_nodes) == 1 and old_nodes[0]["cloud"] != other_nodes[0]["cloud"],
            "replica_cloud_inventory_mismatch")
    old = old_nodes[0]
    claim_name = "sync-live" if live else role + "-data"
    claim = api.get(claim_path(tenant, claim_name))
    require(metadata(claim).get("name") == claim_name
            and metadata(claim).get("uid") in enrolled["pvcUids"], "original_claim_identity_mismatch")
    pv_name = claim["spec"]["volumeName"]
    require(name(pv_name), "invalid_original_pv")
    pv = api.get("/api/v1/persistentvolumes/" + pv_name)
    bound(claim, pv, tenant)
    where = mapping(pv, nodes)
    spec = pv["spec"]
    require(where and where[0] == old["name"] and spec["storageClassName"] in classes
            and spec.get("accessModes") == ["ReadWriteOnce"]
            and spec.get("volumeMode", "Filesystem") == "Filesystem",
            "original_volume_mapping_mismatch")
    capacity = size(spec["capacity"]["storage"])
    require(capacity > 0, "invalid_original_capacity")
    return old, where[1], capacity, metadata(claim)["uid"]


def compatible(api, config, repair_class, context, pv, volumes, now, health_cache=None):
    classes, nodes = config
    old, old_disk, capacity, _ = context
    m, spec = metadata(pv), pv["spec"]
    where = mapping(pv, nodes)
    if not (where and where[0] != old["name"] and where[1] != old_disk
            and nodes[where[0]]["cloud"] == old["cloud"]
            and spec.get("storageClassName") == repair_class
            and spec.get("persistentVolumeReclaimPolicy") == "Retain"
            and spec.get("accessModes") == ["ReadWriteOnce"]
            and spec.get("volumeMode", "Filesystem") == "Filesystem"
            and m.get("labels", {}).get(SPARE) == "true" and m.get("uid")
            and name(ident(pv)) and not m.get("deletionTimestamp")
            and size(spec["capacity"]["storage"]) >= capacity):
        return False
    # Reuse one health sample per candidate node during selection. Recheck
    # independently after creation/binding. No new polling service.
    node = nodes[where[0]]
    cache = {} if health_cache is None else health_cache
    if node["name"] not in cache:
        live = get_optional(api, "/api/v1/nodes/" + node["name"])
        report = get_optional(api, "/api/v1/namespaces/gtm-storage-reports/configmaps/" + node["name"])
        cache[node["name"]] = (report_states(node, live, report, now) if live
            and not metadata(live).get("deletionTimestamp") and not live.get("spec", {}).get("unschedulable") else {})
    if cache[node["name"]].get(where[1]) != "healthy":
        return False
    # Never use two local PV definitions of overlapping paths on one node.
    path = PurePosixPath(spec["local"]["path"])
    for v in volumes:
        if metadata(v).get("uid") == m["uid"]:
            continue
        loc = mapping(v, nodes)
        other_path = v.get("spec", {}).get("local", {}).get("path")
        if other_path and (loc is None or loc[0] == where[0]):
            p = PurePosixPath(other_path)
            if p == path or p in path.parents or path in p.parents:
                return False
    return True


def claim_spec(pv, tenant, role, ch, context, repair_class, *, live=False):
    _, _, capacity, old_uid = context
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "repair-" + digest(ch)[:32] + ("-live" if live else ""), "namespace": NAMESPACE,
                         "annotations": {PREFIX+"tenant": tenant, PREFIX+"role": role,
                                         PREFIX+"freeze-digest": digest(ch),
                                         PREFIX+"old-pvc-uid": old_uid,
                                         PREFIX+"target-pv-uid": metadata(pv)["uid"]}},
            "spec": {"storageClassName": repair_class, "volumeName": ident(pv),
                     "volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"],
                     "selector": {"matchLabels": {SPARE: "true"}},
                     "resources": {"requests": {"storage": str(capacity)}}}}


def validate_claim(actual, expected):
    m, s = metadata(actual), actual["spec"]
    em, es = expected["metadata"], expected["spec"]
    require(m.get("name") == em["name"] and m.get("namespace") == NAMESPACE
            and m.get("uid") and not m.get("deletionTimestamp")
            and all(m.get("annotations", {}).get(k) == v for k, v in em["annotations"].items())
            and s.get("storageClassName") == es["storageClassName"]
            and s.get("volumeName") == es["volumeName"]
            and s.get("volumeMode", "Filesystem") == "Filesystem"
            and s.get("accessModes") == es["accessModes"]
            and s.get("selector") == es["selector"]
            and not s.get("dataSource") and not s.get("dataSourceRef")
            and size(s["resources"]["requests"]["storage"]) == size(es["resources"]["requests"]["storage"]),
            "repair_claim_identity_mismatch")


def validate_target(api, config, repair_class, tenant, role, ch, context,
                    actual, pv, volumes, now, *, live=False):
    expected = claim_spec(pv, tenant, role, ch, context, repair_class, live=live)
    validate_claim(actual, expected)
    require(compatible(api, config, repair_class, context, pv, volumes, now),
            "target_volume_no_longer_eligible")
    uid = metadata(actual)["uid"]
    ref = pv["spec"].get("claimRef") or {}
    if ref:
        require(ref.get("namespace") == NAMESPACE and ref.get("name") == ident(actual)
                and ref.get("uid") in (None, "", uid), "target_volume_claim_conflict")
    phase = actual.get("status", {}).get("phase", "Pending")
    if phase != "Bound" or pv["status"]["phase"] != "Bound":
        require(phase == "Pending" and pv["status"]["phase"] in ("Available", "Bound"),
                "repair_binding_failed")
        return False
    bound(actual, pv, NAMESPACE)
    return True


def reconcile(api, witness, public, config, repair_class, tenant, incident, role, *,
              apply=False, now=time.time):
    require(isinstance(tenant, str) and TENANT.fullmatch(tenant) and identifier(incident)
            and role in ROLES, "invalid_repair_request")
    ch, status = freeze_status(witness, public, tenant, incident, apply)
    if ch is None:
        return {"state": "freeze_required", "activationAllowed": False}
    def result(state, **extra):
        return {"state": state, "tenant": tenant, "incident": incident, "role": role,
                "epoch": ch["epoch"], "activationAllowed": False, **extra}
    if not status["generation"] or not status["anchorDigest"]:
        return result("waiting_for_anchor")
    require(name(repair_class) and repair_class in config[0], "invalid_repair_storage_class")
    sc = api.get("/apis/storage.k8s.io/v1/storageclasses/" + repair_class)
    require(sc["provisioner"] == "kubernetes.io/no-provisioner"
            and sc.get("volumeBindingMode") == "Immediate", "repair_class_must_be_static_immediate")
    enrolled = ch["writers"][role]["pvcUids"]
    require(len(enrolled) in ((1, 2) if role == "sync" else (1,)), "unexpected_writer_claims")
    split = role == "sync" and len(enrolled) == 2
    contexts = [source_context(api, config, tenant, role, ch)]
    if split:
        contexts.append(source_context(api, config, tenant, role, ch, live=True))
    require({c[3] for c in contexts} == set(enrolled), "original_claim_set_mismatch")
    claim_name = "repair-" + digest(ch)[:32]
    names = [claim_name] + ([claim_name+"-live"] if split else [])
    paths = [claim_path(NAMESPACE, n) for n in names]
    claims = [get_optional(api, path) for path in paths]
    plan = status["writerFence"]["freeze"].get("plan")
    def targets():
        return dict(zip(["targetPvcUid","targetLivePvcUid"], [metadata(c)["uid"] for c in claims]))
    def match_plan(value):
        require(all(c is not None for c in claims)
                and value == {"targetRole":role, "generation":status["generation"],
                              "anchorDigest":status["anchorDigest"], **targets()},
                "existing_repair_plan_conflict")
    if plan:
        match_plan(plan)
    require(not split or claims[1] is None or claims[0] is not None,
            "incomplete_repair_claim_pair")
    volumes = list(api.list("/api/v1/persistentvolumes"))
    candidates = sorted((pv for pv in volumes if reserve_patch(pv)
                         and pv["spec"].get("storageClassName") == repair_class),
                        key=lambda v: (size(v["spec"]["capacity"]["storage"]), ident(v)))
    cache = {}
    choices = []
    for i, (context, actual) in enumerate(zip(contexts, claims)):
        if actual is not None:
            pv_name = actual["spec"]["volumeName"]
            require(name(pv_name), "invalid_repair_pv")
            pv = api.get("/api/v1/persistentvolumes/" + pv_name)
            validate_target(api, config, repair_class, tenant, role, ch, context,
                            actual, pv, volumes, now(), live=i==1)
            choices.append([pv])
        else:
            choices.append([v for v in candidates if compatible(api, config, repair_class, context,
                            v, volumes, now(), cache)])
    def pair_ok(a, b):
        # The same replacement pod needs both volumes on the same node;
        # separate LVs may intentionally share one physical disk pool.
        return (metadata(a)["uid"] != metadata(b)["uid"]
                and mapping(a, config[1])[0] == mapping(b, config[1])[0])
    if split:
        chosen = next(([a,b] for a in choices[0] for b in choices[1] if pair_ok(a,b)), None)
    else:
        chosen = choices[0][:1] or None
    if chosen is None:
        require(not all(c is not None for c in claims), "repair_target_pair_mismatch")
        return result("waiting_for_capacity")
    missing = [i for i,c in enumerate(claims) if c is None]
    if missing and not apply:
        return result("allocation_required", candidatePV=ident(chosen[0]),
                      **({"candidateLivePV":ident(chosen[1])} if split else {}))
    # Deterministic names, primary before live. Never replace a reservation
    # after a lost reply. No witness plan until both native bindings pass.
    for i in missing:
        expected = claim_spec(chosen[i], tenant, role, ch, contexts[i], repair_class, live=i==1)
        try:
            api.request("POST", "/api/v1/namespaces/" + NAMESPACE + "/persistentvolumeclaims", expected)
        except ApiError as exc:
            if exc.code != 409:
                raise
        claims[i] = api.get(paths[i])
        validate_claim(claims[i], expected)
    # Re-read both objects and all PVs, including any binding/name conflicts.
    claims = [api.get(path) for path in paths]
    volumes = list(api.list("/api/v1/persistentvolumes"))
    actual_pvs = []
    ready = []
    for i,c in enumerate(claims):
        pv_name = c["spec"]["volumeName"]
        require(name(pv_name), "invalid_repair_pv")
        pv = api.get("/api/v1/persistentvolumes/" + pv_name)
        require(metadata(pv)["uid"] == metadata(chosen[i])["uid"], "repair_target_changed")
        actual_pvs.append(pv)
        ready.append(validate_target(api, config, repair_class, tenant, role, ch, contexts[i],
                                     c, pv, volumes, now(), live=i==1))
    require(not split or (pair_ok(*actual_pvs) and len(set(targets().values()))==2),
            "repair_target_pair_mismatch")
    if not all(ready):
        require(plan is None, "existing_repair_plan_conflict")
        return result("waiting_for_binding", **targets())
    latest, state = freeze_status(witness, public, tenant, incident, False)
    require(latest == ch and state["generation"] == status["generation"]
            and state["anchorDigest"] == status["anchorDigest"], "freeze_changed_during_allocation")
    existing = state["writerFence"]["freeze"].get("plan")
    if existing:
        match_plan(existing)
    elif apply:
        witness.call({"tenant":tenant, "action":"plan-repair", "incident":incident,
                      "targetRole":role, **targets()})
        latest, state = freeze_status(witness, public, tenant, incident, False)
        require(latest == ch, "freeze_changed_during_allocation")
        match_plan(state["writerFence"]["freeze"]["plan"])
    return result("allocated" if existing or apply else "binding_verified",
                  **targets(), targetNamespace=NAMESPACE, targetPV=ident(actual_pvs[0]),
                  **({"targetLivePV":ident(actual_pvs[1])} if split else {}),
                  physicalMountVerified=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory", "repair-class", "tenant", "incident", "role",
                  "kube-endpoint", "kube-ca", "kube-token", "witness-endpoint",
                  "witness-ca", "witness-cert", "witness-key", "witness-public"):
        p.add_argument("--"+field, required=True)
    p.add_argument("--apply-development-allocation", action="store_true")
    a = p.parse_args()
    try:
        result = reconcile(Kube(a.kube_endpoint, a.kube_ca, a.kube_token),
                           Client(a.witness_endpoint, a.witness_ca, a.witness_cert, a.witness_key),
                           a.witness_public, inventory(decode(read(a.inventory))), a.repair_class,
                           a.tenant, a.incident, a.role, apply=a.apply_development_allocation)
        print(json.dumps(result, separators=(",", ":")))
    except (RecoveryError, ApiError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(json.dumps({"state": "blocked", "reason": str(exc) if isinstance(exc, (RecoveryError, ValueError))
                          else type(exc).__name__, "activationAllowed": False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
