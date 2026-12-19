#!/usr/bin/env python3
"""Allocate the final account PVCs before any tenant workload exists.

One-shot coordinator operation, using the existing witness reservation,
trusted storage inventory and native static PV binder. No PV mutation,
temporary account store, workload, deletion or enrollment signature.
Run only with the account-allocator admission policies installed.
"""
import argparse
from itertools import product
import json
from pathlib import Path
import time

from controller import inventory, mapping, metadata, ident, name, reserve_patch, report_states, overlapping_local_path
from recovery_binding import bound, size
from kube_client import Kube, ApiError
from recovery_crypto import RecoveryError
from recovery_witness import TENANT, require
from account_alias import check_alias
from witness_client import Client

MARKER = "gtmd.io/account-bootstrap-alias"
POOL = "gtmd.io/account-pool"
PV_UID = "gtmd.io/target-pv-uid"
ROLES = {"sync-data": "sync", "sync-live": "sync", "history-data": "history"}


def optional(api, path):
    try:
        return api.get(path)
    except ApiError as exc:
        if exc.code != 404:
            raise
        return None


def namespace_spec(tenant, alias):
    return {"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": tenant,
                         "labels": {"gtm.io/managed": "true", "gtm.io/tenant": tenant},
                         "annotations": {MARKER: alias}}}


def namespace_guard(api, tenant, alias, *, gated_plan=None, released=False):
    ns = api.get("/api/v1/namespaces/" + tenant)
    m = metadata(ns)
    require(m.get("name") == tenant and m.get("uid") and not m.get("deletionTimestamp")
            and m.get("annotations", {}).get(MARKER) == alias
            and m.get("labels", {}).get("gtm.io/managed") == "true"
            and m.get("labels", {}).get("gtm.io/tenant") == tenant,
            "account_namespace_binding_mismatch")
    require(not list(api.list("/apis/apps/v1/namespaces/" + tenant + "/statefulsets")),
            "account_writers_present")
    if gated_plan is None:
        require(not list(api.list("/api/v1/namespaces/" + tenant + "/pods")),
                "account_writers_present")
    else:
        from account_workload import paired_workloads
        paired_workloads(api,tenant,gated_plan,released=released)
    return m["uid"]


def reservation_guard(witness, tenant, alias, now, *, bound_only=False):
    state = witness.call({"action": "alias-status", "alias": alias})
    if bound_only:
        require(state.get("tenant") == tenant and state.get("state") == "bound"
                and state.get("routingAllowed") is False, "account_allocation_alias_not_bound")
        return state
    require(state.get("tenant") == tenant and state.get("state") == "pending"
            and type(state.get("expiresUnix")) is int and now < state["expiresUnix"],
            "account_allocation_reservation_not_pending")
    return state


def pool_volume(pv, config, storage_class, cloud, capacity, volumes, health):
    classes, nodes = config
    m, s = metadata(pv), pv.get("spec", {})
    where = mapping(pv, nodes)
    if not (where and nodes[where[0]]["cloud"] == cloud and storage_class in classes
            and s.get("storageClassName") == storage_class
            and s.get("persistentVolumeReclaimPolicy") == "Retain"
            and s.get("volumeMode", "Filesystem") == "Filesystem"
            and s.get("accessModes") == ["ReadWriteOnce"]
            and m.get("labels", {}).get(POOL) == "true"
            and m.get("labels", {}).get("gtmd.io/repair-spare") != "true"
            and m.get("uid") and name(ident(pv)) and not m.get("deletionTimestamp")
            and size(s["capacity"]["storage"]) >= capacity
            and health.get(where[0], {}).get(where[1]) == "healthy"):
        return False
    return not overlapping_local_path(pv, volumes, nodes)


def claim_spec(tenant, alias, claim, pv, storage_class, capacity):
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": claim, "namespace": tenant,
                         "annotations": {MARKER: alias, PV_UID: metadata(pv)["uid"]}},
            "spec": {"storageClassName": storage_class, "volumeName": ident(pv),
                     "volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"],
                     "selector": {"matchLabels": {POOL: "true"}},
                     "resources": {"requests": {"storage": str(capacity)}}}}


def check_claim(actual, expected, pv):
    m, s = metadata(actual), actual["spec"]
    em, es = expected["metadata"], expected["spec"]
    require(m.get("name") == em["name"] and m.get("namespace") == em["namespace"]
            and m.get("uid") and not m.get("deletionTimestamp")
            and all(m.get("annotations", {}).get(k) == v for k, v in em["annotations"].items())
            and all(s.get(k) == es[k] for k in ("storageClassName", "volumeName", "volumeMode",
                                               "accessModes", "selector"))
            and not s.get("dataSource") and not s.get("dataSourceRef")
            and size(s["resources"]["requests"]["storage"]) == size(es["resources"]["requests"]["storage"]),
            "account_claim_binding_mismatch")
    ref = pv["spec"].get("claimRef") or {}
    if ref:
        require(ref.get("namespace") == em["namespace"] and ref.get("name") == em["name"]
                and ref.get("uid") in (None, "", m["uid"]), "account_claim_conflict")
    phase = actual.get("status", {}).get("phase", "Pending")
    if phase == "Bound" and pv.get("status", {}).get("phase") == "Bound":
        bound(actual, pv, em["namespace"])
        return True
    require((phase == "Pending" and pv.get("status", {}).get("phase") in ("Available", "Bound"))
            or (phase == "Bound" and pv.get("status", {}).get("phase") == "Available"),
            "account_claim_binding_failed")
    return False


def health_view(api, nodes, now):
    result = {}
    for key, node in nodes.items():
        live = optional(api, "/api/v1/nodes/" + key)
        report = optional(api, "/api/v1/namespaces/gtm-storage-reports/configmaps/" + key)
        result[key] = (report_states(node, live, report, now) if live
                       and not metadata(live).get("deletionTimestamp")
                       and not live.get("spec", {}).get("unschedulable") else {})
    return result


def choose(choices, config):
    """Choose best-fit final claims, preserving already created claims.

    Group by node before considering sync-data/sync-live pairs. Different
    clouds are required by pool_volume; no cross-provider shared mount.
    """
    nodes = config[1]
    def where(pv):
        return mapping(pv, nodes)[0]
    def cost(pv):
        return size(pv["spec"]["capacity"]["storage"]), ident(pv)
    history = sorted(choices["history-data"], key=cost)
    if not history:
        return None
    sync = sorted(choices["sync-data"], key=cost)
    if "sync-live" not in choices:
        return next(({"sync-data": a, "history-data": b} for a, b in product(sync, history)
                     if where(a) != where(b)), None)
    live_by_node = {}
    for v in sorted(choices["sync-live"], key=cost):
        live_by_node.setdefault(where(v), []).append(v)
    for a in sync:
        live = next((v for v in live_by_node.get(where(a), [])
                     if metadata(v)["uid"] != metadata(a)["uid"]), None)
        if live is not None:
            b = next((v for v in history if where(v) != where(a)), None)
            if b is not None:
                return {"sync-data": a, "sync-live": live, "history-data": b}
    return None


def reconcile(api, witness, config, storage_class, tenant, alias, clouds, requests,
              *, apply=False, clock=time.time, bound_only=False, gated_plan=None, released=False):
    require(not (apply and bound_only) and (gated_plan is None or bound_only) and (not released or gated_plan is not None),
            "account_bound_allocation_read_only")
    require(isinstance(tenant, str) and TENANT.fullmatch(tenant), "invalid_account_tenant")
    check_alias(alias)
    require(set(clouds) == {"sync", "history"} and all(name(c) for c in clouds.values())
            and clouds["sync"] != clouds["history"], "invalid_account_clouds")
    require(set(requests) in ({"sync-data", "history-data"}, set(ROLES))
            and all(type(v) is int and v > 0 for v in requests.values()),
            "invalid_account_claim_capacity")
    require(name(storage_class) and storage_class in config[0], "invalid_account_storage_class")
    sc = api.get("/apis/storage.k8s.io/v1/storageclasses/" + storage_class)
    require(sc.get("provisioner") == "kubernetes.io/no-provisioner"
            and sc.get("volumeBindingMode") == "Immediate", "account_class_must_be_static_immediate")
    initial = reservation_guard(witness, tenant, alias, clock(), bound_only=bound_only)
    ns_path = "/api/v1/namespaces/" + tenant
    claim_base = ns_path + "/persistentvolumeclaims"
    ns = optional(api, ns_path)
    ns_uid = namespace_guard(api, tenant, alias, gated_plan=gated_plan,released=released) if ns is not None else None
    actual = ({ident(c): c for c in api.list(claim_base)} if ns_uid else {})
    require(set(actual) <= set(requests), "unexpected_account_claim")
    if bound_only:
        require(ns_uid is not None and set(actual) == set(requests), "account_bound_claims_missing")
    volumes = list(api.list("/api/v1/persistentvolumes"))
    by_name = {ident(v): v for v in volumes}
    health = health_view(api, config[1], clock())
    def eligible(claim, pv):
        return pool_volume(pv, config, storage_class, clouds[ROLES[claim]],
                           requests[claim], volumes, health)
    choices = {}
    for claim in requests:
        if claim in actual:
            v = by_name.get(actual[claim]["spec"].get("volumeName"))
            require(v and eligible(claim, v), "account_volume_no_longer_eligible")
            check_claim(actual[claim], claim_spec(tenant, alias, claim, v, storage_class,
                                                  requests[claim]), v)
            choices[claim] = [v]
        else:
            choices[claim] = [v for v in volumes if reserve_patch(v) and eligible(claim, v)]
    selected = choose(choices, config)
    def result(state, **extra):
        return {"state": state, "tenant": tenant, "activationAllowed": False,
                "physicalMountVerified": False, **extra}
    if selected is None:
        require(set(actual) != set(requests), "account_claim_placement_conflict")
        return result("waiting_for_capacity")
    if not apply and set(actual) != set(requests):
        return result("allocation_required", candidatePVs={c: ident(v) for c, v in selected.items()})
    def guard():
        require(reservation_guard(witness, tenant, alias, clock(), bound_only=bound_only) == initial,
                "account_reservation_changed_during_allocation")
        if ns_uid is not None:
            require(namespace_guard(api, tenant, alias, gated_plan=gated_plan,released=released) == ns_uid, "account_namespace_changed")
    if ns_uid is None:
        guard()
        try:
            api.request("POST", "/api/v1/namespaces", namespace_spec(tenant, alias))
        except ApiError as exc:
            if exc.code != 409:
                raise
        ns_uid = namespace_guard(api, tenant, alias, gated_plan=gated_plan,released=released)
    for claim, pv in selected.items():
        expected = claim_spec(tenant, alias, claim, pv, storage_class, requests[claim])
        if claim not in actual:
            guard()
            try:
                api.request("POST", claim_base, expected)
            except ApiError as exc:
                if exc.code != 409:
                    raise
        current = api.get(claim_base + "/" + claim)
        latest = api.get("/api/v1/persistentvolumes/" + ident(pv))
        require(metadata(latest)["uid"] == metadata(pv)["uid"], "account_volume_changed")
        check_claim(current, expected, latest)
    # Re-read health, all physical mappings and the exact native claim set.
    guard()
    actual = {ident(c): c for c in api.list(claim_base)}
    require(set(actual) == set(requests), "account_claim_set_changed")
    volumes = list(api.list("/api/v1/persistentvolumes"))
    by_name = {ident(v): v for v in volumes}
    health = health_view(api, config[1], clock())
    bindings, ready = {}, []
    for claim, pv in selected.items():
        latest = by_name.get(ident(pv))
        require(latest and metadata(latest)["uid"] == metadata(pv)["uid"] and eligible(claim, latest),
                "account_volume_changed")
        ready.append(check_claim(actual[claim], claim_spec(tenant, alias, claim, pv, storage_class,
                                                           requests[claim]), latest))
        node = config[1][mapping(latest, config[1])[0]]
        bindings[claim] = {"pvcUid": metadata(actual[claim])["uid"], "pvUid": metadata(pv)["uid"],
                           "nodeUid": node["uid"], "cloud": node["cloud"]}
    require(len({v["pvcUid"] for v in bindings.values()}) == len(bindings)
            and len({v["pvUid"] for v in bindings.values()}) == len(bindings)
            and bindings["sync-data"]["nodeUid"] != bindings["history-data"]["nodeUid"]
            and ("sync-live" not in bindings or
                 bindings["sync-live"]["nodeUid"] == bindings["sync-data"]["nodeUid"]),
            "account_claim_placement_conflict")
    guard()
    return result("allocated" if all(ready) else "waiting_for_binding",
                  namespaceUid=ns_uid, bindings=bindings)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory", "storage-class", "tenant", "alias", "sync-cloud", "history-cloud",
                  "kube-endpoint", "kube-ca", "kube-token", "witness-endpoint",
                  "witness-ca", "witness-cert", "witness-key"):
        p.add_argument("--" + field, required=True)
    for field in ("sync-data", "history-data"):
        p.add_argument("--" + field, required=True)
    p.add_argument("--sync-live")
    p.add_argument("--apply-development-allocation", action="store_true")
    a = p.parse_args()
    try:
        requests = {"sync-data": size(a.sync_data), "history-data": size(a.history_data)}
        if a.sync_live is not None:
            requests["sync-live"] = size(a.sync_live)
        result = reconcile(Kube(a.kube_endpoint, a.kube_ca, a.kube_token),
                           Client(a.witness_endpoint, a.witness_ca, a.witness_cert, a.witness_key),
                           inventory(json.loads(Path(a.inventory).read_text())), a.storage_class,
                           a.tenant, a.alias, {"sync": a.sync_cloud, "history": a.history_cloud},
                           requests, apply=a.apply_development_allocation)
        print(json.dumps(result, separators=(",", ":")))
    except (RecoveryError, ApiError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(json.dumps({"state": "blocked", "reason": str(exc) if isinstance(exc, RecoveryError)
                          else type(exc).__name__, "activationAllowed": False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
