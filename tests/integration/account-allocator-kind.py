#!/usr/bin/env python3
"""Real final static PVC allocation and admission; no host mounts or real data."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/"server/integrity"), str(ROOT/"server/storage-controller")]
import account_allocator as a
import account_coordinator as coordinator
import account_host
from unittest.mock import patch
from account_alias import derive_alias
from recovery_crypto import RecoveryError
from kube_client import Kube

CLASS = "gtmd-ci-account"
ACTOR = "system:serviceaccount:gtm-system:gtm-account-allocator"
HOST = "system:serviceaccount:gtm-system:gtm-account-host-reader"
POLICIES = ["gtmd-account-bootstrap-namespace", "gtmd-account-bootstrap-no-writers",
            "gtmd-account-bootstrap-claims"]


def run(*args, data=None, check=True):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if check and p.returncode:
        raise RuntimeError(p.stderr.decode(errors="replace"))
    return p


def k(*args, **kw):
    return run("kubectl", *args, **kw)


def get(*args):
    return json.loads(k(*args, "-o", "json").stdout)


def create(obj, actor=None):
    k(*(["--as="+actor] if actor else []), "create", "-f", "-", data=json.dumps(obj).encode())


def deny(args, reason, data=None):
    deadline = time.monotonic() + 30
    while True:
        p = k(*args, data=data, check=False)
        if p.returncode and reason in p.stderr.decode(errors="replace"):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(p.stderr.decode(errors="replace"))
        time.sleep(.5)


def main():
    tenant = "gtm-" + uuid.uuid4().hex
    alias = derive_alias("ci@example.invalid", b"a"*32)
    nodes = get("get", "nodes")["items"]
    assert len(nodes) >= 2
    inv = {"storageClasses": [CLASS], "nodes": []}
    for i, n in enumerate(nodes[:2]):
        m = n["metadata"]
        inv["nodes"].append({"name": m["name"], "uid": m["uid"],
                             "hostname": m["labels"]["kubernetes.io/hostname"],
                             "cloud": "a" if i == 0 else "b",
                             "disks": [{"id": str(i+1)*24, "mount": "/tmp/gtmd-account-ci-"+str(i)}]})
    ns = inv["nodes"]
    cfg = a.inventory(inv)
    names = ["ci-account-sync", "ci-account-history", "ci-account-live", "ci-account-small",
             "ci-account-wrong-cloud"]
    requests = {"sync-data": a.size("2Gi"), "history-data": a.size("2Gi"),
                "sync-live": a.size("1Gi")}

    def pv(name, i, cap):
        n = ns[i]
        return {"apiVersion": "v1", "kind": "PersistentVolume",
                "metadata": {"name": name, "labels": {a.POOL: "true"},
                             "annotations": {"gtmd.io/node": n["name"], "gtmd.io/node-uid": n["uid"],
                                             "gtmd.io/disk-id": n["disks"][0]["id"]}},
                "spec": {"storageClassName": CLASS, "capacity": {"storage": cap},
                         "accessModes": ["ReadWriteOnce"], "persistentVolumeReclaimPolicy": "Retain",
                         "local": {"path": n["disks"][0]["mount"]+"/"+name},
                         "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                             {"key": "kubernetes.io/hostname", "operator": "In",
                              "values": [n["hostname"]]}]}]}}}}

    class Reservation:
        # Alias CAS/mTLS itself is covered in witness-etcd.sh; this fixture
        # only supplies the current private reservation to the real binder.
        def __init__(self):
            self.state = {"state": "pending", "tenant": tenant,
                          "expiresUnix": int(time.time())+600, "routingAllowed": False}
        def call(self, request):
            assert request == {"action":"alias-status", "alias":alias}
            return dict(self.state)

    try:
        k("create", "namespace", "gtm-storage-reports", check=False)
        for n in ns:
            now = time.time()
            obj = {"apiVersion":"v1", "kind":"ConfigMap",
                   "metadata":{"namespace":"gtm-storage-reports", "name":n["name"],
                               "annotations":{"gtmd.io/node-uid":n["uid"]}},
                   "data":{"report.json":json.dumps({"node":n["name"], "nodeUid":n["uid"],
                           "inventoryOk":True, "checkedUnix":now,
                           "disks":[{"id":n["disks"][0]["id"], "state":"healthy", "checkedUnix":now}]})}}
            k("apply", "-f", "-", data=json.dumps(obj).encode())
        create({"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":CLASS},
                "provisioner":"kubernetes.io/no-provisioner","volumeBindingMode":"Immediate"})
        manifest = run("helm", "template", "gtm", str(ROOT/"infrastructure/helm/gtm-controlplane"),
                       "--show-only", "templates/account-allocator.yaml",
                       "--set", "accountAllocator.enabled=true",
                       "--set", "accountAllocator.storageClass="+CLASS).stdout
        k("apply", "-f", "-", data=manifest)
        # Admission must actually reject a bypass, not merely be rendered.
        deny(["create","--dry-run=server","-f","-"], "GTMD bootstrap namespace must be created",
             json.dumps(a.namespace_spec(tenant,alias)).encode())
        deny(["--as="+ACTOR,"create","namespace","default-invalid-ci","--dry-run=server"],
             "GTMD account allocator may only create marked namespaces")
        assert k("auth","can-i","patch","pv","--as="+ACTOR,check=False).stdout.strip() == b"no"
        assert k("auth","can-i","create","pods","-n",tenant,"--as="+ACTOR,check=False).stdout.strip() == b"no"
        for resource in ("namespaces", "persistentvolumeclaims", "pods", "pv", "secrets"):
            assert k("auth","can-i","create",resource,"--as="+HOST,check=False).stdout.strip() == b"no"
        assert k("auth","can-i","get","secrets","--as="+HOST,check=False).stdout.strip() == b"no"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            kc = json.loads(k("config","view","--raw","--minify","-o","json").stdout)["clusters"][0]["cluster"]
            ca,token = root/"ca",root/"token"
            ca.write_bytes(base64.b64decode(kc["certificate-authority-data"]))
            token.write_bytes(k("-n","gtm-system","create","token","gtm-account-allocator","--duration=10m").stdout)
            api = Kube(kc["server"],str(ca),str(token))
            witness = Reservation()
            def reconcile(apply=True):
                return a.reconcile(api,witness,cfg,CLASS,tenant,alias,
                                   {"sync":"a","history":"b"},requests,apply=apply)
            assert reconcile()["state"] == "waiting_for_capacity"
            assert k("get","namespace",tenant,check=False).returncode != 0
            for n,i,cap in [(names[0],0,"2Gi"),(names[1],1,"2Gi"),
                            (names[3],0,"512Mi"),(names[4],1,"1Gi")]:
                create(pv(n,i,cap))
            for n in [names[0],names[1],names[3],names[4]]:
                k("wait","--for=jsonpath={.status.phase}=Available","pv/"+n,"--timeout=60s")
            assert reconcile()["state"] == "waiting_for_capacity"
            create(pv(names[2],0,"1Gi"))
            k("wait","--for=jsonpath={.status.phase}=Available","pv/"+names[2],"--timeout=60s")
            plan = reconcile(False)
            assert plan["state"] == "allocation_required"
            assert plan["candidatePVs"] == {"sync-data":names[0],"history-data":names[1],"sync-live":names[2]}
            assert k("get","namespace",tenant,check=False).returncode != 0
            witness.state["state"] = "expired_pending"
            try:
                reconcile()
                raise AssertionError("expired alias allocated")
            except RecoveryError as exc:
                assert str(exc) == "account_allocation_reservation_not_pending"
            witness.state["state"] = "pending"
            # Simulate interruption after the first native claim, not a second store.
            create(a.namespace_spec(tenant,alias), ACTOR)
            chosen = get("get","pv",names[0])
            first = a.claim_spec(tenant,alias,"sync-data",chosen,CLASS,requests["sync-data"])
            create(first, ACTOR)
            k("-n",tenant,"wait","--for=jsonpath={.status.phase}=Bound","pvc/sync-data","--timeout=60s")
            first_uid = get("-n",tenant,"get","pvc","sync-data")["metadata"]["uid"]
            result = reconcile()
            assert result["state"] in ("waiting_for_binding","allocated")
            for c in requests:
                k("-n",tenant,"wait","--for=jsonpath={.status.phase}=Bound","pvc/"+c,"--timeout=60s")
            result = reconcile()
            assert result["state"] == "allocated" and not result["activationAllowed"]
            assert not result["physicalMountVerified"]
            assert result == reconcile() == reconcile(False)
            host_token = root/"host-token"
            host_token.write_bytes(k("-n","gtm-system","create","token","gtm-account-host-reader",
                                     "--duration=10m").stdout)
            host_api = Kube(kc["server"],str(ca),str(host_token))
            assert a.reconcile(host_api,witness,cfg,CLASS,tenant,alias,
                               {"sync":"a","history":"b"},requests,apply=False) == result
            b = result["bindings"]
            assert b["sync-data"]["pvcUid"] == first_uid
            assert b["sync-data"]["nodeUid"] == b["sync-live"]["nodeUid"] != b["history-data"]["nodeUid"]
            assert len({v["pvUid"] for v in b.values()}) == 3
            deny(["annotate","namespace",tenant,a.MARKER+"-","--dry-run=server"],
                 "GTMD bootstrap namespace marker is immutable")
            deny(["-n",tenant,"delete","pvc","sync-data","--dry-run=server"],
                 "GTMD bootstrap claims cannot be deleted")
            deny(["-n",tenant,"annotate","pvc","sync-data",a.PV_UID+"=changed","--overwrite","--dry-run=server"],
                 "GTMD bootstrap claim binding is immutable")
            pod = {"apiVersion":"v1","kind":"Pod","metadata":{"name":"probe","namespace":tenant},
                   "spec":{"containers":[{"name":"probe","image":"invalid.example/probe"}]}}
            deny(["create","--dry-run=server","-f","-"],"GTMD account bootstrap is host-only",
                 json.dumps(pod).encode())
            misuse = a.claim_spec("default",alias,"sync-data",chosen,CLASS,requests["sync-data"])
            deny(["create","--dry-run=server","-f","-"],"GTMD account pool is reserved",
                 json.dumps(misuse).encode())
            assert get("-n",tenant,"get","pods")["items"] == []
            assert get("get","pv",names[3])["status"]["phase"] == "Available"
            # Derive each role's trusted configuration without a per-tenant
            # inventory. The real binder identifies each pinned static slot.
            machine="a"*32
            for role,i in (("sync",0),("history",1)):
                slots={}
                for claim, binding in b.items():
                    if a.ROLES[claim] != role:
                        continue
                    p=get("get","pv",get("-n",tenant,"get","pvc",claim)["spec"]["volumeName"])
                    slots[binding["pvUid"]]={"pvName":p["metadata"]["name"],
                        "mount":p["spec"]["local"]["path"],"vgName":"gtmd-ci",
                        "vgUuid":"000000-0000-0000-0000-0000-0000-000000"}
                pool={"role":role,"machineId":machine,"nodeName":ns[i]["name"],
                      "storageClass":CLASS,"clouds":{"sync":"a","history":"b"},"requests":requests,
                      "slots":slots,"sourceUrlTemplate":"https://"+role+".invalid/{tenant}/repo.git"}
                request={"tenant":tenant,"alias":alias}
                derived=account_host.pool_config(host_api,witness,cfg,pool,request,machine)
                assert set(derived["volumes"])=={c for c in requests if a.ROLES[c]==role}
                assert all(v["lvUuid"] is None and v["pvcUid"]==b[c]["pvcUid"]
                           for c,v in derived["volumes"].items())
                try:
                    account_host.pool_config(host_api,witness,cfg,{**pool,"slots":{}},request,machine)
                    raise AssertionError("unpinned pool slot accepted")
                except RecoveryError as exc:
                    assert str(exc)=="account_pool_slot_not_pinned"
                wrong={k:{**v,"mount":"/unexpected"} for k,v in slots.items()}
                try:
                    account_host.pool_config(host_api,witness,cfg,{**pool,"slots":wrong},request,machine)
                    raise AssertionError("substituted host path accepted")
                except RecoveryError as exc:
                    assert str(exc)=="staging_pv_or_host_mapping_mismatch"
            # Keep actual native PVC allocation/guards in the coordinator.
            # The SSH endpoints and witness here are fixtures; independent
            # mTLS/watermark and native LVM checks run in their own jobs.
            hosts={b[role+"-data"]["nodeUid"]:{"destination":"gtmd@"+role+".invalid",
                   "identityFile":role+"-key","knownHostsFile":role+"-known"}
                   for role in ("sync","history")}
            coord_cfg={"storageClass":CLASS,"clouds":{"sync":"a","history":"b"},
                       "requests":requests,"hosts":hosts}
            class Enrollment:
                state=None
                def call(self,request,*,missing_ok=False):
                    if request["action"]=="status":
                        assert missing_ok or self.state is not None
                        return self.state
                    assert request["action"]=="account-enroll" and self.state is None
                    assert request["tenant"]==tenant and request["alias"]==alias
                    self.state={"tenant":tenant,"generation":0,"activationAllowed":False,
                        "writerFence":None,"trustDigest":"f"*64,
                        "accountEnrollment":{"alias":alias,"allocations":{
                            role:proof["payload"] for role,proof in request["allocations"].items()}}}
                    return {"tenant":tenant,"state":"account_trust_enrolled","generation":0,
                            "trustDigest":"f"*64,"activationAllowed":False}
            enrollment=Enrollment()
            calls=[]
            def remote(host,t,a_value):
                assert t==tenant and a_value==alias
                role=host["destination"].split("@")[1].split(".")[0]
                calls.append(role)
                claim={"kind":"account_repo_allocation","tenant":t,"alias":a_value,
                       "role":role,"emptyBareGit":True,"writersAbsent":True,**b[role+"-data"]}
                if role=="sync":
                    claim.update(schema=2,livePvcUid=b["sync-live"]["pvcUid"])
                return {"payload":claim,"signature":"fixture"}
            def wrong(host,t,a_value):
                proof=remote(host,t,a_value)
                proof["payload"]["pvcUid"]="wrong"
                return proof
            with patch.object(coordinator,"host_command",return_value=["ssh"]):
                try:
                    coordinator.enroll(api,witness,enrollment,cfg,coord_cfg,tenant,alias,remote=wrong)
                    raise AssertionError("incorrect host proof accepted")
                except RecoveryError as exc:
                    assert str(exc)=="account_host_proof_binding_mismatch"
                assert enrollment.state is None and calls==["sync"]
                calls.clear()
                def wrong_live(host,t,a_value):
                    proof=remote(host,t,a_value)
                    proof["payload"]["livePvcUid"]=b["history-data"]["pvcUid"]
                    return proof
                try:
                    coordinator.enroll(api,witness,enrollment,cfg,coord_cfg,tenant,alias,remote=wrong_live)
                    raise AssertionError("incorrect live PVC proof accepted")
                except RecoveryError as exc:
                    assert str(exc)=="account_host_proof_binding_mismatch"
                assert enrollment.state is None and calls==["sync"]
                calls.clear()
                answer=coordinator.enroll(api,witness,enrollment,cfg,coord_cfg,tenant,alias,remote=remote)
                assert answer["state"]=="account_trust_enrolled" and not answer["activationAllowed"]
                assert calls==["sync","history"]
                assert coordinator.enroll(api,witness,enrollment,cfg,coord_cfg,tenant,alias,remote=remote)==answer
                assert calls==["sync","history"] # lost ACK: status, not new host proofs
                assert reconcile(False)==result
                class Bound:
                    def call(self,request):
                        return {"tenant":tenant,"state":"bound","expiresUnix":1,"routingAllowed":False}
                def bound(apply=False):
                    return coordinator.reconcile(api,Bound(),cfg,CLASS,tenant,alias,
                        coord_cfg["clouds"],requests,apply=apply,bound_only=True)
                assert bound()==result
                try:
                    bound(True)
                    raise AssertionError("bound alias allowed allocation")
                except RecoveryError as exc:
                    assert str(exc)=="account_bound_allocation_read_only"
            print("PASS: pending alias, final PVCs, actual binder, independent role placement, interrupted retry and writer admission denied; coordinator drives exact bindings and no re-sign after enrollment.")
    finally:
        k("delete","validatingadmissionpolicybinding",*POLICIES,"--ignore-not-found",check=False)
        k("delete","validatingadmissionpolicy",*POLICIES,"--ignore-not-found",check=False)
        k("delete","namespace",tenant,"--ignore-not-found","--wait=false",check=False)
        k("delete","pv",*names,"--ignore-not-found","--wait=false",check=False)
        k("delete","storageclass",CLASS,"--ignore-not-found",check=False)


if __name__ == "__main__":
    main()
