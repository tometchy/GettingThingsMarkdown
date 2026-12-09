#!/usr/bin/env python3
"""Real device-mapper/LVM test on a disposable GitHub-hosted runner.

Two linear LVs share one loop-backed PV. No physical disk, tenant data,
provider API, or existing VG is ever selected by the fixture.
"""
import base64
import struct
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "server/integrity"), str(ROOT / "server/storage-controller")]
import local_lvm_fence as f
import lvm_mount_binding as binding
import stage_mount_guard as stage_guard
import stage_runner
import account_host
from account_alias import derive_alias
from recovery_crypto import verify, age_recipient, fingerprint, public_der
import shutil
import sync_startup
from controller import inventory as storage_inventory
from recovery_crypto import RecoveryError, digest, sign


def run(*args, check=True):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if check and p.returncode:
        raise RuntimeError(" ".join(args[:3]) + ": " + p.stderr.decode(errors="replace"))
    return p


def lvm(*args, check=True):
    return run("/usr/sbin/lvm", *args, check=check)


def uid():
    return str(uuid.uuid4())


def lvm_report(vg, lv):
    result = lvm("lvs", "--reportformat", "json", "-o", "vg_uuid,lv_uuid,lv_attr",
                 vg + "/" + lv)
    return json.loads(result.stdout)["report"][0]["lv"][0]


def wait_for_device(path):
    for _ in range(30):
        if path.exists():
            return
        time.sleep(.2)
    raise AssertionError("device did not appear")


def reject(fn, expected):
    try:
        fn()
    except RecoveryError as exc:
        assert str(exc) == expected, str(exc)
    else:
        raise AssertionError("expected rejection: " + expected)


def main():
    assert os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"
    # Restrict fixture setup/cleanup to its own freshly created loop and VG.
    tenant = "gtm-" + uuid.uuid4().hex
    pvc, neighbor = uid(), uid()
    vg = "gtmd-ci-" + uuid.uuid4().hex[:12]
    name = "pvc-" + pvc
    other = "pvc-" + neighbor
    with tempfile.TemporaryDirectory(prefix="gtmd-lvm-ci-") as tmp:
        root = Path(tmp)
        backing = root / "disk"
        with backing.open("wb") as stream:
            stream.truncate(256 * 1024 * 1024)
        mount = root / "mnt"
        mount.mkdir()
        live_mount=root/"live"
        live_mount.mkdir()
        loop = run("losetup", "--find", "--show", str(backing)).stdout.decode().strip()
        made_vg = False
        try:
            assert loop.startswith("/dev/loop")
            lvm("pvcreate", "--yes", loop)
            lvm("vgcreate", vg, loop)
            made_vg = True
            lvm("lvcreate", "-L", "64M", "-n", name, "--addtag", "gtmd.tenant."+tenant,
                "--addtag", "gtmd.role.sync", "--addtag", "gtmd.pvc."+pvc, vg)
            lvm("lvcreate", "-L", "64M", "-n", other, vg)
            dev, neighbor_dev = Path("/dev")/vg/name, Path("/dev")/vg/other
            wait_for_device(dev)
            wait_for_device(neighbor_dev)
            run("mkfs.ext4", "-q", "-F", str(dev))
            run("mount", str(dev), str(mount))
            (mount/"preserve").write_bytes(b"encrypted-test-fixture")
            os.sync()
            # Real witness signature and current marker. Transport and CRI
            # are fixtures here; the previous kind job tests both separately.
            key, public = root/"key", root/"public"
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public))
            row = lvm_report(vg, name)
            cfg = {"tenant": tenant, "role": "sync", "namespaceUid": uid(),
                   "machineId": Path("/etc/machine-id").read_text().strip(),
                   "identity": {"podUid": uid(), "nodeUid": uid(), "pvcUids": [pvc]},
                   "volumes": {pvc: {"vgName": vg, "vgUuid": row["vg_uuid"], "lvUuid": row["lv_uuid"]}}}
            now = int(time.time())
            ch = {"schema": 1, "kind": "writer_freeze", "tenant": tenant, "incident": "ci-lvm",
                  "nonce": "a"*64, "previousEpoch": 1, "epoch": 2, "issuedUnix": now-10,
                  "notBeforeUnix": now-1, "writers": {"sync": cfg["identity"], "history":
                      {"podUid": uid(), "nodeUid": uid(), "pvcUids": [uid()]}}}
            class Witness:
                def call(self, request):
                    assert request == {"tenant": tenant, "action": "resume-freeze"}
                    return sign(ch, key)
            class Kube:
                def get(self, path):
                    assert path == "/api/v1/namespaces/"+tenant
                    return {"metadata": {"name": tenant, "uid": cfg["namespaceUid"],
                                         "resourceVersion": "1", "annotations": {f.MARKER: digest(ch)}},
                            "status": {"phase": "Active"}}
            class Cri:
                def list(self):
                    return [], []
            backend = f.Lvm()
            def reconcile(apply):
                return f.reconcile(backend, Cri(), Kube(), Witness(), public, cfg,
                                   cfg["machineId"], apply=apply)
            # Real Linux mount + real LVM UUID, with the native allocator
            # API result simulated here (actual binder is exercised in kind).
            pv_uid, node_uid = uid(), uid()
            stage_cfg = {"tenant":tenant,"role":"sync","incident":"ci-lvm",
                         "machineId":cfg["machineId"],"nodeName":"ci-node",
                         "pvName":"ci-pv","pvUid":pv_uid,"pvcUid":pvc,"mount":str(mount),
                         **cfg["volumes"][pvc]}
            storage = storage_inventory({"storageClasses":["repair"],"nodes":[
                {"name":"ci-node","uid":node_uid,"hostname":"ci-host","cloud":"a",
                 "disks":[{"id":"a"*24,"mount":str(root)}]}]})
            pv = {"metadata":{"uid":pv_uid,"name":"ci-pv","annotations":{"gtmd.io/node":"ci-node",
                    "gtmd.io/node-uid":node_uid,"gtmd.io/disk-id":"a"*24}},
                  "spec":{"local":{"path":str(mount)},"claimRef":{"uid":pvc},
                          "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[
                              {"key":"kubernetes.io/hostname","operator":"In","values":["ci-host"]}]}]}}},
                  "status":{"phase":"Bound"}}
            class StageKube:
                def get(self,path):
                    assert path=="/api/v1/persistentvolumes/ci-pv"
                    return pv
            class StageWitness:
                def call(self,request):
                    return {"generation":1,"writerFence":{"phase":"frozen"},
                            "repair":{"operation":"ci-op","targetPvcUid":pvc,
                                      "targetRole":"sync","state":"ticket_issued"}}
            stage_identity={"tenant":tenant,"generation":1,"target_role":"sync",
                            "target_cloud":"a","target_pvc_uid":pvc}
            def verify_stage():
                with patch.object(stage_guard,"inspect_allocation",return_value={
                    "state":"allocated","targetPvcUid":pvc,"targetPV":"ci-pv","activationAllowed":False}):
                    return stage_guard.verify_binding(StageKube(),StageWitness(),public,storage,"repair",
                         stage_cfg,stage_identity,"ci-op",backend,cfg["machineId"])
            actual=verify_stage()
            assert actual["filesystem"]=="ext4"
            # Two real LVs on the same pool, independently pinned by their
            # Kubernetes identities, tags, UUIDs and kernel mount IDs.
            live_pvc=uid()
            live_name="pvc-"+live_pvc
            lvm("lvcreate","-L","64M","-n",live_name,"--addtag","gtmd.tenant."+tenant,
                "--addtag","gtmd.role.sync","--addtag","gtmd.pvc."+live_pvc,vg)
            live_dev=Path("/dev")/vg/live_name
            wait_for_device(live_dev)
            run("mkfs.ext4","-q","-F",str(live_dev))
            run("mount",str(live_dev),str(live_mount))
            live_row=lvm_report(vg,live_name)
            live_cfg={**stage_cfg,"pvName":"ci-live","pvUid":uid(),"pvcUid":live_pvc,
                      "mount":str(live_mount),"lvUuid":live_row["lv_uuid"]}
            live_pv={**pv,"metadata":{**pv["metadata"],"uid":live_cfg["pvUid"],"name":"ci-live"},
                     "spec":{**pv["spec"],"local":{"path":str(live_mount)},"claimRef":{"uid":live_pvc}}}
            class PairKube:
                def get(self,path):
                    return {"/api/v1/persistentvolumes/ci-pv":pv,
                            "/api/v1/persistentvolumes/ci-live":live_pv}[path]
            class PairWitness:
                def call(self,request):
                    state=StageWitness().call(request)
                    state["anchorDigest"]="a"*64
                    state["writerFence"]["freeze"]={"plan":{"targetRole":"sync",
                        "targetPvcUid":pvc,"targetLivePvcUid":live_pvc,
                        "generation":1,"anchorDigest":state["anchorDigest"]}}
                    return state
            allocation={"state":"allocated","targetPvcUid":pvc,"targetPV":"ci-pv",
                        "targetLivePvcUid":live_pvc,"targetLivePV":"ci-live","activationAllowed":False}
            def verify_pair(live=live_cfg):
                with patch.object(stage_guard,"inspect_allocation",return_value=allocation):
                    return stage_guard.verify_binding(PairKube(),PairWitness(),public,storage,"repair",
                        stage_cfg,stage_identity,"ci-op",backend,cfg["machineId"],live_inventory=live)
            paired=verify_pair()
            assert paired["live"]["pvcUid"]==live_pvc
            assert paired["device"]!=paired["live"]["device"]
            reject(lambda:verify_pair(None),"staging_live_inventory_required")
            reject(lambda:verify_pair({**live_cfg,"pvcUid":pvc}),"staging_live_target_identity_mismatch")
            alias=root/"live-alias"
            alias.mkdir()
            run("mount","--bind",str(live_mount),str(alias))
            try:
                reject(verify_pair,"staging_live_mount_alias")
            finally:
                run("umount",str(alias))
            # Initialize the actual final Git path on a disposable whole LV.
            # The native binder and admission are tested in the kind job;
            # only API reservation/allocation and CRI are synthetic here.
            replica_key, replica_pub = root/"replica-key", root/"replica-public"
            run("openssl","genpkey","-algorithm","ED25519","-out",str(replica_key))
            run("openssl","pkey","-in",str(replica_key),"-pubout","-out",str(replica_pub))
            alias_value = derive_alias("ci@example.invalid", b"a"*32)
            host_cfg = {"tenant":tenant,"alias":alias_value,"role":"sync","storageClass":"repair",
                        "clouds":{"sync":"a","history":"b"},
                        "requests":{"sync-data":1,"history-data":1},
                        "volumes":{"sync-data":{k:v for k,v in live_cfg.items() if k!="incident"}},
                        "sourceUrl":"https://sync.example.invalid/"+tenant+"/repo.git"}
            class AccountWitness:
                def call(self,request):
                    assert request=={"action":"alias-status","alias":alias_value}
                    return {"tenant":tenant,"state":"pending","expiresUnix":now+900,
                            "routingAllowed":False}
            host_result = {"state":"allocated","activationAllowed":False,
                           "bindings":{"sync-data":{"pvcUid":live_pvc,"pvUid":live_cfg["pvUid"],
                                      "nodeUid":node_uid,"cloud":"a"}}}
            fixture_age = Path(tempfile.mkdtemp(prefix="gtmd-account-age-",dir="/run"))
            fixture_age.chmod(0o700)
            self_age = account_host.local_age_recipient(fixture_age,tenant)
            def account_sign(cri=Cri(),config=host_cfg):
                with patch.object(account_host,"reconcile",return_value=host_result):
                    return account_host.enroll_role(PairKube(),AccountWitness(),storage,config,
                        backend,cri,cfg["machineId"],key,replica_pub,age_public=self_age,clock=lambda:now)
            proof=account_sign()
            claim=verify(proof,public)
            assert claim["kind"]=="account_repo_allocation" and claim["emptyBareGit"]
            assert claim["writersAbsent"] and claim["pvcUid"]==live_pvc and claim["nodeUid"]==node_uid
            assert claim["role"]=="sync" and claim["alias"]==alias_value
            assert claim["ageRecipient"]==self_age
            repo=live_mount/"git"
            assert run("git","--git-dir="+str(repo),"rev-parse","--is-bare-repository").stdout.strip()==b"true"
            assert repo.stat().st_uid==1000
            assert account_sign()==proof
            class BusyCri:
                def list(self):
                    return [{"id":"a"*64,"metadata":{"namespace":tenant}}], []
            reject(lambda:account_sign(BusyCri()),"account_runtime_writer_present")
            reject(lambda:account_sign(config={**host_cfg,"volumes":{"sync-data":{
                **host_cfg["volumes"]["sync-data"],"pvUid":uid()}}}),"account_host_binding_mismatch")
            (repo/"objects"/"info"/"alternates").write_text("/tmp/unsafe\n")
            reject(account_sign,"account_volume_not_empty")
            (repo/"objects"/"info"/"alternates").unlink()
            # Clean only the fixture repo so the existing paired tests keep
            # their fresh live volume semantics.
            shutil.rmtree(repo)
            shutil.rmtree(fixture_age)
            print("PASS: actual final bare Git on LVM and host authority signature; dirty repo, CRI and binding rejected.",flush=True)
            # Same signer now creates the exact final LV, filesystem and mount
            # from a trusted empty PV slot, and retries without reformatting.
            with tempfile.TemporaryDirectory(prefix="gtmd-account-slot-",dir="/run") as slot:
                slot_root=Path(slot)
                final_mount=slot_root/"final"
                final_mount.mkdir()
                key_root=slot_root/"keys"
                key_root.mkdir(mode=0o700)
                local_public=account_host.local_replica_public(key_root,tenant)
                private=key_root/(tenant+".pem")
                first_key=private.read_bytes()
                assert account_host.local_replica_public(key_root,tenant)==local_public
                assert private.read_bytes()==first_key
                private.chmod(0o644)
                reject(lambda:account_host.local_replica_public(key_root,tenant),"insecure_account_replica_key")
                private.chmod(0o600)
                recipient=account_host.local_age_recipient(key_root,tenant)
                identity=key_root/(tenant+".age")
                before_age=identity.read_bytes()
                assert identity.stat().st_mode & 0o777 == 0o600
                assert account_host.local_age_recipient(key_root,tenant)==recipient==age_recipient(identity)
                assert identity.read_bytes()==before_age
                identity.chmod(0o644)
                reject(lambda:account_host.local_age_recipient(key_root,tenant),"insecure_account_age_identity")
                identity.chmod(0o600)
                encrypted=run("age","-r",recipient,"/dev/null").stdout
                result=subprocess.run(["age","-d","-i",str(identity)],input=encrypted,
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=30)
                assert result.stdout==b""
                new_pvc=uid()
                new_cfg={**host_cfg["volumes"]["sync-data"],"pvName":"ci-new",
                         "pvUid":uid(),"pvcUid":new_pvc,"mount":str(final_mount),"lvUuid":None}
                new_pv={**live_pv,"metadata":{**live_pv["metadata"],"uid":new_cfg["pvUid"],"name":"ci-new"},
                        "spec":{**live_pv["spec"],"local":{"path":str(final_mount)},
                                "claimRef":{"uid":new_pvc},"capacity":{"storage":"32Mi"}}}
                new_storage=storage_inventory({"storageClasses":["repair"],"nodes":[
                    {"name":"ci-node","uid":node_uid,"hostname":"ci-host","cloud":"a",
                     "disks":[{"id":"a"*24,"mount":str(slot_root)}]}]})
                class NewKube:
                    def get(self,path):
                        assert path=="/api/v1/persistentvolumes/ci-new"
                        return new_pv
                result={**host_result,"bindings":{"sync-data":{"pvcUid":new_pvc,"pvUid":new_cfg["pvUid"],
                         "nodeUid":node_uid,"cloud":"a"}}}
                def prepare_sign(config=new_cfg,cri=Cri()):
                    with patch.object(account_host,"reconcile",return_value=result):
                        return account_host.enroll_role(NewKube(),AccountWitness(),new_storage,
                            {**host_cfg,"volumes":{"sync-data":config}},backend,cri,
                            cfg["machineId"],key,local_public,age_public=recipient,
                            clock=lambda:now,prepare_volumes=True)
                try:
                    reject(lambda:prepare_sign({**new_cfg,"vgUuid":"000000-0000-0000-0000-0000-0000-000000"}),
                           "account_pool_vg_mismatch")
                    reject(lambda:prepare_sign(cri=BusyCri()),"account_runtime_writer_present")
                    assert not (Path("/dev")/vg/("pvc-"+new_pvc)).exists()
                    created=prepare_sign()
                    assert verify(created,public)["pvcUid"]==new_pvc
                    assert verify(created,public)["ageRecipient"]==recipient
                    assert (final_mount/"git"/"HEAD").read_bytes()==b"ref: refs/heads/main\n"
                    assert prepare_sign()==created
                    created_lv=lvm_report(vg,"pvc-"+new_pvc)["lv_uuid"]
                    run("umount",str(final_mount))
                    # The exact fixture LV is still active; remove only its
                    # disposable userspace alias, never a kernel mapping or PV.
                    device=Path("/dev")/vg/("pvc-"+new_pvc)
                    assert device.is_symlink() and device.exists()
                    device.unlink()
                    assert not device.exists()
                    assert prepare_sign()==created
                    assert device.exists() and lvm_report(vg,"pvc-"+new_pvc)["lv_uuid"]==created_lv
                    print("PASS: missing native LV device link restored on exact existing volume without format.",flush=True)
                    (final_mount/"unexpected").write_text("do not format")
                    reject(prepare_sign,"account_volume_not_empty")
                    assert (final_mount/"unexpected").read_text()=="do not format"
                    (final_mount/"unexpected").unlink()
                    # Actual existing final LV and keys are reused for Git/age.
                    # Witness/other host remain fixtures here; the actual
                    # two-proof anchor and HTTPS transport are tested separately.
                    import tenant_config
                    from git_integrity import refs
                    from account_host import bootstrap_role
                    peer_root=slot_root/"peer-fixture"
                    peer_root.mkdir(mode=0o700)
                    peer_public=account_host.local_replica_public(peer_root,tenant)
                    peer_age=account_host.local_age_recipient(peer_root,tenant)
                    sync_claim=verify(created,public)
                    peer_claim={**sync_claim,"role":"history","cloud":"b","nodeUid":uid(),"pvcUid":uid(),
                        "sourceUrl":"https://history.example.invalid/"+tenant+"/repo.git",
                        "publicKeyDer":base64.b64encode(peer_public).decode(),"ageRecipient":peer_age}
                    claims={"sync":sync_claim,"history":peer_claim}
                    trust=digest({r:{"cloud":p["cloud"],"sourceUrl":p["sourceUrl"],
                          "fingerprint":fingerprint(base64.b64decode(p["publicKeyDer"]))}
                          for r,p in claims.items()})
                    bootstrap_challenge={"schema":1,"kind":"anchor","purpose":"account_bootstrap","tenant":tenant,
                        "alias":alias_value,"generation":0,"previousRefs":{},"anchorDigest":None,
                        "issuedUnix":int(now),"expiresUnix":int(now)+300}
                    state={"generation":0,"refs":{},"challenge":bootstrap_challenge,"repair":None,"writerFence":None,
                        "accountWatermark":None,"trustDigest":trust,
                        "accountEnrollment":{"alias":alias_value,"allocations":claims}}
                    class BootstrapWitness(AccountWitness):
                        def call(self,request):
                            if request=={"action":"status","tenant":tenant}:
                                return state
                            return super().call(request)
                    cfg_key=slot_root/"config.key"
                    cfg_pub=slot_root/"config.pub"
                    run("openssl","genpkey","-algorithm","ED25519","-out",str(cfg_key))
                    run("openssl","pkey","-in",str(cfg_key),"-pubout","-out",str(cfg_pub))
                    account={"email":"ci@example.invalid","passwordHash":base64.b64encode(
                        b"\x01"+struct.pack(">III",2,100000,16)+b"x"*48).decode(),"plan":"basic",
                        "createdUnix":int(now),"trialUntilUnix":None,"emailVerifiedUnix":None,
                        "verificationTokenHash":"A"*64,"verificationExpiresUnix":int(now)+600,
                        "verificationSentUnix":int(now),"giftQuotaGiB":0,"giftQuotaExpiresUnix":None,
                        "historyHoldUntilUnix":None,"paidUntilUnix":None,"stripeCustomerId":None,
                        "stripeSubscriptionId":None,"stripeStatus":"none"}
                    request={"action":"bootstrap-source","tenant":tenant,"alias":alias_value,
                        "challenge":sign(bootstrap_challenge,key),"technical":{"historyPasswords":{
                        "archive":"a"*32,"sync":"b"*32,"reader":"c"*32}},"account":account}
                    role_cfg={**host_cfg,"volumes":{"sync-data":new_cfg}}
                    def bootstrap(cri=Cri(),config=role_cfg):
                        with patch.object(account_host,"reconcile",return_value=result), f.host_lock():
                            with bootstrap_role(NewKube(),BootstrapWitness(),new_storage,config,backend,
                                    cri,cfg["machineId"],key_root,request,cfg_pub,public,
                                    config_signing=cfg_key,routing_key=b"a"*32,clock=lambda:now) as (p,repo,guard):
                                assert repo==final_mount/"git"
                                guard()
                                return p
                    assert refs(final_mount/"git")=={}
                    reject(lambda:bootstrap(BusyCri()),"account_runtime_writer_present")
                    original=state["accountEnrollment"]
                    state["accountEnrollment"]={**original,"allocations":{
                        **claims,"sync":{**sync_claim,"pvcUid":uid()}}}
                    reject(bootstrap,"account_enrolled_binding_mismatch")
                    state["accountEnrollment"]=original
                    assert refs(final_mount/"git")=={}
                    run("umount",str(final_mount))
                    first=bootstrap()
                    assert first==bootstrap()
                    assert lvm_report(vg,"pvc-"+new_pvc)["lv_uuid"]==created_lv
                    assert private.read_bytes()==first_key and identity.read_bytes()==before_age
                    manifest=refs(final_mount/"git")
                    assert manifest==first["payload"]["refs"]
                    recovered=tenant_config.bootstrap_record(final_mount/"git",manifest,tenant,alias_value,cfg_pub,identity)
                    assert recovered["account"]==account
                    assert first["payload"]["accountConfig"]["recordDigest"]==digest(recovered)
                    anchor={"schema":1,"kind":"generation","tenant":tenant,"generation":1,
                            "refsDigest":digest(manifest),"previousDigest":None}
                    state.update(tenant=tenant,generation=1,refs=manifest,challenge=None,
                        activationAllowed=False,accountBootstrapAlias=alias_value,
                        anchor=sign(anchor,key),anchorDigest=digest(anchor),retentionDigest="a"*64,
                        accountWatermark=sign({"schema":1,"kind":"account_config_watermark",
                            "tenant":tenant,"version":1,"recordDigest":digest(recovered)},key))
                    class BoundWitness(BootstrapWitness):
                        def call(self,request,*,missing_ok=False):
                            if request["action"]=="alias-status":
                                return {"tenant":tenant,"state":"bound","expiresUnix":now-1,
                                        "routingAllowed":False}
                            return super().call(request)
                    def read_final(cri=Cri()):
                        with patch.object(account_host,"reconcile",return_value=result), f.host_lock():
                            return account_host.read_role(NewKube(),BoundWitness(),new_storage,role_cfg,
                                backend,cri,cfg["machineId"],key_root,
                                {"tenant":tenant,"alias":alias_value,"action":"read"},cfg_pub,public,
                                clock=lambda:now)
                    run("umount",str(final_mount))
                    assert read_final()==recovered
                    reject(lambda:read_final(BusyCri()),"account_runtime_writer_present")
                    original_watermark=state["accountWatermark"]
                    state["accountWatermark"]=sign({"schema":1,"kind":"account_config_watermark",
                            "tenant":tenant,"version":1,"recordDigest":"0"*64},key)
                    reject(read_final,"config_account_watermark_mismatch")
                    state["accountWatermark"]=original_watermark
                    backup_root=slot_root/"recovery"
                    backup_root.mkdir(mode=0o700)
                    recovery_keys=[]
                    for label in ("offline-a","offline-b"):
                        path=backup_root/label
                        run("age-keygen","-o",str(path))
                        path.chmod(0o600)
                        recovery_keys.append(path)
                    recipients=[age_recipient(p) for p in recovery_keys]
                    bundle=backup_root/"role.age"
                    def identities(*,destination=bundle,recipients=(),recovery_identity=None,cri=Cri()):
                        with patch.object(account_host,"reconcile",return_value=result), f.host_lock():
                            return account_host.role_identity_operation(NewKube(),BoundWitness(),new_storage,
                                role_cfg,backend,cri,cfg["machineId"],key_root,cfg_pub,public,
                                destination,recipients=recipients,recovery_identity=recovery_identity,
                                clock=lambda:now)
                    reject(lambda:identities(recipients=[recipient,recipients[0]]),
                           "account_identity_backup_recipients_invalid")
                    assert not bundle.exists()
                    reject(lambda:identities(recipients=recipients,cri=BusyCri()),
                           "account_runtime_writer_present")
                    assert identities(recipients=recipients)=="account_role_identities_exported"
                    assert bundle.stat().st_mode & 0o777==0o600
                    reject(lambda:identities(recipients=recipients),"account_identity_backup_exists")
                    # Each independent recovery recipient decrypts the SAME
                    # one-role bundle; never print the decrypted identities.
                    decoded=[]
                    for p in recovery_keys:
                        decoded.append(run("age","-d","-i",str(p),str(bundle)).stdout)
                    assert decoded[0]==decoded[1] and first_key not in bundle.read_bytes()
                    data=json.loads(decoded[0])
                    assert data["role"]=="sync" and set(data["keys"])=={".pem",".age"}
                    assert base64.b64decode(data["keys"][".pem"])==first_key
                    assert base64.b64decode(data["keys"][".age"])==before_age
                    del decoded
                    # A different enrolled role or forged key cannot be
                    # imported, even if encrypted to the recovery recipient.
                    bad=backup_root/"wrong.age"
                    from anchored_git import encrypt
                    bad.write_bytes(encrypt(json.dumps({**data,"role":"history"}).encode(),recipients))
                    bad.chmod(0o600)
                    reject(lambda:identities(destination=bad,recovery_identity=recovery_keys[0]),
                           "account_identity_backup_binding_mismatch")
                    bad.write_bytes(encrypt(json.dumps({**data,"keys":{**data["keys"],
                        ".pem":base64.b64encode((peer_root/(tenant+".pem")).read_bytes()).decode()}}).encode(),recipients))
                    reject(lambda:identities(destination=bad,recovery_identity=recovery_keys[0]),
                           "account_identity_backup_key_mismatch")
                    del data
                    # One missing identity, both missing, repeated restore.
                    # Existing mismatching material is never overwritten.
                    private.write_bytes((peer_root/(tenant+".pem")).read_bytes())
                    foreign=private.read_bytes()
                    reject(lambda:identities(recovery_identity=recovery_keys[0]),
                           "account_identity_backup_key_mismatch")
                    assert private.read_bytes()==foreign
                    private.unlink()
                    assert identities(recovery_identity=recovery_keys[0])=="account_role_identities_restored"
                    assert private.read_bytes()==first_key and identity.read_bytes()==before_age
                    private.unlink()
                    identity.unlink()
                    run("umount",str(final_mount))
                    assert identities(recovery_identity=recovery_keys[1])=="account_role_identities_restored"
                    assert identities(recovery_identity=recovery_keys[1])=="account_role_identities_restored"
                    assert read_final()==recovered and private.read_bytes()==first_key and identity.read_bytes()==before_age
                    print("PASS: native age role-local backup and exact same-host missing-key recovery on guarded real LV.",flush=True)
                    # Boot restoration discovers only the exact root-pinned
                    # native primary PV and uses the existing role-local read.
                    # Simulate reboot's inactive LV as well as a lost mount.
                    boot_pv={**new_pv,"spec":{**new_pv["spec"],"claimRef":{
                        "uid":new_pvc,"namespace":tenant,"name":"sync-data"}}}
                    class BootKube(NewKube):
                        def get(self,path):
                            assert path=="/api/v1/persistentvolumes/ci-new"
                            return boot_pv
                        def list(self,path):
                            assert path=="/api/v1/persistentvolumes"
                            # Unpinned PVs are never mount candidates.
                            return [boot_pv,{**boot_pv,"metadata":{
                                **boot_pv["metadata"],"uid":uid(),"name":"foreign"}}]
                    pool={"role":"sync","machineId":cfg["machineId"],"nodeName":"ci-node",
                          "storageClass":"repair","clouds":host_cfg["clouds"],
                          "requests":host_cfg["requests"],"slots":{new_cfg["pvUid"]:{
                            k:new_cfg[k] for k in ("pvName","mount","vgName","vgUuid")}},
                          "sourceUrlTemplate":"https://sync.example.invalid/{tenant}/repo.git"}
                    pinned_public=slot_root/"witness.pub"
                    shutil.copyfile(public,pinned_public)
                    routing=slot_root/"routing.key"
                    routing.write_bytes(b"a"*32)
                    routing.chmod(0o600)
                    transport={"witnessPublic":str(pinned_public),"configPublic":str(cfg_pub),
                        "tlsCert":str(cfg_pub),"tlsCa":str(cfg_pub),"tlsKey":str(cfg_key),
                        "configSigning":str(cfg_key),"routingKey":str(routing),
                        "bind":"127.0.0.1","targetFingerprint":"a"*64}
                    def boot(cri=Cri(),pool_cfg=pool):
                        with patch.object(account_host,"reconcile",return_value=result), f.host_lock():
                            return account_host.restore_committed_mounts(BootKube(),BoundWitness(),
                                new_storage,pool_cfg,backend,cri,cfg["machineId"],key_root,transport,
                                clock=lambda:now)
                    run("umount",str(final_mount))
                    lvm("lvchange","-an",vg+"/pvc-"+new_pvc)
                    # In-flight transaction must not re-activate/mount the LV.
                    state["challenge"]=bootstrap_challenge
                    assert boot()=={"state":"account_boot_mounts_checked","verified":0,
                                    "skipped":1,"activationAllowed":False}
                    assert not os.path.ismount(final_mount)
                    state["challenge"]=None
                    reject(lambda:boot(BusyCri()),"account_runtime_writer_present")
                    assert not os.path.ismount(final_mount)
                    assert boot()=={"state":"account_boot_mounts_checked","verified":1,
                                    "skipped":0,"activationAllowed":False}
                    assert os.path.ismount(final_mount) and read_final()==recovered
                    assert lvm_report(vg,"pvc-"+new_pvc)["lv_uuid"]==created_lv
                    assert boot()["verified"]==1
                    print("PASS: guarded boot pass restores only an exact committed role's inactive LV and mount; in-flight challenge and CRI block.",flush=True)
                    assert refs(final_mount/"git")==manifest
                    assert all(p.stat().st_uid==1000 for p in (final_mount/"git").rglob("*"))
                    reject(prepare_sign,"account_volume_not_empty")
                    print("PASS: actual final LV remount, enrolled role-local Git/age bootstrap, exact retry, no key regeneration or substituted PVC/CRI writer.",flush=True)
                finally:
                    run("umount",str(final_mount),check=False)
                print("PASS: real final LV creation, ext4 UUID, native mount, same bare Git retry and remount; dirty data preserved.",flush=True)
            # The actual stage runner pins both mount FDs and locks. Use
            # synthetic recorded receipt/restore boundary, not tenant data.
            attempt=mount/"ci-op-1"
            attempt.mkdir()
            (mount/"preserve").rename(attempt/"preserve")
            class Recorded:
                def call(self,request):
                    assert request["action"]=="status"
                    state=PairWitness().call(request)
                    state["repair"]["state"]="staged_verified"
                    return state
            def prepare(*args,**kwargs):
                assert kwargs["live_root"]==live_mount and kwargs["live_pvc_uid"]==live_pvc
                assert run("umount",str(mount),check=False).returncode!=0
                assert run("umount",str(live_mount),check=False).returncode!=0
                return {"state":"fixture_only","activationAllowed":False}
            try:
                with patch.object(stage_runner,"prepare_recorded_sync",side_effect=prepare):
                    result=stage_runner.run(Recorded(),stage_identity,"ci-op",mount,public,key,
                        60,guard=verify_pair,sync_config={},sync_age_key="fixture",
                        sync_engine_version="fixture",live_root=live_mount)
                assert result=={"state":"fixture_only","activationAllowed":False}
            finally:
                (attempt/"preserve").rename(mount/"preserve")
                attempt.rmdir()
            run("umount",str(live_mount))
            reject(verify_pair,"pvc_not_exactly_one_mount")
            print("PASS: real paired LVM mount identity, missing inventory, alias and unmount refusal.",flush=True)
            reject(lambda:binding.verify_capture_mount(mount,backend.inspect(cfg,pvc),
                        Path("/proc/self/mountinfo").read_text()),"checkpoint_source_lvm_not_read_only")
            assert stage_runner.validate_mount(mount,actual["device"])==mount
            entries=sync_startup.mount_entries(Path("/proc/self/mountinfo").read_text())
            assert sync_startup.check_mount(mount,entries,actual["device"])["filesystem"]=="ext4"
            reject(lambda: sync_startup.check_mount(mount,entries,"999:1"),"startup_data_mount_mismatch")
            reject(lambda: sync_startup.check_mount(mount,entries,readonly=True),"startup_trust_mount_not_read_only")
            # A same-device bind below a mount can hide content without
            # changing st_dev. Both host and pod must reject it.
            nested=mount/"hidden"
            nested.mkdir()
            run("mount","--bind",str(mount),str(nested))
            try:
                reject(verify_stage,"unexpected_nested_startup_mount")
                reject(lambda: sync_startup.reject_nested(mount,sync_startup.mount_entries(
                    Path("/proc/self/mountinfo").read_text())),"unexpected_nested_startup_mount")
            finally:
                run("umount",str(nested))
                nested.rmdir()
            assert verify_stage()==actual
            pinned=os.open(mount,os.O_RDONLY|os.O_DIRECTORY)
            try:
                assert stage_runner.fd_mount_id(pinned)==actual["mountId"]
                assert run("umount",str(mount),check=False).returncode!=0
            finally:
                os.close(pinned)
            assert backend.inspect(cfg, pvc)["open"]
            assert binding.verify_mount(mount, backend.inspect(cfg, pvc),
                                        Path("/proc/self/mountinfo").read_text())["filesystem"] == "ext4"
            reject(lambda: reconcile(True), "lvm_volume_still_mounted_or_open")
            assert lvm_report(vg, name)["lv_attr"][1] == "w"
            run("umount", str(mount))
            reject(verify_stage, "pvc_not_exactly_one_mount")
            reject(lambda: sync_startup.check_mount(mount,sync_startup.mount_entries(
                Path("/proc/self/mountinfo").read_text()),actual["device"]),"missing_or_stacked_startup_mount")
            reject(lambda: binding.verify_mount(mount, backend.inspect(cfg, pvc),
                        Path("/proc/self/mountinfo").read_text()), "pvc_not_exactly_one_mount")
            assert reconcile(False)["state"] == "isolation_required"
            result = reconcile(True)
            assert result["state"] == "isolated" and result["isolatedVolumeCount"] == 1
            assert not result["activationAllowed"] and not result["stopEvidenceEligible"]
            assert reconcile(True)["state"] == "isolated"
            assert not dev.exists()
            # Ordinary activation cannot restore the isolated device.
            lvm("lvchange", "-ay", vg+"/"+name, check=False)
            assert f.isolated(backend.inspect(cfg, pvc))
            # Deliberately override the skip flag ONLY in this fixture.
            # Persistent read-only metadata must still prevent raw writes.
            lvm("lvchange", "-ay", "-K", vg+"/"+name)
            wait_for_device(dev)
            assert run("blockdev", "--getro", str(dev)).stdout.strip() == b"1"
            try:
                with dev.open("r+b", buffering=0) as stream:
                    stream.write(b"not allowed")
            except OSError:
                pass
            else:
                raise AssertionError("isolated LV accepted raw write")
            run("mount", "-o", "ro,noload", str(dev), str(mount))
            assert (mount/"preserve").read_bytes() == b"encrypted-test-fixture"
            captured=binding.verify_capture_mount(mount,backend.inspect(cfg,pvc),
                                                 Path("/proc/self/mountinfo").read_text())
            assert captured["filesystem"]=="ext4" and "ro" in captured["super"]
            # Even a read-only alias of the same volume must block capture.
            alias=root/"alias"
            alias.mkdir()
            run("mount","--bind",str(mount),str(alias))
            try:
                reject(lambda:binding.verify_capture_mount(mount,backend.inspect(cfg,pvc),
                            Path("/proc/self/mountinfo").read_text()),"checkpoint_source_mount_mismatch")
            finally:
                run("umount",str(alias))
            run("umount", str(mount))
            lvm("lvchange", "-an", vg+"/"+name)
            assert f.isolated(backend.inspect(cfg, pvc))
            # The other tenant on the same physical loop remains writable.
            assert run("blockdev", "--getro", str(neighbor_dev)).stdout.strip() == b"0"
            with neighbor_dev.open("r+b", buffering=0) as stream:
                stream.write(b"neighbor remains writable")
                stream.seek(0)
                assert stream.read(25) == b"neighbor remains writable"
            print("PASS: real LVM metadata read-only + activation skip + inactive device; mounted refusal, retry and shared-disk neighbor isolation; stage binding and mount pin verified.")
        finally:
            run("umount", str(live_mount), check=False)
            run("umount", str(mount), check=False)
            if made_vg:
                # Cleanup ONLY our uniquely named disposable VG.
                lvm("vgremove", "-f", "-y", vg, check=False)
            lvm("pvremove", "-y", loop, check=False)
            run("losetup", "-d", loop, check=False)


if __name__ == "__main__":
    main()
