#!/usr/bin/env python3
"""Fast real-signature and watermarked CAS regressions (fixture backend).

Native LVM/SSH/Kubernetes execution is separately exercised by account-http-e2e.py.
"""
import base64
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"server/integrity"),str(ROOT/"server/storage-controller")]
from account_alias import reserve
from account_enrollment import authorities,enroll
from account_workload import workload,gated_identities,runtime_values,validate_history_tls,secret_data
from recovery_crypto import RecoveryError,canonical,digest,public_der,sign,verify
from sync_checkpoint import initial_runtime_credentials
from recovery_witness import Witness,REQUIRED,ROLES
from witness_api import dispatch
from witness_watermark import WatermarkedStore
import writer_fence as fence

TENANT="gtm-"+"a"*32
ALIAS="e-"+"a"*52


class Backend:
    def __init__(self):
        self.items={}
        self.lose=False
    def read(self,key):
        return self.items.get(key,(None,0))
    def cas(self,key,revision,raw):
        if self.read(key)[1]!=revision:
            return False
        self.items[key]=(raw,revision+1)
        if self.lose:
            self.lose=False
            raise RecoveryError("lost_response")
        return True


class Api:
    def __init__(self,uid,pods):
        self.uid=uid
        self.pods=pods
    def get(self,path):
        return {"metadata":{"uid":self.uid}}
    def list(self,path):
        return self.pods


class RuntimeConfigTests(unittest.TestCase):
    def test_native_credential_projection_and_rejection(self):
        technical={"historyPasswords":{name:char*32 for name,char in zip(("archive","sync","reader"),"abc")}}
        raw=b"<configuration><gui><apikey>nativeAPI_1234567890</apikey></gui></configuration>"
        value=initial_runtime_credentials(raw,technical)
        self.assertEqual(value,{"api-key":"nativeAPI_1234567890","admin-pass":"a"*32,
                                "sync-pass":"b"*32,"reader-pass":"c"*32})
        sync={k:value[k].encode() for k in ("api-key","sync-pass")}
        history={k:value[k].encode() for k in ("admin-pass","sync-pass","reader-pass")}
        self.assertEqual(runtime_values(sync,history),value)
        with self.assertRaisesRegex(RecoveryError,"account_runtime_credentials_mismatch"):
            runtime_values(sync,{**history,"sync-pass":b"z"*32})
        for malformed in (b"<configuration/>",raw.replace(b"nativeAPI_1234567890",b""),
                          b"<!DOCTYPE configuration>"+raw):
            with self.assertRaises(RecoveryError):
                initial_runtime_credentials(malformed,technical)
        item={"metadata":{"namespace":TENANT,"name":"x","uid":"uid-1"},
              "immutable":True,"type":"Opaque","data":{"key":base64.b64encode(b"value").decode()}}
        self.assertEqual(secret_data(item,TENANT,"x","Opaque",{"key"}),{"key":b"value"})
        with self.assertRaises(RecoveryError):
            secret_data({**item,"data":{"key":"invalid!"}},TENANT,"x","Opaque",{"key"})

    def test_native_tls_service_identity_and_key(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            ca,ca_key,cert,key,csr,ext,other=(root/n for n in ("ca.crt","ca.key","tls.crt","tls.key","tls.csr","tls.ext","other.key"))
            def run(*cmd):
                subprocess.run(["openssl",*map(str,cmd)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            run("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=fixture-ca",
                "-keyout",ca_key,"-out",ca,"-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash")
            run("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=fixture",
                "-keyout",key,"-out",csr)
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                           "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nextendedKeyUsage=serverAuth\n"
                           "subjectAltName=DNS:history."+TENANT+".svc.cluster.local\n")
            run("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-set_serial","1","-days","1","-sha256",
                "-extfile",ext,"-out",cert)
            run("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",other)
            validate_history_tls(TENANT,ca.read_bytes(),cert.read_bytes(),key.read_bytes())
            with self.assertRaisesRegex(RecoveryError,"account_runtime_tls_hostname_mismatch"):
                validate_history_tls("gtm-"+"b"*32,ca.read_bytes(),cert.read_bytes(),key.read_bytes())
            with self.assertRaisesRegex(RecoveryError,"account_runtime_tls_key_mismatch"):
                validate_history_tls(TENANT,ca.read_bytes(),cert.read_bytes(),other.read_bytes())


class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        self.now=100000
        keys={}
        for name in ("witness","sync","history","sync-authority","history-authority"):
            private=root/(name+".pem")
            public=root/(name+".pub")
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(private)],check=True)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],check=True)
            keys[name]=(private,public)
        self.keys=keys
        conf=root/"authorities.json"
        conf.write_bytes(canonical({r:{"cloud":r,"publicKey":str(keys[r+"-authority"][1]),
                    "sourceUrlTemplate":"https://"+r+".example.invalid/{tenant}/repo.git"} for r in ROLES}))
        self.backend=Backend()
        journal=root/"journal"
        journal.mkdir(mode=0o700)
        auth=authorities(conf,keys["witness"][0])
        self.make_witness=lambda:Witness(None,{},keys["witness"][0],clock=lambda:self.now,
                   store=WatermarkedStore(self.backend,journal),account_authorities=auth)
        self.w=self.make_witness()
        reserve(self.w,ALIAS,TENANT)
        claims={}
        for r in ROLES:
            data={"schema":2 if r=="sync" else 1,"kind":"account_repo_allocation",
                  "tenant":TENANT,"alias":ALIAS,"role":r,"cloud":r,"pvcUid":str(uuid.uuid4()),
                  "nodeUid":str(uuid.uuid4()),"publicKeyDer":base64.b64encode(public_der(keys[r][0],True)).decode(),
                  "sourceUrl":auth[r]["sourceUrlTemplate"].replace("{tenant}",TENANT),
                  "ageRecipient":"age1"+("a" if r=="sync" else "b")*58,
                  "issuedUnix":self.now,"emptyBareGit":True,"writersAbsent":True}
            if r=="sync":
                data["livePvcUid"]=str(uuid.uuid4())
            claims[r]=data
        enroll(self.w,TENANT,ALIAS,{r:sign(claims[r],keys[r+"-authority"][0]) for r in ROLES})
        refs={r:"1"*40 for r in REQUIRED}
        refs["refs/heads/gtm-tenant"]="2"*40
        account={"version":1,"recordDigest":"a"*64,"previousConfig":None,"generation":1}
        self.summary={"engineVersion":"v2.1.7","payloadSha256":"b"*64,"homeDigest":"c"*64,
                    "markerDigest":"d"*64,"filesDigest":"e"*64,
                    "identitySha256":{n:"f"*64 for n in ("config.xml","cert.pem","key.pem")},
                    "deviceId":"-".join(["AAAAAAA"]*8),"folderId":"notes"}
        def anchor(purpose=None):
            ch=verify(self.w.challenge(TENANT,"anchor",alias=ALIAS,purpose=purpose),keys["witness"][1])
            evidence={}
            for r in ROLES:
                data={"schema":1,"kind":"replica_scan","tenant":TENANT,"role":r,"cloud":r,
                      "challengeDigest":digest(ch),"refs":refs,"verifiedUnix":self.now,
                      "appendOnlyVerified":True,"accountConfig":account}
                if purpose:
                    data["syncCheckpoint"]=self.summary
                evidence[r]=self.sign(r,data)
            self.w.anchor(TENANT,evidence["sync"],evidence["history"])
        anchor()
        self.now+=1
        refs["refs/heads/gtm-tenant"]="3"*40
        anchor("account_sync_checkpoint")
        current=self.w.status(TENANT)
        self.binding=fence.account_handoff_binding(current,keys["witness"][1])
        def readiness(extra):
            return {r:self.sign(r,{"schema":1,"kind":"account_handoff_role_ready",**self.binding,
                      "role":r,"allocationDigest":digest(claims[r]),"nativeReady":True,
                      "verifiedUnix":self.now,**extra}) for r in ROLES}
        receipt=fence.prepare_account_handoff(self.w,TENANT,readiness({}))
        self.plan={"namespaceUid":str(uuid.uuid4()),"roles":{},"runtimeCredentialsDigest":"a"*64}
        pods=[]
        settings={"images":{r:"example/"+r+"@sha256:"+"a"*64 for r in ROLES},"quotaBytes":1024}
        for r in ROLES:
            a=claims[r]
            bindings={r+"-data":{"pvcUid":a["pvcUid"],"pvUid":str(uuid.uuid4())}}
            if r=="sync":
                bindings["sync-live"]={"pvcUid":a["livePvcUid"],"pvUid":str(uuid.uuid4())}
            spec=workload(TENANT,r,settings,r+"-host",a["nodeUid"],[v["pvcUid"] for v in bindings.values()])
            if r=="history":
                self.assertIn({"name":"GTM_HISTORY_TLS_CA","value":"/tls/ca.crt"},spec["spec"]["containers"][0]["env"])
            names=("gtmd-sync-runtime","gtmd-sync-ca") if r=="sync" else ("gtmd-history-runtime","gtmd-history-tls")
            self.plan["roles"][r]={"nodeUid":a["nodeUid"],"claims":bindings,"workloadDigest":digest(spec),
                                    "configUids":{n:str(uuid.uuid4()) for n in names}}
            spec["metadata"]["uid"]=str(uuid.uuid4())
            pods.append(spec)
        self.api=Api(self.plan["namespaceUid"],pods)
        self.identities=gated_identities(self.api,TENANT,self.plan)
        ready=readiness({"kind":"account_handoff_role_admission","receiptDigest":digest(receipt),
                         "planDigest":digest(self.plan)})
        reservation=fence.reserve_account_admission(self.w,TENANT,digest(receipt),self.plan,ready)
        self.reservation=digest(reservation)
        self.before=self.w.status(TENANT)
        self.proofs={}
        for r in ROLES:
            record={"schema":1,"tenant":TENANT,"role":r,"identity":self.identities[r],"epoch":1,
                    "mounts":{"data":"253:1"} if r=="sync" else {"data":"253:3"},
                    "refs":refs,"anchor":self.before["anchor"]}
            if r=="sync":
                record["mounts"]["files"]="253:2"
                record.update({k:self.summary[k] for k in ("deviceId","folderId","identitySha256")})
                record["checkpoint"]={k:self.summary[k] for k in ("engineVersion","homeDigest","markerDigest","filesDigest")}
            self.proofs[r]=self.sign(r,{"schema":1,"kind":"account_admission_role_startup",**self.binding,
                  "role":r,"reservationDigest":self.reservation,"planDigest":digest(self.plan),
                  "allocationDigest":digest(claims[r]),"startup":record,"checkpointSummary":self.summary,
                  "verifiedUnix":self.now})
    def sign(self,role,payload):
        return sign(payload,self.keys[role][0])
    def consume(self,w=None,proofs=None,reservation=None):
        return dispatch(w or self.w,{"action":"account-admission-consume","tenant":TENANT,
                      "reservationDigest":reservation or self.reservation,
                      "proofs":self.proofs if proofs is None else proofs})
    def permit(self,role):
        return dispatch(self.w,{"action":"account-startup-permit","tenant":TENANT,"role":role,
            "evidence":self.sign(role,{"schema":1,"kind":"writer_permit_request","tenant":TENANT,"role":role,
            "epoch":1,"identity":self.identities[role],
            "requestId":role+"-request","issuedUnix":self.now})})
    def test_consumption_lost_ack_and_pair_permits(self):
        with self.assertRaises(RecoveryError):
            self.permit("sync")
        self.backend.lose=True
        with self.assertRaisesRegex(RecoveryError,"lost_response"):
            self.consume()
        restarted=self.make_witness()
        receipt=self.consume(restarted)
        state=restarted.status(TENANT)
        self.assertEqual(state["writerFence"]["writers"],self.identities)
        self.assertEqual(state["accountAdmissionConsumed"],receipt)
        self.assertEqual(verify(receipt,self.keys["witness"][1])["plan"],self.plan)
        self.assertEqual(state["revision"],self.before["revision"]+1)
        for k in ("accountAdmission","accountHandoff","accountCheckpoint"):
            self.assertNotIn(k,state)
        self.assertEqual(state["accountWatermark"],self.before["accountWatermark"])
        self.assertEqual(self.consume(restarted),receipt)
        self.assertEqual(restarted.status(TENANT),state)
        for r in ROLES:
            lease=verify(self.permit(r),self.keys["witness"][1])
            self.assertEqual(lease["identity"],self.identities[r])
    def test_slow_second_host_requires_fresh_overlapping_permit_pair(self):
        from account_coordinator import publish_writer_permits
        receipt=self.consume()
        receipt_digest=digest(receipt)
        payload=verify(receipt,self.keys["witness"][1])
        calls=[]
        always_slow=False
        owner=self
        class Coordinator:
            def call(self,request):
                return owner.w.status(TENANT)
        def receive(role,request):
            self.assertEqual(request["consumptionDigest"],receipt_digest)
            calls.append(role)
            # A slow second host uses most of the first lease. The
            # coordinator must actually refresh Sync, not accept expiry.
            if len(calls)==2 or always_slow:
                self.now+=55
            evidence=self.sign(role,{"schema":1,"kind":"writer_permit_request","tenant":TENANT,
                "role":role,"epoch":1,"identity":self.identities[role],
                "requestId":role+"-"+str(len(calls)),"issuedUnix":self.now})
            env=dispatch(self.w,{"action":"account-startup-permit","tenant":TENANT,
                                 "role":role,"evidence":evidence})
            value=verify(env,self.keys["witness"][1])
            return self.sign(role,{"schema":1,"kind":"account_initial_permit_published",
                "tenant":TENANT,"role":role,"consumptionDigest":receipt_digest,
                "startupDigest":payload["startupDigests"][role],"permitDigest":digest(env),
                "expiresUnix":value["expiresUnix"],"verifiedUnix":self.now})
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}):
            result=publish_writer_permits(self.api,Coordinator(),{},TENANT,ALIAS,self.keys["witness"][1],
                                         receipt_digest,clock=lambda:self.now,receive=receive)
        self.assertEqual(calls,["sync","history","sync"])
        self.assertEqual(result["state"],"account_initial_permits_published")
        self.assertFalse(result["activationAllowed"])
        state=self.w.status(TENANT)
        self.assertTrue(all(v["expiresUnix"]>self.now+10 for v in state["writerFence"]["leases"].values()))
        always_slow=True
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}):
            with self.assertRaisesRegex(RecoveryError,"account_initial_permit_publication_uncertain"):
                publish_writer_permits(self.api,Coordinator(),{},TENANT,ALIAS,self.keys["witness"][1],
                                       receipt_digest,clock=lambda:self.now,receive=receive)
        self.assertEqual(len(calls),7)  # 2 initial + at most 2 refreshes on retry
        self.assertEqual(gated_identities(self.api,TENANT,self.plan),self.identities)
    def test_release_lost_ack_and_retry(self):
        from account_coordinator import release_writer_gates
        from account_workload import paired_workloads
        from kube_client import ApiError
        owner=self
        class Coordinator:
            def call(self,request):
                return owner.w.status(TENANT)
        class ReleaseApi(Api):
            lost=True
            service=None
            network_policy=None
            patches=[]
            def get(self,path):
                if "/pods/" in path:
                    return next(p for p in self.pods if p["metadata"]["name"]==path.split("/")[-1])
                if "/networkpolicies/" in path:
                    if self.network_policy is None:
                        raise ApiError(404)
                    return self.network_policy
                if "/services/" in path:
                    if self.service is None:
                        raise ApiError(404)
                    return self.service
                return super().get(path)
            def request(self,method,path,body):
                assert method=="POST"
                if path.endswith("/networkpolicies"):
                    self.network_policy=deepcopy(body)
                    return self.network_policy
                assert path.endswith("/services")
                self.service=deepcopy(body)
                self.service["spec"]["clusterIP"]="10.0.0.2"
                return self.service
            def patch(self,path,ops):
                pod=self.get(path)
                assert ops[:3]==[
                    {"op":"test","path":"/metadata/uid","value":pod["metadata"]["uid"]},
                    {"op":"test","path":"/metadata/resourceVersion","value":"1"},
                    {"op":"test","path":"/spec/schedulingGates","value":[{"name":"gtmd.io/writer-admission"}]}]
                assert ops[3:]==[{"op":"remove","path":"/spec/schedulingGates"}]
                pod["spec"].pop("schedulingGates")
                self.patches.append(pod["metadata"]["name"])
                if self.lost:
                    self.lost=False
                    raise RecoveryError("lost_patch_ack")
        api=ReleaseApi(self.api.uid,deepcopy(self.api.pods))
        for pod in api.pods:
            pod["metadata"]["resourceVersion"]="1"
        calls=[]
        def receive(role,request):
            self.assertEqual(request["action"],"handoff-renew")
            calls.append(role)
            self.now+=1
            env=dispatch(self.w,{"action":"account-startup-permit","tenant":TENANT,"role":role,
                "evidence":self.sign(role,{"schema":1,"kind":"writer_permit_request","tenant":TENANT,
                    "role":role,"epoch":1,"identity":self.identities[role],
                    "requestId":role+"-"+str(len(calls)),"issuedUnix":self.now})})
            return self.sign(role,{"schema":1,"kind":"account_initial_permit_published",
                "tenant":TENANT,"role":role,"consumptionDigest":digest(receipt),
                "startupDigest":verify(receipt,self.keys["witness"][1])["startupDigests"][role],
                "permitDigest":digest(env),"expiresUnix":env["payload"]["expiresUnix"],
                "verifiedUnix":self.now,"runtimeVerified":False})
        def release(d):
            return release_writer_gates(api,api,Coordinator(),{},TENANT,ALIAS,self.keys["witness"][1],
                                        d,clock=lambda:self.now,receive=receive)
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}):
            with self.assertRaises((RecoveryError,KeyError)):
                release("0"*64)
            self.assertEqual(api.patches,[])
            receipt=self.consume()
            with self.assertRaisesRegex(RecoveryError,"lost_patch_ack"):
                release(digest(receipt))
            self.assertEqual(api.patches,["history-0"])
            self.assertEqual(paired_workloads(api,TENANT,self.plan,released=True)[1],
                             {"sync":"gated","history":"released"})
            result=release(digest(receipt))
            self.assertEqual(result["state"],"account_writer_gates_released")
            self.assertFalse(result["activationAllowed"])
            self.assertEqual(api.patches,["history-0","sync-0"])
            self.assertEqual(release(digest(receipt)),result)
            self.assertEqual(api.patches,["history-0","sync-0"])
            api.pods[0]["metadata"]["uid"]="substitute"
            with self.assertRaises(RecoveryError):
                release(digest(receipt))

    def test_actual_scheduled_projection_and_cri_rejects_replacement(self):
        from account_workload import paired_workloads
        from account_host import account_runtime_view
        from account_volume import verify_mount_aliases
        class Scheduled(Api):
            def get(self,path):
                if "/nodes/" in path:
                    return {"metadata":{"uid":owner.plan["roles"]["sync"]["nodeUid"],
                                        "labels":{"kubernetes.io/hostname":pod["spec"]["nodeSelector"]["kubernetes.io/hostname"]}}}
                return super().get(path)
        owner=self
        api=Scheduled(self.api.uid,deepcopy(self.api.pods))
        pod=next(p for p in api.pods if p["metadata"]["name"]=="sync-0")
        pod["spec"].pop("schedulingGates")
        pod["spec"]["nodeName"]="node-sync"
        ids,phases=paired_workloads(api,TENANT,self.plan,released=True)
        self.assertEqual(ids,self.identities)
        self.assertEqual(phases["sync"],"scheduled")
        pod["spec"]["containers"][0]["image"]="other"
        with self.assertRaises(RecoveryError):
            paired_workloads(api,TENANT,self.plan,released=True)
        uid=ids["sync"]["podUid"]
        sandbox={"id":"a"*64,"metadata":{"name":"sync-0","namespace":TENANT,"uid":uid},"state":"SANDBOX_READY"}
        container={"id":"b"*64,"podSandboxId":"a"*64,"metadata":{"name":"sync"},
                   "state":"CONTAINER_RUNNING","labels":{"io.kubernetes.pod.uid":uid,
                       "io.kubernetes.pod.namespace":TENANT,"io.kubernetes.pod.name":"sync-0"}}
        class Cri:
            def list(self):
                return [sandbox],[container]
        self.assertEqual(account_runtime_view(Cri(),TENANT,"sync",ids["sync"],"scheduled"),container["id"])
        with self.assertRaises(RecoveryError):
            account_runtime_view(Cri(),TENANT,"sync",ids["sync"],"released")
        sandbox["metadata"]["uid"]="substitute"
        with self.assertRaises(RecoveryError):
            account_runtime_view(Cri(),TENANT,"sync",ids["sync"],"scheduled")
        root={"device":"253:1","path":"/native","root":"/","filesystem":"ext4","options":["rw"],"super":["rw"]}
        alias={**root,"path":"/kubelet/exact"}
        verify_mount_aliases([root,alias],root,"/native","/kubelet/exact")
        for bad in ([root,alias,alias],[root,{**alias,"path":"/other"}],[root,{**alias,"root":"/subdir"}]):
            with self.assertRaises(RecoveryError):
                verify_mount_aliases(bad,root,"/native","/kubelet/exact")
        with self.assertRaises(RecoveryError):
            verify_mount_aliases([root,alias],root,"/native")

    def test_running_task_mount_and_trust_binding(self):
        from account_host import verify_account_runtime
        cid="b"*64
        ids=self.identities["sync"]
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            process=base/"1234"
            (process/"ns").mkdir(parents=True)
            (process/"ns/mnt").touch()
            (process/"cgroup").write_text("0::/kubepods/pod"+ids["podUid"]+"/"+cid+"\n")
            trust=base/"trust"
            trust.mkdir()
            (process/"root/run").mkdir(parents=True)
            (process/"root/run/gtmd-writer-fence").symlink_to(trust,target_is_directory=True)
            rows="1 0 253:1 / /data rw - ext4 /dev/fixture rw\n2 1 253:2 / /data/files rw - ext4 /dev/fixture2 rw\n3 0 0:42 / /run/gtmd-writer-fence ro - tmpfs tmpfs rw\n"
            (process/"mountinfo").write_text(rows)
            class Runtime:
                proc_root=base
                def run(self,*args):
                    return canonical({"status":{"id":cid,"state":"CONTAINER_RUNNING"},"info":{"pid":1234}})
            runtime=Runtime()
            devices={"data":"253:1","files":"253:2"}
            verify_account_runtime(runtime,cid,ids,"sync",devices,trust)
            for changed in (rows.replace("253:2","253:5"),
                            rows.replace("gtmd-writer-fence ro","gtmd-writer-fence rw"),
                            rows+"4 1 253:1 / /data/alias rw - ext4 /dev/fixture rw\n"):
                (process/"mountinfo").write_text(changed)
                with self.assertRaises(RecoveryError):
                    verify_account_runtime(runtime,cid,ids,"sync",devices,trust)
            (process/"mountinfo").write_text(rows)
            (process/"cgroup").write_text("0::/wrong/"+cid+"\n")
            with self.assertRaises(RecoveryError):
                verify_account_runtime(runtime,cid,ids,"sync",devices,trust)

    def test_live_repository_rejects_directory_substitution(self):
        import os
        from account_host import pinned_live_repository
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"volume"
            root.mkdir()
            repo=root/"git"
            repo.mkdir()
            # Run the path checks as the fixture's owner. Native live Git
            # privilege dropping is exercised separately in the kind job.
            with patch("account_host.UID",os.getuid()):
                if os.getgid()!=os.getuid():
                    self.skipTest("fixture requires same uid/gid")
                with pinned_live_repository(root,"sync") as fd:
                    self.assertEqual(os.fstat(fd).st_ino,repo.stat().st_ino)
                with self.assertRaisesRegex(RecoveryError,"account_live_repository_path_mismatch"):
                    with pinned_live_repository(root,"sync"):
                        repo.rename(root/"old")
                        repo.mkdir()
                repo.rmdir()
                repo.symlink_to(root/"old",target_is_directory=True)
                with self.assertRaisesRegex(RecoveryError,"account_live_repository_path_mismatch"):
                    with pinned_live_repository(root,"sync"):
                        self.fail("followed a role-controlled symlink")

    def test_live_snapshot_ignores_only_lease_churn(self):
        from tenant_config import live_account_snapshot,load_live_account
        receipt=self.consume()
        public=self.keys["witness"][1]
        cd=digest(receipt)
        def snapshot():
            return live_account_snapshot(self.w.status(TENANT),public,TENANT,ALIAS,cd)
        before=snapshot()
        self.permit("sync")
        self.permit("history")
        self.assertEqual(snapshot(),before)
        for field,value in (("generation",before[0]["generation"]+1),
                            ("challenge",{"kind":"anchor"}),("providerHandoff",{"kind":"handoff"}),
                            ("accountWatermark",self.before["anchor"])):
            state=self.w.status(TENANT)
            state[field]=value
            with self.assertRaises((RecoveryError,KeyError)):
                live_account_snapshot(state,public,TENANT,ALIAS,cd)
        state=self.w.status(TENANT)
        state["writerFence"]["phase"]="frozen"
        with self.assertRaises(RecoveryError):
            live_account_snapshot(state,public,TENANT,ALIAS,cd)
        with self.assertRaises(RecoveryError):
            live_account_snapshot(self.w.status(TENANT),public,TENANT,ALIAS,"0"*64)
        # Exact branch and signed watermark, even while unrelated main
        # can move. A fake parser here isolates the live ref contract;
        # the native HTTP fixture does genuine age and Git reads.
        record={"tenant":TENANT,"routingAlias":ALIAS,"version":1,"account":{}}
        head=before[1]["tenantRef"]
        snap=(before[0],{**before[1],"accountWatermark":{"version":1,"recordDigest":digest(record)}})
        current_ref=head
        symbol=b""
        def git_read(repo,*args):
            if args[0]=="symbolic-ref":
                return symbol
            self.assertEqual(args,("rev-parse","--verify","refs/heads/gtm-tenant"))
            return current_ref.encode()+b"\n"
        with patch("tenant_config.read_record",return_value=record):
            self.assertEqual(load_live_account("/fixture",lambda:snap,TENANT,None,None,git_read),record)
            current_ref="f"*40
            with self.assertRaisesRegex(RecoveryError,"account_live_config_ref_changed"):
                load_live_account("/fixture",lambda:snap,TENANT,None,None,git_read)
            current_ref=head
            symbol=b"refs/heads/main\n"
            with self.assertRaisesRegex(RecoveryError,"account_live_config_symbolic_ref"):
                load_live_account("/fixture",lambda:snap,TENANT,None,None,git_read)

    def test_invalid_pair_no_mutation(self):
        p=deepcopy(self.proofs["sync"]["payload"])
        p["startup"]["identity"]["nodeUid"]=self.identities["history"]["nodeUid"]
        bad=deepcopy(self.proofs)
        bad["sync"]=self.sign("sync",p)
        self.now+=fence.STOP_EVIDENCE_TTL+1
        for proofs in (self.proofs,bad,{"sync":self.proofs["sync"]},
                       {"sync":self.proofs["sync"],"history":self.proofs["sync"]}):
            with self.assertRaises(RecoveryError):
                self.consume(proofs=proofs)
            self.assertEqual(self.w.status(TENANT),self.before)
        self.now-=fence.STOP_EVIDENCE_TTL+1
        with self.assertRaises(RecoveryError):
            self.consume(proofs=bad)
        self.assertEqual(self.w.status(TENANT),self.before)
    def test_gated_projection_rejects_mutation(self):
        for field,value in (("nodeName","wrong"),("schedulingGates",[]),("containers",[])):
            api=deepcopy(self.api)
            api.pods[0]["spec"][field]=value
            with self.assertRaises(RecoveryError):
                gated_identities(api,TENANT,self.plan)
        self.assertEqual(gated_identities(self.api,TENANT,self.plan),self.identities)


if __name__=="__main__":
    unittest.main()
