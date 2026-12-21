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
        self.account_record={"tenant":TENANT,"routingAlias":ALIAS,"version":1,
                             "account":{"emailVerifiedUnix":self.now-1,"trialUntilUnix":self.now+1000,
                                        "paidUntilUnix":None,"stripeStatus":None}}
        account={"version":1,"recordDigest":digest(self.account_record),"previousConfig":None,"generation":1}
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
        self.pre_checkpoint=self.w.status(TENANT)
        self.now+=1
        refs["refs/heads/gtm-tenant"]="3"*40
        anchor("account_sync_checkpoint")
        current=self.w.status(TENANT)
        self.pre_handoff=current
        self.binding=fence.account_handoff_binding(current,keys["witness"][1])
        def readiness(extra):
            return {r:self.sign(r,{"schema":1,"kind":"account_handoff_role_ready",**self.binding,
                      "role":r,"allocationDigest":digest(claims[r]),"nativeReady":True,
                      "verifiedUnix":self.now,**extra}) for r in ROLES}
        receipt=fence.prepare_account_handoff(self.w,TENANT,readiness({}))
        self.pre_reservation=self.w.status(TENANT)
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
        # A real independently signed account writer request cannot be
        # replayed on the generic coordinator permit endpoint after consume.
        generic={"action":"writer-permit","tenant":TENANT,"role":"sync",
                 "evidence":self.sign("sync",{"schema":1,"kind":"writer_permit_request",
                 "tenant":TENANT,"role":"sync","epoch":1,"identity":self.identities["sync"],
                 "requestId":"generic-bypass","issuedUnix":self.now})}
        with self.assertRaisesRegex(RecoveryError,"account_writer_requires_initial_permit"):
            dispatch(restarted,generic)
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
    def test_initial_start_calls_existing_checked_stages_in_order(self):
        from account_coordinator import start_initial_writers
        owner=self
        class Coordinator:
            state=owner.pre_checkpoint
            def call(self,request):
                return self.state
        class Approver:
            def get(self,path):
                return path.rsplit("/",1)[1]
        coordinator=Coordinator()
        calls=[]
        seeds={k:char*32 for k,char in zip(("secret-key","internal-token","oauth-jwt"),"abc")}
        ca,cert,key=b"ca",b"cert",b"key"
        def secret_data(name,*_):
            return {"gtmd-history-tls":{"ca.crt":ca,"tls.crt":cert,"tls.key":key},
                    "gtmd-sync-ca":{"tls.crt":ca},
                    "gtmd-history-runtime":{k:v.encode() for k,v in seeds.items()}}[name]
        def step(name,state=None,result=None):
            def run(*_,**__):
                calls.append(name)
                if state is not None:
                    coordinator.state=state
                return result
            return run
        def consume(*_,**__):
            calls.append("consume")
            self.consume()
            coordinator.state=self.w.status(TENANT)
        promoted=False
        def handoff(*_,**__):
            if not promoted:
                calls.append("needs-local-promotion")
                raise RecoveryError("host_account_history_not_promoted")
            return step("handoff",self.pre_reservation,{"receipt":self.pre_reservation["accountHandoff"]})()
        settings={"images":{r:"example/"+r+"@sha256:"+"a"*64 for r in ROLES},"quotaBytes":1024}
        with patch("account_coordinator.reservation_guard"), \
                patch("account_workload.validate_history_tls"), \
                patch("account_workload.secret_data",side_effect=secret_data), \
                patch("account_workload.candidate",return_value=(self.plan,{})), \
                patch("account_coordinator.seal_sync_checkpoint",side_effect=step("checkpoint",self.pre_handoff)), \
                patch("account_coordinator.prepare_writer_handoff",side_effect=handoff), \
                patch("account_coordinator.prepare_writer_runtime_config",side_effect=step("runtime")), \
                patch("account_coordinator.reserve_writer_admission",side_effect=step("reserve",self.before)), \
                patch("account_workload.admit",side_effect=step("admit",result={"state":"account_workloads_gated"})), \
                patch("account_coordinator.consume_writer_admission",side_effect=consume), \
                patch("account_coordinator.publish_writer_permits",side_effect=step("permit")), \
                patch("account_coordinator.release_writer_gates") as release:
            def start():
                return start_initial_writers(self.api,Approver(),object(),object(),object(),coordinator,{},
                    TENANT,ALIAS,self.keys["witness"][1],self.pre_checkpoint["generation"],"v2.1.7",settings,
                    (seeds,ca,cert,key),clock=lambda:self.now)
            pending=start()
            self.assertEqual(pending,{"state":"account_initial_history_promotion_required","tenant":TENANT,
                                      "generation":self.pre_handoff["generation"],"activationAllowed":False})
            self.assertEqual(calls,["checkpoint","needs-local-promotion"])
            self.assertEqual(coordinator.state,self.pre_handoff)
            release.assert_not_called()
            promoted=True
            result=start()
            self.assertEqual(result["state"],"account_initial_writers_prepared")
            self.assertEqual(calls,["checkpoint","needs-local-promotion","handoff","runtime","reserve","admit","consume","permit"])
            self.assertEqual(result["consumptionDigest"],digest(coordinator.state["accountAdmissionConsumed"]))
            release.assert_not_called()

    def test_initial_start_resumes_reserved_pair_and_requires_release_digest(self):
        from account_coordinator import start_initial_writers
        owner=self
        class Coordinator:
            def call(self,request):
                return owner.w.status(TENANT)
        class Approver:
            def get(self,path):
                return path.rsplit("/",1)[1]
        api=self.api
        approver,creator,releaser=Approver(),object(),object()
        calls=[]
        seeds={k:char*32 for k,char in zip(("secret-key","internal-token","oauth-jwt"),"abc")}
        ca,cert,key=b"ca",b"cert",b"key"
        materials=(seeds,ca,cert,key)
        settings={"images":{r:"example/"+r+"@sha256:"+"a"*64 for r in ROLES},"quotaBytes":1024}
        def secret_data(name,*_):
            return {"gtmd-history-tls":{"ca.crt":ca,"tls.crt":cert,"tls.key":key},
                    "gtmd-sync-ca":{"tls.crt":ca},
                    "gtmd-history-runtime":{k:v.encode() for k,v in seeds.items()}}[name]
        def admit(*_):
            calls.append("admit")
            return {"state":"account_workloads_gated"}
        def consume(*_,**__):
            calls.append("consume")
            return {"receipt":self.consume()}
        def publish(*_,**kw):
            calls.append("publish")
            if kw.get("released"):
                return {"proofs":{r:{"payload":{"runtimeVerified":True}} for r in ROLES}}
        def release(*_,**__):
            calls.append("release")
            return {"state":"account_writer_gates_released","activationAllowed":False}
        def start(confirm=None,selected=settings,material=materials,generation=None):
            return start_initial_writers(api,approver,creator,releaser,object(),Coordinator(),{},
                TENANT,ALIAS,self.keys["witness"][1],self.before["generation"]-1 if generation is None else generation,
                "v2.1.7",selected,material,confirm_consumption=confirm,clock=lambda:self.now)
        with patch("account_coordinator.reservation_guard"), \
                patch("account_workload.validate_history_tls"), \
                patch("account_workload.secret_data",side_effect=secret_data), \
                patch("account_workload.candidate",return_value=(self.plan,{})), \
                patch("account_workload.admit",side_effect=admit), \
                patch("account_coordinator.consume_writer_admission",side_effect=consume), \
                patch("account_coordinator.publish_writer_permits",side_effect=publish), \
                patch("account_coordinator.release_writer_gates",side_effect=release):
            with self.assertRaisesRegex(RecoveryError,"account_initial_start_consumption_conflict"):
                start("0"*64)
            self.assertEqual(calls,[])
            prepared=start()
            self.assertEqual(prepared["state"],"account_initial_writers_prepared")
            self.assertFalse(prepared["activationAllowed"])
            self.assertEqual(calls,["admit","consume","publish"])
            self.assertEqual(start(),prepared)
            self.assertEqual(calls,["admit","consume","publish","publish"])
            with self.assertRaisesRegex(RecoveryError,"account_initial_start_consumption_conflict"):
                start("0"*64)
            with self.assertRaisesRegex(RecoveryError,"account_initial_start_materials_conflict"):
                start(prepared["consumptionDigest"],material=(seeds,b"altered",cert,key))
            with self.assertRaisesRegex(RecoveryError,"account_initial_start_generation_conflict"):
                start(prepared["consumptionDigest"],generation=99)
            self.assertEqual(calls,["admit","consume","publish","publish"])
            self.assertEqual(start(prepared["consumptionDigest"])["state"],"account_initial_writer_mounts_verified")
            self.assertEqual(calls[-2:],["release","publish"])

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
        container["state"]="CONTAINER_EXITED"
        with self.assertRaisesRegex(RecoveryError,"account_live_writer_terminated"):
            account_runtime_view(Cri(),TENANT,"sync",ids["sync"],"scheduled")
        container["state"]="CONTAINER_RUNNING"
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

    def test_live_git_read_pinned_relative_path_and_bound(self):
        import os
        from account_host import live_git_read,pinned_live_repository
        if os.getgid()!=os.getuid():
            self.skipTest("fixture requires same uid/gid")
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/"private"
            root=base/"volume"
            root.mkdir(parents=True)
            repo=root/"git"
            subprocess.run(["git","init","-q","--bare",str(repo)],check=True)
            def git(*args,data=None):
                return subprocess.check_output(["git","--git-dir="+str(repo),"-c","user.name=fixture",
                    "-c","user.email=fixture@example.invalid",*args],input=data).strip()
            tree=git("mktree",data=b"")
            head=git("commit-tree",tree.decode(),data=b"fixture\n")
            git("update-ref","refs/heads/gtm-tenant",head.decode())
            git("config","core.bare","false")
            # A missing intermediate directory reproduces the real role host
            # failure after Sync sets core.worktree=/data/files. A missing
            # final component alone does not reproduce Git's path error.
            invisible=base/"missing-parent"/"files"
            git("config","core.worktree",str(invisible))
            import shutil
            executables=list(dict.fromkeys(("/usr/bin/git",shutil.which("git") or "/usr/bin/git")))
            real_popen=subprocess.Popen
            calls=[]
            selected=executables[0]
            def run(command,**kwargs):
                # Native CI executes the actual setpriv command as root;
                # here exercise the real Git/FD/pipe logic as the already
                # unprivileged fixture owner and verify every required flag.
                self.assertEqual(command[:8],["/usr/bin/setpriv","--reuid=1000","--regid=1000",
                    "--clear-groups","--no-new-privs","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all"])
                self.assertEqual(command[8:12],["/usr/bin/git","--no-pager","--git-dir=.","--bare"])
                self.assertEqual(kwargs["env"]["GIT_COMMON_DIR"],".")
                self.assertNotIn("GIT_WORK_TREE",kwargs["env"])
                self.assertNotIn("pass_fds",kwargs)
                calls.append(kwargs["cwd"])
                return real_popen([selected,*command[9:]],**kwargs)
            with patch("account_host.UID",os.getuid()),patch("account_host.subprocess.Popen",side_effect=run):
                with pinned_live_repository(root,"sync") as fd:
                    base.chmod(0)
                    try:
                        for selected in executables:
                            with self.subTest(git=selected):
                                self.assertEqual(live_git_read(fd,"symbolic-ref","-q","refs/heads/gtm-tenant"),b"")
                                self.assertEqual(live_git_read(fd,"rev-parse","--verify","refs/heads/gtm-tenant").strip(),head)
                                self.assertEqual(live_git_read(fd,"for-each-ref","--format=%(refname) %(objectname)").strip(),
                                                 b"refs/heads/gtm-tenant "+head)
                                self.assertIn(b"fixture",live_git_read(fd,"cat-file","-p",head.decode()))
                                self.assertEqual(live_git_read(fd,"ls-tree","-r",head.decode()),b"")
                                self.assertEqual(live_git_read(fd,"rev-list","--max-count=1",head.decode()).strip(),head)
                                self.assertEqual(live_git_read(fd,"log","--format=%H","-1",head.decode()).strip(),head)
                                with self.assertRaisesRegex(RecoveryError,"account_live_git_read_only"):
                                    live_git_read(fd,"update-ref","refs/heads/gtm-tenant","0"*40)
                                with patch("account_host.MAX",10):
                                    with self.assertRaisesRegex(RecoveryError,"account_live_git_read_failed"):
                                        live_git_read(fd,"rev-parse","--verify","refs/heads/gtm-tenant")
                    finally:
                        base.chmod(0o700)
                    self.assertEqual(calls,[f"/proc/self/fd/{fd}"]*(8*len(executables)))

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

    def test_live_append_same_pair_and_existing_watermarked_cas(self):
        from tenant_config import live_account_snapshot
        signed=self.consume()
        receipt=verify(signed,self.keys["witness"][1])
        cd=digest(signed)
        public=self.keys["witness"][1]
        old=self.w.status(TENANT)
        with self.assertRaisesRegex(RecoveryError,"account_live_append_challenge_required"):
            self.w.challenge(TENANT,"anchor")
        permits={r:self.permit(r) for r in ROLES}
        challenge=dispatch(self.w,{"action":"challenge","tenant":TENANT,"kind":"anchor",
                                   "targetRole":None,"targetPvcUid":None,"purpose":"account_live_append"})
        ch=verify(challenge,public)
        self.assertEqual(challenge,self.w.challenge(TENANT,"anchor",purpose="account_live_append"))
        self.assertEqual(self.permit("sync"),permits["sync"])
        new={**old["refs"],"refs/heads/main":"b"*40,"refs/heads/gtm-vault":"c"*40}
        self.assertNotEqual(new,old["refs"])
        def evidence(role,manifest,**extra):
            return self.sign(role,{"schema":1,"kind":"replica_scan","tenant":TENANT,"role":role,"cloud":role,
                "challengeDigest":digest(ch),"refs":manifest,"verifiedUnix":self.now,"appendOnlyVerified":True,
                "consumptionDigest":cd,"startupDigest":receipt["startupDigests"][role],"permit":permits[role],
                "runtimeId":("a" if role=="sync" else "b")*64,**extra})
        before=self.w.status(TENANT)
        for sm,hm in ((new,old["refs"]),(old["refs"],new),({**new,"refs/heads/gtm-tenant":"e"*40},)*2):
            with self.assertRaises(RecoveryError):
                self.w.anchor(TENANT,evidence("sync",sm),evidence("history",hm))
            self.assertEqual(before,self.w.status(TENANT))
        wrong=evidence("sync",new)
        wrong=self.sign("sync",{**wrong["payload"],"permit":permits["history"]})
        with self.assertRaisesRegex(RecoveryError,"account_live_append_proof_not_current"):
            self.w.anchor(TENANT,wrong,evidence("history",new))
        self.backend.lose=True
        with self.assertRaisesRegex(RecoveryError,"lost_response"):
            self.w.anchor(TENANT,evidence("sync",new),evidence("history",new))
        self.w=self.make_witness()
        current=self.w.status(TENANT)
        self.assertEqual(current["generation"],old["generation"]+1)
        self.assertEqual(current["refs"],new)
        self.assertEqual(current["accountWatermark"],old["accountWatermark"])
        self.assertEqual(current["accountAdmissionConsumed"],signed)
        self.assertEqual(current["writerFence"]["writers"],self.identities)
        self.assertEqual(live_account_snapshot(current,public,TENANT,ALIAS,cd)[1]["tenantRef"],old["refs"]["refs/heads/gtm-tenant"])
        broken=deepcopy(current);broken.pop("accountLiveAnchor")
        with self.assertRaises(RecoveryError):
            live_account_snapshot(broken,public,TENANT,ALIAS,cd)
        self.assertEqual(self.permit("sync"),permits["sync"])
        with self.assertRaises(RecoveryError):
            self.w.anchor(TENANT,evidence("sync",new),evidence("history",new))
        # A fresh physical review of identical data must not mint another
        # generation; the previous signed live anchor remains current.
        ch=verify(self.w.challenge(TENANT,"anchor",purpose="account_live_append"),public)
        again={**new,"refs/heads/gtm-vault":"d"*40}
        with self.assertRaisesRegex(RecoveryError,"account_live_append_vault_already_created"):
            self.w.anchor(TENANT,evidence("sync",again),evidence("history",again))
        replacement=self.sign("sync",{**evidence("sync",new)["payload"],"runtimeId":"f"*64})
        with self.assertRaisesRegex(RecoveryError,"account_live_append_proof_not_current"):
            self.w.anchor(TENANT,replacement,evidence("history",new))
        repeated=self.w.anchor(TENANT,evidence("sync",new),evidence("history",new))
        self.assertEqual(repeated,current["anchor"])
        self.assertEqual(self.w.status(TENANT)["generation"],current["generation"])
        # Freezing still supersedes the new live exception and stops permits.
        fence.freeze(self.w,TENANT,"test-live-append-freeze")
        with self.assertRaises(RecoveryError):
            self.permit("sync")

    def test_live_retention_reserved_roots_only_and_dual_ack(self):
        from retention_protection import PREFIX,MIN_SECONDS,reserve,open_intent,cancel_intent,extend_incident,intent_status
        signed=self.consume()
        receipt=verify(signed,self.keys["witness"][1])
        cd=digest(signed)
        public=self.keys["witness"][1]
        old=self.w.status(TENANT)
        hold="a"*32
        path_digest="d"*64
        reserved=open_intent(self.w,TENANT,hold,path_digest)
        ticket=verify(reserved["ticket"],public)
        ref=PREFIX+hold
        root=old["refs"]["refs/heads/main"]
        self.assertEqual(ticket["oid"],root)
        self.assertEqual(ticket["ref"],ref)
        self.assertIsNone(reserved["notBeforeUnix"])
        self.assertFalse(reserved["retentionConfirmed"])
        permits={r:self.permit(r) for r in ROLES}
        ch=verify(self.w.challenge(TENANT,"anchor",purpose="account_live_append"),public)
        self.assertEqual(ch["retentionRefs"],{ref:root})
        # Resume the same reserved ticket after partial installation, even
        # under an active challenge; do not introduce a new reservation.
        self.assertEqual(verify(reserve(self.w,TENANT,hold,old["generation"])["ticket"],public),ticket)
        with self.assertRaisesRegex(RecoveryError,"retention_requires_current_open_anchor"):
            reserve(self.w,TENANT,"b"*32,old["generation"])
        canceled=cancel_intent(self.w,TENANT,hold,path_digest)
        self.assertEqual(canceled["intent"]["state"],"canceled")
        def evidence(role,manifest):
            return self.sign(role,{"schema":1,"kind":"replica_scan","tenant":TENANT,"role":role,"cloud":role,
                "challengeDigest":digest(ch),"refs":manifest,"verifiedUnix":self.now,"appendOnlyVerified":True,
                "consumptionDigest":cd,"startupDigest":receipt["startupDigests"][role],"permit":permits[role],
                "runtimeId":("a" if role=="sync" else "b")*64})
        new={**old["refs"],ref:root}
        before=self.w.status(TENANT)
        for sm,hm in ((new,old["refs"]),({**new,ref:"c"*40},)*2,
                      ({**old["refs"],PREFIX+"b"*32:root},)*2):
            with self.assertRaises(RecoveryError):
                self.w.anchor(TENANT,evidence("sync",sm),evidence("history",hm))
            self.assertEqual(before,self.w.status(TENANT))
        self.backend.lose=True
        with self.assertRaisesRegex(RecoveryError,"lost_response"):
            self.w.anchor(TENANT,evidence("sync",new),evidence("history",new))
        self.w=self.make_witness()
        current=self.w.status(TENANT)
        self.assertEqual(current["refs"],new)
        self.assertEqual(current["generation"],old["generation"]+1)
        self.assertEqual(current["accountAdmissionConsumed"],signed)
        self.assertEqual(current["accountWatermark"],old["accountWatermark"])
        status=intent_status(current,current["retentionHolds"][hold])
        self.assertEqual(status["protectedSinceUnix"],self.now)
        self.assertEqual(status["notBeforeUnix"],self.now+MIN_SECONDS)
        self.assertEqual(status["confirmedGeneration"],current["generation"])
        self.assertEqual(status["intent"]["state"],"canceled")
        self.assertFalse(status["purgeAllowed"])
        self.assertFalse(status["independentRetentionVerified"])
        self.assertEqual(self.permit("sync"),permits["sync"])
        until=self.now+MIN_SECONDS+3600
        self.assertEqual(extend_incident(self.w,TENANT,until)["holdUntilUnix"],until)
        after=self.w.status(TENANT)
        self.assertEqual(intent_status(after,after["retentionHolds"][hold])["effectiveNotBeforeUnix"],until)
        ch=verify(self.w.challenge(TENANT,"anchor",purpose="account_live_append"),public)
        self.assertEqual(ch["retentionRefs"],{})
        for manifest in (old["refs"],{**new,ref:"d"*40}):
            with self.assertRaises(RecoveryError):
                self.w.anchor(TENANT,evidence("sync",manifest),evidence("history",manifest))
        self.assertEqual(self.w.anchor(TENANT,evidence("sync",new),evidence("history",new)),current["anchor"])

    def test_private_live_retention_resumes_partial_hosts_and_lost_ack(self):
        from account_coordinator import confirm_live_retention
        from retention_protection import PREFIX,MIN_SECONDS
        signed=self.consume()
        receipt=verify(signed,self.keys["witness"][1])
        cd=digest(signed)
        public=self.keys["witness"][1]
        old=self.w.status(TENANT)
        hold="a"*32
        ref=PREFIX+hold
        root=old["refs"]["refs/heads/main"]
        data={r:dict(old["refs"]) for r in ROLES}
        permit={r:self.permit(r) for r in ROLES}
        missing=True
        class Client:
            def call(_,request):
                if request["action"]=="alias-status":
                    return {"tenant":TENANT,"state":"bound","routingAllowed":False}
                return dispatch(self.w,request)
        client=Client()
        def receive(host,request):
            action=request["action"]
            common={"schema":1,"tenant":TENANT,"role":host,"consumptionDigest":cd,
                    "startupDigest":receipt["startupDigests"][host],"permit":permit[host],
                    "runtimeId":("a" if host=="sync" else "b")*64,"verifiedUnix":self.now}
            if action=="handoff-retention-install":
                ticket=verify(request["ticket"],public)
                self.assertEqual(ticket["oid"],root)
                self.assertEqual(ticket["ref"],ref)
                if host=="history" and missing:
                    raise RecoveryError("host_unavailable")
                present=ref in data[host]
                data[host][ref]=root
                return self.sign(host,{**common,"kind":"account_retention_root_installed",
                  "ticketDigest":digest(request["ticket"]),"ref":ref,"oid":root,"alreadyPresent":present})
            self.assertEqual(action,"handoff-live-scan")
            ch=verify(request["challenge"],public)
            return self.sign(host,{**common,"kind":"replica_scan","cloud":host,
                   "challengeDigest":digest(ch),"refs":data[host],"appendOnlyVerified":True})
        def call(h=hold):
            return confirm_live_retention(None,client,client,None,TENANT,ALIAS,public,cd,old["generation"],
                                          old["anchorDigest"],h,clock=lambda:self.now,receive=receive)
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}), \
                patch("account_coordinator.publish_writer_permits"), \
                patch("account_workload.paired_workloads",return_value=(self.identities,{r:"scheduled" for r in ROLES})):
            with self.assertRaisesRegex(RecoveryError,"host_unavailable"):
                call()
            self.assertNotIn(ref,self.w.status(TENANT)["refs"])
            self.assertIsNone(self.w.status(TENANT)["retentionHolds"][hold]["protectedSinceUnix"])
            self.assertIn(ref,data["sync"])
            self.assertNotIn(ref,data["history"])
            self.w.challenge(TENANT,"anchor",purpose="account_live_append")
            missing=False
            result=call()
            self.assertEqual(result["state"],"account_retention_dual_anchored")
            self.assertEqual(result["hold"]["notBeforeUnix"]-result["hold"]["protectedSinceUnix"],MIN_SECONDS)
            self.assertEqual(call(),result)
            with self.assertRaisesRegex(RecoveryError,"account_live_append_generation_conflict"):
                call("b"*32)
            self.assertEqual(data["sync"],data["history"])

    def test_public_history_accounting_requires_exact_dual_anchored_measurement(self):
        from account_coordinator import account_history_accounting
        record=self.account_record
        public=self.keys["witness"][1]
        class Client:
            def call(_,request):
                if request["action"]=="alias-status":
                    return {"tenant":TENANT,"state":"bound","routingAllowed":False}
                return dispatch(self.w,request)
        client=Client()
        def call(receive):
            return account_history_accounting(None,client,client,None,TENANT,ALIAS,public,record,
                                              clock=lambda:self.now,receive=receive)
        self.assertEqual(call(None),{"state":"history_accounting_not_ready"})
        consumed=self.consume()
        receipt=verify(consumed,public)
        state=self.w.status(TENANT)
        permits={r:self.permit(r) for r in ROLES}
        measures={"logicalHistoryBytes":17,"blobCount":2,"objectCount":4,
                  "mainRevision":state["refs"]["refs/heads/main"],"protectedRevisions":[],
                  "representation":"git-ciphertext-blob-bytes"}
        def response(role,request):
            self.assertEqual(request["expectedGeneration"],state["generation"])
            self.assertEqual(request["expectedAnchorDigest"],state["anchorDigest"])
            self.assertEqual(request["previousDigest"],digest(record))
            return self.sign(role,{"schema":1,"kind":"account_history_accounting","tenant":TENANT,
                "role":role,"generation":state["generation"],"anchorDigest":state["anchorDigest"],
                "refsDigest":digest(state["refs"]),"accountVersion":record["version"],"accountDigest":digest(record),
                "consumptionDigest":digest(consumed),"startupDigest":receipt["startupDigests"][role],
                "runtimeId":("a" if role=="sync" else "b")*64,"permit":permits[role],
                "verifiedUnix":self.now,"measurement":measures})
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}), \
                patch("account_workload.paired_workloads",return_value=(self.identities,{r:"scheduled" for r in ROLES})):
            result=call(response)
            self.assertEqual(result["state"],"history_accounting_verified")
            self.assertEqual(result["historyAccounting"]["logicalHistoryBytes"],17)
            self.assertEqual(result["historyAccounting"]["generation"],state["generation"])
            def substituted(role,request):
                answer=response(role,request)
                if role=="history":
                    return self.sign(role,{**answer["payload"],"measurement":{**measures,"logicalHistoryBytes":18}})
                return answer
            with self.assertRaisesRegex(RecoveryError,"replicas_disagree"):
                call(substituted)
            def wrong_root(role,request):
                answer=response(role,request)
                return self.sign(role,{**answer["payload"],"measurement":{**measures,"mainRevision":"d"*40}})
            with self.assertRaisesRegex(RecoveryError,"invalid_measurement"):
                call(wrong_root)
            def bad_permit(role,request):
                answer=response(role,request)
                return self.sign(role,{**answer["payload"],"permit":permits["history" if role=="sync" else "sync"]})
            with self.assertRaises(RecoveryError):
                call(bad_permit)
            self.assertEqual(self.w.status(TENANT)["generation"],state["generation"])

    def test_public_vault_ack_requires_existing_signed_dual_anchor(self):
        from account_coordinator import account_vault
        from tenant_config import vault_ciphertext
        record=self.account_record
        public=self.keys["witness"][1]
        encrypted=base64.b64encode(b"GTMV\x01"+b"a"*136).decode()
        other=base64.b64encode(b"GTMV\x01"+b"b"*136).decode()
        class Client:
            def call(_,request):
                if request["action"]=="alias-status":
                    return {"tenant":TENANT,"state":"bound","routingAllowed":False}
                return dispatch(self.w,request)
        client=Client()
        calls=[]
        data={"sync":None,"history":None}
        def receive(host,request):
            calls.append((host,request["action"]))
            self.assertEqual(request["previousDigest"],digest(record))
            if request["action"]=="handoff-vault-create":
                self.assertEqual(host,"sync")
                data["sync"]=data["history"]=request["ciphertext"]
                return {"state":"replicated"}
            return {"head":self.w.status(TENANT)["refs"]["refs/heads/gtm-vault"],"ciphertext":data[host]}
        def call(ciphertext=None):
            return account_vault(None,client,client,None,TENANT,ALIAS,public,record,ciphertext,
                                 clock=lambda:self.now,receive=receive)
        self.assertEqual(call(),{"state":"vault_not_ready"})
        self.consume()
        def anchor(*args,**kwargs):
            ch=verify(self.w.challenge(TENANT,"anchor",purpose="account_live_append"),public)
            st=self.w.status(TENANT)
            consumed=verify(st["accountAdmissionConsumed"],public)
            refs={**st["refs"],"refs/heads/gtm-vault":"c"*40}
            proofs={}
            for r in ROLES:
                proofs[r]=self.sign(r,{"schema":1,"kind":"replica_scan","tenant":TENANT,"role":r,"cloud":r,
                    "challengeDigest":digest(ch),"refs":refs,"verifiedUnix":self.now,"appendOnlyVerified":True,
                    "consumptionDigest":digest(st["accountAdmissionConsumed"]),"startupDigest":consumed["startupDigests"][r],
                    "permit":self.permit(r),"runtimeId":("a" if r=="sync" else "b")*64})
            return self.w.anchor(TENANT,proofs["sync"],proofs["history"])
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}), \
                patch("account_coordinator.publish_writer_permits"), \
                patch("account_coordinator.anchor_live_append",side_effect=RecoveryError("lost_response")):
            self.assertEqual(call(),{"state":"vault_missing"})
            before=self.w.status(TENANT)["anchor"]
            with self.assertRaisesRegex(RecoveryError,"lost_response"):
                call(encrypted)
            self.assertEqual(self.w.status(TENANT)["anchor"],before)
            with self.assertRaises(RecoveryError):
                call()
        with patch("account_coordinator.enrolled_hosts",return_value={r:r for r in ROLES}), \
                patch("account_coordinator.publish_writer_permits"), \
                patch("account_coordinator.anchor_live_append",side_effect=anchor):
            self.assertEqual(call(encrypted),{"state":"vault_found","ciphertext":encrypted,"replicated":True})
            created=self.w.status(TENANT)["anchor"]
            self.assertEqual(call(encrypted),{"state":"vault_found","ciphertext":encrypted,"replicated":True})
            self.assertEqual(call(other),{"state":"vault_conflict"})
            self.assertEqual(self.w.status(TENANT)["anchor"],created)
            data["history"]=other
            with self.assertRaisesRegex(RecoveryError,"account_vault_replicas_disagree"):
                call()
            with self.assertRaises(RecoveryError):
                call("invalid")
            self.now+=2000
            self.assertEqual(call(encrypted),{"state":"vault_forbidden"})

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
