"""CI-only integrated native Sync recovery on real loop-backed LVM.

No tenant data, no actual provider or writer enrollment. Existing production
guard, witness, mTLS Git source, stage runner and native restore run unchanged.
Kubernetes allocation/binding observations and old-volume stop proofs are
fixtures; native kind tests cover the actual binder/admission separately.
"""
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import threading
import time
import uuid
from unittest.mock import patch

from recovery_crypto import RecoveryError
from replica_evidence import attest
import recovery_source
import stage_mount_guard
import stage_runner
from controller import inventory
from local_lvm_fence import Lvm


PORT=24443
URL="https://127.0.0.1:"+str(PORT)+"/repo.git"
INCIDENT="ci-native-checkpoint"


def cmd(*args, cwd=None):
    return subprocess.check_output(args,cwd=cwd,stderr=subprocess.DEVNULL,timeout=60)


def cleanup(*args):
    subprocess.run(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)


def uid():
    return str(uuid.uuid4())


def isolated_data(stack):
    if os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("paired_native_lvm_ci_only")
    # Require the workflow's private mount namespace, not host-wide mounts.
    if os.readlink("/proc/self/ns/mnt")==os.readlink("/proc/1/ns/mnt"):
        raise RuntimeError("paired_native_lvm_requires_private_mount_namespace")
    path=Path("/data")
    if not path.exists():
        path.mkdir()
        stack.callback(path.rmdir)
    if path.is_symlink() or not path.is_dir() or path.is_mount():
        raise RuntimeError("paired_native_lvm_invalid_data_mount")
    cmd("mount","-t","tmpfs","-o","size=256m,mode=0700","tmpfs",str(path))
    stack.callback(cleanup,"umount",str(path))
    return path


def targets(root,tenant,stack):
    backing=root/"paired-ci-disk"
    with backing.open("wb") as stream:
        stream.truncate(512*1024*1024)
    loop=cmd("losetup","--find","--show",str(backing)).decode().strip()
    if not loop.startswith("/dev/loop"):
        raise RuntimeError("unexpected_loop_device")
    stack.callback(cleanup,"losetup","-d",loop)
    cmd("pvcreate","--yes",loop)
    stack.callback(cleanup,"pvremove","-y",loop)
    vg="gtmd-ci-"+uuid.uuid4().hex[:12]
    cmd("vgcreate",vg,loop)
    stack.callback(cleanup,"vgremove","-f","-y",vg)
    machine=Path("/etc/machine-id").read_text().strip()
    cfgs=[]
    pvs={}
    node_uid=uid()
    for label in ("primary","live"):
        pvc=uid()
        name="pvc-"+pvc
        cmd("lvcreate","-L","160M","-n",name,"--addtag","gtmd.tenant."+tenant,
            "--addtag","gtmd.role.sync","--addtag","gtmd.pvc."+pvc,vg)
        dev=Path("/dev")/vg/name
        deadline=time.monotonic()+10
        while not dev.exists():
            if time.monotonic()>=deadline:
                raise RuntimeError("paired_native_lvm_device_missing")
            time.sleep(.2)
        mount=root/("stage-"+label)
        mount.mkdir()
        cmd("mkfs.ext4","-q","-F",str(dev))
        cmd("mount",str(dev),str(mount))
        stack.callback(cleanup,"umount",str(mount))
        row=json.loads(cmd("lvs","--reportformat","json","-o","vg_uuid,lv_uuid",
                           vg+"/"+name))["report"][0]["lv"][0]
        pv_name="ci-"+label
        cfg={"tenant":tenant,"role":"sync","incident":INCIDENT,"machineId":machine,
             "nodeName":"ci-node","pvName":pv_name,"pvUid":uid(),"pvcUid":pvc,
             "mount":str(mount),"vgName":vg,"vgUuid":row["vg_uuid"],"lvUuid":row["lv_uuid"]}
        cfgs.append(cfg)
        pvs["/api/v1/persistentvolumes/"+pv_name]={
            "metadata":{"name":pv_name,"uid":cfg["pvUid"],"annotations":{
                "gtmd.io/node":"ci-node","gtmd.io/node-uid":node_uid,"gtmd.io/disk-id":"a"*24}},
            "spec":{"local":{"path":str(mount)},"claimRef":{"uid":pvc},
                    "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[
                        {"key":"kubernetes.io/hostname","operator":"In","values":["ci-host"]}]}]}}},
            "status":{"phase":"Bound"}}
    storage=inventory({"storageClasses":["repair"],"nodes":[{"name":"ci-node",
        "uid":node_uid,"hostname":"ci-host","cloud":"sync-cloud",
        "disks":[{"id":"a"*24,"mount":str(root)}]}]})
    class Kube:
        def get(self,path):
            return pvs[path]
    return cfgs,storage,Kube()


def certificates(root):
    tls=root/"stage-tls"
    tls.mkdir()
    def openssl(*args):
        return cmd("openssl",*args,cwd=tls)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
        "-subj","/CN=CI CA","-keyout","ca.key","-out","ca.crt",
        "-addext","basicConstraints=critical,CA:TRUE",
        "-addext","keyUsage=critical,keyCertSign,cRLSign",
        "-addext","subjectKeyIdentifier=hash")
    for n in ("server","target"):
        openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+n,
                "-keyout",n+".key","-out",n+".csr")
        (tls/(n+".ext")).write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"+
            ("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
             if n=="server" else "extendedKeyUsage=clientAuth\n"))
        openssl("x509","-req","-in",n+".csr","-CA","ca.crt","-CAkey","ca.key",
                "-CAcreateserial","-days","1","-extfile",n+".ext","-out",n+".crt")
    return tls


def stage(root,server,api,witness,public,signing,tenant,repo,engine,age_key,stack):
    cfgs,storage,kube=targets(root,tenant,stack)
    primary,live=cfgs
    def call(action,**fields):
        return api.call({"action":action,"tenant":tenant,**fields})
    # The earlier simulated stop deadline can be a few seconds in the
    # future; use real wall clock for actual signed ticket and receipt.
    deadline=time.monotonic()+15
    while time.time()<witness.now():
        if time.monotonic()>=deadline:
            raise RuntimeError("fixture_clock_not_current")
        time.sleep(.1)
    witness.clock=time.time
    call("plan-repair",incident=INCIDENT,targetRole="sync",
         targetPvcUid=primary["pvcUid"],targetLivePvcUid=live["pvcUid"])
    challenge=call("challenge",kind="repair",targetRole="sync",targetPvcUid=primary["pvcUid"])
    evidence=attest(repo,challenge,public,signing["history"],tenant,"history","history-cloud",timeout=60)
    repair=call("start-repair",evidence=evidence)
    operation=repair["operation"]
    status=call("status")
    anchor=root/"stage-anchor.json"
    manifest=root/"stage-refs.json"
    anchor.write_text(json.dumps(status["anchor"]))
    manifest.write_text(json.dumps(status["refs"]))
    source,expected=recovery_source.verify_source(repo,manifest,anchor,public,
                tenant,status["generation"],readonly=False)
    tls=certificates(root)
    fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert((tls/"target.crt").read_text())).hexdigest()
    context=recovery_source.tls_context(tls/"server.crt",tls/"server.key",tls/"ca.crt")
    http=recovery_source.make_source(("127.0.0.1",PORT),context,source,expected,{fp},60)
    thread=threading.Thread(target=http.serve_forever,daemon=True)
    thread.start()
    identity={"tenant":tenant,"generation":status["generation"],"target_role":"sync",
              "target_cloud":"sync-cloud","target_pvc_uid":primary["pvcUid"]}
    allocation={"state":"allocated","targetPvcUid":primary["pvcUid"],"targetPV":primary["pvName"],
                "targetLivePvcUid":live["pvcUid"],"targetLivePV":live["pvName"],"activationAllowed":False}
    lvm=Lvm()
    def guard():
        # The actual Kubernetes binder is tested in the kind job. Here
        # only its allocation observation and API PV objects are synthetic.
        with patch.object(stage_mount_guard,"inspect_allocation",return_value=allocation):
            return stage_mount_guard.verify_binding(kube,api,public,storage,"repair",primary,
                identity,operation,lvm,primary["machineId"],live_inventory=live)
    env={k:str(tls/v) for k,v in (("GIT_SSL_CAINFO","ca.crt"),("GIT_SSL_CERT","target.crt"),
                                 ("GIT_SSL_KEY","target.key"))}
    env.update(NO_PROXY="127.0.0.1",no_proxy="127.0.0.1")
    cfg={"deviceId":server.id,"folderId":"checkpoint-test","identityRef":"refs/heads/gtm-tenant"}
    args=(api,identity,operation,Path(primary["mount"]),public,signing["sync"],60)
    kw={"guard":guard,"live_root":Path(live["mount"]),"sync_config":cfg,
        "sync_age_key":age_key,"sync_engine_version":engine}
    try:
        with patch.dict(os.environ,env):
            class StatusOnly:
                def call(self,value):
                    assert value["action"]=="status",value["action"]
                    return api.call(value)
            verify_args=(StatusOnly(),identity,operation,Path(primary["mount"]),public,None,60)
            before=call("status")
            try:
                stage_runner.run(*verify_args,**kw,verify_only=True)
            except RecoveryError as exc:
                assert str(exc)=="prepared_sync_stage_lock_missing",str(exc)
            else:
                raise AssertionError("verification_created_missing_lock")
            assert all(not (Path(c["mount"])/".gtmd-stage.lock").exists() for c in cfgs)
            assert call("status")==before
            result=stage_runner.run(*args,**kw)
            assert result["state"]=="staged_verified" and result["activationAllowed"] is False
            result=stage_runner.run(*args,**kw)
            assert result["state"]=="sync_checkpoint_prepared" and result["deviceIdVerified"] is True
            assert result["checkpointBytesVerified"] is True and result["activationAllowed"] is False
            assert stage_runner.run(*args,**kw)==result
            before=call("status")
            verified=stage_runner.run(*verify_args,**kw,verify_only=True)
            assert verified=={**result,"state":"sync_checkpoint_reverified"}
            assert call("status")==before
            attempt=before["repair"]["ticket"]["operation"]
            ready_path=Path(primary["mount"])/attempt/"sync-state"/"ready.json"
            hidden=ready_path.with_name("ready.test-backup")
            ready_path.rename(hidden)
            try:
                try:
                    stage_runner.run(*verify_args,**kw,verify_only=True)
                except RecoveryError as exc:
                    assert str(exc)=="prepared_sync_checkpoint_required",str(exc)
                else:
                    raise AssertionError("verification_recreated_missing_ready")
                assert not ready_path.exists()
                assert call("status")==before
            finally:
                hidden.rename(ready_path)
            assert stage_runner.run(*verify_args,**kw,verify_only=True)==verified
            print("PASS: paired checkpoint verification refuses missing ready without repair or witness mutation",flush=True)
    finally:
        http.shutdown()
        http.server_close()
        thread.join(timeout=10)
    final=call("status")
    assert final["repair"]["receipt"]["physicalScrub"] is True
    assert final["repair"]["state"]=="staged_verified" and final["activationAllowed"] is False
    assert final["generation"]==status["generation"] and final["refs"]==expected
    attempt=final["repair"]["ticket"]["operation"]
    home=Path(primary["mount"])/attempt/"sync-state"/"syncthing"
    files=Path(live["mount"])/attempt/"files"
    ready=json.loads((home.parent/"ready.json").read_text())
    assert ready["schema"]==3 and ready["targetLivePvcUid"]==live["pvcUid"]
    assert ready["activationAllowed"] is False and home.stat().st_dev!=files.stat().st_dev
    print("PASS: actual signed repair ticket, mTLS Git fetch, receipt and native checkpoint on two LVM filesystems; verified retry",flush=True)
    return home,files
