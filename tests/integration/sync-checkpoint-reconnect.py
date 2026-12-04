#!/usr/bin/env python3
"""Disposable native-index checkpoint and stale-peer reconnect experiment.

Three synthetic devices in a single --network none container; no actual
tenant, production checkpoint format, writer enrollment or activation.
Never copies a live database or runs two instances of one Device ID.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import signal
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch
from contextlib import ExitStack
import xml.etree.ElementTree as ET

sys.path[:0]=[str(Path(__file__).resolve().parents[2]/"server/integrity"),
              str(Path(__file__).resolve().parents[2]/"server/storage-controller")]
from git_integrity import refs, stage_rebuild

FOLDER="checkpoint-test"
FIELDS=("name","version","size","numBlocks","deleted","invalid","localFlags",
        "ignored","mustRescan","type")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, data=None, cwd=None):
    return subprocess.run(args,input=data,cwd=cwd,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,check=True,timeout=60).stdout


def isolated():
    require({name for _,name in socket.if_nameindex()}=={"lo"},"network_none_required")


def live_group_members(group):
    # /proc/<pid>/stat: after the final ')' the fields are state, ppid,
    # pgrp, session. Ignore zombies: they cannot write or hold sockets.
    members=[]
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            fields=(path/"stat").read_text().rsplit(")",1)[1].split()
        except (FileNotFoundError,ProcessLookupError):
            continue
        if int(fields[2])==group and fields[0] not in ("Z","X"):
            members.append(int(path.name))
    return members


def wait_group_stopped(group, timeout=30):
    deadline=time.monotonic()+timeout
    while live_group_members(group):
        require(time.monotonic()<deadline,"native_process_group_not_stopped")
        time.sleep(0.05)


def processes_with_home(home):
    # Independent of the process group: an escaped monitor/worker must
    # not be mistaken for a stopped fixture. Never print its command line.
    arg=os.fsencode("--home="+str(home))
    result=[]
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            args=(path/"cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError,ProcessLookupError):
            continue
        if arg in args:
            result.append(int(path.name))
    return result


def require_free_port(port):
    # Match the native TCP listener's reuse-address behavior (TIME_WAIT
    # alone is not a running writer). Do not use SO_REUSEPORT.
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            listener.bind(("127.0.0.1",port))
            listener.listen(1)
        except OSError:
            raise RuntimeError("native_fixture_port_not_released_"+str(port)) from None


def home_change_counts(before,after):
    # Fixture-only diagnostics: categories and counts, never names or hashes.
    result={}
    for name in before.keys()|after.keys():
        if before.get(name)==after.get(name):
            continue
        kind=next((suffix for suffix in ("-wal","-shm","-journal",".db")
                   if name.endswith(suffix)),"other")
        change=("added" if name not in before else "missing" if name not in after
                else "changed")
        key=kind+":"+change
        result[key]=result.get(key,0)+1
    return result


def verify_fixture_guards(root):
    # A real child in a new session, carrying only a synthetic home argument,
    # must be observed even without using its process group.
    home=root/"guard-test-home"
    child=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)",
                            "--home="+str(home)],start_new_session=True)
    try:
        require(child.pid in processes_with_home(home),"fixture_process_probe_missed_child")
    finally:
        child.kill()
        child.wait(timeout=10)
    require(not processes_with_home(home),"fixture_process_probe_stale")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.listen(1)
        port=listener.getsockname()[1]
        try:
            require_free_port(port)
        except RuntimeError as exc:
            require(str(exc)=="native_fixture_port_not_released_"+str(port),
                    "unexpected_fixture_port_error")
        else:
            raise RuntimeError("fixture_port_probe_missed_listener")
    require_free_port(port)
    require(home_change_counts({"index/a.db-wal":[1],"index/a.db":[2]},
                               {"index/a.db-wal":[3],"config.xml":[4]})==
            {"-wal:changed":1,".db:missing":1,"other:added":1},
            "fixture_home_diagnostic_mismatch")


class Device:
    def __init__(self, root, name, port, files_root=None):
        self.name=name
        self.home=root/(name+"-home")
        self.files=(files_root or root)/(name+"-files")
        self.files.mkdir()
        self.port=port
        self.gui=port+1000
        self.key=secrets.token_hex(32)
        self.process=None
        self.direct_worker=(name=="server" and os.environ.get("GTMD_TEST_CRASH_CHECKPOINT")=="1")
        self.log=root/(name+".log")
        run("syncthing","generate","--home="+str(self.home),"--no-port-probing")
        self.id=run("syncthing","device-id","--home="+str(self.home)).decode().strip()
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def configure(self, peers, password, server=False):
        config=self.home/"config.xml"
        tree=ET.parse(config)
        root=tree.getroot()
        for node in root.findall("folder")+root.findall("device"):
            root.remove(node)
        folder=ET.SubElement(root,"folder",{"id":FOLDER,"label":FOLDER,
            "path":str(self.files),"type":"receiveencrypted" if server else "sendreceive",
            "rescanIntervalS":"3","fsWatcherEnabled":"false"})
        ET.SubElement(folder,"device",{"id":self.id})
        ET.SubElement(root,"device",{"id":self.id,"name":self.name})
        for peer in peers:
            peer_config=ET.SubElement(root,"device",{"id":peer.id,"name":peer.name,
                                                    "untrusted":"false" if server else "true"})
            ET.SubElement(peer_config,"address").text="tcp://127.0.0.1:"+str(peer.port)
            member=ET.SubElement(folder,"device",{"id":peer.id})
            if not server:
                ET.SubElement(member,"encryptionPassword").text=password
        options=root.find("options")
        require(options is not None,"missing_generated_options")
        values={"listenAddress":"tcp://127.0.0.1:"+str(self.port),
                "globalAnnounceEnabled":"false","localAnnounceEnabled":"false",
                "relaysEnabled":"false","natEnabled":"false","urAccepted":"-1",
                "autoUpgradeIntervalH":"0","reconnectionIntervalS":"2"}
        for name,value in values.items():
            for node in options.findall(name):
                options.remove(node)
            ET.SubElement(options,name).text=value
        tree.write(config,encoding="utf-8",xml_declaration=True)
        if server:
            require(password.encode() not in config.read_bytes(),"server_received_folder_password")

    def api(self, path, params=None, post=False):
        url="http://127.0.0.1:"+str(self.gui)+"/rest/"+path
        if params:
            url+="?"+urllib.parse.urlencode(params)
        request=urllib.request.Request(url,data=b"" if post else None,
                     headers={"X-API-Key":self.key},method="POST" if post else "GET")
        with self.opener.open(request,timeout=15) as response:
            raw=response.read(4*1024*1024)
        return json.loads(raw) if raw else None

    def assert_stopped(self):
        require(self.process is None,"duplicate_device_process")
        require(not processes_with_home(self.home),"native_fixture_home_process_survived")
        require_free_port(self.port)
        require_free_port(self.gui)

    def start(self):
        isolated()
        self.assert_stopped()
        env=os.environ.copy()
        # Pinned Syncthing v2.1.7: STMONITORED selects syncthingMain
        # rather than monitorMain. Only the crash receiver uses it; clean
        # fixtures retain the ordinary monitor path.
        if self.direct_worker:
            env["STMONITORED"]="yes"
        else:
            env.pop("STMONITORED",None)
        with self.log.open("ab") as log:
            self.process=subprocess.Popen(["syncthing","serve","--home="+str(self.home),
                 "--no-browser","--no-restart","--no-upgrade","--no-port-probing",
                 "--gui-address=http://127.0.0.1:"+str(self.gui),"--gui-apikey="+self.key],
                 stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True,env=env)
        wait("device_start_"+self.name,
             lambda:self.api("system/status")["myID"]==self.id,[self],60)

    def stop(self):
        if self.process is None:
            return
        child=self.process
        require(child.poll() is None,"device_exited_before_checkpoint")
        self.api("system/shutdown",post=True)
        require(child.wait(timeout=30)==0,"unclean_device_shutdown")
        wait_group_stopped(child.pid)
        self.process=None
        self.assert_stopped()

    def crash(self):
        # The fixture has no external network, no live tenant and no
        # concurrent process with this Device ID. No graceful shutdown.
        child=self.process
        require(child is not None and child.poll() is None,"device_not_running_for_crash")
        require(os.getpgid(child.pid)==child.pid,"invalid_native_process_group")
        require(self.direct_worker and set(live_group_members(child.pid))=={child.pid}
                and set(processes_with_home(self.home))=={child.pid},
                "native_crash_worker_not_single_process")
        # The receiver is the verified direct worker. Kill its private group
        # as well, never a process outside this disposable fixture.
        os.killpg(child.pid,signal.SIGKILL)
        require(child.wait(timeout=30)==-signal.SIGKILL,"device_not_killed")
        wait_group_stopped(child.pid)
        self.process=None
        self.assert_stopped()

    def cleanup(self):
        if self.process is not None:
            child=self.process
            if live_group_members(child.pid):
                try:
                    os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
            child.wait(timeout=10)
            wait_group_stopped(child.pid,10)
            self.process=None

    def local(self,name):
        try:
            entry=self.api("db/file",{"folder":FOLDER,"file":name}).get("local")
        except urllib.error.HTTPError as exc:
            if exc.code==404:
                return None
            raise
        if not isinstance(entry,dict):
            return None
        return {field:entry.get(field) for field in FIELDS}

    def connected(self,other):
        return self.api("system/connections")["connections"].get(other.id,{}).get("connected") is True

    def idle(self):
        s=self.api("db/status",{"folder":FOLDER})
        return s.get("state")=="idle" and not s.get("error") and s.get("pullErrors")==0


def wait(label,predicate,devices,timeout=150):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        for device in devices:
            require(device.process is not None and device.process.poll() is None,
                    "device_exited_"+device.name)
        try:
            if predicate():
                return
        except (OSError,urllib.error.URLError):
            pass
        time.sleep(.5)
    raise RuntimeError("timeout_"+label)


def opaque_files(root):
    return {p.relative_to(root).as_posix() for p in root.rglob("*")
            if p.is_file() and ".stfolder" not in p.relative_to(root).parts}


def valid(entry,deleted=False):
    return (entry is not None and entry["deleted"] is deleted and entry["invalid"] is False
            and entry["localFlags"]==0 and entry["ignored"] is False
            and entry["mustRescan"] is False and bool(entry["version"]))


def snapshot_metadata(root):
    result={}
    for p in root.rglob("*"):
        if ".stfolder" in p.relative_to(root).parts:
            continue
        s=p.lstat()
        require(stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode),"unexpected_checkpoint_file")
        result[p.relative_to(root).as_posix()]=(stat.S_ISDIR(s.st_mode),
             stat.S_IMODE(s.st_mode),s.st_atime_ns,s.st_mtime_ns,
             None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest())
    return result


def verify_bytes(root,metadata,*,after_scan=False):
    expected_files={n for n,v in metadata.items() if not v[0]}
    # Git does not track empty directories. Before starting the engine the
    # checkpoint must restore them; afterwards Syncthing may clean up empty
    # encrypted filename scaffolding left by a deletion. Never relax a file,
    # its ancestor, the tombstone or the live index comparison.
    required_dirs={parent.as_posix() for name in expected_files
                   for parent in Path(name).parents if parent!=Path(".")}
    for name,(directory,mode,atime,mtime,sha) in metadata.items():
        p=root/name
        require(not p.is_symlink(),"unexpected_checkpoint_symlink")
        if directory:
            if after_scan and name not in required_dirs and not p.exists():
                continue
            require(p.is_dir(),"restored_directory_missing")
        else:
            require(p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest()==sha,
                    "restored_ciphertext_mismatch")
    require(opaque_files(root)==expected_files,
            "restored_ciphertext_set_mismatch")


def verify_scaffolding_contract(root):
    fixture=root/"scaffolding-contract"
    (fixture/"live").mkdir(parents=True)
    (fixture/"empty"/"nested").mkdir(parents=True)
    (fixture/"live"/"file").write_bytes(b"ciphertext")
    metadata=snapshot_metadata(fixture)
    verify_bytes(fixture,metadata)
    shutil.rmtree(fixture/"empty")
    try:
        verify_bytes(fixture,metadata)
    except RuntimeError as exc:
        require(str(exc)=="restored_directory_missing","unexpected_fixture_failure")
    else:
        raise RuntimeError("missing_prestart_directory_accepted")
    verify_bytes(fixture,metadata,after_scan=True)
    (fixture/"live"/"file").unlink()
    try:
        verify_bytes(fixture,metadata,after_scan=True)
    except RuntimeError as exc:
        require(str(exc)=="restored_ciphertext_mismatch","unexpected_fixture_failure")
    else:
        raise RuntimeError("missing_ciphertext_accepted")


def seal_fixture_checkpoint(root,server,repo):
    # The same bounded capture primitive as the trusted host. The fixture
    # supplies a stopped process guard rather than real PVC/LVM bindings.
    from sync_checkpoint import stage_stopped, load, replicate_candidate
    from sync_checkpoint_state import describe_archive, engine_version
    from recovery_crypto import digest, sign, verify, RecoveryError
    def guard():
        server.assert_stopped()
        return {"stopped":True}
    keys=[root/"age-a",root/"age-b"]
    for key in keys:
        run("age-keygen","-o",str(key))
    recipients=[run("age-keygen","-y",str(key)).decode().strip() for key in keys]
    from recovery_witness import Witness, config
    from witness_api import dispatch
    from replica_evidence import attest
    import writer_fence as fence
    signing,public_keys={},{}
    for role in ("witness","sync","history"):
        signing[role],public_keys[role]=root/(role+".key"),root/(role+".pub")
        run("openssl","genpkey","-algorithm","ED25519","-out",str(signing[role]))
        run("openssl","pkey","-in",str(signing[role]),"-pubout","-out",str(public_keys[role]))
    public=public_keys["witness"]
    tenant="gtm-"+"a"*32
    config_path=root/"witness-config.json"
    paired=getattr(server,"paired_stack",None)
    if paired is not None:
        from paired_native_lvm import URL
    config_path.write_text(json.dumps({"tenants":{tenant:{
        role:{"cloud":role+"-cloud","sourceUrl":URL if paired is not None and role=="history" else "https://"+role+".example.invalid/repo.git",
              "publicKey":str(public_keys[role])} for role in ("sync","history")}}}))
    now=[int(time.time())]
    witness=Witness(root/"witness-state",config(config_path,signing["witness"]),
                    signing["witness"],lambda:now[0])
    witness.initialize(tenant)
    class Client:
        def call(self,request):
            return dispatch(witness,request)
    api=Client()
    def call(action,**fields):
        return api.call({"action":action,"tenant":tenant,**fields})
    def scan_pair(ch,a,b):
        return tuple(attest(p,ch,public,signing[role],tenant,role,role+"-cloud",
                            clock=lambda:now[0],timeout=60)
                     for p,role in ((a,"sync"),(b,"history")))
    old=refs(repo)
    history=root/"old-history.git"
    stage_rebuild(str(repo),history,old,60)
    ch=call("challenge",kind="anchor",targetRole=None,targetPvcUid=None)
    first,second=scan_pair(ch,repo,history)
    call("anchor",sync=first,history=second)
    fence.enroll(witness,tenant,{
        "sync":{"podUid":"sync-pod","nodeUid":"sync-node","pvcUids":["sync-data","sync-live"]},
        "history":{"podUid":"history-pod","nodeUid":"history-node","pvcUids":["history-data"]}})
    freeze=verify(call("freeze-writers",incident="ci-native-checkpoint"),public)
    now[0]=freeze["notBeforeUnix"]
    for role in ("sync","history"):
        proof={"schema":1,"kind":"writer_stopped","tenant":tenant,"role":role,
               "challengeDigest":digest(freeze),"identity":freeze["writers"][role],
               "epoch":freeze["epoch"],"processesStopped":True,"writeAccessRevoked":True,
               "oldVolumesIsolated":True,"method":"trusted_host_runtime",
               "evidenceDigest":"a"*64,"verifiedUnix":now[0]}
        call("confirm-writer-stop",role=role,evidence=sign(proof,signing[role]))
    def finalize(a,b,manifest):
        ch=call("frozen-anchor-challenge")
        first,second=scan_pair(ch,a,b)
        return call("frozen-anchor-commit",challenge=ch,sync=first,history=second,
                    expectedRefsDigest=digest(manifest))
    # Actual witness transactions, actual independent Git scans and distinct
    # keys. Physical stop proofs remain fixture assertions, not provider proof.
    # One reviewed candidate binds the previously uncommitted ciphertext
    # and native index in the same generation. The original copies survive.
    from git_integrity import IntegrityError
    staged=root/"preserved-sync.git"
    stage_rebuild(str(repo),staged,old,60)
    engine=engine_version()
    try:
        stage_stopped(staged,api,public,tenant,engine,recipients,
                      server.home,server.files,guard,60)
    except IntegrityError as exc:
        require(str(exc)=="unexpected_worktree_file","unexpected_dirty_capture_error")
    else:
        raise RuntimeError("dirty_capture_requires_explicit_opt_in")
    require(refs(staged)==old,"strict_capture_changed_refs")
    calls=[0]
    def changed_guard():
        calls[0]+=1
        return {"stopped":True,"changed":calls[0]>1}
    try:
        stage_stopped(staged,api,public,tenant,engine,recipients,
                      server.home,server.files,changed_guard,60,preserve_uncommitted=True)
    except RecoveryError as exc:
        require(str(exc)=="checkpoint_source_binding_changed","unexpected_guard_error")
    else:
        raise RuntimeError("changed_guard_not_rejected")
    require(refs(staged)==old,"failed_combined_capture_published_refs")
    # Inject a real filesystem lock only at the native transaction boundary.
    # An earlier empty .lock may make strict fsck fail on some Git builds;
    # that is a valid preflight refusal, not a test of transaction prepare.
    import anchored_git
    def with_native_lock(target, operation):
        real_git=anchored_git.git
        attempts=[]
        def locked_git(path,*args,**kwargs):
            if Path(path)==target and args==("update-ref","--stdin"):
                lock=target/"refs/heads/gtm-tenant.lock"
                lock.parent.mkdir(parents=True,exist_ok=True)
                lock.touch(exist_ok=False)
                attempts.append(True)
                try:
                    return real_git(path,*args,**kwargs)
                finally:
                    lock.unlink()
            return real_git(path,*args,**kwargs)
        with patch.object(anchored_git,"git",side_effect=locked_git):
            try:
                operation()
            except RecoveryError as exc:
                require(str(exc)=="git_update_ref_exit_128","unexpected_native_lock_error")
            else:
                raise RuntimeError("locked_ref_was_published")
        require(len(attempts)==1,"native_transaction_not_exercised")
    with_native_lock(staged,lambda:stage_stopped(
        staged,api,public,tenant,engine,recipients,server.home,server.files,
        guard,60,preserve_uncommitted=True))
    require(refs(staged)==old,"source_lock_partial_publication")
    candidate=stage_stopped(staged,api,public,tenant,engine,recipients,
                            server.home,server.files,guard,60,preserve_uncommitted=True)
    require(candidate["state"]=="checkpoint_candidate_staged"
            and candidate["mainChanged"]
            and candidate["acknowledged"] is False
            and candidate["activationAllowed"] is False
            and refs(repo)==refs(history)==old,"unexpected_checkpoint_authority")
    rebuilt=root/"preserved-history.git"
    stage_rebuild(str(history),rebuilt,old,60)
    repo=staged
    before=call("status")
    ch=call("frozen-anchor-challenge")
    first,second=scan_pair(ch,repo,rebuilt)
    def reject(reason,fn):
        try:
            fn()
        except RecoveryError as exc:
            require(str(exc)==reason,"unexpected_rejection_"+str(exc))
        else:
            raise RuntimeError("expected_rejection_"+reason)
    reject("replicas_disagree",lambda:call("frozen-anchor-commit",challenge=ch,
           sync=first,history=second,expectedRefsDigest=digest(candidate["refs"])))
    reject("checkpoint_candidate_review_changed",lambda:replicate_candidate(
           repo,rebuilt,api,public,tenant,"0"*64,engine,keys[1],60))
    require(call("status")==before and refs(rebuilt)==before["refs"],
            "unreplicated_candidate_changed_anchor")
    divergent=root/"divergent.git"
    stage_rebuild(str(rebuilt),divergent,before["refs"],60)
    from anchored_git import git as isolated_git
    divergent_head=isolated_git(divergent,"commit-tree",
        isolated_git(divergent,"rev-parse","refs/heads/main^{tree}").decode().strip(),
        "-p",before["refs"]["refs/heads/main"],"-m","unrelated divergent main").decode().strip()
    run("git","--git-dir",str(divergent),"update-ref","refs/heads/main",divergent_head)
    reject("checkpoint_replica_diverged",lambda:replicate_candidate(
           repo,divergent,api,public,tenant,digest(candidate["refs"]),engine,keys[1],60))
    with_native_lock(rebuilt,lambda:replicate_candidate(
        repo,rebuilt,api,public,tenant,digest(candidate["refs"]),engine,keys[1],60))
    require(refs(rebuilt)==before["refs"] and call("status")==before,
            "target_lock_partial_publication")
    # Simulate both possible mixed manifests after an interrupted multi-ref
    # commit, not a claim to have reproduced a physical power failure.
    # Do not silently finish or roll back either one.
    for role_ref in ("refs/heads/main","refs/heads/gtm-tenant"):
        partial=root/("partial-"+role_ref.rsplit("/",1)[1]+".git")
        stage_rebuild(str(repo),partial,candidate["refs"],60)
        isolated_git(partial,"update-ref",role_ref,before["refs"][role_ref],
                     candidate["refs"][role_ref])
        mixed=refs(partial)
        require(mixed!=before["refs"] and mixed!=candidate["refs"],
                "partial_manifest_fixture_invalid")
        reject("checkpoint_replica_diverged",lambda:replicate_candidate(
               repo,partial,api,public,tenant,digest(candidate["refs"]),engine,keys[1],60))
        reject("recovery_refs_not_current_anchor",lambda:load(
               partial,api,public,tenant,engine,keys[1]))
        require(refs(partial)==mixed and call("status")==before,
                "partial_manifest_modified")
    print("PASS: native lock failures and both mixed manifests preserve refs and witness",flush=True)
    replicated=replicate_candidate(repo,rebuilt,api,public,tenant,
                                   digest(candidate["refs"]),engine,keys[1],60)
    require(replicated["acknowledged"] is False and call("status")==before,
            "replication_must_not_anchor")
    require(replicate_candidate(repo,rebuilt,api,public,tenant,
                                digest(candidate["refs"]),engine,keys[1],60)==replicated,
            "replication_retry_mismatch")
    ch=call("frozen-anchor-challenge")
    first,second=scan_pair(ch,repo,rebuilt)
    reject("final_anchor_review_changed",lambda:call("frozen-anchor-commit",challenge=ch,
           sync=first,history=second,expectedRefsDigest="0"*64))
    committed=call("frozen-anchor-commit",challenge=ch,sync=first,history=second,
                   expectedRefsDigest=digest(candidate["refs"]))
    require(committed["generation"]==2 and committed["activationAllowed"] is False
            and call("status")["writerFence"]==before["writerFence"],
            "checkpoint_anchor_failed")
    reject("final_anchor_challenge_stale",lambda:call("frozen-anchor-commit",challenge=ch,
           sync=first,history=second,expectedRefsDigest=digest(candidate["refs"])))
    first=load(repo,api,public,tenant,engine,keys[0])
    second=load(rebuilt,api,public,tenant,engine,keys[1])
    require(first==second and describe_archive(second,engine)==candidate["checkpoint"],
            "dual_checkpoint_payload_mismatch")
    print("PASS: uncommitted ciphertext and native checkpoint jointly anchored through dual Git",flush=True)
    prepared=None
    if paired is not None:
        from paired_native_lvm import stage
        prepared=stage(root,server,api,witness,public,signing,tenant,rebuilt,engine,keys[1],paired)
    return rebuilt,second,prepared


def restore(root,server):
    # No copy of user files from the old disk. Native Git export supplies
    # bytes; only filesystem metadata, the technical marker and stopped
    # Syncthing home are carried separately for this experiment.
    metadata=snapshot_metadata(server.files)
    repo=root/"source.git"
    rebuilt=root/"rebuilt.git"
    run("git","init","-q","-b","main","--separate-git-dir="+str(repo),str(root/"git-work"))
    args=("git","--git-dir="+str(repo),"--work-tree="+str(server.files),
          "-c","user.name=CI","-c","user.email=ci@example.invalid")
    encrypted=os.environ.get("GTMD_TEST_ENCRYPTED_CHECKPOINT")=="1"
    if not encrypted:
        run(*args,"add","--all","--",".",":(exclude).stfolder",":(exclude).stfolder/**",cwd=server.files)
    run(*args,"commit","--allow-empty","-qm","ciphertext at frozen checkpoint",cwd=server.files)
    for branch in ("gtm-tenant","gtm-vault","gtm-mail"):
        run(*args,"branch",branch)
    prepared=None
    if encrypted:
        rebuilt,payload,prepared=seal_fixture_checkpoint(root,server,repo)
    else:
        manifest=refs(repo)
        stage_rebuild(str(repo),rebuilt,manifest,60)
    archive=None if encrypted else run("git","--git-dir="+str(rebuilt),"archive","main")
    original_home=root/"old-server-home"
    original_files=server.files.with_name("old-server-files")
    server.home.rename(original_home)
    server.files.rename(original_files)
    if encrypted:
        from sync_checkpoint_state import parse_archive, verify_for_startup, engine_version
        from sync_state import restore_checkpoint_tree
        from recovery_crypto import RecoveryError
        parsed=parse_archive(payload,engine_version())
        expected=parsed[2]
        verify_for_startup(original_home,original_files,expected,60)
        # Exact same safe restoration primitive used by the repair runner.
        main=refs(rebuilt)["refs/heads/main"]
        split=server.home.parent!=server.files.parent
        if split and prepared is None:
            require(server.home.parent.stat().st_dev!=server.files.parent.stat().st_dev,
                    "fixture_requires_distinct_filesystems")
            # Exercise each independent capacity refusal before either
            # destination exists. Only capacity observations are injected;
            # actual subsequent checkout, writes and scans use both mounts.
            real_statvfs=os.statvfs
            for parent,reason in ((server.home.parent,"insufficient_sync_home_capacity"),
                                  (server.files.parent,"insufficient_sync_live_capacity")):
                def full_volume(path):
                    fs=real_statvfs(path)
                    if Path(path)==parent:
                        values=list(fs)
                        values[4]=0  # f_bavail
                        return os.statvfs_result(values)
                    return fs
                with patch("sync_state.os.statvfs",side_effect=full_volume):
                    try:
                        restore_checkpoint_tree(rebuilt,server.home,server.files,
                                                main,parsed,time.monotonic()+60)
                    except RecoveryError as exc:
                        require(str(exc)==reason,"unexpected_split_capacity_error")
                    else:
                        raise RuntimeError("split_capacity_refusal_missing")
                require(not server.home.exists() and not server.files.exists(),
                        "split_capacity_refusal_created_state")
            print("PASS: insufficient native-home or live filesystem capacity blocks before writes",
                  flush=True)
        if prepared is None:
            restore_checkpoint_tree(rebuilt,server.home,server.files,
                                    main,parsed,time.monotonic()+60)
        else:
            # Native config is deliberately the actual production path.
            # Bind only AFTER both staged trees were verified and the runner
            # released its locks; no production activation is authorized.
            from paired_native_lvm import cmd,cleanup
            server.home,server.files=prepared
            Path("/data/files").mkdir()
            cmd("mount","--bind",str(server.files),"/data/files")
            server.paired_stack.callback(cleanup,"umount","/data/files")
        print("PASS: shared native checkpoint restore from isolated replica B",flush=True)
        if split:
            require(server.home.stat().st_dev!=server.files.stat().st_dev,
                    "restored_split_filesystems_missing")
            print("PASS: restored native home and encrypted working tree on distinct filesystems",
                  flush=True)
    else:
        shutil.copytree(original_home,server.home)
        marker=original_files/".stfolder"
        server.files.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(server.files,filter="data")
        require(marker.is_dir() and not marker.is_symlink(),"missing_original_marker")
        shutil.copytree(marker,server.files/".stfolder")
        for name,(directory,mode,atime,mtime,sha) in metadata.items():
            if directory:
                (server.files/name).mkdir(parents=True,exist_ok=True)
        verify_bytes(server.files,metadata)
        for name,(directory,mode,atime,mtime,sha) in sorted(
                metadata.items(),key=lambda row:row[0].count("/"),reverse=True):
            p=server.files/name
            p.chmod(mode)
            os.utime(p,ns=(atime,mtime))
    if encrypted:
        # The production-side read-only checker, with the real v2 native
        # home from the encrypted archive, is now exercised before reconnect.
        try:
            verify_for_startup(server.home,server.files,expected,60)
        except RecoveryError:
            # Synthetic fixture only: report mismatch categories, not
            # native file names, contents, device identity or hashes.
            def compare_trees(left,right):
                lhs={p.relative_to(left).as_posix():p for p in left.rglob("*")}
                rhs={p.relative_to(right).as_posix():p for p in right.rglob("*")}
                common=lhs.keys()&rhs.keys()
                return {"missing":len(lhs.keys()-rhs.keys()),"extra":len(rhs.keys()-lhs.keys()),
                        "modeMismatch":sum(stat.S_IMODE(lhs[n].lstat().st_mode)!=
                                           stat.S_IMODE(rhs[n].lstat().st_mode) for n in common),
                        "typeMismatch":sum(lhs[n].is_dir()!=rhs[n].is_dir() for n in common),
                        "bytesMismatch":sum(lhs[n].is_file() and rhs[n].is_file() and
                                            hashlib.sha256(lhs[n].read_bytes()).digest()!=
                                            hashlib.sha256(rhs[n].read_bytes()).digest() for n in common)}
            print("Synthetic checkpoint restore diagnostics:",
                  json.dumps({"home":compare_trees(original_home,server.home),
                              "marker":compare_trees(original_files/".stfolder",server.files/".stfolder")}),
                  flush=True)
            raise
        def rejects(reason,fn):
            try:
                fn()
            except RecoveryError as exc:
                require(str(exc)==reason,"unexpected_checkpoint_rejection")
            else:
                raise RuntimeError("modified_checkpoint_accepted")
        db=server.home/"index-v2"/"main.db"
        saved=server.home.parent/"saved-main.db"
        db.rename(saved)
        try:
            rejects("checkpoint_home_mismatch",
                    lambda:verify_for_startup(server.home,server.files,expected,60))
        finally:
            saved.rename(db)
        marker_file=server.files/".stfolder"/"unexpected-marker"
        marker_file.write_bytes(b"unexpected")
        try:
            rejects("checkpoint_marker_mismatch",
                    lambda:verify_for_startup(server.home,server.files,expected,60))
        finally:
            marker_file.unlink()
        name=next(n for n,v in metadata.items() if not v[0])
        file=server.files/name
        st=file.stat()
        os.utime(file,ns=(st.st_atime_ns,st.st_mtime_ns+1000000000))
        try:
            rejects("checkpoint_files_metadata_mismatch",
                    lambda:verify_for_startup(server.home,server.files,expected,60))
        finally:
            os.utime(file,ns=(st.st_atime_ns,st.st_mtime_ns))
        rejects("checkpoint_engine_version_mismatch",
                lambda:verify_for_startup(server.home,server.files,
                                          {**expected,"engineVersion":"wrong"},60))
        verify_for_startup(server.home,server.files,expected,60)
        print("PASS: real checkpoint startup verifier rejects missing native DB, changed marker, mtime and engine version",flush=True)
    return metadata


def experiment(root,devices):
    server,active,stale=devices
    password=secrets.token_hex(32)
    server.configure([active,stale],password,server=True)
    active.configure([server],password)
    stale.configure([server],password)
    payload=b"GTMD synthetic checkpoint fixture"
    (active.files/"keep.md").write_bytes(payload)
    server.start()
    active.start()
    stale.start()
    wait("first_file_through_encrypted_peer",lambda:
         (stale.files/"keep.md").is_file() and
         (stale.files/"keep.md").read_bytes()==payload and
         len(opaque_files(server.files))==1 and server.idle(),devices)
    live=next(iter(opaque_files(server.files)))
    (active.files/"removed.md").write_bytes(b"GTMD synthetic stale file")
    wait("both_files_replicated",lambda:
         (stale.files/"removed.md").is_file() and
         len(opaque_files(server.files))==2 and server.idle(),devices)
    gone_set=opaque_files(server.files)-{live}
    require(len(gone_set)==1,"encrypted_deleted_path_not_unique")
    gone=next(iter(gone_set))
    wait("valid_original_versions",lambda:
         valid(server.local(live)) and valid(server.local(gone)),devices)
    stale_version=stale.local("removed.md")
    require(valid(stale_version),"stale_peer_not_initialized")
    stale.stop()
    wait("stale_disconnected",lambda:not server.connected(stale),[server,active])
    (active.files/"removed.md").unlink()
    wait("deletion_reaches_server",lambda:
         opaque_files(server.files)=={live} and valid(server.local(gone),True)
         and valid(server.local(live)) and server.idle(),[server,active])
    require((stale.files/"removed.md").is_file(),"stale_peer_fixture_not_stale")
    active.stop()
    wait("all_clients_disconnected",lambda:
         not server.connected(active) and not server.connected(stale) and server.idle(),[server])
    baseline={name:server.local(name) for name in (live,gone)}
    require(valid(baseline[live]) and valid(baseline[gone],True),"invalid_checkpoint_baseline")
    crash=os.environ.get("GTMD_TEST_CRASH_CHECKPOINT")=="1"
    if crash:
        require(os.environ.get("GTMD_TEST_ENCRYPTED_CHECKPOINT")=="1",
                "crash_requires_encrypted_checkpoint")
        server.crash()
        print("PASS: entire native receiver process group killed with SIGKILL, both peers stopped",flush=True)
    else:
        server.stop()
    print("PASS: original encrypted index contains a live version and deletion tombstone; stale device stopped",flush=True)
    # Pin the complete native home, including any WAL/SHM/journal, before
    # capturing. No write-capable SQLite connection to the original.
    from sync_checkpoint_state import tree_digest, tree_rows
    from recovery_crypto import digest
    original_rows=tree_rows(server.home,time.monotonic()+60)
    original=digest(original_rows)
    original_live=tree_digest(server.files,time.monotonic()+60,live=True)
    original_marker=tree_digest(server.files/".stfolder",time.monotonic()+60)
    original_files_path=server.files.with_name("old-server-files")
    def verify_original_live():
        old=original_files_path
        require(tree_digest(old,time.monotonic()+60,live=True)==original_live
                and tree_digest(old/".stfolder",time.monotonic()+60)==original_marker,
                "original_live_state_changed")
    try:
        metadata=restore(root,server)
        require(tree_digest(root/"old-server-home",time.monotonic()+60)==original,
                "original_native_home_changed_during_restore")
        verify_original_live()
    except Exception:
        # The original may already have been renamed by restore. Compare
        # only the preserved image, never the restarted copy.
        old=root/"old-server-home"
        source=old if old.is_dir() else server.home
        try:
            observed=tree_rows(source,time.monotonic()+60)
            print("Synthetic native home changes:",
                  json.dumps(home_change_counts(original_rows,observed),sort_keys=True),
                  flush=True)
        except Exception as diagnostic_error:
            print("Synthetic native home diagnostics unavailable:",
                  type(diagnostic_error).__name__,flush=True)
        raise
    # The only instance of this Device ID is the restored one.
    server.start()
    wait("restored_index_idle",server.idle,[server])
    server.api("db/scan",{"folder":FOLDER},post=True)
    wait("restored_scan_idle",server.idle,[server])
    after={name:server.local(name) for name in (live,gone)}
    require(after==baseline,"checkpoint_version_or_tombstone_changed")
    verify_bytes(server.files,metadata,after_scan=True)
    require(not server.connected(active) and not server.connected(stale),"unexpected_peer")
    print("PASS: native checkpoint retains exact live metadata and tombstone after Git-only byte restore",flush=True)

    stale.start()
    wait("stale_peer_connected",lambda:
         server.connected(stale) and stale.connected(server),[server,stale])
    wait("stale_peer_accepts_deletion",lambda:
         not (stale.files/"removed.md").exists() and valid(stale.local("removed.md"),True)
         and server.idle() and stale.idle(),[server,stale])
    require((stale.files/"keep.md").read_bytes()==payload,"live_file_changed_on_stale_peer")
    require({name:server.local(name) for name in (live,gone)}==baseline,
            "stale_peer_changed_anchored_index")
    verify_bytes(server.files,metadata,after_scan=True)
    require(tree_digest(root/"old-server-home",time.monotonic()+60)==original,
            "original_native_home_changed_during_reconnect")
    verify_original_live()
    isolated()
    print(json.dumps({"state":"checkpoint_reconnect_verified","shutdown":"sigkill" if crash else "clean","liveVersions":1,
         "deletionTombstones":1,"stalePeersReconnected":1,"activationAllowed":False}),flush=True)


def main():
    isolated()
    with ExitStack() as stack:
        root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="gtmd-checkpoint-")))
        paired=os.environ.get("GTMD_TEST_PAIRED_LVM")=="1"
        if paired:
            require(os.environ.get("GTMD_TEST_ENCRYPTED_CHECKPOINT")=="1"
                    and os.environ.get("GTMD_TEST_CRASH_CHECKPOINT")=="1",
                    "paired_lvm_requires_crash_checkpoint")
            from paired_native_lvm import isolated_data
            isolated_data(stack)
        split_mount=os.environ.get("GTMD_TEST_SPLIT_LIVE_MOUNT")
        live_root=None
        if split_mount:
            mount=Path(split_mount)
            require(os.environ.get("GTMD_TEST_ENCRYPTED_CHECKPOINT")=="1"
                    and mount.is_mount() and mount.stat().st_dev!=root.stat().st_dev,
                    "fixture_requires_distinct_filesystems")
            live_root=Path(stack.enter_context(tempfile.TemporaryDirectory(
                prefix="gtmd-live-",dir=mount)))
        verify_scaffolding_contract(root)
        verify_fixture_guards(root)
        devices=[]
        try:
            for name,port in (("server",22000),("active",22001),("stale",22002)):
                device=Device(root,name,port,live_root if name=="server" else None)
                devices.append(device)
                if paired and name=="server":
                    device.files.rmdir()
                    device.files=Path("/data/files")
                    device.files.mkdir()
                    device.paired_stack=stack
            experiment(root,devices)
        except Exception:
            # Synthetic fixtures only; logs aid diagnosis, but do not log
            # configuration or private keys. This test never handles tenants.
            for device in devices:
                if device.log.exists():
                    print(device.name+" last log lines:",file=sys.stderr)
                    print("\n".join(device.log.read_text(errors="replace").splitlines()[-15:]),file=sys.stderr)
            raise
        finally:
            for device in devices:
                device.cleanup()


if __name__=="__main__":
    main()
