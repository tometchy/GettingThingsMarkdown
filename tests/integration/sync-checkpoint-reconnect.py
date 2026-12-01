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
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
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


class Device:
    def __init__(self, root, name, port):
        self.name=name
        self.home=root/(name+"-home")
        self.files=root/(name+"-files")
        self.files.mkdir()
        self.port=port
        self.gui=port+1000
        self.key=secrets.token_hex(32)
        self.process=None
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

    def start(self):
        require(self.process is None,"duplicate_device_process")
        isolated()
        with self.log.open("ab") as log:
            self.process=subprocess.Popen(["syncthing","serve","--home="+str(self.home),
                 "--no-browser","--no-restart","--no-upgrade","--no-port-probing",
                 "--gui-address=http://127.0.0.1:"+str(self.gui),"--gui-apikey="+self.key],
                 stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        wait("device_start_"+self.name,
             lambda:self.api("system/status")["myID"]==self.id,[self],60)

    def stop(self):
        if self.process is None:
            return
        child=self.process
        require(child.poll() is None,"device_exited_before_checkpoint")
        self.api("system/shutdown",post=True)
        require(child.wait(timeout=30)==0,"unclean_device_shutdown")
        self.process=None

    def cleanup(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=10)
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


def seal_fixture_checkpoint(root,server,repo,metadata):
    # Synthetic fixture only: no live DB, no plaintext archive on disk.
    # In production archive paths, capacity, capture fencing and extraction
    # need their own independently verified contract.
    from sync_checkpoint import stage, load
    from recovery_crypto import digest, sign
    require(server.process is None,"checkpoint_requires_stopped_engine")
    archive=io.BytesIO()
    with tarfile.open(fileobj=archive,mode="w:gz") as tar:
        tar.add(server.home,arcname="home")
        tar.add(server.files/".stfolder",arcname="marker")
        raw=json.dumps(metadata,sort_keys=True).encode()
        member=tarfile.TarInfo("metadata.json")
        member.size=len(raw)
        member.mode=0o600
        tar.addfile(member,io.BytesIO(raw))
    keys=[root/"age-a",root/"age-b"]
    for key in keys:
        run("age-keygen","-o",str(key))
    recipients=[run("age-keygen","-y",str(key)).decode().strip() for key in keys]
    key,public=root/"witness.key",root/"witness.pub"
    run("openssl","genpkey","-algorithm","ED25519","-out",str(key))
    run("openssl","pkey","-in",str(key),"-pubout","-out",str(public))
    tenant="gtm-"+"a"*32
    class Witness:
        def call(self,request):
            require(request=={"action":"status","tenant":tenant},"unexpected_witness_request")
            return self.state
        def anchor(self,generation,previous,manifest):
            body={"schema":1,"kind":"generation","tenant":tenant,
                  "generation":generation,"previousDigest":previous,
                  "refsDigest":digest(manifest),"committedUnix":int(time.time())}
            self.state={"generation":generation,"anchor":sign(body,key),
                        "anchorDigest":digest(body),"refs":manifest,"trustDigest":"f"*64,"retentionDigest":"d"*64,
                        "repair":None,"challenge":None,
                        "writerFence":{"phase":"frozen","epoch":1,
                                       "freeze":{"plan":None,"proofs":{"sync":{},"history":{}}}}}
    api=Witness()
    api.anchor(1,None,refs(repo))
    # Start from an empty committed main and recover bytes that were never
    # committed by the stopped encrypted receiver, using the same operator CLI primitive.
    from diagnose_replicas import diagnose, stage_candidate
    old=refs(repo)
    history=root/"old-history.git"
    stage_rebuild(str(repo),history,old,60)
    plan=diagnose(repo,history,api,public,tenant)
    staged=root/"preserved-sync.git"
    result=stage_candidate(repo,history,api,public,tenant,staged,
                           plan["syncPreservationDigest"],worktree=server.files)
    require(result["mainChanged"] and not result["nativeIndexVerified"]
            and refs(repo)==refs(history)==old,"uncommitted_ciphertext_preservation_failed")
    confirmed=root/"preserved-history.git"
    stage_rebuild(str(staged),confirmed,refs(staged),60)
    require(refs(staged)==refs(confirmed),"preserved_replica_mismatch")
    api.anchor(2,api.state["anchorDigest"],refs(staged))
    repo=staged
    print("PASS: stopped native receiver's uncommitted ciphertext preserved in isolated Git",flush=True)
    engine=run("syncthing","--version").decode().split()[1]
    candidate=stage(repo,api,public,tenant,engine,recipients,archive.getvalue())
    rebuilt=root/"rebuilt.git"
    stage_rebuild(str(repo),rebuilt,candidate["refs"],60)
    api.anchor(3,api.state["anchorDigest"],candidate["refs"])
    first=load(repo,api,public,tenant,engine,keys[0])
    second=load(rebuilt,api,public,tenant,engine,keys[1])
    require(first==second==archive.getvalue(),"dual_checkpoint_payload_mismatch")
    print("PASS: real stopped native home and metadata recovered through dual encrypted Git",flush=True)
    return rebuilt,second


def open_fixture_checkpoint(root,payload):
    dest=root/"checkpoint-open"
    dest.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(payload),mode="r:gz") as tar:
        for member in tar.getmembers():
            parts=Path(member.name).parts
            require(parts and parts[0] in ("home","marker","metadata.json")
                    and not Path(member.name).is_absolute() and ".." not in parts
                    and (member.isdir() or member.isfile()),"unsafe_fixture_archive")
        # data filter deliberately normalizes modes, especially directories.
        # This fixture has already passed the bounded archive validator;
        # restore exact ordinary mode bits on its safe regular members.
        # Never restore ownership, special bits, symlinks or device nodes.
        tar.extractall(dest,filter="data")
        for member in reversed(tar.getmembers()):
            (dest/member.name).chmod(member.mode&0o777)
    require({p.name for p in dest.iterdir()}=={"home","marker","metadata.json"},
            "fixture_checkpoint_contents_mismatch")
    metadata={k:tuple(v) for k,v in json.loads((dest/"metadata.json").read_bytes()).items()}
    return dest,metadata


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
    if encrypted:
        rebuilt,payload=seal_fixture_checkpoint(root,server,repo,metadata)
    else:
        manifest=refs(repo)
        stage_rebuild(str(repo),rebuilt,manifest,60)
    archive=run("git","--git-dir="+str(rebuilt),"archive","main")
    original_home=root/"old-server-home"
    original_files=root/"old-server-files"
    server.home.rename(original_home)
    server.files.rename(original_files)
    if encrypted:
        from sync_checkpoint_state import describe_archive, verify_for_startup, engine_version
        from recovery_crypto import RecoveryError
        expected=describe_archive(payload,engine_version())
        # Distinguish an inconsistent archive from a bad restore. No
        # relaxed comparison, even if an extraction tool changes modes.
        verify_for_startup(original_home,original_files,expected,60)
        checkpoint,restored_metadata=open_fixture_checkpoint(root,payload)
        require(restored_metadata==metadata,"checkpoint_metadata_mismatch")
        metadata=restored_metadata
        (checkpoint/"home").rename(server.home)
        marker=checkpoint/"marker"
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
    # Restore times last, children before parents. Git alone does not
    # preserve timestamps or empty encrypted directory scaffolding.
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
        saved=root/"saved-main.db"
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
    server.stop()
    print("PASS: original encrypted index contains a live version and deletion tombstone; stale device stopped",flush=True)

    metadata=restore(root,server)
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
    isolated()
    print(json.dumps({"state":"checkpoint_reconnect_verified","liveVersions":1,
         "deletionTombstones":1,"stalePeersReconnected":1,"activationAllowed":False}),flush=True)


def main():
    isolated()
    with tempfile.TemporaryDirectory(prefix="gtmd-checkpoint-") as directory:
        root=Path(directory)
        verify_scaffolding_contract(root)
        devices=[]
        try:
            for name,port in (("server",22000),("active",22001),("stale",22002)):
                devices.append(Device(root,name,port))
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
