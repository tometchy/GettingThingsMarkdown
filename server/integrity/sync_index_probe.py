#!/usr/bin/env python3
"""One-shot feasibility probe: native Syncthing index from encrypted Git tree.

Run only in a disposable Linux container with --network none, a read-only
ciphertext tree at /data/files and original identity files at /identity.
The index and copied identity exist only in a temporary directory; no
client contacts, original writes, database promotion or activation.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from recovery_crypto import RecoveryError
from sync_identity import DEVICE_ID, require, validate_config, verify_device

LIMIT=4*1024*1024
MAX_PROBE_FILES=10000
IDENTITY=("config.xml","cert.pem","key.pem")
# Syncthing protocol.FlagLocalReceiveOnly (1<<3) is included in IsInvalid.
# It means a locally changed receive-only item, NOT a transferable entry.
RECEIVE_ONLY=8


def isolated():
    require({name for _,name in socket.if_nameindex()}=={"lo"},"index_probe_requires_network_none")


def readonly(path):
    require(path.resolve(strict=True)==path and path.is_dir()
            and os.statvfs(path).f_flag&os.ST_RDONLY,"index_probe_requires_read_only_mount")


def tree(root):
    marker=root/".stfolder"
    require(marker.is_dir() and not marker.is_symlink()
            and not any(marker.iterdir()),"index_probe_requires_empty_marker")
    names=[]
    for current,dirs,files in os.walk(root,followlinks=False,
            onerror=lambda exc: (_ for _ in ()).throw(exc)):
        current=Path(current)
        readonly(current)
        require(current.stat().st_dev==root.stat().st_dev,"unexpected_index_tree_mount")
        if current==root:
            dirs.remove(".stfolder")
        for name in dirs:
            require(stat.S_ISDIR((current/name).lstat().st_mode),"unsafe_index_tree_directory")
        for name in files:
            path=current/name
            require(stat.S_ISREG(path.lstat().st_mode),"unsafe_index_tree_file")
            names.append(path.relative_to(root).as_posix())
            require(len(names)<=MAX_PROBE_FILES,"index_probe_file_limit")
    return sorted(names)


def classify(local,name):
    require(isinstance(local,dict),"index_probe_missing_entry")
    require(local.get("name")==name and local.get("type")=="FILE_INFO_TYPE_FILE"
            and local.get("deleted") is False and local.get("ignored") is False
            and local.get("mustRescan") is False,"index_probe_wrong_entry")
    flags=local.get("localFlags")
    require(type(flags) is int and flags>=0 and type(local.get("invalid")) is bool,
            "index_probe_unknown_flags")
    # Only these two precise observations are expected. Never silently
    # accept corruption, ignored entries, unknown flags or other invalidity.
    if flags==0 and local["invalid"] is False:
        return "valid"
    if flags==RECEIVE_ONLY and local["invalid"] is True:
        return "receive_only_pending"
    raise RecoveryError("index_probe_unexpected_flags_"+str(flags)[:10])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def probe(root,identity,device,folder,timeout=120,baseline_path=Path('/baseline.json')):
    root,identity=Path(root),Path(identity)
    require(root==Path("/data/files") and identity==Path("/identity")
            and DEVICE_ID.fullmatch(device) and isinstance(folder,str) and 0<len(folder)<=128
            and 0<timeout<=3600,"invalid_index_probe_request")
    isolated()
    readonly(root)
    readonly(identity)
    names=tree(root)
    baseline_path=Path(baseline_path)
    base_stat=baseline_path.lstat()
    require(baseline_path==Path("/baseline.json") and stat.S_ISREG(base_stat.st_mode)
            and 0<base_stat.st_size<=LIMIT and os.statvfs(baseline_path).f_flag&os.ST_RDONLY,
            "index_probe_requires_read_only_baseline")
    baseline=json.loads(baseline_path.read_bytes())
    require(isinstance(baseline,dict) and set(baseline)==set(names),
            "index_probe_baseline_path_mismatch")
    for name in names:
        require(classify(baseline[name],name)=="valid","index_probe_original_index_not_valid")
    cfg={"deviceId":device,"folderId":folder}
    with tempfile.TemporaryDirectory(prefix="gtmd-index-probe-") as temp:
        home=Path(temp)
        for name in IDENTITY:
            source=identity/name
            s=source.lstat()
            require(stat.S_ISREG(s.st_mode) and 0<s.st_size<=LIMIT,"invalid_index_probe_identity")
            dest=home/name
            with dest.open("xb") as stream:
                os.fchmod(stream.fileno(),0o600)
                stream.write(source.read_bytes())
        validate_config((home/"config.xml").read_bytes(),cfg)
        verify_device(home,cfg)
        api_key=secrets.token_hex(32)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        deadline=time.monotonic()+timeout
        def remaining():
            value=deadline-time.monotonic()
            require(value>0,"index_probe_timeout")
            return value
        def api(path,params=None,post=False):
            url="http://127.0.0.1:8384/rest/"+path
            if params:
                url+="?"+urllib.parse.urlencode(params)
            req=urllib.request.Request(url,data=b"" if post else None,
                headers={"X-API-Key":api_key},method="POST" if post else "GET")
            with opener.open(req,timeout=min(remaining(),60)) as response:
                raw=response.read(LIMIT+1)
            require(len(raw)<=LIMIT,"index_probe_response_too_large")
            return json.loads(raw) if raw else None
        child=subprocess.Popen(["syncthing","serve","--home="+str(home),
              "--no-browser","--no-restart","--no-upgrade","--no-port-probing",
              "--gui-address=http://127.0.0.1:8384","--gui-apikey="+api_key],
              stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
              start_new_session=True)
        try:
            while True:
                require(child.poll() is None,"index_probe_syncthing_exited")
                remaining()
                try:
                    status=api("system/status")
                    break
                except (OSError,urllib.error.URLError):
                    time.sleep(.5)
            require(status["myID"]==device,"index_probe_device_changed")
            # Explicit scan waits for the native initial scan and then runs
            # a full scan. No calls to revert, reset or override.
            try:
                api("db/scan",{"folder":folder},post=True)
            except urllib.error.HTTPError as exc:
                raise RecoveryError("index_probe_scan_http_"+str(exc.code)) from None
            status=api("db/status",{"folder":folder})
            require(status["state"]=="idle" and not status.get("error")
                    and status["localDeleted"]==0 and status["localSymlinks"]==0
                    and status["pullErrors"]==0,"index_probe_folder_not_clean")
            indexed=0
            locally_changed=0
            valid=0
            version_matches=0
            size_matches=0
            block_count_matches=0
            for name in names:
                local=api("db/file",{"folder":folder,"file":name}).get("local")
                classification=classify(local,name)
                indexed+=1
                locally_changed+=classification=="receive_only_pending"
                valid+=classification=="valid"
                original=baseline[name]
                for field in ("version","size","numBlocks"):
                    require(field in local and field in original,"index_probe_metadata_missing")
                version_matches+=local["version"]==original["version"]
                size_matches+=local["size"]==original["size"]
                block_count_matches+=local["numBlocks"]==original["numBlocks"]
            connections=api("system/connections")["connections"]
            require(not any(v.get("connected") for v in connections.values()),
                    "index_probe_unexpected_peer")
            isolated()
            readonly(root)
            require(tree(root)==names,"index_probe_tree_changed")
            return {"state":"offline_index_observed","filesIndexed":indexed,
                    "validEntries":valid,"receiveOnlyPendingEntries":locally_changed,
                    "indexReadyForActivation":False,
                    "versionMatches":version_matches,"sizeMatches":size_matches,
                    "blockCountMatches":block_count_matches,
                    "entriesWithLocalFlags":locally_changed,
                    "receiveOnlyChangedFiles":status.get("receiveOnlyChangedFiles"),
                    "localDeleted":status["localDeleted"],"peerConnections":0,
                    "activationAllowed":False}
        finally:
            # Never leave a second instance of the original Device ID alive.
            if child.poll() is None:
                try:
                    api("system/shutdown",post=True)
                except (OSError,RecoveryError,ValueError):
                    pass
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait(timeout=5)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--device-id",required=True)
    p.add_argument("--folder-id",required=True)
    p.add_argument("--timeout",type=int,default=120)
    a=p.parse_args()
    try:
        print(json.dumps(probe("/data/files","/identity",a.device_id,a.folder_id,a.timeout)))
    except (RecoveryError,OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"state":"offline_index_not_verified","reason":str(exc)
                          if isinstance(exc,RecoveryError) else type(exc).__name__,
                          "activationAllowed":False}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
