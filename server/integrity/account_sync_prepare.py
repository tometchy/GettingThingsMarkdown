#!/usr/bin/env python3
"""One-shot native empty Sync initialization in the pinned isolated image.

The root-owned host guard supplies exactly two writable final mounts. The
container has no Git, witness, host keys, peer or external network access.
Return only the native identity and checkpoint digests, never their bytes.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from sync_identity import DEVICE_ID, require, validate_config, verify_device
from sync_startup import identity_bytes
from sync_checkpoint_state import capture_archive, engine_version

HOME = Path("/data/syncthing")
FILES = Path("/data/files")
FOLDER = "notes"  # Existing ControlPlane TenantNames.FolderId.
GUI = "http://127.0.0.1:8384"


def verified_state(device, state):
    cfg={"deviceId":device,"folderId":FOLDER}
    require({p.name for p in FILES.iterdir()}=={".stfolder"},"unexpected_native_files")
    values=identity_bytes(HOME)
    validate_config(values["config.xml"],cfg)
    verify_device(HOME,cfg)
    _,checkpoint=capture_archive(HOME,FILES,engine_version(),time.monotonic()+30)
    print(json.dumps({"state":state,**cfg,
        "identitySha256":{n:hashlib.sha256(v).hexdigest() for n,v in values.items()},
        "checkpoint":checkpoint,"activationAllowed":False}),flush=True)
    return 0


def main():
    os.umask(0o077)
    phase="generate"
    child=None
    try:
        if sys.argv[1:]==["--verify"]:
            phase="checkpoint"
            raw=identity_bytes(HOME)["config.xml"]
            xml=raw.decode("utf-8")
            require("<!DOCTYPE" not in xml.upper() and "<!ENTITY" not in xml.upper(),"unsupported_identity_xml")
            devices=ET.fromstring(xml).findall("device")
            require(len(devices)==1 and DEVICE_ID.fullmatch(devices[0].get("id","")),"invalid_device_id")
            return verified_state(devices[0].get("id"),"account_sync_native_verified")
        require(not sys.argv[1:],"invalid_arguments")
        # Both directories were prepared empty by the trusted host; never
        # let generate replace an existing identity or initialize user data.
        require(not any(HOME.iterdir()) and not any(FILES.iterdir()), "not_empty")
        subprocess.run(["syncthing","generate","--home="+str(HOME),"--no-port-probing"],
                       stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,check=True,timeout=30)
        device=subprocess.check_output(["syncthing","device-id","--home="+str(HOME)],
                                      stderr=subprocess.DEVNULL,timeout=30).decode("ascii").strip()
        require(DEVICE_ID.fullmatch(device),"invalid_device_id")
        phase="config"
        xml=ET.parse(HOME/"config.xml")
        root=xml.getroot()
        for node in root.findall("folder")+root.findall("device"):
            root.remove(node)
        folder=ET.SubElement(root,"folder",{"id":FOLDER,"label":"GettingThingsMarkdown",
                             "path":str(FILES),"type":"receiveencrypted"})
        ET.SubElement(folder,"device",{"id":device})
        ET.SubElement(root,"device",{"id":device})
        xml.write(HOME/"config.xml",encoding="utf-8",xml_declaration=True)
        cfg={"deviceId":device,"folderId":FOLDER}
        validate_config((HOME/"config.xml").read_bytes(),cfg)
        key=root.findtext("gui/apikey")
        require(isinstance(key,str) and 0<len(key)<=128,"missing_gui_key")
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def api(path,post=False):
            req=urllib.request.Request(GUI+"/rest/"+path,data=b"" if post else None,
                    headers={"X-API-Key":key},method="POST" if post else "GET")
            with opener.open(req,timeout=5) as response:
                raw=response.read(1024*1024+1)
            require(len(raw)<=1024*1024,"native_reply_too_large")
            return json.loads(raw) if raw else None
        phase="scan"
        child=subprocess.Popen(["syncthing","serve","--home="+str(HOME),
            "--no-browser","--no-restart","--no-upgrade","--no-port-probing",
            "--gui-address="+GUI],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+60
        while True:
            require(child.poll() is None and time.monotonic()<deadline,"native_scan_timeout")
            try:
                status=api("system/status")
                folder=api("db/status?folder="+FOLDER)
                if (status.get("myID")==device and folder.get("state")=="idle"
                        and not folder.get("error") and folder.get("pullErrors")==0
                        and folder.get("localFiles")==0 and folder.get("globalFiles")==0
                        and (FILES/".stfolder").is_dir()
                        and (HOME/"index-v2/main.db").is_file()
                        and any((HOME/"index-v2").glob("folder.*.db"))):
                    break
            except (OSError,urllib.error.URLError):
                pass
            time.sleep(.25)
        phase="shutdown"
        api("system/shutdown",post=True)
        require(child.wait(timeout=30)==0,"native_shutdown_failed")
        child=None
        phase="checkpoint"
        return verified_state(device,"account_sync_native_stopped")
    except Exception:
        # Fixed phase only; never output native logs, XML or key material.
        print(json.dumps({"state":"blocked","reason":"account_sync_native_"+phase,
                          "activationAllowed":False}),flush=True)
        return 1
    finally:
        if child is not None and child.poll() is None:
            try:
                child.kill()
                child.wait(timeout=10)
            except (OSError,subprocess.SubprocessError):
                pass  # Podman also terminates the isolated container.


if __name__=="__main__":
    raise SystemExit(main())
