"""Host startup record tests: real Git and signed witness generation, simulated bindings."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"server/integrity"),str(ROOT/"server/storage-controller")]
import sync_startup_record as rec
from recovery_crypto import RecoveryError, digest, sign
from git_integrity import refs
from sync_checkpoint_state import describe_archive, verify_state
from sync_startup import configuration


def uid():
    return str(uuid.uuid4())


class Tests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).resolve()
        self.data,self.live=uid(),uid()
        self.paths={u:self.root/u for u in (self.data,self.live)}
        for p in self.paths.values():
            p.mkdir()
        self.repo=self.paths[self.data]/"git"
        subprocess.run(["git","init","-q","--bare",str(self.repo)],check=True)
        def git(*a):
            return subprocess.check_output(["git","--git-dir",str(self.repo),"-c","user.name=CI",
                                            "-c","user.email=ci@example.invalid",*a],input=b"")
        tree=git("mktree").decode().strip()
        commit=git("commit-tree",tree,"-m","test").decode().strip()
        for b in ("main","gtm-tenant","gtm-vault","gtm-mail"):
            git("update-ref","refs/heads/"+b,commit)
        self.manifest=refs(self.repo)
        self.home=self.paths[self.data]/"syncthing"
        self.home.mkdir()
        (self.home/"index-v2").mkdir()
        self.device="AAAAAAA-"*7+"AAAAAAA"
        (self.home/"config.xml").write_text(
            '<configuration><folder id="notes" type="receiveencrypted" path="/data/files"/>'
            '<device id="'+self.device+'"/></configuration>')
        for name in ("cert.pem","key.pem"):
            (self.home/name).write_bytes(b"synthetic identity")
        (self.home/"key.pem").chmod(0o600)
        for name in ("main.db","folder.0001-fixture.db"):
            with sqlite3.connect(self.home/"index-v2"/name) as db:
                db.execute("CREATE TABLE fixture (id INTEGER PRIMARY KEY)")
        self.marker=self.paths[self.live]/".stfolder"
        self.marker.mkdir()
        (self.marker/"fixture").write_bytes(b"marker")
        self.payload=self.archive()
        self.version="v2.1.7"
        self.cfg={"tenant":"gtm-"+"a"*32,"role":"sync","namespaceUid":uid(),"machineId":"b"*32,
                  "identity":{"podUid":uid(),"nodeUid":uid(),"pvcUids":sorted(self.paths)},
                  "volumes":{u:{"vgName":"gtmd-test","vgUuid":"ABCDEF-1234-5678-9abc-def0-1234-ABCDEF",
                               "lvUuid":"FEDCBA-4321-8765-cba9-0fed-4321-FEDCB"+("A" if u==self.data else "B")}
                             for u in self.paths}}
        self.expected={"deviceId":self.device,"folderId":"notes",
                       "identitySha256":{n:hashlib.sha256((self.home/n).read_bytes()).hexdigest()
                                         for n in ("config.xml","cert.pem","key.pem")}}
        self.key,self.public=self.root/"key",self.root/"public"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(self.key)],check=True)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.public)],check=True)
        self.anchor={"schema":1,"kind":"generation","tenant":self.cfg["tenant"],"generation":1,
                     "previousDigest":None,"refsDigest":digest(self.manifest),"committedUnix":1}
        self.status={"generation":1,"anchor":sign(self.anchor,self.key),"anchorDigest":digest(self.anchor),
                     "writerFence":{"phase":"open","epoch":1,"writers":{"sync":self.cfg["identity"]}},"repair":None}
        t=self
        class Kube:
            def get(_,path):
                return {"metadata":{"uid":t.data if path.endswith("/sync-data") else t.live}}
        class Witness:
            def call(_,value):
                return copy.deepcopy(t.status)
        class Lvm:
            def inspect(_,cfg,pvc):
                return {"device":"253:1" if pvc==t.data else "253:2"}
        self.kube,self.w,self.lvm=Kube(),Witness(),Lvm()
        self.mountinfo=self.root/"mountinfo"
        self.mountinfo.write_text("")
        for p in (patch.object(rec,"bound_mounts",return_value=self.paths),
                  patch.object(rec,"verify_mount",side_effect=lambda path,state,raw:state),
                  patch.object(rec,"read_at_anchor",return_value=self.payload)):
            p.start()
            self.addCleanup(p.stop)

    def archive(self, extra=None):
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w:gz") as archive:
            archive.add(self.home,arcname="home")
            archive.add(self.marker,arcname="marker")
            member=tarfile.TarInfo("metadata.json")
            member.mode=0o600
            raw=b"{}"
            member.size=len(raw)
            archive.addfile(member,io.BytesIO(raw))
            if extra:
                archive.addfile(extra)
        return out.getvalue()

    def build(self):
        return rec.build(self.kube,self.w,self.public,self.cfg,self.expected,"node",self.root,
                         self.cfg["machineId"],self.lvm,self.mountinfo,
                         age_key=self.root/"fixture-age",engine_version=self.version)

    def test_current_anchor_and_actual_named_claims(self):
        record=self.build()
        self.assertEqual(record["mounts"],{"data":"253:1","files":"253:2"})
        self.assertEqual(record["refs"],self.manifest)
        self.assertEqual(record["anchor"],self.status["anchor"])
        self.assertEqual(record["identity"],self.cfg["identity"])
        self.assertEqual(record["checkpoint"],describe_archive(self.payload,self.version))
        self.assertNotIn("fixture-age",json.dumps(record))
        old={k:v for k,v in record.items() if k!="checkpoint"}
        with self.assertRaisesRegex(RecoveryError,"invalid_startup_inventory"):
            configuration(old)

    def initial_account_status(self):
        alias="e-"+"a"*52
        self.status["accountBootstrapAlias"]=alias
        self.status["accountEnrollment"]={"alias":alias,"allocations":{"sync":{
            "schema":2,"tenant":self.cfg["tenant"],"role":"sync","alias":alias,
            "nodeUid":self.cfg["identity"]["nodeUid"],"pvcUid":self.data,"livePvcUid":self.live}}}
        self.status["writerFence"]["leases"]={}
        self.status["accountWatermark"]=sign({"schema":1,"kind":"account_config_watermark",
            "tenant":self.cfg["tenant"],"version":1,"recordDigest":"a"*64},self.key)

    def initial(self):
        return rec.build(self.kube,self.w,self.public,self.cfg,None,"node",self.root,
                         self.cfg["machineId"],self.lvm,self.mountinfo,
                         age_key=self.root/"fixture-age",engine_version=self.version,initial_account=True)

    def test_initial_checkpoint_derives_same_identity_as_recovery(self):
        old=self.build()
        self.initial_account_status()
        self.assertEqual(self.initial(),old)
        # JSON null in the recovery identity file must not opt into initial mode.
        self.expected=None
        with self.assertRaisesRegex(RecoveryError,"invalid_expected_sync_identity"):
            self.build()

    def test_initial_mode_cannot_replace_recovery_identity(self):
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_enrollment_mismatch"):
            self.initial()
        self.initial_account_status()
        self.status["writerFence"]["epoch"]=2
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_enrollment_mismatch"):
            self.initial()
        self.status["writerFence"]["epoch"]=1
        self.status["writerFence"]["leases"]={"sync":{"sequence":1}}
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_enrollment_mismatch"):
            self.initial()
        self.status["writerFence"]["leases"]={}
        self.status["accountEnrollment"]["allocations"]["sync"]["livePvcUid"]=uid()
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_enrollment_mismatch"):
            self.initial()
        self.initial_account_status()
        allocation=self.status["accountEnrollment"]["allocations"]["sync"]
        allocation["pvcUid"],allocation["livePvcUid"]=self.live,self.data
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_claim_mapping_mismatch"):
            self.initial()
        self.initial_account_status()
        self.status["challenge"]={"purpose":"account_pre_enrollment"}
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_enrollment_mismatch"):
            self.initial()
        self.status["challenge"]=None
        self.status["accountWatermark"]=None
        with self.assertRaisesRegex(RecoveryError,"startup_initial_account_watermark_missing"):
            self.initial()

    def test_recovery_identity_must_match_verified_checkpoint(self):
        self.expected["identitySha256"]["key.pem"]="0"*64
        with self.assertRaisesRegex(RecoveryError,"startup_checkpoint_identity_mismatch"):
            self.build()
        self.expected["identitySha256"]["key.pem"]=hashlib.sha256(
            (self.home/"key.pem").read_bytes()).hexdigest()
        self.expected["deviceId"]="BBBBBBB-"*7+"BBBBBBB"
        with self.assertRaisesRegex(RecoveryError,"device_id_not_in_config"):
            self.build()

    def test_frozen_or_stale_manifest_rejected(self):
        self.status["writerFence"]["phase"]="freezing"
        with self.assertRaises(RecoveryError):
            self.build()
        self.status["writerFence"]["phase"]="open"
        self.anchor["refsDigest"]="0"*64
        self.status["anchor"]=sign(self.anchor,self.key)
        self.status["anchorDigest"]=digest(self.anchor)
        with self.assertRaisesRegex(RecoveryError,"startup_refs_not_current_anchor"):
            self.build()

    def test_changed_mount_id_and_nested_symlink_block(self):
        def changed(path,state,raw):
            return {**state,"mountId":next(sequence)}
        sequence=iter((1,2,3,4))
        with patch.object(rec,"verify_mount",side_effect=changed):
            with self.assertRaisesRegex(RecoveryError,"startup_binding_changed"):
                self.build()
        (self.repo/"external").symlink_to(self.root)
        with self.assertRaisesRegex(RecoveryError,"startup_external_state"):
            self.build()

    def test_missing_index_and_unsafe_archive_block(self):
        db=self.home/"index-v2"/"folder.0001-fixture.db"
        db.unlink()
        with self.assertRaisesRegex(RecoveryError,"checkpoint_native_index_missing"):
            describe_archive(self.archive(),self.version)
        member=tarfile.TarInfo("../escape")
        member.type=tarfile.DIRTYPE
        with self.assertRaisesRegex(RecoveryError,"checkpoint_unsafe_archive_member"):
            describe_archive(self.archive(member),self.version)
        member=tarfile.TarInfo("home/unsafe")
        member.type=tarfile.SYMTYPE
        member.linkname="/etc/passwd"
        with self.assertRaisesRegex(RecoveryError,"checkpoint_unsafe_archive_member"):
            describe_archive(self.archive(member),self.version)
        self.assertFalse((self.root/"escape").exists())

    def test_changed_home_marker_and_unexpected_file_block(self):
        record=self.build()
        verify_state(self.home,self.paths[self.live],record["checkpoint"])
        db=self.home/"index-v2"/"main.db"
        raw=db.read_bytes()
        db.write_bytes(raw+b"changed")
        with self.assertRaisesRegex(RecoveryError,"checkpoint_home_mismatch"):
            self.build()
        db.write_bytes(raw)
        marker=self.marker/"fixture"
        marker.unlink()
        with self.assertRaisesRegex(RecoveryError,"checkpoint_marker_mismatch"):
            self.build()
        marker.write_bytes(b"marker")
        (self.paths[self.live]/"untracked").write_bytes(b"ciphertext")
        with self.assertRaisesRegex(RecoveryError,"checkpoint_files_metadata_mismatch"):
            self.build()

    def test_changed_anchor_while_validating_checkpoint_blocks_publication(self):
        def changed(*args):
            self.status["writerFence"]["epoch"]+=1
            return self.payload
        with patch.object(rec,"read_at_anchor",side_effect=changed):
            with self.assertRaisesRegex(RecoveryError,"startup_anchor_or_epoch_changed"):
                self.build()

    def test_record_cannot_replace_existing(self):
        if os.geteuid()!=0:
            self.skipTest("root-only publication exercised separately on host")
        target=self.root/"permit"
        target.mkdir(mode=0o700)
        record=self.build()
        rec.publish(target,record)
        rec.publish(target,record)
        with self.assertRaisesRegex(RecoveryError,"conflicting_startup_record"):
            rec.publish(target,{**record,"epoch":2})
        self.assertEqual(json.loads((target/"startup.json").read_text()),record)
        self.assertEqual((target/"startup.json").stat().st_mode&0o777,0o644)


if __name__=="__main__":
    unittest.main()
