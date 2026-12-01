"""Real Git and signed History startup; simulated mount observations."""
import copy
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"server/integrity"),str(ROOT/"server/storage-controller")]
import history_startup as h
import sync_startup_record as rec
from recovery_crypto import RecoveryError, digest, sign
from git_integrity import IntegrityError, refs


def uid():
    return str(uuid.uuid4())


class Tests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).resolve()
        self.data=self.root/"data"
        self.data.mkdir()
        self.repo=self.data/h.REPO
        self.repo.parent.mkdir(parents=True)
        subprocess.run(["git","init","-q","--bare",str(self.repo)],check=True)
        def git(*args):
            return subprocess.check_output(["git","--git-dir",str(self.repo),"-c","user.name=CI",
                                           "-c","user.email=ci@example.invalid",*args],input=b"")
        self.git=git
        tree=git("mktree").decode().strip()
        commit=git("commit-tree",tree,"-m","test").decode().strip()
        for b in ("main","gtm-tenant","gtm-vault","gtm-mail"):
            git("update-ref","refs/heads/"+b,commit)
        git("symbolic-ref","HEAD","refs/heads/main")
        db=self.data/h.DB
        db.parent.mkdir()
        self.create_db()
        self.trust=self.root/"trust"
        self.trust.mkdir()
        self.key,self.public=self.root/"key",self.trust/"witness.pub"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(self.key)],check=True)
        subprocess.run(["openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.public)],check=True)
        self.tenant="gtm-"+"a"*32
        self.ids={"podUid":uid(),"nodeUid":uid(),"pvcUids":[uid()]}
        self.manifest=refs(self.repo)
        now=int(time.time())
        self.anchor={"schema":1,"kind":"generation","tenant":self.tenant,"generation":1,
                     "previousDigest":None,"refsDigest":digest(self.manifest),"committedUnix":now}
        self.cfg={"schema":1,"tenant":self.tenant,"role":"history","identity":self.ids,
                  "epoch":1,"mounts":{"data":"253:1"},"refs":self.manifest,
                  "anchor":sign(self.anchor,self.key)}
        self.permit={"schema":1,"kind":"writer_permit","tenant":self.tenant,"role":"history",
                     "identity":self.ids,"epoch":1,"sequence":1,"issuedUnix":now,"expiresUnix":now+60}
        self.save()
        self.mountinfo=self.root/"mountinfo"
        self.mountinfo.write_text("")
        for p in (patch.object(h,"check_mount"),patch.object(h,"trusted_file",side_effect=Path)):
            p.start()
            self.addCleanup(p.stop)

    def create_db(self):
        # Minimal real SQLite schema, not a Gitea installation. The native
        # History rebuild fixture separately tests the actual Gitea DB.
        with sqlite3.connect(self.data/h.DB) as conn:
            for name in ("user","repository","collaboration"):
                conn.execute('CREATE TABLE "'+name+'" (id INTEGER PRIMARY KEY)')

    def save(self):
        (self.trust/"startup.json").write_text(json.dumps(self.cfg))
        (self.trust/"permit.json").write_text(json.dumps(sign(self.permit,self.key)))

    def start(self):
        return h.preflight(self.data,self.trust,self.tenant,self.ids,timeout=60,mountinfo=self.mountinfo)

    def test_verified_then_missing_repo_or_db_fails_without_creation(self):
        self.assertFalse(self.start()["activationAuthorizedByPreflight"])
        db=self.data/h.DB
        db.unlink()
        with self.assertRaises(OSError):
            self.start()
        self.assertFalse(db.exists())
        self.create_db()
        shutil.rmtree(self.repo)
        with self.assertRaises(OSError):
            self.start()
        self.assertFalse(self.repo.exists())

    def test_invalid_or_dirty_sqlite_blocks_without_mutation(self):
        db=self.data/h.DB
        raw=db.read_bytes()
        wal=Path(str(db)+"-wal")
        wal.write_bytes(b"not a clean shutdown")
        with self.assertRaisesRegex(RecoveryError,"history_startup_database_not_clean"):
            self.start()
        self.assertEqual(wal.read_bytes(),b"not a clean shutdown")
        wal.unlink()
        db.write_bytes(b"not SQLite")
        with self.assertRaisesRegex(RecoveryError,"history_startup_database_unreadable"):
            self.start()
        self.assertEqual(db.read_bytes(),b"not SQLite")
        db.write_bytes(raw)
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE collaboration")
        with self.assertRaisesRegex(RecoveryError,"history_startup_database_schema_missing"):
            self.start()

    def test_wrong_epoch_role_and_anchor(self):
        self.permit["epoch"]=2
        self.save()
        with self.assertRaisesRegex(RecoveryError,"startup_epoch_mismatch"):
            self.start()
        self.permit["epoch"]=1
        self.permit["role"]="sync"
        self.save()
        with self.assertRaisesRegex(RecoveryError,"writer_permit_identity_mismatch"):
            self.start()
        self.permit["role"]="history"
        self.cfg["anchor"]=sign({**self.anchor,"refsDigest":"0"*64},self.key)
        self.save()
        with self.assertRaisesRegex(RecoveryError,"startup_anchor_mismatch"):
            self.start()

    def test_missing_ref_corruption_and_symbolic_head(self):
        self.git("symbolic-ref","HEAD","refs/heads/gtm-tenant")
        with self.assertRaisesRegex(RecoveryError,"startup_head_not_main"):
            self.start()
        self.git("symbolic-ref","HEAD","refs/heads/main")
        self.git("update-ref","-d","refs/heads/gtm-mail")
        with self.assertRaisesRegex(RecoveryError,"startup_refs_mismatch"):
            self.start()
        self.git("update-ref","refs/heads/gtm-mail",self.manifest["refs/heads/gtm-mail"])
        oid=self.manifest["refs/heads/main"]
        obj=self.repo/"objects"/oid[:2]/oid[2:]
        obj.chmod(0o600)  # Git creates loose objects read-only.
        obj.write_bytes(b"corrupt")
        with self.assertRaises(IntegrityError):
            self.start()

    def test_symlinked_repository_entry_and_nested_mount(self):
        (self.repo/"external").symlink_to(self.root)
        with self.assertRaisesRegex(RecoveryError,"history_startup_external_state"):
            self.start()
        (self.repo/"external").unlink()
        with patch.object(h,"mount_entries",return_value=[{"path":str(self.repo)}]):
            with self.assertRaisesRegex(RecoveryError,"unexpected_nested_startup_mount"):
                self.start()

    def test_mount_id_changes_during_scan_block(self):
        # A remount may retain the same device but has a different mount ID.
        with patch.object(h,"check_mount",side_effect=[
                {"mountId":1},{"mountId":2},{"mountId":1},{"mountId":3}]):
            with self.assertRaisesRegex(RecoveryError,"startup_binding_changed"):
                self.start()
        with patch.object(h,"mount_entries",return_value=[{"path":str(self.trust/"hidden")}]):
            with self.assertRaisesRegex(RecoveryError,"unexpected_nested_startup_mount"):
                self.start()

    def test_history_host_publisher_checks_current_role_claim_and_manifest(self):
        pvc=self.ids["pvcUids"][0]
        cfg={"tenant":self.tenant,"role":"history","namespaceUid":uid(),"machineId":"b"*32,
             "identity":self.ids,"volumes":{pvc:{"vgName":"gtmd-test",
                 "vgUuid":"ABCDEF-1234-5678-9abc-def0-1234-ABCDEF",
                 "lvUuid":"FEDCBA-4321-8765-cba9-0fed-4321-FEDCBA"}}}
        status={"generation":1,"anchor":self.cfg["anchor"],"anchorDigest":digest(self.anchor),
                "writerFence":{"phase":"open","epoch":1,"writers":{"history":self.ids}},"repair":None}
        class Kube:
            def get(_,path):
                return {"metadata":{"uid":pvc}}
        class Witness:
            def call(_,value):
                return copy.deepcopy(status)
        class Lvm:
            def inspect(_,cfg,uid):
                return {"device":"253:1"}
        def build():
            return rec.build_history(Kube(),Witness(),self.public,cfg,"node",self.root,
                                     cfg["machineId"],Lvm(),self.mountinfo)
        with patch.object(rec,"bound_mounts",return_value={pvc:self.data}), \
             patch.object(rec,"verify_mount",side_effect=lambda path,state,raw:state):
            self.assertEqual(build(),self.cfg)
            status["writerFence"]["phase"]="frozen"
            with self.assertRaises(RecoveryError):
                build()


if __name__=="__main__":
    unittest.main()
