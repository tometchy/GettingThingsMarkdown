"""Real Git, age and signatures; simulated independently current witness."""
import os
import sqlite3
import time
from unittest.mock import patch
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
import sync_checkpoint as cp
from git_integrity import refs
from recovery_crypto import RecoveryError, digest, sign
from sync_checkpoint_state import capture_archive, describe_archive, verify_state
from git_integrity import IntegrityError


def run(*args,data=None):
    return subprocess.check_output(args,input=data,stderr=subprocess.DEVNULL)


class Witness:
    def call(self,request):
        assert request=={"action":"status","tenant":self.tenant}
        return self.state


class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.repo=self.root/"a.git"
        self.other=self.root/"b.git"
        run("git","init","--bare",str(self.repo))
        run("git","init","--bare",str(self.other))
        self.git=lambda *args,data=None:cp.git(self.repo,*args,data=data)
        tree=self.git("mktree",data=b"").decode().strip()
        self.initial=self.git("commit-tree",tree,"-m","base").decode().strip()
        for name in ("main","gtm-tenant","gtm-mail","gtm-vault"):
            self.git("update-ref","refs/heads/"+name,self.initial)
        self.git("symbolic-ref","HEAD",cp.MAIN)
        self.key=self.root/"witness.key"
        self.pub=self.root/"witness.pub"
        run("openssl","genpkey","-algorithm","ED25519","-out",str(self.key))
        run("openssl","pkey","-in",str(self.key),"-pubout","-out",str(self.pub))
        self.keys=[self.root/("age-"+str(i)) for i in range(3)]
        for path in self.keys:
            run("age-keygen","-o",str(path))
        self.recipients=[run("age-keygen","-y",str(path)).decode().strip()
                         for path in self.keys[:2]]
        self.api=Witness()
        self.api.tenant="gtm-"+"a"*32
        self.anchor(1,None,refs(self.repo))
        self.base=self.api.state
        self.payload=b"synthetic stopped native index, marker and metadata"
        self.version="2.1.7"

    def anchor(self,generation,previous,manifest):
        a={"schema":1,"kind":"generation","tenant":self.api.tenant,
           "generation":generation,"previousDigest":previous,
           "refsDigest":digest(manifest),"committedUnix":123456+generation}
        self.api.state={"generation":generation,"anchor":sign(a,self.key),
                        "anchorDigest":digest(a),"refs":manifest,"trustDigest":"f"*64,"retentionDigest":"d"*64,
                        "repair":None,"challenge":None,
                        "writerFence":{"phase":"frozen","epoch":1,
                                       "freeze":{"plan":None,"proofs":{"sync":{},"history":{}}}}}

    def stage(self):
        return cp.stage(self.repo,self.api,self.pub,self.api.tenant,
                        self.version,self.recipients,self.payload)

    def load(self,repo=None,key=None,version=None):
        return cp.load(repo or self.repo,self.api,self.pub,self.api.tenant,
                       version or self.version,key or self.keys[0])

    def publish(self):
        out=self.stage()
        # Simulate complete replication with real Git and witness anchoring.
        run("git","--git-dir",str(self.repo),"push",str(self.other),"refs/heads/*:refs/heads/*")
        run("git","--git-dir",str(self.other),"symbolic-ref","HEAD",cp.MAIN)
        self.assertEqual(refs(self.other),out["refs"])
        self.anchor(2,self.base["anchorDigest"],out["refs"])
        return out

    def test_dual_replica_roundtrip_and_preserved_tenant_tree(self):
        out=self.publish()
        self.assertFalse(out["activationAllowed"])
        self.assertEqual(self.load(),self.payload)
        self.assertEqual(self.load(self.other,self.keys[1]),self.payload)
        blob=self.git("cat-file","blob",out["checkpointCommit"]+":"+cp.BLOB)
        self.assertNotIn(self.payload,blob)
        self.assertTrue(blob.startswith(b"age-encryption.org/v1"))
        self.assertEqual(self.git("rev-parse",out["checkpointCommit"]+"^").decode().strip(),self.initial)
        self.assertEqual(refs(self.repo)[cp.MAIN],self.initial)
        with self.assertRaises(RecoveryError):
            self.load(key=self.keys[2])
        with self.assertRaisesRegex(RecoveryError,"checkpoint_binding_mismatch"):
            self.load(version="2.2.0")

    def test_internal_read_checks_exact_current_anchor_and_manifest(self):
        out=self.publish()
        anchor=self.api.state["anchor"]["payload"]
        self.assertEqual(cp.read_at_anchor(self.other,anchor,out["refs"],self.api.tenant,
                                          self.version,self.keys[1]),self.payload)
        with self.assertRaisesRegex(RecoveryError,"checkpoint_anchor_manifest_mismatch"):
            cp.read_at_anchor(self.other,self.base["anchor"]["payload"],out["refs"],
                              self.api.tenant,self.version,self.keys[1])
        with self.assertRaisesRegex(RecoveryError,"checkpoint_binding_mismatch"):
            cp.read_at_anchor(self.other,{**anchor,"generation":3},out["refs"],
                              self.api.tenant,self.version,self.keys[1])

    def test_crash_before_anchor_blocks_and_does_not_overwrite_candidate(self):
        out=self.stage()
        with self.assertRaisesRegex(RecoveryError,"recovery_refs_not_current_anchor"):
            self.load()
        with self.assertRaisesRegex(RecoveryError,"recovery_refs_not_current_anchor"):
            self.stage()
        self.assertEqual(refs(self.repo),out["refs"])

    def test_rollback_old_refs_and_later_generation_fail(self):
        out=self.publish()
        self.git("update-ref",cp.TENANT,self.initial)
        with self.assertRaisesRegex(RecoveryError,"recovery_refs_not_current_anchor"):
            self.load()
        self.git("update-ref",cp.TENANT,out["checkpointCommit"])
        self.anchor(3,self.api.state["anchorDigest"],out["refs"])
        with self.assertRaisesRegex(RecoveryError,"checkpoint_binding_mismatch"):
            self.load()

    def stopped_source(self):
        home=self.root/"home"
        home.mkdir()
        (home/"index-v2").mkdir()
        for name in ("config.xml","cert.pem","key.pem"):
            (home/name).write_bytes(b"synthetic technical identity")
            (home/name).chmod(0o600)
        for name in ("main.db","folder.0001-fixture.db"):
            db=sqlite3.connect(home/"index-v2"/name)
            try:
                db.execute("CREATE TABLE fixture(id INTEGER PRIMARY KEY)")
                db.commit()
            finally:
                db.close()
        files=self.root/"files"
        files.mkdir()
        (files/".stfolder").mkdir()
        (files/".stfolder"/"fixture").write_bytes(b"native marker")
        (files/"empty"/"nested").mkdir(parents=True)
        return home,files

    def test_capture_is_bounded_and_read_only(self):
        home,files=self.stopped_source()
        version=cp.engine_version()
        payload,expected=capture_archive(home,files,version,time.monotonic()+60)
        self.assertEqual(expected,describe_archive(payload,version))
        verify_state(home,files,expected,60)
        self.assertEqual(refs(self.repo),self.base["refs"])
        with patch("sync_checkpoint_state.MAX_ARCHIVE",1024):
            with self.assertRaisesRegex(RecoveryError,"checkpoint_native_state_limit|checkpoint_archive_expansion_limit"):
                capture_archive(home,files,version,time.monotonic()+60)
        (home/"unsafe").symlink_to(self.root)
        with self.assertRaisesRegex(RecoveryError,"checkpoint_unsafe_local_state"):
            capture_archive(home,files,version,time.monotonic()+60)
        (home/"unsafe").unlink()
        os.link(home/"key.pem",home/"alias")
        with self.assertRaisesRegex(RecoveryError,"checkpoint_unsafe_local_state"):
            capture_archive(home,files,version,time.monotonic()+60)
        (home/"alias").unlink()
        (files/".stignore").write_bytes(b"unexpected")
        with self.assertRaisesRegex(RecoveryError,"checkpoint_invalid_file_metadata"):
            capture_archive(home,files,version,time.monotonic()+60)

    def test_split_prepare_rechecks_both_trees_and_uid(self):
        from sync_state import prepare_checkpoint
        from sync_checkpoint_state import parse_archive
        import os
        home,files=self.stopped_source()
        version=cp.engine_version()
        payload,expected=capture_archive(home,files,version,time.monotonic()+60)
        # Native SQLite fixture and actual Git/age, with synthetic device
        # identity validation isolated from this placement/retry test.
        self.payload=payload
        self.version=version
        out=self.publish()
        anchor=self.api.state["anchor"]["payload"]
        attempt=self.root/"repair-1-1"
        attempt.mkdir()
        repo=attempt/"repository.git"
        run("git","clone","--bare",str(self.other),str(repo))
        with tempfile.TemporaryDirectory(dir="/dev/shm") as other:
            live_root=Path(other).resolve()
            self.assertNotEqual(attempt.stat().st_dev,live_root.stat().st_dev)
            live_attempt=live_root/attempt.name
            dest=attempt/"sync-state"
            cfg={"deviceId":"AAAAAAA-"*7+"AAAAAAA","folderId":"fixture",
                 "identityRef":"refs/heads/gtm-tenant"}
            def prepare(uid="live-pvc"):
                return prepare_checkpoint(repo,dest,out["refs"],cfg,self.keys[1],
                    anchor,version,60,live_attempt=live_attempt,live_pvc_uid=uid)
            with patch("sync_state.validate_config"),patch("sync_state.verify_device"),patch("sync_state.config",return_value=cfg):
                result=prepare()
                self.assertFalse(result["activationAllowed"])
                self.assertEqual(result,prepare())
                verify_state(dest/"syncthing",live_attempt/"files",expected,60)
                with self.assertRaisesRegex(RecoveryError,"incomplete_or_conflicting_sync_state"):
                    prepare("other-pvc")
                (live_attempt/"files"/"extra").write_bytes(b"keep")
                with self.assertRaises((RecoveryError,IntegrityError)):
                    prepare()
                self.assertEqual((live_attempt/"files"/"extra").read_bytes(),b"keep")
        verify_state(home,files,expected,60)

    def test_restore_refuses_unrelated_or_same_device_destinations(self):
        from sync_checkpoint_state import parse_archive
        from sync_state import restore_checkpoint_tree
        home,files=self.stopped_source()
        version=cp.engine_version()
        payload,expected=capture_archive(home,files,version,time.monotonic()+60)
        parsed=parse_archive(payload,version)
        first=self.root/"first"
        second=self.root/"second"
        first.mkdir()
        second.mkdir()
        manifest=refs(self.repo)
        def restore(a,b):
            return restore_checkpoint_tree(self.repo,a,b,manifest[cp.MAIN],
                                           parsed,time.monotonic()+60)
        with self.assertRaisesRegex(RecoveryError,"checkpoint_restore_split_volumes_required"):
            restore(first/"home",second/"files")
        self.assertEqual(list(first.iterdir()),[])
        self.assertEqual(list(second.iterdir()),[])
        with self.assertRaisesRegex(RecoveryError,"checkpoint_restore_requires_new_paths"):
            restore(self.repo/"home",self.repo/"files")
        (first/"occupied").mkdir()
        with self.assertRaisesRegex(RecoveryError,"checkpoint_restore_requires_new_paths"):
            restore(first/"occupied",first/"files")
        self.assertFalse((first/"files").exists())
        self.assertEqual(refs(self.repo),manifest)
        verify_state(home,files,expected,60)

    def test_real_sqlite_crash_wal_roundtrip_and_orphan_refusal(self):
        from sync_checkpoint_state import parse_archive, tree_digest
        from sync_state import restore_checkpoint_tree
        home,files=self.stopped_source()
        db=home/"index-v2"/"main.db"
        # Real SQLite child commits a row to WAL then exits without closing
        # the connection. No journal deletion, checkpoint or live copy.
        script=("import os,sqlite3,sys; c=sqlite3.connect(sys.argv[1]); "
                "c.execute('PRAGMA journal_mode=WAL'); "
                "c.execute('PRAGMA wal_autocheckpoint=0'); "
                "c.execute('INSERT INTO fixture VALUES (42)'); c.commit(); os._exit(0)")
        run(sys.executable,"-c",script,str(db))
        wal=Path(str(db)+"-wal")
        self.assertGreater(wal.stat().st_size,0)
        version=cp.engine_version()
        original=tree_digest(home,time.monotonic()+60)
        payload,expected=capture_archive(home,files,version,time.monotonic()+60)
        stage=self.root/"restored"
        stage.mkdir()
        restore_checkpoint_tree(self.repo,stage/"home",stage/"files",
                                refs(self.repo)[cp.MAIN],parse_archive(payload,version),
                                time.monotonic()+60)
        restored=stage/"home"/"index-v2"/"main.db"
        self.assertEqual(Path(str(restored)+"-wal").read_bytes(),wal.read_bytes())
        verify_state(stage/"home",stage/"files",expected,60)
        # Native SQLite may recover/checkpoint only on the disposable copy.
        # Never use immutable=1 to bypass a dirty WAL.
        conn=sqlite3.connect(restored)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(),[("ok",)])
            self.assertEqual(conn.execute("SELECT id FROM fixture").fetchall(),[(42,)])
        finally:
            conn.close()
        self.assertEqual(tree_digest(home,time.monotonic()+60),original)
        (home/"index-v2"/"missing.db-wal").write_bytes(b"orphan")
        with self.assertRaisesRegex(RecoveryError,"checkpoint_orphan_or_invalid_sqlite_sidecar"):
            capture_archive(home,files,version,time.monotonic()+60)
        (home/"index-v2"/"missing.db-wal").unlink()
        (home/"index-v2"/"main.db-journal").mkdir()
        with self.assertRaisesRegex(RecoveryError,"checkpoint_orphan_or_invalid_sqlite_sidecar"):
            capture_archive(home,files,version,time.monotonic()+60)

    def test_stopped_candidate_rejects_source_or_witness_change(self):
        home,files=self.stopped_source()
        version=cp.engine_version()
        before=refs(self.repo)
        def stage(guard):
            return cp.stage_stopped(self.repo,self.api,self.pub,self.api.tenant,
                                    version,self.recipients,home,files,guard,60)
        (files/"uncommitted").write_bytes(b"ciphertext")
        with self.assertRaisesRegex(IntegrityError,"unexpected_worktree_file"):
            stage(lambda:{"mountId":1})
        (files/"uncommitted").unlink()
        samples=iter(({"mountId":1},{"mountId":2}))
        with self.assertRaisesRegex(RecoveryError,"checkpoint_source_binding_changed"):
            stage(lambda:next(samples))
        self.assertEqual(refs(self.repo),before)
        calls=0
        def mutated():
            nonlocal calls
            calls+=1
            if calls==2:
                (home/"index-v2"/"main.db").write_bytes(b"changed")
            return {"mountId":1}
        with self.assertRaisesRegex(RecoveryError,"checkpoint_home_mismatch"):
            stage(mutated)
        self.assertEqual(refs(self.repo),before)
        self.assertEqual((home/"index-v2"/"main.db").read_bytes(),b"changed")

    def test_strict_checkpoint_replication_preserves_main(self):
        from git_integrity import stage_rebuild
        home,files=self.stopped_source()
        version=cp.engine_version()
        before=refs(self.repo)
        target=self.root/"strict-target.git"
        stage_rebuild(str(self.repo),target,before,60)
        out=cp.stage_stopped(self.repo,self.api,self.pub,self.api.tenant,
                            version,self.recipients,home,files,lambda:{"mountId":1},60)
        self.assertFalse(out["mainChanged"])
        self.assertEqual(out["refs"][cp.MAIN],before[cp.MAIN])
        reviewed=digest(out["refs"])
        cp.replicate_candidate(self.repo,target,self.api,self.pub,self.api.tenant,
                               reviewed,version,self.keys[1],60)
        self.assertEqual(refs(target),out["refs"])
        self.assertEqual(self.api.state,self.base)
        self.anchor(2,self.base["anchorDigest"],out["refs"])
        self.assertEqual(self.load(target,self.keys[1],version),
                         self.load(self.repo,self.keys[0],version))

    def test_unfrozen_and_divergent_main_rejected(self):
        self.api.state["writerFence"]["phase"]="open"
        with self.assertRaisesRegex(RecoveryError,"migration_requires_frozen_anchor"):
            self.stage()
        self.api.state["writerFence"]["phase"]="frozen"
        self.api.state["writerFence"]["freeze"]["proofs"].pop("history")
        with self.assertRaisesRegex(RecoveryError,"migration_requires_both_stop_proofs"):
            self.stage()
        self.api.state["writerFence"]["freeze"]["proofs"]["history"]={}
        tree=self.git("mktree",data=b"").decode().strip()
        head=self.git("commit-tree",tree,"-p",self.initial,"-m","new main").decode().strip()
        self.git("update-ref",cp.MAIN,head)
        with self.assertRaisesRegex(RecoveryError,"recovery_refs_not_current_anchor"):
            self.stage()

if __name__=="__main__":
    unittest.main()
