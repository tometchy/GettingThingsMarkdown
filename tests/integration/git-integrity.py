import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location("git_integrity",
    Path(__file__).resolve().parents[2] / "server/integrity/git_integrity.py")
integrity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integrity)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.work = self.root / "work"
        self.work.mkdir()
        self.repo = self.work / ".git"
        self.git("init", "-qb", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.commit("old", b"old ciphertext")
        self.old = self.git("rev-parse", "HEAD:old")
        self.commit("old", b"new ciphertext")
        self.git("tag", "keep")
        self.git("update-ref", "refs/gtmd/protected/hold", "HEAD~1")
        for branch in ("gtm-tenant", "gtm-vault", "gtm-mail"):
            self.git("switch", "-qc", branch)
            self.commit(branch, branch.encode())
            self.git("switch", "-q", "main")
        self.expected = integrity.refs(self.repo)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.work), *args],
                                       stderr=subprocess.DEVNULL).decode().strip()

    def commit(self, name, data):
        (self.work / name).write_bytes(data)
        self.git("add", name)
        self.git("commit", "-qm", "test")

    def loose(self, oid):
        return self.repo / "objects" / oid[:2] / oid[2:]

    def flip(self, path):
        data = bytearray(path.read_bytes())
        data[len(data)//2] ^= 1
        # Git objects are normally read-only; simulate physical corruption
        # as the owner of a disposable test repository, not as root.
        path.chmod(path.stat().st_mode | 0o200)
        path.write_bytes(data)

    def test_all_refs_and_rebuild(self):
        self.assertEqual(integrity.scan(self.repo, self.expected)["refs"], 6)
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps(self.expected))
        staged = self.root / "staged.git"
        integrity.stage_rebuild(str(self.repo), staged, integrity.load_manifest(manifest))
        self.assertEqual(integrity.refs(staged), self.expected)
        self.assertFalse((staged / "objects/info/alternates").exists())
        self.assertEqual(integrity.git(staged, "cat-file", "blob", self.old, capture=True),
                         "old ciphertext")
        with self.assertRaises(FileExistsError):
            integrity.stage_rebuild(str(self.repo), staged, self.expected)
        self.assertEqual(integrity.refs(self.repo), self.expected)

    def test_pinned_live_append_full_scan_and_protected_refs(self):
        import os
        import sys
        script=Path(integrity.__file__).resolve().read_text()
        self.commit("new-note",b"new encrypted content")
        self.git("gc","--prune=now")
        expected_now=integrity.refs(self.repo)
        # Native Sync persists a container-only worktree. The real host
        # scanner uses a private read-only mount of the held FD so fsck can
        # canonicalize an accessible path without exposing pool ancestors.
        self.git("config","core.worktree","/nonexistent/gtmd/data/files")
        fd=os.open(self.repo,os.O_RDONLY|os.O_DIRECTORY)
        self.addCleanup(os.close,fd)
        def pinned(previous):
            return subprocess.run([sys.executable,"-B","-c",script,"scan-live-append","--timeout","20"],
                    cwd=f"/proc/self/fd/{fd}",input=json.dumps(previous).encode(),stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,timeout=25)
        result=pinned(self.expected)
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout),expected_now)
        self.assertNotEqual(json.loads(result.stdout)["refs/heads/main"],self.expected["refs/heads/main"])
        protected={**self.expected,"refs/heads/gtm-tenant":"a"*40}
        self.assertNotEqual(pinned(protected).returncode,0)
        rollback={**self.expected,"refs/heads/main":self.expected["refs/heads/gtm-mail"]}
        self.assertNotEqual(pinned(rollback).returncode,0)
        self.flip(next((self.repo / "objects/pack").glob("*.idx")))
        self.assertNotEqual(pinned(self.expected).returncode,0)

    def test_live_retention_uses_exact_create_only_git_cas(self):
        import sys
        script=Path(integrity.__file__).resolve().read_text()
        ref="refs/gtmd/protected/retention-"+"a"*32
        oid=self.expected["refs/heads/main"]
        self.git("gc","--prune=now")
        def call(action,value):
            return subprocess.run([sys.executable,"-I","-B","-c",script,action,"--timeout","20"],
                       cwd=self.repo,input=json.dumps(value).encode(),capture_output=True,timeout=25)
        def install(r,o):
            return call("install-live-retention-root",{"ref":r,"oid":o})
        result=install(ref,oid)
        self.assertEqual(result.returncode,0,result.stdout)
        self.assertEqual(json.loads(result.stdout),{"ref":ref,"oid":oid,"alreadyPresent":False})
        self.assertEqual(json.loads(install(ref,oid).stdout),{"ref":ref,"oid":oid,"alreadyPresent":True})
        self.assertNotEqual(install(ref,self.git("rev-parse","HEAD~1")).returncode,0)
        self.assertNotEqual(install("refs/heads/another",oid).returncode,0)
        self.assertNotEqual(install("refs/gtmd/protected/retention-"+"b"*32,
                                    self.expected["refs/heads/gtm-tenant"]).returncode,0)
        self.assertNotEqual(call("scan-live-append",self.expected).returncode,0)
        self.assertNotEqual(call("scan-live-append",{"previous":self.expected,"retentionRoots":{ref:"f"*40}}).returncode,0)
        allowed={"previous":self.expected,"retentionRoots":{ref:oid}}
        result=call("scan-live-append",allowed)
        self.assertEqual(result.returncode,0,result.stdout)
        manifest={**self.expected,ref:oid}
        self.assertEqual(json.loads(result.stdout),manifest)
        self.git("update-ref","-d",ref,oid)
        self.assertNotEqual(call("scan-live-append",manifest).returncode,0)
        self.git("symbolic-ref",ref,"refs/heads/main")
        self.assertNotEqual(install(ref,oid).returncode,0)
        self.git("symbolic-ref","--delete",ref)
        self.assertEqual(integrity.refs(self.repo),self.expected)
        # Reject any symlinked parent even when target is on the same LV.
        protected=self.repo/"refs/gtmd/protected"
        outside=self.root/"outside";outside.mkdir()
        if protected.exists(): protected.rmdir()
        protected.parent.mkdir(parents=True,exist_ok=True)
        protected.symlink_to(outside,target_is_directory=True)
        self.assertNotEqual(install(ref,oid).returncode,0)
        self.assertEqual(list(outside.iterdir()),[])

    def test_live_vault_requires_exact_single_initial_ciphertext_commit(self):
        import sys
        script=Path(integrity.__file__).resolve().read_text()
        # A separate synthetic empty root stands in for the actual enrolled
        # genesis. Existing note/vault fixture refs are not product data.
        empty=subprocess.check_output(
            ["git","--git-dir",str(self.repo),"mktree"],input=b"").decode().strip()
        genesis=subprocess.check_output(["git","--git-dir",str(self.repo),"commit-tree",empty],
                                        input=b"fixture genesis\n").decode().strip()
        self.git("update-ref","refs/heads/gtm-vault",genesis)
        prior=integrity.refs(self.repo)
        def make(blob):
            oid=subprocess.check_output(["git","--git-dir",str(self.repo),"hash-object","-w","--stdin"],input=blob).decode().strip()
            tree=subprocess.check_output(["git","--git-dir",str(self.repo),"mktree"],
                                        input=("100644 blob "+oid+"\tvault.enc\n").encode()).decode().strip()
            parent=self.git("rev-parse","gtm-vault")
            head=subprocess.check_output(["git","--git-dir",str(self.repo),"commit-tree",tree,"-p",parent],
                                        input=b"fixture vault\n").decode().strip()
            self.git("update-ref","refs/heads/gtm-vault",head,parent)
        def verify(previous):
            return subprocess.run([sys.executable,"-B","-c",script,"scan-live-append"],cwd=self.repo,
                    input=json.dumps(previous).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
        body=b"GTMV\x01"+b"x"*136
        make(body)
        result=verify(prior)
        self.assertEqual(result.returncode,0,result.stdout)
        committed=json.loads(result.stdout)
        make(b"GTMV\x01"+b"y"*136)
        self.assertNotEqual(verify(committed).returncode,0)
        self.assertNotEqual(verify(prior).returncode,0)

    def test_old_loose_blob_corruption_and_repair(self):
        good = self.root / "good.git"
        integrity.stage_rebuild(str(self.repo), good, self.expected)
        self.flip(self.loose(self.old))
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)
        status = self.root / "status.json"
        state = integrity.cycle(self.repo, status, "sync", 60)
        self.assertEqual(state["state"], "degraded")
        self.assertEqual(json.loads(status.read_text())["severity"], "critical")
        restored = self.root / "restored.git"
        integrity.stage_rebuild(str(good), restored, self.expected)
        integrity.scan(restored, self.expected)
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_missing_object_in_non_main_branch(self):
        oid = self.git("rev-parse", "gtm-vault:gtm-vault")
        self.loose(oid).unlink()
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_pack_and_index_corruption(self):
        self.git("gc", "--prune=now")
        integrity.scan(self.repo)
        pack = next((self.repo / "objects/pack").glob("*.pack"))
        self.flip(pack)
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_corrupt_index(self):
        self.git("gc", "--prune=now")
        self.flip(next((self.repo / "objects/pack").glob("*.idx")))
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_watchdog_status_age_and_stalled_scan(self):
        status = self.root / "status.json"
        now = 200000
        self.assertEqual(integrity.status_health(status, now)[0], "critical")
        integrity.atomic_json(status, {"state": "verified", "lastSuccessfulUnix": now - 60,
                                      "updatedUnix": now - 60})
        self.assertEqual(integrity.status_health(status, now)[0], "info")
        integrity.atomic_json(status, {"state": "scanning", "lastSuccessfulUnix": now - 90000,
                                      "updatedUnix": now - 100})
        self.assertEqual(integrity.status_health(status, now)[0], "warning")
        integrity.atomic_json(status, {"state": "scanning", "lastSuccessfulUnix": now - 100,
                                      "updatedUnix": now - 90000})
        self.assertEqual(integrity.status_health(status, now)[0], "critical")
        integrity.atomic_json(status, {"state": "verified", "lastSuccessfulUnix": now - 180000,
                                      "updatedUnix": now - 60})
        self.assertEqual(integrity.status_health(status, now)[0], "critical")
        integrity.atomic_json(status, {"state": "verified", "lastSuccessfulUnix": now - 60,
                                      "updatedUnix": now - 1000})
        self.assertEqual(integrity.status_health(status, now)[0], "critical")

    def test_missing_index(self):
        self.git("gc", "--prune=now")
        next((self.repo / "objects/pack").glob("*.idx")).unlink()
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_valid_but_stale_repo_not_accepted(self):
        self.git("update-ref", "-d", "refs/heads/gtm-mail")
        integrity.scan(self.repo)
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo, self.expected)
        with self.assertRaises(integrity.IntegrityError):
            integrity.stage_rebuild(str(self.repo), self.root / "stale.git", self.expected)

    def test_unreachable_corrupt_object(self):
        oid = subprocess.check_output(["git", "-C", str(self.work), "hash-object",
                                       "-w", "--stdin"], input=b"unreachable").decode().strip()
        self.flip(self.loose(oid))
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_alternate_objects_not_accepted(self):
        p = self.repo / "objects/info/alternates"
        p.write_text(str(self.repo / "objects"))
        with self.assertRaises(integrity.IntegrityError):
            integrity.scan(self.repo)

    def test_private_metrics(self):
        status = self.root / "status.json"
        self.assertIn('severity="critical"} 1', integrity.metrics_text(status))
        now = time.time()
        integrity.atomic_json(status, {"state": "verified", "lastSuccessfulUnix": now - 60,
                                      "updatedUnix": now - 60, "secret": "DO_NOT_EXPORT"})
        text = integrity.metrics_text(status)
        self.assertIn('severity="info"} 1', text)
        self.assertNotIn("DO_NOT_EXPORT", text)
        integrity.atomic_json(status, {"state": "scanning", "lastSuccessfulUnix": now - 90000,
                                      "updatedUnix": now - 100})
        self.assertIn('severity="warning"} 1', integrity.metrics_text(status))

    def test_good_status_does_not_leak_refs(self):
        status = self.root / "status.json"
        state = integrity.cycle(self.repo, status, "history", 60)
        self.assertEqual(state["state"], "verified")
        self.assertNotIn("gtm-vault", status.read_text())
        self.assertNotIn(str(self.repo), status.read_text())


if __name__ == "__main__":
    unittest.main()
