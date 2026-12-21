import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("logical_history",
    Path(__file__).resolve().parents[2] / "server/sync/logical_history.py")
meter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meter)

class LogicalHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@example.invalid")
    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args]).strip()
    def commit(self, path, data):
        (self.root / path).write_bytes(data)
        self.git("add", "-A")
        self.git("commit", "-qm", "test")
    def usage(self):
        return meter.measure(self.root / ".git")
    def test_unique_history_deleted_versions_and_other_branches(self):
        self.commit("one", b"abc")
        self.commit("two", b"abc")
        self.commit("one", b"new-data")
        (self.root / "two").unlink()
        self.git("add", "-A")
        self.git("commit", "-qm", "delete")
        self.assertEqual(self.usage()["logicalHistoryBytes"], 11)
        self.assertEqual(self.usage()["blobCount"], 2)
        self.git("switch", "-qc", "gtm-mail")
        self.commit("mail", b"not charged")
        self.assertEqual(self.usage()["logicalHistoryBytes"], 11)
        self.git("gc", "--prune=now")
        self.assertEqual(self.usage()["logicalHistoryBytes"], 11)
    def test_protected_ref_is_charged_once_until_removed(self):
        self.commit("a", b"abc")
        base = self.git("rev-parse", "HEAD").decode()
        self.commit("a", b"12345")
        self.git("update-ref", "refs/gtmd/protected/request-1", "HEAD")
        self.git("reset", "--hard", base)
        self.assertEqual(self.usage()["logicalHistoryBytes"], 8)
        self.git("update-ref", "-d", "refs/gtmd/protected/request-1")
        self.assertEqual(self.usage()["logicalHistoryBytes"], 3)
    def test_missing_object_fails_closed(self):
        self.commit("a", b"abc")
        oid = self.git("rev-parse", "HEAD:a").decode()
        (self.root / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.usage()

    def candidate(self, change):
        base=self.git("rev-parse","main").decode()
        self.git("switch","-qc","candidate")
        change()
        head=self.git("rev-parse","HEAD").decode()
        self.git("switch","-q","main")
        self.git("branch","-D","candidate")
        return base,head

    def projection(self,base,head,limit):
        return meter.project(self.root/".git",base,head,limit)

    def test_projection_at_limit_deletion_duplicate_and_growth(self):
        self.commit("one",b"abc")
        def delete():
            (self.root/"one").unlink()
            self.git("add","-A")
            self.git("commit","-qm","delete")
        base,head=self.candidate(delete)
        deleted=self.projection(base,head,2)
        self.assertEqual((deleted["currentBytes"],deleted["projectedBytes"],deleted["growthBytes"]),(3,3,0))
        self.assertTrue(deleted["wouldFit"])
        self.assertFalse(deleted["admissionAllowed"])
        base,head=self.candidate(lambda:self.commit("duplicate",b"abc"))
        self.assertTrue(self.projection(base,head,3)["wouldFit"])
        base,head=self.candidate(lambda:self.commit("one",b"new-data"))
        result=self.projection(base,head,10)
        self.assertEqual(result["growthBytes"],8)
        self.assertEqual(result["projectedBytes"],11)
        self.assertFalse(result["wouldFit"])
        self.assertTrue(self.projection(base,head,11)["wouldFit"])
        self.assertEqual(self.git("rev-parse","main").decode(),base)
        self.assertEqual(self.usage()["logicalHistoryBytes"],3)

    def test_projection_charges_protected_blob_once(self):
        self.commit("one",b"abc")
        base,retained=self.candidate(lambda:self.commit("old",b"old data"))
        self.git("update-ref","refs/gtmd/protected/hold",retained)
        base,head=self.candidate(lambda:self.commit("recovered",b"old data"))
        result=self.projection(base,head,11)
        self.assertEqual(result["currentBytes"],11)
        self.assertEqual(result["growthBytes"],0)
        self.assertTrue(result["wouldFit"])
        self.assertEqual(result["protectedRefs"],{"refs/gtmd/protected/hold":retained})

    def test_stale_main_and_non_fast_forward_fail(self):
        self.commit("one",b"abc")
        first=self.git("rev-parse","main").decode()
        self.commit("two",b"xyz")
        current=self.git("rev-parse","main").decode()
        with self.assertRaisesRegex(ValueError,"stale"):
            self.projection(first,current,100)
        with self.assertRaisesRegex(ValueError,"rewrites"):
            self.projection(current,first,100)

    def test_real_ref_change_during_projection_fails(self):
        from unittest.mock import patch
        self.commit("one",b"abc")
        base,head=self.candidate(lambda:self.commit("two",b"xyz"))
        original=meter.Meter.count
        calls=0
        def count(instance,roots):
            nonlocal calls
            result=original(instance,roots)
            calls+=1
            if calls==2:
                self.git("update-ref","refs/gtmd/protected/new-hold",head)
            return result
        with patch.object(meter.Meter,"count",count):
            with self.assertRaisesRegex(ValueError,"roots changed"):
                self.projection(base,head,100)

    def test_anchored_read_measures_only_signed_roots_not_unanchored_append(self):
        import json
        import sys
        self.commit("first",b"123")
        first=self.git("rev-parse","HEAD").decode()
        hold="refs/gtmd/protected/retention-"+"a"*32
        self.git("update-ref",hold,first)
        expected={"refs/heads/main":first,hold:first}
        self.commit("second",b"34567")
        second=self.git("rev-parse","HEAD").decode()
        self.git("gc","--prune=now")
        self.git("config","core.worktree","/nonexistent/native/files")
        source=Path(meter.__file__).resolve().read_text()
        script="import json,sys\nns={'__name__':'meter'}\nexec(compile("+repr(source)+",'<meter>','exec'),ns)\nprint(json.dumps(ns['measure_anchored'](json.load(sys.stdin),15)))"
        def call(manifest):
            return subprocess.run([sys.executable,"-I","-B","-c",script],cwd=self.root/".git",
                input=json.dumps(manifest).encode(),capture_output=True,timeout=20)
        result=call(expected)
        self.assertEqual(result.returncode,0,result.stderr)
        view=json.loads(result.stdout)
        self.assertEqual(view["logicalHistoryBytes"],3)
        self.assertEqual(view["blobCount"],1)
        self.assertEqual(view["mainRevision"],first)
        self.assertEqual(view["protectedRevisions"],[first])
        self.assertEqual(json.loads(call({**expected,"refs/heads/main":second}).stdout)["logicalHistoryBytes"],8)
        self.assertNotEqual(call({**expected,hold:second}).returncode,0)

    def test_anchored_read_rejects_symlinked_object_store(self):
        import json
        import sys
        self.commit("first",b"123")
        first=self.git("rev-parse","HEAD").decode()
        expected={"refs/heads/main":first}
        objects=self.root/".git"/"objects"
        outside=self.root/"outside-objects"
        objects.rename(outside)
        objects.symlink_to(outside,target_is_directory=True)
        source=Path(meter.__file__).resolve().read_text()
        script="import json,sys\nns={'__name__':'meter'}\nexec(compile("+repr(source)+",'<meter>','exec'),ns)\nprint(json.dumps(ns['measure_anchored'](json.load(sys.stdin),15)))"
        result=subprocess.run([sys.executable,"-I","-B","-c",script],cwd=self.root/".git",
                input=json.dumps(expected).encode(),capture_output=True,timeout=20)
        self.assertNotEqual(result.returncode,0)
        self.assertIn(b"External or incomplete Git history",result.stderr)

    def test_external_object_store_rejected(self):
        self.commit("one",b"abc")
        (self.root/".git"/"objects/info/alternates").write_text("/nonexistent\n")
        with self.assertRaisesRegex(ValueError,"External or incomplete"):
            self.usage()

if __name__ == "__main__":
    unittest.main()
