"""Real Git histories and signed fixture witness; diagnosis never changes refs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/integrity"))
from anchored_git import git, MAIN
from git_integrity import git as read_git, refs, stage_rebuild
from recovery_crypto import digest, sign, RecoveryError
from diagnose_replicas import diagnose


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.a, self.b = root / "a.git", root / "b.git"
        read_git(None, "init", "--bare", str(self.a))
        self.tree = git(self.a, "mktree", data=b"").decode().strip()
        self.base = git(self.a, "commit-tree", self.tree, "-m", "base").decode().strip()
        for branch in ("main", "gtm-tenant", "gtm-vault", "gtm-mail"):
            git(self.a, "update-ref", "refs/heads/" + branch, self.base)
        git(self.a, "symbolic-ref", "HEAD", MAIN)
        self.protected = "refs/gtmd/protected/retention-" + "a" * 32
        git(self.a, "update-ref", self.protected, self.base)
        manifest = refs(self.a)
        stage_rebuild(str(self.a), self.b, manifest, 30)
        self.key, self.public = root / "w.key", root / "w.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.public)], check=True)
        self.tenant = "gtm-" + "a" * 32
        body = {"schema": 1, "kind": "generation", "tenant": self.tenant,
                "generation": 1, "previousDigest": None, "refsDigest": digest(manifest),
                "committedUnix": 123}
        self.state = {"generation": 1, "refs": manifest, "anchor": sign(body, self.key),
                      "anchorDigest": digest(body), "trustDigest": "f" * 64,
                      "repair": None, "challenge": None,
                      "writerFence": {"phase": "frozen", "epoch": 1,
                                      "freeze": {"plan": None, "proofs": {"sync": {}, "history": {}}}}}

    def call(self, request):
        self.assertEqual(request, {"action": "status", "tenant": self.tenant})
        return self.state

    def inspect(self):
        before = (refs(self.a), refs(self.b))
        result = diagnose(self.a, self.b, self, self.public, self.tenant)
        self.assertEqual((refs(self.a), refs(self.b)), before)
        self.assertFalse(result["activationAllowed"])
        self.assertFalse(result["sourceDeletionAllowed"])
        return result

    def advance(self, repo, message, parent=True):
        args = ["commit-tree", self.tree, "-m", message]
        if parent:
            args += ["-p", self.base]
        new = git(repo, *args).decode().strip()
        git(repo, "update-ref", MAIN, new, self.base)
        return new

    def test_equal_ahead_and_replicated(self):
        self.assertEqual(self.inspect()["state"], "anchored_equal")
        candidate = self.advance(self.a, "candidate")
        self.assertEqual(self.inspect()["state"], "candidate_unreplicated")
        read_git(self.b, "fetch", "--no-tags", str(self.a), MAIN + ":" + MAIN)
        self.assertEqual(refs(self.b)[MAIN], candidate)
        self.assertEqual(self.inspect()["state"], "candidate_replicated_unanchored")

    def test_divergence_and_rewrite(self):
        self.advance(self.a, "candidate a")
        self.advance(self.b, "candidate b")
        self.assertEqual(self.inspect()["state"], "blocked")

    def test_protected_ref_changes_and_nonappend_only(self):
        new = self.advance(self.a, "rewrite", parent=False)
        self.assertEqual(self.inspect()["replicas"]["sync"], "history_not_append_only")
        git(self.a, "update-ref", MAIN, self.base, new)
        git(self.a, "update-ref", self.protected, new, self.base)
        self.assertEqual(self.inspect()["replicas"]["sync"], "protected_ref_changed")
        git(self.a, "update-ref", "-d", self.protected, new)
        self.assertEqual(self.inspect()["replicas"]["sync"], "ref_set_changed")

    def test_same_repository_and_unfrozen_rejected(self):
        with self.assertRaisesRegex(RecoveryError, "replicas_same_path"):
            diagnose(self.a, self.a, self, self.public, self.tenant)
        self.state["writerFence"]["phase"] = "open"
        with self.assertRaisesRegex(RecoveryError, "migration_requires_frozen_anchor"):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
