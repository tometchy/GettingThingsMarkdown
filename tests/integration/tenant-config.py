"""Real Git and age, with synthetic current witness; no live account changes."""
from pathlib import Path
import secrets
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/integrity"))
from git_integrity import git, refs, IntegrityError
from recovery_crypto import RecoveryError
import tenant_config as cfg
from tenant_config_fixture import Fixture


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "a.git"
        git(None, "init", "--bare", str(self.repo))
        tree = cfg.git(self.repo, "mktree", data=b"").decode().strip()
        self.initial = cfg.git(self.repo, "commit-tree", tree, "-m", "base").decode().strip()
        for name in ("main", "gtm-tenant", "gtm-vault", "gtm-mail"):
            git(self.repo, "update-ref", "refs/heads/" + name, self.initial)
        git(self.repo, "symbolic-ref", "HEAD", cfg.MAIN)
        self.f = Fixture(self.root, self.repo)
        self.passwords = {u: secrets.token_hex(24) for u in ("archive", "sync", "reader")}

    def test_roundtrip_dual_replica_and_version_update(self):
        out = self.f.stage(0, self.passwords)
        self.assertFalse(out["acknowledged"])
        self.assertFalse(out["activationAllowed"])
        with self.assertRaises((RecoveryError, IntegrityError)):
            self.f.load()
        other = self.root / "b.git"
        self.f.replicate(other)
        self.f.anchor(out["refs"])
        record = self.f.load(other, self.f.age[1])
        self.assertEqual(record["technical"]["historyPasswords"], self.passwords)
        self.assertEqual(record["version"], 1)
        encrypted = cfg.git(self.repo, "cat-file", "blob", out["configCommit"] + ":" + cfg.BLOB)
        self.assertTrue(encrypted.startswith(b"age-encryption.org/v1"))
        for password in self.passwords.values():
            self.assertNotIn(password.encode(), encrypted)
        with self.assertRaises(RecoveryError):
            self.f.load(key=self.f.age[2])
        with self.assertRaises(RecoveryError):
            self.f.load(public=self.f.witness_pub)
        with self.assertRaisesRegex(RecoveryError, "config_version_conflict"):
            self.f.stage(0, self.passwords)
        changed = dict(self.passwords, reader=secrets.token_hex(24))
        out2 = self.f.stage(1, changed)
        self.f.anchor(out2["refs"])
        self.assertEqual(self.f.load()["version"], 2)
        self.assertEqual(self.f.load()["technical"]["historyPasswords"], changed)
        with self.assertRaises((RecoveryError, IntegrityError)):
            self.f.load(other, self.f.age[1])
        # Advance unrelated tenant content; config must remain readable.
        old = out2["configCommit"]
        tree = cfg.git(self.repo, "rev-parse", old + "^{tree}").decode().strip()
        new = cfg.git(self.repo, "commit-tree", tree, "-p", old, "-m", "unrelated").decode().strip()
        git(self.repo, "update-ref", cfg.TENANT, new, old)
        self.f.anchor(refs(self.repo))
        self.assertEqual(self.f.load()["version"], 2)
        # Reintroduce the old signed ciphertext as a new append-only commit.
        oldtree = cfg.git(self.repo, "rev-parse", out["configCommit"] + "^{tree}").decode().strip()
        replay = cfg.git(self.repo, "commit-tree", oldtree, "-p", new, "-m", "replay").decode().strip()
        git(self.repo, "update-ref", cfg.TENANT, replay, new)
        self.f.anchor(refs(self.repo))
        with self.assertRaisesRegex(RecoveryError, "config_binding_mismatch"):
            self.f.load()

    def test_stop_proof_and_schema_and_unanchored_retry(self):
        self.f.state["writerFence"]["freeze"]["proofs"].pop("history")
        with self.assertRaisesRegex(RecoveryError, "migration_requires_both_stop_proofs"):
            self.f.stage(0, self.passwords)
        self.f.state["writerFence"]["freeze"]["proofs"]["history"] = {}
        with self.assertRaisesRegex(RecoveryError, "config_invalid_technical_schema"):
            cfg.validate_technical({"historyPasswords": self.passwords, "folderPassword": "forbidden"})
        out = self.f.stage(0, self.passwords)
        with self.assertRaises((RecoveryError, IntegrityError)):
            self.f.stage(0, self.passwords)
        self.assertEqual(refs(self.repo), out["refs"])


if __name__ == "__main__":
    unittest.main()
