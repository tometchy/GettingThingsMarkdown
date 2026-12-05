"""Real Git and age, with synthetic current witness; no live account changes."""
from pathlib import Path
import secrets
import base64
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/integrity"))
from git_integrity import git, refs, IntegrityError
from recovery_crypto import RecoveryError, digest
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
        # A pre-existing unrelated checkpoint/blob in gtm-tenant must survive.
        with tempfile.TemporaryDirectory() as d:
            index = Path(d) / "index"
            cfg.git(self.repo, "read-tree", self.initial, index=index)
            self.checkpoint = cfg.git(self.repo, "hash-object", "-w", "--stdin",
                                      data=b"opaque checkpoint").decode().strip()
            cfg.git(self.repo, "update-index", "--add", "--cacheinfo",
                    "100644," + self.checkpoint + ",sync-checkpoint.v1.age", index=index)
            tree = cfg.git(self.repo, "write-tree", index=index).decode().strip()
            base = cfg.git(self.repo, "commit-tree", tree, "-p", self.initial,
                           "-m", "checkpoint").decode().strip()
        git(self.repo, "update-ref", cfg.TENANT, base, self.initial)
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
        self.assertEqual(cfg.git(other, "rev-parse", out["configCommit"] +
                                 ":sync-checkpoint.v1.age").decode().strip(), self.checkpoint)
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
        original_recipients = self.f.recipients
        from tenant_config_fixture import run
        self.f.recipients = [original_recipients[0], run("age-keygen", "-y", str(self.f.age[2])).decode().strip()]
        with self.assertRaisesRegex(RecoveryError, "config_recipient_rotation_unsupported"):
            self.f.stage(1, self.passwords)
        self.f.recipients = original_recipients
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

    def account(self):
        # Structurally valid Identity V3 fixture; no real user credentials.
        hashed = base64.b64encode(b"\x01" + struct.pack(">III", 2, 100000, 16)
                                  + secrets.token_bytes(48)).decode()
        return dict(email="User+tag@example.test", passwordHash=hashed, plan="basic",
                    createdUnix=123456, trialUntilUnix=None, emailVerifiedUnix=None,
                    verificationTokenHash="A" * 64, verificationExpiresUnix=123999,
                    verificationSentUnix=123456, giftQuotaGiB=0, giftQuotaExpiresUnix=None,
                    historyHoldUntilUnix=None, paidUntilUnix=None, stripeCustomerId=None,
                    stripeSubscriptionId=None, stripeStatus="none")

    def stage_account(self, version, account):
        return cfg.stage(self.repo, self.f, self.f.witness_pub, self.f.tenant,
                         self.f.config_pub, self.f.config_key, self.f.age[0], self.f.recipients,
                         version, {"historyPasswords": self.passwords}, account=account)

    def replicate_config(self, other, candidate, key=None):
        return cfg.replicate_candidate(self.repo, other, self.f, self.f.witness_pub,
                    self.f.tenant, self.f.config_pub, self.f.age[0], key or self.f.age[1],
                    digest(candidate["refs"]))

    def test_account_config_dual_cas_retry_and_anchor(self):
        other = self.root / "b.git"
        self.f.replicate(other)
        before = refs(other)
        account = self.account()
        staged = self.stage_account(0, account)
        with self.assertRaises(RecoveryError):
            self.replicate_config(other, staged, self.f.age[2])
        self.assertEqual(refs(other), before)
        self.assertEqual(self.f.state["refs"], before)
        with self.assertRaises((RecoveryError, IntegrityError)):
            self.f.load()
        replicated = self.replicate_config(other, staged)
        self.assertFalse(replicated["acknowledged"])
        self.assertEqual(refs(other), staged["refs"])
        self.assertEqual(self.replicate_config(other, staged), replicated)
        with self.assertRaises((RecoveryError, IntegrityError)):
            self.f.load(other, self.f.age[1])
        self.f.anchor(staged["refs"])
        self.assertEqual(self.f.load(other, self.f.age[1])["account"], account)
        self.assertEqual(self.f.load()["schema"], 2)
        with self.assertRaisesRegex(RecoveryError, "config_account_removal"):
            self.f.stage(1, self.passwords)
        with self.assertRaisesRegex(RecoveryError, "config_account_creation_changed"):
            self.stage_account(1, dict(account, createdUnix=123455))
        changed = dict(account, emailVerifiedUnix=123500, verificationTokenHash=None,
                       verificationExpiresUnix=None, trialUntilUnix=2720000)
        second = self.stage_account(1, changed)
        with self.assertRaisesRegex(RecoveryError, "config_candidate_review_changed"):
            self.replicate_config(other, staged)
        self.replicate_config(other, second)
        self.f.anchor(second["refs"])
        self.assertEqual(self.f.load(other, self.f.age[1])["account"], changed)
        self.assertEqual(self.f.load()["version"], 2)

    def test_account_schema_rejects_plaintext_and_unsafe_values(self):
        account = self.account()
        for changed in (dict(account, password="plaintext"),
                        dict(account, passwordHash="plaintext"),
                        dict(account, email="User@EXAMPLE.test"),
                        dict(account, email="User..name@example.test"),
                        dict(account, giftQuotaGiB=1),
                        dict(account, createdUnix=True),
                        dict(account, stripeSubscriptionId="sub_123"),
                        dict(account, emailVerifiedUnix=123500),
                        dict(account, trialUntilUnix=123456),
                        dict(account, emailVerifiedUnix=123455, trialUntilUnix=2720000,
                             verificationTokenHash=None, verificationExpiresUnix=None),
                        dict(account, emailVerifiedUnix=123500, trialUntilUnix=123500,
                             verificationTokenHash=None, verificationExpiresUnix=None),
                        dict(account, verificationSentUnix=123455),
                        dict(account, folderPassword="user-secret")):
            with self.subTest(fields=sorted(changed)):
                with self.assertRaises(RecoveryError):
                    self.stage_account(0, changed)
        self.assertEqual(refs(self.repo), self.f.state["refs"])

    def test_dual_cas_rejects_diverged_replica(self):
        other = self.root / "b.git"
        self.f.replicate(other)
        candidate = self.stage_account(0, self.account())
        old = refs(other)[cfg.TENANT]
        tree = cfg.git(other, "rev-parse", old + "^{tree}").decode().strip()
        divergence = cfg.git(other, "commit-tree", tree, "-p", old,
                             "-m", "different change").decode().strip()
        git(other, "update-ref", cfg.TENANT, divergence, old)
        before = refs(other)
        with self.assertRaisesRegex(RecoveryError, "config_replica_diverged"):
            self.replicate_config(other, candidate)
        self.assertEqual(refs(other), before)
        self.assertEqual(refs(self.repo), candidate["refs"])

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


    def test_witness_change_and_deleted_config_fail_closed(self):
        out = self.f.stage(0, self.passwords)
        self.f.anchor(out["refs"])
        from unittest.mock import patch
        actual = self.f.call
        calls = 0

        def changed(request):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.f.anchor(out["refs"])
            return actual(request)

        with patch.object(self.f, "call", side_effect=changed):
            with self.assertRaisesRegex(RecoveryError, "config_state_changed"):
                self.f.load()
        old = out["configCommit"]
        with tempfile.TemporaryDirectory() as d:
            index = Path(d) / "index"
            cfg.git(self.repo, "read-tree", old, index=index)
            # Bare Git needs the index-info form; --force-remove uses a worktree.
            zero = "0" * len(old)
            cfg.git(self.repo, "update-index", "--index-info",
                    data=("0 " + zero + "\t" + cfg.BLOB + "\n").encode(), index=index)
            tree = cfg.git(self.repo, "write-tree", index=index).decode().strip()
            new = cfg.git(self.repo, "commit-tree", tree, "-p", old,
                          "-m", "deleted config").decode().strip()
        git(self.repo, "update-ref", cfg.TENANT, new, old)
        self.f.anchor(refs(self.repo))
        with self.assertRaisesRegex(RecoveryError, "config_deleted"):
            self.f.load()
        with self.assertRaisesRegex(RecoveryError, "config_deleted"):
            self.f.stage(0, self.passwords)


if __name__ == "__main__":
    unittest.main()
