"""Real Git histories and signed fixture witness; diagnosis never changes refs."""
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/integrity"))
from anchored_git import git, MAIN
from git_integrity import git as read_git, refs, stage_rebuild, IntegrityError
from recovery_crypto import digest, sign, RecoveryError
from diagnose_replicas import diagnose, stage_candidate


class Tests(unittest.TestCase):
    def test_git_failure_traceback_omits_private_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            private=Path(directory)/"private-fixture-repo"
            try:
                read_git(private,"fsck","--full","--strict")
            except IntegrityError as exc:
                self.assertEqual(str(exc),"git_fsck_failed")
                self.assertNotIn(str(private),traceback.format_exc())
                self.assertTrue(exc.__suppress_context__)
            else:
                self.fail("missing repository unexpectedly passed")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.root = root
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
                      "anchorDigest": digest(body), "trustDigest": "f" * 64, "retentionDigest": "d" * 64,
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

    def test_incomplete_status_fails_closed(self):
        self.state.pop("retentionDigest")
        with self.assertRaisesRegex(RecoveryError, "recovery_status_missing_retention_digest"):
            self.inspect()
        self.state["retentionDigest"] = "d" * 64
        self.state.pop("refs")
        with self.assertRaisesRegex(RecoveryError, "recovery_status_missing_manifest"):
            self.inspect()

    def test_same_repository_and_unfrozen_rejected(self):
        with self.assertRaisesRegex(RecoveryError, "replicas_same_path"):
            diagnose(self.a, self.a, self, self.public, self.tenant)
        self.state["writerFence"]["phase"] = "open"
        with self.assertRaisesRegex(RecoveryError, "migration_requires_frozen_anchor"):
            self.inspect()


    def stage(self, digest, dest=None, worktree=None):
        return stage_candidate(self.a, self.b, self, self.public, self.tenant,
                               dest or self.root / "stage.git", digest, worktree=worktree)

    def files(self):
        files = self.root / "files"
        files.mkdir()
        (files / ".stfolder").mkdir()
        (files / ".stfolder" / "marker").write_bytes(b"native technical marker")
        return files

    def test_preserve_uncommitted_raw_bytes_and_deletions(self):
        files = self.files()
        old_blob = git(self.a, "hash-object", "-w", "--stdin", data=b"old ciphertext").decode().strip()
        old_tree = git(self.a, "mktree", data=(
            "100644 blob " + old_blob + "\tmodified\n100644 blob " + old_blob + "\tdeleted\n").encode()).decode().strip()
        head = git(self.a, "commit-tree", old_tree, "-p", self.base, "-m", "committed").decode().strip()
        git(self.a, "update-ref", MAIN, head, self.base)
        (files / "modified").write_bytes(b"new\r\nciphertext")
        (files / "added").write_bytes(b"new file")
        (files / "tab\tnewline\n").write_bytes(b"opaque")
        before = (refs(self.a), refs(self.b))
        plan = self.inspect()
        result = self.stage(plan["syncPreservationDigest"], worktree=files)
        dest = self.root / "stage.git"
        self.assertTrue(result["mainChanged"])
        self.assertFalse(result["nativeIndexVerified"])
        self.assertEqual(result["filesVerified"], 3)
        new = refs(dest)[MAIN]
        self.assertEqual(git(dest, "rev-parse", new + "^").decode().strip(), head)
        self.assertEqual(git(dest, "cat-file", "blob", new + ":modified"), b"new\r\nciphertext")
        self.assertEqual(git(dest, "cat-file", "blob", head + ":deleted"), b"old ciphertext")
        self.assertEqual(git(dest, "ls-tree", "--name-only", new).decode().splitlines(),
                         ["added", "modified", '"tab\\tnewline\\n"'])
        self.assertEqual((refs(self.a), refs(self.b)), before)
        self.assertEqual((files / ".stfolder" / "marker").read_bytes(), b"native technical marker")
        self.assertEqual((files / "modified").read_bytes(), b"new\r\nciphertext")

    def test_preserve_blocks_unsafe_files_and_history_only_ahead(self):
        files = self.files()
        (files / ".stignore").write_bytes(b"unexpected")
        plan = self.inspect()
        with self.assertRaisesRegex(IntegrityError, "unexpected_sync_technical_path"):
            self.stage(plan["syncPreservationDigest"], worktree=files)
        (files / ".stignore").unlink()
        (files / "link").symlink_to("/dev/null")
        with self.assertRaisesRegex(IntegrityError, "non_regular_worktree_file"):
            self.stage(plan["syncPreservationDigest"], self.root / "stage2.git", files)
        (files / "link").unlink()
        self.advance(self.b, "history ahead")
        self.assertNotIn("syncPreservationDigest", self.inspect())
        with self.assertRaisesRegex(RecoveryError, "sync_preservation_requires_safe_history"):
            self.stage(plan["syncPreservationDigest"], self.root / "stage3.git", files)

    def test_preserve_unchanged_tree_and_post_capture_mutation(self):
        files = self.files()
        plan = self.inspect()
        result = self.stage(plan["syncPreservationDigest"], worktree=files)
        self.assertFalse(result["mainChanged"])
        self.assertEqual(refs(self.root / "stage.git")[MAIN], self.base)
        (files / "new").write_bytes(b"original")
        from unittest.mock import patch
        from worktree_integrity import verify
        def change(*args, **kwargs):
            (files / "new").write_bytes(b"changed")
            return verify(*args, **kwargs)
        with patch("diagnose_replicas.verify_worktree", side_effect=change):
            with self.assertRaisesRegex(IntegrityError, "worktree_blob_mismatch"):
                self.stage(plan["syncPreservationDigest"], self.root / "stage2.git", files)
        self.assertEqual(refs(self.a)[MAIN], self.base)
        self.assertEqual(refs(self.b)[MAIN], self.base)

    def test_stage_new_copy_preserves_both_originals_and_protected_refs(self):
        new = self.advance(self.a, "unreplicated")
        # Include another branch and actual ciphertext blob, not only an
        # empty commit, and keep the protected root unchanged.
        oid = git(self.a, "hash-object", "-w", "--stdin", data=b"opaque ciphertext").decode().strip()
        tree = git(self.a, "mktree", data=("100644 blob " + oid + "\tfile\n").encode()).decode().strip()
        commit = git(self.a, "commit-tree", tree, "-p", new, "-m", "data").decode().strip()
        git(self.a, "update-ref", MAIN, commit, new)
        git(self.a, "update-ref", "refs/heads/gtm-mail", new, self.base)
        before = (refs(self.a), refs(self.b))
        plan = self.inspect()
        self.assertEqual(plan["sourceRole"], "sync")
        result = self.stage(plan["candidateDigest"])
        dest = self.root / "stage.git"
        self.assertEqual(result["state"], "candidate_staged")
        self.assertEqual(refs(dest), before[0])
        self.assertEqual(refs(dest)[self.protected], self.base)
        self.assertEqual(git(dest, "cat-file", "blob", commit + ":file"), b"opaque ciphertext")
        self.assertEqual((refs(self.a), refs(self.b)), before)
        self.assertFalse(result["activationAllowed"])
        self.assertFalse(result["sourceDeletionAllowed"])
        self.assertFalse((dest / "objects/info/alternates").exists())
        with self.assertRaisesRegex(RecoveryError, "candidate_requires_new_destination"):
            self.stage(plan["candidateDigest"])
        with self.assertRaisesRegex(RecoveryError, "candidate_destination_overlaps_replica"):
            self.stage(plan["candidateDigest"], self.a / "nested.git")

    def test_stage_blocks_stale_review_and_divergence(self):
        new = self.advance(self.a, "candidate")
        plan = self.inspect()
        other = git(self.a, "commit-tree", self.tree, "-p", new, "-m", "later").decode().strip()
        git(self.a, "update-ref", MAIN, other, new)
        with self.assertRaisesRegex(RecoveryError, "candidate_review_changed"):
            self.stage(plan["candidateDigest"])
        self.assertFalse((self.root / "stage.git").exists())
        self.advance(self.b, "divergent")
        with self.assertRaisesRegex(RecoveryError, "candidate_requires_one_anchored_and_one_ahead"):
            self.stage(plan["candidateDigest"])
        self.assertFalse((self.root / "stage.git").exists())

    def test_stage_history_ahead_and_witness_change_after_copy(self):
        self.advance(self.b, "history ahead")
        plan = self.inspect()
        self.assertEqual(plan["sourceRole"], "history")
        from unittest.mock import patch
        actual = stage_rebuild

        def changed(*args):
            result = actual(*args)
            self.state["writerFence"]["epoch"] += 1
            return result

        before = (refs(self.a), refs(self.b))
        with patch("diagnose_replicas.stage_rebuild", side_effect=changed):
            with self.assertRaisesRegex(RecoveryError, "recovery_state_changed"):
                self.stage(plan["candidateDigest"])
        self.assertEqual((refs(self.a), refs(self.b)), before)
        self.assertEqual(refs(self.root / "stage.git"), before[1])
        with self.assertRaisesRegex(RecoveryError, "candidate_review_changed"):
            self.stage(plan["candidateDigest"], self.root / "retry.git")


if __name__ == "__main__":
    unittest.main()
