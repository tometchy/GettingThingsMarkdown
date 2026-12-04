#!/usr/bin/env python3
"""Exercise the actual mail writer with real local A/B Git repositories."""
import importlib.util, os, pathlib, subprocess, tempfile, unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "server/sync/mail-files.py"

class GitMailWriterTests(unittest.TestCase):
    def test_store_retries_without_touching_notes(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            work = root / "files"
            work.mkdir()
            remote = root / "history.git"
            subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
            env = dict(os.environ, GIT_DIR=str(root / "git"), GIT_WORK_TREE=str(work))
            def git(*args):
                return subprocess.check_output(["git", *args], env=env).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "test")
            git("config", "user.email", "test@example.invalid")
            (work / "opaque").write_bytes(b"original notes")
            git("add", "opaque")
            git("commit", "-qm", "notes")
            git("remote", "add", "origin", str(remote))
            main = git("rev-parse", "main")
            os.environ["GTM_MAIL_DATA_ROOT"] = d
            os.environ["GTM_SYNCTHING_API_KEY"] = "test-only"
            spec = importlib.util.spec_from_file_location("mail_writer", SCRIPT)
            writer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(writer)
            digest = "a" * 64
            payload = b'{"ciphertext":"opaque-original"}'
            # A failed remote push must raise instead of confirming success.
            git("remote", "set-url", "origin", str(root / "missing.git"))
            with self.assertRaises(subprocess.CalledProcessError):
                writer.store(digest, payload)
            first = git("rev-parse", "gtm-mail")
            git("remote", "set-url", "origin", str(remote))
            self.assertEqual(writer.store(digest, b"different retry"), payload)
            self.assertEqual(first, git("rev-parse", "gtm-mail"))
            second = subprocess.check_output(["git", "--git-dir", str(remote),
                "rev-parse", "gtm-mail"]).strip()
            self.assertEqual(first, second)
            self.assertEqual(git("rev-parse", "main"), main)
            self.assertEqual(list(work.iterdir()), [work / "opaque"])
            self.assertEqual((work / "opaque").read_bytes(), b"original notes")
            self.assertEqual(git("status", "--porcelain"), b"")
            # An already accepted message can retry even above rate/quota.
            from unittest.mock import patch
            original_git = writer.git
            def full_rate(*args, **kwargs):
                if args[0] == "rev-list":
                    return subprocess.CompletedProcess(args, 0, b"x\n" * 100, b"")
                return original_git(*args, **kwargs)
            with patch.object(writer, "git", side_effect=full_rate):
                self.assertEqual(writer.store(digest, b"retry again"), payload)
                with self.assertRaises(writer.RateExceeded):
                    writer.store("b"*64, b"new message")
            self.assertEqual(first, git("rev-parse", "gtm-mail"))

    def test_create_once_vault_and_partial_replication(self):
        import base64, json
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            work = root / "files"
            work.mkdir()
            remote = root / "history.git"
            subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
            env = dict(os.environ, GIT_DIR=str(root / "git"), GIT_WORK_TREE=str(work))
            def git(*args):
                return subprocess.check_output(["git", *args], env=env).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "test")
            git("config", "user.email", "test@example.invalid")
            git("commit", "--allow-empty", "-qm", "bootstrap")
            git("remote", "add", "origin", str(remote))
            git("push", "origin", "main")
            main = git("rev-parse", "main")
            os.environ["GTM_MAIL_DATA_ROOT"] = d
            os.environ["GTM_SYNCTHING_API_KEY"] = "test-only"
            spec = importlib.util.spec_from_file_location("vault_writer", SCRIPT)
            writer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(writer)
            raw = b"GTMV\x01" + os.urandom(136)
            body = json.dumps({"ciphertext": base64.b64encode(raw).decode()}).encode()
            other = json.dumps({"ciphertext": base64.b64encode(raw[:-1] + bytes([raw[-1] ^ 1])).decode()}).encode()
            with self.assertRaises(writer.VaultMissing): writer.read_vault()
            from unittest.mock import patch
            real_git = writer.git
            def reject_push(*args, **kwargs):
                if args[:2] == ("push", "origin"):
                    raise subprocess.CalledProcessError(1, ["git", "push"])
                return real_git(*args, **kwargs)
            with patch.object(writer, "git", side_effect=reject_push):
                with self.assertRaises(subprocess.CalledProcessError): writer.store_vault(body)
            first = git("rev-parse", "gtm-vault")
            self.assertFalse(json.loads(writer.read_vault())["replicated"])
            with self.assertRaises(writer.VaultConflict): writer.store_vault(other)
            self.assertTrue(json.loads(writer.store_vault(body))["replicated"])
            self.assertEqual(writer.store_vault(body), writer.read_vault())
            self.assertEqual(first, git("rev-parse", "gtm-vault"))
            self.assertEqual(first, subprocess.check_output(["git", "--git-dir", str(remote),
                "rev-parse", "gtm-vault"]).strip())
            self.assertEqual(subprocess.check_output(["git", "show", "gtm-vault:vault.enc"], env=env), raw)
            self.assertEqual(git("rev-parse", "main"), main)
            self.assertEqual(list(work.iterdir()), [])
            with self.assertRaises(writer.VaultConflict): writer.store_vault(other)
            # Remote-only state is a blocker, not permission to bootstrap.
            git("update-ref", "-d", "refs/heads/gtm-vault")
            with self.assertRaises(ValueError): writer.read_vault()
            with self.assertRaises(ValueError): writer.store_vault(body)


if __name__ == "__main__":
    unittest.main()
