#!/usr/bin/env python3
"""Exercise the actual mail writer with real local A/B Git repositories."""
import importlib.util, os, pathlib, subprocess, tempfile, unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "server/sync/mail-files.py"

class GitMailWriterTests(unittest.TestCase):
    def test_native_template_free_git_runtime_metadata(self):
        # The real native bootstrap deliberately supplies no Git templates.
        # Run the same worker script that previously failed before serving.
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            repo=root/"git"
            work=root/"files"
            work.mkdir()
            subprocess.run(["git","init","--bare","--template=","--initial-branch=main",str(repo)],check=True,
                           stdout=subprocess.DEVNULL)
            self.assertFalse((repo/"info").exists())
            env={**os.environ,"GIT_DIR":str(repo),"GIT_WORK_TREE":str(work)}
            shell=["sh",str(SCRIPT.with_name("git-runtime-config.sh"))]
            subprocess.run(shell,env=env,check=True)
            exclude=repo/"info/exclude"
            self.assertEqual(exclude.read_text().splitlines(),[".stfolder",".stversions/",".stignore",".syncthing.*"])
            subprocess.run(shell,env=env,check=True)
            self.assertEqual(list(work.iterdir()),[])
            self.assertEqual(subprocess.check_output(["git","for-each-ref"],env=env),b"")
            sentinel=root/"sentinel"
            sentinel.write_text("unchanged")
            exclude.unlink()
            exclude.symlink_to(sentinel)
            self.assertNotEqual(subprocess.run(shell,env=env).returncode,0)
            self.assertEqual(sentinel.read_text(),"unchanged")
            self.assertTrue(exclude.is_symlink())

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
            # A failed remote push after the local commit must not ACK.
            from unittest.mock import patch
            real_git = writer.git
            def reject_mail_push(*args, **kwargs):
                if args[:2] == ("push", "origin") and args[-1].endswith(":refs/heads/gtm-mail"):
                    raise subprocess.CalledProcessError(1, ["git", "push"])
                return real_git(*args, **kwargs)
            with patch.object(writer, "git", side_effect=reject_mail_push):
                with self.assertRaises(subprocess.CalledProcessError):
                    writer.store(digest, payload)
            first = git("rev-parse", "gtm-mail")
            # With B unavailable, new messages cannot accumulate in A.
            git("remote", "set-url", "origin", str(root / "missing.git"))
            with self.assertRaises(subprocess.CalledProcessError):
                writer.store("c"*64, b"unreplicated")
            self.assertEqual(first, git("rev-parse", "gtm-mail"))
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
            # Technical queue limits are separate from user plan quota;
            # retry of already committed data still succeeds at the limit.
            with patch.object(writer, "MAX_PENDING", 1):
                self.assertEqual(writer.store(digest, b"retry"), payload)
                with self.assertRaises(writer.QuotaExceeded):
                    writer.store("d"*64, b"new")
            with patch.object(writer, "MAX_QUEUE_BYTES", len(payload)):
                with self.assertRaises(writer.QuotaExceeded):
                    writer.store("e"*64, b"new")
            self.assertEqual(first, git("rev-parse", "gtm-mail"))
            # User working tree at its plan limit must not itself block SMTP
            # (the independent queue/disk limits still apply).
            with patch.object(writer, "quota", return_value=1):
                self.assertEqual(writer.store("f"*64, b"another"), b"another")
            current = git("rev-parse", "gtm-mail")
            self.assertEqual(current, subprocess.check_output(["git", "--git-dir", str(remote),
                "rev-parse", "gtm-mail"]).strip())
            # B-only/divergent refs must be preserved, not repaired by mail ingest.
            subprocess.run(["git", "--git-dir", str(remote), "update-ref",
                "refs/heads/gtm-mail", main.decode()], check=True)
            # main is not an ancestor of the separate mail history.
            with self.assertRaises(ValueError):
                writer.store("9"*64, b"new")
            self.assertEqual(current, git("rev-parse", "gtm-mail"))
            self.assertEqual(main, subprocess.check_output(["git", "--git-dir", str(remote),
                "rev-parse", "gtm-mail"]).strip())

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


    def test_precreated_vault_and_runtime_directory(self):
        import base64, json
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            base=pathlib.Path(d)
            root=base/"sync-data"
            root.mkdir()
            work=root/"files"
            work.mkdir()
            runtime=root/".gtmd-runtime"
            runtime.mkdir(mode=0o700)
            remote=base/"history.git"
            subprocess.run(["git","init","-q","--bare",str(remote)],check=True)
            env=dict(os.environ,GIT_DIR=str(root/"git"),GIT_WORK_TREE=str(work))
            def git(*args):
                return subprocess.check_output(["git",*args],env=env).strip()
            def head(ref):
                return subprocess.check_output(["git","--git-dir",str(remote),"rev-parse",ref]).strip()
            git("init","-q","-b","main")
            git("config","user.name","test")
            git("config","user.email","test@example.invalid")
            git("commit","--allow-empty","-qm","bootstrap")
            original=git("rev-parse","main")
            for ref in ("gtm-vault","gtm-mail"):
                git("update-ref","refs/heads/"+ref,original.decode())
            git("remote","add","origin",str(remote))
            git("push","origin","main","gtm-vault","gtm-mail")
            raw=b"GTMV\x01"+os.urandom(136)
            body=json.dumps({"ciphertext":base64.b64encode(raw).decode()}).encode()
            other=json.dumps({"ciphertext":base64.b64encode(raw[:-1]+bytes([raw[-1]^1])).decode()}).encode()
            with patch.dict(os.environ,{"GTM_MAIL_DATA_ROOT":str(root),
                                        "GTM_RUNTIME_DATA_ROOT":str(runtime),
                                        "GTM_SYNCTHING_API_KEY":"test-only"}):
                # The worker may write only into its own directories;
                # no runtime cache or temporary index in the data root.
                root.chmod(0o500)
                try:
                    spec=importlib.util.spec_from_file_location("precreated_vault_writer",SCRIPT)
                    writer=importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(writer)
                    self.assertEqual(writer.QUOTA,runtime/"storage-quota-bytes")
                    with self.assertRaises(writer.VaultMissing):writer.read_vault()
                    # An interrupted dual upload preserves the exact first
                    # candidate and original remote root; no silent reset.
                    real_git=writer.git
                    def lose_push(*args,**kwargs):
                        if args[:2]==("push","origin"):
                            raise subprocess.CalledProcessError(1,["git","push"])
                        return real_git(*args,**kwargs)
                    with patch.object(writer,"git",side_effect=lose_push):
                        with self.assertRaises(subprocess.CalledProcessError):writer.store_vault(body)
                    candidate=git("rev-parse","gtm-vault")
                    self.assertNotEqual(candidate,original)
                    self.assertEqual(head("gtm-vault"),original)
                    self.assertFalse(json.loads(writer.read_vault())["replicated"])
                    with self.assertRaises(writer.VaultConflict):writer.store_vault(other)
                    self.assertTrue(json.loads(writer.store_vault(body))["replicated"])
                    self.assertEqual(head("gtm-vault"),candidate)
                    self.assertEqual(writer.read_vault(),writer.store_vault(body))
                    self.assertEqual(git("show","gtm-vault:vault.enc"),raw)
                    self.assertEqual(git("rev-parse","main"),original)
                    self.assertEqual(head("main"),original)
                    self.assertEqual(list(work.iterdir()),[])
                    self.assertEqual(list(runtime.iterdir()),[])
                    # An empty branch which no longer matches the original
                    # main is not a new account. No replacement vault.
                    git("update-ref","refs/heads/gtm-vault",original.decode())
                    subprocess.run(["git","--git-dir",str(remote),"update-ref",
                                    "refs/heads/gtm-vault",original.decode()],check=True)
                    git("commit","--allow-empty","-qm","advance main")
                    git("push","origin","main")
                    with self.assertRaises((ValueError,subprocess.CalledProcessError,writer.VaultConflict)):
                        writer.store_vault(other)
                    self.assertEqual(git("rev-parse","gtm-vault"),original)
                    self.assertEqual(head("gtm-vault"),original)
                finally:
                    root.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
