"""Real Gitea image, isolated loopback, synthetic Git and credentials."""
from pathlib import Path
import secrets
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
from git_integrity import git, refs
from history_metadata_rebuild import prepare, prepare_from_config, REPO
from recovery_crypto import RecoveryError
from tenant_config_fixture import Fixture
from history_startup import verify_database


class Tests(unittest.TestCase):
    def test_recreate_metadata_from_full_git_and_reject_reuse(self):
        with tempfile.TemporaryDirectory(prefix="gtmd-history-metadata-") as d:
            root=Path(d)
            work=root/"work"
            source=root/"source.git"
            git(None,"init","-b","main",str(work))
            (work/"ciphertext").write_bytes(b"synthetic opaque data")
            git(work/".git","--work-tree",str(work),"add","ciphertext")
            git(work/".git","-c","user.name=CI","-c","user.email=ci@example.invalid",
                "--work-tree",str(work),"commit","-m","encrypted fixture")
            git(None,"clone","--bare",str(work),str(source))
            head=refs(source)["refs/heads/main"]
            for name in ("gtm-tenant","gtm-vault","gtm-mail"):
                git(source,"update-ref","refs/heads/"+name,head)
            git(source,"update-ref","refs/gtmd/protected/retention-"+"a"*32,head)
            git(source,"update-ref","refs/tags/test",head)
            passwords={u:"Aa1!"+secrets.token_hex(24) for u in ("archive","sync","reader")}
            fixture=Fixture(root,source)
            candidate=fixture.stage(0,passwords)
            replica=root/"replica-b.git"
            fixture.replicate(replica)
            fixture.anchor(candidate["refs"])
            manifest=refs(replica)
            self.assertEqual(manifest,candidate["refs"])
            recovered=fixture.load(replica,fixture.age[1])["technical"]["historyPasswords"]
            self.assertEqual(recovered,passwords)
            source=replica
            passwords=recovered
            dest=root/"stage"
            try:
                result=prepare_from_config(source,dest,fixture,fixture.witness_pub,
                                           fixture.tenant,fixture.config_pub,fixture.age[1])
            except Exception:
                # Synthetic-only diagnostics; never print production logs
                # or generated credentials.
                log=dest/"history-rebuild.log"
                if log.exists():
                    content=log.read_text(errors="replace")
                    import re
                    for line in content.splitlines()[-20:]:
                        line=re.sub(r"[A-Za-z0-9_+/=-]{24,}","[redacted]",line)
                        print(line,file=sys.stderr)
                raise
            self.assertFalse(result["activationAllowed"])
            self.assertEqual(result["configVersion"],1)
            self.assertEqual(result["generation"],2)
            self.assertEqual(refs(dest/REPO),manifest)
            self.assertEqual(refs(source),manifest)
            self.assertTrue((dest/"data/gitea.db").is_file())
            verify_database(dest)
            self.assertFalse((dest/"data/gitea.db-wal").exists())
            self.assertFalse((dest/"data/gitea.db-shm").exists())
            self.assertTrue((dest/".gitconfig").is_file())
            self.assertEqual((dest/".gitconfig").stat().st_mode & 0o077,0)
            with self.assertRaisesRegex(RecoveryError,"history_rebuild_requires_new_isolated_destination"):
                prepare(source,dest,manifest,passwords)
            with self.assertRaisesRegex(RecoveryError,"history_rebuild_manifest_mismatch"):
                prepare(source,root/"wrong",{**manifest,"refs/heads/main":"0"*40},passwords)
            self.assertFalse((root/"wrong").exists())


if __name__=="__main__":
    unittest.main()
