"""Fault injection for the external digest watermark; no network required."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
from recovery_crypto import RecoveryError
from witness_watermark import WatermarkedStore, fingerprint

TENANT="gtm-"+"a"*32


class Store:
    def __init__(self):
        self.raw,self.rev=None,0
        self.failure=None
    def read(self,tenant):
        return self.raw,self.rev
    def cas(self,tenant,revision,raw):
        if revision!=self.rev:
            return False
        if self.failure=="before":
            raise RecoveryError("transport_unknown")
        if self.failure=="conflict":
            return False
        self.raw,self.rev=raw,self.rev+1
        if self.failure=="after":
            raise RecoveryError("transport_unknown")
        return True


class Tests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.backend=Store()
        self.store=WatermarkedStore(self.backend,self.root)
    def init(self):
        self.assertEqual(self.store.read(TENANT),(None,0))
        self.assertTrue(self.store.cas(TENANT,0,b"initial"))
    def test_rollback_including_new_etcd_revision(self):
        self.init()
        old,revision=self.store.read(TENANT)
        self.assertTrue(self.store.cas(TENANT,revision,b"frozen"))
        self.backend.raw,self.backend.rev=old,100
        with self.assertRaisesRegex(RecoveryError,"witness_state_rollback"):
            self.store.read(TENANT)
        with self.assertRaises(RecoveryError):
            self.store.cas(TENANT,100,b"reopen")
    def test_lost_response_after_commit_completes_exact_successor(self):
        self.init()
        self.backend.failure="after"
        with self.assertRaises(RecoveryError):
            self.store.cas(TENANT,1,b"frozen")
        self.backend.failure=None
        reopened=WatermarkedStore(self.backend,self.root)
        self.assertEqual(reopened.read(TENANT),(b"frozen",2))
        journal=reopened.load(self.root/(TENANT+".json"),TENANT)
        self.assertEqual(journal["committed"],fingerprint(b"frozen"))
        self.assertIsNone(journal["pending"])
    def test_lost_response_before_commit_never_accepts_predecessor(self):
        self.init()
        self.backend.failure="before"
        with self.assertRaises(RecoveryError):
            self.store.cas(TENANT,1,b"frozen")
        self.backend.failure=None
        for _ in range(2):
            with self.assertRaisesRegex(RecoveryError,"transition_uncertain"):
                WatermarkedStore(self.backend,self.root).read(TENANT)
        self.assertEqual(self.backend.raw,b"initial")
    def test_conflict_after_preparation_stays_blocked(self):
        self.init()
        self.backend.failure="conflict"
        with self.assertRaisesRegex(RecoveryError,"cas_outcome_blocked"):
            self.store.cas(TENANT,1,b"next")
        with self.assertRaises(RecoveryError):
            self.store.read(TENANT)
    def test_missing_watermark_or_state_fails_closed(self):
        self.init()
        journal=self.root/(TENANT+".json")
        journal.unlink()
        with self.assertRaisesRegex(RecoveryError,"watermark_missing"):
            self.store.read(TENANT)
        self.backend.raw,self.backend.rev=None,0
        self.init()
        self.backend.raw,self.backend.rev=None,0
        with self.assertRaisesRegex(RecoveryError,"witness_state_rollback"):
            self.store.read(TENANT)
    def test_concurrent_same_revision_only_one_succeeds(self):
        self.init()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda n:WatermarkedStore(self.backend,self.root).cas(
                TENANT,1,("next"+str(n)).encode()),range(4)))
        self.assertEqual(sum(results),1)
        self.assertEqual(self.store.read(TENANT)[1],2)
    def test_insecure_or_symlink_record_rejected(self):
        self.init()
        journal=self.root/(TENANT+".json")
        journal.chmod(0o644)
        with self.assertRaisesRegex(RecoveryError,"insecure_watermark_record"):
            self.store.read(TENANT)
        journal.chmod(0o600)
        journal.rename(self.root/"other")
        journal.symlink_to(self.root/"other")
        with self.assertRaises(OSError):
            self.store.read(TENANT)


if __name__=="__main__":
    unittest.main()
