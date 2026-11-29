"""Real independent Git replicas, signed witness and logical retention roots."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"server/integrity"),str(ROOT/"server/sync")]
from recovery_crypto import RecoveryError, sign
from recovery_witness import Witness, config
from writer_fence import enroll, freeze
from retention_protection import reserve, install, status, PREFIX, MIN_SECONDS, open_intent, cancel_intent, extend_incident, intent_status
from replica_evidence import attest
from git_integrity import refs, stage_rebuild, IntegrityError
from logical_history import measure

TENANT="gtm-"+"a"*32
HOLD="b"*32


class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.now=1000000
        self.keys={}
        self.public={}
        for role in ("witness","sync","history"):
            key,pub=self.root/(role+".key"),self.root/(role+".pub")
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True)
            self.keys[role],self.public[role]=key,pub
        path=self.root/"config"
        path.write_text(json.dumps({"tenants":{TENANT:{role:{"cloud":role,"publicKey":str(self.public[role]),
             "sourceUrl":"https://"+role+".example.invalid/repo.git"} for role in ("sync","history")}}}))
        self.w=Witness(self.root/"state",config(path,self.keys["witness"]),self.keys["witness"],lambda:self.now)
        self.w.initialize(TENANT)
        self.work=self.root/"work"
        self.work.mkdir()
        self.git("init","-qb","main")
        self.git("config","user.name","CI")
        self.git("config","user.email","ci@example.invalid")
        (self.work/"opaque").write_bytes(b"encrypted original")
        self.git("add","opaque")
        self.git("commit","-qm","original")
        self.original=self.git("rev-parse","HEAD")
        self.blob=self.git("rev-parse","HEAD:opaque")
        for b in ("gtm-tenant","gtm-mail","gtm-vault"):
            self.git("branch",b)
        self.sync=self.work/".git"
        self.history=self.root/"history.git"
        subprocess.run(["git","clone","--mirror","--no-local",str(self.sync),str(self.history)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.anchor()
        enroll(self.w,TENANT,{role:{"podUid":role+"-pod","nodeUid":role+"-node","pvcUids":[role+"-pvc"]}
                               for role in ("sync","history")})

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.work),*args],stderr=subprocess.DEVNULL).decode().strip()

    def history_git(self,*args):
        return subprocess.check_output(["git","--git-dir",str(self.history),*args],stderr=subprocess.DEVNULL).decode().strip()

    def anchor(self):
        ch=self.w.challenge(TENANT,"anchor")
        a=attest(self.sync,ch,self.public["witness"],self.keys["sync"],TENANT,"sync","sync",lambda:self.now,60)
        b=attest(self.history,ch,self.public["witness"],self.keys["history"],TENANT,"history","history",lambda:self.now,60)
        return self.w.anchor(TENANT,a,b)

    def ticket(self):
        return reserve(self.w,TENANT,HOLD,self.w.status(TENANT)["generation"])["ticket"]

    def apply(self,repo,ticket):
        return install(repo,ticket,self.public["witness"],TENANT,apply=True,now=self.now)

    def test_dual_confirmation_clock_and_gc_root(self):
        t=self.ticket()
        original_refs=refs(self.sync)
        initial_bytes=measure(self.sync)["logicalHistoryBytes"]
        self.assertFalse(install(self.sync,t,self.public["witness"],TENANT,now=self.now)["alreadyPresent"])
        self.assertEqual(refs(self.sync),original_refs)
        self.apply(self.sync,t)
        self.assertTrue(self.apply(self.sync,t)["alreadyPresent"])
        self.assertIsNone(self.w.status(TENANT)["retentionHolds"][HOLD]["notBeforeUnix"])
        self.assertEqual(measure(self.sync)["logicalHistoryBytes"],initial_bytes)
        # Two distinct object stores, no shared hardlinks; second hold install
        # and full dual attestation start the seven-day clock.
        self.apply(self.history,t)
        self.now+=30
        self.anchor()
        h=self.w.status(TENANT)["retentionHolds"][HOLD]
        self.assertEqual(h["protectedSinceUnix"],self.now)
        self.assertEqual(h["notBeforeUnix"],self.now+MIN_SECONDS)
        self.assertFalse(status(h)["purgeAllowed"])
        self.assertFalse(status(h)["independentRetentionVerified"])
        staged=self.root/"recovered.git"
        stage_rebuild(str(self.history),staged,self.w.status(TENANT)["refs"],timeout=60)
        self.assertEqual(refs(staged)[PREFIX+HOLD],self.original)
        self.assertEqual(measure(staged)["logicalHistoryBytes"],initial_bytes)
        self.now+=MIN_SECONDS+1
        self.assertFalse(reserve(self.w,TENANT,HOLD,2)["purgeAllowed"])
        self.assertEqual(self.w.status(TENANT)["retentionHolds"][HOLD],h)
        # Simulated destructive rewrite ONLY in disposable test repositories.
        # All normal heads are moved to a new unrelated commit. The protected
        # ref alone roots the old data through real reflog expiry and GC.
        empty=self.git("hash-object","-t","tree","-w","/dev/null")
        fresh=self.git("commit-tree",empty,"-m","unrelated")
        for name in ("main","gtm-tenant","gtm-mail","gtm-vault"):
            self.git("update-ref","refs/heads/"+name,fresh)
        self.git("reflog","expire","--expire=now","--all")
        self.git("gc","--prune=now")
        self.assertEqual(self.git("cat-file","blob",self.blob),"encrypted original")
        self.assertEqual(measure(self.sync)["logicalHistoryBytes"],initial_bytes)

    def test_partial_hold_cannot_confirm(self):
        t=self.ticket()
        self.apply(self.sync,t)
        with self.assertRaisesRegex(RecoveryError,"replicas_disagree"):
            self.anchor()
        self.assertIsNone(self.w.status(TENANT)["retentionHolds"][HOLD]["notBeforeUnix"])

    def test_wrong_tenant_signature_expiry_and_existing_ref(self):
        t=self.ticket()
        for kwargs in ({"tenant":"gtm-"+"c"*32,"now":self.now},
                       {"tenant":TENANT,"now":self.now+900}):
            with self.assertRaises(RecoveryError):
                install(self.sync,t,self.public["witness"],apply=True,**kwargs)
        with self.assertRaises(RecoveryError):
            install(self.sync,t,self.public["history"],TENANT,apply=True,now=self.now)
        (self.work/"opaque").write_bytes(b"new")
        self.git("commit","-qam","new")
        new=self.git("rev-parse","HEAD")
        self.git("update-ref",PREFIX+HOLD,new)
        with self.assertRaisesRegex(RecoveryError,"retention_ref_conflict"):
            self.apply(self.sync,t)
        self.assertEqual(refs(self.sync)[PREFIX+HOLD],new)
        self.git("update-ref","-d",PREFIX+HOLD)
        self.git("symbolic-ref",PREFIX+HOLD,"refs/heads/main")
        with self.assertRaisesRegex(RecoveryError,"symbolic_retention_ref"):
            self.apply(self.sync,t)

    def test_unreserved_ref_rejected_and_confirmed_ref_cannot_disappear(self):
        for fn in (self.git,self.history_git):
            fn("update-ref",PREFIX+HOLD,self.original)
        with self.assertRaisesRegex(RecoveryError,"unreserved_or_substituted"):
            self.anchor()

    def test_confirmed_ref_deletion_refused_even_after_deadline(self):
        t=self.ticket()
        self.apply(self.sync,t)
        self.apply(self.history,t)
        self.anchor()
        self.now+=MIN_SECONDS+1
        for fn in (self.git,self.history_git):
            fn("update-ref","-d",PREFIX+HOLD)
        with self.assertRaises(RecoveryError):
            self.anchor()
        self.assertFalse(status(self.w.status(TENANT)["retentionHolds"][HOLD])["purgeAllowed"])

    def test_authenticated_intent_lifecycle_and_incident_hold(self):
        digest="a"*64
        t=open_intent(self.w,TENANT,HOLD,digest)["ticket"]
        self.assertEqual(open_intent(self.w,TENANT,HOLD,digest)["ticket"],t)
        with self.assertRaises(RecoveryError):
            open_intent(self.w,TENANT,HOLD,"b"*64)
        self.apply(self.sync,t)
        self.apply(self.history,t)
        self.now+=30
        self.anchor()
        deadline=self.now+30*86400
        self.assertEqual(extend_incident(self.w,TENANT,deadline)["holdUntilUnix"],deadline)
        self.assertEqual(extend_incident(self.w,TENANT,self.now+86400)["holdUntilUnix"],deadline)
        s=self.w.status(TENANT)
        self.assertEqual(intent_status(s,s["retentionHolds"][HOLD])["effectiveNotBeforeUnix"],deadline)
        cancel_intent(self.w,TENANT,HOLD,digest)
        cancel_intent(self.w,TENANT,HOLD,digest)
        with self.assertRaises(RecoveryError):
            open_intent(self.w,TENANT,HOLD,digest)
        self.assertEqual(refs(self.sync)[PREFIX+HOLD],self.original)
        self.assertFalse(intent_status(self.w.status(TENANT),self.w.status(TENANT)["retentionHolds"][HOLD])["purgeAllowed"])
        # A fresh attempt must have a distinct hold id and full protection.
        self.assertFalse(open_intent(self.w,TENANT,"d"*32,digest)["retentionConfirmed"])

    def test_cancel_before_open_prevents_delayed_retry(self):
        digest="a"*64
        self.assertEqual(cancel_intent(self.w,TENANT,HOLD,digest)["state"],"canceled")
        with self.assertRaises(RecoveryError):
            open_intent(self.w,TENANT,HOLD,digest)
        with self.assertRaises(RecoveryError):
            cancel_intent(self.w,TENANT,HOLD,"b"*64)
        self.assertNotIn(PREFIX+HOLD,refs(self.sync))
        self.assertEqual(self.w.status(TENANT)["retentionCanceledIntents"][HOLD],digest)

    def test_reservation_blocked_on_stale_generation_or_freeze(self):
        with self.assertRaisesRegex(RecoveryError,"current_open_anchor"):
            reserve(self.w,TENANT,HOLD,2)
        freeze(self.w,TENANT,"incident")
        with self.assertRaisesRegex(RecoveryError,"current_open_anchor"):
            self.ticket()


if __name__=="__main__":
    unittest.main()
