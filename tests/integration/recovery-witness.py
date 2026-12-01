import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/integrity"))
import recovery_crypto as crypto
import recovery_witness as w
import replica_evidence as e
import git_integrity as g
import provider_migration as migration
import provider_handoff as handoff
import frozen_anchor as final_anchor
from witness_watermark import WatermarkedStore
import writer_fence as fence
from retention_protection import extend_incident

TENANT = "gtm-" + "a"*32


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = 10000
        self.keys = {}
        self.public = {}
        for role in ("witness", "sync", "history"):
            key, pub = self.root / (role+".key"), self.root / (role+".pub")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True)
            self.keys[role], self.public[role] = key, pub
        raw = {"tenants": {TENANT: {role: {"cloud": role+"-cloud", "publicKey": str(self.public[role]),
                "sourceUrl": "https://"+role+".example.invalid/repo.git"} for role in ("sync","history")}}}
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps(raw))
        self.cfg = w.config(self.config, self.keys["witness"])
        self.state = self.root / "state"
        self.w = w.Witness(self.state, self.cfg, self.keys["witness"], lambda:self.now)
        self.w.initialize(TENANT)
        self.repo = self.root / "work"
        self.repo.mkdir()
        self.git("init","-qb","main")
        self.git("config","user.name","CI")
        self.git("config","user.email","ci@example.invalid")
        (self.repo/"file").write_bytes(b"encrypted")
        self.git("add","file")
        self.git("commit","-qm","first")
        for b in ("gtm-tenant","gtm-vault","gtm-mail"):
            self.git("branch",b)
        self.git("update-ref","refs/gtmd/protected/hold","HEAD")

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.repo),*args],stderr=subprocess.DEVNULL).decode().strip()

    def attest(self,ch,role):
        return e.attest(self.repo/".git", ch, self.public["witness"], self.keys[role],
                        TENANT,role,role+"-cloud",lambda:self.now,60)

    def anchor(self):
        ch=self.w.challenge(TENANT,"anchor")
        a,b=self.attest(ch,"sync"),self.attest(ch,"history")
        return self.w.anchor(TENANT,a,b)

    def start(self):
        self.anchor()
        ch=self.w.challenge(TENANT,"repair","sync","new-pvc")
        repair=self.w.start_repair(TENANT,self.attest(ch,"history"))
        return repair["operation"]

    def prepare_migration(self,role="history"):
        self.anchor()
        fence.enroll(self.w,TENANT,{
            "sync":{"podUid":"sync-pod","nodeUid":"sync-node","pvcUids":["sync-data","sync-live"]},
            "history":{"podUid":"history-pod","nodeUid":"history-node","pvcUids":["history-data"]}})
        key,pub=self.root/"new.key",self.root/"new.pub"
        subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True)
        subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True)
        target={"cloud":"new-provider","sourceUrl":"https://new.example.invalid/repo.git",
                "publicKeyFingerprint":crypto.fingerprint(pub),
                "pvcUids":["new-data","new-live"] if role=="sync" else ["new-data"]}
        return key,pub,target

    def candidate(self,role,key,target,plan):
        repo=self.root/"candidate.git"
        g.stage_rebuild(str(self.repo/".git"),repo,plan["payload"]["refs"],60)
        return migration.candidate(repo,plan,self.public["witness"],key,tenant=TENANT,
            role=role,target=target,clock=lambda:self.now,timeout=60)

    def test_provider_migration_real_git_preflight_no_trust_or_state_change(self):
        key,pub,target=self.prepare_migration()
        old=self.w.status(TENANT)
        p=migration.plan(self.w,TENANT,"history",target,1)
        proof=self.candidate("history",key,target,p)
        result=migration.review(self.w,TENANT,p,proof,pub)
        self.assertEqual(result["state"],"candidate_git_verified")
        self.assertFalse(result["activationAllowed"])
        self.assertFalse(result["trustChangeAllowed"])
        self.assertFalse(result["sourceDeletionAllowed"])
        self.assertEqual(self.w.status(TENANT),old)
        self.assertEqual(g.refs(self.root/"candidate.git"),old["refs"])
        self.assertEqual(g.refs(self.repo/".git"),old["refs"])
        self.assertEqual(self.w.cfg[TENANT]["history"]["cloud"],"history-cloud")

    def test_provider_migration_rejects_existing_cloud_key_volume_and_endpoint(self):
        key,pub,target=self.prepare_migration()
        cases=[{"cloud":"sync-cloud"},{"cloud":"history-cloud"},
               {"sourceUrl":"https://sync.example.invalid/another.git"},
               {"sourceUrl":"https://user:secret@new.example.invalid/repo.git"},
               {"sourceUrl":"http://new.example.invalid/repo.git"},
               {"publicKeyFingerprint":crypto.fingerprint(self.public["sync"])},
               {"publicKeyFingerprint":crypto.fingerprint(self.public["witness"])},
               {"pvcUids":["history-data"]},{"pvcUids":["new-data","new-live"]}]
        for change in cases:
            with self.subTest(change=change),self.assertRaises(crypto.RecoveryError):
                migration.plan(self.w,TENANT,"history",{**target,**change},1)
        with self.assertRaisesRegex(crypto.RecoveryError,"generation_changed"):
            migration.plan(self.w,TENANT,"history",target,2)

    def test_provider_migration_rejects_wrong_key_wrong_refs_and_expiry(self):
        key,pub,target=self.prepare_migration("sync")
        p=migration.plan(self.w,TENANT,"sync",target,1)
        repo=self.root/"candidate.git"
        g.stage_rebuild(str(self.repo/".git"),repo,p["payload"]["refs"],60)
        kwargs={"tenant":TENANT,"role":"sync","target":target,"clock":lambda:self.now,"timeout":60}
        with self.assertRaisesRegex(crypto.RecoveryError,"candidate_key_mismatch"):
            migration.candidate(repo,p,self.public["witness"],self.keys["history"],**kwargs)
        with self.assertRaisesRegex(crypto.RecoveryError,"candidate_identity_mismatch"):
            migration.candidate(repo,p,self.public["witness"],key,**{**kwargs,"target":{**target,"cloud":"wrong"}})
        g.git(repo,"update-ref","-d","refs/gtmd/protected/hold")
        with self.assertRaises(g.IntegrityError):
            migration.candidate(repo,p,self.public["witness"],key,**kwargs)
        self.now+=migration.TTL
        with self.assertRaisesRegex(crypto.RecoveryError,"expired_migration_plan"):
            migration.candidate(repo,p,self.public["witness"],key,**kwargs)

    def test_provider_migration_rejects_changed_retention_generation_and_freeze(self):
        key,pub,target=self.prepare_migration()
        p=migration.plan(self.w,TENANT,"history",target,1)
        proof=self.candidate("history",key,target,p)
        with self.assertRaisesRegex(crypto.RecoveryError,"candidate_key_mismatch"):
            migration.review(self.w,TENANT,p,proof,self.public["sync"])
        bad=crypto.sign({**proof["payload"],"activationAllowed":True},key)
        with self.assertRaisesRegex(crypto.RecoveryError,"evidence_mismatch"):
            migration.review(self.w,TENANT,p,bad,pub)
        extend_incident(self.w,TENANT,self.now+86400)
        with self.assertRaisesRegex(crypto.RecoveryError,"plan_stale"):
            migration.review(self.w,TENANT,p,proof,pub)
        p2=migration.plan(self.w,TENANT,"history",target,1)
        proof2=migration.candidate(self.root/"candidate.git",p2,self.public["witness"],key,
            tenant=TENANT,role="history",target=target,clock=lambda:self.now,timeout=60)
        self.anchor()
        with self.assertRaisesRegex(crypto.RecoveryError,"plan_stale"):
            migration.review(self.w,TENANT,p2,proof2,pub)
        fence.freeze(self.w,TENANT,"incident")
        with self.assertRaisesRegex(crypto.RecoveryError,"current_open_anchor"):
            migration.plan(self.w,TENANT,"history",target,2)

    def frozen_handoff_fixture(self,role="history"):
        key,pub,target=self.prepare_migration(role)
        # Separate local Git object stores simulate three failure domains.
        history=self.root/"old-history.git"
        g.stage_rebuild(str(self.repo/".git"),history,self.w.status(TENANT)["refs"],60)
        extend_incident(self.w,TENANT,self.now+86400)
        with self.assertRaisesRegex(crypto.RecoveryError,"frozen_anchor"):
            migration.plan(self.w,TENANT,role,target,1,frozen=True)
        freeze=crypto.verify(fence.freeze(self.w,TENANT,"migration-test"),self.public["witness"])
        self.now=freeze["notBeforeUnix"]
        for r in ("sync","history"):
            proof={"schema":1,"kind":"writer_stopped","tenant":TENANT,"role":r,
                   "challengeDigest":crypto.digest(freeze),"identity":freeze["writers"][r],
                   "epoch":freeze["epoch"],"processesStopped":True,"writeAccessRevoked":True,
                   "oldVolumesIsolated":True,"method":"trusted_host_runtime",
                   "evidenceDigest":"a"*64,"verifiedUnix":self.now}
            fence.confirm_stop(self.w,TENANT,r,crypto.sign(proof,self.keys[r]))
        plan=migration.plan(self.w,TENANT,role,target,1,frozen=True)
        challenge=handoff.scan_challenge(self.w,TENANT,plan)
        old_sync=self.attest(challenge,"sync")
        old_history=e.attest(history,challenge,self.public["witness"],self.keys["history"],
                     TENANT,"history","history-cloud",lambda:self.now,60)
        candidate=self.candidate(role,key,target,plan)
        cfg=json.loads(self.config.read_text())
        cfg["tenants"][TENANT][role]={"cloud":target["cloud"],"sourceUrl":target["sourceUrl"],"publicKey":str(pub)}
        path=self.root/"new-config.json"
        path.write_text(json.dumps(cfg))
        new_cfg=w.config(path,self.keys["witness"])
        return (plan,old_sync,old_history,candidate,new_cfg),key,target

    def test_frozen_handoff_atomic_preserves_state_and_blocks_all_writers(self):
        args,key,target=self.frozen_handoff_fixture()
        before=self.w.status(TENANT)
        self.assertEqual(handoff.commit(self.w,TENANT,*args)["state"],"trust_handoff_validated")
        self.assertEqual(self.w.status(TENANT),before)
        result=handoff.commit(self.w,TENANT,*args,apply=True)
        self.assertEqual(result["state"],"trust_handoff_committed_frozen")
        with self.assertRaisesRegex(crypto.RecoveryError,"trust_change"):
            self.w.status(TENANT)
        new=w.Witness(self.state,args[-1],self.keys["witness"],lambda:self.now)
        after=new.status(TENANT)
        self.assertEqual(after["revision"],before["revision"]+1)
        for field in ("refs","generation","anchor","anchorDigest","writerFence",
                      "retentionIncidentUntilUnix","repair","challenge"):
            self.assertEqual(after[field],before[field])
        self.assertEqual(crypto.verify(after["providerHandoff"],self.public["witness"]),result["record"])
        self.assertNotEqual(after["trustDigest"],before["trustDigest"])
        self.assertFalse(fence.cutover_status(after)["activationAllowed"])
        for signing_key in (self.keys["history"],key):
            request=crypto.sign({"schema":1,"kind":"writer_permit_request","tenant":TENANT,
                "role":"history","epoch":after["writerFence"]["epoch"],
                "identity":after["writerFence"]["writers"]["history"],
                "requestId":"after-handoff","issuedUnix":self.now},signing_key)
            with self.assertRaises(crypto.RecoveryError):
                fence.permit(new,TENANT,"history",request)
        with self.assertRaisesRegex(crypto.RecoveryError,"handoff_pending"):
            fence.freeze(new,TENANT,"migration-test","history","different-pvc")
        with self.assertRaisesRegex(crypto.RecoveryError,"handoff_pending"):
            new.challenge(TENANT,"repair","history","different-pvc")
        with self.assertRaisesRegex(crypto.RecoveryError,"handoff_pending"):
            fence.confirm_stop(new,TENANT,"sync",before["writerFence"]["freeze"]["proofs"]["sync"])
        self.assertEqual(new.status(TENANT),after)
        # Emergency extensions remain possible, even while both writers
        # stay frozen. They do not change the recorded handoff evidence.
        extend_incident(new,TENANT,self.now+172800)
        self.assertEqual(new.status(TENANT)["providerHandoff"],after["providerHandoff"])

    def test_handoff_requires_exact_three_proofs_and_matching_config(self):
        args,key,target=self.frozen_handoff_fixture("sync")
        plan,a,b,candidate,new_cfg=args
        before=self.w.status(TENANT)
        # A signed newer commit is not a valid final anchored state.
        wrong=crypto.sign({**a["payload"],"refs":{**a["payload"]["refs"],
                         "refs/heads/main":"f"*40}},self.keys["sync"])
        with self.assertRaisesRegex(crypto.RecoveryError,"final_anchor_mismatch"):
            handoff.commit(self.w,TENANT,plan,wrong,b,candidate,new_cfg,apply=True)
        with self.assertRaises(crypto.RecoveryError):
            handoff.commit(self.w,TENANT,plan,b,b,candidate,new_cfg,apply=True)
        with self.assertRaisesRegex(crypto.RecoveryError,"new_config_mismatch"):
            handoff.commit(self.w,TENANT,plan,a,b,candidate,self.cfg,apply=True)
        with self.assertRaisesRegex(crypto.RecoveryError,"candidate_evidence_mismatch"):
            handoff.commit(self.w,TENANT,plan,a,b,
                 crypto.sign({**candidate["payload"],"activationAllowed":True},key),new_cfg,apply=True)
        self.assertEqual(self.w.status(TENANT),before)
        extend_incident(self.w,TENANT,self.now+172800)
        with self.assertRaisesRegex(crypto.RecoveryError,"plan_stale"):
            handoff.commit(self.w,TENANT,*args,apply=True)

    def test_watermarked_handoff_lost_response_and_old_signed_rollback(self):
        # Exact successor replay is exercised with the actual watermark
        # implementation; the in-memory CAS fixture simulates transport
        # failure before the commit. The real etcd tests run separately.
        class Backend:
            raw=None
            rev=0
            fail=False
            def read(self,tenant):
                return self.raw,self.rev
            def cas(self,tenant,rev,raw):
                if self.fail:
                    raise crypto.RecoveryError("lost_transport")
                if rev!=self.rev:
                    return False
                self.raw,self.rev=raw,rev+1
                return True
        backend=Backend()
        journal=self.root/"journal"
        journal.mkdir(mode=0o700)
        self.w=w.Witness(None,self.cfg,self.keys["witness"],lambda:self.now,
                         store=WatermarkedStore(backend,journal))
        self.w.initialize(TENANT)
        args,key,target=self.frozen_handoff_fixture()
        old=backend.raw
        backend.fail=True
        with self.assertRaisesRegex(crypto.RecoveryError,"lost_transport"):
            handoff.commit(self.w,TENANT,*args,apply=True)
        self.assertEqual(backend.raw,old)
        backend.fail=False
        new=w.Witness(None,args[-1],self.keys["witness"],lambda:self.now,
                      store=WatermarkedStore(backend,journal))
        self.assertEqual(new.status(TENANT)["writerFence"]["phase"],"frozen")
        self.assertIsNotNone(new.status(TENANT)["providerHandoff"])
        latest=backend.raw
        with self.assertRaisesRegex(crypto.RecoveryError,"trust_change"):
            self.w.status(TENANT)
        backend.raw,backend.rev=old,backend.rev+1
        with self.assertRaisesRegex(crypto.RecoveryError,"rollback_or_substitution"):
            new.status(TENANT)
        backend.raw,backend.rev=latest,backend.rev+1
        self.assertIsNotNone(new.status(TENANT)["providerHandoff"])

    def final_anchor_scans(self,challenge):
        return (self.attest(challenge,"sync"),
                e.attest(self.root/"old-history.git",challenge,self.public["witness"],
                         self.keys["history"],TENANT,"history","history-cloud",lambda:self.now,60))

    def test_frozen_final_anchor_preserves_last_commits_and_invalidates_old_plan(self):
        args,key,target=self.frozen_handoff_fixture()
        before=self.w.status(TENANT)
        # Disposable fixture: materialize a legitimate commit not yet
        # included in the witness anchor, as if completed before stop.
        (self.repo/"file").write_bytes(b"last encrypted commit")
        self.git("add","file")
        self.git("commit","-qm","last commit before stop")
        self.git("push",str(self.root/"old-history.git"),"HEAD:refs/heads/main")
        ch=final_anchor.challenge(self.w,TENANT)
        a,b=self.final_anchor_scans(ch)
        with self.assertRaises(crypto.RecoveryError):
            self.w.anchor(TENANT,a,b)
        result=final_anchor.finalize(self.w,TENANT,ch,a,b)
        self.assertTrue(result["refsChanged"])
        self.assertEqual(self.w.status(TENANT),before)
        from witness_api import dispatch
        with self.assertRaisesRegex(crypto.RecoveryError,"final_anchor_review_changed"):
            dispatch(self.w,{"action":"frozen-anchor-commit","tenant":TENANT,"challenge":ch,
                             "sync":a,"history":b,"expectedRefsDigest":"0"*64})
        self.assertEqual(self.w.status(TENANT),before)
        result=dispatch(self.w,{"action":"frozen-anchor-commit","tenant":TENANT,"challenge":ch,
                                "sync":a,"history":b,"expectedRefsDigest":crypto.digest(a["payload"]["refs"])})
        after=self.w.status(TENANT)
        self.assertEqual(result["generation"],2)
        self.assertEqual(after["generation"],2)
        self.assertEqual(after["refs"],g.refs(self.repo/".git"))
        self.assertEqual(after["anchor"]["payload"]["previousDigest"],before["anchorDigest"])
        for field in ("writerFence","trustDigest","retentionIncidentUntilUnix","repair","challenge"):
            self.assertEqual(after[field],before[field])
        self.assertFalse(result["activationAllowed"])
        with self.assertRaisesRegex(crypto.RecoveryError,"challenge_stale"):
            final_anchor.finalize(self.w,TENANT,ch,a,b,apply=True)
        with self.assertRaisesRegex(crypto.RecoveryError,"plan_stale"):
            handoff.commit(self.w,TENANT,*args,apply=True)
        # Reuse actual Git staging and trust handoff on the new generation.
        plan=migration.plan(self.w,TENANT,"history",target,2,frozen=True)
        sc=handoff.scan_challenge(self.w,TENANT,plan)
        sa,sb=self.final_anchor_scans(sc)
        repo=self.root/"candidate-final.git"
        g.stage_rebuild(str(self.repo/".git"),repo,after["refs"],60)
        proof=migration.candidate(repo,plan,self.public["witness"],key,tenant=TENANT,
                                  role="history",target=target,clock=lambda:self.now,timeout=60)
        result=handoff.commit(self.w,TENANT,plan,sa,sb,proof,args[-1],apply=True)
        self.assertFalse(result["activationAllowed"])
        new=w.Witness(self.state,args[-1],self.keys["witness"],lambda:self.now)
        self.assertEqual(new.status(TENANT)["generation"],2)
        self.assertEqual(new.status(TENANT)["writerFence"]["phase"],"frozen")

    def test_frozen_final_anchor_rejects_disagreement_retention_change_and_expiry(self):
        self.frozen_handoff_fixture()
        before=self.w.status(TENANT)
        ch=final_anchor.challenge(self.w,TENANT)
        a,b=self.final_anchor_scans(ch)
        # Genuine signed evidence from a divergent replica is insufficient.
        (self.repo/"file").write_bytes(b"lagging replica")
        self.git("add","file")
        self.git("commit","-qm","not replicated")
        a=self.attest(ch,"sync")
        with self.assertRaisesRegex(crypto.RecoveryError,"replicas_disagree"):
            final_anchor.finalize(self.w,TENANT,ch,a,b,apply=True)
        self.assertEqual(self.w.status(TENANT),before)
        extend_incident(self.w,TENANT,self.now+172800)
        with self.assertRaisesRegex(crypto.RecoveryError,"challenge_stale"):
            final_anchor.finalize(self.w,TENANT,ch,a,b,apply=True)
        ch=final_anchor.challenge(self.w,TENANT)
        a,b=self.final_anchor_scans(ch)
        self.now+=final_anchor.TTL
        with self.assertRaisesRegex(crypto.RecoveryError,"challenge_stale"):
            final_anchor.finalize(self.w,TENANT,ch,a,b,apply=True)

    def test_frozen_final_anchor_requires_stop_proofs(self):
        self.prepare_migration()
        with self.assertRaisesRegex(crypto.RecoveryError,"frozen_anchor"):
            final_anchor.challenge(self.w,TENANT)
        fence.freeze(self.w,TENANT,"migration-test")
        with self.assertRaisesRegex(crypto.RecoveryError,"frozen_anchor"):
            final_anchor.challenge(self.w,TENANT)

    def test_frozen_final_anchor_rejects_deleted_protected_ref(self):
        self.frozen_handoff_fixture()
        before=self.w.status(TENANT)
        ch=final_anchor.challenge(self.w,TENANT)
        a,b=self.final_anchor_scans(ch)
        self.git("update-ref","-d","refs/gtmd/protected/hold")
        with self.assertRaisesRegex(crypto.RecoveryError,"previous_ref_missing"):
            self.attest(ch,"sync")
        # Witness independently rejects even two signed manifests that
        # omit a protected ref, regardless of the agent's claim.
        proofs=[]
        for role,proof in (("sync",a),("history",b)):
            payload={**proof["payload"],"refs":dict(proof["payload"]["refs"])}
            del payload["refs"]["refs/gtmd/protected/hold"]
            proofs.append(crypto.sign(payload,self.keys[role]))
        with self.assertRaisesRegex(crypto.RecoveryError,"protected_ref_changed"):
            final_anchor.finalize(self.w,TENANT,ch,*proofs,apply=True)
        self.assertEqual(self.w.status(TENANT),before)

    def test_monotonic_anchor_restart_and_replay(self):
        ch=self.w.challenge(TENANT,"anchor")
        a,b=self.attest(ch,"sync"),self.attest(ch,"history")
        anchor=self.w.anchor(TENANT,a,b)
        self.assertEqual(crypto.verify(anchor,self.public["witness"])["generation"],1)
        with self.assertRaises(crypto.RecoveryError):
            self.w.anchor(TENANT,a,b)
        self.w=w.Witness(self.state,self.cfg,self.keys["witness"],lambda:self.now)
        (self.repo/"file").write_bytes(b"changed")
        self.git("add","file")
        self.git("commit","-qm","next")
        second=crypto.verify(self.anchor(),self.public["witness"])
        self.assertEqual(second["generation"],2)
        self.assertEqual(second["previousDigest"],crypto.digest(anchor["payload"]))

    def test_wrong_key_and_disagreement(self):
        ch=self.w.challenge(TENANT,"anchor")
        a=self.attest(ch,"sync")
        with self.assertRaises(crypto.RecoveryError):
            self.w.anchor(TENANT,a,a)
        b=self.attest(ch,"history")
        b["payload"]["refs"]["refs/heads/main"]="1"*40
        b=crypto.sign(b["payload"],self.keys["history"])
        with self.assertRaisesRegex(crypto.RecoveryError,"replicas_disagree"):
            self.w.anchor(TENANT,a,b)
        self.assertEqual(self.w.status(TENANT)["generation"],0)

    def test_rollback_or_deleted_ref(self):
        self.anchor()
        (self.repo/"file").write_bytes(b"next")
        self.git("add","file")
        self.git("commit","-qm","next")
        self.anchor()
        self.git("reset","--hard","HEAD~1")
        ch=self.w.challenge(TENANT,"anchor")
        with self.assertRaisesRegex(crypto.RecoveryError,"non_fast_forward"):
            self.attest(ch,"sync")

    def test_repair_ticket_receipt_and_no_activation(self):
        op=self.start()
        raw,sig=self.w.ticket(TENANT,op)
        crypto.verify_bytes(raw,sig,self.public["witness"])
        self.assertEqual((raw,sig),self.w.ticket(TENANT,op))
        t=json.loads(raw)
        self.assertEqual(t["generation"],1)
        self.assertEqual(t["targetPvcUid"],"new-pvc")
        self.assertEqual(t["sourceRole"],"history")
        with self.assertRaises(crypto.RecoveryError):
            self.w.challenge(TENANT,"anchor")
        receipt={"schema":1,"operation":t["operation"],"tenant":TENANT,"generation":1,
                 "targetPvcUid":"new-pvc","ticketSha256":hashlib.sha256(raw).hexdigest(),
                 "refsVerified":len(t["refs"]),"activationAllowed":False,"state":"staged_verified",
                 "physicalScrub":False,"completedUnix":self.now}
        with self.assertRaises(crypto.RecoveryError):
            self.w.receipt(TENANT,op,crypto.sign(receipt,self.keys["sync"]))
        receipt["physicalScrub"]=True
        with self.assertRaises(crypto.RecoveryError):
            self.w.receipt(TENANT,op,crypto.sign(receipt,self.keys["history"]))
        result=self.w.receipt(TENANT,op,crypto.sign(receipt,self.keys["sync"]))
        self.assertFalse(result["activationAllowed"])
        self.assertEqual(self.w.status(TENANT)["repair"]["state"],"staged_verified")
        self.assertEqual(result,self.w.receipt(TENANT,op,crypto.sign(receipt,self.keys["sync"])))

    def test_retry_after_expiry_and_abort(self):
        op=self.start()
        first=json.loads(self.w.ticket(TENANT,op)[0])
        with self.assertRaises(crypto.RecoveryError):
            self.w.abort(TENANT,op)
        self.now+=w.TICKET_TTL
        self.assertEqual(first,json.loads(self.w.ticket(TENANT,op)[0]))
        with self.assertRaises(crypto.RecoveryError):
            self.w.abort(TENANT,op)
        def retire(ticket):
            evidence={"schema":1,"kind":"attempt_retired","operation":ticket["operation"],
                "tenant":TENANT,"generation":1,"targetPvcUid":"new-pvc",
                "ticketSha256":hashlib.sha256(crypto.canonical(ticket)).hexdigest(),
                "stagingStopped":True,"stagingIsolated":True,"verifiedUnix":self.now}
            with self.assertRaises(crypto.RecoveryError):
                self.w.retire_attempt(TENANT,op,crypto.sign(evidence,self.keys["history"]))
            self.w.retire_attempt(TENANT,op,crypto.sign(evidence,self.keys["sync"]))
        retire(first)
        second=json.loads(self.w.ticket(TENANT,op)[0])
        self.assertNotEqual(first["operation"],second["operation"])
        self.now+=w.TICKET_TTL
        retire(second)
        self.assertEqual(self.w.abort(TENANT,op)["state"],"aborted")
        self.assertIsNone(self.w.status(TENANT)["repair"])

    def test_concurrent_challenge_cas(self):
        def call(_):
            try:
                self.w.challenge(TENANT,"anchor")
                return True
            except crypto.RecoveryError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(call,range(4))),1)

    def test_stale_challenge_and_distinct_keys(self):
        ch=self.w.challenge(TENANT,"anchor")
        self.now+=w.TTL
        with self.assertRaises(crypto.RecoveryError):
            self.attest(ch,"sync")
        cfg=json.loads(self.config.read_text())
        cfg["tenants"][TENANT]["history"]["publicKey"]=str(self.public["sync"])
        self.config.write_text(json.dumps(cfg))
        with self.assertRaises(crypto.RecoveryError):
            w.config(self.config,self.keys["witness"])

    def test_signed_state_detects_corruption_and_trust_change(self):
        self.anchor()
        path = self.state / (TENANT+".json")
        raw = path.read_bytes()
        envelope = json.loads(raw)
        envelope["payload"]["generation"] = 99
        path.write_text(json.dumps(envelope))
        with self.assertRaises(crypto.RecoveryError):
            self.w.status(TENANT)
        path.write_bytes(raw)
        changed = json.loads(self.config.read_text())
        changed["tenants"][TENANT]["sync"]["sourceUrl"] = "https://different.example.invalid/repo.git"
        self.config.write_text(json.dumps(changed))
        other = w.Witness(self.state, w.config(self.config,self.keys["witness"]),
                          self.keys["witness"], lambda:self.now)
        with self.assertRaisesRegex(crypto.RecoveryError,"invalid_witness_state_or_trust_change"):
            other.status(TENANT)

    def test_stale_evidence_even_before_challenge_expiry(self):
        ch = self.w.challenge(TENANT,"anchor")
        a,b = self.attest(ch,"sync"),self.attest(ch,"history")
        self.now += w.EVIDENCE_MAX_AGE+1
        with self.assertRaisesRegex(crypto.RecoveryError,"evidence_time_invalid"):
            self.w.anchor(TENANT,a,b)

    def test_missing_state_is_not_valid_anchor(self):
        (self.state / (TENANT+".json")).unlink()
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_state_missing"):
            self.w.status(TENANT)
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_state_missing"):
            self.w.challenge(TENANT,"anchor")


if __name__=="__main__":
    unittest.main()
