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
        with self.assertRaisesRegex(RecoveryError, "config_account_watermark_mismatch"):
            self.f.load(other, self.f.age[1])
        self.f.anchor(staged["refs"], account=True)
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
        self.f.anchor(second["refs"], account=True)
        self.assertEqual(self.f.load(other, self.f.age[1])["account"], changed)
        self.assertEqual(self.f.load()["version"], 2)

    def test_real_frozen_anchor_commits_account_watermark_with_dual_git(self):
        # Real Git/age, independent replica signing keys and real witness
        # transaction/watermark code; local CAS fixture, not a cloud quorum.
        import frozen_anchor
        from recovery_crypto import canonical, sign
        from recovery_witness import Witness
        from witness_api import dispatch
        from witness_watermark import WatermarkedStore
        from replica_evidence import attest
        from tenant_config_fixture import run

        class CAS:
            raw, revision = None, 0
            def read(self, tenant):
                return self.raw, self.revision
            def cas(self, tenant, revision, raw):
                if revision != self.revision:
                    return False
                self.raw, self.revision = raw, self.revision + 1
                return True

        role_keys, roles = {}, {}
        from recovery_crypto import fingerprint
        for role in ("sync", "history"):
            key, pub = self.root / (role + ".key"), self.root / (role + ".pub")
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub))
            role_keys[role] = key
            roles[role] = {"cloud": role, "publicKey": str(pub), "fingerprint": fingerprint(pub),
                           "sourceUrl": "https://" + role + ".example.test/repo"}
        watermark = self.root / "watermark"
        watermark.mkdir(mode=0o700)
        backend = CAS()
        w = Witness(None, {self.f.tenant: roles}, self.f.witness_key, lambda: 123500,
                    store=WatermarkedStore(backend, watermark))
        tenant = self.f.tenant
        w.initialize(tenant)
        other = self.root / "b.git"
        self.f.replicate(other)

        class API:
            def call(self, request):
                return dispatch(w, request)

        api = API()
        def scans(ch, *, keys=True):
            def one(repo, role, age):
                return attest(repo, ch, self.f.witness_pub, role_keys[role], tenant,
                              role, role, lambda: 123500, 60,
                              config_public=self.f.config_pub if keys else None,
                              age_key=age if keys else None)
            return one(self.repo, "sync", self.f.age[0]), one(other, "history", self.f.age[1])

        ch = w.challenge(tenant, "anchor")
        w.anchor(tenant, *scans(ch, keys=False))
        # Existing writer-stop state machine is separately exercised by
        # recovery-witness.py. Only its completed fixture is installed here.
        with w.transaction(tenant) as s:
            s["writerFence"] = {"phase": "frozen", "epoch": 1, "freeze": {
                "plan": None, "challenge": {"notBeforeUnix": 123500},
                "proofs": {role: {"payload": {"verifiedUnix": 123500}} for role in roles}}}

        def stage(version, account):
            return cfg.stage(self.repo, api, self.f.witness_pub, tenant, self.f.config_pub,
                             self.f.config_key, self.f.age[0], self.f.recipients, version,
                             {"historyPasswords": self.passwords}, account=account)
        def replicate(candidate):
            return cfg.replicate_candidate(self.repo, other, api, self.f.witness_pub, tenant,
                        self.f.config_pub, self.f.age[0], self.f.age[1], digest(candidate["refs"]))
        def load(repo, key):
            return cfg.load(repo, api, self.f.witness_pub, tenant, self.f.config_pub, key)
        def commit(ch, a, b):
            return dispatch(w, {"action": "frozen-anchor-commit", "tenant": tenant,
                               "challenge": ch, "sync": a, "history": b,
                               "expectedRefsDigest": digest(a["payload"]["refs"])})

        first = stage(0, self.account())
        replicate(first)
        ch = frozen_anchor.challenge(w, tenant)
        a, b = scans(ch)
        before = w.status(tenant)
        with self.assertRaisesRegex(RecoveryError, "account_config_attestations_disagree"):
            commit(ch, a, scans(ch, keys=False)[1])
        self.assertEqual(w.status(tenant), before)
        with self.assertRaises((RecoveryError, IntegrityError)):
            load(other, self.f.age[1])
        commit(ch, a, b)
        self.assertEqual(load(other, self.f.age[1])["version"], 1)
        committed = backend.raw
        changed = dict(self.account(), emailVerifiedUnix=123500, verificationTokenHash=None,
                       verificationExpiresUnix=None, trialUntilUnix=2720000)
        second = stage(1, changed)
        replicate(second)
        ch = frozen_anchor.challenge(w, tenant)
        a, b = scans(ch)
        with self.assertRaisesRegex(RecoveryError, "account_config_attestation_required"):
            commit(ch, *scans(ch, keys=False))
        forged = dict(b["payload"])
        forged["accountConfig"] = dict(forged["accountConfig"], recordDigest="0" * 64)
        with self.assertRaisesRegex(RecoveryError, "account_config_attestations_disagree"):
            commit(ch, a, sign(forged, role_keys["history"]))
        commit(ch, a, b)
        self.assertEqual(load(self.repo, self.f.age[0])["account"], changed)
        self.assertEqual(load(other, self.f.age[1])["version"], 2)
        # Full etcd rollback cannot resurrect the previously committed account.
        backend.raw, backend.revision = committed, backend.revision + 1
        with self.assertRaisesRegex(RecoveryError, "witness_state_rollback_or_substitution"):
            load(other, self.f.age[1])

    def test_alias_bound_git_bootstrap_and_verification_before_writers(self):
        self.alias_bound_bootstrap(dynamic=False)

    def test_dynamic_account_trust_bootstrap_and_verification_before_writers(self):
        self.alias_bound_bootstrap(dynamic=True)

    def test_controlplane_bridge_reads_and_updates_real_git_age(self):
        self.alias_bound_bootstrap(dynamic=True, api_flow=True)

    def test_controlplane_create_reuses_reservation_and_never_acks_pending(self):
        from unittest.mock import patch
        sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/storage-controller"))
        import account_coordinator as bridge
        account=self.account()
        tenant=self.f.tenant
        request={"action":"create","tenant":tenant,"account":account,"source":"192.0.2.1"}
        state={"state":"unreserved","routingAllowed":False}
        calls=[]
        admission={"state":"admitted"}
        class Alias:
            def call(self,request,*,missing_ok=False):
                calls.append(request["action"])
                if request["action"]=="auth-admit":
                    assert set(request)=={"action","alias","source"}
                    assert len(request["source"])==64
                    return dict(admission)
                if request["action"]=="status":
                    assert missing_ok
                    return None
                if request["action"]=="alias-reserve":
                    state.update(state="pending",tenant=tenant)
                return dict(state)
        api=Alias()
        def run(allowed):
            return bridge.api_request(request,None,api,api,None,None,None,b"r"*32,allowed)
        with patch.object(bridge,"bootstrap",return_value={"state":"waiting_for_capacity"}) as create:
            with self.assertRaisesRegex(RecoveryError,"account_api_registration_disabled"):
                run([])
            self.assertEqual(calls,[])
            admission["state"]="rate_limited"
            self.assertEqual(run([account["email"]]),{"state":"rate_limited"})
            self.assertEqual(calls,["auth-admit"])
            self.assertEqual(create.call_count,0)
            calls.clear()
            admission["state"]="admitted"
            with self.assertRaisesRegex(RecoveryError,"account_api_allocation_pending"):
                run([account["email"]])
            self.assertEqual(calls,["auth-admit","alias-status","alias-reserve"])
            with self.assertRaisesRegex(RecoveryError,"account_api_pending_reconciliation"):
                run([account["email"]])
            self.assertEqual(create.call_count,1)
            state["state"]="bound"
            # A bound alias without independent anchored account reads is
            # unavailable, not a confirmed registration conflict.
            with self.assertRaisesRegex(RecoveryError,"account_api_pending_reconciliation"):
                run([account["email"]])
            self.assertEqual(create.call_count,1)

    def alias_bound_bootstrap(self, *, dynamic, api_flow=False):
        import base64
        from recovery_crypto import fingerprint, public_der, sign
        from account_enrollment import authorities
        from writer_fence import enroll as enroll_writers
        from recovery_witness import Witness
        from witness_api import dispatch
        from witness_watermark import WatermarkedStore
        from replica_evidence import attest
        from account_alias import derive_alias, reserve, status
        from tenant_config_fixture import run

        class CAS:
            def __init__(self):
                self.values = {}
            def read(self, key):
                return self.values.get(key, (None, 0))
            def cas(self, key, revision, raw):
                if self.read(key)[1] != revision:
                    return False
                self.values[key] = (raw, revision + 1)
                return True

        roles, keys = {}, {}
        for role in ("sync", "history"):
            key, pub = self.root / (role + ".key"), self.root / (role + ".pub")
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub))
            keys[role] = key
            roles[role] = {"cloud": role, "publicKey": str(pub), "fingerprint": fingerprint(pub),
                           "sourceUrl": "https://" + role + ".example.test/repo"}
        directory = self.root / "watermark"
        directory.mkdir(mode=0o700)
        now = 123500
        tenant = self.f.tenant
        store = WatermarkedStore(CAS(), directory)
        authority_config, authority_keys = {}, {}
        if dynamic:
            for role in roles:
                key, pub = self.root / (role + "-authority.key"), self.root / (role + "-authority.pub")
                run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
                run("openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub))
                authority_keys[role] = key
                authority_config[role] = {"cloud": role, "publicKey": str(pub),
                    "sourceUrlTemplate": "https://" + role + ".example.test/{tenant}/repo.git"}
            path = self.root / "authorities.json"
            import json
            path.write_text(json.dumps(authority_config))
            authority_config = authorities(path, self.f.witness_key)
        else:
            authority_config = None
        def witness():
            return Witness(None, {} if dynamic else {tenant: roles}, self.f.witness_key, lambda: now,
                           store=store, account_authorities=authority_config)
        w = witness()
        account = dict(self.account(), verificationExpiresUnix=123456 + 86400)
        routing_key = b"r" * 32
        alias = derive_alias(account["email"], routing_key)
        reserve(w, alias, tenant)
        class API:
            def call(self, request, *, missing_ok=False):
                return dispatch(w, request)
        api = API()
        a, b = self.root / "bootstrap-a.git", self.root / "bootstrap-b.git"
        for repo in (a, b):
            git(None, "init", "--bare", str(repo))
        if dynamic:
            # The existing private HTTPS upload-pack transport is exercised
            # over loopback, with distinct role keys and a real pinned TLS CA.
            import hashlib
            import os
            import ssl
            import threading
            from unittest.mock import patch
            from recovery_source import make_source, tls_context, verify_bootstrap_source
            def tls_run(*args):
                run("openssl", *args)
            ca, ca_key = self.root / "ca.crt", self.root / "ca.key"
            tls_run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=CI CA", "-keyout", str(ca_key), "-out", str(ca),
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            for n in ("server", "target"):
                key, csr, cert = (self.root / (n + suffix) for suffix in (".key", ".csr", ".crt"))
                tls_run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + n,
                        "-keyout", str(key), "-out", str(csr))
                ext = self.root / (n + ".ext")
                ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
                    ("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if n == "server"
                     else "extendedKeyUsage=clientAuth\n"))
                tls_run("x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                        "-CAcreateserial", "-days", "1", "-extfile", str(ext), "-out", str(cert))
            fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root / "target.crt").read_text())).hexdigest()
            export = {}
            tls = tls_context(self.root / "server.crt", self.root / "server.key", ca)
            server = make_source(("127.0.0.1", 0), tls, a, export, {fp}, 60,
                                 repo_path="/" + tenant + "/repo.git")
            self.addCleanup(server.server_close)
            # Update the fixture's pinned authority BEFORE any enrollment.
            # No state is rewritten after a proof or trust is committed.
            authority_config["sync"]["sourceUrlTemplate"] = (
                "https://127.0.0.1:" + str(server.server_address[1]) + "/{tenant}/repo.git")
            w = witness()
            reserve(w, alias, tenant)
            with self.assertRaisesRegex(RecoveryError, "account_dynamic_enrollment_required"):
                w.initialize(tenant)
            claims = {r: {"schema": 1, "kind": "account_repo_allocation", "tenant": tenant,
                "alias": alias, "role": r, "cloud": r, "pvcUid": r + "-pvc", "nodeUid": r + "-node",
                "publicKeyDer": base64.b64encode(public_der(roles[r]["publicKey"])).decode(),
                "sourceUrl": authority_config[r]["sourceUrlTemplate"].replace("{tenant}", tenant),
                "ageRecipient": self.f.recipients[0 if r == "sync" else 1],
                "issuedUnix": now, "emptyBareGit": True, "writersAbsent": True}
                for r in roles}
            def request(values, *, wrong_signer=False):
                return {"action": "account-enroll", "tenant": tenant, "alias": alias,
                    "allocations": {r: sign(v, authority_keys["sync"] if wrong_signer else authority_keys[r])
                                    for r, v in values.items()}}
            with self.assertRaises(RecoveryError):
                api.call(request(claims, wrong_signer=True))
            for bad in (dict(claims["history"], pvcUid=claims["sync"]["pvcUid"]),
                        dict(claims["history"], publicKeyDer=claims["sync"]["publicKeyDer"]),
                        dict(claims["history"], ageRecipient=claims["sync"]["ageRecipient"]),
                        dict(claims["history"], ageRecipient="not-an-age-recipient"),
                        dict(claims["history"], sourceUrl="https://attacker.example.test/repo.git"),
                        dict(claims["history"], alias="e-" + "a" * 52),
                        dict(claims["history"], issuedUnix=now - 901),
                        dict(claims["history"], writersAbsent=False)):
                with self.assertRaises(RecoveryError):
                    api.call(request(dict(claims, history=bad)))
            self.assertEqual(store.read(tenant), (None, 0))
            enrollment_request = request(claims)
            first = api.call(enrollment_request)
            self.assertEqual(first["generation"], 0)
            self.assertFalse(first["activationAllowed"])
            before = store.read(tenant)
            w = witness()  # No UUID file or in-memory enrollment survives restart.
            self.assertEqual(w.cfg, {})
            self.assertEqual(api.call(enrollment_request), first)
            self.assertEqual(store.read(tenant), before)
            with self.assertRaisesRegex(RecoveryError, "account_enrollment_conflict"):
                api.call(request(dict(claims, history=dict(claims["history"], pvcUid="other-pvc"))))
            with self.assertRaisesRegex(RecoveryError, "account_enrollment_requires_alias_challenge"):
                w.challenge(tenant, "anchor")
        else:
            w.initialize(tenant)
        def challenge(alias):
            return api.call({"action": "challenge", "tenant": tenant, "kind": "anchor",
                             "targetRole": None, "targetPvcUid": None, "alias": alias})
        with self.assertRaisesRegex(RecoveryError, "account_(bootstrap_alias_mismatch|enrollment_requires_alias_challenge)"):
            challenge("e-" + "a" * 52)
        ch = challenge(alias)
        before = store.read(tenant)
        self.assertEqual(challenge(alias), ch)
        self.assertEqual(store.read(tenant), before)
        technical = {"historyPasswords": self.passwords}
        def bootstrap(key, state=account):
            return cfg.bootstrap_candidate(a, b, api, self.f.witness_pub, ch, tenant,
                       self.f.config_pub, self.f.config_key, self.f.age[0], key,
                       self.f.recipients, routing_key, technical, state, clock=lambda: now)
        if dynamic:
            def source_proof(key=keys["sync"], age_key=self.f.age[0], recipients=self.f.recipients, resume=False):
                return cfg.bootstrap_source(a, api, self.f.witness_pub, ch, tenant,
                    self.f.config_pub, self.f.config_key, age_key, key,
                    recipients, routing_key, None if resume else technical,
                    None if resume else account, clock=lambda: now, resume=resume)
            with self.assertRaisesRegex(RecoveryError,"account_resume_candidate_missing"):
                source_proof(resume=True)
            with self.assertRaisesRegex(RecoveryError, "bootstrap_role_key_mismatch"):
                source_proof(keys["history"])
            with self.assertRaisesRegex(RecoveryError, "bootstrap_role_age_mismatch"):
                source_proof(age_key=self.f.age[1])
            with self.assertRaisesRegex(RecoveryError, "bootstrap_enrolled_recipients_mismatch"):
                source_proof(recipients=[self.f.recipients[0], run("age-keygen", "-y", str(self.f.age[2])).decode().strip()])
            self.assertEqual(refs(a), {})
            proof = source_proof()
            with self.assertRaisesRegex(RecoveryError, "source_mount_not_readonly"):
                verify_bootstrap_source(a, api, self.f.witness_pub, ch, tenant, proof, clock=lambda: now)
            _, manifest = verify_bootstrap_source(a, api, self.f.witness_pub, ch, tenant, proof,
                                                  readonly=False, clock=lambda: now)
            export.update(manifest)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            def target_proof(age_key=self.f.age[1], replica_key=keys["history"], evidence=proof):
                return cfg.bootstrap_target(b, api, self.f.witness_pub, ch, tenant,
                    self.f.config_pub, age_key, replica_key, evidence, clock=lambda: now)
            env = {k: str(self.root / v) for k, v in (
                ("GIT_SSL_CAINFO", "ca.crt"), ("GIT_SSL_CERT", "target.crt"),
                ("GIT_SSL_KEY", "target.key"))}
            with patch.dict(os.environ, env):
                with self.assertRaisesRegex(RecoveryError, "bootstrap_role_key_mismatch"):
                    target_proof(replica_key=keys["sync"])
                with self.assertRaises(RecoveryError):
                    target_proof(evidence=sign(dict(proof["payload"], role="history"), keys["sync"]))
                with self.assertRaises(RecoveryError):
                    target_proof(age_key=self.f.age[2])
                self.assertEqual(refs(b), {})
                target_scan = target_proof()
                self.assertEqual(target_proof(), target_scan)
            self.assertEqual(refs(a), refs(b))
            self.assertEqual(w.status(tenant)["generation"], 0)
            self.assertEqual(proof["payload"]["accountConfig"], target_scan["payload"]["accountConfig"])
            self.assertEqual(source_proof(), proof)
        else:
            with self.assertRaises(RecoveryError):
                bootstrap(self.f.age[2])
            self.assertEqual(refs(b), {})
            self.assertEqual(w.status(tenant)["generation"], 0)
            candidate = bootstrap(self.f.age[1])
            self.assertFalse(candidate["acknowledged"])
            self.assertEqual(bootstrap(self.f.age[1]), candidate)
        with self.assertRaisesRegex(RecoveryError, "bootstrap_retry_conflict"):
            bootstrap(self.f.age[1], dict(account, passwordHash=self.account()["passwordHash"]))
        def scans(ch, *, with_keys=True):
            def one(repo, role, key):
                return attest(repo, ch, self.f.witness_pub, keys[role], tenant,
                              role, role, lambda: now, 60,
                              config_public=self.f.config_pub if with_keys else None,
                              age_key=key if with_keys else None)
            return one(a, "sync", self.f.age[0]), one(b, "history", self.f.age[1])
        def commit(ch, *, with_keys=True):
            first, second = scans(ch, with_keys=with_keys)
            return api.call({"action": "anchor", "tenant": tenant,
                             "sync": first, "history": second})
        with self.assertRaisesRegex(RecoveryError, "account_config_attestation_required"):
            commit(ch, with_keys=False)
        self.assertEqual(status(w, alias)["state"], "pending")
        if dynamic:
            # Use the actual coordinator's final two-proof anchor flow. The
            # transport hooks here are the real Git/age/mTLS functions above;
            # real SSH sessions have a separate restricted transport test.
            sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/storage-controller"))
            import account_coordinator
            from contextlib import contextmanager
            @contextmanager
            def open_source(host,request):
                self.assertEqual(host["destination"],"root@sync.invalid")
                if api_flow:
                    self.assertIs(request["resume"],True)
                    self.assertNotIn("account",request)
                    self.assertNotIn("technical",request)
                else:
                    self.assertEqual(request["account"],account)
                    self.assertEqual(request["technical"],technical)
                self.assertEqual(request["challenge"],ch)
                yield source_proof(resume=api_flow)
            def receive(host,request):
                self.assertEqual(host["destination"],"root@history.invalid")
                self.assertEqual(request["sourceProof"],proof)
                self.assertNotIn("account",request)
                with patch.dict(os.environ,env):
                    return target_proof(evidence=request["sourceProof"])
            host_config={"hosts":{r+"-node":{"destination":"root@"+r+".invalid",
                        "identityFile":r+".key","knownHostsFile":r+".known"} for r in roles}}
            with patch.object(account_coordinator,"enroll",return_value=first), \
                 patch.object(account_coordinator,"host_command",return_value=["ssh"]):
                # "first" is the original enrollment result in this fixture.
                if api_flow:
                    real_bootstrap=account_coordinator.bootstrap
                    real_read=account_coordinator.read_account
                    def read_pending(host,request):
                        role=0 if host["destination"]=="root@sync.invalid" else 1
                        return cfg.load((a,b)[role],api,self.f.witness_pub,tenant,
                                        self.f.config_pub,self.f.age[role])
                    with (patch.object(account_coordinator,"bootstrap",side_effect=lambda *args,**kwargs:
                             real_bootstrap(*args,**kwargs,open_source=open_source,receive=receive)),
                          patch.object(account_coordinator,"read_account",side_effect=lambda *args:
                             real_read(*args,receive=read_pending))):
                        # A restarted HTTP process has no original account or
                        # technical password payload in RAM.
                        found=account_coordinator.api_request({"action":"lookup-email","email":account["email"],"source":"192.0.2.1"},
                            None,api,api,None,host_config,self.f.witness_pub,routing_key,[account["email"]],
                            clock=lambda:now)
                        self.assertEqual(found["tenant"],tenant)
                        self.assertEqual(found["version"],1)
                        self.assertEqual(found["account"],account)
                    self.assertEqual(refs(a),refs(b))
                else:
                    outcome=account_coordinator.bootstrap(None,api,api,None,host_config,tenant,alias,
                        self.f.witness_pub,technical,account,clock=lambda:now,open_source=open_source,receive=receive)
                    self.assertEqual(outcome["state"],"account_bootstrap_anchored")
                    self.assertEqual(outcome["generation"],1)
                    self.assertFalse(outcome["activationAllowed"])
        else:
            commit(ch)
        self.assertEqual(status(w, alias)["state"], "bound")
        self.assertFalse(status(w, alias)["routingAllowed"])
        self.assertIsNone(w.status(tenant).get("writerFence"))
        def load(repo, key):
            return cfg.load(repo, api, self.f.witness_pub, tenant, self.f.config_pub, key)
        self.assertEqual(load(a, self.f.age[0])["account"], account)
        self.assertEqual(load(b, self.f.age[1])["routingAlias"], alias)
        if dynamic:
            def read_remote(host,request):
                base={"tenant":tenant,"alias":alias,"action":"read"}
                role=0 if host["destination"]=="root@sync.invalid" else 1
                if "challenge" in request:
                    self.assertTrue(api_flow)
                    self.assertEqual(request,{**base,"challenge":request["challenge"]})
                    return cfg.load((a,b)[role],api,self.f.witness_pub,tenant,self.f.config_pub,
                                    self.f.age[role],account_challenge=request["challenge"],clock=lambda:now)
                self.assertEqual(request,base)
                return load((a,b)[role],self.f.age[role])
            if api_flow:
                # The actual private HTTP bridge uses both signed and
                # independently decrypted Git replicas; only the SSH
                # transport and allocation observations are fixtures.
                real_read=account_coordinator.read_account
                real_update=account_coordinator.update
                @contextmanager
                def api_open(host,request):
                    self.assertEqual(request["action"],"update-source")
                    proof=cfg.update_source(a,api,self.f.witness_pub,request["challenge"],tenant,
                        self.f.config_pub,self.f.config_key,self.f.age[0],keys["sync"],request["expectedVersion"],
                        request["previousDigest"],request.get("technical"),request.get("account"),
                        clock=lambda:now,resume=request.get("resume",False))
                    export.clear()
                    export.update(proof["payload"]["refs"])
                    yield proof
                loss=[None]
                def api_receive(host,request):
                    self.assertEqual(request["action"],"update-target")
                    if loss[0]=="before":
                        loss[0]=None
                        raise RecoveryError("fixture_lost_target_request")
                    with patch.dict(os.environ,env):
                        result=cfg.update_target(b,api,self.f.witness_pub,request["challenge"],tenant,
                            self.f.config_pub,self.f.age[1],keys["history"],request["sourceProof"],clock=lambda:now)
                    if loss[0]=="after":
                        loss[0]=None
                        raise RecoveryError("fixture_lost_target_ack")
                    return result
                def bridge(request):
                    if request["action"] in ("lookup-email","create","lookup-id-for-auth"):
                        request={**request,"source":"192.0.2.1"}
                    return account_coordinator.api_request(request,None,api,api,None,host_config,
                        self.f.witness_pub,routing_key,[account["email"]],clock=lambda:now)
                with patch.object(account_coordinator,"host_command",return_value=["ssh"]), \
                     patch.object(account_coordinator,"read_account",side_effect=lambda *args,**kwargs: real_read(*args,receive=read_remote,**kwargs)), \
                     patch.object(account_coordinator,"update",side_effect=lambda *args,**kwargs:
                         real_update(*args,**kwargs,open_source=api_open,receive=api_receive)):
                    found=bridge({"action":"lookup-email","email":account["email"]})
                    self.assertEqual(found["account"],account)
                    self.assertEqual(set(found),{"state","tenant","version","recordDigest","account"})
                    self.assertEqual(found,bridge({"action":"lookup-id","tenant":tenant}))
                    self.assertEqual(bridge({"action":"create","tenant":"gtm-"+"b"*32,
                                             "account":account}),{"state":"conflict"})
                    self.assertEqual(found,bridge({"action":"lookup-id","tenant":tenant}))
                    self.assertEqual(bridge({"action":"lookup-email","email":"absent@example.test"}),{"state":"missing"})
                    # A lost request before the first Git write must not strand a bound account.
                    interrupted=challenge(alias)
                    original_refs=refs(a)
                    now=interrupted["payload"]["expiresUnix"]+1
                    self.assertEqual(found,bridge({"action":"lookup-email","email":account["email"]}))
                    self.assertEqual(refs(a),original_refs)
                    self.assertEqual(refs(b),original_refs)
                    self.assertEqual(w.status(tenant)["generation"],1)
                    self.assertNotEqual(w.status(tenant)["challenge"]["nonce"],interrupted["payload"]["nonce"])
                    now+=601
                    resent=dict(account,verificationTokenHash="B"*64,verificationSentUnix=now,
                                verificationExpiresUnix=now+86400)
                    request={"action":"update","tenant":tenant,"expectedVersion":found["version"],
                             "previousDigest":found["recordDigest"],"account":resent}
                    with self.assertRaisesRegex(RecoveryError,"account_api_non_auth_change"):
                        bridge(dict(request,account=dict(resent,plan="pro")))
                    loss[0]="after"
                    with self.assertRaisesRegex(RecoveryError,"fixture_lost_target_ack"):
                        bridge(request)
                    self.assertEqual(w.status(tenant)["generation"],1)
                    self.assertEqual(refs(a),refs(b))
                    second=bridge({"action":"lookup-email","email":account["email"]})
                    self.assertEqual(second["version"],2)
                    self.assertEqual(second,bridge(request)) # lost final ACK
                    self.assertEqual(load(b,self.f.age[1])["account"],resent)
                    with self.assertRaisesRegex(RecoveryError,"account_api_update_conflict"):
                        bridge(dict(request,account=account))
                    # The 48-hour expired challenge above necessarily also
                    # expires the original 24-hour verification link. Recover
                    # the newly committed token while it is still valid.
                    now+=601
                    same_token=dict(resent,verificationSentUnix=now)
                    same_request=dict(request,expectedVersion=second["version"],
                        previousDigest=second["recordDigest"],account=same_token)
                    with self.assertRaisesRegex(RecoveryError,"account_api_invalid_resend"):
                        bridge(dict(same_request,account=dict(same_token,verificationExpiresUnix=now+86400)))
                    with self.assertRaisesRegex(RecoveryError,"account_api_invalid_resend"):
                        bridge(dict(same_request,account=dict(same_token,verificationSentUnix=resent["verificationSentUnix"]+1)))
                    third=bridge(same_request)
                    self.assertEqual(third["version"],3)
                    self.assertEqual(third["account"],same_token)
                    self.assertEqual(load(b,self.f.age[1])["account"],same_token)
                    now+=1
                    verified=dict(same_token,emailVerifiedUnix=now,trialUntilUnix=now+2628000,
                                  verificationTokenHash=None,verificationExpiresUnix=None)
                    loss[0]="before"
                    with self.assertRaisesRegex(RecoveryError,"fixture_lost_target_request"):
                        bridge(dict(request,expectedVersion=third["version"],
                                    previousDigest=third["recordDigest"],account=verified))
                    self.assertNotEqual(refs(a),refs(b))
                    self.assertEqual(w.status(tenant)["generation"],3)
                    fourth=bridge({"action":"lookup-id","tenant":tenant})
                    self.assertEqual(fourth["version"],4)
                    self.assertEqual(fourth["account"],verified)
                    self.assertEqual(fourth,bridge({"action":"lookup-id","tenant":tenant}))
                    self.assertEqual(fourth,bridge({"action":"lookup-id-for-auth","tenant":tenant}))
                    changed=dict(verified,passwordHash=self.account()["passwordHash"])
                    password_request=dict(request,action="change-password",expectedVersion=fourth["version"],
                                          previousDigest=fourth["recordDigest"],account=changed)
                    with self.assertRaisesRegex(RecoveryError,"account_api_non_auth_change"):
                        bridge(dict(password_request,action="update"))
                    with self.assertRaisesRegex(RecoveryError,"account_api_non_auth_change"):
                        bridge(dict(password_request,account=dict(changed,plan="pro")))
                    with self.assertRaisesRegex(RecoveryError,"account_api_invalid_password_change"):
                        bridge(dict(password_request,account=verified))
                    self.assertEqual(w.status(tenant)["generation"],4)
                    loss[0]="after"
                    with self.assertRaisesRegex(RecoveryError,"fixture_lost_target_ack"):
                        bridge(password_request)
                    fifth=bridge({"action":"lookup-id","tenant":tenant})
                    self.assertEqual(fifth["version"],5)
                    self.assertEqual(fifth["account"],changed)
                    self.assertEqual(fifth,bridge(password_request))
                    self.assertEqual(load(a,self.f.age[0]),load(b,self.f.age[1]))
                    self.assertIsNone(w.status(tenant).get("writerFence"))
                    self.assertFalse(status(w,alias)["routingAllowed"])
                return
            with patch.object(account_coordinator,"host_command",return_value=["ssh"]):
                self.assertEqual(account_coordinator.read_account(api,api,host_config,tenant,alias,
                    self.f.witness_pub,receive=read_remote),load(a,self.f.age[0]))
                with self.assertRaisesRegex(RecoveryError,"account_read_watermark_mismatch"):
                    account_coordinator.read_account(api,api,host_config,tenant,alias,self.f.witness_pub,
                        receive=lambda host,req: dict(read_remote(host,req),version=2))
                enrolled=account_coordinator.existing_enrollment(api.call({"action":"status","tenant":tenant}),tenant,alias)
                with patch.object(account_coordinator,"enroll",return_value=enrolled):
                    self.assertEqual(account_coordinator.bootstrap(None,api,api,None,host_config,tenant,alias,
                        self.f.witness_pub,technical,account,receive=read_remote),outcome)
                    with self.assertRaisesRegex(RecoveryError,"account_bootstrap_retry_conflict"):
                        account_coordinator.bootstrap(None,api,api,None,host_config,tenant,alias,
                            self.f.witness_pub,dict(technical,historyPasswords={
                                "archive":"z"*32,"sync":"b"*32,"reader":"c"*32}),account,receive=read_remote)
        now += 901  # Alias reservation deadline must not invalidate committed account.
        self.assertEqual(status(w, alias)["state"], "bound")
        with self.assertRaisesRegex(RecoveryError, "account_(pre_enrollment|enrollment)_requires_alias_challenge"):
            w.challenge(tenant, "anchor")
        if dynamic:
            self.assertEqual(api.call(enrollment_request)["generation"], 1)
            with self.assertRaisesRegex(RecoveryError, "account_writer_enrollment_requires_verified_admission"):
                enroll_writers(w, tenant, {r: {"podUid": r + "-pod", "nodeUid": r + "-node",
                    "pvcUids": [r + "-pvc"]} for r in roles})
        changed = dict(account, emailVerifiedUnix=now, verificationTokenHash=None,
                       verificationExpiresUnix=None, trialUntilUnix=now + 2628000)
        with self.assertRaisesRegex(RecoveryError, "config_email_change_requires_alias_transaction"):
            cfg.stage(a, api, self.f.witness_pub, tenant, self.f.config_pub, self.f.config_key,
                      self.f.age[0], self.f.recipients, 1, technical,
                      account=dict(changed, email="Other@example.test"))
        second = cfg.stage(a, api, self.f.witness_pub, tenant, self.f.config_pub,
                           self.f.config_key, self.f.age[0], self.f.recipients, 1, technical,
                           account=changed)
        if dynamic:
            from recovery_source import verify_update_source
            reviewed_digest = digest(second["refs"])
            before = refs(b)
            with self.assertRaisesRegex(RecoveryError, "source_mount_not_readonly"):
                verify_update_source(a, api, self.f.witness_pub, tenant, self.f.config_pub,
                                     self.f.age[0], reviewed_digest)
            _, review = verify_update_source(a, api, self.f.witness_pub, tenant, self.f.config_pub,
                                             self.f.age[0], reviewed_digest, readonly=False)
            export.clear()
            export.update(review["refs"])
            def update(key=self.f.age[1], reviewed=review):
                return cfg.account_update_target(b, api, self.f.witness_pub, tenant,
                    self.f.config_pub, key, reviewed, reviewed_digest)
            with patch.dict(os.environ, env):
                with self.assertRaises(RecoveryError):
                    update(self.f.age[2])
                self.assertEqual(refs(b), before)
                with self.assertRaisesRegex(RecoveryError, "config_replica_record_mismatch"):
                    update(reviewed=dict(review, recordDigest="0" * 64))
                self.assertEqual(refs(b), before)
                result = update()
                self.assertFalse(result["acknowledged"])
                self.assertEqual(update(), result)
            self.assertEqual(w.status(tenant)["generation"], 1)
        else:
            cfg.replicate_candidate(a, b, api, self.f.witness_pub, tenant, self.f.config_pub,
                                    self.f.age[0], self.f.age[1], digest(second["refs"]))
        commit(challenge(alias))
        self.assertEqual(load(b, self.f.age[1])["account"], changed)
        self.assertEqual(load(a, self.f.age[0])["version"], 2)
        self.assertIsNone(w.status(tenant).get("writerFence"))
        if dynamic:
            prior=load(a,self.f.age[0])
            updated=dict(changed,plan="plus" if changed["plan"]!="plus" else "pro")
            @contextmanager
            def update_open(host,request):
                self.assertEqual(request["action"],"update-source")
                proof=cfg.update_source(a,api,self.f.witness_pub,request["challenge"],tenant,
                    self.f.config_pub,self.f.config_key,self.f.age[0],keys["sync"],request["expectedVersion"],
                    request["previousDigest"],request["technical"],request["account"],clock=lambda:now)
                export.clear()
                export.update(proof["payload"]["refs"])
                yield proof
            def update_receive(host,request):
                self.assertEqual(request["action"],"update-target")
                with patch.dict(os.environ,env):
                    return cfg.update_target(b,api,self.f.witness_pub,request["challenge"],tenant,
                        self.f.config_pub,self.f.age[1],keys["history"],request["sourceProof"],clock=lambda:now)
            def run_update(account=updated,receive=update_receive):
                return account_coordinator.update(api,api,host_config,tenant,alias,self.f.witness_pub,
                    prior["version"],digest(prior),technical,account,clock=lambda:now,
                    open_source=update_open,receive=receive)
            def lost_target(host,request):
                update_receive(host,request)
                raise RecoveryError("fixture_lost_target_ack")
            with patch.object(account_coordinator,"host_command",return_value=["ssh"]):
                with self.assertRaisesRegex(RecoveryError,"fixture_lost_target_ack"):
                    run_update(receive=lost_target)
                with self.assertRaisesRegex(RecoveryError,"config_update_retry_conflict"):
                    run_update(account=changed)
                outcome=run_update()
                self.assertEqual(outcome["generation"],3)
                self.assertEqual(run_update(receive=read_remote),outcome)
                self.assertEqual(load(b,self.f.age[1])["account"],updated)
                self.assertEqual(load(a,self.f.age[0]),load(b,self.f.age[1]))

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
