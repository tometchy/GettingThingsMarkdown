import hashlib
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
import witness_api as api
import witness_client as client
import recovery_crypto as crypto
from anchored_git import current, git, MAIN
from provider_migration import retention_digest
from git_integrity import refs, stage_rebuild
from diagnose_replicas import diagnose, stage_candidate

TENANT="gtm-"+"a"*32


class Fake:
    def __init__(self):
        self.state = {"generation":7,"revision":9,"anchorDigest":"x","repair":None,"challenge":None,
                      "refs":{},"trustDigest":"f"*64,
                      "retentionHolds":{"b"*32:{"intent":{"pathDigest":"a"*64,"state":"pending"},
                          "protectedSinceUnix":None,"notBeforeUnix":None}}}

    def status(self, tenant):
        return self.state

    def challenge(self,*args):
        return {"challenge":list(args)}


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.run_openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                         "-subj","/CN=CI CA","-keyout","ca.key","-out","ca.crt",
                         "-addext","basicConstraints=critical,CA:TRUE",
                         "-addext","keyUsage=critical,keyCertSign,cRLSign",
                         "-addext","subjectKeyIdentifier=hash")
        for name in ("server","coordinator","retention","alias","host","other"):
            self.run_openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,
                             "-keyout",name+".key","-out",name+".csr")
            ext=self.root/(name+".ext")
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n" + ("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if name=="server" else "extendedKeyUsage=clientAuth\n"))
            self.run_openssl("x509","-req","-in",name+".csr","-CA","ca.crt","-CAkey","ca.key",
                             "-CAcreateserial","-days","1","-extfile",name+".ext","-out",name+".crt")
        der=ssl.PEM_cert_to_DER_cert((self.root/"coordinator.crt").read_text())
        fingerprint=hashlib.sha256(der).hexdigest()
        tls=api.tls_context(self.root/"server.crt",self.root/"server.key",self.root/"ca.crt")
        retention_fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root/"retention.crt").read_text())).hexdigest()
        alias_fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root/"alias.crt").read_text())).hexdigest()
        host_fp=hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root/"host.crt").read_text())).hexdigest()
        self.fake=Fake()
        self.fake.store=None
        self.server=api.make_server(("127.0.0.1",0),tls,self.fake,{fingerprint},{retention_fp},{alias_fp},{host_fp})
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url="https://127.0.0.1:"+str(self.server.server_address[1])

    def run_openssl(self,*args):
        subprocess.run(["openssl",*args],cwd=self.root,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

    def connect(self,name):
        return client.Client(self.url,str(self.root/"ca.crt"),str(self.root/(name+".crt")),str(self.root/(name+".key")))

    def test_authenticated_coordinator(self):
        c=self.connect("coordinator")
        self.assertEqual(c.call({"tenant":TENANT,"action":"status"})["generation"],7)
        result=c.call({"tenant":TENANT,"action":"challenge","kind":"anchor","targetRole":None,"targetPvcUid":None})
        self.assertEqual(result["challenge"][0],TENANT)

    def test_real_mtls_status_drives_git_diagnosis_and_staging(self):
        # Real mTLS API transport, signed synthetic witness state and real Git.
        # Full retention contents must not be sent over the status API.
        a, b = self.root/"a.git", self.root/"b.git"
        subprocess.run(["git","init","--bare",str(a)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        tree=git(a,"mktree",data=b"").decode().strip()
        base=git(a,"commit-tree",tree,"-m","base").decode().strip()
        for branch in ("main","gtm-tenant","gtm-vault","gtm-mail"):
            git(a,"update-ref","refs/heads/"+branch,base)
        git(a,"symbolic-ref","HEAD",MAIN)
        manifest=refs(a)
        stage_rebuild(str(a),b,manifest,30)
        self.run_openssl("genpkey","-algorithm","ED25519","-out","witness.key")
        self.run_openssl("pkey","-in","witness.key","-pubout","-out","witness.pub")
        body={"schema":1,"kind":"generation","tenant":TENANT,"generation":7,
              "previousDigest":"e"*64,"refsDigest":crypto.digest(manifest),"committedUnix":123}
        self.fake.state.update(refs=manifest,anchor=crypto.sign(body,self.root/"witness.key"),
            anchorDigest=crypto.digest(body),
            writerFence={"phase":"frozen","epoch":1,
                         "freeze":{"plan":None,"proofs":{"sync":{},"history":{}}}})
        c=self.connect("coordinator")
        pub=self.root/"witness.pub"
        payload=c.call({"tenant":TENANT,"action":"status"})
        self.assertEqual(payload["refs"],manifest)
        self.assertEqual(payload["retentionDigest"],retention_digest(self.fake.state))
        self.assertNotIn("retentionHolds",payload)
        self.assertNotIn("retentionCanceledIntents",payload)
        self.assertEqual(current(c,pub,TENANT)[0],body)
        self.assertEqual(diagnose(a,b,c,pub,TENANT)["state"],"anchored_equal")
        candidate=git(a,"commit-tree",tree,"-p",base,"-m","ahead").decode().strip()
        git(a,"update-ref",MAIN,candidate,base)
        plan=diagnose(a,b,c,pub,TENANT)
        self.assertEqual(plan["state"],"candidate_unreplicated")
        # A retention-only change must invalidate the reviewed candidate.
        self.fake.state["retentionIncidentUntilUnix"]=999
        fresh=diagnose(a,b,c,pub,TENANT)
        self.assertNotEqual(fresh["candidateDigest"],plan["candidateDigest"])
        with self.assertRaisesRegex(crypto.RecoveryError,"candidate_review_changed"):
            stage_candidate(a,b,c,pub,TENANT,self.root/"stage.git",plan["candidateDigest"])
        result=stage_candidate(a,b,c,pub,TENANT,self.root/"stage.git",fresh["candidateDigest"])
        self.assertEqual(result["state"],"candidate_staged")
        self.assertEqual(refs(self.root/"stage.git"),refs(a))
        self.assertEqual(refs(b),manifest)
        self.assertFalse(result["activationAllowed"])

    def test_explicit_missing_status_is_not_any_conflict(self):
        c=self.connect("coordinator")
        def missing(tenant):
            raise crypto.RecoveryError("witness_state_missing")
        self.fake.status=missing
        self.assertIsNone(c.call({"action":"status","tenant":TENANT},missing_ok=True))
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
            c.call({"action":"status","tenant":TENANT})
        def corrupt(tenant):
            raise crypto.RecoveryError("invalid_witness_state_or_trust_change")
        self.fake.status=corrupt
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
            c.call({"action":"status","tenant":TENANT},missing_ok=True)

    def test_other_valid_certificate_denied(self):
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
            self.connect("other").call({"tenant":TENANT,"action":"status"})

    def test_retention_certificate_has_only_retention_scope(self):
        c=self.connect("retention")
        result=c.call({"tenant":TENANT,"action":"retention-intent-status",
                       "holdId":"b"*32,"pathDigest":"a"*64})
        self.assertFalse(result["purgeAllowed"])
        for action in ("status","writer-permit","freeze-writers","anchor","ticket","reserve-retention",
                       "frozen-anchor-challenge","frozen-anchor-commit"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                c.call({"tenant":TENANT,"action":action})

    def test_alias_scope_and_fail_closed_without_quorum(self):
        alias="e-"+"a"*52
        for name in ("coordinator", "retention", "other"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                self.connect(name).call({"action":"alias-status","alias":alias})
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                self.connect(name).call({"action":"alias-reserve","alias":alias,"tenant":TENANT})
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                self.connect(name).call({"action":"auth-admit","alias":alias,"source":"a"*64})
        c=self.connect("alias")
        for action in ("status","anchor","writer-permit","retention-intent-open","initialize","account-enroll"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                c.call({"action":action,"tenant":TENANT})
        for request in ({"action":"alias-status","alias":alias},
                        {"action":"alias-status","alias":"user@example.invalid"},
                        {"action":"alias-reserve","alias":alias,"tenant":TENANT},
                        {"action":"alias-reserve","alias":alias,"tenant":TENANT,"email":"test@example.invalid"},
                        {"action":"auth-admit","alias":alias,"source":"a"*64},
                        {"action":"auth-admit","alias":alias,"source":"192.0.2.1"}):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
                c.call(request)

    def test_account_host_certificate_status_and_narrow_initial_permit_scope(self):
        c=self.connect("host")
        self.assertEqual(c.call({"action":"status","tenant":TENANT})["generation"],7)
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
            c.call({"action":"alias-status","alias":"e-"+"a"*52})
        for action in ("alias-reserve","auth-admit","account-enroll","challenge","anchor","writer-permit",
                       "freeze-writers","retention-intent-open"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                c.call({"action":action,"tenant":TENANT,"alias":"e-"+"a"*52})

        # Only the role-host mTLS scope may even reach startup-permit
        # validation; the general coordinator cannot substitute its cert.
        for name in ("coordinator","retention","alias","other"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_403"):
                self.connect(name).call({"action":"account-startup-permit","tenant":TENANT,
                                         "role":"sync","evidence":{}})
        # The new action reaches validation but cannot authorize a static
        # tenant, unbound identity or missing role signature.
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
            c.call({"action":"account-startup-permit","tenant":TENANT,"role":"sync","evidence":{}})

    def test_frozen_anchor_commit_requires_explicit_review_digest(self):
        c=self.connect("coordinator")
        for value in (None,"bad","0"*63):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
                c.call({"tenant":TENANT,"action":"frozen-anchor-commit",
                        "challenge":{},"sync":{},"history":{},"expectedRefsDigest":value})

    def test_no_remote_genesis_or_activation(self):
        c=self.connect("coordinator")
        for action in ("initialize","activate","fence"):
            with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
                c.call({"tenant":TENANT,"action":action})
        with self.assertRaisesRegex(crypto.RecoveryError,"witness_http_409"):
            c.call({"tenant":TENANT,"action":"account-enroll","alias":"e-"+"a"*52,"allocations":{}})


if __name__=="__main__":
    unittest.main()
