"""Real etcd quorum/CAS test; disposable loopback cluster only."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"server/integrity"))
from witness_etcd import EtcdStore
from recovery_crypto import RecoveryError, sign, canonical, decode
from account_alias import (reserve, status, RESERVATION_SECONDS,
                           REGISTRATION_BUDGET_KEY, REGISTRATION_LIMIT, REGISTRATION_WINDOW_SECONDS)
from witness_watermark import WatermarkedStore
import writer_fence
from recovery_witness import Witness, config

TENANT="gtm-"+"e"*32
OTHER="gtm-"+"f"*32
GUARDED="gtm-"+"d"*32


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--endpoint",action="append",required=True)
    p.add_argument("--stop",action="append",required=True)
    a=p.parse_args()
    store=EtcdStore(a.endpoint,insecure_test=True,timeout=3)
    for _ in range(30):
        try:
            store.read(TENANT)
            break
        except RecoveryError:
            time.sleep(1)
    else:
        raise RuntimeError("etcd not ready")
    assert store.read(TENANT)==(None,0)
    assert store.cas(TENANT,0,b"first")
    raw,rev=store.read(TENANT)
    assert raw==b"first"
    assert not store.cas(TENANT,0,b"wrong")
    with ThreadPoolExecutor(max_workers=5) as pool:
        results=list(pool.map(lambda i:store.cas(TENANT,rev,str(i).encode()),range(5)))
    assert sum(results)==1
    assert not store.cas(TENANT,rev,b"stale")
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        keys={}
        for role in ("witness","sync","history"):
            key,pub=root/(role+".key"),root/(role+".pub")
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True)
            subprocess.run(["openssl","pkey","-in",str(key),"-pubout","-out",str(pub)],check=True)
            keys[role]=(key,pub)
        c=root/"config.json"
        c.write_text(json.dumps({"tenants":{OTHER:{role:{"cloud":role,"publicKey":str(keys[role][1]),
            "sourceUrl":"https://"+role+".example.invalid/repo.git"} for role in ("sync","history")}}}))
        cfg=config(c,keys["witness"][0])
        w1=Witness(None,cfg,keys["witness"][0],store=store)
        w2=Witness(None,cfg,keys["witness"][0],store=EtcdStore(a.endpoint,insecure_test=True,timeout=3))
        w1.initialize(OTHER)
        assert w2.status(OTHER)["generation"]==0
        def challenge(w):
            try:
                w.challenge(OTHER,"anchor")
                return True
            except RecoveryError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sum(pool.map(challenge,[w1,w2]))==1
        assert w1.status(OTHER)["challenge"]==w2.status(OTHER)["challenge"]
        # Alias coordination before tenant enrollment uses the same real etcd
        # quorum and independent watermark, not a database of account records.
        alias="e-"+"a"*52
        alias_journal=root/"alias-watermark"
        alias_journal.mkdir(mode=0o700)
        now=[1700000000]
        aw= Witness(None,cfg,keys["witness"][0],clock=lambda:now[0],
                    store=WatermarkedStore(store,alias_journal))
        aw2=Witness(None,cfg,keys["witness"][0],clock=lambda:now[0],
                    store=WatermarkedStore(EtcdStore(a.endpoint,insecure_test=True,timeout=3),alias_journal))
        assert status(aw,alias)=={"state":"unreserved","routingAllowed":False}
        def attempt(item):
            w, tenant=item
            try:
                return reserve(w,alias,tenant)
            except RecoveryError as exc:
                assert str(exc) in ("account_alias_reserved","account_alias_cas_conflict",
                                    "account_registration_admission_busy",
                                    "account_registration_admission_uncertain"),str(exc)
                return None
        # Both alias candidates are genuinely unenrolled. OTHER already
        # has unwatermarked test state; it must not be used as a bootstrap
        # identity in a separate guarded domain.
        alias_a, alias_b = "gtm-" + "c"*32, "gtm-" + "d"*32
        assert alias_a not in cfg and alias_b not in cfg
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts=list(pool.map(attempt,[(aw,alias_a),(aw2,alias_b)]))
        assert sum(x is not None for x in attempts)==1
        winner=next(x for x in attempts if x is not None)
        loser=alias_b if winner["tenant"]==alias_a else alias_a
        assert winner["state"]=="pending" and not winner["routingAllowed"]
        before_alias=store.read(alias)
        assert reserve(aw2,alias,winner["tenant"])==winner
        assert store.read(alias)==before_alias
        now[0]+=RESERVATION_SECONDS
        assert status(aw,alias)["state"]=="expired_pending"
        assert attempt((aw2,loser)) is None
        assert reserve(aw,alias,winner["tenant"])["state"]=="expired_pending"
        assert store.read(alias)==before_alias
        # Even a valid witness signature cannot substitute the owner of the
        # exact opaque alias at a higher etcd revision.
        previous=decode(before_alias[0])["payload"]
        assert store.cas(alias,before_alias[1],canonical(sign({**previous,"tenant":loser},keys["witness"][0])))
        try:
            status(aw2,alias)
        except RecoveryError as exc:
            assert str(exc)=="witness_state_rollback_or_substitution",str(exc)
        else:
            raise AssertionError("alias substitution accepted")
        assert store.cas(alias,store.read(alias)[1],before_alias[0])
        assert status(aw2,alias)["tenant"]==winner["tenant"]
        before_alias=store.read(alias)
        # Dynamic trust genesis uses the same real etcd/watermark CAS and
        # can be reloaded by a fresh witness with no per-tenant config.
        import base64
        from account_enrollment import authorities
        from recovery_crypto import public_der
        from witness_api import dispatch
        dynamic_tenant, dynamic_alias = "gtm-" + "9"*32, "e-" + "c"*51 + "q"
        authority_path = root/"account-authorities.json"
        authority_path.write_text(json.dumps({r: {"cloud": r, "publicKey": str(keys[r][1]),
            "sourceUrlTemplate": "https://" + r + ".example.invalid/{tenant}/repo.git"}
            for r in ("sync","history")}))
        trusted = authorities(authority_path,keys["witness"][0])
        def dynamic_witness(backend):
            return Witness(None,{},keys["witness"][0],clock=lambda:now[0],
                           store=WatermarkedStore(backend,alias_journal),account_authorities=trusted)
        dw1,dw2=dynamic_witness(store),dynamic_witness(EtcdStore(a.endpoint,insecure_test=True,timeout=3))
        reserve(dw1,dynamic_alias,dynamic_tenant)
        proofs={}
        for r in ("sync","history"):
            key=root/(r+"-tenant.key")
            subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(key)],check=True)
            age_key=root/(r+"-tenant.age")
            subprocess.run(["age-keygen","-o",str(age_key)],check=True,stderr=subprocess.DEVNULL)
            recipient=subprocess.check_output(["age-keygen","-y",str(age_key)]).decode().strip()
            proofs[r]=sign({"schema":1,"kind":"account_repo_allocation","tenant":dynamic_tenant,
                "alias":dynamic_alias,"role":r,"cloud":r,"pvcUid":r+"-data","nodeUid":r+"-node",
                "publicKeyDer":base64.b64encode(public_der(key,True)).decode(),
                "sourceUrl":trusted[r]["sourceUrlTemplate"].replace("{tenant}",dynamic_tenant),
                "ageRecipient":recipient,"issuedUnix":now[0],"emptyBareGit":True,"writersAbsent":True},keys[r][0])
        sync_claim={**proofs["sync"]["payload"],"schema":2,"livePvcUid":"sync-live"}
        proofs["sync"]=sign(sync_claim,keys["sync"][0])
        request={"action":"account-enroll","tenant":dynamic_tenant,"alias":dynamic_alias,"allocations":proofs}
        for invalid in ("sync-data","history-data"):
            bad={**proofs,"sync":sign({**sync_claim,"livePvcUid":invalid},keys["sync"][0])}
            try:
                dispatch(dw1,{**request,"allocations":bad})
                raise AssertionError("overlapping live PVC accepted")
            except RecoveryError as exc:
                assert str(exc)=="account_allocations_not_independent",str(exc)
        assert store.read(dynamic_tenant)==(None,0)
        def enroll(w):
            try:
                return dispatch(w,request)
            except RecoveryError as exc:
                assert str(exc)=="account_enrollment_cas_conflict",str(exc)
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(enroll,[dw1,dw2]))
        assert any(outcomes)
        enrolled=store.read(dynamic_tenant)
        assert dw2.status(dynamic_tenant)["generation"]==0
        assert dw2.status(dynamic_tenant)["accountEnrollment"]["allocations"]["sync"]["livePvcUid"]=="sync-live"
        assert dispatch(dw2,request)==next(x for x in outcomes if x is not None)
        assert store.read(dynamic_tenant)==enrolled
        assert status(dw2,dynamic_alias)["state"]=="pending"
        assert not dw2.cfg
        # Expensive anonymous operations share a separate bounded minute
        # ledger in the same quorum, not one durable key per client.
        from account_alias import (derive_auth_source, derive_alias, AUTH_BUDGET_KEY,
                                   AUTH_LIMIT, AUTH_SUBJECT_LIMIT, AUTH_WINDOW_SECONDS)
        source_key=b"z"*32
        assert derive_auth_source("192.0.2.1",source_key)==derive_auth_source("::ffff:192.0.2.1",source_key)
        assert derive_auth_source("2001:db8:1::1",source_key)==derive_auth_source("2001:db8:1::9",source_key)
        assert derive_auth_source("2001:db8:1::1",source_key)!=derive_auth_source("2001:db8:2::1",source_key)
        def auth_alias(i):
            return derive_alias(f"auth-{i}@example.test",source_key)
        def auth_source(i):
            return f"{i:064x}"
        def auth(w,al,source):
            return dispatch(w,{"action":"auth-admit","alias":al,"source":source})["state"]
        def auth_records():
            return decode(store.read(AUTH_BUDGET_KEY)[0])["payload"]["attempts"]
        for i in range(AUTH_SUBJECT_LIMIT):
            assert auth(aw if i%2 else aw2,auth_alias(i),auth_source(1))=="admitted"
        full_source=store.read(AUTH_BUDGET_KEY)
        assert auth(aw2,auth_alias(999),auth_source(1))=="rate_limited"
        assert store.read(AUTH_BUDGET_KEY)==full_source
        for i in range(AUTH_SUBJECT_LIMIT):
            assert auth(aw if i%2 else aw2,auth_alias(999),auth_source(i+2))=="admitted"
        assert auth(aw,auth_alias(999),auth_source(999))=="rate_limited"
        assert len(auth_records())==2*AUTH_SUBJECT_LIMIT
        while len(auth_records())<AUTH_LIMIT-1:
            i=len(auth_records())+1000
            assert auth(aw,auth_alias(i),auth_source(i))=="admitted"
        def last_auth(item):
            w,i=item
            try:
                return auth(w,auth_alias(i),auth_source(i))
            except RecoveryError as exc:
                assert str(exc) in ("auth_admission_busy","auth_admission_uncertain"),str(exc)
                return "blocked"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(last_auth,[(aw,2000),(aw2,2001)]))
        assert outcomes.count("admitted")==1
        assert len(auth_records())==AUTH_LIMIT
        assert auth(aw2,auth_alias(2002),auth_source(2002))=="rate_limited"
        full_auth=store.read(AUTH_BUDGET_KEY)
        assert store.cas(AUTH_BUDGET_KEY,full_auth[1],full_source[0])
        try:
            auth(aw,auth_alias(2003),auth_source(2003))
        except RecoveryError as exc:
            assert str(exc)=="witness_state_rollback_or_substitution",str(exc)
        else:
            raise AssertionError("rolled-back auth ledger accepted")
        assert store.cas(AUTH_BUDGET_KEY,store.read(AUTH_BUDGET_KEY)[1],full_auth[0])
        now[0]-=1
        try:
            auth(aw2,auth_alias(2003),auth_source(2003))
        except RecoveryError as exc:
            assert str(exc)=="auth_admission_clock_rollback",str(exc)
        else:
            raise AssertionError("auth ledger accepted backward clock")
        now[0]+=1+AUTH_WINDOW_SECONDS
        assert auth(aw2,auth_alias(2003),auth_source(2003))=="admitted"
        assert len(auth_records())==1
        now[0]-=AUTH_WINDOW_SECONDS
        print("PASS: real quorum bounded global, source and alias admission; normalized peers, last-slot race, rollback and rolling expiry")
        # All coordinators share one rolling allocation budget, even for
        # distinct aliases. No new alias may be created after exhaustion.
        from account_alias import derive_alias
        def budget():
            return decode(store.read(REGISTRATION_BUDGET_KEY)[0])["payload"]["attemptsUnix"]
        older_budget=store.read(REGISTRATION_BUDGET_KEY)[0]
        def candidate(i):
            return derive_alias(f"budget-{i}@example.test",b"b"*32), "gtm-"+f"{i+100:032x}"
        i=0
        while len(budget()) < REGISTRATION_LIMIT-1:
            al,tn=candidate(i)
            reserve(aw,al,tn)
            i+=1
        contenders=[candidate(i),candidate(i+1)]
        def admit(item):
            w,(al,tn)=item
            try:
                return reserve(w,al,tn)
            except RecoveryError as exc:
                assert str(exc) in ("account_registration_budget_exhausted",
                                    "account_registration_admission_busy",
                                    "account_registration_admission_uncertain"),str(exc)
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            admitted=list(pool.map(admit,zip((aw,aw2),contenders)))
        assert sum(x is not None for x in admitted)==1
        assert len(budget())==REGISTRATION_LIMIT
        full=store.read(REGISTRATION_BUDGET_KEY)
        denied=contenders[admitted.index(None)]
        assert status(aw2,denied[0])["state"]=="unreserved"
        assert admit((aw2,denied)) is None
        assert reserve(aw2,dynamic_alias,dynamic_tenant)["state"]=="pending"
        assert store.read(REGISTRATION_BUDGET_KEY)==full
        # A valid older signed counter cannot reopen the budget.
        assert store.cas(REGISTRATION_BUDGET_KEY,full[1],older_budget)
        try:
            reserve(aw, *candidate(i+2))
        except RecoveryError as exc:
            assert str(exc)=="witness_state_rollback_or_substitution",str(exc)
        else:
            raise AssertionError("rolled-back registration budget accepted")
        assert store.cas(REGISTRATION_BUDGET_KEY,store.read(REGISTRATION_BUDGET_KEY)[1],full[0])
        now[0]-=1
        try:
            reserve(aw2,*denied)
        except RecoveryError as exc:
            assert str(exc)=="account_registration_clock_rollback",str(exc)
        else:
            raise AssertionError("backward clock accepted for new reservation")
        now[0]+=1
        now[0]+=REGISTRATION_WINDOW_SECONDS
        assert reserve(aw2,*denied)["state"]=="pending"
        assert len(budget())==1
        assert status(aw2,alias)["state"]=="expired_pending"
        # Restore the fixture clock for the following enrollment retry
        # assertions; no further successful admissions at an older time.
        now[0]-=REGISTRATION_WINDOW_SECONDS
        print("PASS: real quorum rolling registration cap, cross-instance race, retry, rollback and expiry without alias reuse")
        before=store.read(OTHER)
        subprocess.run(["docker","stop",*a.stop],check=True,stdout=subprocess.DEVNULL)
        try:
            single=EtcdStore([a.endpoint[0]],insecure_test=True,timeout=3)
            try:
                single.read(OTHER)
            except RecoveryError:
                pass
            else:
                raise AssertionError("minority accepted linearizable read")
            try:
                single.cas(OTHER,before[1],b"minority")
            except RecoveryError:
                pass
            else:
                raise AssertionError("minority accepted transaction")
            minority=Witness(None,cfg,keys["witness"][0],
                store=WatermarkedStore(single,alias_journal))
            for operation in (lambda:status(minority,alias),
                              lambda:reserve(minority,"e-"+"b"*51+"q",loser),
                              lambda:auth(minority,auth_alias(3000),auth_source(3000)),
                              lambda:dispatch(dynamic_witness(single),request)):
                try:
                    operation()
                except RecoveryError:
                    pass
                else:
                    raise AssertionError("minority allowed alias operation")
        finally:
            subprocess.run(["docker","start",*a.stop],check=True,stdout=subprocess.DEVNULL)
        for _ in range(30):
            try:
                after=store.read(OTHER)
                break
            except RecoveryError:
                time.sleep(1)
        else:
            raise AssertionError("quorum did not return")
        assert after==before
        assert store.read(alias)==before_alias
        assert status(aw2,alias)["tenant"]==winner["tenant"]
        assert store.read(dynamic_tenant)==enrolled
        assert dispatch(dw2,request)["generation"]==0
        print("PASS: dynamic account trust quorum genesis, concurrent retry, restart and minority refusal")
        # Separate synthetic-time proof fixture using the actual dynamic
        # enrollment, replica keys and real watermarked quorum. No claim
        # of native stopped-state proof here; the HTTP E2E covers that.
        from recovery_crypto import digest, verify
        from recovery_witness import REQUIRED
        saved_now=now[0]
        now[0]=sync_claim["issuedUnix"]
        manifest={r:"1"*40 for r in REQUIRED}
        manifest["refs/heads/gtm-tenant"]="2"*40
        account={"version":1,"recordDigest":"a"*64,"previousConfig":None,"generation":1}
        def anchor_pair(purpose=None, checkpoint=None):
            envelope=dw1.challenge(dynamic_tenant,"anchor",alias=dynamic_alias,purpose=purpose)
            ch=verify(envelope,keys["witness"][1])
            evidence={}
            for role in ("sync","history"):
                data={"schema":1,"kind":"replica_scan","tenant":dynamic_tenant,"role":role,
                      "cloud":role,"challengeDigest":digest(ch),"refs":manifest,
                      "verifiedUnix":now[0],"appendOnlyVerified":True,"accountConfig":account}
                if checkpoint is not None:
                    data["syncCheckpoint"]=checkpoint
                evidence[role]=sign(data,root/(role+"-tenant.key"))
            return dw1.anchor(dynamic_tenant,evidence["sync"],evidence["history"])
        anchor_pair()
        now[0]+=1
        manifest["refs/heads/gtm-tenant"]="3"*40
        checkpoint={"engineVersion":"v2.1.7","payloadSha256":"b"*64,"homeDigest":"c"*64,
                    "markerDigest":"d"*64,"filesDigest":"e"*64,
                    "identitySha256":{n:"f"*64 for n in ("config.xml","cert.pem","key.pem")},
                    "deviceId":"-".join(["AAAAAAA"]*8),"folderId":"notes"}
        anchor_pair("account_sync_checkpoint",checkpoint)
        sealed=dw2.status(dynamic_tenant)
        binding=writer_fence.account_handoff_binding(sealed,keys["witness"][1])
        assert binding["checkpointDigest"]==digest(checkpoint)
        def handoff_proofs(at):
            return {role:sign({"schema":1,"kind":"account_handoff_role_ready",**binding,
                "role":role,"allocationDigest":digest(sealed["accountEnrollment"]["allocations"][role]),
                "nativeReady":True,"verifiedUnix":at},root/(role+"-tenant.key"))
                for role in ("sync","history")}
        first_pair=handoff_proofs(now[0])
        first=writer_fence.prepare_account_handoff(dw1,dynamic_tenant,first_pair)
        before_refresh=store.read(dynamic_tenant)
        now[0]+=1
        assert writer_fence.prepare_account_handoff(dw2,dynamic_tenant,handoff_proofs(now[0]))==first
        assert store.read(dynamic_tenant)==before_refresh
        now[0]+=writer_fence.STOP_EVIDENCE_TTL
        for rejected in (first_pair,handoff_proofs(now[0]+writer_fence.CLOCK_SKEW+1)):
            try:
                writer_fence.prepare_account_handoff(dw2,dynamic_tenant,rejected)
            except RecoveryError as exc:
                assert str(exc)=="account_handoff_role_proof_mismatch_or_stale",str(exc)
            else:
                raise AssertionError("stale or future handoff proof accepted")
            assert store.read(dynamic_tenant)==before_refresh
        refreshed_pair=handoff_proofs(now[0])
        refreshed=writer_fence.prepare_account_handoff(dw2,dynamic_tenant,refreshed_pair)
        assert refreshed!=first
        assert verify(refreshed,keys["witness"][1])["proofs"]==refreshed_pair
        confirmed=dw1.status(dynamic_tenant)
        assert confirmed["accountHandoff"]==refreshed and confirmed.get("writerFence") is None
        assert confirmed["anchor"]==sealed["anchor"] and confirmed["accountWatermark"]==sealed["accountWatermark"]
        after_refresh=store.read(dynamic_tenant)
        assert after_refresh[1]>before_refresh[1]
        assert writer_fence.prepare_account_handoff(dw1,dynamic_tenant,refreshed_pair)==refreshed
        assert store.read(dynamic_tenant)==after_refresh
        now[0]-=writer_fence.CLOCK_SKEW+1
        try:
            writer_fence.prepare_account_handoff(dw1,dynamic_tenant,handoff_proofs(now[0]))
        except RecoveryError as exc:
            assert str(exc)=="account_handoff_clock_rollback",str(exc)
        else:
            raise AssertionError("backward witness clock accepted")
        assert store.read(dynamic_tenant)==after_refresh
        now[0]+=writer_fence.CLOCK_SKEW+1
        def close_proofs(receipt,at):
            return {role:sign({"schema":1,"kind":"account_handoff_role_closed",**binding,
                "role":role,"allocationDigest":digest(sealed["accountEnrollment"]["allocations"][role]),
                "nativeReady":True,"receiptDigest":digest(receipt),"verifiedUnix":at},
                root/(role+"-tenant.key")) for role in ("sync","history")}
        def close(receipt,proofs):
            return writer_fence.close_account_handoff(dw2,dynamic_tenant,digest(receipt),proofs)
        fresh_close=close_proofs(refreshed,now[0])
        for receipt,proofs in ((first,close_proofs(first,now[0])),
                               (refreshed,refreshed_pair),
                               (refreshed,{"sync":fresh_close["history"],"history":fresh_close["sync"]}),
                               (refreshed,close_proofs(refreshed,now[0]-writer_fence.STOP_EVIDENCE_TTL-1))):
            try:
                close(receipt,proofs)
            except RecoveryError:
                pass
            else:
                raise AssertionError("invalid handoff cancellation accepted")
            assert store.read(dynamic_tenant)==after_refresh
        closed=close(refreshed,fresh_close)
        after_close=store.read(dynamic_tenant)
        assert after_close[1]>after_refresh[1]
        assert dw1.status(dynamic_tenant)["accountHandoffClosed"]==closed
        assert dw1.status(dynamic_tenant).get("accountHandoff") is None
        assert close(refreshed,fresh_close)==closed
        assert store.read(dynamic_tenant)==after_close
        for rejected in (refreshed_pair,handoff_proofs(now[0]+writer_fence.CLOCK_SKEW)):
            try:
                writer_fence.prepare_account_handoff(dw1,dynamic_tenant,rejected)
            except RecoveryError as exc:
                assert str(exc)=="account_handoff_proof_before_close",str(exc)
            else:
                raise AssertionError("closed handoff replayed")
            assert store.read(dynamic_tenant)==after_close
        now[0]+=writer_fence.CLOCK_SKEW+1
        reopened=writer_fence.prepare_account_handoff(dw1,dynamic_tenant,handoff_proofs(now[0]))
        assert reopened!=refreshed
        after_reopen=store.read(dynamic_tenant)
        try:
            close(refreshed,fresh_close)
        except RecoveryError:
            pass
        else:
            raise AssertionError("old cancellation removed new receipt")
        assert store.read(dynamic_tenant)==after_reopen
        plan={"namespaceUid":"ci-ns","roles":{},"runtimeCredentialsDigest":"a"*64}
        for role in ("sync","history"):
            a=sealed["accountEnrollment"]["allocations"][role]
            claims={role+"-data":{"pvcUid":a["pvcUid"],"pvUid":role+"-data-pv"}}
            if role=="sync":
                claims["sync-live"]={"pvcUid":a["livePvcUid"],"pvUid":"sync-live-pv"}
            names=("gtmd-sync-runtime","gtmd-sync-ca") if role=="sync" else ("gtmd-history-runtime","gtmd-history-tls")
            plan["roles"][role]={"nodeUid":a["nodeUid"],"claims":claims,"workloadDigest":digest(role),
                                 "configUids":{name:name+"-uid" for name in names}}
        def admission_proofs(at,selected=plan):
            return {role:sign({"schema":1,"kind":"account_handoff_role_admission",**binding,
                "role":role,"allocationDigest":digest(sealed["accountEnrollment"]["allocations"][role]),
                "nativeReady":True,"receiptDigest":digest(reopened),"planDigest":digest(selected),
                "verifiedUnix":at},root/(role+"-tenant.key")) for role in ("sync","history")}
        admission=admission_proofs(now[0])
        def reserve_admission_test(w,proofs=admission,selected=plan,receipt=reopened):
            return writer_fence.reserve_account_admission(w,dynamic_tenant,digest(receipt),selected,proofs)
        wrong_plan={**plan,"namespaceUid":"wrong-ns"}
        for attempt in (lambda:reserve_admission_test(dw1,receipt=refreshed),lambda:reserve_admission_test(dw1,refreshed_pair),
                        lambda:reserve_admission_test(dw1,selected=wrong_plan),
                        lambda:reserve_admission_test(dw1,admission_proofs(now[0]-writer_fence.STOP_EVIDENCE_TTL-1))):
            try:
                attempt()
            except RecoveryError:
                pass
            else:
                raise AssertionError("invalid admission reservation accepted")
            assert store.read(dynamic_tenant)==after_reopen
        close(reopened,close_proofs(reopened,now[0]))
        try:
            reserve_admission_test(dw2)
        except RecoveryError:
            pass
        else:
            raise AssertionError("closed handoff admitted")
        assert dw1.challenge(dynamic_tenant,"anchor",alias=dynamic_alias)["payload"]["purpose"]=="account_pre_enrollment"
        now[0]=saved_now
        print("PASS: account handoff cancellation, exact retry, old proof rejection, new receipt and ordinary challenge")
        print("PASS: account handoff exact retry, expired receipt refresh, signed stale/future proof and clock rollback rejection on real quorum")
        print("PASS: watermarked alias reservation race, retry, expiry without reuse, substitution and minority refusal")
        print("PASS: real three-member etcd CAS, concurrent witnesses, minority refuses reads/writes, recovery preserves signed state")
        # Independent directory is outside the disposable etcd cluster.
        # Replace its current signed value with an older VALID signed state
        # at a higher etcd revision: mod_revision alone cannot detect this.
        journal=root/"watermark"
        journal.mkdir(mode=0o700)
        guarded=WatermarkedStore(store,journal)
        guarded_cfg={GUARDED:cfg[OTHER]}
        w=Witness(None,guarded_cfg,keys["witness"][0],store=guarded)
        w.initialize(GUARDED)
        identities={role:{"podUid":role+"-pod","nodeUid":role+"-node","pvcUids":[role+"-pvc"]}
                    for role in ("sync","history")}
        writer_fence.enroll(w,GUARDED,identities)
        old,rev=store.read(GUARDED)
        writer_fence.freeze(w,GUARDED,"ci-incident")
        frozen,new_rev=store.read(GUARDED)
        assert new_rev>rev and w.status(GUARDED)["writerFence"]["phase"]=="freezing"
        assert store.cas(GUARDED,new_rev,old)
        assert store.read(GUARDED)[1]>new_rev
        restarted=Witness(None,guarded_cfg,keys["witness"][0],store=WatermarkedStore(store,journal))
        request=sign({"schema":1,"kind":"writer_permit_request","tenant":GUARDED,
                      "role":"sync","epoch":1,"identity":identities["sync"],
                      "requestId":"ci-old-writer","issuedUnix":restarted.now()},keys["sync"][0])
        for action in (lambda:restarted.status(GUARDED),
                       lambda:writer_fence.permit(restarted,GUARDED,"sync",request)):
            try:
                action()
            except RecoveryError as exc:
                assert str(exc)=="witness_state_rollback_or_substitution",str(exc)
            else:
                raise AssertionError("rolled-back witness allowed action")
        # Recovery may use the exact known latest state, never an older one.
        assert store.cas(GUARDED,store.read(GUARDED)[1],frozen)
        assert restarted.status(GUARDED)["writerFence"]["phase"]=="freezing"
        print("PASS: external digest watermark blocks valid older signed state and old writer permit on real etcd, even with higher mod_revision")
        # Exact duplicate freeze is a read-only retry, not a new revision.
        before=store.read(GUARDED)
        writer_fence.freeze(restarted,GUARDED,"ci-incident")
        assert store.read(GUARDED)==before
        # Simulate losing the connection before the CAS, with a real etcd
        # backend underneath. The successor must survive process restart.
        extra="gtm-"+"c"*32
        class LostBefore:
            def read(self,tenant):
                return store.read(tenant)
            def cas(self,tenant,revision,raw):
                raise RecoveryError("simulated_transport_unknown")
        w3=Witness(None,{extra:cfg[OTHER]},keys["witness"][0],store=guarded)
        w3.initialize(extra)
        writer_fence.enroll(w3,extra,identities)
        prior=store.read(extra)
        lost=Witness(None,{extra:cfg[OTHER]},keys["witness"][0],store=WatermarkedStore(LostBefore(),journal))
        try:
            writer_fence.freeze(lost,extra,"lost-response")
        except RecoveryError:
            pass
        else:
            raise AssertionError("unexpected successful freeze")
        assert store.read(extra)==prior
        resumed=Witness(None,{extra:cfg[OTHER]},keys["witness"][0],store=WatermarkedStore(store,journal))
        assert resumed.status(extra)["writerFence"]["phase"]=="freezing"
        assert store.read(extra)[1]>prior[1]
        print("PASS: exact prepared freeze resumes on real etcd after lost transport; idempotent retry does not write")


if __name__=="__main__":
    main()
