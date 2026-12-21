"""Frozen, offline provider trust handoff reference.

This commits only a replacement trust digest in existing signed witness
state. It deliberately leaves both writers frozen and their original
enrollments intact. There is no production activation or retirement.
"""
from recovery_crypto import digest, sign
from recovery_witness import require, ROLES
from provider_migration import inspect, snapshot, check_target, verify_candidate


def scan_challenge(w,tenant,envelope):
    p=inspect(envelope,w.key,w.now(),private=True)
    with w.transaction(tenant) as s:
        validate(w,tenant,s,p)
        return sign(challenge(p),w.key)


def challenge(p):
    # Existing replica_evidence CLI understands this signed anchor
    # challenge. It is NOT stored as an ordinary witness anchor request.
    return {"schema":1,"kind":"anchor","tenant":p["tenant"],
            "nonce":digest(p),"generation":p["generation"],
            "anchorDigest":p["anchorDigest"],"previousRefs":p["refs"],
            "issuedUnix":p["issuedUnix"],"expiresUnix":p["expiresUnix"],
            "targetRole":None,"targetPvcUid":None}


def validate(w,tenant,s,p):
    current=snapshot(s,frozen=True)
    require(p["kind"]=="provider_migration_frozen" and p["tenant"]==tenant
            and p["issuedUnix"]<=w.now()<p["expiresUnix"]
            and all(p.get(k)==v for k,v in current.items()),"frozen_migration_plan_stale")
    role=p["role"]
    other="history" if role=="sync" else "sync"
    require(p["oldCloud"]==w.trust(tenant, s)[role]["cloud"]
            and p["survivingCloud"]==w.trust(tenant, s)[other]["cloud"],
            "migration_source_changed")
    check_target(w,tenant,s,role,p["target"])
    freeze=s["writerFence"]["freeze"]
    require(p["issuedUnix"]>=freeze["challenge"]["notBeforeUnix"]
            and all(p["issuedUnix"]>=proof["payload"]["verifiedUnix"]
                    for proof in freeze["proofs"].values()),
            "migration_plan_before_writer_stop")


def commit(w,tenant,envelope,old_sync,old_history,candidate,new_cfg,*,apply=False):
    """Validate or explicitly commit a frozen DEVELOPMENT trust handoff.

    Caller must keep both old and new configs available until durable
    commit is known, and independently verify target inventory and actual
    frozen volumes. No production path. The original cfg remains in
    memory; after commit it cannot read/mutate this tenant.
    """
    p=inspect(envelope,w.key,w.now(),private=True)
    with w.transaction(tenant) as s:
        validate(w,tenant,s,p)
        require(s.get("accountEnrollment") is None, "dynamic_account_trust_handoff_not_supported")
        role,target=p["role"],p["target"]
        other="history" if role=="sync" else "sync"
        require(set(new_cfg)==set(w.cfg) and all(new_cfg[t]==w.cfg[t] for t in w.cfg if t!=tenant),
                "migration_unrelated_tenant_config_changed")
        require(set(new_cfg[tenant])==set(ROLES)
                and new_cfg[tenant][other]==w.trust(tenant, s)[other],
                "migration_surviving_replica_changed")
        entry=new_cfg[tenant][role]
        require(entry["cloud"]==target["cloud"] and entry["sourceUrl"]==target["sourceUrl"]
                and entry["fingerprint"]==target["publicKeyFingerprint"],
                "migration_new_config_mismatch")
        # Both old independently signed scans must match EXACTLY the
        # existing committed anchor, not simply be append-only. Thus a
        # lagging anchor is a blocker, never permission to lose commits.
        ch=challenge(p)
        scan_state={**s,"challenge":ch}
        a=w.evidence(scan_state,"sync",old_sync)
        b=w.evidence(scan_state,"history",old_history)
        require(a==b==s["refs"],"migration_final_anchor_mismatch")
        from provider_migration import EVIDENCE_AGE
        require(all(w.now()-e["payload"]["verifiedUnix"]<=EVIDENCE_AGE
                    for e in (old_sync,old_history)),"migration_old_scan_stale")
        verify_candidate(p,candidate,entry["publicKey"],w.now())
        new_digest=digest({r:{k:v[k] for k in ("cloud","sourceUrl","fingerprint")}
                           for r,v in new_cfg[tenant].items()})
        require(new_digest!=s["trustDigest"],"migration_trust_unchanged")
        record={"schema":1,"kind":"provider_trust_handoff","tenant":tenant,"role":role,
                "generation":s["generation"],"anchorDigest":s["anchorDigest"],
                "epoch":s["writerFence"]["epoch"],"oldTrustDigest":s["trustDigest"],
                "newTrustDigest":new_digest,"planDigest":digest(p),
                "freezeDigest":p["freezeDigest"],"retentionDigest":p["retentionDigest"],
                "oldScanDigests":{r:digest(e) for r,e in (("sync",old_sync),("history",old_history))},
                "candidateDigest":digest(candidate),"target":target,
                "committedUnix":w.now(),"activationAllowed":False,
                "sourceDeletionAllowed":False}
        if apply:
            # One atomic signed state transition under existing lock/CAS
            # and watermark. Never mutate w.cfg, clear holds, reset
            # generation, re-enroll, issue permits or remove stop proofs.
            s["trustDigest"]=new_digest
            s["providerHandoff"]=sign(record,w.key)
        return {"state":"trust_handoff_committed_frozen" if apply else "trust_handoff_validated",
                "record":record,"activationAllowed":False,"sourceDeletionAllowed":False}
