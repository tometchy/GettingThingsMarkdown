"""Finalize an append-only Git generation after both writer stop proofs.

Offline development reference: no writes to either repository, no new
writer identity, no activation, no provider trust or routing changes.
Reuses the existing replica attestation and anchor transaction.
"""
import secrets

from recovery_crypto import digest, sign, verify
from recovery_witness import require, ROLES, advance_account_watermark
from provider_migration import snapshot, EVIDENCE_AGE

TTL=3600


def challenge(w,tenant):
    with w.transaction(tenant) as s:
        snap=snapshot(s,frozen=True)
        now=w.now()
        fr=s["writerFence"]["freeze"]
        require(now>=fr["challenge"]["notBeforeUnix"]
                and all(now>=proof["payload"]["verifiedUnix"] for proof in fr["proofs"].values()),
                "final_anchor_before_stop")
        # Stateless signed challenge: no extra mutation or storage. The
        # generation and freeze/retention digests make replay fail closed.
        return sign({"schema":1,"kind":"anchor","purpose":"frozen_final_anchor",
                     "tenant":tenant,"nonce":secrets.token_hex(32),
                     "generation":snap["generation"],"anchorDigest":snap["anchorDigest"],
                     "previousRefs":snap["refs"],"trustDigest":snap["trustDigest"],
                     "epoch":snap["epoch"],"freezeDigest":snap["freezeDigest"],
                     "retentionDigest":snap["retentionDigest"],
                     "issuedUnix":now,"expiresUnix":now+TTL,
                     "targetRole":None,"targetPvcUid":None},w.key)


def finalize(w,tenant,envelope,sync,history,*,apply=False,expected_refs_digest=None):
    ch=verify(envelope,w.key,private=True)
    require(isinstance(ch,dict) and set(ch)=={"schema","kind","purpose","tenant","nonce",
            "generation","anchorDigest","previousRefs","trustDigest","epoch","freezeDigest",
            "retentionDigest","issuedUnix","expiresUnix","targetRole","targetPvcUid"}
            and type(ch["schema"]) is int and ch["schema"]==1
            and ch["kind"]=="anchor" and ch["purpose"]=="frozen_final_anchor"
            and ch["tenant"]==tenant and ch["targetRole"] is None and ch["targetPvcUid"] is None
            and type(ch["issuedUnix"]) is int and type(ch["expiresUnix"]) is int
            and ch["expiresUnix"]-ch["issuedUnix"]==TTL,
            "invalid_final_anchor_challenge")
    with w.transaction(tenant) as s:
        snap=snapshot(s,frozen=True)
        now=w.now()
        require(ch["issuedUnix"]<=now<ch["expiresUnix"]
                and ch["previousRefs"]==snap["refs"]
                and all(ch[k]==snap[k] for k in ("generation","anchorDigest","trustDigest",
                                                "epoch","freezeDigest","retentionDigest")),
                "final_anchor_challenge_stale")
        # Deliberately not installed in s.challenge: the ordinary anchor
        # endpoint cannot consume this challenge or bypass frozen checks.
        scan_state={**s,"challenge":ch}
        a=w.evidence(scan_state,"sync",sync)
        b=w.evidence(scan_state,"history",history)
        require(a==b,"replicas_disagree")
        if expected_refs_digest is not None:
            require(digest(a)==expected_refs_digest,"final_anchor_review_changed")
        require(all(now-e["payload"]["verifiedUnix"]<=EVIDENCE_AGE
                    for e in (sync,history)),"final_anchor_evidence_stale")
        # Identical checks and retention confirmation as normal anchor.
        # No head rewrites: ancestry is independently verified by both
        # trusted replica-side agents. Existing protected refs immutable.
        for ref,oid in s["refs"].items():
            require(ref in a and (ref.startswith("refs/heads/") or a[ref]==oid),
                    "protected_ref_changed")
        generation=s["generation"]+1
        from retention_protection import record_anchor
        import copy
        proposed=copy.deepcopy(s)
        # Both signed scan payloads are already authenticated by w.evidence.
        advance_account_watermark(w, proposed, a, sync["payload"], history["payload"])
        record_anchor(proposed,a,generation,now)
        record={"schema":1,"kind":"generation","tenant":tenant,"generation":generation,
                "previousDigest":s["anchorDigest"],"refsDigest":digest(a),"committedUnix":now}
        anchored=sign(record,w.key)
        if apply:
            # Commit once in existing CAS/watermark or file lock. Preserve
            # stop proofs, old enrollment, epoch, leases, and trust digest.
            proposed.update(generation=generation,refs=a,anchorDigest=digest(record),anchor=anchored)
            s.update(proposed)
        return {"state":"frozen_final_anchor_committed" if apply else "frozen_final_anchor_validated",
                "generation":generation,"refsChanged":a!=snap["refs"],
                "anchorDigest":digest(record),"activationAllowed":False,
                "sourceDeletionAllowed":False}
