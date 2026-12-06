#!/usr/bin/env python3
"""Provider-neutral migration preflight; no trust change or writer admission.

The existing witness signs an exact anchored snapshot and a proposed new
replica identity. An independent candidate host scrubs a staged Git repo
and signs evidence with its NEW key. Review against current witness state
is mandatory. No writes to live repos, no provisioning, no credential
transfer, no fencing or cutover authorization.
"""
import argparse
import json
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from recovery_crypto import RecoveryError, decode, digest, fingerprint, read, sign, verify
from recovery_witness import TENANT, ROLES, identifier, refmap, require
from git_integrity import IntegrityError
from physical_scrub import scrub

TTL=48*3600
EVIDENCE_AGE=3600
HASH=re.compile(r"[0-9a-f]{64}\Z")
TARGET_FIELDS={"cloud","sourceUrl","publicKeyFingerprint","pvcUids"}
BLOCKERS=["provider_independence_and_bound_mounts","final_anchor_and_writer_fencing",
          "role_state_and_routing","retention_and_trust_handoff","replacement_enrollment",
          "verified_cutover_and_old_replica_retirement"]


def hash_value(x):
    return isinstance(x,str) and bool(HASH.fullmatch(x))


def endpoint(value):
    require(isinstance(value,str) and len(value)<=2048 and all(32<ord(c)<127 for c in value),
            "invalid_migration_endpoint")
    u=urlsplit(value)
    require(u.scheme=="https" and u.hostname and not u.username and not u.password
            and not u.query and not u.fragment and u.path.startswith("/")
            and u.path!="/" and not u.hostname.endswith("."),
            "invalid_migration_endpoint")
    # Force validation of an explicitly supplied port.
    require(u.port is None or 1<=u.port<=65535,"invalid_migration_endpoint")
    return u.hostname.lower()


def target_config(target,role):
    require(isinstance(target,dict) and set(target)==TARGET_FIELDS
            and identifier(target["cloud"]) and hash_value(target["publicKeyFingerprint"]),
            "invalid_migration_target")
    endpoint(target["sourceUrl"])
    ids=target["pvcUids"]
    require(isinstance(ids,list) and len(ids)==(2 if role=="sync" else 1)
            and all(identifier(x) for x in ids) and ids==sorted(set(ids)),
            "invalid_migration_target_volumes")
    return target


def retention_digest(s):
    # Never expose paths, passwords, or private keys. A new intent, cancel,
    # hold or incident extension invalidates this diagnostic snapshot.
    return digest({k:s.get(k) for k in ("retentionHolds","retentionCanceledIntents",
                                      "retentionIncidentUntilUnix")})


def snapshot(s,*,frozen=False,retention_hash=None):
    f=s.get("writerFence")
    require(s["generation"]>0 and s["repair"] is None and s["challenge"] is None
            and isinstance(f,dict) and f["phase"]==("frozen" if frozen else "open")
            and s.get("providerHandoff") is None
            and type(f["epoch"]) is int and f["epoch"]>0,
            "migration_requires_frozen_anchor" if frozen else "migration_requires_current_open_anchor")
    if frozen:
        fr=f.get("freeze")
        require(isinstance(fr,dict) and fr.get("plan") is None
                and set(fr.get("proofs",{}))==set(ROLES),"migration_requires_both_stop_proofs_no_repair")
    require(hash_value(s["anchorDigest"]) and hash_value(s["trustDigest"]),
            "invalid_migration_anchor")
    # The mTLS status projection exposes only the retention digest; the
    # offline witness uses its own full retention records.
    if retention_hash is None:
        retention_hash=retention_digest(s)
    require(hash_value(retention_hash),"invalid_retention_digest")
    result={"generation":s["generation"],"anchorDigest":s["anchorDigest"],
            "trustDigest":s["trustDigest"],"epoch":f["epoch"],
            "refs":refmap(s["refs"]),"retentionDigest":retention_hash}
    if frozen:
        result["freezeDigest"]=digest(f["freeze"])
    return result


def check_target(w,tenant,s,role,target):
    require(role in ROLES,"invalid_migration_role")
    target_config(target,role)
    entries=w.trust(tenant, s)
    require(target["cloud"] not in {e["cloud"] for e in entries.values()}
            and endpoint(target["sourceUrl"]) not in {endpoint(e["sourceUrl"]) for e in entries.values()},
            "migration_target_not_distinct")
    require(target["publicKeyFingerprint"] not in
            {fingerprint(w.key,True),*(e["fingerprint"] for e in entries.values())},
            "migration_key_not_distinct")
    old_ids={uid for e in s["writerFence"]["writers"].values() for uid in e["pvcUids"]}
    require(not old_ids.intersection(target["pvcUids"]),"migration_volume_already_enrolled")


def plan(w,tenant,role,target,expected_generation,*,frozen=False):
    """Offline trusted operator only. Read current state, never enroll or reset."""
    with w.transaction(tenant) as s:
        current=snapshot(s,frozen=frozen)
        require(type(expected_generation) is int and expected_generation==current["generation"],
                "migration_generation_changed")
        check_target(w,tenant,s,role,target)
        now=w.now()
        payload={"schema":1,"kind":"provider_migration_frozen" if frozen else "provider_migration_preflight","tenant":tenant,
                 "role":role,"oldCloud":w.trust(tenant, s)[role]["cloud"],
                 "survivingCloud":w.trust(tenant, s)["history" if role=="sync" else "sync"]["cloud"],
                 "target":target,**current,"issuedUnix":now,"expiresUnix":now+TTL,
                 "activationAllowed":False}
        return sign(payload,w.key)


def inspect(envelope,key,now,*,private=False):
    p=verify(envelope,key,private=private)
    frozen=isinstance(p,dict) and p.get("kind")=="provider_migration_frozen"
    require(isinstance(p,dict) and set(p)==({"schema","kind","tenant","role","oldCloud",
            "survivingCloud","target","generation","anchorDigest","trustDigest","epoch","refs",
            "retentionDigest","issuedUnix","expiresUnix","activationAllowed"} | ({"freezeDigest"} if frozen else set()))
            and type(p["schema"]) is int and p["schema"]==1
            and p["kind"] in ("provider_migration_preflight","provider_migration_frozen")
            and isinstance(p["tenant"],str) and TENANT.fullmatch(p["tenant"])
            and p["role"] in ROLES and identifier(p["oldCloud"]) and identifier(p["survivingCloud"])
            and p["activationAllowed"] is False
            and all(type(p[k]) is int and p[k]>0 for k in ("generation","epoch","issuedUnix","expiresUnix"))
            and p["issuedUnix"]<=now<p["expiresUnix"] and p["expiresUnix"]-p["issuedUnix"]==TTL
            and all(hash_value(p[k]) for k in ("anchorDigest","trustDigest","retentionDigest")),
            "invalid_or_expired_migration_plan")
    require(not frozen or hash_value(p["freezeDigest"]),"invalid_migration_freeze_digest")
    target_config(p["target"],p["role"])
    require(len({p["oldCloud"],p["survivingCloud"],p["target"]["cloud"]})==3,
            "migration_target_not_distinct")
    refmap(p["refs"])
    return p


def candidate(repo,envelope,witness_public,new_key,*,tenant,role,target,clock=time.time,timeout=86400):
    """Read-only scan of a trusted, isolated staged Git repository.

    The operator must independently verify actual host/volume mapping.
    The supplied target identity is inventory, not a mount attestation.
    """
    p=inspect(envelope,witness_public,int(clock()))
    require(p["tenant"]==tenant and p["role"]==role and p["target"]==target,
            "migration_candidate_identity_mismatch")
    require(fingerprint(new_key,True)==target["publicKeyFingerprint"],
            "migration_candidate_key_mismatch")
    path=Path(repo)
    require(path.is_absolute() and path.resolve(strict=True)==path and path.is_dir(),
            "invalid_migration_repository")
    budget=min(timeout,p["expiresUnix"]-clock())
    require(budget>0,"migration_plan_expired")
    result=scrub(path,budget,p["refs"])
    now=int(clock())
    inspect(envelope,witness_public,now)
    require(result["pageCacheBypassRequested"] is True and result["refs"]==len(p["refs"]),
            "migration_physical_scrub_missing")
    return sign({"schema":1,"kind":"provider_migration_candidate","tenant":tenant,"role":role,
                 "planDigest":digest(p),"target":target,"generation":p["generation"],
                 "refsDigest":digest(p["refs"]),"verifiedUnix":now,
                 "physicalScrub":True,"activationAllowed":False},new_key)


def verify_candidate(p,evidence,new_public,now):
    tenant,role,target=p["tenant"],p["role"],p["target"]
    require(fingerprint(new_public)==target["publicKeyFingerprint"],
            "migration_candidate_key_mismatch")
    e=verify(evidence,new_public)
    expected={"schema":1,"kind":"provider_migration_candidate","tenant":tenant,"role":role,
              "planDigest":digest(p),"target":target,"generation":p["generation"],
              "refsDigest":digest(p["refs"]),"physicalScrub":True,"activationAllowed":False}
    require(isinstance(e,dict) and set(e)==set(expected)|{"verifiedUnix"}
            and all(e.get(k)==v for k,v in expected.items())
            and e["physicalScrub"] is True and e["activationAllowed"] is False,
            "migration_candidate_evidence_mismatch")
    require(type(e["verifiedUnix"]) is int and p["issuedUnix"]<=e["verifiedUnix"]<=now
            and now-e["verifiedUnix"]<=EVIDENCE_AGE,"migration_candidate_evidence_stale")


def review(w,tenant,envelope,evidence,new_public):
    # Verify against the latest protected state, not just the historical
    # signature. A concurrent change makes the transaction fail closed.
    p=inspect(envelope,w.key,w.now(),private=True)
    with w.transaction(tenant) as s:
        current=snapshot(s)
        require(p.get("tenant")==tenant and p.get("kind")=="provider_migration_preflight"
                and p.get("activationAllowed") is False
                and p["issuedUnix"]<=w.now()<p["expiresUnix"]
                and p["expiresUnix"]-p["issuedUnix"]==TTL
                and all(p.get(k)==v for k,v in current.items()),
                "migration_plan_stale")
        role,target=p["role"],p["target"]
        check_target(w,tenant,s,role,target)
        require(p["oldCloud"]==w.trust(tenant, s)[role]["cloud"] and
                p["survivingCloud"]==w.trust(tenant, s)["history" if role=="sync" else "sync"]["cloud"],
                "migration_source_changed")
        verify_candidate(p,evidence,new_public,w.now())
        return {"state":"candidate_git_verified","tenant":tenant,"role":role,
                "generation":p["generation"],"targetCloud":target["cloud"],
                "blockers":list(BLOCKERS),"activationAllowed":False,
                "trustChangeAllowed":False,"sourceDeletionAllowed":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("repo","plan","witness-public","new-key","tenant","role","target-inventory"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--timeout",type=int,default=86400)
    a=p.parse_args()
    try:
        result=candidate(a.repo,decode(read(a.plan)),a.witness_public,a.new_key,
                         tenant=a.tenant,role=a.role,target=decode(read(a.target_inventory)),
                         timeout=a.timeout)
        print(json.dumps(result,separators=(",",":")))
    except (RecoveryError,IntegrityError,OSError,ValueError,TypeError,KeyError) as exc:
        print(json.dumps({"state":"migration_preflight_rejected","activationAllowed":False,
                          "reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
