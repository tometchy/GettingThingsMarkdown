#!/usr/bin/env python3
"""Logical retention roots in the existing two Git replicas.

No third object copy, destructive action, automatic release or WORM
claim. Witness reservation plus dual anchor evidence is only a logical
protection layer; independent provider enforcement is still required.
"""
import argparse
import json
from pathlib import Path
import re
import time

from recovery_crypto import RecoveryError, decode, read, sign, verify
from recovery_witness import require, TENANT, OID
from git_integrity import IntegrityError, complete_repo, git, refs

MIN_SECONDS=7*24*3600
MAX_INCIDENT_DAYS=365
PATH_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
TICKET_SECONDS=900
MAX_HOLDS=64
HOLD_ID=re.compile(r"[a-f0-9]{32}\Z")
PREFIX="refs/gtmd/protected/retention-"
MAIN="refs/heads/main"


def reserve(w,tenant,hold_id,expected_generation,*,path_digest=None):
    """Coordinator request, never user purge authorization."""
    require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
            and type(expected_generation) is int and expected_generation>0,
            "invalid_retention_request")
    require(path_digest is None or isinstance(path_digest,str) and PATH_DIGEST.fullmatch(path_digest),
            "invalid_intent_path_digest")
    with w.transaction(tenant) as s:
        require(s["generation"]==expected_generation and s["repair"] is None
                and s.get("writerFence",{}).get("phase")=="open",
                "retention_requires_current_open_anchor")
        holds=s.setdefault("retentionHolds",{})
        require(hold_id not in s.get("retentionCanceledIntents",{}),"retention_intent_conflict_or_canceled")
        existing=holds.get(hold_id)
        ch=s["challenge"]
        # A partial root install may race an append review. Resume the
        # exact existing hold/ticket even after its expiry, but never
        # create another reservation under an active challenge.
        require(ch is None or (existing is not None
                    and ch.get("purpose")=="account_live_append"
                    and ch.get("retentionRefs",{}).get(existing["ref"])==existing["oid"]),
                "retention_requires_current_open_anchor")
        if existing is None:
            require(len(holds)<MAX_HOLDS,"retention_hold_limit")
            ref=PREFIX+hold_id
            require(ref not in s["refs"],"retention_ref_already_exists")
            existing={"holdId":hold_id,"ref":ref,"oid":s["refs"][MAIN],
                      "sourceGeneration":s["generation"],"sourceAnchorDigest":s["anchorDigest"],
                      "protectedSinceUnix":None,"notBeforeUnix":None,"confirmedGeneration":None}
            if path_digest is not None:
                existing["intent"]={"pathDigest":path_digest,"state":"pending","requestedUnix":w.now()}
            holds[hold_id]=existing
        if path_digest is not None:
            intent=existing.get("intent")
            require(intent is not None and intent["pathDigest"]==path_digest and intent["state"]=="pending",
                    "retention_intent_conflict_or_canceled")
        if existing["protectedSinceUnix"] is not None:
            return intent_status(s,existing)
        now=w.now()
        return {"state":"retention_reserved","ticket":sign({
            "schema":1,"kind":"retention_root","tenant":tenant,"holdId":hold_id,
            "ref":existing["ref"],"oid":existing["oid"],
            "sourceGeneration":existing["sourceGeneration"],
            "sourceAnchorDigest":existing["sourceAnchorDigest"],
            "issuedUnix":now,"expiresUnix":now+TICKET_SECONDS},w.key),
            "notBeforeUnix":None,"effectiveNotBeforeUnix":s.get("retentionIncidentUntilUnix"),
            "retentionConfirmed":False,"purgeAllowed":False,"independentRetentionVerified":False}


def status(hold):
    return {"state":"logical_retention_confirmed" if hold["protectedSinceUnix"] is not None else "retention_reserved",
            **hold,"purgeAllowed":False,"independentRetentionVerified":False}


def open_intent(w,tenant,hold_id,path_digest):
    # Fetch current generation, then reserve with CAS; a concurrent anchor
    # or freeze is a retry, never permission to bind to a stale generation.
    require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
            and isinstance(path_digest,str) and PATH_DIGEST.fullmatch(path_digest),"invalid_retention_intent")
    s=w.status(tenant)
    return reserve(w,tenant,hold_id,s["generation"],path_digest=path_digest)


def cancel_intent(w,tenant,hold_id,path_digest):
    require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
            and isinstance(path_digest,str) and PATH_DIGEST.fullmatch(path_digest),"invalid_retention_intent")
    with w.transaction(tenant) as s:
        h=s.get("retentionHolds",{}).get(hold_id)
        if h is None:
            # A lost open response or failed local publish must not prevent
            # undo. Record a bounded tombstone before acknowledging cancel.
            canceled=s.setdefault("retentionCanceledIntents",{})
            require(hold_id in canceled or len(canceled)<128,"retention_cancel_limit")
            require(hold_id not in canceled or canceled[hold_id]==path_digest,"retention_intent_conflict")
            canceled[hold_id]=path_digest
            return {"state":"canceled","retentionConfirmed":False,"purgeAllowed":False}
        require(h.get("intent",{}).get("pathDigest")==path_digest,"retention_intent_missing")
        intent=h["intent"]
        if intent["state"]!="canceled":
            intent["state"]="canceled"
            intent["canceledUnix"]=w.now()
        # The protected root remains. A cancellation never releases data,
        # and a retry of the old request cannot reopen this intent.
        return intent_status(s,h)


def extend_incident(w,tenant,until):
    require(type(until) is int and 0<until<=w.now()+MAX_INCIDENT_DAYS*86400+300,
            "invalid_retention_incident_deadline")
    with w.transaction(tenant) as s:
        s["retentionIncidentUntilUnix"]=max(s.get("retentionIncidentUntilUnix",0),until)
        return {"holdUntilUnix":s["retentionIncidentUntilUnix"],"purgeAllowed":False}


def intent_status(s,h):
    result=status(h)
    result["effectiveNotBeforeUnix"]=max(h["notBeforeUnix"] or 0,
                                         s.get("retentionIncidentUntilUnix",0)) or None
    result["retentionConfirmed"]=h["protectedSinceUnix"] is not None
    return result


def pending_roots(s):
    """The existing bounded reservation set; cancellation never releases it."""
    from git_integrity import retention_roots
    holds=s.get("retentionHolds",{})
    require(isinstance(holds,dict) and len(holds)<=MAX_HOLDS,"invalid_retention_roots")
    roots={}
    for hold_id,h in holds.items():
        require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
                and isinstance(h,dict) and h.get("holdId")==hold_id
                and h.get("ref")==PREFIX+hold_id and isinstance(h.get("oid"),str)
                and OID.fullmatch(h["oid"]),"invalid_retention_roots")
        if h["protectedSinceUnix"] is None:
            require(h["ref"] not in s["refs"],"invalid_retention_roots")
            roots[h["ref"]]=h["oid"]
    return retention_roots(roots)


def record_anchor(s,manifest,generation,now):
    """Called inside the existing dual-attested anchor transaction."""
    holds=s.get("retentionHolds",{})
    require(type(now) is int and now>0,"invalid_retention_clock")
    # Reserved namespace cannot be introduced through an arbitrary push
    # and then mistakenly interpreted as a witness-authorized hold.
    expected={h["ref"]:h for h in holds.values()}
    for ref,oid in manifest.items():
        if ref.startswith(PREFIX):
            require(ref in expected and expected[ref]["oid"]==oid,
                    "unreserved_or_substituted_retention_ref")
    for hold in holds.values():
        ref=hold["ref"]
        if hold["protectedSinceUnix"] is not None:
            require(manifest.get(ref)==hold["oid"],"confirmed_retention_root_missing")
            require(now>=hold["protectedSinceUnix"],"retention_clock_rollback")
        elif ref in manifest:
            require(manifest[ref]==hold["oid"],"retention_root_mismatch")
            hold["protectedSinceUnix"]=now
            hold["notBeforeUnix"]=now+MIN_SECONDS
            hold["confirmedGeneration"]=generation


def inspect_ticket(envelope,key,tenant,now):
    data=verify(envelope,key)
    require(isinstance(data,dict) and set(data)=={"schema","kind","tenant","holdId","ref","oid",
             "sourceGeneration","sourceAnchorDigest","issuedUnix","expiresUnix"}
            and data["schema"]==1 and data["kind"]=="retention_root"
            and isinstance(tenant,str) and TENANT.fullmatch(tenant) and data["tenant"]==tenant
            and isinstance(data["holdId"],str) and HOLD_ID.fullmatch(data["holdId"])
            and data["ref"]==PREFIX+data["holdId"] and isinstance(data["oid"],str)
            and OID.fullmatch(data["oid"]) and type(data["sourceGeneration"]) is int
            and data["sourceGeneration"]>0 and isinstance(data["sourceAnchorDigest"],str)
            and re.fullmatch(r"[a-f0-9]{64}",data["sourceAnchorDigest"])
            and type(data["issuedUnix"]) is int and type(data["expiresUnix"]) is int
            and data["issuedUnix"]<=now<data["expiresUnix"]
            and data["expiresUnix"]-data["issuedUnix"]==TICKET_SECONDS,
            "invalid_or_expired_retention_ticket")
    return data


def install(repo,envelope,key,tenant,*,apply=False,now=None):
    """Development-only local root creation, never release or rewrite.

    Trusted host must independently establish the tenant/repository mapping
    and writer exclusion for live use. This tool alone cannot do so.
    """
    data=inspect_ticket(envelope,key,tenant,int(time.time()) if now is None else now)
    repo=Path(repo).resolve(strict=True)
    complete_repo(repo)
    before=refs(repo)
    oid,ref=data["oid"],data["ref"]
    require(MAIN in before and len(before[MAIN])==len(oid),"retention_main_missing_or_format")
    require(git(repo,"cat-file","-t",oid,capture=True,timeout=60).strip()=="commit",
            "retention_root_not_commit")
    git(repo,"merge-base","--is-ancestor",oid,before[MAIN],timeout=60)
    # Reject symbolic refs, including an existing alias to the same OID.
    symbolic=git(repo,"for-each-ref","--format=%(refname) %(symref)",ref,capture=True,timeout=60)
    require(all(not line.partition(" ")[2] for line in symbolic.splitlines()),
            "symbolic_retention_ref")
    if ref in before:
        require(before[ref]==oid,"retention_ref_conflict")
    elif apply:
        # Native Git CAS, zero old OID means create only. No push and no
        # changes to main, other refs, reflogs or object storage.
        git(repo,"-c","core.hooksPath=/dev/null","update-ref","--no-deref",
            ref,oid,"0"*len(oid),timeout=60)
    if apply:
        require(refs(repo).get(ref)==oid,"retention_root_not_installed")
    return {"state":"logical_root_installed" if apply else "logical_root_verified",
            "alreadyPresent":ref in before,"purgeAllowed":False,
            "independentRetentionVerified":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True)
    p.add_argument("--ticket",required=True)
    p.add_argument("--witness-public",required=True)
    p.add_argument("--tenant",required=True)
    p.add_argument("--apply-development",action="store_true")
    a=p.parse_args()
    try:
        print(json.dumps(install(a.repo,decode(read(a.ticket)),a.witness_public,a.tenant,
                                 apply=a.apply_development)))
    except (RecoveryError,IntegrityError,OSError,ValueError,TypeError,KeyError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,(RecoveryError,IntegrityError))
                          else type(exc).__name__,"purgeAllowed":False}))
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
