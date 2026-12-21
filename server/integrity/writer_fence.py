"""Witness-side writer admission and freeze protocol.

A permit is a short-lived authorization, NOT proof that a remote process
actually stopped. The independent replica keys must attest stop/isolation.
No activation or replacement writer enrollment is implemented here.
"""
import secrets
import re
from recovery_crypto import sign, verify, digest
from recovery_witness import require, identifier, ROLES

PERMIT_TTL = 60
CLOCK_SKEW = 5
STOP_EVIDENCE_TTL = 600


def account_handoff_base(s, key, *, private=False):
    """The existing signed anchor, enrollment and account watermark must agree."""
    from recovery_witness import account_watermark
    enrollment=s.get("accountEnrollment")
    alias=s.get("accountBootstrapAlias")
    require(isinstance(enrollment,dict) and isinstance(alias,str)
            and enrollment.get("alias")==alias and set(enrollment.get("allocations",{}))==set(ROLES)
            and s["generation"]>0, "account_handoff_enrollment_missing")
    claims=enrollment["allocations"]
    require(claims["sync"].get("schema")==2
            and identifier(claims["sync"].get("livePvcUid"))
            and len({claims["sync"]["pvcUid"],claims["sync"]["livePvcUid"],claims["history"]["pvcUid"]})==3
            and claims["sync"]["nodeUid"]!=claims["history"]["nodeUid"],
            "account_handoff_requires_paired_enrollment")
    anchor=verify(s["anchor"],key,private=private)
    require(anchor.get("schema")==1 and anchor.get("kind")=="generation"
            and anchor.get("tenant")==s["tenant"] and anchor.get("generation")==s["generation"]
            and anchor.get("refsDigest")==digest(s["refs"]) and digest(anchor)==s["anchorDigest"],
            "account_handoff_anchor_mismatch")
    require(account_watermark(s.get("accountWatermark"),key,s["tenant"],private=private) is not None,
            "account_handoff_watermark_missing")
    return {"tenant":s["tenant"],"alias":alias,"generation":s["generation"],
            "anchorDigest":s["anchorDigest"],"refsDigest":anchor["refsDigest"],
            "accountWatermarkDigest":digest(s["accountWatermark"]),
            "enrollmentDigest":digest(enrollment),"trustDigest":s["trustDigest"]}


def account_handoff_binding(s, key, *, private=False):
    base=account_handoff_base(s,key,private=private)
    require(s.get("accountCheckpoint") is not None,"account_handoff_checkpoint_missing")
    checkpoint=verify(s["accountCheckpoint"],key,private=private)
    require(isinstance(checkpoint,dict) and isinstance(checkpoint.get("checkpointDigest"),str)
            and re.fullmatch(r"[a-f0-9]{64}",checkpoint["checkpointDigest"])
            and checkpoint=={"schema":1,"kind":"account_sync_checkpoint_anchor",**base,
                            "checkpointDigest":checkpoint["checkpointDigest"]},
            "account_handoff_checkpoint_mismatch")
    return {**base,"checkpointDigest":checkpoint["checkpointDigest"]}


def account_handoff_receipt(s, key, *, private=False):
    binding=account_handoff_binding(s,key,private=private)
    data=verify(s["accountHandoff"],key,private=private)
    require(isinstance(data,dict) and isinstance(data.get("proofs"),dict)
            and set(data["proofs"])==set(ROLES)
            and data=={"schema":1,"kind":"account_handoff_ready",**binding,
                       "proofs":data["proofs"],"activationAllowed":False},
            "account_handoff_receipt_mismatch")
    return data


def account_handoff_proof_times(s, binding, roles, proofs, *, receipt_digest=None, plan_digest=None):
    """Verify both role signatures and bindings, independently of wall time."""
    require(isinstance(proofs,dict) and set(proofs)==set(ROLES),"account_handoff_proof_pair")
    times={}
    for role in ROLES:
        data=verify(proofs[role],roles[role]["publicKey"])
        expected={"schema":1,"kind":"account_handoff_role_ready",**binding,"role":role,
                  "allocationDigest":digest(s["accountEnrollment"]["allocations"][role]),
                  "nativeReady":True}
        if plan_digest is not None:
            expected.update(kind="account_handoff_role_admission",receiptDigest=receipt_digest,
                            planDigest=plan_digest)
        elif receipt_digest is not None:
            expected.update(kind="account_handoff_role_closed",receiptDigest=receipt_digest)
        require(isinstance(data,dict) and type(data.get("verifiedUnix")) is int
                and data=={**expected,"verifiedUnix":data["verifiedUnix"]}
                and data["nativeReady"] is True and type(data["schema"]) is int,
                "account_handoff_role_proof_mismatch_or_stale")
        times[role]=data["verifiedUnix"]
    return times


def prepare_account_handoff(w, tenant, proofs):
    """Commit two stopped native role proofs; no workload or permit authority."""
    from account_alias import store_for,status
    store_for(w)
    require(isinstance(proofs,dict) and set(proofs)==set(ROLES),"account_handoff_proof_pair")
    with w.transaction(tenant) as s:
        require(s.get("accountAdmission") is None,"account_admission_already_reserved")
        require(s.get("writerFence") is None and s["repair"] is None
                and s["challenge"] is None and s.get("providerHandoff") is None,
                "account_handoff_not_stopped")
        binding=account_handoff_binding(s,w.key,private=True)
        reservation=status(w,binding["alias"])
        require(reservation.get("tenant")==tenant and reservation.get("state")=="bound"
                and reservation.get("routingAllowed") is False,"account_handoff_alias_not_bound")
        roles=w.trust(tenant,s)
        now=w.now()
        committed=verify(s["anchor"],w.key,private=True)["committedUnix"]
        times=account_handoff_proof_times(s,binding,roles,proofs)
        def fresh(observed):
            return all(max(committed,now-STOP_EVIDENCE_TTL)<=t<=now+CLOCK_SKEW
                       for t in observed.values())
        require(fresh(times),"account_handoff_role_proof_mismatch_or_stale")
        if s.get("accountHandoffClosed") is not None:
            closed=account_handoff_closed(s,w.key,private=True)
            require(now>=closed["closedUnix"],"account_handoff_clock_rollback")
            require(all(t>closed["closedUnix"]+CLOCK_SKEW for t in times.values()),
                    "account_handoff_proof_before_close")
        if s.get("accountHandoff") is not None:
            prior=account_handoff_receipt(s,w.key,private=True)
            previous=account_handoff_proof_times(s,binding,roles,prior["proofs"])
            # Preserve exact lost-ACK retry while BOTH stored proofs are fresh.
            # An expired receipt is not a successful fresh review. Refresh
            # only with a new pair bound to the same anchor and allocation,
            # and never allow the witness clock or either observation to regress.
            require(all(committed<=t<=now+CLOCK_SKEW for t in previous.values()),
                    "account_handoff_clock_rollback")
            if fresh(previous):
                return s["accountHandoff"]
            require(all(times[r]>=previous[r] for r in ROLES),
                    "account_handoff_observation_rollback")
        receipt=sign({"schema":1,"kind":"account_handoff_ready",**binding,
                      "proofs":proofs,"activationAllowed":False},w.key)
        s["accountHandoff"]=receipt
        return receipt


def account_handoff_closed(s,key,*,private=False):
    binding=account_handoff_binding(s,key,private=private)
    data=verify(s["accountHandoffClosed"],key,private=private)
    require(isinstance(data,dict) and all(isinstance(data.get(k),str)
                and re.fullmatch(r"[a-f0-9]{64}",data[k]) for k in ("receiptDigest","proofsDigest"))
            and type(data.get("closedUnix")) is int
            and data["closedUnix"]>=verify(s["anchor"],key,private=private)["committedUnix"]
            and data=={"schema":1,"kind":"account_handoff_closed",**binding,
                       "receiptDigest":data["receiptDigest"],"proofsDigest":data["proofsDigest"],
                       "closedUnix":data["closedUnix"],"activationAllowed":False},
            "account_handoff_closed_mismatch")
    return data


def close_account_handoff(w,tenant,receipt_digest,proofs):
    """Cancel only pre-admission readiness. Never authorize a writer."""
    from account_alias import store_for,status
    store_for(w)
    require(isinstance(receipt_digest,str) and re.fullmatch(r"[a-f0-9]{64}",receipt_digest),
            "account_handoff_close_conflict")
    with w.transaction(tenant) as s:
        require(s.get("accountAdmission") is None,"account_admission_already_reserved")
        require(s.get("writerFence") is None and s["repair"] is None
                and s["challenge"] is None and s.get("providerHandoff") is None,
                "account_handoff_not_stopped")
        binding=account_handoff_binding(s,w.key,private=True)
        reservation=status(w,binding["alias"])
        require(reservation.get("tenant")==tenant and reservation.get("state")=="bound"
                and reservation.get("routingAllowed") is False,"account_handoff_alias_not_bound")
        roles=w.trust(tenant,s)
        times=account_handoff_proof_times(s,binding,roles,proofs,receipt_digest=receipt_digest)
        now=w.now()
        if s.get("accountHandoffClosed") is not None:
            closed=account_handoff_closed(s,w.key,private=True)
            require(now>=closed["closedUnix"],"account_handoff_clock_rollback")
            if s.get("accountHandoff") is None:
                require(closed["receiptDigest"]==receipt_digest and closed["proofsDigest"]==digest(proofs),
                        "account_handoff_close_conflict")
                return s["accountHandoffClosed"]
        require(s.get("accountHandoff") is not None and digest(s["accountHandoff"])==receipt_digest,
                "account_handoff_close_conflict")
        previous=account_handoff_proof_times(s,binding,roles,
                    account_handoff_receipt(s,w.key,private=True)["proofs"])
        committed=verify(s["anchor"],w.key,private=True)["committedUnix"]
        require(all(max(committed,now-STOP_EVIDENCE_TTL,previous[r])<=times[r]<=now+CLOCK_SKEW
                    for r in ROLES),"account_handoff_role_proof_mismatch_or_stale")
        # Reservation and cancellation share the same watermarked CAS.
        closed=sign({"schema":1,"kind":"account_handoff_closed",**binding,
                     "receiptDigest":receipt_digest,"proofsDigest":digest(proofs),
                     "closedUnix":now,"activationAllowed":False},w.key)
        s.pop("accountHandoff")
        s["accountHandoffClosed"]=closed
        return closed


def account_admission_plan(s,plan):
    """Pin original native bindings and exact proposed workload digests.

    A digest identifies a proposed manifest; it does NOT establish its safety
    or authorize creation. A later admission check must validate the complete
    manifests against this reservation before creating any workload.
    """
    require(isinstance(plan,dict) and set(plan)=={"namespaceUid","roles","runtimeCredentialsDigest"}
            and isinstance(plan["runtimeCredentialsDigest"],str)
            and re.fullmatch(r"[a-f0-9]{64}",plan["runtimeCredentialsDigest"])
            and identifier(plan["namespaceUid"]) and isinstance(plan["roles"],dict)
            and set(plan["roles"])==set(ROLES),"invalid_account_admission_plan")
    allocations=s["accountEnrollment"]["allocations"]
    pv_uids=[]
    config_uids=[]
    for role in ROLES:
        entry=plan["roles"][role]
        a=allocations[role]
        expected={role+"-data":a["pvcUid"]}
        if role=="sync":
            expected["sync-live"]=a["livePvcUid"]
        require(isinstance(entry,dict) and set(entry)=={"nodeUid","claims","workloadDigest","configUids"}
                and entry["nodeUid"]==a["nodeUid"]
                and isinstance(entry["workloadDigest"],str)
                and re.fullmatch(r"[a-f0-9]{64}",entry["workloadDigest"])
                and isinstance(entry["claims"],dict) and set(entry["claims"])==set(expected),
                "account_admission_plan_binding_mismatch")
        names={"gtmd-sync-runtime","gtmd-sync-ca"} if role=="sync" else {"gtmd-history-runtime","gtmd-history-tls"}
        require(isinstance(entry["configUids"],dict) and set(entry["configUids"])==names
                and all(identifier(v) for v in entry["configUids"].values()),
                "account_admission_plan_binding_mismatch")
        config_uids.extend(entry["configUids"].values())
        for claim,pvc in expected.items():
            value=entry["claims"][claim]
            require(isinstance(value,dict) and set(value)=={"pvcUid","pvUid"}
                    and value["pvcUid"]==pvc and identifier(value["pvUid"]),
                    "account_admission_plan_binding_mismatch")
            pv_uids.append(value["pvUid"])
    require(len(set(pv_uids))==3 and len(set(config_uids))==4,"account_admission_plan_binding_mismatch")
    return plan


def account_admission_reservation(s,key,*,private=False):
    binding=account_handoff_binding(s,key,private=private)
    require(s.get("accountHandoff") is not None and s.get("writerFence") is None,
            "account_admission_reservation_mismatch")
    data=verify(s["accountAdmission"],key,private=private)
    require(isinstance(data,dict) and isinstance(data.get("proofs"),dict)
            and set(data["proofs"])==set(ROLES) and type(data.get("reservedUnix")) is int
            and data["reservedUnix"]>=verify(s["anchor"],key,private=private)["committedUnix"],
            "account_admission_reservation_mismatch")
    plan=account_admission_plan(s,data.get("plan"))
    require(data=={"schema":1,"kind":"account_admission_reserved",**binding,
                   "receiptDigest":digest(s["accountHandoff"]),"plan":plan,"planDigest":digest(plan),
                   "proofs":data["proofs"],"reservedUnix":data["reservedUnix"],
                   "activationAllowed":False},"account_admission_reservation_mismatch")
    return data


def reserve_account_admission(w,tenant,receipt_digest,plan,proofs):
    """Irreversibly pin one pre-writer admission attempt, without permits."""
    from account_alias import store_for,status
    store_for(w)
    require(isinstance(receipt_digest,str) and re.fullmatch(r"[a-f0-9]{64}",receipt_digest),
            "account_admission_receipt_conflict")
    with w.transaction(tenant) as s:
        require(s.get("writerFence") is None and s["repair"] is None
                and s["challenge"] is None and s.get("providerHandoff") is None,
                "account_handoff_not_stopped")
        binding=account_handoff_binding(s,w.key,private=True)
        require(s.get("accountHandoff") is not None and digest(s["accountHandoff"])==receipt_digest,
                "account_admission_receipt_conflict")
        account_admission_plan(s,plan)
        alias=status(w,binding["alias"])
        require(alias.get("tenant")==tenant and alias.get("state")=="bound"
                and alias.get("routingAllowed") is False,"account_handoff_alias_not_bound")
        roles=w.trust(tenant,s)
        now=w.now()
        if s.get("accountAdmission") is not None:
            prior=account_admission_reservation(s,w.key,private=True)
            require(prior["plan"]==plan and prior["proofs"]==proofs and now>=prior["reservedUnix"],
                    "account_admission_reservation_conflict")
            return s["accountAdmission"]
        ready=account_handoff_receipt(s,w.key,private=True)
        previous=account_handoff_proof_times(s,binding,roles,ready["proofs"])
        times=account_handoff_proof_times(s,binding,roles,proofs,receipt_digest=receipt_digest,
                                         plan_digest=digest(plan))
        committed=verify(s["anchor"],w.key,private=True)["committedUnix"]
        require(all(max(committed,now-STOP_EVIDENCE_TTL)<=previous[r]<=times[r]<=now+CLOCK_SKEW
                    for r in ROLES),"account_handoff_role_proof_mismatch_or_stale")
        reservation=sign({"schema":1,"kind":"account_admission_reserved",**binding,
                          "receiptDigest":receipt_digest,"plan":plan,"planDigest":digest(plan),
                          "proofs":proofs,"reservedUnix":now,"activationAllowed":False},w.key)
        s["accountAdmission"]=reservation
        return reservation


def account_admission_consumed(s,key,*,private=False):
    """Historical signed receipt; current lease/repair state remains authoritative."""
    data=verify(s["accountAdmissionConsumed"],key,private=private)
    require(isinstance(data,dict) and set(data)=={
        "schema","kind","tenant","alias","generation","anchorDigest","refsDigest",
        "accountWatermarkDigest","enrollmentDigest","trustDigest","checkpointDigest",
        "reservationDigest","plan","planDigest","writers","startupDigests","proofsDigest",
        "consumedUnix","activationAllowed"}
        and type(data["schema"]) is int and data["schema"]==1
        and data["kind"]=="account_admission_consumed" and data["tenant"]==s["tenant"]
        and data["alias"]==s["accountBootstrapAlias"] and type(data["generation"]) is int
        and 0<data["generation"]<=s["generation"] and type(data["consumedUnix"]) is int
        and data["activationAllowed"] is False
        and all(isinstance(data[k],str) and re.fullmatch(r"[a-f0-9]{64}",data[k])
                for k in ("anchorDigest","refsDigest","accountWatermarkDigest","enrollmentDigest",
                          "trustDigest","checkpointDigest","reservationDigest","planDigest","proofsDigest"))
        and isinstance(data["plan"],dict) and digest(data["plan"])==data["planDigest"]
        and isinstance(data["writers"],dict) and set(data["writers"])==set(ROLES)
        and isinstance(data["startupDigests"],dict) and set(data["startupDigests"])==set(ROLES)
        and all(isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v)
                for v in data["startupDigests"].values()),
        "account_admission_consumption_mismatch")
    for role in ROLES:
        identity(data["writers"][role])
    f=state(s)
    if f["epoch"]==1:
        account_admission_plan(s,data["plan"])
        for role in ROLES:
            entry=data["plan"]["roles"][role]
            require(data["writers"][role]["nodeUid"]==entry["nodeUid"]
                    and data["writers"][role]["pvcUids"]==sorted(v["pvcUid"] for v in entry["claims"].values()),
                    "account_admission_consumption_mismatch")
    require(s.get("accountAdmission") is None and s.get("accountHandoff") is None
            and (f["epoch"]!=1 or f["writers"]==data["writers"]),
            "account_admission_consumption_mismatch")
    return data


def live_append_challenge_matches(s, challenge, consumption_digest):
    """An append-only scan may coexist with the same original running epoch."""
    from git_integrity import IntegrityError,retention_roots
    try:
        roots=retention_roots(challenge.get("retentionRefs",{})) if isinstance(challenge,dict) else None
    except IntegrityError:
        return False
    return (roots is not None and not set(roots)&set(s["refs"])
            and isinstance(challenge,dict) and challenge.get("schema")==1
            and challenge.get("kind")=="anchor" and challenge.get("purpose")=="account_live_append"
            and challenge.get("tenant")==s["tenant"] and challenge.get("generation")==s["generation"]
            and challenge.get("anchorDigest")==s["anchorDigest"]
            and challenge.get("previousRefs")==s["refs"]
            and challenge.get("targetRole") is None and challenge.get("targetPvcUid") is None
            and challenge.get("consumptionDigest")==consumption_digest)


def first_account_writer_state(s,key,tenant,alias,consumption_digest,*,private=False):
    """The original exact pair remains current after a signed append-only CAS.

    An ordinary new generation, config change, repair, freeze or provider
    handoff remains closed. The live append receipt is signed in the SAME
    witness transaction as the full paired anchor, not by the coordinator.
    It cannot change Pod identity, configuration, trust or the startup records.
    """
    receipt=account_admission_consumed(s,key,private=private)
    require(s["tenant"]==tenant and receipt["alias"]==alias
            and digest(s["accountAdmissionConsumed"])==consumption_digest
            and s["writerFence"]["epoch"]==1 and s["writerFence"]["phase"]=="open"
            and s["writerFence"]["writers"]==receipt["writers"]
            and (s["challenge"] is None or live_append_challenge_matches(s,s["challenge"],consumption_digest))
            and s["repair"] is None and s.get("providerHandoff") is None
            and digest(account_admission_plan(s,receipt["plan"]))==receipt["planDigest"],
            "account_initial_permit_not_current")
    base=account_handoff_base(s,key,private=private)
    require(all(base[k]==receipt[k] for k in ("tenant","alias","accountWatermarkDigest","enrollmentDigest","trustDigest")),
            "account_initial_permit_not_current")
    if s["generation"]==receipt["generation"]:
        require(s.get("accountLiveAnchor") is None and all(base[k]==receipt[k] for k in ("anchorDigest","refsDigest")),
                "account_initial_permit_not_current")
    else:
        require(s["generation"]>receipt["generation"] and s.get("accountLiveAnchor") is not None,
                "account_initial_permit_not_current")
        live=verify(s["accountLiveAnchor"],key,private=private)
        require(isinstance(live,dict) and isinstance(live.get("proofsDigest"),str)
                and re.fullmatch(r"[a-f0-9]{64}",live["proofsDigest"])
                and type(live.get("vaultCreated")) is bool
                and isinstance(live.get("runtimeIds"),dict) and set(live["runtimeIds"])==set(ROLES)
                and all(isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v) for v in live["runtimeIds"].values())
                and len(set(live["runtimeIds"].values()))==2
                and live=={"schema":1,"kind":"account_live_append_anchor",**base,
                           "consumptionDigest":consumption_digest,"tenantRef":s["refs"]["refs/heads/gtm-tenant"],
                           "vaultCreated":live["vaultCreated"],"runtimeIds":live["runtimeIds"],
                           "proofsDigest":live["proofsDigest"],"activationAllowed":False},
                "account_initial_permit_not_current")
    return receipt


def consume_account_admission(w,tenant,reservation_digest,proofs):
    """One existing watermarked CAS: two published strict records -> epoch 1.

    A reservation is never a permit. The original, distinct enrolled role
    signers must attest the actual gated Pod UID and native startup record.
    No scheduling or routing authority is conveyed by the consumption receipt.
    """
    from account_alias import store_for,status
    from sync_startup import configuration as sync_record
    from history_startup import configuration as history_record
    store_for(w)
    require(isinstance(reservation_digest,str) and re.fullmatch(r"[a-f0-9]{64}",reservation_digest)
            and isinstance(proofs,dict) and set(proofs)==set(ROLES),
            "invalid_account_startup_proof_pair")
    with w.transaction(tenant) as s:
        if s.get("accountAdmissionConsumed") is not None:
            previous=account_admission_consumed(s,w.key,private=True)
            require(previous["reservationDigest"]==reservation_digest
                    and previous["proofsDigest"]==digest(proofs)
                    and w.now()>=previous["consumedUnix"],
                    "account_admission_consumption_conflict")
            return s["accountAdmissionConsumed"]
        require(s.get("accountAdmission") is not None
                and digest(s["accountAdmission"])==reservation_digest
                and s.get("writerFence") is None and s["repair"] is None
                and s["challenge"] is None and s.get("providerHandoff") is None,
                "account_startup_reservation_mismatch")
        reservation=account_admission_reservation(s,w.key,private=True)
        binding=account_handoff_binding(s,w.key,private=True)
        alias=status(w,binding["alias"])
        require(alias.get("tenant")==tenant and alias.get("state")=="bound"
                and alias.get("routingAllowed") is False,"account_handoff_alias_not_bound")
        roles=w.trust(tenant,s)
        now=w.now()
        writers,records={},{}
        for role in ROLES:
            data=verify(proofs[role],roles[role]["publicKey"])
            record=(sync_record if role=="sync" else history_record)(data["startup"])
            summary=data["checkpointSummary"]
            expected={"schema":1,"kind":"account_admission_role_startup",**binding,
                      "role":role,"reservationDigest":reservation_digest,
                      "planDigest":reservation["planDigest"],
                      "allocationDigest":digest(s["accountEnrollment"]["allocations"][role]),
                      "startup":record,"checkpointSummary":summary,"verifiedUnix":data["verifiedUnix"]}
            require(data==expected and type(data["schema"]) is int
                    and type(data["verifiedUnix"]) is int
                    and now>=reservation["reservedUnix"]
                    and max(reservation["reservedUnix"],now-STOP_EVIDENCE_TTL)
                        <=data["verifiedUnix"]<=now+CLOCK_SKEW
                    and digest(summary)==binding["checkpointDigest"],
                    "account_startup_proof_mismatch_or_stale")
            plan=reservation["plan"]["roles"][role]
            writer=identity(record["identity"])
            require(record["tenant"]==tenant and record["role"]==role and record["epoch"]==1
                    and record["refs"]==s["refs"] and record["anchor"]==s["anchor"]
                    and writer["nodeUid"]==plan["nodeUid"]
                    and writer["pvcUids"]==sorted(v["pvcUid"] for v in plan["claims"].values()),
                    "account_startup_record_binding_mismatch")
            if role=="sync":
                require(all(record[k]==summary[k] for k in ("deviceId","folderId","identitySha256"))
                        and all(summary[k]==v for k,v in record["checkpoint"].items()),
                        "account_startup_checkpoint_mismatch")
            records[role]=digest(record)
            writers[role]=writer
        require(writers["sync"]["podUid"]!=writers["history"]["podUid"],
                "writer_identity_collision")
        receipt=sign({"schema":1,"kind":"account_admission_consumed",**binding,
                      "reservationDigest":reservation_digest,"plan":reservation["plan"],"planDigest":reservation["planDigest"],
                      "writers":writers,"startupDigests":records,"proofsDigest":digest(proofs),
                      "consumedUnix":now,"activationAllowed":False},w.key)
        s["writerFence"]={"epoch":1,"phase":"open","writers":writers,"leases":{},"freeze":None}
        s["accountAdmissionConsumed"]=receipt
        for key in ("accountAdmission","accountHandoff","accountHandoffClosed","accountCheckpoint"):
            s.pop(key,None)
        return receipt


def state(s):
    value = s.get("writerFence")
    require(isinstance(value, dict), "writer_fencing_not_enrolled")
    return value


def identity(value):
    require(isinstance(value, dict) and set(value) == {"podUid", "pvcUids", "nodeUid"}
            and identifier(value["podUid"]) and identifier(value["nodeUid"])
            and isinstance(value["pvcUids"], list) and 1 <= len(value["pvcUids"]) <= 8
            and all(identifier(x) for x in value["pvcUids"])
            and value["pvcUids"] == sorted(set(value["pvcUids"])), "invalid_writer_identity")
    return value


def enroll(w, tenant, writers):
    """Trusted OFFLINE provisioning only. Never reset a prior enrollment."""
    require(isinstance(writers, dict) and set(writers) == set(ROLES), "invalid_writer_pair")
    writers = {role: identity(v) for role, v in writers.items()}
    require(writers["sync"]["podUid"] != writers["history"]["podUid"]
            and not set(writers["sync"]["pvcUids"]) & set(writers["history"]["pvcUids"]), "writer_identity_collision")
    with w.transaction(tenant) as s:
        require(s.get("accountEnrollment") is None,
                "account_writer_enrollment_requires_verified_admission")
        require(s.get("writerFence") is None and s["repair"] is None and s["challenge"] is None,
                "writer_fencing_already_enrolled_or_busy")
        s["writerFence"] = {"epoch": 1, "phase": "open", "writers": writers,
                            "leases": {}, "freeze": None}
        return {"epoch": 1, "phase": "open", "activationAllowed": False}


def permit(w, tenant, role, envelope, *, initial_account=False):
    require(role in ROLES, "invalid_role")
    # The coordinator certificate alone cannot request a lease for an
    # arbitrary writer: require the independently pinned role key.
    data = verify(envelope, w.trust(tenant)[role]["publicKey"])
    require(isinstance(data, dict) and set(data) == {"schema", "kind", "tenant", "role",
            "epoch", "identity", "requestId", "issuedUnix"}, "invalid_lease_request")
    require(data["schema"] == 1 and data["kind"] == "writer_permit_request"
            and data["tenant"] == tenant and data["role"] == role
            and identifier(data["requestId"]), "lease_request_identity_mismatch")
    with w.transaction(tenant) as s:
        f = state(s)
        if s.get("accountEnrollment") is not None and f["epoch"]==1:
            # The generic coordinator writer-permit route must never
            # bypass the first-epoch account consumption/anchor checks,
            # even if a valid role signature is supplied to that route.
            require(initial_account,"account_writer_requires_initial_permit")
            first_account_writer_state(s,w.key,tenant,s["accountBootstrapAlias"],
                                       digest(s["accountAdmissionConsumed"]),private=True)
        else:
            require(not initial_account,"account_initial_permit_not_current")
        now = w.now()
        require(f["phase"] == "open" and s["repair"] is None, "writer_frozen")
        require(data["epoch"] == f["epoch"] and identity(data["identity"]) == f["writers"][role],
                "writer_identity_or_epoch_mismatch")
        require(type(data["issuedUnix"]) is int and now - 15 <= data["issuedUnix"] <= now + CLOCK_SKEW,
                "lease_request_stale")
        previous = f["leases"].get(role)
        if previous:
            if data["requestId"] == previous["requestId"]:
                # Exact duplicate is idempotent; never extend its deadline.
                require(digest(data) == previous["requestDigest"], "lease_request_conflict")
                return previous["envelope"]
            require(data["issuedUnix"] > previous["requestUnix"], "lease_request_replayed")
        payload = {"schema": 1, "kind": "writer_permit", "tenant": tenant, "role": role,
                   "epoch": f["epoch"], "identity": f["writers"][role],
                   "sequence": (previous["sequence"] + 1 if previous else 1),
                   "issuedUnix": now, "expiresUnix": now + PERMIT_TTL}
        result = sign(payload, w.key)
        f["leases"][role] = {"requestId": data["requestId"], "requestDigest": digest(data),
                             "requestUnix": data["issuedUnix"], "sequence": payload["sequence"],
                             "expiresUnix": payload["expiresUnix"], "envelope": result}
        return result


def freeze(w, tenant, incident, target_role=None, target_pvc=None, target_live_pvc=None):
    require(identifier(incident), "invalid_incident")
    require((target_role is None and target_pvc is None) or
            (target_role in ROLES and identifier(target_pvc)), "invalid_repair_plan")
    require(target_live_pvc is None or (target_role == "sync"
            and identifier(target_live_pvc) and target_live_pvc != target_pvc),
            "invalid_live_repair_target")
    with w.transaction(tenant) as s:
        require(s.get("providerHandoff") is None,"provider_handoff_pending_activation")
        f = state(s)
        plan = None if target_role is None else {"targetRole": target_role, "targetPvcUid": target_pvc,
                   "generation": s["generation"], "anchorDigest": s["anchorDigest"]}
        if plan is not None:
            enrolled = {uid for v in f["writers"].values() for uid in v["pvcUids"]}
            require(s["generation"] > 0 and target_pvc not in enrolled
                    and (target_live_pvc is None or target_live_pvc not in enrolled),
                    "repair_requires_new_volume_and_anchor")
            if target_live_pvc is not None:
                require(len(f["writers"]["sync"]["pvcUids"]) == 2, "invalid_live_repair_target")
                plan["targetLivePvcUid"] = target_live_pvc
        if f["phase"] != "open":
            require(f["freeze"]["incident"] == incident, "different_freeze_active")
            existing = f["freeze"].get("plan")
            # Freeze immediately, even if no spare capacity is available.
            # Attach the exact target set later in the same witness CAS; never
            # change the signed challenge, epoch, deadline or stop proofs.
            if plan is not None:
                require(existing == plan or (existing is None and s["repair"] is None
                        and s["challenge"] is None), "different_freeze_active")
                if existing is None:
                    f["freeze"]["plan"] = plan
            return sign(f["freeze"]["challenge"], w.key)
        require(s["repair"] is None, "witness_busy")
        # An emergency freeze supersedes a pending anchor scan; its evidence
        # can no longer commit. Never wait 48h for an abandoned challenge.
        s["challenge"] = None
        now = w.now()
        prior = f["epoch"]
        f["epoch"] += 1
        # Wait out every previously issued permit, including clock skew.
        # This waiting period is necessary but never sufficient for fencing.
        deadline = max([now] + [v["expiresUnix"] for v in f["leases"].values()]) + CLOCK_SKEW
        challenge = {"schema": 1, "kind": "writer_freeze", "tenant": tenant,
                     "incident": incident, "nonce": secrets.token_hex(32),
                     "previousEpoch": prior, "epoch": f["epoch"],
                     "writers": f["writers"], "notBeforeUnix": deadline,
                     "issuedUnix": now}
        f["phase"] = "freezing"
        f["freeze"] = {"incident": incident, "challenge": challenge, "proofs": {}, "plan": plan}
        return sign(challenge, w.key)


def confirm_stop(w, tenant, role, envelope):
    require(role in ROLES, "invalid_role")
    data = verify(envelope, w.trust(tenant)[role]["publicKey"])
    with w.transaction(tenant) as s:
        require(s.get("providerHandoff") is None,"provider_handoff_pending_activation")
        f = state(s)
        require(f["phase"] in ("freezing", "frozen"), "freeze_not_active")
        ch = f["freeze"]["challenge"]
        expected = {"schema": 1, "kind": "writer_stopped", "tenant": tenant, "role": role,
                    "challengeDigest": digest(ch), "identity": ch["writers"][role],
                    "epoch": ch["epoch"], "processesStopped": True,
                    "writeAccessRevoked": True, "oldVolumesIsolated": True}
        require(isinstance(data, dict) and set(data) == set(expected) | {"verifiedUnix", "method", "evidenceDigest"}
                and all(data.get(k) == v for k, v in expected.items())
                and all(data[k] is True for k in ("processesStopped", "writeAccessRevoked", "oldVolumesIsolated")),
                "stop_evidence_mismatch")
        require(data["method"] in ("trusted_host_runtime", "provider_fence")
                and isinstance(data["evidenceDigest"], str) and len(data["evidenceDigest"]) == 64
                and all(c in "0123456789abcdef" for c in data["evidenceDigest"]), "stop_evidence_missing")
        now = w.now()
        require(type(data["verifiedUnix"]) is int and ch["notBeforeUnix"] <= data["verifiedUnix"] <= now
                and now - data["verifiedUnix"] <= STOP_EVIDENCE_TTL, "stop_evidence_stale_or_early")
        old = f["freeze"]["proofs"].get(role)
        if old:
            require(old == envelope, "stop_evidence_conflict")
        f["freeze"]["proofs"][role] = envelope
        if set(f["freeze"]["proofs"]) == set(ROLES):
            f["phase"] = "frozen"
        return {"epoch": f["epoch"], "phase": f["phase"], "activationAllowed": False}


def require_repair_frozen(s, target_role=None, target_pvc=None):
    require(s.get("providerHandoff") is None,"provider_handoff_pending_activation")
    # Legacy reference staging can remain non-activating. Once enrolled,
    # no new repair challenge or ticket may bypass the writer freeze.
    if s.get("writerFence") is not None:
        f = state(s)
        require(f["phase"] == "frozen", "writers_not_confirmed_frozen")
        plan = f["freeze"].get("plan")
        require(plan is not None and plan["generation"] == s["generation"]
                and plan["anchorDigest"] == s["anchorDigest"], "frozen_repair_plan_missing")
        if target_role is not None:
            require(plan["targetRole"] == target_role and plan["targetPvcUid"] == target_pvc,
                    "frozen_repair_target_mismatch")


def cutover_status(s):
    f = s.get("writerFence")
    repair = s.get("repair")
    blockers = []
    if s.get("providerHandoff") is not None:
        blockers.append("provider_handoff_pending_activation")
    if not f or f["phase"] != "frozen":
        blockers.append("writer_stop_evidence")
    if not repair or repair["state"] != "staged_verified":
        blockers.append("verified_staging")
    # These are deliberately unconditional until actually implemented.
    blockers += ["logical_retention_enforcement", "external_rollback_watermark",
                 "verified_target_mount_and_worktree", "replacement_writer_enrollment",
                 "provider_fence_and_cutover_adapter"]
    return {"tenant": s["tenant"], "generation": s["generation"],
            "epoch": f["epoch"] if f else None, "blockers": blockers,
            "activationAllowed": False}
