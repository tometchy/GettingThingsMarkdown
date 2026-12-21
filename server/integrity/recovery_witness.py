#!/usr/bin/env python3
"""Independent single-authority recovery metadata witness, CLI reference.

Only metadata is stored, never Git objects, credentials or user plaintext.
A durable generation is NOT a writer fence. No live activation is authorized.
Deploy on a separate trust domain; restoring an older witness disk snapshot
is not safe without an externally protected monotonic watermark.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from urllib.parse import urlsplit

from recovery_crypto import RecoveryError, canonical, decode, digest, fingerprint, read, sign, verify, sign_bytes

TENANT = re.compile(r"gtm-[0-9a-f]{32}\Z")
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
ROLES = ("sync", "history")
REQUIRED = {"refs/heads/" + b for b in ("main", "gtm-tenant", "gtm-vault", "gtm-mail")}
TTL = 48 * 3600
EVIDENCE_MAX_AGE = 24 * 3600
TICKET_TTL = 900


def require(condition, reason):
    if not condition:
        raise RecoveryError(reason)


def identifier(v):
    return isinstance(v, str) and bool(ID.fullmatch(v))


def refmap(value):
    require(isinstance(value, dict) and REQUIRED <= set(value), "required_branches_missing")
    require(len(value) <= 10000, "too_many_refs")
    for ref, oid in value.items():
        require(isinstance(ref, str) and ref.startswith("refs/") and not ref.startswith("refs/replace/")
                and not any(c in ref for c in (" ", "~", "^", ":", "?", "*", "[", "\\", "..", "@{"))
                and all(p and not p.startswith(".") and not p.endswith(".lock") for p in ref.split("/"))
                and not ref.endswith(".") and all(32 < ord(c) < 127 for c in ref)
                and isinstance(oid, str) and OID.fullmatch(oid), "invalid_ref")
    require(len({len(v) for v in value.values()}) == 1, "mixed_object_format")
    return value


def verify_scan_evidence(challenge, tenant, role, entry, envelope, now):
    """Verify the existing replica scan contract without a witness private key."""
    require(challenge is not None and now < challenge["expiresUnix"], "challenge_expired")
    data = verify(envelope, entry["publicKey"])
    fields = {"schema", "kind", "tenant", "role", "cloud",
              "challengeDigest", "refs", "verifiedUnix", "appendOnlyVerified"}
    if challenge.get("purpose") in ("frozen_final_anchor", "account_bootstrap", "account_pre_enrollment", "account_sync_checkpoint") and isinstance(data, dict) and "accountConfig" in data:
        fields.add("accountConfig")
    if challenge.get("purpose") == "account_sync_checkpoint":
        fields.update({"accountConfig", "syncCheckpoint"})
    if challenge.get("purpose")=="account_live_append":
        fields.update({"consumptionDigest","startupDigest","permit","runtimeId"})
    require(isinstance(data, dict) and set(data) == fields, "invalid_evidence_schema")
    require(data["schema"] == 1 and data["kind"] == "replica_scan" and data["tenant"] == tenant
            and data["role"] == role and data["cloud"] == entry["cloud"]
            and data["challengeDigest"] == digest(challenge), "evidence_identity_mismatch")
    require(type(data["verifiedUnix"]) is int and challenge["issuedUnix"] <= data["verifiedUnix"] <= now
            and now - data["verifiedUnix"] <= EVIDENCE_MAX_AGE,
            "evidence_time_invalid")
    require(data["appendOnlyVerified"] is True, "append_only_not_verified")
    if challenge.get("purpose") == "account_sync_checkpoint":
        checkpoint = data["syncCheckpoint"]
        require(isinstance(checkpoint, dict) and set(checkpoint) ==
                {"engineVersion", "payloadSha256", "homeDigest", "markerDigest", "filesDigest",
                 "identitySha256", "deviceId", "folderId"}, "invalid_checkpoint_evidence")
        hashes = checkpoint["identitySha256"]
        require(isinstance(hashes, dict) and set(hashes) == {"config.xml", "cert.pem", "key.pem"}
                and all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
                        for v in [*hashes.values(), *(checkpoint[k] for k in
                            ("payloadSha256", "homeDigest", "markerDigest", "filesDigest"))])
                and isinstance(checkpoint["engineVersion"], str)
                and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", checkpoint["engineVersion"])
                and isinstance(checkpoint["deviceId"], str)
                and re.fullmatch(r"[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}", checkpoint["deviceId"])
                and checkpoint["folderId"] == "notes", "invalid_checkpoint_evidence")
    return refmap(data["refs"])

def account_watermark(envelope, key, tenant, *, private=False):
    """Independently signed account version; never contains account data."""
    if envelope is None:
        return None
    record = verify(envelope, key, private=private)
    require(isinstance(record, dict)
            and set(record) == {"schema", "kind", "tenant", "version", "recordDigest"}
            and type(record["schema"]) is int and record["schema"] == 1
            and record["kind"] == "account_config_watermark" and record["tenant"] == tenant
            and type(record["version"]) is int and record["version"] > 0
            and isinstance(record["recordDigest"], str)
            and re.fullmatch(r"[a-f0-9]{64}", record["recordDigest"]),
            "invalid_account_watermark")
    return record


def advance_account_watermark(w, state, manifest, sync, history):
    """Called inside the existing anchor CAS (frozen or pre-enrollment),
    after both signatures and complete Git manifests have been checked.
    No separate write/ACK.
    """
    prior = account_watermark(state.get("accountWatermark"), w.key, state["tenant"], private=True)
    a, b = sync.get("accountConfig"), history.get("accountConfig")
    require(a == b, "account_config_attestations_disagree")
    tenant_ref = "refs/heads/gtm-tenant"
    if a is None:
        require(prior is None or manifest[tenant_ref] == state["refs"][tenant_ref],
                "account_config_attestation_required")
        return
    from witness_watermark import WatermarkedStore
    require(isinstance(w.store, WatermarkedStore), "account_requires_watermarked_quorum")
    require(isinstance(a, dict)
            and set(a) == {"version", "recordDigest", "previousConfig", "generation"}
            and type(a["version"]) is int and a["version"] > 0
            and type(a["generation"]) is int and 0 < a["generation"] <= state["generation"] + 1
            and isinstance(a["recordDigest"], str) and re.fullmatch(r"[a-f0-9]{64}", a["recordDigest"])
            and (a["previousConfig"] is None or isinstance(a["previousConfig"], str)
                 and re.fullmatch(r"[a-f0-9]{64}", a["previousConfig"])),
            "invalid_account_config_attestation")
    if prior and a["version"] == prior["version"]:
        require(a["recordDigest"] == prior["recordDigest"], "account_config_substitution")
        return
    require(a["generation"] == state["generation"] + 1
            and manifest[tenant_ref] != state["refs"].get(tenant_ref)
            and (prior is None or (a["version"] == prior["version"] + 1
                                   and a["previousConfig"] == prior["recordDigest"])),
            "account_config_watermark_conflict")
    state["accountWatermark"] = sign({"schema": 1, "kind": "account_config_watermark",
                                      "tenant": state["tenant"], "version": a["version"],
                                      "recordDigest": a["recordDigest"]}, w.key)


def config(path, witness_key, *, allow_empty=False):
    data = decode(read(path))
    require(isinstance(data, dict) and set(data) == {"tenants"}, "invalid_config")
    witness_fp = fingerprint(witness_key, True)
    result = {}
    for tenant, roles in data["tenants"].items():
        require(TENANT.fullmatch(tenant) and set(roles) == set(ROLES), "invalid_tenant")
        fps = {witness_fp}
        clouds = set()
        result[tenant] = {}
        for role, entry in roles.items():
            require(set(entry) == {"cloud", "publicKey", "sourceUrl"} and identifier(entry["cloud"]), "invalid_replica_config")
            url = urlsplit(entry["sourceUrl"])
            require(url.scheme == "https" and url.hostname and not url.username and not url.password
                    and not url.query and not url.fragment, "invalid_source_url")
            require(entry["cloud"] not in clouds, "replicas_not_independent")
            key = str(Path(entry["publicKey"]).resolve(strict=True))
            fp = fingerprint(key)
            require(fp not in fps, "replica_keys_not_independent")
            fps.add(fp)
            clouds.add(entry["cloud"])
            result[tenant][role] = {**entry, "publicKey": key, "fingerprint": fp}
    require(bool(result) or allow_empty, "empty_config")
    return result


class Witness:
    def __init__(self, root, cfg, key, clock=time.time, store=None, *, account_authorities=None):
        self.store = store
        if store is None:
            self.root = Path(root)
            self.root.mkdir(mode=0o700, parents=False, exist_ok=True)
            st = self.root.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0,
                    "insecure_witness_directory")
        else:
            require(root is None, "ambiguous_witness_backend")
        self.cfg, self.key, self.clock = cfg, key, clock
        self.account_authorities = account_authorities
        if account_authorities is not None:
            from witness_watermark import WatermarkedStore
            require(isinstance(store, WatermarkedStore), "account_enrollment_requires_watermarked_quorum")

    def now(self):
        return int(self.clock())

    def trust(self, tenant, state=None):
        if tenant in self.cfg:
            require(state is None or state.get("accountEnrollment") is None,
                    "account_enrollment_static_config_conflict")
            return self.cfg[tenant]
        require(self.account_authorities is not None, "unknown_tenant")
        if state is None:
            state = self.status(tenant)
        from account_enrollment import trust
        return trust(self, tenant, state)

    def trust_digest(self, tenant, state=None, *, trust=None):
        entries = self.trust(tenant, state) if trust is None else trust
        return digest({role: {k: entry[k] for k in ('cloud', 'sourceUrl', 'fingerprint')}
                       for role, entry in entries.items()})

    def parse_state(self, raw, tenant):
        state = verify(decode(raw), self.key, private=True)
        require(isinstance(state, dict) and state.get('schema') == 1 and state.get('tenant') == tenant
                and state.get('trustDigest') == self.trust_digest(tenant, state), 'invalid_witness_state_or_trust_change')
        if state.get("providerHandoff") is not None:
            h=verify(state["providerHandoff"],self.key,private=True)
            require(h["kind"]=="provider_trust_handoff" and h["tenant"]==tenant
                    and h["generation"]==state["generation"] and h["anchorDigest"]==state["anchorDigest"]
                    and h["newTrustDigest"]==state["trustDigest"]
                    and state["writerFence"]["phase"]=="frozen"
                    and h["epoch"]==state["writerFence"]["epoch"]
                    and h["freezeDigest"]==digest(state["writerFence"]["freeze"])
                    and h["activationAllowed"] is False and h["sourceDeletionAllowed"] is False,
                    "invalid_frozen_provider_handoff")
        watermark = account_watermark(state.get("accountWatermark"), self.key, tenant, private=True)
        if state.get("accountBootstrapAlias") is not None:
            from account_alias import check_alias
            check_alias(state["accountBootstrapAlias"])
            require(watermark is not None and state["generation"] > 0,
                    "invalid_account_bootstrap_state")
        if state['generation']:
            anchor = verify(state['anchor'], self.key, private=True)
            require(anchor['generation'] == state['generation'] and anchor['tenant'] == tenant
                    and anchor['refsDigest'] == digest(state['refs'])
                    and digest(anchor) == state['anchorDigest'], 'invalid_anchor')
        if state.get("accountCheckpoint") is not None:
            from writer_fence import account_handoff_binding
            account_handoff_binding(state,self.key,private=True)
        if state.get("accountHandoff") is not None:
            from writer_fence import account_handoff_receipt
            account_handoff_receipt(state,self.key,private=True)
        if state.get("accountHandoffClosed") is not None:
            from writer_fence import account_handoff_closed
            account_handoff_closed(state,self.key,private=True)
        if state.get("accountAdmission") is not None:
            from writer_fence import account_admission_reservation
            account_admission_reservation(state,self.key,private=True)
        if state.get("accountAdmissionConsumed") is not None:
            from writer_fence import account_admission_consumed
            account_admission_consumed(state,self.key,private=True)
        return state

    def read_state(self, path, tenant):
        return self.parse_state(read(path), tenant)

    def genesis(self, tenant, *, trust=None):
        return {"schema": 1, "tenant": tenant, "generation": 0,
                "trustDigest": self.trust_digest(tenant, trust=trust),
                "refs": {}, "anchorDigest": None, "challenge": None,
                "repair": None, "lastClosedRepair": None, "revision": 0}

    @contextlib.contextmanager
    def transaction(self, tenant, initialize=False):
        require(TENANT.fullmatch(tenant) and (tenant in self.cfg or self.account_authorities is not None),
                "unknown_tenant")
        require(not initialize or tenant in self.cfg, "account_dynamic_enrollment_required")
        if self.store is not None:
            raw, revision = self.store.read(tenant)
            require((raw is None) == initialize, "witness_state_missing_or_already_initialized")
            state = self.genesis(tenant) if initialize else self.parse_state(raw, tenant)
            before = canonical(state)
            yield state
            # Idempotent retries do not need a new revision, fsync or CAS.
            # Still revalidate the exact linearizable state: a concurrent
            # freeze or other mutation must not yield a stale success.
            if not initialize and canonical(state)==before:
                require(self.store.read(tenant)==(raw,revision),"witness_cas_conflict")
                return
            state["revision"] += 1
            require(self.store.cas(tenant, revision, canonical(sign(state, self.key))), "witness_cas_conflict")
            return
        lock = self.root / (tenant + ".lock")
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            path = self.root / (tenant + ".json")
            if path.exists():
                # Corrupt metadata fails closed; no implicit reinitialization.
                state = self.read_state(path, tenant)
            else:
                require(initialize, "witness_state_missing")
                # A missing state is never implicitly treated as genesis. The
                # independent provisioning process must explicitly enroll it.
                state = self.genesis(tenant)
            if initialize:
                require(not path.exists(), "tenant_already_initialized")
            before = canonical(state)
            yield state
            if not initialize and canonical(state)==before:
                return
            state["revision"] += 1
            self.write(path, canonical(sign(state, self.key)))
        finally:
            os.close(fd)

    def write(self, path, raw):
        with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as f:
            tmp = f.name
            try:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        try:
            os.replace(tmp, path)
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def initialize(self, tenant):
        with self.transaction(tenant, initialize=True):
            return {"tenant": tenant, "generation": 0, "activationAllowed": False}

    def status(self, tenant):
        # Read with same lock; no state-changing command required.
        require(TENANT.fullmatch(tenant) and (tenant in self.cfg or self.account_authorities is not None),
                "unknown_tenant")
        if self.store is not None:
            raw, _ = self.store.read(tenant)
            require(raw is not None, "witness_state_missing")
            return self.parse_state(raw, tenant)
        path = self.root / (tenant + ".json")
        if not path.exists():
            raise RecoveryError("witness_state_missing")
        return self.read_state(path, tenant)

    def challenge(self, tenant, kind, target_role=None, target_pvc=None, *, alias=None, purpose=None):
        with self.transaction(tenant) as s:
            now = self.now()
            require(kind in ("anchor", "repair"), "invalid_challenge_kind")
            require(s.get("accountHandoff") is None,
                    "account_handoff_pending_writer_admission")
            active = s["challenge"]
            # Exact account retries recover the original challenge; never
            # replace an active challenge or prolong the alias deadline.
            enrollment = s.get("accountEnrollment")
            require(purpose in (None, "account_sync_checkpoint", "account_live_append"), "invalid_challenge_purpose")
            first_account=bool(enrollment is not None and (s.get("writerFence") or {}).get("epoch")==1
                               and s["writerFence"]["phase"]=="open")
            if first_account or purpose=="account_live_append":
                from writer_fence import first_account_writer_state,live_append_challenge_matches
                require(first_account and kind=="anchor" and purpose=="account_live_append"
                        and alias is None and target_role is None and target_pvc is None,
                        "account_live_append_challenge_required")
                consumption=digest(s["accountAdmissionConsumed"])
                first_account_writer_state(s,self.key,tenant,s["accountBootstrapAlias"],consumption,private=True)
                if active is not None and active["expiresUnix"]>now:
                    require(live_append_challenge_matches(s,active,consumption),"challenge_already_active")
                    return sign(active,self.key)
            if purpose == "account_sync_checkpoint":
                allocation = (enrollment or {}).get("allocations", {}).get("sync", {})
                require(kind == "anchor" and alias is not None and s["generation"] > 0
                        and s.get("writerFence") is None and allocation.get("schema") == 2
                        and allocation.get("livePvcUid"), "checkpoint_requires_paired_enrollment")
            if enrollment is not None and s.get("writerFence") is None:
                require(kind == "anchor" and alias == enrollment["alias"],
                        "account_enrollment_requires_alias_challenge")
            if active is not None and active["expiresUnix"] > now and alias is not None:
                require(kind == "anchor" and target_role is None and target_pvc is None
                        and active.get("alias") == alias and s.get("writerFence") is None
                        and active.get("purpose") == (purpose or ("account_bootstrap" if s["generation"] == 0
                                                                  else "account_pre_enrollment")),
                        "challenge_already_active")
                from account_alias import status
                reservation = status(self, alias)
                require(reservation.get("tenant") == tenant
                        and reservation["state"] == ("pending" if s["generation"] == 0 else "bound"),
                        "account_reservation_or_enrollment_changed")
                return sign(active, self.key)
            require(active is None or active["expiresUnix"] <= now, "challenge_already_active")
            require(s["repair"] is None, "repair_already_active")
            if kind == "repair":
                from writer_fence import require_repair_frozen
                require_repair_frozen(s, target_role, target_pvc)
                require(s["generation"] > 0 and target_role in ROLES and identifier(target_pvc), "invalid_repair_target")
            else:
                require(s.get("writerFence") is None or s["writerFence"]["phase"] == "open", "writers_frozen")
                require(target_role is None and target_pvc is None, "invalid_anchor_target")
            challenge = {"schema": 1, "kind": kind, "tenant": tenant, "nonce": secrets.token_hex(32),
                         "generation": s["generation"], "anchorDigest": s["anchorDigest"],
                         "previousRefs": s["refs"], "issuedUnix": now, "expiresUnix": now + TTL,
                         "targetRole": target_role, "targetPvcUid": target_pvc}
            if alias is not None:
                from account_alias import status
                require(kind == "anchor" and s.get("writerFence") is None,
                        "account_challenge_requires_unenrolled_tenant")
                reservation = status(self, alias)
                require(reservation.get("tenant") == tenant, "account_bootstrap_alias_mismatch")
                if s["generation"] == 0:
                    require(reservation["state"] == "pending" and s["refs"] == {},
                            "account_bootstrap_reservation_expired")
                    challenge.update(purpose="account_bootstrap", alias=alias,
                                     expiresUnix=min(challenge["expiresUnix"], reservation["expiresUnix"]))
                else:
                    require(s.get("accountBootstrapAlias") == alias and reservation["state"] == "bound",
                            "account_bootstrap_alias_not_bound")
                    challenge.update(purpose=purpose or "account_pre_enrollment", alias=alias)
            else:
                require(s.get("accountBootstrapAlias") is None or s.get("writerFence") is not None,
                        "account_pre_enrollment_requires_alias_challenge")
            if purpose=="account_live_append":
                from retention_protection import pending_roots
                challenge.update(purpose=purpose,consumptionDigest=consumption,expiresUnix=now+120,
                                 retentionRefs=pending_roots(s))
            s["challenge"] = challenge
            return sign(challenge, self.key)

    def evidence(self, s, role, envelope):
        return verify_scan_evidence(s["challenge"], s["tenant"], role,
                                    self.trust(s["tenant"], s)[role], envelope, self.now())

    def anchor(self, tenant, sync, history):
        with self.transaction(tenant) as s:
            ch = s["challenge"]
            require(ch is not None and ch["kind"] == "anchor" and s["repair"] is None, "no_anchor_challenge")
            a, b = self.evidence(s, "sync", sync), self.evidence(s, "history", history)
            require(a == b, "replicas_disagree")
            purpose = ch.get("purpose")
            if purpose=="account_live_append":
                from writer_fence import first_account_writer_state,live_append_challenge_matches
                consumption=digest(s["accountAdmissionConsumed"])
                first_account_writer_state(s,self.key,tenant,s["accountBootstrapAlias"],consumption,private=True)
                require(live_append_challenge_matches(s,ch,consumption),"account_live_append_challenge_required")
                from writer_fence import account_admission_consumed,PERMIT_TTL
                receipt=account_admission_consumed(s,self.key,private=True)
                now=self.now()
                runtime_ids={}
                for role,envelope in (("sync",sync),("history",history)):
                    proof=envelope["payload"]
                    permit=verify(proof["permit"],self.key,private=True)
                    lease=s["writerFence"]["leases"].get(role)
                    require(proof["consumptionDigest"]==consumption
                            and proof["startupDigest"]==receipt["startupDigests"][role]
                            and isinstance(proof["runtimeId"],str) and re.fullmatch(r"[a-f0-9]{64}",proof["runtimeId"])
                            and isinstance(permit,dict) and set(permit)=={"schema","kind","tenant","role","epoch","identity","sequence","issuedUnix","expiresUnix"}
                            and permit["schema"]==1 and permit["kind"]=="writer_permit" and permit["tenant"]==tenant
                            and permit["role"]==role and permit["epoch"]==1 and permit["identity"]==receipt["writers"][role]
                            and type(permit["sequence"]) is int and permit["sequence"]>0 and lease is not None
                            and lease["sequence"]>=permit["sequence"]
                            and type(permit["issuedUnix"]) is int and type(permit["expiresUnix"]) is int
                            and 0<permit["expiresUnix"]-permit["issuedUnix"]<=PERMIT_TTL
                            and permit["issuedUnix"]<=proof["verifiedUnix"]<=now<permit["expiresUnix"]-5,
                            "account_live_append_proof_not_current")
                    runtime_ids[role]=proof["runtimeId"]
                require(len(set(runtime_ids.values()))==2,"account_live_append_proof_not_current")
                old=s["refs"]
                vault="refs/heads/gtm-vault"
                prior_live=s.get("accountLiveAnchor")
                previous_live=verify(prior_live,self.key,private=True) if prior_live else None
                require(previous_live is None or previous_live["runtimeIds"]==runtime_ids,"account_live_append_proof_not_current")
                vault_created=previous_live["vaultCreated"] if previous_live else False
                require(not vault_created or a[vault]==old[vault],"account_live_append_vault_already_created")
                vault_created=vault_created or a[vault]!=old[vault]
                mutable={"refs/heads/main","refs/heads/gtm-vault","refs/heads/gtm-mail"}
                from retention_protection import pending_roots
                allowed=pending_roots(s)
                added=set(a)-set(old)
                require(ch.get("retentionRefs",{})==allowed and set(old)<=set(a)
                        and added<=set(allowed) and all(a[k]==old[k] for k in set(old)-mutable)
                        and all(a[k]==allowed[k] for k in added),
                        "account_live_append_protected_ref_changed")
                # No generation churn on an empty scan, but clear this exact
                # verified challenge in the existing watermarked CAS.
                if a==old:
                    s["challenge"]=None
                    return s["anchor"]
            elif (s.get("accountEnrollment") is not None and (s.get("writerFence") or {}).get("epoch")==1):
                raise RecoveryError("account_live_append_challenge_required")
            if purpose in ("account_bootstrap", "account_pre_enrollment"):
                from account_alias import status
                reservation = status(self, ch["alias"])
                require(s.get("writerFence") is None and reservation.get("tenant") == tenant
                        and reservation["state"] == ("pending" if purpose == "account_bootstrap" else "bound"),
                        "account_reservation_or_enrollment_changed")
                proof = sync["payload"].get("accountConfig")
                require(isinstance(proof, dict) and proof.get("generation") == s["generation"] + 1,
                        "account_config_attestation_required")
                if purpose == "account_bootstrap":
                    root = a["refs/heads/main"]
                    require(s["generation"] == 0 and set(a) == REQUIRED
                            and all(a[ref] == root for ref in REQUIRED - {"refs/heads/gtm-tenant"})
                            and a["refs/heads/gtm-tenant"] != root
                            and proof.get("version") == 1 and proof.get("previousConfig") is None,
                            "account_bootstrap_manifest_invalid")
                    s["accountBootstrapAlias"] = ch["alias"]
                else:
                    require(s.get("accountBootstrapAlias") == ch["alias"],
                            "account_bootstrap_alias_not_bound")
                advance_account_watermark(self, s, a, sync["payload"], history["payload"])
            elif purpose == "account_sync_checkpoint":
                from account_alias import status
                reservation = status(self, ch["alias"])
                require(s.get("writerFence") is None and s.get("accountBootstrapAlias") == ch["alias"]
                        and reservation.get("tenant") == tenant and reservation["state"] == "bound",
                        "account_reservation_or_enrollment_changed")
                old = s["refs"]
                tenant_ref = "refs/heads/gtm-tenant"
                require(set(a) == set(old) and a[tenant_ref] != old[tenant_ref]
                        and all(a[k] == old[k] for k in old if k != tenant_ref),
                        "checkpoint_candidate_refs_invalid")
                require(sync["payload"]["syncCheckpoint"] == history["payload"]["syncCheckpoint"],
                        "checkpoint_attestations_disagree")
                prior = account_watermark(s.get("accountWatermark"), self.key, tenant, private=True)
                proof = sync["payload"]["accountConfig"]
                require(prior is not None and isinstance(proof, dict)
                        and proof.get("version") == prior["version"]
                        and proof.get("recordDigest") == prior["recordDigest"]
                        and type(proof.get("generation")) is int
                        and 0 < proof["generation"] <= s["generation"],
                        "checkpoint_account_watermark_changed")
                advance_account_watermark(self, s, a, sync["payload"], history["payload"])
            else:
                require(s.get("accountWatermark") is None
                        or a["refs/heads/gtm-tenant"] == s["refs"]["refs/heads/gtm-tenant"],
                        "account_config_requires_frozen_anchor")
            # No branch deletion or non-head rewrite in this phase. Actual
            # ancestry is attested by both independent agents.
            for ref, oid in s["refs"].items():
                require(ref in a and (ref.startswith("refs/heads/") or a[ref] == oid), "protected_ref_changed")
            generation = s["generation"] + 1
            from retention_protection import record_anchor
            record_anchor(s, a, generation, self.now())
            record = {"schema": 1, "kind": "generation", "tenant": tenant, "generation": generation,
                      "previousDigest": s["anchorDigest"], "refsDigest": digest(a), "committedUnix": self.now()}
            s.update(generation=generation, refs=a, anchorDigest=digest(record), challenge=None)
            s["anchor"] = sign(record, self.key)
            s.pop("accountHandoffClosed",None)
            if purpose=="account_sync_checkpoint":
                from writer_fence import account_handoff_base
                s["accountCheckpoint"]=sign({"schema":1,"kind":"account_sync_checkpoint_anchor",
                    **account_handoff_base(s,self.key,private=True),
                    "checkpointDigest":digest(sync["payload"]["syncCheckpoint"])},self.key)
            else:
                s.pop("accountCheckpoint",None)
            if purpose=="account_live_append":
                from writer_fence import account_handoff_base
                s["accountLiveAnchor"]=sign({"schema":1,"kind":"account_live_append_anchor",
                    **account_handoff_base(s,self.key,private=True),"consumptionDigest":consumption,
                    "tenantRef":a["refs/heads/gtm-tenant"],"vaultCreated":vault_created,"runtimeIds":runtime_ids,
                    "proofsDigest":digest({"sync":sync,"history":history}),
                    "activationAllowed":False},self.key)
            return s["anchor"]

    def start_repair(self, tenant, evidence):
        with self.transaction(tenant) as s:
            from writer_fence import require_repair_frozen
            require_repair_frozen(s)
            ch = s["challenge"]
            require(ch is not None and ch["kind"] == "repair" and s["repair"] is None, "no_repair_challenge")
            target = ch["targetRole"]
            require_repair_frozen(s, target, ch["targetPvcUid"])
            source = "history" if target == "sync" else "sync"
            require(self.evidence(s, source, evidence) == s["refs"], "source_not_current_anchor")
            op = "repair-" + secrets.token_hex(16)
            s["repair"] = {"operation": op, "generation": s["generation"], "anchorDigest": s["anchorDigest"],
                           "sourceRole": source, "targetRole": target, "targetPvcUid": ch["targetPvcUid"],
                           "state": "authorized", "attempt": 0, "ticket": None, "receipt": None,
                           "createdUnix": self.now(), "retiredAttempts": []}
            s["challenge"] = None
            return dict(s["repair"])

    def ticket(self, tenant, operation):
        with self.transaction(tenant) as s:
            from writer_fence import require_repair_frozen
            require_repair_frozen(s)
            repair = s["repair"]
            require(repair and repair["operation"] == operation and repair["state"] in ("authorized", "ticket_issued"),
                    "repair_not_authorized")
            require(repair["generation"] == s["generation"] and repair["anchorDigest"] == s["anchorDigest"],
                    "repair_generation_changed")
            now = self.now()
            # Expiry prevents new execution, not an already running transfer.
            # Return the existing ticket until a trusted target retires it.
            if repair["ticket"]:
                t = repair["ticket"]
            else:
                repair["attempt"] += 1
                a, b = self.trust(tenant, s)[repair["sourceRole"]], self.trust(tenant, s)[repair["targetRole"]]
                t = {"schema": 1, "operation": operation + "-" + str(repair["attempt"]), "tenant": tenant,
                     "generation": s["generation"], "issuedUnix": now, "expiresUnix": now + TICKET_TTL,
                     "sourceRole": repair["sourceRole"], "sourceCloud": a["cloud"], "sourceUrl": a["sourceUrl"],
                     "targetRole": repair["targetRole"], "targetCloud": b["cloud"],
                     "targetPvcUid": repair["targetPvcUid"], "refs": s["refs"]}
                repair["ticket"] = t
                repair["state"] = "ticket_issued"
            raw = canonical(t)
            return raw, sign_bytes(raw, self.key)

    def receipt(self, tenant, operation, envelope):
        with self.transaction(tenant) as s:
            repair = s["repair"]
            require(repair and repair["operation"] == operation and repair["state"] in ("ticket_issued", "staged_verified"),
                    "no_active_ticket")
            t = repair["ticket"]
            data = verify(envelope, self.trust(tenant, s)[repair["targetRole"]]["publicKey"])
            expected = {"schema": 1, "operation": t["operation"], "tenant": tenant,
                        "generation": t["generation"], "targetPvcUid": t["targetPvcUid"],
                        "ticketSha256": hashlib.sha256(canonical(t)).hexdigest(),
                        "refsVerified": len(t["refs"]), "activationAllowed": False, "state": "staged_verified"}
            require(isinstance(data, dict) and all(data.get(k) == v for k, v in expected.items())
                    and data.get("activationAllowed") is False and data.get("physicalScrub") is True,
                    "receipt_mismatch_or_no_physical_scrub")
            require(type(data.get("completedUnix")) is int and t["issuedUnix"] <= data["completedUnix"] <= self.now(),
                    "receipt_time_invalid")
            if repair["state"] == "staged_verified":
                require(data == repair["receipt"], "receipt_conflict")
            repair["receipt"] = data
            repair["state"] = "staged_verified"
            # Receipt does not unlock generation changes or authorize cutover.
            return {"operation": operation, "state": repair["state"], "activationAllowed": False}

    def retire_attempt(self, tenant, operation, envelope):
        with self.transaction(tenant) as s:
            repair = s["repair"]
            require(repair and repair["operation"] == operation and repair["state"] == "ticket_issued",
                    "no_active_ticket")
            ticket = repair["ticket"]
            require(ticket and self.now() >= ticket["expiresUnix"], "ticket_still_valid")
            data = verify(envelope, self.trust(tenant, s)[repair["targetRole"]]["publicKey"])
            expected = {"schema": 1, "kind": "attempt_retired", "operation": ticket["operation"],
                        "tenant": tenant, "generation": s["generation"],
                        "targetPvcUid": ticket["targetPvcUid"],
                        "ticketSha256": hashlib.sha256(canonical(ticket)).hexdigest(),
                        "stagingStopped": True, "stagingIsolated": True}
            require(isinstance(data, dict) and set(data) == set(expected) | {"verifiedUnix"}
                    and all(data.get(k) == v for k, v in expected.items())
                    and data.get("stagingStopped") is True and data.get("stagingIsolated") is True,
                    "invalid_retirement_evidence")
            require(type(data["verifiedUnix"]) is int and ticket["expiresUnix"] <= data["verifiedUnix"] <= self.now()
                    and self.now() - data["verifiedUnix"] <= 600, "retirement_evidence_stale")
            require(len(repair["retiredAttempts"]) < 32, "attempt_limit")
            # This is trusted target evidence, not provider-level fencing.
            # Staged data are kept isolated; no delete or reuse authorized.
            repair["retiredAttempts"].append({"operation": ticket["operation"], "digest": digest(data)})
            repair["ticket"] = None
            repair["state"] = "authorized"
            return {"operation": operation, "state": "authorized", "activationAllowed": False}

    def abort(self, tenant, operation):
        with self.transaction(tenant) as s:
            repair = s["repair"]
            require(repair and repair["operation"] == operation, "unknown_repair")
            require(repair["ticket"] is None, "retirement_required_before_abort")
            s["lastClosedRepair"] = {"operation": operation, "generation": repair["generation"],
                                     "state": "aborted", "closedUnix": self.now()}
            s["repair"] = None
            return s["lastClosedRepair"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("config", "key", "tenant"):
        p.add_argument("--" + key, required=True)
    backend = p.add_mutually_exclusive_group(required=True)
    backend.add_argument("--state-dir")
    backend.add_argument("--etcd-config")
    p.add_argument("--watermark-dir", help="Independent durable directory for etcd rollback protection")
    p.add_argument("--account-enrollment-config", help="Pinned independent allocation authorities")
    p.add_argument("--allow-unwatermarked-development", action="store_true",
                   help="Explicitly unsafe etcd development mode only")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("initialize")
    sub.add_parser("frozen-anchor-challenge")
    c = sub.add_parser("finalize-frozen-anchor")
    for name in ("challenge","sync","history"):
        c.add_argument(name)
    c.add_argument("--apply-development",action="store_true")
    c = sub.add_parser("plan-provider-migration")
    c.add_argument("role", choices=ROLES)
    c.add_argument("target_inventory")
    c.add_argument("generation", type=int)
    c.add_argument("--frozen",action="store_true")
    c = sub.add_parser("migration-scan-challenge")
    c.add_argument("plan")
    c = sub.add_parser("commit-provider-handoff")
    for name in ("plan","old_sync","old_history","candidate","new_config"):
        c.add_argument(name)
    c.add_argument("--apply-development",action="store_true")
    c = sub.add_parser("review-provider-migration")
    c.add_argument("plan")
    c.add_argument("evidence")
    c.add_argument("new_public")
    c = sub.add_parser("reserve-retention")
    c.add_argument("hold_id")
    c.add_argument("generation",type=int)
    c = sub.add_parser("enroll-writers")
    c.add_argument("identities")
    c = sub.add_parser("challenge")
    c.add_argument("kind", choices=("anchor", "repair"))
    c.add_argument("--target-role", choices=ROLES)
    c.add_argument("--target-pvc")
    c = sub.add_parser("anchor")
    c.add_argument("sync")
    c.add_argument("history")
    c = sub.add_parser("start-repair")
    c.add_argument("evidence")
    c = sub.add_parser("ticket")
    c.add_argument("operation")
    c.add_argument("output")
    c = sub.add_parser("receipt")
    c.add_argument("operation")
    c.add_argument("evidence")
    c = sub.add_parser("retire-attempt")
    c.add_argument("operation")
    c.add_argument("evidence")
    c = sub.add_parser("abort")
    c.add_argument("operation")
    args = p.parse_args()
    try:
        from witness_etcd import EtcdStore
        store = EtcdStore.from_config(args.etcd_config) if args.etcd_config else None
        require(not args.etcd_config or bool(args.watermark_dir) != args.allow_unwatermarked_development,
                "etcd_requires_watermark_or_explicit_development_override")
        require(not args.allow_unwatermarked_development or bool(args.etcd_config),
                "development_override_requires_etcd")
        if args.watermark_dir:
            require(store is not None, "watermark_requires_etcd")
            from witness_watermark import WatermarkedStore
            store = WatermarkedStore(store, args.watermark_dir)
        enrollment = None
        if args.account_enrollment_config:
            from account_enrollment import authorities
            enrollment = authorities(args.account_enrollment_config, args.key)
        w = Witness(args.state_dir, config(args.config, args.key, allow_empty=enrollment is not None),
                    args.key, store=store, account_authorities=enrollment)
        tenant = args.tenant
        if args.cmd == "initialize":
            result = w.initialize(tenant)
        elif args.cmd == "frozen-anchor-challenge":
            from frozen_anchor import challenge
            result = challenge(w,tenant)
        elif args.cmd == "finalize-frozen-anchor":
            from frozen_anchor import finalize
            result = finalize(w,tenant,decode(read(args.challenge)),decode(read(args.sync)),
                              decode(read(args.history)),apply=args.apply_development)
        elif args.cmd == "plan-provider-migration":
            from provider_migration import plan
            result = plan(w, tenant, args.role, decode(read(args.target_inventory)), args.generation, frozen=args.frozen)
        elif args.cmd == "migration-scan-challenge":
            from provider_handoff import scan_challenge
            result = scan_challenge(w,tenant,decode(read(args.plan)))
        elif args.cmd == "commit-provider-handoff":
            from provider_handoff import commit
            result = commit(w,tenant,decode(read(args.plan)),decode(read(args.old_sync)),
                            decode(read(args.old_history)),decode(read(args.candidate)),
                            config(args.new_config,args.key),apply=args.apply_development)
        elif args.cmd == "review-provider-migration":
            from provider_migration import review
            result = review(w, tenant, decode(read(args.plan)), decode(read(args.evidence)), args.new_public)
        elif args.cmd == "reserve-retention":
            from retention_protection import reserve
            result = reserve(w,tenant,args.hold_id,args.generation)
        elif args.cmd == "enroll-writers":
            from writer_fence import enroll
            result = enroll(w, tenant, decode(read(args.identities)))
        elif args.cmd == "status":
            s = w.status(tenant)
            result = {"tenant": tenant, "generation": s["generation"], "revision": s.get("revision", 0),
                      "repairState": (s.get("repair") or {}).get("state"),
                      "providerHandoff": s.get("providerHandoff"),
                      "activationAllowed": False}
        elif args.cmd == "challenge":
            result = w.challenge(tenant, args.kind, args.target_role, args.target_pvc)
        elif args.cmd == "anchor":
            result = w.anchor(tenant, decode(read(args.sync)), decode(read(args.history)))
        elif args.cmd == "start-repair":
            result = w.start_repair(tenant, decode(read(args.evidence)))
        elif args.cmd == "ticket":
            raw, sig = w.ticket(tenant, args.operation)
            out = Path(args.output)
            out.mkdir(mode=0o700)
            (out / "ticket.json").write_bytes(raw)
            (out / "ticket.sig").write_bytes(sig)
            result = {"state": "ticket_issued", "activationAllowed": False}
        elif args.cmd == "receipt":
            result = w.receipt(tenant, args.operation, decode(read(args.evidence)))
        elif args.cmd == "retire-attempt":
            result = w.retire_attempt(tenant, args.operation, decode(read(args.evidence)))
        else:
            result = w.abort(tenant, args.operation)
        print(json.dumps(result, separators=(",", ":")))
    except (RecoveryError, OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"event": "gtmd_recovery_witness", "state": "rejected",
                          "reason": str(exc) if isinstance(exc, RecoveryError) else type(exc).__name__}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
