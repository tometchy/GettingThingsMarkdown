"""Development Git-only tenant configuration, never live admission.

The independently pinned current witness authenticates the entire Git
manifest; the separate configuration signing key authenticates the document.
Writes require isolated frozen/pre-writer staging. The first consumed
writer epoch additionally supports a read-only anchored account ref. No
production credential export or separate permanent data store.
"""
from pathlib import Path
import base64
import re
import struct
import time

from git_integrity import OID, refs, scan, complete_repo, git as transfer_git
from recovery_crypto import canonical, decode, digest, fingerprint, public_der, sign, verify, age_recipient, valid_age_recipient
from recovery_witness import require, REQUIRED, ROLES, refmap, verify_scan_evidence
from account_alias import check_alias, derive_alias
from anchored_git import (command, git, MAIN, TENANT, current, anchored_manifest,
                          encrypt, stage_blob, publish_existing_refs, publish_initial_refs)

BLOB = "tenant.json.age"
MAX_CIPHER = 512 * 1024
HASH = re.compile(r"[0-9a-f]{64}")


def vault_ciphertext(value):
    require(isinstance(value,str) and len(value)==188,"account_vault_invalid_ciphertext")
    body=base64.b64decode(value,validate=True)
    require(len(body)==141 and body.startswith(b"GTMV\x01") and base64.b64encode(body).decode()==value,
            "account_vault_invalid_ciphertext")
    return value


def vault_entitled(account,now):
    return (account["emailVerifiedUnix"] is not None
            and ((account["trialUntilUnix"] or 0)>now or
                 ((account["paidUntilUnix"] or 0)>now and account["stripeStatus"] in ("active","canceled"))))


def validate_technical(value):
    # Closed schema: do not silently accept user keys, folder passwords,
    # arbitrary extension objects or plaintext account credentials.
    require(isinstance(value, dict) and set(value) == {"historyPasswords"},
            "config_invalid_technical_schema")
    p = value["historyPasswords"]
    require(isinstance(p, dict) and set(p) == {"archive", "sync", "reader"}
            and all(isinstance(v, str) and 24 <= len(v) <= 256
                    and all(33 <= ord(c) <= 126 for c in v) for v in p.values())
            and len(set(p.values())) == 3, "config_invalid_history_credentials")


ACCOUNT_FIELDS = {
    "email", "passwordHash", "plan", "createdUnix", "trialUntilUnix",
    "emailVerifiedUnix", "verificationTokenHash", "verificationExpiresUnix",
    "verificationSentUnix", "giftQuotaGiB", "giftQuotaExpiresUnix",
    "historyHoldUntilUnix", "paidUntilUnix", "stripeCustomerId",
    "stripeSubscriptionId", "stripeStatus"
}


def validate_account(value):
    """Closed development schema for the existing Account fields, without
    legacy quota overrides. Email must already be canonicalized by AccountEmail.
    The signing service, not this parser, authorizes state transitions.
    """
    require(isinstance(value, dict) and set(value) == ACCOUNT_FIELDS,
            "config_invalid_account_schema")
    email = value["email"]
    require(isinstance(email, str) and email.isascii() and len(email) <= 254
            and email.count("@") == 1, "config_invalid_account_email")
    local, domain = email.split("@")
    require(0 < len(local) <= 64
            and re.fullmatch(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+", local)
            and not local.startswith(".") and not local.endswith(".") and ".." not in local
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in domain.split(".")), "config_invalid_account_email")
    # ASP.NET Identity V3: marker, network-byte-order PRF/iterations/salt size,
    # then salt and subkey. Accept the current SHA512 format, not a plaintext
    # password or unbounded attacker-controlled iteration count.
    encoded = value["passwordHash"]
    require(isinstance(encoded, str) and len(encoded) == 84, "config_invalid_password_hash")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        require(False, "config_invalid_password_hash")
    require(len(raw) == 61 and raw[0] == 1 and base64.b64encode(raw).decode() == encoded,
            "config_invalid_password_hash")
    prf, rounds, salt = struct.unpack(">III", raw[1:13])
    require(prf == 2 and 100000 <= rounds <= 1000000 and salt == 16,
            "config_invalid_password_hash")
    require(isinstance(value["plan"], str) and value["plan"] in ("basic", "plus", "pro", "max"),
            "config_invalid_plan")
    for field in ("createdUnix", "trialUntilUnix", "emailVerifiedUnix",
                  "verificationExpiresUnix", "verificationSentUnix", "giftQuotaExpiresUnix",
                  "historyHoldUntilUnix", "paidUntilUnix"):
        n = value[field]
        require((n is None and field != "createdUnix")
                or (type(n) is int and 0 < n <= 253402300799), "config_invalid_account_time")
    verified, trial = value["emailVerifiedUnix"], value["trialUntilUnix"]
    require((verified is None and trial is None)
            or (verified is not None and trial is not None
                and value["createdUnix"] <= verified < trial), "config_invalid_account_trial")
    token = value["verificationTokenHash"]
    expires = value["verificationExpiresUnix"]
    sent = value["verificationSentUnix"]
    require((token is None and expires is None)
            or (value["emailVerifiedUnix"] is None and isinstance(token, str)
                and re.fullmatch(r"[0-9A-F]{64}", token)
                and sent is not None and expires is not None and value["createdUnix"] <= sent < expires),
            "config_invalid_verification_state")
    gift = value["giftQuotaGiB"]
    require(type(gift) is int and 0 <= gift <= 1024
            and (gift == 0) == (value["giftQuotaExpiresUnix"] is None),
            "config_invalid_gift_state")
    for field, prefix in (("stripeCustomerId", "cus_"), ("stripeSubscriptionId", "sub_")):
        v = value[field]
        require(v is None or (isinstance(v, str) and re.fullmatch(prefix + r"[A-Za-z0-9_]{1,128}", v)),
                "config_invalid_stripe_id")
    require(value["stripeSubscriptionId"] is None or value["stripeCustomerId"] is not None,
            "config_invalid_stripe_binding")
    require(value["stripeStatus"] in ("none", "active", "canceled", "trialing", "past_due",
                "unpaid", "incomplete", "incomplete_expired", "paused", "unverified"),
            "config_invalid_stripe_status")


def parents(repo, commit, *, git_read=git):
    line = git_read(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
    require(line and line[0] == commit, "config_invalid_commit")
    return line[1:]


def blob(repo, commit, *, git_read=git):
    row = git_read(repo, "ls-tree", commit, "--", BLOB).decode().strip()
    if not row:
        return None
    meta, sep, path = row.partition("\t")
    mode, kind, oid = meta.split()
    require(sep and path == BLOB and mode == "100644" and kind == "blob"
            and OID.fullmatch(oid), "config_invalid_blob")
    return oid


def read_record(repo, head, anchor, tenant, config_public, age_key, *, check_previous=True, git_read=git):
    oid = blob(repo, head,git_read=git_read)
    changed = git_read(repo, "log", "--first-parent", "--full-history", "--no-show-signature",
                  "--format=%H", "-n", "1", head, "--", BLOB).decode().strip()
    if oid is None:
        require(not changed, "config_deleted")
        return None
    require(OID.fullmatch(changed) and blob(repo, changed,git_read=git_read) == oid,
            "config_invalid_change_commit")
    parent = parents(repo, changed,git_read=git_read)
    require(len(parent) == 1 and blob(repo, parent[0],git_read=git_read) != oid,
            "config_requires_single_parent_change")
    size = int(git_read(repo, "cat-file", "-s", oid))
    require(0 < size <= MAX_CIPHER, "config_ciphertext_size")
    encrypted = git_read(repo, "cat-file", "blob", oid)
    require(len(encrypted) == size, "config_ciphertext_size")
    raw = command(["age", "-d", "-i", str(age_key)], data=encrypted)
    envelope = decode(raw)
    require(raw == canonical(envelope), "config_noncanonical_envelope")
    record = verify(envelope, config_public)
    fields = {"schema", "kind", "tenant", "version", "generation", "previousAnchor",
              "previousTenant", "previousConfig", "recipients", "technical"}
    require(isinstance(record, dict), "config_invalid_record")
    account_kind = record.get("kind") == "development_account_config"
    has_alias = account_kind and "routingAlias" in record
    if has_alias:
        check_alias(record["routingAlias"])
        fields.add("routingAlias")
    initial = account_kind and has_alias and record.get("generation") == 1
    require(set(record) == (fields | {"account"} if account_kind else fields)
        and type(record["schema"]) is int
        and ((account_kind and record["schema"] == 2)
             or (record["schema"] == 1 and record["kind"] == "development_technical_config"))
        and record["tenant"] == tenant
        and type(record["version"]) is int and record["version"] >= 1
        and type(record["generation"]) is int and 0 < record["generation"] <= anchor["generation"]
        and ((initial and record["version"] == 1 and record["previousAnchor"] is None)
             or (record["generation"] > 1 and isinstance(record["previousAnchor"], str)
                 and HASH.fullmatch(record["previousAnchor"])))
        and record["previousTenant"] == parent[0], "config_binding_mismatch")
    if record["generation"] == anchor["generation"]:
        require(record["previousAnchor"] == anchor["previousDigest"], "config_anchor_binding_mismatch")
    previous = blob(repo, parent[0],git_read=git_read)
    require((record["version"] == 1 and previous is None and record["previousConfig"] is None)
            or (record["version"] > 1 and previous is not None
                and isinstance(record["previousConfig"], str)
                and HASH.fullmatch(record["previousConfig"])), "config_invalid_version_link")
    recipients = record["recipients"]
    require(isinstance(recipients, list) and len(recipients) == 2
            and all(valid_age_recipient(x) for x in recipients)
            and recipients == sorted(set(recipients)), "config_invalid_recipients")
    if check_previous and previous is not None:
        # Validate the immediately preceding signed record, not just the
        # syntactic shape of its digest. Rotation is intentionally unsupported
        # until historical recipient/key handling is defined.
        prior = read_record(repo, parent[0], anchor, tenant, config_public, age_key,
                            check_previous=False,git_read=git_read)
        require(prior is not None and prior["version"] + 1 == record["version"]
                and digest(prior) == record["previousConfig"]
                and prior["recipients"] == recipients
                and prior["generation"] < record["generation"], "config_invalid_previous_record")
        require("account" not in prior or account_kind, "config_account_removal")
        if "account" in prior:
            require(prior["account"]["createdUnix"] == record["account"]["createdUnix"],
                    "config_account_creation_changed")
            if "routingAlias" in prior:
                require(record.get("routingAlias") == prior["routingAlias"]
                        and record["account"]["email"] == prior["account"]["email"],
                        "config_email_change_requires_alias_transaction")
    validate_technical(record["technical"])
    if account_kind:
        validate_account(record["account"])
        if initial:
            validate_initial_account(record["account"])
    return record


def validate_initial_account(account):
    validate_account(account)
    require(account["emailVerifiedUnix"] is None and account["trialUntilUnix"] is None
            and account["verificationTokenHash"] is not None
            and account["plan"] in ("basic", "plus", "pro")
            and account["stripeStatus"] == "none"
            and account["giftQuotaGiB"] == 0
            and all(account[field] is None for field in ("paidUntilUnix", "stripeCustomerId",
                    "stripeSubscriptionId", "historyHoldUntilUnix")), "bootstrap_account_not_initial")


def check_account_watermark(record, snapshot):
    watermark = snapshot["accountWatermark"]
    if record is None or "account" not in record:
        require(watermark is None, "config_account_watermark_missing_record")
        return
    require(watermark is not None and watermark["version"] == record["version"]
            and watermark["recordDigest"] == digest(record)
            and record.get("routingAlias") == snapshot["accountBootstrapAlias"],
            "config_account_watermark_mismatch")


def load(repo, api, witness_public, tenant, config_public, age_key, *,
         account_challenge=None, clock=time.time):
    """Read exact anchored refs, optionally under the signed pre-writer update challenge."""
    repo = Path(repo).resolve(strict=True)
    def snapshot():
        return current(api, witness_public, tenant, include_account_watermark=True,
                       account_challenge=account_challenge, clock=clock)
    anchor, snap = snapshot()
    manifest = anchored_manifest(repo, snap)
    record = read_record(repo, manifest[TENANT], anchor, tenant, config_public, age_key)
    require(record is not None, "config_missing")
    check_account_watermark(record, snap)
    require(refs(repo) == manifest and snapshot() == (anchor, snap), "config_state_changed")
    return record


def validate_history_measurement(value,manifest):
    """Closed small projection for two independently measured signed roots."""
    require(isinstance(value,dict) and set(value)=={"logicalHistoryBytes","blobCount","objectCount",
            "mainRevision","protectedRevisions","representation"}
            and all(type(value[k]) is int and 0<=value[k]<=2**63-1
                    for k in ("logicalHistoryBytes","blobCount","objectCount"))
            and value["objectCount"]>=value["blobCount"]
            and value["mainRevision"]==manifest["refs/heads/main"]
            and value["protectedRevisions"]==[manifest[k] for k in sorted(manifest) if k.startswith("refs/gtmd/protected/")]
            and value["representation"]=="git-ciphertext-blob-bytes",
            "account_history_accounting_invalid_measurement")
    return value


def live_account_snapshot(state,public,tenant,alias,consumption_digest):
    """Read-only authorization for precisely the consumed first writer epoch.

    This is not an ordinary recovery/anchor snapshot. Main may receive
    encrypted commits, but the committed account ref and watermark are
    still immutable until a separate live account CAS is implemented.
    Ignore only lease revision churn; no config update is authorized.
    """
    from writer_fence import first_account_writer_state
    from recovery_witness import account_watermark,refmap
    receipt=first_account_writer_state(state,public,tenant,alias,consumption_digest)
    anchor=verify(state["anchor"],public)
    manifest=refmap(state["refs"])
    watermark=account_watermark(state["accountWatermark"],public,tenant)
    require(anchor.get("schema")==1 and anchor.get("kind")=="generation" and anchor.get("tenant")==tenant
            and anchor["generation"]==state["generation"] and digest(anchor)==state["anchorDigest"]
            and anchor["refsDigest"]==digest(manifest)
            and digest(state["accountWatermark"])==receipt["accountWatermarkDigest"]
            and digest(state["accountEnrollment"])==receipt["enrollmentDigest"]
            and state["trustDigest"]==receipt["trustDigest"] and watermark is not None,
            "account_live_snapshot_mismatch")
    return anchor,{"accountWatermark":watermark,"accountBootstrapAlias":alias,
                   "tenantRef":manifest[TENANT],"receipt":receipt}


def load_live_account(repo,snapshot,tenant,config_public,age_key,git_read):
    """Read exact anchored tenant ref as the unprivileged writer UID.

    The caller independently verifies the host/PVC and the current snapshot.
    Root decrypts only the bounded signed record, never executes Git against
    a writable live repository with root privileges.
    """
    anchor,snap=snapshot()
    def read_head():
        require(git_read(repo,"symbolic-ref","-q",TENANT)==b"",
                "account_live_config_symbolic_ref")
        return git_read(repo,"rev-parse","--verify",TENANT).decode().strip()
    require(read_head()==snap["tenantRef"],"account_live_config_ref_changed")
    record=read_record(repo,snap["tenantRef"],anchor,tenant,config_public,age_key,git_read=git_read)
    require(record is not None,"config_missing")
    check_account_watermark(record,snap)
    require(read_head()==snap["tenantRef"] and snapshot()==(anchor,snap),
            "account_live_snapshot_changed")
    return record



def stage(repo, api, witness_public, tenant, config_public, config_signing,
          age_key, recipients, expected_version, technical, *, account=None,
          account_challenge=None, clock=time.time):
    """Stage an append-only candidate in one isolated Git. No push or acknowledgment."""
    validate_technical(technical)
    if account is not None:
        validate_account(account)
    require(type(expected_version) is int and expected_version >= 0, "config_invalid_expected_version")
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True,
                account_challenge=account_challenge, clock=clock)
    manifest = anchored_manifest(repo, snap)
    old = manifest[TENANT]
    prior = read_record(repo, old, anchor, tenant, config_public, age_key)
    check_account_watermark(prior, snap)
    require(expected_version == (prior["version"] if prior else 0), "config_version_conflict")
    require(prior is None or prior["recipients"] == sorted(recipients), "config_recipient_rotation_unsupported")
    require(prior is None or "account" not in prior or account is not None,
            "config_account_removal")
    if prior and "account" in prior:
        require(prior["account"]["createdUnix"] == account["createdUnix"],
                "config_account_creation_changed")
        if "routingAlias" in prior:
            require(prior["account"]["email"] == account["email"],
                    "config_email_change_requires_alias_transaction")
    record = {"schema": 1 if account is None else 2,
              "kind": "development_technical_config" if account is None else "development_account_config",
              "tenant": tenant,
              "version": expected_version + 1, "generation": anchor["generation"] + 1,
              "previousAnchor": digest(anchor), "previousTenant": old,
              "previousConfig": digest(prior) if prior else None,
              "recipients": sorted(recipients), "technical": technical}
    if account is not None:
        record["account"] = account
        if prior and "routingAlias" in prior:
            record["routingAlias"] = prior["routingAlias"]
    encrypted = encrypted_record(record, config_public, config_signing, recipients)
    candidate, expected = stage_blob(repo, manifest, BLOB, encrypted,
                                     "Signed encrypted tenant configuration candidate",
                                     lambda: current(api, witness_public, tenant, include_account_watermark=True,
                account_challenge=account_challenge, clock=clock) == (anchor, snap))
    return {"version": record["version"], "generation": record["generation"], "refs": expected,
            "configCommit": candidate, "acknowledged": False, "activationAllowed": False}


def encrypted_record(record, config_public, config_signing, recipients):
    envelope = sign(record, config_signing)
    require(verify(envelope, config_public) == record, "config_signer_mismatch")
    encrypted = encrypt(canonical(envelope), recipients)
    require(0 < len(encrypted) <= MAX_CIPHER, "config_ciphertext_size")
    return encrypted


def replica_paths(source, target):
    source, target = Path(source), Path(target)
    require(all(p.is_absolute() and p.resolve(strict=True) == p and p.is_dir()
                for p in (source, target))
            and not source.samefile(target) and source not in target.parents
            and target not in source.parents, "config_replica_path_invalid")
    require(all(git(p, "rev-parse", "--is-bare-repository").strip() == b"true"
                for p in (source, target)), "config_replica_must_be_bare")
    return source, target


def candidate_record(repo, anchor, snap, candidate, tenant, config_public, age_key):
    """Independently verify the same old watermark and exact next config commit."""
    base = snap["refs"]
    require(set(candidate) == set(base) and candidate[TENANT] != base[TENANT]
            and all(candidate[k] == base[k] for k in base if k != TENANT),
            "config_candidate_refs_invalid")
    head = candidate[TENANT]
    prior = read_record(repo, base[TENANT], anchor, tenant, config_public, age_key)
    check_account_watermark(prior, snap)
    require(parents(repo, head) == [base[TENANT]], "config_candidate_parent_invalid")
    require(git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z",
                base[TENANT], head) == BLOB.encode() + b"\0",
            "config_candidate_tree_invalid")
    prospective = {"generation": anchor["generation"] + 1, "previousDigest": digest(anchor)}
    record = read_record(repo, head, prospective, tenant, config_public, age_key)
    require(record is not None and record["generation"] == prospective["generation"],
            "config_candidate_generation_invalid")
    return record


def review_candidate(repo, api, witness_public, tenant, config_public, age_key,
                     expected_refs_digest, timeout=120):
    """Source-local review: return only exact refs and signed-record digest."""
    repo = bare_replica(repo)
    require(type(timeout) is int and timeout > 0, "config_invalid_timeout")
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
    candidate = refs(repo)
    require(digest(candidate) == expected_refs_digest, "config_candidate_review_changed")
    record = candidate_record(repo, anchor, snap, candidate, tenant, config_public, age_key)
    scan(repo, candidate, timeout)
    require(current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap)
            and refs(repo) == candidate, "config_replication_state_changed")
    return {"refs": candidate, "recordDigest": digest(record)}


def fetch_candidate(repo, source, head, timeout):
    remote = source.startswith("https://")
    transport = ["-c", "protocol.file.allow=never", "-c", "http.sslVerify=true",
                 "-c", "http.proxy=", "-c", "http.followRedirects=false"] if remote else []
    transfer_git(repo, *transport, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags",
                 "--no-write-fetch-head", "--", source, head, timeout=timeout)


def receive_candidate(repo, source, anchor, snap, check, review, tenant,
                      config_public, age_key, timeout):
    """Receiver-local CAS; never publish before decrypting with the local key."""
    repo = bare_replica(repo)
    require(isinstance(review, dict) and set(review) == {"refs", "recordDigest"}
            and isinstance(review["recordDigest"], str) and HASH.fullmatch(review["recordDigest"]),
            "config_candidate_review_invalid")
    candidate = refmap(review["refs"])
    base = snap["refs"]
    before = refs(repo)
    require(before in (base, candidate), "config_replica_diverged")
    scan(repo, before, timeout)

    def verify_record():
        record = candidate_record(repo, anchor, snap, candidate, tenant, config_public, age_key)
        require(digest(record) == review["recordDigest"], "config_replica_record_mismatch")
        return record

    check()
    if before == base:
        fetch_candidate(repo, source, candidate[TENANT], timeout)
        require(refs(repo) == base, "config_replica_changed")
        verify_record()
        check()
        publish_existing_refs(repo, base, candidate)
    scan(repo, candidate, timeout)
    record = verify_record()
    check()
    require(refs(repo) == candidate, "config_replica_changed")
    return {"state": "config_candidate_replicated", "version": record["version"],
            "generation": record["generation"], "refsDigest": digest(candidate),
            "acknowledged": False, "activationAllowed": False}


def account_update_target(repo, api, witness_public, tenant, config_public, age_key,
                          review, expected_refs_digest, timeout=120):
    """Role B pre-writer update, from the enrolled A HTTPS URL only.

    The review is not an authorization or ACK. B independently verifies the
    signed document and prior watermark. Both roles must still attest and the
    witness must commit the next anchor.
    """
    from urllib.parse import urlsplit
    require(type(timeout) is int and timeout > 0, "config_invalid_timeout")
    require(isinstance(review, dict) and digest(review.get("refs")) == expected_refs_digest,
            "config_candidate_review_changed")
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
    state = api.call({"action": "status", "tenant": tenant})
    require(state.get("writerFence") is None and state.get("accountBootstrapAlias") is not None
            and state["trustDigest"] == snap["trustDigest"], "config_pre_writer_required")
    ch = {"tenant": tenant, "alias": snap["accountBootstrapAlias"]}
    roles = bootstrap_trust(state, ch)
    require(age_recipient(age_key) == roles["history"]["ageRecipient"], "bootstrap_role_age_mismatch")
    source = roles["sync"]["sourceUrl"]
    url = urlsplit(source)
    require(url.scheme == "https" and url.hostname and not url.username and not url.password
            and not url.query and not url.fragment and url.path.endswith("/repo.git"),
            "invalid_bootstrap_source_url")

    def check():
        require(current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap),
                "config_replication_state_changed")

    return receive_candidate(repo, source, anchor, snap, check, review, tenant,
                             config_public, age_key, timeout)


def replicate_candidate(source, target, api, witness_public, tenant, config_public,
                        source_key, target_key, expected_refs_digest, timeout=120):
    """Local two-repository integration fixture; not a production process."""
    source, target = replica_paths(source, target)
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
    review = review_candidate(source, api, witness_public, tenant, config_public,
                              source_key, expected_refs_digest, timeout)

    def check():
        require(current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap)
                and refs(source) == review["refs"], "config_replication_state_changed")

    return receive_candidate(target, str(source), anchor, snap, check, review, tenant,
                             config_public, target_key, timeout)


def update_context(api, witness_public, challenge, tenant, clock, *, purpose="account_pre_enrollment"):
    """Reuse the committed anchor, permitting only the exact signed update challenge."""
    def snapshot():
        return current(api,witness_public,tenant,include_account_watermark=True,
                       account_challenge=challenge,clock=clock,account_purpose=purpose)
    anchor,snap=snapshot()
    ch=verify(challenge,witness_public)
    roles=bootstrap_trust(api.call({"action":"status","tenant":tenant}),ch)
    def check():
        require(snapshot()==(anchor,snap),"config_replication_state_changed")
    check()
    return ch,anchor,snap,roles,check


def update_source(repo,api,witness_public,challenge,tenant,config_public,config_signing,
                  age_key,replica_key,expected_version,previous_digest,technical,account,*,clock=time.time,resume=False):
    """Stage or reuse the identical next commit; resume only an existing signed candidate."""
    from replica_evidence import attest
    ch,anchor,snap,roles,check=update_context(api,witness_public,challenge,tenant,clock)
    entry=roles["sync"]
    require(fingerprint(replica_key,True)==entry["fingerprint"]
            and age_recipient(age_key)==entry["ageRecipient"],"bootstrap_local_identity_mismatch")
    watermark=snap["accountWatermark"]
    require(type(expected_version) is int and watermark["version"]==expected_version
            and watermark["recordDigest"]==previous_digest,"config_version_conflict")
    recipients=sorted(v["ageRecipient"] for v in roles.values())
    if resume:
        require(technical is None and account is None and refs(repo)!=snap["refs"],
                "account_resume_candidate_missing")
    else:
        validate_technical(technical)
        validate_account(account)
        if refs(repo)==snap["refs"]:
            stage(repo,api,witness_public,tenant,config_public,config_signing,age_key,recipients,
                  expected_version,technical,account=account,account_challenge=challenge,clock=clock)
    candidate=refs(repo)
    record=candidate_record(repo,anchor,snap,candidate,tenant,config_public,age_key)
    require(record["version"]==expected_version+1 and record["previousConfig"]==previous_digest
            and (resume or (record["technical"]==technical and record["account"]==account))
            and record["recipients"]==recipients,"config_update_retry_conflict")
    proof=attest(repo,challenge,witness_public,replica_key,tenant,"sync",entry["cloud"],
                 clock,120,config_public=config_public,age_key=age_key)
    require(proof["payload"]["refs"]==candidate
            and proof["payload"]["accountConfig"]["recordDigest"]==digest(record),
            "config_replica_changed")
    check()
    return proof


def update_target(repo,api,witness_public,challenge,tenant,config_public,
                  age_key,replica_key,source_proof,*,clock=time.time):
    """Role B independently receives the exact signed candidate and attests it."""
    from replica_evidence import attest
    ch,anchor,snap,roles,check=update_context(api,witness_public,challenge,tenant,clock)
    entry=roles["history"]
    require(fingerprint(replica_key,True)==entry["fingerprint"]
            and age_recipient(age_key)==entry["ageRecipient"],"bootstrap_local_identity_mismatch")
    candidate=verify_scan_evidence(ch,tenant,"sync",roles["sync"],source_proof,clock())
    account=source_proof["payload"].get("accountConfig")
    watermark=snap["accountWatermark"]
    require(isinstance(account,dict) and account.get("version")==watermark["version"]+1
            and account.get("previousConfig")==watermark["recordDigest"]
            and account.get("generation")==snap["generation"]+1,
            "config_update_source_proof_invalid")
    review={"refs":candidate,"recordDigest":account["recordDigest"]}
    receive_candidate(repo,roles["sync"]["sourceUrl"],anchor,snap,check,review,tenant,
                      config_public,age_key,120)
    record=candidate_record(repo,anchor,snap,candidate,tenant,config_public,age_key)
    require(record["recipients"]==sorted(v["ageRecipient"] for v in roles.values()),
            "bootstrap_enrolled_recipients_mismatch")
    proof=attest(repo,challenge,witness_public,replica_key,tenant,"history",entry["cloud"],
                 clock,120,config_public=config_public,age_key=age_key)
    require(proof["payload"]["refs"]==candidate and proof["payload"]["accountConfig"]==account,
            "config_replica_changed")
    check()
    return proof


def bootstrap_record(repo, manifest, tenant, alias, config_public, age_key):
    """Authenticate the exact first four-ref Git layout and signed account."""
    require(set(manifest) == REQUIRED, "bootstrap_manifest_invalid")
    root, head = manifest[MAIN], manifest[TENANT]
    require(all(manifest[ref] == root for ref in REQUIRED - {TENANT})
            and parents(repo, root) == [] and git(repo, "ls-tree", root) == b""
            and parents(repo, head) == [root]
            and git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z",
                    root, head) == BLOB.encode() + b"\0",
            "bootstrap_manifest_invalid")
    record = read_record(repo, head, {"generation": 1, "previousDigest": None},
                         tenant, config_public, age_key)
    require(record is not None and record["generation"] == 1 and record["version"] == 1
            and record.get("routingAlias") == alias, "bootstrap_config_binding_mismatch")
    return record


def bootstrap_guard(api, witness_public, challenge, tenant, clock):
    ch = verify(challenge, witness_public)
    require(ch.get("kind") == "anchor" and ch.get("purpose") == "account_bootstrap"
            and ch.get("tenant") == tenant and ch.get("generation") == 0
            and ch.get("previousRefs") == {} and ch.get("anchorDigest") is None,
            "bootstrap_challenge_mismatch")
    check_alias(ch.get("alias"))

    def check():
        require(ch["issuedUnix"] <= clock() < ch["expiresUnix"], "bootstrap_challenge_expired")
        state = api.call({"action": "status", "tenant": tenant})
        require(state["generation"] == 0 and state["refs"] == {}
                and state["challenge"] == ch and state["repair"] is None
                and state["writerFence"] is None and state.get("accountWatermark") is None,
                "bootstrap_state_changed")
        return state

    return ch, check


def bare_replica(repo):
    repo = Path(repo)
    require(repo.is_absolute() and repo.resolve(strict=True) == repo and repo.is_dir(),
            "config_replica_path_invalid")
    require(git(repo, "rev-parse", "--is-bare-repository").strip() == b"true",
            "config_replica_must_be_bare")
    complete_repo(repo)
    return repo


def prepare_bootstrap(repo, ch, check, config_public, config_signing, age_key,
                      recipients, routing_key, technical, account):
    """Prepare only the source replica. Return refs and a digest, never plaintext."""
    repo = bare_replica(repo)
    validate_initial_account(account)
    validate_technical(technical)
    alias = derive_alias(account["email"], routing_key)
    require(ch["alias"] == alias, "bootstrap_challenge_mismatch")
    check()
    manifest = refs(repo)
    if not manifest:
        tree = git(repo, "mktree", data=b"").decode().strip()
        root = git(repo, "commit-tree", tree, "-m", "GTMD empty tenant").decode().strip()
        manifest = {ref: root for ref in REQUIRED}
        git(repo, "symbolic-ref", "HEAD", MAIN)
        check()
        publish_initial_refs(repo, manifest)
    require(set(manifest) == REQUIRED, "bootstrap_replica_diverged")
    root = manifest[MAIN]
    if all(oid == root for oid in manifest.values()):
        require(parents(repo, root) == [] and git(repo, "ls-tree", root) == b"",
                "bootstrap_manifest_invalid")
        record = {"schema": 2, "kind": "development_account_config", "tenant": ch["tenant"],
                  "version": 1, "generation": 1, "previousAnchor": None,
                  "previousTenant": root, "previousConfig": None,
                  "recipients": sorted(recipients), "technical": technical,
                  "account": account, "routingAlias": alias}
        encrypted = encrypted_record(record, config_public, config_signing, recipients)
        _, manifest = stage_blob(repo, manifest, BLOB, encrypted,
                                 "Initial signed account configuration", check)
    record = bootstrap_record(repo, manifest, ch["tenant"], alias, config_public, age_key)
    require(record["technical"] == technical and record["account"] == account
            and record["recipients"] == sorted(recipients), "bootstrap_retry_conflict")
    scan(repo, manifest, 120)
    check()
    return {"refs": manifest, "recordDigest": digest(record)}


def receive_bootstrap(repo, source, ch, check, review, config_public, age_key, *, recipients=None):
    """Fetch and verify only on the receiving replica, before publishing any refs.

    The caller supplies the source from authenticated enrollment or the local
    integration fixture. A digest is not ACK: both independent scan signatures
    must still be committed by the existing witness anchor operation.
    """
    repo = bare_replica(repo)
    manifest = refmap(review["refs"])
    require(set(manifest) == REQUIRED and HASH.fullmatch(review["recordDigest"]),
            "bootstrap_manifest_invalid")
    before = refs(repo)
    require(before in ({}, manifest), "bootstrap_replica_diverged")

    def verify_record():
        record = bootstrap_record(repo, manifest, ch["tenant"], ch["alias"],
                                  config_public, age_key)
        require(digest(record) == review["recordDigest"], "bootstrap_replica_record_mismatch")
        require(recipients is None or record["recipients"] == sorted(recipients),
                "bootstrap_enrolled_recipients_mismatch")

    check()
    if not before:
        # Remote production transfers are HTTPS only. Local paths are accepted
        # exclusively by the two-repository development wrapper below.
        fetch_candidate(repo, source, manifest[TENANT], 120)
        require(not refs(repo), "bootstrap_replica_changed")
        verify_record()
        git(repo, "symbolic-ref", "HEAD", MAIN)
        check()
        publish_initial_refs(repo, manifest)
    scan(repo, manifest, 120)
    verify_record()
    check()
    require(refs(repo) == manifest, "bootstrap_replica_changed")
    return {"state": "account_bootstrap_replicated", "version": 1,
            "refsDigest": digest(manifest), "acknowledged": False, "activationAllowed": False}


def bootstrap_trust(state, ch):
    """Read only public bindings from the authenticated private witness API."""
    enrollment = state.get("accountEnrollment")
    require(isinstance(enrollment, dict) and enrollment.get("alias") == ch["alias"]
            and isinstance(enrollment.get("allocations"), dict)
            and set(enrollment["allocations"]) == set(ROLES), "bootstrap_enrollment_missing")
    roles = {}
    for role, value in enrollment["allocations"].items():
        require(value["tenant"] == ch["tenant"] and value["role"] == role
                and value["alias"] == ch["alias"], "bootstrap_enrollment_mismatch")
        key = public_der(base64.b64decode(value["publicKeyDer"], validate=True))
        roles[role] = {"cloud": value["cloud"], "sourceUrl": value["sourceUrl"],
                       "publicKey": key, "fingerprint": fingerprint(key),
                       "ageRecipient": value.get("ageRecipient")}
    require(digest({r: {k: v[k] for k in ("cloud", "sourceUrl", "fingerprint")}
                    for r, v in roles.items()}) == state["trustDigest"],
            "bootstrap_enrollment_mismatch")
    recipients = [entry["ageRecipient"] for entry in roles.values()]
    require(all(valid_age_recipient(x) for x in recipients) and len(set(recipients)) == 2,
            "bootstrap_enrolled_recipients_mismatch")
    return roles


def bootstrap_source(repo, api, witness_public, challenge, tenant, config_public,
                     config_signing, age_key, replica_key, recipients, routing_key,
                     technical, account, *, clock=time.time, resume=False):
    """Role A only: stage or resume an existing signed candidate, then attest."""
    from replica_evidence import attest
    ch, check = bootstrap_guard(api, witness_public, challenge, tenant, clock)
    roles = bootstrap_trust(check(), ch)
    entry = roles["sync"]
    require(fingerprint(replica_key, True) == entry["fingerprint"], "bootstrap_role_key_mismatch")
    require(age_recipient(age_key) == entry["ageRecipient"], "bootstrap_role_age_mismatch")
    require(sorted(recipients) == sorted(v["ageRecipient"] for v in roles.values()),
            "bootstrap_enrolled_recipients_mismatch")
    if resume:
        require(technical is None and account is None, "account_resume_payload_forbidden")
        repo = bare_replica(repo)
        manifest = refs(repo)
        require(set(manifest) == REQUIRED and manifest[TENANT] != manifest[MAIN],
                "account_resume_candidate_missing")
        record = bootstrap_record(repo, manifest, tenant, ch["alias"], config_public, age_key)
        require(record["recipients"] == sorted(recipients)
                and derive_alias(record["account"]["email"], routing_key) == ch["alias"],
                "bootstrap_config_binding_mismatch")
        scan(repo, manifest, 120)
        check()
        review = {"refs": manifest, "recordDigest": digest(record)}
    else:
        review = prepare_bootstrap(repo, ch, check, config_public, config_signing, age_key,
                                  recipients, routing_key, technical, account)
    proof = attest(repo, challenge, witness_public, replica_key, tenant, "sync", entry["cloud"],
                   clock, 120, config_public=config_public, age_key=age_key)
    require(proof["payload"]["refs"] == review["refs"]
            and proof["payload"]["accountConfig"]["recordDigest"] == review["recordDigest"],
            "bootstrap_replica_changed")
    check()
    return proof


def bootstrap_source_review(state, ch, proof, clock):
    """Use the SAME enrolled replica scan verifier as the final witness CAS."""
    entry = bootstrap_trust(state, ch)["sync"]
    manifest = verify_scan_evidence(ch, ch["tenant"], "sync", entry, proof, clock())
    account = proof["payload"].get("accountConfig")
    require(isinstance(account, dict)
            and set(account) == {"version", "recordDigest", "previousConfig", "generation"}
            and type(account["version"]) is int and account["version"] == 1
            and type(account["generation"]) is int and account["generation"] == 1
            and account["previousConfig"] is None
            and isinstance(account["recordDigest"], str) and HASH.fullmatch(account["recordDigest"]),
            "bootstrap_source_account_proof_invalid")
    require(set(manifest) == REQUIRED, "bootstrap_manifest_invalid")
    return entry["sourceUrl"], {"refs": manifest, "recordDigest": account["recordDigest"]}


def bootstrap_target(repo, api, witness_public, challenge, tenant, config_public,
                     age_key, replica_key, source_proof, *, clock=time.time):
    """Role B only: independently fetch, decrypt and sign. No A private key."""
    from urllib.parse import urlsplit
    from replica_evidence import attest
    ch, check = bootstrap_guard(api, witness_public, challenge, tenant, clock)
    state = check()
    roles = bootstrap_trust(state, ch)
    entry = roles["history"]
    require(fingerprint(replica_key, True) == entry["fingerprint"], "bootstrap_role_key_mismatch")
    require(age_recipient(age_key) == entry["ageRecipient"], "bootstrap_role_age_mismatch")
    source, review = bootstrap_source_review(state, ch, source_proof, clock)
    url = urlsplit(source)
    require(url.scheme == "https" and url.hostname and not url.username and not url.password
            and not url.query and not url.fragment and url.path.endswith("/repo.git"),
            "invalid_bootstrap_source_url")

    def guard():
        latest = check()
        require(latest.get("accountEnrollment") == state.get("accountEnrollment")
                and latest["trustDigest"] == state["trustDigest"], "bootstrap_enrollment_changed")
        return True

    receive_bootstrap(repo, source, ch, guard, review, config_public, age_key,
                      recipients=[v["ageRecipient"] for v in roles.values()])
    proof = attest(repo, challenge, witness_public, replica_key, tenant, "history", entry["cloud"],
                   clock, 120, config_public=config_public, age_key=age_key)
    require(proof["payload"]["refs"] == review["refs"]
            and proof["payload"]["accountConfig"]["recordDigest"] == review["recordDigest"],
            "bootstrap_replica_changed")
    guard()
    return proof


def bootstrap_candidate(source, target, api, witness_public, challenge, tenant,
                        config_public, config_signing, source_key, target_key,
                        recipients, routing_key, technical, account, *, clock=time.time):
    """Local integration fixture only. Production roles use bootstrap_source/target.

    Reuse the same source and receiving Git transactions without exposing both
    private keys to a production process. This fixture does not authorize ACK.
    """
    source, target = replica_paths(source, target)
    ch, check = bootstrap_guard(api, witness_public, challenge, tenant, clock)
    check()
    a, b = refs(source), refs(target)
    require(b in ({}, a), "bootstrap_replica_diverged")
    require(not a or set(a) == REQUIRED, "bootstrap_replica_diverged")
    if a and all(oid == a[MAIN] for oid in a.values()):
        require(not b, "bootstrap_replica_diverged")
    review = prepare_bootstrap(source, ch, check, config_public, config_signing, source_key,
                              recipients, routing_key, technical, account)

    def guard():
        check()
        require(refs(source) == review["refs"], "bootstrap_replica_changed")
        return True

    return receive_bootstrap(target, str(source), ch, guard, review, config_public, target_key)
