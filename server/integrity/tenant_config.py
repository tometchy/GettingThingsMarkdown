"""Development Git-only tenant technical configuration, never live admission.

The independently pinned current witness authenticates the entire Git
manifest; the separate configuration signing key authenticates the document.
Only isolated frozen staging is supported. No account login, billing or
production credential export, and no new permanent data store.
"""
from pathlib import Path
import base64
import re
import struct
import time

from git_integrity import OID, refs, scan, complete_repo, git as transfer_git
from recovery_crypto import canonical, decode, digest, sign, verify
from recovery_witness import require, REQUIRED
from account_alias import check_alias, derive_alias
from anchored_git import (command, git, MAIN, TENANT, current, anchored_manifest,
                          encrypt, stage_blob, publish_existing_refs, publish_initial_refs)

BLOB = "tenant.json.age"
MAX_CIPHER = 512 * 1024
HASH = re.compile(r"[0-9a-f]{64}")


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


def parents(repo, commit):
    line = git(repo, "rev-list", "--parents", "-n", "1", commit).decode().split()
    require(line and line[0] == commit, "config_invalid_commit")
    return line[1:]


def blob(repo, commit):
    row = git(repo, "ls-tree", commit, "--", BLOB).decode().strip()
    if not row:
        return None
    meta, sep, path = row.partition("\t")
    mode, kind, oid = meta.split()
    require(sep and path == BLOB and mode == "100644" and kind == "blob"
            and OID.fullmatch(oid), "config_invalid_blob")
    return oid


def read_record(repo, head, anchor, tenant, config_public, age_key, *, check_previous=True):
    oid = blob(repo, head)
    changed = git(repo, "log", "--first-parent", "--full-history", "--no-show-signature",
                  "--format=%H", "-n", "1", head, "--", BLOB).decode().strip()
    if oid is None:
        require(not changed, "config_deleted")
        return None
    require(OID.fullmatch(changed) and blob(repo, changed) == oid,
            "config_invalid_change_commit")
    parent = parents(repo, changed)
    require(len(parent) == 1 and blob(repo, parent[0]) != oid,
            "config_requires_single_parent_change")
    size = int(git(repo, "cat-file", "-s", oid))
    require(0 < size <= MAX_CIPHER, "config_ciphertext_size")
    encrypted = git(repo, "cat-file", "blob", oid)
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
    previous = blob(repo, parent[0])
    require((record["version"] == 1 and previous is None and record["previousConfig"] is None)
            or (record["version"] > 1 and previous is not None
                and isinstance(record["previousConfig"], str)
                and HASH.fullmatch(record["previousConfig"])), "config_invalid_version_link")
    recipients = record["recipients"]
    require(isinstance(recipients, list) and len(recipients) == 2
            and all(isinstance(x, str) and re.fullmatch(r"age1[0-9a-z]{58}", x) for x in recipients)
            and recipients == sorted(set(recipients)), "config_invalid_recipients")
    if check_previous and previous is not None:
        # Validate the immediately preceding signed record, not just the
        # syntactic shape of its digest. Rotation is intentionally unsupported
        # until historical recipient/key handling is defined.
        prior = read_record(repo, parent[0], anchor, tenant, config_public, age_key,
                            check_previous=False)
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


def load(repo, api, witness_public, tenant, config_public, age_key):
    """Read only from exact current anchored refs. Never print the returned secrets."""
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
    manifest = anchored_manifest(repo, snap)
    record = read_record(repo, manifest[TENANT], anchor, tenant, config_public, age_key)
    require(record is not None, "config_missing")
    check_account_watermark(record, snap)
    require(refs(repo) == manifest and current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap),
            "config_state_changed")
    return record


def stage(repo, api, witness_public, tenant, config_public, config_signing,
          age_key, recipients, expected_version, technical, *, account=None):
    """Stage an append-only candidate in one isolated Git. No push or acknowledgment."""
    validate_technical(technical)
    if account is not None:
        validate_account(account)
    require(type(expected_version) is int and expected_version >= 0, "config_invalid_expected_version")
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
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
                                     lambda: current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap))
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


def replicate_candidate(source, target, api, witness_public, tenant, config_public,
                        source_key, target_key, expected_refs_digest, timeout=120):
    """Copy one reviewed signed config change to an isolated stopped bare peer.

    The current independent witness remains authoritative. Never acknowledge
    or activate a candidate here; use the existing independent dual scan and
    frozen final anchor afterward. Retry only the exact reviewed candidate.
    """
    source, target = replica_paths(source, target)
    require(type(timeout) is int and timeout > 0, "config_invalid_timeout")
    anchor, snap = current(api, witness_public, tenant, include_account_watermark=True)
    base = snap["refs"]
    candidate = refs(source)
    require(digest(candidate) == expected_refs_digest, "config_candidate_review_changed")
    require(set(candidate) == set(base) and candidate[TENANT] != base[TENANT]
            and all(candidate[k] == base[k] for k in base if k != TENANT),
            "config_candidate_refs_invalid")
    head = candidate[TENANT]
    prior = read_record(source, base[TENANT], anchor, tenant, config_public, source_key)
    check_account_watermark(prior, snap)
    require(parents(source, head) == [base[TENANT]], "config_candidate_parent_invalid")
    require(git(source, "diff-tree", "--no-commit-id", "--name-only", "-r", "-z",
                base[TENANT], head) == BLOB.encode() + b"\0",
            "config_candidate_tree_invalid")
    scan(source, candidate, timeout)
    prospective = {"generation": anchor["generation"] + 1, "previousDigest": digest(anchor)}
    record = read_record(source, head, prospective, tenant, config_public, source_key)
    require(record is not None and record["generation"] == prospective["generation"],
            "config_candidate_generation_invalid")
    before = refs(target)
    require(before in (base, candidate), "config_replica_diverged")
    scan(target, before, timeout)

    def check():
        require(current(api, witness_public, tenant, include_account_watermark=True) == (anchor, snap)
                and refs(source) == candidate, "config_replication_state_changed")

    check()
    if before == base:
        transfer_git(target, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags",
                     "--no-write-fetch-head", "--", str(source), head, timeout=timeout)
        require(refs(target) == base, "config_replica_changed")
        # Verify the received object and independent recipient before any ref
        # publication, so a wrong key leaves the target at the old anchor.
        require(read_record(target, head, prospective, tenant, config_public, target_key) == record,
                "config_replica_record_mismatch")
        check()
        publish_existing_refs(target, base, candidate)
    scan(target, candidate, timeout)
    require(read_record(target, head, prospective, tenant, config_public, target_key) == record,
            "config_replica_record_mismatch")
    check()
    require(refs(target) == candidate, "config_replica_changed")
    return {"state": "config_candidate_replicated", "version": record["version"],
            "generation": prospective["generation"], "refsDigest": digest(candidate),
            "acknowledged": False, "activationAllowed": False}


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


def bootstrap_candidate(source, target, api, witness_public, challenge, tenant,
                        config_public, config_signing, source_key, target_key,
                        recipients, routing_key, technical, account, *, clock=time.time):
    """Create the first account in the two allocated bare Git replicas.
    No workload, account DB, new permanent copy, or activation. Both
    replicas must subsequently attest to the live bootstrap challenge.
    Retry only the exact existing signed candidate; never reset either Git.
    """
    source, target = replica_paths(source, target)
    validate_initial_account(account)
    validate_technical(technical)
    alias = derive_alias(account["email"], routing_key)
    ch = verify(challenge, witness_public)
    require(ch.get("purpose") == "account_bootstrap" and ch.get("tenant") == tenant
            and ch.get("alias") == alias and ch.get("generation") == 0
            and ch.get("previousRefs") == {} and ch.get("anchorDigest") is None,
            "bootstrap_challenge_mismatch")

    def check():
        require(ch["issuedUnix"] <= clock() < ch["expiresUnix"], "bootstrap_challenge_expired")
        state = api.call({"action": "status", "tenant": tenant})
        require(state["generation"] == 0 and state["refs"] == {}
                and state["challenge"] == ch and state["repair"] is None
                and state["writerFence"] is None and state.get("accountWatermark") is None,
                "bootstrap_state_changed")
        return True

    check()
    for repo in (source, target):
        complete_repo(repo)
    a, b = refs(source), refs(target)
    if not a:
        require(not b, "bootstrap_replica_diverged")
        tree = git(source, "mktree", data=b"").decode().strip()
        root = git(source, "commit-tree", tree, "-m", "GTMD empty tenant").decode().strip()
        a = {ref: root for ref in REQUIRED}
        git(source, "symbolic-ref", "HEAD", MAIN)
        check()
        publish_initial_refs(source, a)
    require(set(a) == REQUIRED and b in ({}, a), "bootstrap_replica_diverged")
    root = a[MAIN]
    if all(oid == root for oid in a.values()):
        require(not b and parents(source, root) == []
                and git(source, "ls-tree", root) == b"", "bootstrap_manifest_invalid")
        record = {"schema": 2, "kind": "development_account_config", "tenant": tenant,
                  "version": 1, "generation": 1, "previousAnchor": None,
                  "previousTenant": root, "previousConfig": None,
                  "recipients": sorted(recipients), "technical": technical,
                  "account": account, "routingAlias": alias}
        encrypted = encrypted_record(record, config_public, config_signing, recipients)
        _, a = stage_blob(source, a, BLOB, encrypted, "Initial signed account configuration", check)
    record = bootstrap_record(source, a, tenant, alias, config_public, source_key)
    require(record["technical"] == technical and record["account"] == account
            and record["recipients"] == sorted(recipients), "bootstrap_retry_conflict")
    scan(source, a, 120)
    check()
    if not b:
        transfer_git(target, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags",
                     "--no-write-fetch-head", "--", str(source), a[TENANT], timeout=120)
        require(not refs(target) and refs(source) == a, "bootstrap_replica_changed")
        require(bootstrap_record(target, a, tenant, alias, config_public, target_key) == record,
                "bootstrap_replica_record_mismatch")
        git(target, "symbolic-ref", "HEAD", MAIN)
        check()
        publish_initial_refs(target, a)
    scan(target, a, 120)
    require(bootstrap_record(target, a, tenant, alias, config_public, target_key) == record
            and refs(source) == a and refs(target) == a, "bootstrap_replica_record_mismatch")
    check()
    return {"state": "account_bootstrap_replicated", "version": 1,
            "refsDigest": digest(a), "acknowledged": False, "activationAllowed": False}
