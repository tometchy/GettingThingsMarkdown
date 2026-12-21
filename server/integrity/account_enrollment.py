"""Enroll the two independent repository authorities for one reserved account.

Only the existing signed/watermarked tenant state is persistent. Provider
allocation signers are pinned infrastructure trust, not public API identities.
An attestation is not a writer permit or evidence of provider independence.
"""
import base64
import hashlib
from pathlib import Path
from urllib.parse import urlsplit

from recovery_crypto import canonical, decode, digest, fingerprint, public_der, read, sign, verify, valid_age_recipient
from recovery_witness import TENANT, ROLES, identifier, require
from account_alias import check_alias, status, store_for, RESERVATION_SECONDS


def authorities(path, witness_key):
    value = decode(read(path))
    require(isinstance(value, dict) and set(value) == set(ROLES), "invalid_account_authorities")
    result, fps, clouds, hosts = {}, {fingerprint(witness_key, True)}, set(), set()
    for role, entry in value.items():
        require(isinstance(entry, dict) and set(entry) == {"cloud", "publicKey", "sourceUrlTemplate"}
                and identifier(entry["cloud"]), "invalid_account_authority")
        template = entry["sourceUrlTemplate"]
        require(isinstance(template, str) and template.count("{tenant}") == 1
                and "{" not in template.replace("{tenant}", "") and "}" not in template.replace("{tenant}", ""),
                "invalid_account_source_template")
        u = urlsplit(template.replace("{tenant}", "gtm-" + "0" * 32))
        require(u.scheme == "https" and u.hostname and not u.username and not u.password
                and not u.query and not u.fragment and u.path.endswith("/repo.git"),
                "invalid_account_source_template")
        key = public_der(Path(entry["publicKey"]).resolve(strict=True))
        fp = fingerprint(key)
        require(fp not in fps and entry["cloud"] not in clouds and u.hostname not in hosts,
                "account_authorities_not_independent")
        fps.add(fp)
        clouds.add(entry["cloud"])
        hosts.add(u.hostname)
        result[role] = {**entry, "publicKey": key, "fingerprint": fp}
    return result


def authority_digest(roles):
    return digest({r: {k: v[k] for k in ("cloud", "fingerprint", "sourceUrlTemplate")}
                   for r, v in roles.items()})


def entries(w, tenant, alias, claims):
    """Validate public trust and allocation bindings, without persisting keys on disk."""
    require(isinstance(claims, dict) and set(claims) == set(ROLES),
            "invalid_account_allocation_pair")
    result, fps, pvcs, nodes, recipients = {}, {fingerprint(w.key, True)}, set(), set(), set()
    fps.update(x["fingerprint"] for x in w.account_authorities.values())
    for role, p in claims.items():
        authority = w.account_authorities[role]
        require(isinstance(p, dict), "invalid_account_allocation")
        # Schema 1 remains pre-writer-only for single-volume fixtures.
        # Schema 2 Sync binds the second, distinct final PVC to the same authority.
        paired = role == "sync" and p.get("schema") == 2
        fields = {"schema", "kind", "tenant", "alias", "role",
                  "cloud", "pvcUid", "nodeUid", "publicKeyDer", "sourceUrl",
                  "ageRecipient", "issuedUnix", "emptyBareGit", "writersAbsent"}
        require(set(p) == (fields | {"livePvcUid"} if paired else fields)
                and type(p["schema"]) is int and p["schema"] == (2 if paired else 1)
                and (not paired or identifier(p["livePvcUid"]))
                and p["kind"] == "account_repo_allocation" and p["tenant"] == tenant
                and p["alias"] == alias and p["role"] == role and p["cloud"] == authority["cloud"]
                and p["sourceUrl"] == authority["sourceUrlTemplate"].replace("{tenant}", tenant)
                and identifier(p["pvcUid"]) and identifier(p["nodeUid"])
                and valid_age_recipient(p["ageRecipient"])
                and p["emptyBareGit"] is True and p["writersAbsent"] is True
                and type(p["issuedUnix"]) is int and p["issuedUnix"] > 0,
                "invalid_account_allocation")
        require(isinstance(p["publicKeyDer"], str) and len(p["publicKeyDer"]) == 60,
                "invalid_account_replica_key")
        try:
            der = public_der(base64.b64decode(p["publicKeyDer"], validate=True))
        except (ValueError, TypeError):
            require(False, "invalid_account_replica_key")
        fp = hashlib.sha256(der).hexdigest()
        role_pvcs = {p["pvcUid"], p["livePvcUid"]} if paired else {p["pvcUid"]}
        require(len(role_pvcs) == (2 if paired else 1) and not role_pvcs & pvcs
                and fp not in fps and p["nodeUid"] not in nodes
                and p["ageRecipient"] not in recipients,
                "account_allocations_not_independent")
        fps.add(fp)
        pvcs.update(role_pvcs)
        nodes.add(p["nodeUid"])
        recipients.add(p["ageRecipient"])
        result[role] = {"cloud": p["cloud"], "publicKey": der, "fingerprint": fp,
                        "sourceUrl": p["sourceUrl"]}
    return result


def trust(w, tenant, state):
    enrollment = state.get("accountEnrollment")
    require(w.account_authorities is not None and isinstance(enrollment, dict)
            and set(enrollment) == {"alias", "authorityDigest", "allocations"}
            and enrollment["authorityDigest"] == authority_digest(w.account_authorities),
            "account_enrollment_missing_or_authorities_changed")
    check_alias(enrollment["alias"])
    require(state.get("accountBootstrapAlias") in (None, enrollment["alias"]),
            "account_enrollment_alias_changed")
    return entries(w, tenant, enrollment["alias"], enrollment["allocations"])


def enroll(w, tenant, alias, proofs):
    """One exact genesis CAS; no static per-tenant file, no writer activation."""
    check_alias(alias)
    require(TENANT.fullmatch(tenant) and tenant not in w.cfg
            and w.account_authorities is not None, "account_dynamic_enrollment_disabled_or_static")
    store = store_for(w)
    require(isinstance(proofs, dict) and set(proofs) == set(ROLES), "invalid_account_allocation_pair")
    claims = {r: verify(proofs[r], w.account_authorities[r]["publicKey"]) for r in ROLES}
    roles = entries(w, tenant, alias, claims)
    enrollment = {"alias": alias, "authorityDigest": authority_digest(w.account_authorities),
                  "allocations": claims}
    reservation = status(w, alias)
    require(reservation.get("tenant") == tenant, "account_enrollment_reservation_mismatch")
    raw, rev = store.read(tenant)
    if raw is not None:
        state = w.parse_state(raw, tenant)
        require(state.get("accountEnrollment") == enrollment, "account_enrollment_conflict")
        # Never reset the existing state, even after bootstrap or expiry.
        require(store.read(tenant) == (raw, rev), "account_enrollment_outcome_uncertain")
    else:
        now = w.now()
        require(reservation["state"] == "pending" and
                all(reservation["expiresUnix"] - RESERVATION_SECONDS <= p["issuedUnix"] <= now
                    < reservation["expiresUnix"] for p in claims.values()),
                "account_enrollment_reservation_expired_or_stale")
        state = w.genesis(tenant, trust=roles)
        state.update(accountEnrollment=enrollment, revision=1)
        raw = canonical(sign(state, w.key))
        require(store.cas(tenant, rev, raw), "account_enrollment_cas_conflict")
        require(store.read(tenant)[0] == raw, "account_enrollment_outcome_uncertain")
    return {"tenant": tenant, "state": "account_trust_enrolled", "generation": state["generation"],
            "trustDigest": state["trustDigest"], "activationAllowed": False}
