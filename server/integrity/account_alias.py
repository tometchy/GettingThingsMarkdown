"""Private, rollback-guarded reservation of an opaque account routing alias.

This is coordination metadata, not the account store or DNS authority.
A timeout blocks rather than releases the reservation: a partly published
tenant may already exist. Only a future verified bootstrap reconciliation
may release it. No email, password, key or Git content is stored here.
"""
import base64
import hashlib
import hmac
import re

from recovery_crypto import canonical, decode, sign, verify
from recovery_witness import TENANT, require
from witness_watermark import WatermarkedStore

# 256-bit base32 has 51 full symbols and one padded bit (a or q).
ALIAS = re.compile(r"e-[a-z2-7]{51}[aq]\Z")
RESERVATION_SECONDS = 15 * 60


def check_alias(alias):
    require(isinstance(alias, str) and ALIAS.fullmatch(alias),
            "invalid_account_alias")


def derive_alias(canonical_email, key):
    """Same HMAC domain and encoding as AccountEmail.RoutingAlias.
    The config caller must first validate the canonical account schema.
    """
    require(isinstance(key, bytes) and len(key) >= 32, "routing_key_too_short")
    hashed = hmac.new(key, b"gtmd:email-routing:v1:" + canonical_email.encode("ascii"),
                      hashlib.sha256).digest()
    return "e-" + base64.b32encode(hashed).decode("ascii").lower().rstrip("=")


def store_for(witness):
    require(isinstance(witness.store, WatermarkedStore),
            "alias_requires_watermarked_quorum")
    return witness.store


def record(witness, alias, raw):
    value = verify(decode(raw), witness.key, private=True)
    require(isinstance(value, dict)
            and set(value) == {"schema", "kind", "alias", "tenant", "reservedUnix", "expiresUnix"}
            and type(value["schema"]) is int and value["schema"] == 1
            and value["kind"] == "account_alias_reservation"
            and value["alias"] == alias
            and isinstance(value["tenant"], str) and TENANT.fullmatch(value["tenant"])
            and type(value["reservedUnix"]) is int and value["reservedUnix"] > 0
            and type(value["expiresUnix"]) is int
            and value["expiresUnix"] == value["reservedUnix"] + RESERVATION_SECONDS,
            "invalid_account_alias_record")
    return value


def view(witness, alias, raw):
    if raw is None:
        return {"state": "unreserved", "routingAllowed": False}
    value = record(witness, alias, raw)
    state = "pending" if witness.now() < value["expiresUnix"] else "expired_pending"
    # This is a projection of the SAME watermarked tenant state, not a
    # second mutable alias/account authority. Unknown or absent enrollment
    # remains pending; a rollback or corrupt enrolled state fails closed.
    if value["tenant"] in witness.cfg or witness.account_authorities is not None:
        raw_state, _ = store_for(witness).read(value["tenant"])
        if raw_state is not None:
            tenant_state = witness.parse_state(raw_state, value["tenant"])
            if tenant_state.get("accountBootstrapAlias") == alias:
                require(tenant_state.get("accountWatermark") is not None,
                        "alias_bootstrap_watermark_missing")
                state = "bound"
    return {"state": state, "tenant": value["tenant"],
            "expiresUnix": value["expiresUnix"], "routingAllowed": False}


def status(witness, alias):
    check_alias(alias)
    raw, _ = store_for(witness).read(alias)
    return view(witness, alias, raw)


def reserve(witness, alias, tenant):
    check_alias(alias)
    require(isinstance(tenant, str) and TENANT.fullmatch(tenant), "invalid_alias_tenant")
    store = store_for(witness)
    raw, rev = store.read(alias)
    if raw is not None:
        existing = view(witness, alias, raw)
        require(existing["tenant"] == tenant, "account_alias_reserved")
        return existing  # Same UUID retry does not extend the deadline.
    now = witness.now()
    raw = canonical(sign({"schema": 1, "kind": "account_alias_reservation",
                          "alias": alias, "tenant": tenant, "reservedUnix": now,
                          "expiresUnix": now + RESERVATION_SECONDS}, witness.key))
    require(store.cas(alias, rev, raw), "account_alias_cas_conflict")
    confirmed, _ = store.read(alias)
    require(confirmed == raw, "account_alias_outcome_uncertain")
    return view(witness, alias, confirmed)
