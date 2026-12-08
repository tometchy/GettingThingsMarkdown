"""Private, rollback-guarded reservation of an opaque account routing alias.

This is coordination metadata, not the account store or DNS authority.
A timeout blocks rather than releases the reservation: a partly published
tenant may already exist. Only a future verified bootstrap reconciliation
may release it. No email, password, key or Git content is stored here.
"""
import base64
import hashlib
import hmac
import ipaddress
import re

from recovery_crypto import canonical, decode, sign, verify
from recovery_witness import TENANT, require
from witness_watermark import WatermarkedStore

# 256-bit base32 has 51 full symbols and one padded bit (a or q).
ALIAS = re.compile(r"e-[a-z2-7]{51}[aq]\Z")
RESERVATION_SECONDS = 15 * 60
# Provisional development ceiling, shared across every API instance.
# The static pool still enforces physical capacity. This is not a
# production sizing recommendation or a per-client abuse control.
REGISTRATION_WINDOW_SECONDS = 24 * 60 * 60
REGISTRATION_LIMIT = 20
REGISTRATION_BUDGET_KEY = "registration-admission"
# Development-only ceilings for expensive anonymous account operations.
AUTH_BUDGET_KEY = "auth-admission"
AUTH_WINDOW_SECONDS = 60
AUTH_LIMIT = 60
AUTH_SUBJECT_LIMIT = 10
AUTH_SOURCE = re.compile(r"[0-9a-f]{64}\Z")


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


def derive_auth_source(source, key):
    """Pseudonymize only the direct HTTP peer (never caller-supplied headers).

    Aggregate IPv6 by /64 and normalize mapped IPv4. An unavailable peer
    shares one conservative bucket. The private coordinator owns the HMAC
    key; witness metadata contains no raw network address.
    """
    require(isinstance(key,bytes) and len(key)>=32,"routing_key_too_short")
    require(isinstance(source,str) and 0<len(source)<=64 and "%" not in source,
            "invalid_auth_source")
    if source=="unknown":
        identity="unknown"
    else:
        address=ipaddress.ip_address(source)
        if isinstance(address,ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address=address.ipv4_mapped
        identity=str(ipaddress.ip_network((address,64),strict=False)) if address.version==6 else str(address)
    return hmac.new(key,b"gtmd:auth-source:v1:"+identity.encode("ascii"),
                    hashlib.sha256).hexdigest()


def auth_admit(witness, alias, source):
    """One bounded, signed minute ledger on the existing watermarked quorum.

    Charge even failed/absent-account lookups, before any expensive host
    work. Never allocate a persistent key per arbitrary email or network
    source. Limits are provisional Development budgets, not production
    capacity or a guarantee against denial of service.
    """
    check_alias(alias)
    require(isinstance(source,str) and AUTH_SOURCE.fullmatch(source),"invalid_auth_source")
    store=store_for(witness)
    now=witness.now()
    require(type(now) is int and now>0,"auth_admission_clock_invalid")
    raw,revision=store.read(AUTH_BUDGET_KEY)
    attempts=[]
    if raw is not None:
        value=verify(decode(raw),witness.key,private=True)
        require(isinstance(value,dict) and set(value)=={"schema","kind","attempts"}
                and type(value["schema"]) is int and value["schema"]==1
                and value["kind"]=="account_auth_admission"
                and isinstance(value["attempts"],list),"auth_admission_invalid_record")
        attempts=value["attempts"]
        require(0<len(attempts)<=AUTH_LIMIT,"auth_admission_invalid_record")
        previous=0
        for item in attempts:
            require(isinstance(item,list) and len(item)==3 and type(item[0]) is int
                    and item[0]>0 and item[0]>=previous
                    and isinstance(item[1],str) and ALIAS.fullmatch(item[1])
                    and isinstance(item[2],str) and AUTH_SOURCE.fullmatch(item[2]),
                    "auth_admission_invalid_record")
            previous=item[0]
        require(now>=previous,"auth_admission_clock_rollback")
    recent=[item for item in attempts if item[0]>now-AUTH_WINDOW_SECONDS]
    if (len(recent)>=AUTH_LIMIT or
        sum(item[1]==alias for item in recent)>=AUTH_SUBJECT_LIMIT or
        sum(item[2]==source for item in recent)>=AUTH_SUBJECT_LIMIT):
        return {"state":"rate_limited"}
    successor=canonical(sign({"schema":1,"kind":"account_auth_admission",
                              "attempts":recent+[[now,alias,source]]},witness.key))
    require(store.cas(AUTH_BUDGET_KEY,revision,successor),"auth_admission_busy")
    confirmed,_=store.read(AUTH_BUDGET_KEY)
    require(confirmed==successor,"auth_admission_uncertain")
    return {"state":"admitted"}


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


def charge_registration(witness, store, now):
    """Consume before creating a new alias, on the same watermarked quorum.

    Only timestamps are persisted. A failed or uncertain later alias CAS
    may waste a slot; never refund it or guess that allocation did not
    happen. The fixed rolling window bounds new reservations across clouds.
    """
    require(type(now) is int and now > 0, "account_registration_clock_invalid")
    raw, revision = store.read(REGISTRATION_BUDGET_KEY)
    attempts = []
    if raw is not None:
        value = verify(decode(raw), witness.key, private=True)
        require(isinstance(value, dict)
                and set(value) == {"schema", "kind", "attemptsUnix"}
                and type(value["schema"]) is int and value["schema"] == 1
                and value["kind"] == "account_registration_admission"
                and isinstance(value["attemptsUnix"], list),
                "account_registration_budget_invalid")
        attempts = value["attemptsUnix"]
        require(0 < len(attempts) <= REGISTRATION_LIMIT
                and all(type(t) is int and t > 0 for t in attempts)
                and attempts == sorted(attempts),
                "account_registration_budget_invalid")
        require(now >= attempts[-1], "account_registration_clock_rollback")
    recent = [t for t in attempts if t > now - REGISTRATION_WINDOW_SECONDS]
    require(len(recent) < REGISTRATION_LIMIT, "account_registration_budget_exhausted")
    successor = canonical(sign({"schema": 1, "kind": "account_registration_admission",
                                "attemptsUnix": recent + [now]}, witness.key))
    require(store.cas(REGISTRATION_BUDGET_KEY, revision, successor),
            "account_registration_admission_busy")
    confirmed, _ = store.read(REGISTRATION_BUDGET_KEY)
    # A concurrent successful admission may already have advanced this
    # record. In that case the caller may lose its slot, but cannot create
    # an uncharged alias. Do not retry blindly on uncertain outcomes.
    require(confirmed == successor, "account_registration_admission_uncertain")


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
    charge_registration(witness, store, now)
    raw = canonical(sign({"schema": 1, "kind": "account_alias_reservation",
                          "alias": alias, "tenant": tenant, "reservedUnix": now,
                          "expiresUnix": now + RESERVATION_SECONDS}, witness.key))
    require(store.cas(alias, rev, raw), "account_alias_cas_conflict")
    confirmed, _ = store.read(alias)
    require(confirmed == raw, "account_alias_outcome_uncertain")
    return view(witness, alias, confirmed)
