"""Development Git-only tenant technical configuration, never live admission.

The independently pinned current witness authenticates the entire Git
manifest; the separate configuration signing key authenticates the document.
Only isolated frozen staging is supported. No account login, billing or
production credential export, and no new permanent data store.
"""
from pathlib import Path
import re
import tempfile

from git_integrity import OID, refs, scan
from provider_migration import snapshot
from recovery_crypto import canonical, decode, digest, sign, verify
from recovery_witness import require
from sync_checkpoint import command, git, MAIN, TENANT

BLOB = "tenant.json.age"
MAX_CIPHER = 512 * 1024
HASH = re.compile(r"[0-9a-f]{64}")
TENANT_ID = re.compile(r"gtm-[0-9a-f]{32}")


def current(api, witness_public, tenant):
    require(isinstance(tenant, str) and TENANT_ID.fullmatch(tenant), "invalid_config_tenant")
    state = api.call({"action": "status", "tenant": tenant})
    snap = snapshot(state, frozen=True)
    anchor = verify(state["anchor"], witness_public)
    require(anchor.get("schema") == 1 and anchor.get("kind") == "generation"
            and anchor.get("tenant") == tenant
            and anchor.get("generation") == snap["generation"]
            and anchor.get("refsDigest") == digest(snap["refs"])
            and digest(anchor) == snap["anchorDigest"], "config_anchor_mismatch")
    return anchor, snap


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
    require(isinstance(record, dict) and set(record) == {
        "schema", "kind", "tenant", "version", "generation", "previousAnchor",
        "previousTenant", "previousConfig", "recipients", "technical"
    } and type(record["schema"]) is int and record["schema"] == 1
        and record["kind"] == "development_technical_config"
        and record["tenant"] == tenant
        and type(record["version"]) is int and record["version"] >= 1
        and type(record["generation"]) is int and 1 < record["generation"] <= anchor["generation"]
        and isinstance(record["previousAnchor"], str) and HASH.fullmatch(record["previousAnchor"])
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
    validate_technical(record["technical"])
    return record


def load(repo, api, witness_public, tenant, config_public, age_key):
    """Read only from exact current anchored refs. Never print the returned secrets."""
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api, witness_public, tenant)
    manifest = snap["refs"]
    scan(repo, manifest, 120)
    record = read_record(repo, manifest[TENANT], anchor, tenant, config_public, age_key)
    require(record is not None, "config_missing")
    require(refs(repo) == manifest and current(api, witness_public, tenant) == (anchor, snap),
            "config_state_changed")
    return record


def stage(repo, api, witness_public, tenant, config_public, config_signing,
          age_key, recipients, expected_version, technical):
    """Stage an append-only candidate in one isolated Git. No push or acknowledgment."""
    validate_technical(technical)
    require(type(expected_version) is int and expected_version >= 0, "config_invalid_expected_version")
    require(len(recipients) == 2 and len(set(recipients)) == 2
            and all(re.fullmatch(r"age1[0-9a-z]{58}", x) for x in recipients),
            "config_requires_two_age_recipients")
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api, witness_public, tenant)
    manifest = snap["refs"]
    scan(repo, manifest, 120)
    old = manifest[TENANT]
    prior = read_record(repo, old, anchor, tenant, config_public, age_key)
    require(expected_version == (prior["version"] if prior else 0), "config_version_conflict")
    require(prior is None or prior["recipients"] == sorted(recipients), "config_recipient_rotation_unsupported")
    record = {"schema": 1, "kind": "development_technical_config", "tenant": tenant,
              "version": expected_version + 1, "generation": anchor["generation"] + 1,
              "previousAnchor": digest(anchor), "previousTenant": old,
              "previousConfig": digest(prior) if prior else None,
              "recipients": sorted(recipients), "technical": technical}
    envelope = sign(record, config_signing)
    require(verify(envelope, config_public) == record, "config_signer_mismatch")
    args = ["age"]
    for recipient in sorted(recipients):
        args += ["-r", recipient]
    encrypted = command(args, data=canonical(envelope))
    require(0 < len(encrypted) <= MAX_CIPHER, "config_ciphertext_size")
    with tempfile.TemporaryDirectory(prefix="gtmd-config-index-") as directory:
        index = Path(directory) / "index"
        git(repo, "read-tree", old, index=index)
        oid = git(repo, "hash-object", "-w", "--stdin", data=encrypted).decode().strip()
        git(repo, "update-index", "--add", "--cacheinfo", "100644," + oid + "," + BLOB, index=index)
        tree = git(repo, "write-tree", index=index).decode().strip()
        candidate = git(repo, "commit-tree", tree, "-p", old, "-m",
                        "Signed encrypted tenant configuration candidate").decode().strip()
    require(OID.fullmatch(candidate) and refs(repo) == manifest
            and current(api, witness_public, tenant) == (anchor, snap), "config_state_changed")
    txn = ["start"] + ["verify " + name + " " + value for name, value in sorted(manifest.items())
                       if name != TENANT]
    txn += ["update " + TENANT + " " + candidate + " " + old, "prepare", "commit"]
    git(repo, "update-ref", "--stdin", data=("\n".join(txn) + "\n").encode())
    expected = dict(manifest, **{TENANT: candidate})
    scan(repo, expected, 120)
    return {"version": record["version"], "generation": record["generation"], "refs": expected,
            "configCommit": candidate, "acknowledged": False, "activationAllowed": False}
