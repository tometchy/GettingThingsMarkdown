"""Offline encrypted checkpoint storage primitive; no live capture or activation.

Only call with an isolated repository, a stopped/fenced native engine and
an already captured opaque archive. The witness must independently approve
the complete resulting refs on both replicas. An old signed anchor alone
is not authority: read current status twice from the independent witness.
"""
import hashlib
from pathlib import Path
import re

from git_integrity import refs
from recovery_crypto import canonical, decode, digest
from recovery_witness import require

from anchored_git import MAIN, TENANT, command, git, current, anchored_manifest, encrypt, stage_blob
BLOB = "sync-checkpoint.v1.age"
# Development limit; production needs measured, bounded streaming chunks.
MAX_PAYLOAD = 32 * 1024 * 1024
MAX_ENVELOPE = MAX_PAYLOAD + 64 * 1024


def encode(payload, tenant, anchor, manifest, version, recipients):
    require(isinstance(payload,bytes) and 0<len(payload)<=MAX_PAYLOAD,
            "checkpoint_payload_size")
    require(isinstance(version,str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,80}",version),
            "checkpoint_engine_version")
    header = {"schema":1,"kind":"native_sync_checkpoint","tenant":tenant,
              "generation":anchor["generation"]+1,"previousAnchor":digest(anchor),
              "main":manifest[MAIN],"tenantParent":manifest[TENANT],
              "engineVersion":version,"payloadBytes":len(payload),
              "payloadSha256":hashlib.sha256(payload).hexdigest()}
    encrypted = encrypt(canonical(header)+b"\n"+payload, recipients)
    require(0<len(encrypted)<=MAX_ENVELOPE,"checkpoint_ciphertext_size")
    return encrypted


def stage(repo, api, public, tenant, version, recipients, payload):
    """Append a candidate to isolated Git; never push, anchor or start a writer.

    Failure after local ref update leaves an unanchored candidate. Do not
    retry by resetting refs; compare the exact candidate during reconciliation.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api,public,tenant)
    manifest = anchored_manifest(repo,snap)
    encrypted = encode(payload,tenant,anchor,manifest,version,recipients)
    commit, expected = stage_blob(repo, manifest, BLOB, encrypted,
                                  "Encrypted native Sync checkpoint candidate",
                                  lambda: current(api,public,tenant)==(anchor,snap))
    return {"generation":anchor["generation"]+1,"refs":expected,
            "checkpointCommit":commit,"activationAllowed":False}


def load(repo, api, public, tenant, version, age_key):
    """Read only the exact current, independently witnessed checkpoint.

    Returns opaque bytes for a future offline validator, never extracts or
    writes native state. A later generation with no fresh checkpoint blocks.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, snap = current(api,public,tenant)
    manifest = anchored_manifest(repo,snap)
    payload = read_at_anchor(repo, anchor, manifest, tenant, version, age_key)
    require(refs(repo)==manifest and current(api,public,tenant)==(anchor,snap),
            "checkpoint_state_changed")
    return payload


def read_at_anchor(repo, anchor, manifest, tenant, version, age_key):
    """Internal read primitive. Caller authenticates *current* witness first
    and rechecks it afterwards (frozen load or enrolled host publisher).
    Not a standalone authority; never accept an operator-supplied old anchor.
    """
    require(anchor.get("tenant")==tenant and anchor.get("refsDigest")==digest(manifest)
            and refs(repo)==manifest, "checkpoint_anchor_manifest_mismatch")
    obj = manifest[TENANT]+":"+BLOB
    require(git(repo,"cat-file","-t",obj).strip()==b"blob","checkpoint_not_blob")
    size = int(git(repo,"cat-file","-s",obj))
    require(0<size<=MAX_ENVELOPE,"checkpoint_ciphertext_size")
    encrypted = git(repo,"cat-file","blob",obj)
    require(len(encrypted)==size,"checkpoint_ciphertext_size")
    raw = command(["age","-d","-i",str(age_key)],data=encrypted)
    header_raw, sep, payload = raw.partition(b"\n")
    require(sep and len(header_raw)<=8192 and 0<len(payload)<=MAX_PAYLOAD,
            "checkpoint_invalid_envelope")
    header = decode(header_raw)
    parents = git(repo,"rev-list","--parents","-n","1",manifest[TENANT]).decode().split()
    require(len(parents)==2,"checkpoint_requires_single_parent")
    expected = {"schema":1,"kind":"native_sync_checkpoint","tenant":tenant,
                "generation":anchor["generation"],"previousAnchor":anchor["previousDigest"],
                "main":manifest[MAIN],"tenantParent":parents[1],
                "engineVersion":version,"payloadBytes":len(payload),
                "payloadSha256":hashlib.sha256(payload).hexdigest()}
    require(header==expected and header_raw==canonical(expected),
            "checkpoint_binding_mismatch")
    require(refs(repo)==manifest, "checkpoint_state_changed")
    return payload
