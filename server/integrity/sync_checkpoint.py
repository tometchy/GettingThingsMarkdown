"""Offline encrypted checkpoint storage primitive; no live capture or activation.

Only call with an isolated repository, a stopped/fenced native engine and
an already captured opaque archive. The witness must independently approve
the complete resulting refs on both replicas. An old signed anchor alone
is not authority: read current status twice from the independent witness.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from git_integrity import OID, complete_repo, refs, scan
from recovery_crypto import RecoveryError, canonical, decode, digest, verify
from recovery_witness import require

MAIN = "refs/heads/main"
TENANT = "refs/heads/gtm-tenant"
BLOB = "sync-checkpoint.v1.age"
# Development limit; production needs measured, bounded streaming chunks.
MAX_PAYLOAD = 32 * 1024 * 1024
MAX_ENVELOPE = MAX_PAYLOAD + 64 * 1024


def command(args, *, data=None, env=None):
    try:
        return subprocess.run(args, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True,
                              timeout=120, env=env).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecoveryError("checkpoint_command_failed") from exc


def git(repo, *args, data=None, index=None):
    env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0")
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    return command(["git", "--git-dir", str(repo), "-c", "protocol.allow=never",
                    "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
                    "-c", "maintenance.auto=false", "-c", "core.fsync=all",
                    "-c", "core.fsyncMethod=fsync",
                    "-c", "user.name=GTMD checkpoint",
                    "-c", "user.email=recovery@localhost.invalid", *args],
                   data=data, env=env)


def current(api, public, tenant):
    require(isinstance(tenant,str) and re.fullmatch(r"gtm-[a-f0-9]{32}",tenant),
            "invalid_checkpoint_tenant")
    state = api.call({"action":"status","tenant":tenant})
    fence = state.get("writerFence")
    require(isinstance(fence,dict) and fence.get("phase")=="frozen",
            "checkpoint_requires_frozen_witness")
    anchor = verify(state["anchor"],public)
    require(anchor.get("schema")==1 and anchor.get("kind")=="generation"
            and anchor.get("tenant")==tenant and type(anchor.get("generation")) is int
            and anchor["generation"]>0 and anchor["generation"]==state["generation"]
            and digest(anchor)==state["anchorDigest"],
            "checkpoint_current_anchor_mismatch")
    return anchor, fence


def anchored_manifest(repo, anchor):
    complete_repo(repo)
    manifest = refs(repo)
    require(MAIN in manifest and TENANT in manifest
            and digest(manifest)==anchor["refsDigest"],
            "checkpoint_refs_not_current_anchor")
    return manifest


def encode(payload, tenant, anchor, manifest, version, recipients):
    require(isinstance(payload,bytes) and 0<len(payload)<=MAX_PAYLOAD,
            "checkpoint_payload_size")
    require(isinstance(version,str) and re.fullmatch(r"[A-Za-z0-9._+-]{1,80}",version),
            "checkpoint_engine_version")
    require(len(recipients)>=2 and len(set(recipients))==len(recipients)
            and all(re.fullmatch(r"age1[0-9a-z]{58}",r) for r in recipients),
            "checkpoint_requires_independent_age_recipients")
    header = {"schema":1,"kind":"native_sync_checkpoint","tenant":tenant,
              "generation":anchor["generation"]+1,"previousAnchor":digest(anchor),
              "main":manifest[MAIN],"tenantParent":manifest[TENANT],
              "engineVersion":version,"payloadBytes":len(payload),
              "payloadSha256":hashlib.sha256(payload).hexdigest()}
    args = ["age"]
    for recipient in sorted(recipients):
        args.extend(["-r",recipient])
    encrypted = command(args,data=canonical(header)+b"\n"+payload)
    require(0<len(encrypted)<=MAX_ENVELOPE,"checkpoint_ciphertext_size")
    return encrypted


def stage(repo, api, public, tenant, version, recipients, payload):
    """Append a candidate to isolated Git; never push, anchor or start a writer.

    Failure after local ref update leaves an unanchored candidate. Do not
    retry by resetting refs; compare the exact candidate during reconciliation.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, fence = current(api,public,tenant)
    manifest = anchored_manifest(repo,anchor)
    scan(repo,manifest,120)
    encrypted = encode(payload,tenant,anchor,manifest,version,recipients)
    old = manifest[TENANT]
    with tempfile.TemporaryDirectory(prefix="gtmd-checkpoint-index-") as d:
        index = Path(d)/"index"
        git(repo,"read-tree",old,index=index)
        oid = git(repo,"hash-object","-w","--stdin",data=encrypted).decode().strip()
        git(repo,"update-index","--add","--cacheinfo","100644,"+oid+","+BLOB,index=index)
        tree = git(repo,"write-tree",index=index).decode().strip()
        commit = git(repo,"commit-tree",tree,"-p",old,"-m",
                     "Encrypted native Sync checkpoint candidate").decode().strip()
    require(OID.fullmatch(commit) and current(api,public,tenant)==(anchor,fence)
            and refs(repo)==manifest,"checkpoint_state_changed")
    # Atomic local CAS of all existing refs; no force update or lost tenant JSON.
    transaction = ["start"] + ["verify "+name+" "+value for name,value in sorted(manifest.items())
                               if name!=TENANT]
    transaction += ["update "+TENANT+" "+commit+" "+old,"prepare","commit"]
    git(repo,"update-ref","--stdin",data=("\n".join(transaction)+"\n").encode())
    expected = dict(manifest, **{TENANT:commit})
    require(refs(repo)==expected,"checkpoint_candidate_refs_changed")
    scan(repo,expected,120)
    return {"generation":anchor["generation"]+1,"refs":expected,
            "checkpointCommit":commit,"activationAllowed":False}


def load(repo, api, public, tenant, version, age_key):
    """Read only the exact current, independently witnessed checkpoint.

    Returns opaque bytes for a future offline validator, never extracts or
    writes native state. A later generation with no fresh checkpoint blocks.
    """
    repo = Path(repo).resolve(strict=True)
    anchor, fence = current(api,public,tenant)
    manifest = anchored_manifest(repo,anchor)
    scan(repo,manifest,120)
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
    require(refs(repo)==manifest and current(api,public,tenant)==(anchor,fence),
            "checkpoint_state_changed")
    return payload
