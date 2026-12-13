"""One offline transaction for encrypted metadata in the existing tenant Git.

No daemon, new storage, push, activation or repair. The caller must isolate
the repository from other writers. The witness is the current independent
authority, not a local backup. Native Git owns the ref transaction.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from git_integrity import OID, refs, scan
from provider_migration import snapshot
from recovery_crypto import RecoveryError, digest, verify
from recovery_witness import TENANT as TENANT_ID, require

MAIN = "refs/heads/main"
TENANT = "refs/heads/gtm-tenant"


def command(args, *, data=None, env=None, operation=None):
    """Report a safe operation code, never arguments, stdout or secret stderr."""
    label = operation or ("age_decrypt" if args[0] == "age" and "-d" in args else "age_encrypt")
    try:
        return subprocess.run(args, input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True,
                              timeout=120, env=env).stdout
    except subprocess.TimeoutExpired:
        raise RecoveryError(label + "_timeout") from None
    except FileNotFoundError:
        raise RecoveryError(label + "_missing_binary") from None
    except subprocess.CalledProcessError as exc:
        raise RecoveryError(label + "_exit_" + str(exc.returncode)) from None
    except OSError:
        raise RecoveryError(label + "_io_failed") from None


def git(repo, *args, data=None, index=None, worktree=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0")
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    work = (["--work-tree", str(worktree), "-C", str(worktree),
             "-c", "core.bare=false", "-c", "core.autocrlf=false",
             "-c", "core.attributesFile=/dev/null", "-c", "core.fsmonitor=false"]
            if worktree is not None else [])
    return command(["git", "--git-dir", str(repo), *work, "-c", "protocol.allow=never",
                    "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
                    "-c", "maintenance.auto=false", "-c", "core.fsync=all",
                    "-c", "core.fsyncMethod=fsync",
                    "-c", "user.name=GTMD recovery", "-c",
                    "user.email=recovery@localhost.invalid", *args],
                   data=data, env=env, operation="git_" + args[0].replace("-", "_"))


def current(api, public, tenant, *, include_account_watermark=False,
            account_challenge=None, clock=time.time, account_purpose="account_pre_enrollment"):
    require(isinstance(tenant, str) and TENANT_ID.fullmatch(tenant), "invalid_recovery_tenant")
    state = api.call({"action": "status", "tenant": tenant})
    require(isinstance(state, dict) and isinstance(state.get("retentionDigest"), str),
            "recovery_status_missing_retention_digest")
    require("refs" in state and "trustDigest" in state, "recovery_status_missing_manifest")
    # Account metadata may be read/staged on the two existing bare Git
    # replicas BEFORE any writer is enrolled. Do not synthesize stop proofs
    # or open a pre-enrollment bypass for ordinary recovery callers.
    if include_account_watermark and state.get("accountBootstrapAlias") is not None and state.get("writerFence") is None:
        from recovery_witness import refmap
        from account_alias import check_alias
        check_alias(state["accountBootstrapAlias"])
        if account_challenge is not None:
            ch = verify(account_challenge, public)
            require(ch.get("kind") == "anchor" and account_purpose in ("account_pre_enrollment", "account_sync_checkpoint")
                    and ch.get("purpose") == account_purpose
                    and ch.get("tenant") == tenant and ch.get("alias") == state["accountBootstrapAlias"]
                    and ch.get("generation") == state["generation"]
                    and ch.get("previousRefs") == state["refs"] and ch.get("anchorDigest") == state["anchorDigest"]
                    and ch == state["challenge"] and ch["issuedUnix"] <= clock() < ch["expiresUnix"],
                    "account_update_challenge_mismatch")
        else:
            require(state["challenge"] is None, "account_pre_enrollment_not_current")
        require(state["generation"] > 0 and state["repair"] is None
                and state.get("providerHandoff") is None
                and state.get("accountWatermark") is not None,
                "account_pre_enrollment_not_current")
        snap = {"generation": state["generation"], "refs": refmap(state["refs"]),
                "anchorDigest": state["anchorDigest"], "trustDigest": state["trustDigest"],
                "retentionDigest": state["retentionDigest"]}
    else:
        require(account_challenge is None, "account_pre_enrollment_not_current")
        snap = snapshot(state, frozen=True, retention_hash=state["retentionDigest"])
    anchor = verify(state["anchor"], public)
    require(anchor.get("schema") == 1 and anchor.get("kind") == "generation"
            and anchor.get("tenant") == tenant
            and anchor.get("generation") == snap["generation"]
            and anchor.get("refsDigest") == digest(snap["refs"])
            and digest(anchor) == snap["anchorDigest"], "recovery_anchor_mismatch")
    if include_account_watermark:
        from recovery_witness import account_watermark
        snap["accountWatermark"] = account_watermark(state.get("accountWatermark"), public, tenant)
        snap["accountBootstrapAlias"] = state.get("accountBootstrapAlias")
    return anchor, snap


def encrypt(data, recipients):
    require(len(recipients) == 2 and len(set(recipients)) == 2
            and all(isinstance(r, str) and re.fullmatch(r"age1[0-9a-z]{58}", r)
                    for r in recipients), "recovery_requires_two_age_recipients")
    args = ["age"]
    for recipient in sorted(recipients):
        args += ["-r", recipient]
    return command(args, data=data)


def anchored_manifest(repo, snapshot):
    manifest = snapshot["refs"]
    require(refs(repo) == manifest, "recovery_refs_not_current_anchor")
    scan(repo, manifest, 120)
    return manifest


def publish_existing_refs(repo, before, after):
    """Native compare-and-swap of an exact existing ref set in isolated Git.

    Git prepares all locks before committing. This is not a guarantee of
    all-ref visibility to concurrent readers or crash/power-loss atomicity.
    A failed or uncertain outcome must be diagnosed, never reset.
    """
    require(set(before)==set(after) and refs(repo)==before,
            "recovery_refs_changed")
    txn = ["start"]
    for name, old in sorted(before.items()):
        txn.append("update " + name + " " + after[name] + " " + old
                   if after[name]!=old else "verify " + name + " " + old)
    txn += ["prepare", "commit"]
    git(repo, "update-ref", "--stdin", data=("\n".join(txn) + "\n").encode())
    require(refs(repo)==after, "recovery_refs_changed")


def publish_initial_refs(repo, manifest):
    """Create the four initial branches, never overwrite existing refs."""
    from recovery_witness import REQUIRED
    require(set(manifest) == REQUIRED and not refs(repo), "bootstrap_refs_not_empty")
    txn = ["start"] + ["create " + name + " " + oid for name, oid in sorted(manifest.items())]
    txn += ["prepare", "commit"]
    git(repo, "update-ref", "--stdin", data=("\n".join(txn) + "\n").encode())
    require(refs(repo) == manifest, "bootstrap_refs_changed")


def stage_blob(repo, manifest, filename, encrypted, message, check_current,
               *, main_candidate=None):
    """Preserve the tenant tree and publish one local append-only CAS candidate."""
    require(filename in {"tenant.json.age", "sync-checkpoint.v1.age"}
            and encrypted.startswith(b"age-encryption.org/v1"), "invalid_recovery_blob")
    old = manifest[TENANT]
    with tempfile.TemporaryDirectory(prefix="gtmd-recovery-index-") as directory:
        index = Path(directory) / "index"
        git(repo, "read-tree", old, index=index)
        oid = git(repo, "hash-object", "-w", "--stdin", data=encrypted).decode().strip()
        git(repo, "update-index", "--add", "--cacheinfo", "100644," + oid + "," + filename, index=index)
        tree = git(repo, "write-tree", index=index).decode().strip()
        candidate = git(repo, "commit-tree", tree, "-p", old, "-m", message).decode().strip()
    updates = {TENANT: candidate}
    if main_candidate is not None and main_candidate != manifest[MAIN]:
        require(filename == "sync-checkpoint.v1.age"
                and OID.fullmatch(main_candidate)
                and git(repo, "rev-list", "--parents", "-n", "1", main_candidate).decode().split()
                    == [main_candidate, manifest[MAIN]], "checkpoint_candidate_main_invalid")
        updates[MAIN] = main_candidate
    require(OID.fullmatch(candidate) and refs(repo) == manifest and check_current(),
            "recovery_state_changed")
    expected = {**manifest, **updates}
    publish_existing_refs(repo,manifest,expected)
    scan(repo, expected, 120)
    return candidate, expected
