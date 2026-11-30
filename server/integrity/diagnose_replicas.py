#!/usr/bin/env python3
"""Read-only comparison of two isolated replicas with the current witness.

Never select a winner for divergent candidates. Never fetch, reset, push,
anchor, start a writer or delete a replica. Git checks ancestry natively.
"""
import argparse
import json
from pathlib import Path

from anchored_git import current, git
from git_integrity import IntegrityError, refs, scan
from recovery_crypto import RecoveryError
from recovery_witness import require
from witness_client import Client


def compare(repo, actual, anchored):
    if actual == anchored:
        return "current"
    if set(actual) != set(anchored):
        return "ref_set_changed"
    for name, old in sorted(anchored.items()):
        new = actual[name]
        if new == old:
            continue
        if not name.startswith("refs/heads/"):
            return "protected_ref_changed"
        try:
            git(repo, "merge-base", "--is-ancestor", old, new)
        except RecoveryError as exc:
            if str(exc) == "git_merge_base_exit_1":
                return "history_not_append_only"
            raise
    return "append_only_ahead"


def diagnose(sync, history, api, public, tenant):
    anchor, snap = current(api, public, tenant)
    paths = {"sync": Path(sync).resolve(strict=True),
             "history": Path(history).resolve(strict=True)}
    require(not paths["sync"].samefile(paths["history"]), "replicas_same_path")
    actual, states = {}, {}
    for role, repo in paths.items():
        try:
            actual[role] = refs(repo)
            scan(repo, actual[role], 120)
            states[role] = compare(repo, actual[role], snap["refs"])
        except (IntegrityError, RecoveryError) as exc:
            states[role] = str(exc)
    require(current(api, public, tenant) == (anchor, snap),
            "recovery_state_changed")
    for role, manifest in actual.items():
        require(refs(paths[role]) == manifest, "recovery_refs_changed")
    values = set(states.values())
    if values == {"current"}:
        state = "anchored_equal"
        next_step = "verify_role_state_and_mounts"
    elif values == {"current", "append_only_ahead"}:
        state = "candidate_unreplicated"
        next_step = "preserve_both_and_review_candidate"
    elif values == {"append_only_ahead"} and actual["sync"] == actual["history"]:
        state = "candidate_replicated_unanchored"
        next_step = "review_frozen_final_anchor_with_independent_proofs"
    else:
        state = "blocked"
        next_step = "preserve_both_and_investigate"
    return {"state": state, "generation": anchor["generation"],
            "replicas": states, "nextStep": next_step,
            "activationAllowed": False, "sourceDeletionAllowed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sync", "history", "endpoint", "ca", "cert", "key", "public-key", "tenant"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        api = Client(args.endpoint, args.ca, args.cert, args.key)
        result = diagnose(args.sync, args.history, api, args.public_key, args.tenant)
    except (IntegrityError, RecoveryError, OSError, ValueError, KeyError) as exc:
        result = {"state": "blocked", "reason": str(exc) if isinstance(exc, (IntegrityError, RecoveryError))
                  else type(exc).__name__, "nextStep": "preserve_both_and_investigate",
                  "activationAllowed": False, "sourceDeletionAllowed": False}
    print(json.dumps(result, sort_keys=True))
    return 1 if result["state"] == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
