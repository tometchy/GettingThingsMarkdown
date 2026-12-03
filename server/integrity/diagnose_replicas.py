#!/usr/bin/env python3
"""Diagnose isolated replicas; optionally stage an explicitly reviewed candidate.

Default is read-only. The optional operation writes only a new temporary Git
directory using the existing native rebuild. Never overwrite either input,
select a divergent winner, anchor, start a writer or delete a replica.
"""
import argparse
import json
from pathlib import Path
import tempfile
import time

from anchored_git import current, git
from git_integrity import IntegrityError, refs, scan, stage_rebuild
from recovery_crypto import RecoveryError, digest
from recovery_witness import require
from witness_client import Client
from worktree_integrity import regular_files, verify as verify_worktree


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


def inspect(sync, history, api, public, tenant):
    """One inspection shared by read-only diagnosis and explicit staging."""
    anchor, snap = current(api, public, tenant)
    paths = {"sync": Path(sync).resolve(strict=True),
             "history": Path(history).resolve(strict=True)}
    require(not paths["sync"].samefile(paths["history"]), "replicas_same_path")
    require(paths["sync"] not in paths["history"].parents
            and paths["history"] not in paths["sync"].parents, "replicas_nested_paths")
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
    report = {"state": state, "generation": anchor["generation"],
              "replicas": states, "nextStep": next_step,
              "activationAllowed": False, "sourceDeletionAllowed": False}
    if state == "candidate_unreplicated":
        source = next(role for role, value in states.items() if value == "append_only_ahead")
        # A digest pins the exact reviewed candidate and frozen context.
        # It is an operator concurrency check, NOT an authorization token.
        report.update(sourceRole=source, candidateDigest=digest({
            "snapshot": snap, "sourceRole": source, "refs": actual[source]}))
    # Only Sync can supply uncommitted ciphertext. Never choose it over a
    # History-only ahead state or over two divergent histories.
    if state in ("anchored_equal", "candidate_replicated_unanchored") or (
            state == "candidate_unreplicated" and report["sourceRole"] == "sync"):
        report["syncPreservationDigest"] = digest({"snapshot": snap, "refs": actual})
    return report, paths, actual, anchor, snap


def diagnose(sync, history, api, public, tenant):
    return inspect(sync, history, api, public, tenant)[0]


def prepare_worktree_commit(repo, worktree, expected):
    """Create an append-only candidate object without publishing any ref.

    Only on a new isolated staging repository and a stopped filesystem.
    The caller must verify the raw tree before relying on the candidate.
    """
    deadline = time.monotonic() + 120
    # Refuse special files, symlinks and unexpected Git/Syncthing control
    # paths before invoking git add. Never silently omit unknown files.
    for _ in regular_files(worktree, deadline, sync_marker=True):
        pass
    old = expected["refs/heads/main"]
    with tempfile.TemporaryDirectory(prefix="gtmd-worktree-index-") as directory:
        index = Path(directory) / "index"
        git(repo, "read-tree", old, index=index)
        git(repo, "add", "-A", "-f", "--", ".", ":(exclude,top).stfolder",
            ":(exclude,top).stfolder/**", index=index, worktree=worktree)
        tree = git(repo, "write-tree", index=index).decode().strip()
        old_tree = git(repo, "rev-parse", old + "^{tree}").decode().strip()
        head = old
        if tree != old_tree:
            head = git(repo, "commit-tree", tree, "-p", old, "-m",
                       "Preserve observed stopped Sync ciphertext").decode().strip()
    return head


def capture_worktree(repo, worktree, expected):
    """Preserve observed ciphertext in a new staging repo, never the source."""
    old = expected["refs/heads/main"]
    head = prepare_worktree_commit(repo, worktree, expected)
    result = verify_worktree(repo, worktree, old, 120, sync_marker=True,
                             candidate_main=head)
    if head != old:
        git(repo, "update-ref", "refs/heads/main", head, old)
    require(refs(repo) == {**expected, "refs/heads/main": head},
            "candidate_staged_refs_changed")
    return {"mainChanged": head != old, "filesVerified": result["files"],
            "verifiedBytes": result["verifiedBytes"], "nativeIndexVerified": False}


def stage_candidate(sync, history, api, public, tenant, destination, expected_digest,
                    *, worktree=None):
    """Prepare a fresh isolated copy, never write either existing repository."""
    report, paths, actual, anchor, snap = inspect(sync, history, api, public, tenant)
    if worktree is None:
        require(report["state"] == "candidate_unreplicated",
                "candidate_requires_one_anchored_and_one_ahead")
        require(report["candidateDigest"] == expected_digest, "candidate_review_changed")
        source = report["sourceRole"]
    else:
        require("syncPreservationDigest" in report, "sync_preservation_requires_safe_history")
        require(report["syncPreservationDigest"] == expected_digest, "candidate_review_changed")
        source = "sync"
        original = Path(worktree)
        worktree = original.resolve(strict=True)
        require(original == worktree and worktree.is_dir(), "sync_worktree_path_invalid")
        require(all(worktree != path and worktree not in path.parents
                    and path not in worktree.parents for path in paths.values()),
                "sync_worktree_overlaps_replica")
    dest = Path(destination)
    require(dest.is_absolute() and dest.parent.resolve(strict=True) == dest.parent
            and not dest.exists() and not dest.is_symlink(),
            "candidate_requires_new_destination")
    require(all(dest != path and dest not in path.parents and path not in dest.parents
                for path in paths.values()), "candidate_destination_overlaps_replica")
    if worktree is not None:
        require(dest != worktree and dest not in worktree.parents
                and worktree not in dest.parents, "candidate_destination_overlaps_worktree")
    expected = actual[source]
    require(current(api, public, tenant) == (anchor, snap), "recovery_state_changed")
    # Same native fetch/fsck implementation as ordinary recovery. No hardlinks,
    # alternates or forced updates of an existing destination.
    stage_rebuild(str(paths[source]), dest, expected, 120)
    capture = {}
    if worktree is not None:
        capture = capture_worktree(dest, worktree, expected)
        expected = refs(dest)
    require(current(api, public, tenant) == (anchor, snap), "recovery_state_changed")
    require(all(refs(paths[role]) == manifest for role, manifest in actual.items()),
            "recovery_refs_changed")
    require(refs(dest) == expected, "candidate_staged_refs_changed")
    # A failed run leaves the new isolated directory for investigation. It is
    # never promoted or overwritten on retry. Both original copies survive.
    return {**report, **capture, "state": "candidate_staged", "sourceRole": source,
            "refsVerified": len(expected), "stagedRefsDigest": digest(expected),
            "nextStep": "review_role_state_and_independent_scan_proofs",
            "activationAllowed": False, "sourceDeletionAllowed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sync", "history", "endpoint", "ca", "cert", "key", "public-key", "tenant"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--stage-candidate", metavar="NEW_DIRECTORY")
    parser.add_argument("--expected-candidate-digest")
    parser.add_argument("--preserve-sync-worktree", metavar="STOPPED_FILES_DIRECTORY")
    args = parser.parse_args()
    if args.preserve_sync_worktree and not args.stage_candidate:
        parser.error("--preserve-sync-worktree requires --stage-candidate")
    if bool(args.stage_candidate) != bool(args.expected_candidate_digest):
        parser.error("--stage-candidate and --expected-candidate-digest must be supplied together")
    try:
        api = Client(args.endpoint, args.ca, args.cert, args.key)
        common = (args.sync, args.history, api, args.public_key, args.tenant)
        result = (stage_candidate(*common, args.stage_candidate, args.expected_candidate_digest,
                                  worktree=args.preserve_sync_worktree)
                  if args.stage_candidate else diagnose(*common))
    except (IntegrityError, RecoveryError, OSError, ValueError, KeyError) as exc:
        result = {"state": "blocked", "reason": str(exc) if isinstance(exc, (IntegrityError, RecoveryError))
                  else type(exc).__name__, "nextStep": "preserve_both_and_investigate",
                  "activationAllowed": False, "sourceDeletionAllowed": False}
    print(json.dumps(result, sort_keys=True))
    return 1 if result["state"] == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
