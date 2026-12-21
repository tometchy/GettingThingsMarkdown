#!/usr/bin/env python3
"""Read-only Git integrity worker and isolated, manifest-pinned rebuild.

A successful scan is NOT proof of a physically uncached disk read, current
cross-cloud agreement, or immutable retention. No live cutover is performed.
"""
import argparse
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import math
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import tempfile
import time

OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
RETENTION_ROOT = re.compile(r"refs/gtmd/protected/retention-[0-9a-f]{32}\Z")
DAY = 86400
CRITICAL = 2 * DAY


class IntegrityError(Exception):
    pass


def git(repo, *args, timeout=DAY, capture=False, output=None, pinned=False, raw=False):
    # Do not inherit repository/index/alternate overrides from callers.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") or k in (
               "GIT_ASKPASS", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH",
               "GIT_TERMINAL_PROMPT", "GIT_SSL_CERT", "GIT_SSL_KEY")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0")
    command = ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
               "-c", "protocol.allow=never", "-c", "protocol.file.allow=always",
               "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false"]
    if pinned:
        # The trusted parent enters a held repository FD before dropping
        # privileges; never canonicalize inaccessible pool ancestors or
        # honor a container worktree on the host. There is no network use.
        if Path(repo)!=Path("."):
            raise IntegrityError("invalid_pinned_repository")
        env["GIT_COMMON_DIR"]="."
        command=["git","--git-dir=.","--bare","-c","protocol.allow=never",
                 "-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false",
                 "-c","gc.auto=0","-c","maintenance.auto=false"]
    elif repo is not None:
        command += ["--git-dir", str(Path(repo).resolve())]
    try:
        result = subprocess.run(command + list(args), env=env,
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else output if output is not None else subprocess.DEVNULL,
            timeout=timeout, check=True)
    except (subprocess.SubprocessError, OSError):
        # A chained CalledProcessError includes the complete command and
        # can expose private repository paths or transport arguments.
        raise IntegrityError("git_" + args[0] + "_failed") from None
    return (result.stdout if raw else result.stdout.decode("utf-8", errors="strict")) if capture else None


def refs(repo, timeout=60, *, pinned=False):
    output = git(repo, "for-each-ref", "--format=%(refname) %(objectname)",
                 capture=True, timeout=timeout,pinned=pinned)
    result = {}
    for line in output.splitlines():
        name, sep, oid = line.partition(" ")
        if not sep or not OID.fullmatch(oid) or name in result or name.startswith("refs/replace/"):
            raise IntegrityError("invalid_ref")
        result[name] = oid
    return result


def complete_repo(repo):
    repo = Path(repo)
    if not (repo / "HEAD").is_file():
        raise IntegrityError("repository_missing")
    for name in ("objects/info/alternates", "objects/info/http-alternates",
                 "shallow", "info/grafts"):
        if (repo / name).exists():
            raise IntegrityError("external_or_incomplete_object_store")
    if any((repo / "objects/pack").glob("*.promisor")):
        raise IntegrityError("partial_clone")


def scan(repo, expected=None, timeout=DAY, *, pinned=False):
    """Verify all stored objects and reflogs, not just main or reachable blobs."""
    repo = Path(repo)
    complete_repo(repo)
    started = time.monotonic()
    def remaining():
        budget = timeout - (time.monotonic() - started)
        if budget <= 0:
            raise IntegrityError("scan_timeout")
        return budget
    before = refs(repo, min(60, remaining()),pinned=pinned)
    if "refs/heads/main" not in before:
        raise IntegrityError("main_missing")
    if expected is not None and before != expected:
        raise IntegrityError("manifest_mismatch")
    # fsck reads loose and packed objects; don't skip unreachable objects.
    git(repo, "fsck", "--full", "--strict", "--no-dangling", "--no-progress",
        timeout=remaining(),pinned=pinned)
    # Validate every existing index; detect missing/orphan pack pairs too.
    packs = set((repo / "objects/pack").glob("*.pack"))
    indexes = set((repo / "objects/pack").glob("*.idx"))
    if {p.with_suffix(".idx") for p in packs} != indexes:
        raise IntegrityError("pack_index_mismatch")
    for idx in sorted(indexes):
        git(repo, "verify-pack", str(idx) if pinned else str(idx.resolve()), timeout=remaining(),pinned=pinned)
    after = refs(repo, min(60, remaining()),pinned=pinned)
    if before != after:
        raise IntegrityError("refs_changed_during_scan")
    if packs != set((repo / "objects/pack").glob("*.pack")) or indexes != set((repo / "objects/pack").glob("*.idx")):
        raise IntegrityError("packs_changed_during_scan")
    return {"refs": len(after), "packs": len(packs),
            "durationSeconds": round(time.monotonic() - started, 3)}


def retention_roots(value):
    if (not isinstance(value,dict) or len(value)>64
            or any(not isinstance(k,str) or not RETENTION_ROOT.fullmatch(k)
                   or not isinstance(v,str) or not OID.fullmatch(v) for k,v in value.items())):
        raise IntegrityError("invalid_retention_roots")
    return value


def install_live_retention_root(ref,oid,timeout=25):
    """Create exactly one witness-reserved root, never overwrite or delete.

    Trusted parent has authenticated the ticket and pinned the role repo.
    This subprocess runs as the existing data UID in a private bind.
    """
    if not isinstance(ref,str) or not isinstance(oid,str):
        raise IntegrityError("invalid_retention_roots")
    retention_roots({ref:oid})
    started=time.monotonic()
    def remaining():
        budget=timeout-(time.monotonic()-started)
        if budget<=0: raise IntegrityError("scan_timeout")
        return budget
    dev=Path(".").stat().st_dev
    for parent in ("refs","refs/gtmd","refs/gtmd/protected"):
        try:
            st=Path(parent).lstat()
        except FileNotFoundError:
            if parent=="refs": raise IntegrityError("unsafe_retention_path") from None
            continue
        if not stat.S_ISDIR(st.st_mode) or st.st_dev!=dev:
            raise IntegrityError("unsafe_retention_path")
    for parent in ("objects","objects/info","objects/pack"):
        st=Path(parent).lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_dev!=dev:
            raise IntegrityError("external_or_incomplete_object_store")
    complete_repo(".")
    for name in ("config","HEAD","packed-refs",ref):
        if Path(name).is_symlink():
            raise IntegrityError("unsafe_retention_path")
    def command(*args,capture=False):
        return git(".",*args,timeout=remaining(),capture=capture,pinned=True)
    before=refs(".",remaining(),pinned=True)
    main=before.get("refs/heads/main")
    if main is None or len(main)!=len(oid) or command("cat-file","-t",oid,capture=True).strip()!="commit":
        raise IntegrityError("retention_root_not_commit")
    command("merge-base","--is-ancestor",oid,main)
    if command("for-each-ref","--format=%(symref)",ref,capture=True).strip():
        raise IntegrityError("symbolic_retention_ref")
    if ref in before:
        if before[ref]!=oid:
            raise IntegrityError("retention_ref_conflict")
    else:
        command("-c","core.fsync=all","-c","core.fsyncMethod=fsync",
                "update-ref","--no-deref",ref,oid,"0"*len(oid))
    if refs(".",remaining(),pinned=True).get(ref)!=oid or command("for-each-ref","--format=%(symref)",ref,capture=True).strip():
        raise IntegrityError("retention_root_not_installed")
    return {"ref":ref,"oid":oid,"alreadyPresent":ref in before}


def scan_live_append(previous, timeout=25,authorized_roots=None):
    """Existing full scanner in a role-UID process with a pinned cwd.

    This is a bounded first-epoch review, not a replacement for the
    long-running integrity scanner. No changes, external object stores,
    unexpected refs or non-fast-forward branches are accepted. Only new
    exact witness-reserved retention roots may be introduced.
    """
    if not isinstance(previous,dict) or not previous or len(previous)>10000:
        raise IntegrityError("invalid_manifest")
    if any(not isinstance(oid,str) or not OID.fullmatch(oid) for oid in previous.values()):
        raise IntegrityError("invalid_manifest")
    allowed=retention_roots(authorized_roots if authorized_roots is not None else {})
    if set(allowed)&set(previous): raise IntegrityError("invalid_retention_roots")
    started=time.monotonic()
    def remaining():
        budget=timeout-(time.monotonic()-started)
        if budget<=0: raise IntegrityError("scan_timeout")
        return budget
    # Do not let a symlinked object store or pack directory reach data
    # outside this pinned repository. All content checks run unprivileged.
    for path in (Path("objects"),Path("objects/info"),Path("objects/pack")):
        if path.is_symlink() or not path.is_dir():
            raise IntegrityError("external_or_incomplete_object_store")
    def direct_refs():
        if git(".","for-each-ref","--format=%(symref)",timeout=remaining(),capture=True,pinned=True).strip():
            raise IntegrityError("symbolic_ref")
        return refs(".",min(60,remaining()),pinned=True)
    current=direct_refs()
    mutable={"refs/heads/main","refs/heads/gtm-vault","refs/heads/gtm-mail"}
    added=set(current)-set(previous)
    if (not set(previous)<=set(current) or not added<=set(allowed)
            or any(current[k]!=previous[k] for k in set(previous)-mutable)
            or any(current[k]!=allowed[k] for k in added)):
        raise IntegrityError("protected_ref_changed")
    for name in added:
        oid=current[name]
        if git(".","cat-file","-t",oid,timeout=remaining(),capture=True,pinned=True).strip()!="commit":
            raise IntegrityError("retention_root_not_commit")
        git(".","merge-base","--is-ancestor",oid,current["refs/heads/main"],timeout=remaining(),pinned=True)
    for name in mutable & set(previous):
        if current[name]!=previous[name]:
            git(".","merge-base","--is-ancestor",previous[name],current[name],timeout=remaining(),pinned=True)
    vault="refs/heads/gtm-vault"
    if vault in previous and current[vault]!=previous[vault]:
        # First vault creation only. A later key rotation/change requires
        # its own reviewed account operation, never ordinary append.
        old,new=previous[vault],current[vault]
        if (git(".","ls-tree","-r",old,timeout=remaining(),capture=True,pinned=True)
                or git(".","rev-list","--parents","-n","1",new,timeout=remaining(),capture=True,pinned=True).split()!=[new,old]):
            raise IntegrityError("vault_not_initial_creation")
        item=git(".","ls-tree","-r",new,timeout=remaining(),capture=True,pinned=True).rstrip("\n")
        meta,sep,path=item.partition("\t")
        fields=meta.split()
        if not sep or path!="vault.enc" or len(fields)!=3 or fields[:2]!=["100644","blob"] or not OID.fullmatch(fields[2]):
            raise IntegrityError("vault_not_initial_creation")
        obj=fields[2]
        if git(".","cat-file","-s",obj,timeout=remaining(),capture=True,pinned=True).strip()!="141":
            raise IntegrityError("vault_not_initial_creation")
        body=git(".","cat-file","blob",obj,timeout=remaining(),capture=True,pinned=True,raw=True)
        if len(body)!=141 or not body.startswith(b"GTMV\x01"):
            raise IntegrityError("vault_not_initial_creation")
    scan(".",current,remaining(),pinned=True)
    if direct_refs()!=current:
        raise IntegrityError("refs_changed_during_scan")
    return current


def load_manifest(path):
    # The caller must authenticate the manifest via the independent coordinator.
    # This primitive validates exact refs, not signatures or fencing authority.
    raw = json.loads(Path(path).read_text())
    if not isinstance(raw, dict) or "refs/heads/main" not in raw:
        raise IntegrityError("manifest_missing_main")
    for name, oid in raw.items():
        if (not isinstance(name, str) or not name.startswith("refs/") or
                name.startswith("refs/replace/") or not isinstance(oid, str) or
                not OID.fullmatch(oid)):
            raise IntegrityError("invalid_manifest")
        git(None, "check-ref-format", name, timeout=10)
    if len({len(oid) for oid in raw.values()}) != 1:
        raise IntegrityError("mixed_object_format")
    return raw


def stage_rebuild(source, destination, expected, timeout=DAY):
    """Fetch exact trusted refs into a NEW bare repo; never alter live repos.

    Unreachable objects/reflog-only history cannot be recovered by this
    protocol. All retained objects must be rooted by protected refs before
    a future coordinator may authorize cutover.
    """
    started = time.monotonic()
    def remaining():
        budget = timeout - (time.monotonic() - started)
        if budget <= 0:
            raise IntegrityError("rebuild_timeout")
        return budget
    dest = Path(destination).absolute()
    # mkdir with exist_ok=False refuses existing data, including symlinks.
    dest.mkdir(mode=0o700)
    fmt = "sha256" if len(next(iter(expected.values()))) == 64 else "sha1"
    git(None, "init", "--bare", "--object-format=" + fmt, str(dest), timeout=min(60, remaining()))
    # Fetch via upload-pack, even for a local source; no hardlinks/alternates.
    # Exact wildcard preserves branches, tags and protected refs.
    git(dest, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags", "--",
        source, "+refs/*:refs/*", timeout=remaining())
    git(dest, "symbolic-ref", "HEAD", "refs/heads/main", timeout=min(60, remaining()))
    return scan(dest, expected, timeout=remaining())


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        name = tmp.name
        try:
            json.dump(value, tmp, separators=(",", ":"))
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise
    try:
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def emit(role, state, **data):
    event = {"event": "gtmd_git_integrity", "role": role, "state": state,
             "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "updatedUnix": time.time(), **data}
    print(json.dumps(event, separators=(",", ":")), flush=True)
    return event


def cycle(repo, status, role, timeout):
    previous = None
    try:
        previous = json.loads(Path(status).read_text()).get("lastSuccessfulUnix")
        if not isinstance(previous, (int, float)) or not 0 < previous <= time.time():
            previous = None
    except (OSError, ValueError, AttributeError):
        pass
    started = time.time()
    atomic_json(status, emit(role, "scanning", startedUnix=started,
                            lastSuccessfulUnix=previous))
    try:
        result = scan(repo, timeout=timeout)
    except (IntegrityError, OSError, UnicodeError) as exc:
        reason = str(exc) if isinstance(exc, IntegrityError) else type(exc).__name__
        state = "unverified" if reason in ("refs_changed_during_scan",
                 "packs_changed_during_scan", "main_missing", "repository_missing") else "degraded"
        age = None if previous is None else max(0, time.time() - previous)
        severity = "critical" if state == "degraded" or age is None or age >= CRITICAL else (
                   "warning" if age >= DAY else "info")
        event = emit(role, state, reason=reason, severity=severity,
                     lastSuccessfulUnix=previous, ageSeconds=age)
    else:
        # Conservative: oldest bytes may have been read at scan start.
        age = time.time() - started
        severity = "critical" if age >= CRITICAL else "warning" if age >= DAY else "info"
        event = emit(role, "verified", severity=severity,
                     lastSuccessfulUnix=started, ageSeconds=age, **result)
    atomic_json(status, event)
    return event


def status_health(path, now=None, scan_timeout=DAY, interval=300):
    """Independent local watchdog. Does not depend on scanner progress."""
    now = time.time() if now is None else now
    try:
        value = json.loads(Path(path).read_text())
        updated = value["updatedUnix"]
        state = value["state"]
        if (not isinstance(updated, (int, float)) or not 0 < updated <= now
                or state not in ("scanning", "verified", "unverified", "degraded")):
            return "critical", "invalid_status"
        allowed = scan_timeout + 120 if state == "scanning" else interval + 120
        if now - updated > allowed:
            return "critical", "scanner_stalled"
        if state == "degraded":
            return "critical", "corruption_or_scan_failure"
        last = value.get("lastSuccessfulUnix")
        if last is None:
            # An initial scan has no previous verification; still unverified.
            return ("warning", "never_verified") if now - updated < DAY else ("critical", "never_verified")
        if not isinstance(last, (int, float)) or not 0 < last <= now:
            return "critical", "invalid_status"
        age = now - last
        if age >= CRITICAL:
            return "critical", "verification_overdue"
        if age >= DAY:
            return "warning", "verification_overdue"
        return "info", "within_budget"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "critical", "status_missing_or_invalid"


def metrics_text(path):
    """Minimal private metrics, no refs, paths, tenant content or error details."""
    severity, _ = status_health(path)
    last = 0
    try:
        value = json.loads(Path(path).read_text()).get("lastSuccessfulUnix")
        if type(value) in (int, float) and math.isfinite(value) and 0 < value <= time.time():
            last = value
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    lines = ["# TYPE gtmd_git_integrity_health gauge"]
    for level in ("info", "warning", "critical"):
        lines.append(f'gtmd_git_integrity_health{{severity="{level}"}} {int(level == severity)}')
    lines.extend(["# TYPE gtmd_git_integrity_last_success_unixtime gauge",
                  f"gtmd_git_integrity_last_success_unixtime {last:.3f}"])
    return "\n".join(lines) + "\n"


def serve_metrics(path, port):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != "/metrics":
                self.send_error(404)
                return
            payload = metrics_text(path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    # Only reachable from private monitoring peers via tenant NetworkPolicy.
    # No credentials or mutation endpoints; bounded single-connection handler.
    with HTTPServer(("0.0.0.0", port), Handler) as http:
        http.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    p = sub.add_parser("scan")
    p.add_argument("repo")
    p.add_argument("--manifest")
    p.add_argument("--timeout", type=int, default=DAY)
    p = sub.add_parser("scan-live-append")
    p.add_argument("--timeout",type=int,default=25)
    p = sub.add_parser("install-live-retention-root")
    p.add_argument("--timeout",type=int,default=25)
    p = sub.add_parser("watch")
    p.add_argument("repo")
    p.add_argument("status")
    p.add_argument("--role", choices=("sync", "history"), required=True)
    p.add_argument("--interval", type=int, default=300)
    p.add_argument("--timeout", type=int, default=DAY)
    p = sub.add_parser("watchdog")
    p.add_argument("status")
    p.add_argument("--role", choices=("sync", "history"), required=True)
    p = sub.add_parser("metrics")
    p.add_argument("status")
    p.add_argument("--port", type=int, default=8390)
    p = sub.add_parser("stage-rebuild")
    p.add_argument("source")
    p.add_argument("destination")
    p.add_argument("manifest")
    p.add_argument("--timeout", type=int, default=DAY)
    args = parser.parse_args()
    if getattr(args, "timeout", DAY) <= 0 or getattr(args, "interval", 1) <= 0:
        parser.error("timeouts and intervals must be positive")
    try:
        if args.action == "watch":
            # Lower CPU priority, no root required.
            os.nice(10)
            while True:
                cycle(args.repo, args.status, args.role, args.timeout)
                time.sleep(args.interval)
        elif args.action == "metrics":
            serve_metrics(args.status, args.port)
        elif args.action == "watchdog":
            # Separate process from the scanner; reports stalled/missing state.
            # Cluster-level monitoring must still detect a missing entire pod.
            time.sleep(120)
            while True:
                severity, reason = status_health(args.status)
                emit(args.role, "watchdog", severity=severity, reason=reason)
                time.sleep(60)
        elif args.action in ("scan-live-append","install-live-retention-root"):
            import sys
            raw=sys.stdin.buffer.read(4*1024*1024+1)
            if len(raw)>4*1024*1024: raise IntegrityError("invalid_manifest")
            value=json.loads(raw)
            if args.action=="install-live-retention-root":
                if not isinstance(value,dict) or set(value)!={"ref","oid"}:
                    raise IntegrityError("invalid_retention_roots")
                result=install_live_retention_root(value["ref"],value["oid"],args.timeout)
            elif isinstance(value,dict) and set(value)=={"previous","retentionRoots"}:
                result=scan_live_append(value["previous"],args.timeout,value["retentionRoots"])
            else:
                result=scan_live_append(value,args.timeout)
            print(json.dumps(result))
        elif args.action == "scan":
            expected = load_manifest(args.manifest) if args.manifest else None
            print(json.dumps(scan(args.repo, expected, args.timeout)))
        else:
            print(json.dumps(stage_rebuild(args.source, args.destination,
                                           load_manifest(args.manifest), args.timeout)))
    except (IntegrityError, OSError, ValueError) as exc:
        print(json.dumps({"event": "gtmd_git_integrity", "state": "failed",
                          "reason": str(exc) if isinstance(exc, IntegrityError) else type(exc).__name__}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
