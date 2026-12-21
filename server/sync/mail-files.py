#!/usr/bin/env python3
"""Private, ciphertext-only ingress to the existing tenant Git repository."""
import base64, hmac, http.server, json, os, pathlib, re, subprocess, tempfile, sys, stat

import importlib.util
spec = importlib.util.spec_from_file_location("storage_budget", pathlib.Path(__file__).with_name("storage_budget.py"))
budget = importlib.util.module_from_spec(spec)
spec.loader.exec_module(budget)

ROOT = pathlib.Path(os.environ.get("GTM_MAIL_DATA_ROOT", "/data"))
# Initial accounts keep the data-root mountpoint protected. The same
# existing data filesystem contains a host-prepared worker-only directory
# for status, local caches and temporary Git indexes. Legacy unchanged.
RUNTIME = pathlib.Path(os.environ.get("GTM_RUNTIME_DATA_ROOT", str(ROOT)))
if RUNTIME != ROOT:
    if RUNTIME != ROOT / ".gtmd-runtime":
        raise ValueError("Invalid runtime data directory")
    st=RUNTIME.lstat()
    if (not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o700
            or st.st_dev!=ROOT.stat().st_dev or st.st_uid!=os.geteuid()
            or st.st_gid!=os.getegid()):
        raise ValueError("Invalid runtime data directory")
GIT = ROOT / "git"
WORK = ROOT / "files"
REF = "refs/heads/gtm-mail"
VAULT_REF = "refs/heads/gtm-vault"
VAULT_SIZE = 141
LIMIT = 120 * 1024 * 1024
# Independent development transport limits, not billable main history.
MAX_PENDING = 200
MAX_QUEUE_BYTES = 512 * 1024 * 1024
TOKEN = os.environ["GTM_SYNCTHING_API_KEY"]
QUOTA = RUNTIME / "storage-quota-bytes"

def quota():
    return int(QUOTA.read_text() if QUOTA.exists() else os.environ.get("GTM_STORAGE_QUOTA_BYTES", "0"))

class QuotaExceeded(Exception):
    pass

class RateExceeded(Exception):
    pass

class VaultConflict(Exception):
    pass

class VaultMissing(Exception):
    pass

def git(*args, data=None, index=None, check=True):
    env = dict(os.environ, GIT_DIR=str(GIT), GIT_WORK_TREE=str(WORK),
               GIT_ASKPASS="/usr/local/bin/askpass.sh", GIT_TERMINAL_PROMPT="0")
    if pathlib.Path("/tls/tls.crt").exists():
        env["GIT_SSL_CAINFO"] = "/tls/tls.crt"
    if index: env["GIT_INDEX_FILE"] = index
    return subprocess.run(["git", *args], input=data, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=check, timeout=90)

UNPINNED = object()

def commit_file(ref, path, body, message, *, create_only=False, expected_parent=UNPINNED):
    with tempfile.TemporaryDirectory(dir=RUNTIME) as tmp:
        index = str(pathlib.Path(tmp) / "index")
        parent_id = local_ref(ref)
        if expected_parent is not UNPINNED and parent_id != expected_parent:
            raise VaultConflict()
        if parent_id is not None:
            if create_only: raise VaultConflict()
            git("read-tree", parent_id, index=index)
        else:
            parent_id = None
            git("read-tree", "--empty", index=index)
        oid = git("hash-object", "-w", "--stdin", data=body).stdout.decode().strip()
        git("update-index", "--add", "--cacheinfo", "100644," + oid + "," + path, index=index)
        tree = git("write-tree", index=index).stdout.decode().strip()
        args = ["commit-tree", tree, "-m", message]
        if parent_id: args += ["-p", parent_id]
        commit = git(*args).stdout.decode().strip()
        git("update-ref", ref, commit, parent_id or "0" * len(commit))

def replicate_ref(ref):
    """Normal Git push only; confirm exactly the same head in both repositories."""
    local, remote = local_ref(ref), remote_ref(ref)
    if local is None:
        if remote is not None:
            raise ValueError("mail_remote_only_ref")
        return None
    if remote != local:
        # Never overwrite divergent/remote-only data, even if a caller retries.
        if remote is not None and git("merge-base", "--is-ancestor", remote, local,
                                      check=False).returncode != 0:
            raise ValueError("mail_replica_divergence")
        git("push", "origin", local + ":" + ref)
    if local_ref(ref) != local or remote_ref(ref) != local:
        raise ValueError("mail_dual_ref_not_confirmed")
    return local


def ensure_mail_base():
    # Main exists independently of mail and is written by commit-loop.
    # Bootstrap the remote default branch only if it is missing. Do not
    # require continuously equal main heads while normal sync is running.
    if remote_ref("refs/heads/main") is None:
        main = local_ref("refs/heads/main")
        if main is None:
            raise ValueError("mail_missing_main")
        git("push", "origin", main + ":refs/heads/main")
        if remote_ref("refs/heads/main") is None:
            raise ValueError("mail_missing_remote_main")


def queue_usage(head):
    if head is None:
        return 0, 0
    count, size = 0, 0
    # Bound traversal by the existing queue count limit. Only our immutable
    # ciphertext envelope files belong in this prefix, never user notes.
    rows = git("ls-tree", "-r", "-l", "-z", head, "--", ".gtmd/inbox/").stdout
    for row in rows.split(b"\x00"):
        if not row:
            continue
        meta, sep, path = row.partition(b"\t")
        mode, kind, oid, length = meta.split()
        if (not sep or mode != b"100644" or kind != b"blob" or
                not re.fullmatch(rb"\.gtmd/inbox/[a-f0-9]{64}\.json", path) or
                not length.isdigit()):
            raise ValueError("mail_invalid_queue_tree")
        count += 1
        size += int(length)
        if count > MAX_PENDING or size > MAX_QUEUE_BYTES:
            raise QuotaExceeded()
    return count, size


def admit_mail(head, incoming):
    if head is not None:
        recent = git("rev-list", "--since-as-filter=24 hours ago", "--max-count=100",
                     head, "--", ".gtmd/inbox/").stdout.splitlines()
        if len(recent) >= 100:
            raise RateExceeded()
    count, size = queue_usage(head)
    if count >= MAX_PENDING or size + incoming > MAX_QUEUE_BYTES:
        raise QuotaExceeded()
    # Queue bytes are not part of the subscriber's logical main budget.
    # Physical reserve remains mandatory, even if the user's plan has space.
    fs = os.statvfs(GIT)
    free, capacity = fs.f_bavail * fs.f_frsize, fs.f_blocks * fs.f_frsize
    reserve = max(64 * 1024 * 1024, min(capacity // 10, MAX_QUEUE_BYTES // 10))
    if free - incoming * 2 - 1024 * 1024 <= reserve:
        raise QuotaExceeded()


def store_file(path, body, immutable=True):
    # Finish any prior unacknowledged Git write before accepting another.
    # A missing/unavailable remote must never be treated as an empty repo.
    ensure_mail_base()
    head = replicate_ref(REF)
    old = git("show", head + ":" + path, check=False) if head else None
    if old is not None and old.returncode == 0 and immutable:
        # Retry exact already committed ciphertext, not regenerated encryption.
        return old.stdout
    if immutable:
        admit_mail(head, len(body))
    commit_file(REF, path, body, "Encrypted inbound mail")
    replicate_ref(REF)
    return body

def store(digest, body):
    return store_file(".gtmd/inbox/" + digest + ".json", body)

def valid_vault(body):
    if len(body) != VAULT_SIZE or body[:5] != b"GTMV\x01":
        raise ValueError("Invalid encrypted vault format")
    return body


def vault_response(body, replicated):
    return json.dumps({"ciphertext": base64.b64encode(valid_vault(body)).decode("ascii"),
                       "replicated": replicated}).encode()


def local_ref(ref):
    result = git("rev-parse", "--verify", "--quiet", ref, check=False)
    if result.returncode == 1: return None
    result.check_returncode()
    oid = result.stdout.decode().strip()
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", oid):
        raise ValueError("Invalid local ref")
    return oid


def remote_ref(ref):
    raw = git("ls-remote", "--refs", "origin", ref).stdout.decode().splitlines()
    if not raw: return None
    if len(raw) != 1: raise ValueError("Unexpected remote refs")
    oid, name = raw[0].split("\t")
    if name != ref or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", oid):
        raise ValueError("Invalid remote ref")
    return oid


def original_empty_main():
    # The existing Git-only enrollment creates all required branches
    # (including gtm-vault) at the same original empty root commit.
    # An empty *later* commit is never permission to mint another key.
    main = local_ref("refs/heads/main")
    if (main is None or main != remote_ref("refs/heads/main")
            or git("rev-list", "--count", main).stdout.strip() != b"1"
            or git("ls-tree", "-r", "--name-only", main).stdout.strip()):
        return None
    return main


def empty_vault_ref(local, remote):
    return (local is not None and local==remote
            and not git("ls-tree","-r","--name-only",local).stdout.strip()
            and local==original_empty_main())


def vault_state():
    local, remote = local_ref(VAULT_REF), remote_ref(VAULT_REF)
    if remote is not None and remote != local:
        # Only a single valid, unacknowledged first vault commit on top
        # of the exact common empty genesis can be retried. Never accept
        # remote-only, different content, a later parent, or divergence.
        if (local is None or remote!=original_empty_main()
                or git("rev-list","--parents","-n","1",local).stdout.split()
                   !=[local.encode(),remote.encode()]
                or git("ls-tree","-r","--name-only",local).stdout!=b"vault.enc\n"
                or not git("ls-tree","-r",local,"--","vault.enc").stdout.startswith(b"100644 blob ")):
            raise ValueError("Vault replicas differ")
        valid_vault(git("show",local+":vault.enc").stdout)
    return local, remote


def read_vault():
    local, remote = vault_state()
    if local is None or empty_vault_ref(local,remote): raise VaultMissing()
    body = git("show", local + ":vault.enc").stdout
    return vault_response(body, local == remote)


def store_vault(payload):
    parsed = json.loads(payload)
    if not isinstance(parsed, dict) or set(parsed) != {"ciphertext"}:
        raise ValueError("Invalid encrypted vault request")
    body = valid_vault(base64.b64decode(parsed["ciphertext"], validate=True))
    local, remote = vault_state()
    if local is None or empty_vault_ref(local,remote):
        # Both the legacy missing branch and the signed account's
        # precreated branch must be genuinely empty, with the original
        # dual main. Pin the exact parent through the write CAS.
        main=original_empty_main()
        if main is None or (local is not None and local!=main):
            raise VaultConflict()
        commit_file(VAULT_REF,"vault.enc",body,"Create encrypted recovery vault",
                    create_only=local is None,expected_parent=local)
        local = local_ref(VAULT_REF)
    elif not hmac.compare_digest(git("show", local + ":vault.enc").stdout, body):
        raise VaultConflict()
    # Normal fast-forward/create only; never force push. Retry exact bytes
    # after lost reply or failed replication. No acknowledgment before B.
    if remote != local:
        git("push", "origin", VAULT_REF + ":" + VAULT_REF)
    if vault_state() != (local, local):
        raise ValueError("Vault replication not confirmed")
    return vault_response(body, True)


def settings(body):
    import hashlib
    parsed = json.loads(body)
    if not all(k in parsed for k in ("accountId", "localPart", "publicKeys", "enabled")):
        raise ValueError("Invalid mailbox configuration")
    recipients = os.environ.get("GTM_RECOVERY_AGE_RECIPIENT", "").split(",")
    if len(set(recipients)) < 2 or not all(r.startswith("age1") for r in recipients):
        raise ValueError("Independent age recovery recipients required")
    fingerprint = hashlib.sha256(body + b'\x00' + ','.join(sorted(recipients)).encode()).hexdigest()
    marker = RUNTIME / "mail-settings.sha256"
    head = local_ref(REF)
    existing = git("rev-parse", "--verify", head + ":.gtmd/settings.json.age",
                   check=False) if head else None
    if existing is not None and existing.returncode == 0:
        blob = existing.stdout.decode().strip()
        # The local marker is only a cache: it must identify the actual blob
        # on the branch, and ACK still requires exact dual replication.
        if marker.exists() and marker.read_text() == fingerprint + ":" + blob:
            ensure_mail_base()
            replicate_ref(REF)
            return
    args = ["age"]
    for r in recipients: args.extend(["-r", r])
    encrypted = subprocess.run(args, input=body, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, check=True, timeout=30).stdout
    store_file(".gtmd/settings.json.age", encrypted, immutable=False)
    blob = git("rev-parse", "--verify", REF + ":.gtmd/settings.json.age").stdout.decode().strip()
    marker.write_text(fingerprint + ":" + blob)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def send_body(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if not hmac.compare_digest(self.headers.get("X-API-Key", ""), TOKEN):
            self.send_error(403); return
        if self.path == "/vault":
            try: self.send_body(read_vault())
            except VaultMissing: self.send_error(404)
            except (ValueError, OSError, subprocess.SubprocessError): self.send_error(503)
            return
        if self.path != "/usage":
            self.send_error(404); return
        try:
            limit = quota()
            if limit <= 0: raise ValueError("Missing quota")
            self.send_body(json.dumps(budget.usage(ROOT, limit)).encode())
        except (ValueError, OSError):
            self.send_error(503)

    def do_POST(self):
        self.connection.settimeout(120)
        if not hmac.compare_digest(self.headers.get("X-API-Key", ""), TOKEN):
            self.send_error(403)
            return
        match = re.fullmatch(r"/mail/([0-9A-Fa-f]{64})", self.path)
        if not match and self.path not in ("/settings", "/quota", "/vault"):
            self.send_error(404); return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= (1024 if self.path == "/vault" else 32 * 1024 if self.path in ("/settings", "/quota") else LIMIT):
                self.send_error(413); return
            body = self.rfile.read(n)
            if len(body) != n: raise ValueError("short input")
            if self.path == "/quota":
                limit = json.loads(body)["quotaBytes"]
                if type(limit) is not int or not 0 < limit <= 10 * 1024**4:
                    raise ValueError("Invalid quota")
                with tempfile.NamedTemporaryFile(dir=RUNTIME, mode="w", delete=False) as tmp:
                    tmp.write(str(limit))
                    tmp_path = tmp.name
                os.replace(tmp_path, QUOTA)
                self.send_body(b'{"saved":true}')
                return
            if self.path == "/vault":
                self.send_body(store_vault(body))
                return
            if self.path == "/settings":
                if n > 32 * 1024: raise ValueError("Settings too large")
                settings(body)
                self.send_body(b'{"saved":true}')
                return
            envelope = json.loads(body)
            # This is a private authenticated endpoint. Only envelope fields,
            # not arbitrary plaintext MIME or paths, are accepted.
            if not all(k in envelope for k in ("id","wrappedKey","nonce","tag","ciphertext","receivedUtc")):
                raise ValueError("not an envelope")
            result = store(match.group(1).lower(), body)
        except VaultConflict:
            self.send_error(409); return
        except QuotaExceeded:
            print("mail admission blocked: queue_or_disk_reserve", file=sys.stderr, flush=True)
            self.send_error(507); return
        except RateExceeded:
            print("mail admission blocked: daily_rate", file=sys.stderr, flush=True)
            self.send_error(429); return
        except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            # Log only the operation and exit status, never SMTP content,
            # tenant paths, addresses, keys or subprocess arguments.
            print('mail Git write failed:', type(exc).__name__,
                  getattr(exc, 'returncode', ''), file=sys.stderr, flush=True)
            self.send_error(503); return
        self.send_body(result)

if __name__ == "__main__":
    http.server.HTTPServer(("0.0.0.0", 8385), Handler).serve_forever()
