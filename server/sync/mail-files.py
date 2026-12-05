#!/usr/bin/env python3
"""Private, ciphertext-only ingress to the existing tenant Git repository."""
import base64, hmac, http.server, json, os, pathlib, re, subprocess, tempfile, sys

import importlib.util
spec = importlib.util.spec_from_file_location("storage_budget", pathlib.Path(__file__).with_name("storage_budget.py"))
budget = importlib.util.module_from_spec(spec)
spec.loader.exec_module(budget)

ROOT = pathlib.Path(os.environ.get("GTM_MAIL_DATA_ROOT", "/data"))
GIT = ROOT / "git"
WORK = ROOT / "files"
REF = "refs/heads/gtm-mail"
VAULT_REF = "refs/heads/gtm-vault"
VAULT_SIZE = 141
LIMIT = 120 * 1024 * 1024
TOKEN = os.environ["GTM_SYNCTHING_API_KEY"]
QUOTA = ROOT / "storage-quota-bytes"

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

def commit_file(ref, path, body, message, *, create_only=False):
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        index = str(pathlib.Path(tmp) / "index")
        parent = git("rev-parse", "--verify", ref, check=False)
        if parent.returncode == 0:
            if create_only: raise VaultConflict()
            parent_id = parent.stdout.decode().strip()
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
        git("update-ref", ref, commit, parent_id or "0" * 40)

def store_file(path, body, immutable=True):
    old = git("show", REF + ":" + path, check=False)
    if old.returncode == 0 and immutable:
        # An SMTP retry after a failed push or lost HTTP response must reuse
        # the already-committed ciphertext and its original message ID.
        body = old.stdout
    else:
        if immutable:
            # The single HTTP writer serializes admissions. Git commit history
            # is the durable rate ledger, independent of Control Plane SQLite.
            if git("rev-parse", "--verify", REF, check=False).returncode == 0:
                recent = git("rev-list", "--since-as-filter=24 hours ago", "--max-count=100",
                    REF, "--", ".gtmd/inbox/").stdout.splitlines()
                if len(recent) >= 100: raise RateExceeded()
            if quota() > 0 and budget.usage(ROOT, quota(), len(body))["blocked"]:
                raise QuotaExceeded()
        commit_file(REF, path, body, "Encrypted inbound mail")
    # Push the default branch first for a brand-new empty Gitea repository.
    # A's main must exist even if no device has synced any notes yet.
    git("push", "origin", "refs/heads/main:refs/heads/main")
    # No checkout and no writes to Syncthing. Only Git objects and the
    # separate ref are changed. SMTP is confirmed after the second replica.
    git("push", "origin", REF + ":" + REF)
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


def vault_state():
    local, remote = local_ref(VAULT_REF), remote_ref(VAULT_REF)
    # Remote-only or divergent state is never repaired by an implicit overwrite.
    if remote is not None and remote != local:
        raise ValueError("Vault replicas differ")
    return local, remote


def read_vault():
    local, remote = vault_state()
    if local is None: raise VaultMissing()
    body = git("show", local + ":vault.enc").stdout
    return vault_response(body, local == remote)


def store_vault(payload):
    parsed = json.loads(payload)
    if not isinstance(parsed, dict) or set(parsed) != {"ciphertext"}:
        raise ValueError("Invalid encrypted vault request")
    body = valid_vault(base64.b64decode(parsed["ciphertext"], validate=True))
    local, remote = vault_state()
    if local is None:
        # Only bootstrap a genuinely empty development tenant. A legacy account
        # with historical files (even if now deleted) must not get a new key.
        main = local_ref("refs/heads/main")
        if (main is None or main != remote_ref("refs/heads/main")
                or git("rev-list", "--count", main).stdout.strip() != b"1"
                or git("ls-tree", "-r", "--name-only", main).stdout.strip()):
            raise VaultConflict()
        commit_file(VAULT_REF, "vault.enc", body, "Create encrypted recovery vault", create_only=True)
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
    marker = ROOT / "mail-settings.sha256"
    if marker.exists() and marker.read_text() == fingerprint:
        git("push", "origin", REF + ":" + REF)
        return
    args = ["age"]
    for r in recipients: args.extend(["-r", r])
    encrypted = subprocess.run(args, input=body, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, check=True, timeout=30).stdout
    store_file(".gtmd/settings.json.age", encrypted, immutable=False)
    marker.write_text(fingerprint)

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
                with tempfile.NamedTemporaryFile(dir=ROOT, mode="w", delete=False) as tmp:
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
            self.send_error(507); return
        except RateExceeded:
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
