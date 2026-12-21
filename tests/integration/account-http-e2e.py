#!/usr/bin/env python3
"""Public HTTP -> native two-role account bootstrap/update, on disposable CI.

Two separate loop-backed VGs, mount namespaces, SSH daemons, role keys and
kind worker CRI sockets; one runner/kernel, synthetic disk health, loopback
etcd transport. No mock account store, SSH command, Git or SMTP transport.
Never run against a non-disposable cluster or physical disk.
"""
import argparse
import base64
from contextlib import ExitStack
from email import policy
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import tarfile
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/"server/integrity"), str(ROOT/"server/storage-controller")]
from account_enrollment import authorities
from account_workload import GATE, candidate, admit
from kube_client import Kube, ApiError
from witness_client import Client
from account_ssh_install import install
from account_host import REPOSITORY, native_history_candidate, native_sync_candidate
from git_integrity import refs, scan
from history_startup import verify_database
from history_metadata_rebuild import verify_runtime_hooks
from recovery_crypto import RecoveryError, digest, verify
from recovery_witness import Witness, account_watermark
from witness_api import make_server, tls_context
from witness_etcd import EtcdStore
from witness_watermark import WatermarkedStore
from startup_mounts import mount_entries, unescape

EMAIL = "account-e2e@example.invalid"
IMAGE = "gtm/controlplane:account-e2e"
CLASS = "gtmd-ci-http-account"
ROLES = ("sync", "history")
POOL_ROOT = Path("/run/gtmd-account-e2e")


def propagation_entries():
    result = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split(" - ", 1)[0].split()
        flags = tuple(f for f in fields[6:] if f.startswith(("shared:", "master:")))
        if flags:
            result.append((unescape(fields[4]), flags))
    return result


def role_pool_peer(role, entries):
    own = str(POOL_ROOT/role)
    rows = [flags for path, flags in entries if path == own]
    if len(rows) != 1:
        raise RuntimeError("role_pool_propagation_missing_or_stacked")
    flags = rows[0]
    groups = [f for f in flags if f.startswith("shared:")]
    if len(groups) != 1 or any(f.startswith("master:") for f in flags):
        raise RuntimeError("role_pool_not_independent_shared")
    group = groups[0]
    if any(path != own and group in other for path, other in entries):
        raise RuntimeError("role_pool_peer_group_collision")
    return group


def role_host_namespace(role, lock, machine, config, parent_namespace):
    # Disposable runner: share only this role's pool, never its identity or lock.
    # A self-bind of a shared source can initially inherit its peer group.
    # The runner creates independent groups before kind attaches its slaves.
    assert os.geteuid() == 0 and role in ROLES
    own = POOL_ROOT/role
    print(f"HTTP E2E: {role} checking mount propagation", flush=True)
    try:
        if os.readlink("/proc/self/ns/mnt") == parent_namespace:
            raise RuntimeError("role_mount_namespace_not_isolated")
        entries = propagation_entries()
        group = role_pool_peer(role, entries)
        # Privatize ancestors non-recursively; recursively privatize every
        # other top-level branch. Never recursively privatize an ancestor
        # of the role pool: that would silently detach it from kind.
        private_subtrees = []
        paths = sorted({Path(p) for p, _ in entries}, key=lambda p: (len(p.parts), str(p)))
        for path in paths:
            if path == own:
                continue
            if own in path.parents:
                raise RuntimeError("role_pool_unexpected_propagated_child")
            if any(path == p or p in path.parents for p in private_subtrees):
                continue
            recursive = path not in own.parents
            try:
                run("mount", "--make-rprivate" if recursive else "--make-private", path)
            except RuntimeError as exc:
                # The command wrapper includes only operation and exit code.
                raise RuntimeError("role_mount_privatization_failed: " + str(exc)) from None
            if recursive:
                private_subtrees.append(path)
        # A restarted role clones the runner AFTER the other role mounted
        # its LVs. Privatizing the inherited peer root alone preserves those
        # mounts in this namespace forever, prevents the later propagated
        # unmount from reaching them, and keeps the foreign LV open.
        # Remove only the already-private foreign fixture subtree. Never
        # use lazy/forced unmount or alter the original shared peer group.
        foreign=POOL_ROOT/next(r for r in ROLES if r!=role)
        if any(Path(p)==foreign or foreign in Path(p).parents for p,_ in propagation_entries()):
            raise RuntimeError("foreign_role_pool_not_private")
        def foreign_mounts():
            return [Path(m["path"]) for m in mount_entries(Path("/proc/self/mountinfo").read_text())
                    if Path(m["path"])==foreign or foreign in Path(m["path"]).parents]
        inherited=foreign_mounts()
        # Each actual fixture slot is <role>/pool-<temp-id>/ci-http-<claim>-<suffix>.
        # The pool directory itself is not a mount. Only these native ext4
        # slot mounts and the private peer root can be inherited.
        foreign_role=foreign.name
        def slot_path(p):
            if p==foreign:
                return True
            parts=p.relative_to(foreign).parts
            return (len(parts)==2 and re.fullmatch(r"pool-[a-z0-9_]+",parts[0])
                    and re.fullmatch(r"ci-http-"+foreign_role+r"-(data|live)-[a-f0-9]{8}",parts[1])
                    and (foreign_role=="sync" or "-data-" in parts[1]))
        if len(inherited)!=len(set(inherited)) or not all(slot_path(p) for p in inherited):
            raise RuntimeError("foreign_role_unexpected_mount_layout")
        for path in sorted(inherited,key=lambda p:len(p.parts),reverse=True):
            run("umount",path)
        if foreign_mounts():
            raise RuntimeError("foreign_role_mount_retained")
        remaining = propagation_entries()
        if remaining != [(str(own), (group,))]:
            raise RuntimeError("role_mount_unexpected_propagation_after_isolation")
    except RuntimeError as exc:
        # Only the fixed reason codes/command exit status above; no raw paths,
        # configuration, mountinfo, or sshd stderr (which may contain secrets).
        print(f"HTTP E2E: {role} {exc}", flush=True)
        raise
    print(f"HTTP E2E: {role} isolated shared pool; binding private identity and lock", flush=True)
    run("mount","--bind",lock,"/run/lock/gtmd-lvm-fence.lock")
    run("mount","--bind",machine,"/etc/machine-id")
    # OpenSSH uses argv[0] for re-exec and requires an absolute path.
    print(f"HTTP E2E: {role} role mount isolation ready; starting sshd",flush=True)
    sshd = "/usr/sbin/sshd"
    os.execv(sshd,[sshd,"-D","-e","-f",config])


def run(*args, data=None, check=True, timeout=120):
    p = subprocess.run([str(x) for x in args], input=data, capture_output=True, timeout=timeout)
    if check and p.returncode:
        # Never include arbitrary stdout/stderr (credentials or account data).
        raise RuntimeError(f"{args[0]} {args[1]} failed ({p.returncode})")
    return p.stdout


def k(*args, **kw):
    return run("kubectl", "--context", "kind-gtm", *args, **kw)


def obj(*args):
    return json.loads(k(*args, "-o", "json"))


def apply(value):
    k("apply", "-f", "-", data=json.dumps(value).encode())


def write(path, value):
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    path.chmod(0o600)
    return str(path)


def copy(src, dest):
    shutil.copyfile(src, dest)
    dest.chmod(0o600)
    return str(dest)


def port(host="127.0.0.1"):
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def eventually(fn, seconds=60):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if fn():
                return
        except (OSError, RecoveryError):
            pass
        if time.monotonic() >= deadline:
            raise AssertionError("fixture readiness timeout")
        time.sleep(1)


def listening(host, p):
    with socket.create_connection((host, p), timeout=1):
        return True


def edkey(root, name):
    key, pub = root/(name+".pem"), root/(name+".pub")
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
    key.chmod(0o600)
    run("openssl", "pkey", "-in", key, "-pubout", "-out", pub)
    return str(key), str(pub)


def certificate(root, name, ca, ca_key, usage, *, dns=None):
    key, cert, csr, ext = (root/(name+s) for s in (".key", ".crt", ".csr", ".ext"))
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
        "/CN="+name, "-keyout", key, "-out", csr)
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
                   "extendedKeyUsage="+usage+"\nsubjectAltName=IP:127.0.0.1,IP:127.0.0.2"+(",DNS:"+dns if dns else "")+"\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
        "-set_serial", str(secrets.randbits(120)+1), "-days", "1", "-sha256",
        "-extfile", ext, "-out", cert)
    key.chmod(0o600)
    # Check every disposable certificate using strict X.509 validation before
    # any host/HTTP operation; do not weaken actual pinned-CA mTLS clients.
    purpose = "sslserver" if usage == "serverAuth" else "sslclient"
    for identity in (("127.0.0.1", "127.0.0.2") if usage == "serverAuth" else (None,)):
        run("openssl", "verify", "-x509_strict", "-purpose", purpose, "-CAfile", ca,
            *(("-verify_ip", identity) if identity else ()), cert)
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return str(cert), str(key), fp


class MailSink(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cert, key):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(cert, key)
        self.links = []
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), MailHandler)


class MailHandler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(15)
        reader = conn.makefile("rb")
        tls = False
        authorized = False
        def reply(line):
            conn.sendall(line+b"\r\n")
        try:
            reply(b"220 gtmd-ci ESMTP")
            while True:
                line = reader.readline(8192)
                if not line:
                    return
                command = line.strip().upper()
                if command.startswith(b"EHLO"):
                    conn.sendall(b"250-gtmd-ci\r\n250 AUTH LOGIN\r\n" if tls
                                 else b"250-gtmd-ci\r\n250 STARTTLS\r\n")
                elif command == b"STARTTLS" and not tls:
                    reply(b"220 Ready")
                    reader.close()
                    conn = self.server.tls.wrap_socket(conn, server_side=True)
                    reader = conn.makefile("rb")
                    tls = True
                elif command.startswith(b"AUTH LOGIN") and tls:
                    if len(line.split()) == 2:
                        reply(b"334 VXNlcm5hbWU6")
                        reader.readline(8192)
                    reply(b"334 UGFzc3dvcmQ6")
                    reader.readline(8192)
                    authorized = True
                    reply(b"235 authenticated")
                elif authorized and (command.startswith(b"MAIL FROM:") or command.startswith(b"RCPT TO:")):
                    reply(b"250 OK")
                elif authorized and command == b"DATA":
                    reply(b"354 End with dot")
                    raw = bytearray()
                    while True:
                        part = reader.readline(8192)
                        if part == b".\r\n":
                            break
                        if not part or len(raw)+len(part) > 65536:
                            return
                        raw.extend(part[1:] if part.startswith(b"..") else part)
                    msg = BytesParser(policy=policy.default).parsebytes(raw)
                    body = msg.get_body(preferencelist=("plain",)).get_content()
                    links = re.findall(r"https://[^\s]+/api/auth/verify-email\?[^\s]+", body)
                    if len(set(links)) != 1:
                        return
                    with self.server.lock:
                        self.server.links.append(links[0])
                        lose_ack = len(self.server.links) <= 2
                    if lose_ack:
                        return  # deliberately drop both DATA acknowledgments
                    reply(b"250 stored")
                elif command == b"QUIT":
                    reply(b"221 Bye")
                    return
                else:
                    reply(b"503 invalid command")
        except (OSError, ssl.SSLError):
            pass
        finally:
            reader.close()
            conn.close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def http(p, path, expected, payload=None, token=None):
    req = urllib.request.Request(f"http://127.0.0.1:{p}"+path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Content-Type":"application/json", **({"Authorization":"Bearer "+token} if token else {})})
    try:
        response = HTTP.open(req, timeout=500)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        raw = response.read(65536)
        if response.status != expected:
            raise AssertionError(f"{path.split('?')[0]}: expected {expected}, got {response.status}")
        return json.loads(raw) if raw and response.headers.get_content_type().endswith("json") else None


def native_live_git_preflight():
    """Real root-to-role privilege drop and private mount before long E2E."""
    import account_host
    from unittest.mock import patch
    from account_host import live_git_read,pinned_live_repository,scan_live_repository,pinned_repo_operation
    with tempfile.TemporaryDirectory(prefix="gtmd-live-git-preflight-",dir="/run") as tmp:
        base=Path(tmp)
        root=base/"volume"
        root.mkdir()
        repo=root/"git"
        run("git","init","--bare","--template=","--initial-branch=main",repo)
        tree=run("git","--git-dir",repo,"mktree",data=b"").decode().strip()
        first=run("git","--git-dir",repo,"-c","user.name=CI","-c","user.email=ci@example.invalid",
                 "commit-tree",tree,data=b"synthetic genesis\n").decode().strip()
        head=run("git","--git-dir",repo,"-c","user.name=CI","-c","user.email=ci@example.invalid",
                 "commit-tree",tree,"-p",first,data=b"synthetic role\n").decode().strip()
        previous={"refs/heads/"+r:first for r in ("main","gtm-tenant","gtm-vault","gtm-mail")}
        expected={**previous,"refs/heads/main":head}
        for ref,oid in expected.items():
            run("git","--git-dir",repo,"update-ref",ref,oid)
        run("git","--git-dir",repo,"gc","--prune=now")
        run("git","--git-dir",repo,"config","core.bare","false")
        run("git","--git-dir",repo,"config","core.worktree",base/"absent"/"files")
        for path in (repo,*repo.rglob("*")):
            os.chown(path,1000,1000)
        code=base/"code"
        code.mkdir(mode=0o700)
        shutil.copyfile(ROOT/"server/integrity/git_integrity.py",code/"git_integrity.py")
        (base/"sync").mkdir(mode=0o700)
        shutil.copyfile(ROOT/"server/sync/logical_history.py",base/"sync/logical_history.py")
        # Both ancestors remain root-only. The native scan temporarily
        # obtains an accessible *read-only* path inside a private mount
        # namespace; no role process can traverse this host pool.
        with pinned_live_repository(root,"sync") as fd:
            assert dict(line.split(" ") for line in live_git_read(fd,"for-each-ref","--format=%(refname) %(objectname)").decode().splitlines())==expected
            assert live_git_read(fd,"rev-parse","--verify","refs/heads/main").strip()==head.encode()
            assert b"synthetic role" in live_git_read(fd,"cat-file","-p",head)
            assert not any(m["path"].startswith(("/run/gtmd-live-read-","/run/gtmd-live-retention-")) for m in mount_entries(Path("/proc/self/mountinfo").read_text()))
            with patch.object(account_host,"__file__",str(code/"account_host.py")):
                assert scan_live_repository(fd,previous,15)==expected
                ref="refs/gtmd/protected/retention-"+"a"*32
                root={"ref":ref,"oid":first}
                assert pinned_repo_operation(fd,"install-live-retention-root",root,15)=={**root,"alreadyPresent":False}
                assert pinned_repo_operation(fd,"install-live-retention-root",root,15)=={**root,"alreadyPresent":True}
                assert live_git_read(fd,"rev-parse","--verify",ref).strip()==first.encode()
                assert scan_live_repository(fd,previous,15,{ref:first})=={**expected,ref:first}
                measured=pinned_repo_operation(fd,"measure-live-history",{**expected,ref:first},15)
                assert measured["mainRevision"]==head and measured["protectedRevisions"]==[first]
                assert measured["logicalHistoryBytes"]==0 and measured["blobCount"]==0
            assert not any(m["path"].startswith(("/run/gtmd-live-read-","/run/gtmd-live-retention-")) for m in mount_entries(Path("/proc/self/mountinfo").read_text()))
        assert not (base/"absent").exists()
    print("PASS: real UID/GID 1000 pinned Git reads, complete append-only fsck in a private read-only mount namespace, exact retention create-only CAS and retry",flush=True)


def native_history_preflight(image,root):
    """Fast regression using the exact same Podman entrypoint and empty main."""
    source=root/"source.git"
    stage=root/"stage"
    stage.mkdir(mode=0o700)
    run("git","init","--bare","--template=","--initial-branch=main",source)
    tree=run("git","--git-dir",source,"mktree",data=b"").decode().strip()
    oid=run("git","--git-dir",source,"-c","user.name=CI","-c","user.email=ci@example.invalid",
            "commit-tree",tree,data=b"empty bootstrap\n").decode().strip()
    for branch in ("main","gtm-tenant","gtm-vault","gtm-mail"):
        run("git","--git-dir",source,"update-ref","refs/heads/"+branch,oid)
    manifest=refs(source)
    for path in (source,*source.rglob("*"),stage):
        os.chown(path,1000,1000)
    def identity(path):
        st=path.stat()
        return [st.st_dev,st.st_ino]
    payload={"manifest":manifest,"passwords":{u:"Aa1!"+secrets.token_hex(24)
             for u in ("archive","reader","sync")},
             "sourceIdentity":identity(source),"stageIdentity":identity(stage)}
    native_history_candidate(image,source,stage,payload)
    candidate=stage/"history"
    scan(candidate/REPOSITORY["history"],manifest,120)
    verify_database(candidate)
    assert refs(source)==manifest
    # Exercise the exact refresh invocation before the long account flow.
    # Only the staged tenant ref may fast-forward; main/vault/mail stay put.
    advanced=run("git","--git-dir",source,"-c","user.name=CI","-c","user.email=ci@example.invalid",
                 "commit-tree",tree,"-p",oid,data=b"synthetic checkpoint candidate\n").decode().strip()
    run("git","--git-dir",source,"update-ref","refs/heads/gtm-tenant",advanced,oid)
    for path in (source,*source.rglob("*")):
        os.chown(path,1000,1000)
    updated={**manifest,"refs/heads/gtm-tenant":advanced}
    assert refs(source)==updated
    native_history_candidate(image,source,candidate,{**payload,"manifest":updated,
                             "stageIdentity":identity(candidate)},refresh=True)
    scan(candidate/REPOSITORY["history"],updated,120)
    verify_database(candidate)
    verify_runtime_hooks(candidate/REPOSITORY["history"])
    assert refs(source)==updated


def main(endpoints):
    assert os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"
    assert run("kubectl", "config", "current-context").strip() == b"kind-gtm"
    assert set(run("kind", "get", "nodes", "--name", "gtm").decode().split()) >= {"gtm-worker","gtm-worker2"}
    os.umask(0o077)
    native_live_git_preflight()
    # Fail before allocating disks if the runner's role roots are not
    # distinct shared peer groups. The node device/inode checks below
    # still prove actual propagation of the three native LV mounts.
    groups = {role_pool_peer(role, propagation_entries()) for role in ROLES}
    assert len(groups) == len(ROLES), "role_pool_peer_group_collision"
    history_image_id=run("podman","image","inspect","--format","{{.Id}}","gtm/history:account-e2e").decode().strip()
    history_image_id="sha256:"+history_image_id.removeprefix("sha256:")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}",history_image_id)
    sync_image_id=run("podman","image","inspect","--format","{{.Id}}","gtm/sync:account-e2e").decode().strip()
    sync_image_id="sha256:"+sync_image_id.removeprefix("sha256:")
    assert re.fullmatch(r"sha256:[0-9a-f]{64}",sync_image_id)
    pinned_images={}
    for role,node,image_id in (("sync","gtm-worker",sync_image_id),
                               ("history","gtm-worker2",history_image_id)):
        # Use the same native kind archive loader already used by the
        # storage-controller fixture. Docker archive is single-platform;
        # containerd constructs its own OCI manifest on import. Re-read
        # that manifest by digest and verify the exact prepared image
        # config (which also binds the uncompressed layer identities).
        with tempfile.TemporaryDirectory(prefix="gtmd-kind-image-",dir="/run") as tmp:
            archive=Path(tmp)/"image.tar"
            run("podman","save","--format","docker-archive","-o",archive,
                "gtm/"+role+":account-e2e",timeout=300)
            with tarfile.open(archive) as tar:
                entries=json.load(tar.extractfile("manifest.json"))
                assert len(entries)==1
                raw=tar.extractfile(entries[0]["Config"]).read()
                assert "sha256:"+hashlib.sha256(raw).hexdigest()==image_id
            loaded=subprocess.run(["kind","load","image-archive",str(archive),"--name","gtm","--nodes",node],
                                  stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=300)
            if loaded.returncode:
                # This operation contains only test image references and
                # temporary archive paths, never credentials/account data.
                print(loaded.stdout.decode(errors="replace")[-4000:],flush=True)
                raise RuntimeError("native_kind_image_archive_import_failed")
            images=run("docker","exec",node,"ctr","-n","k8s.io","images","ls").decode().splitlines()[1:]
            matches=[]
            for row in images:
                parts=row.split()
                if len(parts)<3 or not parts[0].endswith("gtm/"+role+":account-e2e"):
                    continue
                name,_,manifest_digest=parts[:3]
                assert re.fullmatch(r"sha256:[a-f0-9]{64}",manifest_digest)
                raw=run("docker","exec",node,"ctr","-n","k8s.io","content","get",manifest_digest)
                assert "sha256:"+hashlib.sha256(raw).hexdigest()==manifest_digest
                assert json.loads(raw)["config"]["digest"]==image_id
                matches.append((name,manifest_digest))
            assert len(matches)==1,"exact imported OCI manifest missing"
            name,manifest_digest=matches[0]
            pinned_images[role]="docker.io/gtm/"+role+"@"+manifest_digest
            if not any(row.split()[0]==pinned_images[role] for row in images if row.split()):
                run("docker","exec",node,"ctr","-n","k8s.io","images","tag",name,pinned_images[role])
            # CRI must resolve the exact digest alias, not a local mutable tag.
            info=json.loads(run("docker","exec",node,"crictl","inspecti",pinned_images[role]))
            assert info["status"]["id"]==image_id
    print("HTTP E2E preflight: same native Gitea preparation and refresh with synthetic refs",flush=True)
    with tempfile.TemporaryDirectory(prefix="gtmd-history-preflight-",dir="/run") as tmp:
        native_history_preflight(history_image_id,Path(tmp))
    print("HTTP E2E preflight: same native Sync preparation on empty directories",flush=True)
    with tempfile.TemporaryDirectory(prefix="gtmd-sync-preflight-",dir="/run") as tmp:
        home,files=Path(tmp)/"home",Path(tmp)/"files"
        for path in (home,files):
            path.mkdir(mode=0o700)
            os.chown(path,1000,1000)
        prepared=native_sync_candidate(sync_image_id,home,files)
        assert prepared["state"]=="account_sync_native_stopped" and not prepared["activationAllowed"]
        verified=native_sync_candidate(sync_image_id,home,files,verify_only=True)
        assert verified=={**prepared,"state":"account_sync_native_verified"}
    suffix = uuid.uuid4().hex[:8]
    with tempfile.TemporaryDirectory(prefix="gtmd-http-ci-", dir="/run") as tmp, ExitStack() as stack:
        root = Path(tmp)
        ca, ca_key = root/"ca.crt", root/"ca.key"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=GTMD disposable CI", "-keyout", ca_key, "-out", ca,
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
        witness_key, witness_pub = edkey(root, "witness-sign")
        config_key, config_pub = edkey(root, "config-sign")
        routing = os.urandom(32)
        routing_path = write(root/"routing", routing)
        certs = {n:certificate(root,n,ca,ca_key,usage) for n,usage in (
            ("witness","serverAuth"), ("coordinator","clientAuth"), ("alias","clientAuth"),
            ("sync-host","clientAuth"), ("history-host","clientAuth"),
            ("source","serverAuth"), ("target","clientAuth"), ("smtp","serverAuth"))}
        storage = {"storageClasses":[CLASS], "nodes":[]}
        clouds = dict(zip(ROLES, ("a","b")))
        # Leave the existing mandatory 64 MiB disk reserve intact while
        # permitting a tiny real encrypted mail write on the data LV.
        requests = {"sync-data":128*1024**2,"sync-live":64*1024**2,"history-data":64*1024**2}
        cfg = {"storageClass":CLASS,"clouds":clouds,"requests":requests,"hosts":{}}
        host_info, authority_cfg, role_mounts = {}, {}, {}
        # The two disposable roles share one kernel/device mapper. Isolate
        # only GTMD's role lock, not native LVM's global lock directory.
        role_lock=Path("/run/lock/gtmd-lvm-fence.lock")
        try:
            fd=os.open(role_lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        except FileExistsError:
            st=role_lock.lstat()
            assert role_lock.is_file() and not role_lock.is_symlink() and st.st_uid==0 and not st.st_mode&0o077
        else:
            os.close(fd)
            stack.callback(role_lock.unlink,missing_ok=True)
        code = root/"code"
        for folder in ("server/integrity","server/storage-controller"):
            dest = code/folder
            dest.mkdir(parents=True)
            for py in (ROOT/folder).glob("*.py"):
                copy(py,dest/py.name)
        meter_dir=code/"server/sync"
        meter_dir.mkdir()
        copy(ROOT/"server/sync/logical_history.py",meter_dir/"logical_history.py")
        k("create","namespace","gtm-storage-reports",check=False)
        apply({"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":CLASS},
               "provisioner":"kubernetes.io/no-provisioner","volumeBindingMode":"Immediate"})
        manifest = run("helm","template","gtm",ROOT/"infrastructure/helm/gtm-controlplane",
            "--show-only","templates/account-allocator.yaml","--set","accountAllocator.enabled=true",
            "--set","accountAllocator.storageClass="+CLASS,
            "--set","accountAllocator.writerAdmission.enabled=true",
            "--set-string","accountAllocator.writerAdmission.syncImage="+pinned_images["sync"],
            "--set-string","accountAllocator.writerAdmission.historyImage="+pinned_images["history"])
        k("apply","-f","-",data=manifest)
        kc = json.loads(k("config","view","--raw","--minify","-o","json"))["clusters"][0]["cluster"]
        kube_ca = base64.b64decode(kc["certificate-authority-data"])
        api_token = k("-n","gtm-system","create","token","gtm-account-allocator","--duration=45m")
        host_token = k("-n","gtm-system","create","token","gtm-account-host-reader","--duration=45m")
        admission_ca=write(root/"admission-ca.crt",kube_ca)
        actors={}
        for actor in ("approver","creator","releaser"):
            token=k("-n","gtm-system","create","token","gtm-account-admission-"+actor,"--duration=45m")
            actors[actor]=Kube(kc["server"],admission_ca,write(root/(actor+".token"),token))
        approver,creator,releaser=(actors[r] for r in ("approver","creator","releaser"))
        # The restricted host wrapper deliberately excludes /usr/local/bin.
        # kind images may install crictl there instead of /usr/bin.
        cri_tool = Path("/usr/bin/crictl")
        if not cri_tool.exists():
            node_tool = run("docker", "exec", "gtm-worker", "sh", "-ec",
                            "command -v crictl").decode().strip()
            if not re.fullmatch(r"/[A-Za-z0-9_./-]+/crictl", node_tool):
                raise RuntimeError("kind_crictl_path_invalid")
            stack.callback(cri_tool.unlink, missing_ok=True)
            run("docker", "cp", "-L", "gtm-worker:"+node_tool, cri_tool)
        run(cri_tool, "--version")
        for i, role in enumerate(ROLES):
            node_name = ("gtm-worker","gtm-worker2")[i]
            node = obj("get","node",node_name)["metadata"]
            host = root/role
            host.mkdir(mode=0o700)
            (host/"keys").mkdir(mode=0o700)
            write(host/"lock",b"")
            pool = Path(stack.enter_context(tempfile.TemporaryDirectory(
                prefix="pool-",dir=POOL_ROOT/role)))
            disk_id = str(i+1)*24
            storage["nodes"].append({"name":node_name,"uid":node["uid"],
                "hostname":node["labels"]["kubernetes.io/hostname"],"cloud":clouds[role],
                "disks":[{"id":disk_id,"mount":str(pool)}]})
            disk_image = host/"disk.img"
            with disk_image.open("wb") as f:
                f.truncate(256*1024**2)
            loop = run("losetup","--find","--show",disk_image).decode().strip()
            assert re.fullmatch(r"/dev/loop\d+",loop)
            stack.callback(run,"losetup","-d",loop,check=False)
            run("lvm","pvcreate","--yes",loop)
            vg = "gtmd-ci-"+role+"-"+suffix
            run("lvm","vgcreate",vg,loop)
            stack.callback(run,"lvm","vgremove","-ff","--yes",vg,check=False)
            vg_uuid = run("lvm","vgs","--noheadings","-o","vg_uuid",vg).decode().strip()
            slots, mounts = {}, []
            # Different native LVs on the same Sync host, one History LV.
            # Data's larger disposable capacity leaves room for the mandatory reserve.
            for claim in (("sync-data","sync-live") if role=="sync" else ("history-data",)):
                pv_name = "ci-http-"+claim+"-"+suffix
                mount = pool/pv_name
                mount.mkdir(mode=0o700)
                mounts.append(mount)
                apply({"apiVersion":"v1","kind":"PersistentVolume",
                    "metadata":{"name":pv_name,"labels":{"gtmd.io/account-pool":"true"},
                    "annotations":{"gtmd.io/node":node_name,"gtmd.io/node-uid":node["uid"],"gtmd.io/disk-id":disk_id}},
                    "spec":{"storageClassName":CLASS,"capacity":{"storage":str(requests[claim]//1024**2)+"Mi"},"accessModes":["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy":"Retain","local":{"path":str(mount)},
                    "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[
                        {"key":"kubernetes.io/hostname","operator":"In","values":[node["labels"]["kubernetes.io/hostname"]]}]}]}}}})
                k("wait","--for=jsonpath={.status.phase}=Available","pv/"+pv_name,"--timeout=60s")
                pv_uid = obj("get","pv",pv_name)["metadata"]["uid"]
                slots[pv_uid]={"pvName":pv_name,"mount":str(mount),"vgName":vg,"vgUuid":vg_uuid}
            role_mounts[role]=mounts
            mount=mounts[0]
            address = ("127.0.0.1","127.0.0.2")[i]
            # Keep the literal tenant placeholder until registration assigns a UUID.
            url = f"https://{address}:{port(address)}"+"/{tenant}/repo.git"
            authority_key, authority_pub = edkey(host,"authority")
            authority_cfg[role] = {"cloud":clouds[role],"publicKey":authority_pub,"sourceUrlTemplate":url}
            machine = uuid.uuid4().hex
            (host/"machine-id").write_text(machine+"\n")
            write(host/"pool.json",{"role":role,"machineId":machine,"nodeName":node_name,"storageClass":CLASS,
                "clouds":clouds,"requests":requests,"sourceUrlTemplate":url,
                "slots":slots})
            for name in ("ssh-host","ssh-client"):
                run("ssh-keygen","-q","-t","ed25519","-N","","-f",host/name)
            host_info[role] = (host,mount,address,port(address),node_name,node["uid"])
        store = EtcdStore(endpoints,insecure_test=True)
        def quorum_ready():
            # read() returns (None, 0) for an absent key on a healthy quorum.
            store.read("registration-admission")
            return True
        eventually(quorum_ready)
        watermark = root/"watermark"
        watermark.mkdir(mode=0o700)
        auth_path = write(root/"authorities.json",authority_cfg)
        witness = Witness(None,{},witness_key,store=WatermarkedStore(store,watermark),
                          account_authorities=authorities(auth_path,witness_key))
        wc,wk,_ = certs["witness"]
        wserver = make_server(("127.0.0.1",0),tls_context(wc,wk,str(ca)),witness,
            {certs["coordinator"][2]},alias_fingerprints={certs["alias"][2]},
            account_host_fingerprints={certs[r+"-host"][2] for r in ROLES})
        def serve(server):
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
        serve(wserver)
        witness_url = "https://127.0.0.1:"+str(wserver.server_address[1])
        smtp = MailSink(*certs["smtp"][:2])
        serve(smtp)
        api_dir = root/"api"
        api_dir.mkdir(mode=0o700)
        daemons = {}
        def stop_host(p,mounts):
            if p.poll() is None:
                for m in mounts:
                    run("nsenter","--mount=/proc/"+str(p.pid)+"/ns/mnt","umount",m,check=False)
                p.terminate()
                p.wait(timeout=15)

        def start_host(role):
            host,mount,address,ssh_port,_,_ = host_info[role]
            daemon = subprocess.Popen(["unshare","--mount","--propagation","unchanged",
                sys.executable,str(Path(__file__).resolve()),"--role-host-namespace",role,
                str(host/"lock"),str(host/"machine-id"),str(host/"sshd_config"),
                os.readlink("/proc/self/ns/mnt")],
                stderr=subprocess.DEVNULL)
            daemons[role] = daemon
            stack.callback(stop_host,daemon,role_mounts[role])
            def host_ready():
                rc = daemon.poll()
                if rc is not None:
                    raise RuntimeError(f"account_fixture_{role}_sshd_exited_{rc}")
                return listening(address,ssh_port)
            eventually(host_ready)
        def verify_node_mounts():
            devices = set()
            for role in ROLES:
                node = host_info[role][4]
                peer = host_info[next(r for r in ROLES if r != role)][4]
                host_prefix = ["nsenter","--mount=/proc/"+str(daemons[role].pid)+"/ns/mnt"]
                node_prefix = ["docker","exec",node]
                host_entries = mount_entries(run(*host_prefix,"cat","/proc/self/mountinfo").decode())
                node_entries = mount_entries(run(*node_prefix,"cat","/proc/self/mountinfo").decode())
                peer_entries = mount_entries(run("docker","exec",peer,"cat","/proc/self/mountinfo").decode())
                foreign_prefix=["nsenter","--mount=/proc/"+str(daemons[next(r for r in ROLES if r!=role)].pid)+"/ns/mnt"]
                foreign_entries=mount_entries(run(*foreign_prefix,"cat","/proc/self/mountinfo").decode())
                for path in role_mounts[role]:
                    local = [m for m in host_entries if m["path"] == str(path)]
                    visible = [m for m in node_entries if m["path"] == str(path)]
                    assert len(local) == len(visible) == 1, "missing or stacked kind PV mount"
                    for m in (local[0],visible[0]):
                        assert m["root"] == "/" and m["filesystem"] == "ext4"
                        assert "rw" in m["options"] and "rw" in m["super"]
                    dev = local[0]["device"]
                    assert dev == visible[0]["device"] and dev not in devices
                    devices.add(dev)
                    assert not any(m["path"] == str(path) or m["device"]==dev for m in peer_entries+foreign_entries), "foreign role retained native LV"
                    assert run(*host_prefix,"stat","-c","%d:%i",path) == run(*node_prefix,"stat","-c","%d:%i",path)
            assert len(devices) == 3
            print("HTTP E2E: three native PV filesystems visible on their exact kind nodes",flush=True)

        def unmount_role_slot(role,path):
            # A native unmount must propagate to the runner and the intended
            # kind node, and no role namespace may retain a private LV alias.
            prefix=["nsenter","--mount=/proc/"+str(daemons[role].pid)+"/ns/mnt"]
            entries=mount_entries(run(*prefix,"cat","/proc/self/mountinfo").decode())
            matching=[m for m in entries if m["path"]==str(path)]
            assert len(matching)==1 and matching[0]["filesystem"]=="ext4"
            device=matching[0]["device"]
            run(*prefix,"umount",path)
            views=[[], *[["nsenter","--mount=/proc/"+str(daemons[r].pid)+"/ns/mnt"] for r in ROLES],
                   *[["docker","exec",host_info[r][4]] for r in ROLES]]
            for view in views:
                remaining=mount_entries(run(*view,"cat","/proc/self/mountinfo").decode())
                assert not any(m["path"]==str(path) or m["device"]==device for m in remaining), "native LV retained after propagated unmount"
            print("HTTP E2E: "+role+" native unmount propagated without retained role LV",flush=True)

        Path("/run/sshd").mkdir(exist_ok=True,mode=0o755)
        for role,(host,mount,address,ssh_port,node_name,node_uid) in host_info.items():
            write(host/"storage.json",storage)
            write(host/"kube.ca",kube_ca)
            write(host/"kube.token",host_token)
            copy(ca,host/"witness.ca")
            copy(certs[role+"-host"][0],host/"witness.crt")
            copy(certs[role+"-host"][1],host/"witness.key")
            transport = {"witnessPublic":witness_pub,"configPublic":config_pub,
                         "tlsCa":str(ca),"tlsCert":certs["source" if role=="sync" else "target"][0],
                         "tlsKey":certs["source" if role=="sync" else "target"][1]}
            if role=="sync":
                transport.update(configSigning=config_key,routingKey=routing_path,bind=address,
                                 targetFingerprint=certs["target"][2],syncImage=sync_image_id)
            write(host/"bootstrap.json",transport)
            node_pid = run("docker","inspect","-f","{{.State.Pid}}",node_name).decode().strip()
            cri = f"/proc/{int(node_pid)}/root/run/containerd/containerd.sock"
            # Verify the exact real socket before installing the privileged
            # forced command; no fallback to another host's CRI.
            run(cri_tool, "--runtime-endpoint", "unix://"+cri, "pods", "-o", "json")
            install(host,code,host/"ssh-client.pub",kc["server"],witness_url,cri)
            known = "["+address+"]:"+str(ssh_port)+" "+" ".join((host/"ssh-host.pub").read_text().split()[:2])+"\n"
            write(api_dir/(role+".known"),known.encode())
            copy(host/"ssh-client",api_dir/(role+".ssh"))
            cfg["hosts"][node_uid] = {"destination":"root@"+address,"port":ssh_port,
                "identityFile":"/config/"+role+".ssh","knownHostsFile":"/config/"+role+".known"}
            ssh_config = host/"sshd_config"
            ssh_config.write_text("\n".join([f"Port {ssh_port}",f"ListenAddress {address}",
                f"HostKey {host/'ssh-host'}",f"PidFile {host/'sshd.pid'}",
                f"AuthorizedKeysFile {host/'authorized_keys'}","PermitRootLogin forced-commands-only",
                "PasswordAuthentication no","KbdInteractiveAuthentication no","PubkeyAuthentication yes",
                "UsePAM yes","StrictModes yes","AllowUsers root","PermitTTY no","AllowTcpForwarding no",
                "X11Forwarding no","AllowAgentForwarding no","PermitTunnel no","PermitUserEnvironment no"])+"\n")
            run("/usr/sbin/sshd","-t","-f",ssh_config)
            start_host(role)
        assert os.readlink(f"/proc/{daemons['sync'].pid}/ns/mnt") != os.readlink(f"/proc/{daemons['history'].pid}/ns/mnt")
        write(api_dir/"inventory.json",storage)
        write(api_dir/"coordinator.json",cfg)
        write(api_dir/"kube.ca",kube_ca)
        write(api_dir/"kube.token",api_token)
        copy(ca,api_dir/"ca.crt")
        copy(witness_pub,api_dir/"witness.pub")
        write(api_dir/"routing",routing)
        for n in ("alias","coordinator"):
            copy(certs[n][0],api_dir/(n+".crt"))
            copy(certs[n][1],api_dir/(n+".key"))
        files = {"inventory":"inventory.json","coordinatorInventory":"coordinator.json","kubeCa":"kube.ca",
            "kubeToken":"kube.token","witnessCa":"ca.crt","aliasCert":"alias.crt","aliasKey":"alias.key",
            "coordinatorCert":"coordinator.crt","coordinatorKey":"coordinator.key",
            "witnessPublic":"witness.pub","routingKey":"routing"}
        write(api_dir/"api.json",{**{k:"/config/"+v for k,v in files.items()},
            "kubeEndpoint":kc["server"],"witnessEndpoint":witness_url,"registrationEmails":[EMAIL]})
        for path in [api_dir,*api_dir.iterdir()]:
            os.chown(path,1000,1000)
        env = root/"api.env"
        env.write_text("\n".join([ "ASPNETCORE_ENVIRONMENT=Development",
            "GTM_GIT_ACCOUNT_CONFIG=/config/api.json","GTM_DB=Data Source=/app/data/forbidden.sqlite",
            "GTM_JWT_SECRET="+secrets.token_hex(32),
            "GTM_VERIFICATION_TOKEN_KEY="+base64.b64encode(os.urandom(32)).decode(),
            "GTM_SMTP_HOST=127.0.0.1","GTM_SMTP_PORT="+str(smtp.server_address[1]),
            "GTM_SMTP_USERNAME=fixture","GTM_SMTP_PASSWORD="+secrets.token_hex(16),
            "GTM_SMTP_FROM=verify@example.invalid","GTM_PUBLIC_URL=https://127.0.0.1",
            "SSL_CERT_FILE=/config/ca.crt"])+"\n")
        ports = [port(),port()]
        assert ports[0]!=ports[1]
        containers = ["gtmd-http-"+suffix+"-a","gtmd-http-"+suffix+"-b"]
        for name,p in zip(containers,ports):
            run("docker","run","-d","--network","host","--name",name,"--env-file",env,
                "-e",f"ASPNETCORE_URLS=http://127.0.0.1:{p}",
                "-v",f"{api_dir}:/config:ro",IMAGE)
            stack.callback(run,"docker","rm","-f",name,check=False)
            eventually(lambda: http(p,"/healthz",200) is not None)
        def health():
            now = time.time()
            for n in storage["nodes"]:
                report = {"node":n["name"],"nodeUid":n["uid"],"inventoryOk":True,"checkedUnix":now,
                          "disks":[{"id":n["disks"][0]["id"],"state":"healthy","checkedUnix":now}]}
                apply({"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":"gtm-storage-reports",
                    "name":n["name"],"annotations":{"gtmd.io/node-uid":n["uid"]}},
                    "data":{"report.json":json.dumps(report)}})
        def committed(tenant,version,generation=None):
            state = witness.status(tenant)
            assert account_watermark(state["accountWatermark"],witness_pub,tenant)["version"] == version
            assert state["generation"] == (generation if generation is not None else version) and not state.get("challenge")
            refs = []
            for role,daemon in daemons.items():
                repo = host_info[role][1]/REPOSITORY[role]
                prefix = ["nsenter","--mount=/proc/"+str(daemon.pid)+"/ns/mnt",
                          "git","-c","safe.directory="+str(repo),"--git-dir",str(repo)]
                run(*prefix,"fsck","--full","--strict")
                lines = run(*prefix,"for-each-ref","--format=%(refname) %(objectname)").decode().splitlines()
                refs.append(dict(line.split() for line in lines))
            assert refs[0] == refs[1] == state["refs"]
        a,b = ports
        password = secrets.token_hex(20)
        login = {"email":EMAIL,"password":password}
        health()
        try:
            for p in ports:
                http(p,"/readyz",503)
            print("HTTP E2E: register through real coordinator; lose both SMTP DATA ACKs",flush=True)
            http(a,"/api/auth/register",503,{**login,"plan":"basic"})
            assert len(smtp.links)==2, f"registration did not reach both SMTP DATA attempts (count={len(smtp.links)})"
            assert smtp.links[0]==smtp.links[1]
            first = http(b,"/api/auth/login",200,login)
            account = first["account"]
            assert not account["emailVerified"] and not account["canWrite"]
            tenant = "gtm-"+uuid.UUID(account["id"]).hex
            committed(tenant,1)
            enrollment=witness.status(tenant)["accountEnrollment"]["allocations"]
            pvcs={claim:obj("-n",tenant,"get","pvc",claim)["metadata"]["uid"] for claim in requests}
            assert len(set(pvcs.values()))==3
            assert enrollment["sync"]["schema"]==2
            assert enrollment["sync"]["pvcUid"]==pvcs["sync-data"]
            assert enrollment["sync"]["livePvcUid"]==pvcs["sync-live"]
            assert enrollment["history"]["pvcUid"]==pvcs["history-data"]
            sync_devices=[run("nsenter","--mount=/proc/"+str(daemons["sync"].pid)+"/ns/mnt",
                "findmnt","--noheadings","--output","MAJ:MIN","--mountpoint",m).strip()
                for m in role_mounts["sync"]]
            assert all(sync_devices) and len(set(sync_devices))==2
            verify_node_mounts()
            http(b,"/api/auth/register",409,{**login,"password":secrets.token_hex(20),"plan":"basic"})
            http(b,"/api/auth/resend-verification",200,{"email":EMAIL})
            assert len(smtp.links)==2
            # Restart the accepting API and let the actual 10-minute cooldown
            # elapse. No clock manipulation or direct mutation of signed state.
            run("docker","restart",containers[0])
            eventually(lambda: http(a,"/healthz",200) is not None)
            print("HTTP E2E: real verification cooldown; independent API recovers committed link",flush=True)
            time.sleep(601)
            health()
            http(a,"/api/auth/resend-verification",200,{"email":EMAIL})
            assert len(smtp.links)==3 and smtp.links[2]==smtp.links[0]
            committed(tenant,2)
            parsed = urllib.parse.urlsplit(smtp.links[0])
            http(b,parsed.path+"?"+parsed.query,302)
            committed(tenant,3)
            http(a,parsed.path+"?"+parsed.query,400)
            final = http(a,"/api/auth/login",200,login)
            assert final["account"]["id"]==account["id"] and final["account"]["emailVerified"]
            assert not final["account"]["canWrite"]
            http(b,"/api/auth/login",401,{**login,"password":secrets.token_hex(20)})
            view = http(b,"/api/account",200,token=final["accessToken"])
            assert view["id"]==account["id"] and view["emailVerified"] and not view["canWrite"]
            pending = http(a,"/api/tenant",200,token=final["accessToken"])
            assert pending["status"]=="Pending" and pending["serverDeviceId"] is None
            # Stop one actual role process after an explicit native unmount.
            # No replacement repo, reset, clone or recovery fixture.
            old = daemons["history"]
            mount = host_info["history"][1]
            pinned = witness.status(tenant)
            unmount_role_slot("history",mount)
            stop_host(old,role_mounts["history"])
            health()
            http(b,"/api/account",503,token=final["accessToken"])
            assert witness.status(tenant)==pinned
            start_host("history")
            fresh = daemons["history"]
            assert not run("nsenter","--mount=/proc/"+str(fresh.pid)+"/ns/mnt",
                           "findmnt","--mountpoint",mount,check=False).strip()
            recovered = http(b,"/api/account",200,token=final["accessToken"])
            assert recovered==view and witness.status(tenant)==pinned
            verify_node_mounts()
            committed(tenant,3)
            print("HTTP E2E: password change through dual Git, reject old sessions on both APIs",flush=True)
            new_password = secrets.token_hex(20)
            http(a,"/api/account/password",401,{"currentPassword":secrets.token_hex(20),"newPassword":new_password},token=final["accessToken"])
            assert witness.status(tenant)==pinned
            changed = http(b,"/api/account/password",200,{"currentPassword":password,"newPassword":new_password},token=final["accessToken"])
            assert changed["account"]==view
            committed(tenant,4)
            http(a,"/api/account",401,token=final["accessToken"])
            http(b,"/api/tenant",401,token=final["accessToken"])
            http(a,"/api/auth/login",401,login)
            new_login = http(a,"/api/auth/login",200,{**login,"password":new_password})
            assert new_login["account"]==view
            assert http(a,"/api/account",200,token=changed["accessToken"])==view
            print("HTTP E2E: prepare native Gitea on final History volume",flush=True)
            health()
            pinned=witness.status(tenant)
            request=json.dumps({"tenant":tenant,"alias":pinned["accountBootstrapAlias"]}).encode()+b"\n"
            def prepare_role(role,image,*,promote=False,payload=None):
                host,mount,_,_,node_name,_=host_info[role]
                node_pid=int(run("docker","inspect","-f","{{.State.Pid}}",node_name))
                args=["nsenter","--mount=/proc/"+str(daemons[role].pid)+"/ns/mnt",
                      "/usr/bin/env","PYTHONPATH="+str(code/"server/integrity")+":"+str(code/"server/storage-controller"),
                      "/usr/bin/python3","-B",str(code/"server/integrity/account_host.py"),
                      "--kube-endpoint",kc["server"],"--witness-endpoint",witness_url,
                      "--cri-socket",f"/proc/{node_pid}/root/run/containerd/containerd.sock",
                      "--replica-key-root",str(host/"keys"),"--apply-development-enrollment",
                      "--prepare-development-volumes",("--promote-history-image" if promote else "--prepare-"+role+"-image"),image]
                for flag,name in {"inventory":"storage.json","pool-inventory":"pool.json",
                     "bootstrap-inventory":"bootstrap.json","authority-key":"authority.pem",
                     "kube-ca":"kube.ca","kube-token":"kube.token","witness-ca":"witness.ca",
                     "witness-cert":"witness.crt","witness-key":"witness.key"}.items():
                    args.extend(["--"+flag,str(host/name)])
                return json.loads(run(*args,data=request if payload is None else payload,timeout=300,check=False))
            prepared=prepare_role("history",history_image_id)
            assert prepared.get("state")=="account_history_candidate_prepared",prepared.get("reason")
            assert prepared["version"]==4 and not prepared["activationAllowed"]
            assert prepared["recordDigest"]==account_watermark(pinned["accountWatermark"],witness_pub,tenant)["recordDigest"]
            assert prepare_role("history",history_image_id).get("reason")=="account_history_stage_exists"
            def promote_history(generation):
                payload=json.dumps({"tenant":tenant,"alias":pinned["accountBootstrapAlias"],
                    "action":"checkpoint-read","generation":generation,"engineVersion":"v2.1.7"}).encode()+b"\n"
                return prepare_role("history",history_image_id,promote=True,payload=payload)
            assert promote_history(4).get("reason")=="checkpoint_generation_conflict"
            print("HTTP E2E: prepare native Syncthing on two final Sync volumes",flush=True)
            health()
            prepared=prepare_role("sync",sync_image_id)
            assert prepared.get("state")=="account_sync_candidate_prepared",prepared.get("reason")
            assert prepared["version"]==4 and prepared["folderId"]=="notes" and not prepared["activationAllowed"]
            assert prepared["recordDigest"]==account_watermark(pinned["accountWatermark"],witness_pub,tenant)["recordDigest"]
            assert prepared["refsDigest"]==digest(pinned["refs"])
            assert re.fullmatch(r"[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}",prepared["deviceId"])
            assert prepared["checkpoint"]["engineVersion"]=="v2.1.7"
            assert prepare_role("sync",sync_image_id).get("reason")=="account_sync_stage_exists"
            # Protected parent; only the precreated runtime subdirectory
            # is writable to the worker before initial writer admission.
            runtime_ns=["nsenter","--mount=/proc/"+str(daemons["sync"].pid)+"/ns/mnt"]
            sync_data=role_mounts["sync"][0]
            assert run(*runtime_ns,"stat","-c","%u:%g",sync_data).strip()==b"0:0"
            assert run(*runtime_ns,"stat","-c","%u:%g:%a",sync_data/".gtmd-runtime").strip()==b"1000:1000:700"
            ns=["nsenter","--mount=/proc/"+str(daemons["sync"].pid)+"/ns/mnt"]
            live=role_mounts["sync"][1]
            assert run(*ns,"stat","-c","%u:%g",live).strip()==b"1000:1000"
            # Inject an unexpected synthetic file only in the disposable
            # fixture. No guard is allowed to accept it as native state.
            unexpected=live/"unexpected-test-file"
            run(*ns,"touch",unexpected)
            assert prepare_role("sync",sync_image_id).get("reason")=="account_volume_not_empty"
            run(*ns,"rm",unexpected)
            unmount_role_slot("sync",live)
            assert run(*ns,"stat","-c","%u:%g",live).strip()==b"0:0"
            health()
            assert http(b,"/api/account",200,token=changed["accessToken"])==view
            assert run(*ns,"stat","-c","%u:%g",live).strip()==b"1000:1000"
            verify_node_mounts()
            assert witness.status(tenant)==pinned
            committed(tenant,4)
            assert http(a,"/api/account",200,token=changed["accessToken"])==view
            print("HTTP E2E: seal initial stopped Sync checkpoint in both final Git repositories",flush=True)
            health()
            checkpoint_challenge=witness.challenge(tenant,"anchor",alias=pinned["accountBootstrapAlias"],
                                                   purpose="account_sync_checkpoint")
            assert checkpoint_challenge["payload"]["purpose"]=="account_sync_checkpoint"
            pending=witness.status(tenant)
            try:
                witness.challenge(tenant,"anchor",alias=pinned["accountBootstrapAlias"])
            except RecoveryError as exc:
                assert str(exc)=="challenge_already_active"
            else:
                raise AssertionError("ordinary account challenge replaced checkpoint challenge")
            assert witness.status(tenant)==pending
            seal_args=["docker","exec","-i",containers[0],"python3","-B",
                "/opt/gtmd-account/account_coordinator.py",
                "--tenant",tenant,"--alias",pinned["accountBootstrapAlias"],
                "--inventory","/config/inventory.json","--coordinator-inventory","/config/coordinator.json",
                "--kube-endpoint",kc["server"],"--kube-ca","/config/kube.ca","--kube-token","/config/kube.token",
                "--witness-endpoint",witness_url,"--witness-ca","/config/ca.crt",
                "--alias-cert","/config/alias.crt","--alias-key","/config/alias.key",
                "--coordinator-cert","/config/coordinator.crt","--coordinator-key","/config/coordinator.key",
                "--apply-development-enrollment","--witness-public","/config/witness.pub","--seal-sync-checkpoint"]
            result=json.loads(run(*seal_args,data=json.dumps({"expectedGeneration":4,"engineVersion":"v2.1.7"}).encode(),
                                  check=False,timeout=420))
            assert result.get("state")=="account_sync_checkpoint_anchored",result.get("reason")
            assert result["generation"]==5 and result["activationAllowed"] is False
            assert result["checkpoint"]["deviceId"]==prepared["deviceId"]
            assert result["checkpoint"]["identitySha256"]==prepared["identitySha256"]
            assert all(result["checkpoint"][k]==v for k,v in prepared["checkpoint"].items())
            sealed=witness.status(tenant)
            assert sealed["accountWatermark"]==pinned["accountWatermark"]
            assert sealed["refs"]["refs/heads/gtm-tenant"]!=pinned["refs"]["refs/heads/gtm-tenant"]
            assert all(sealed["refs"][k]==v for k,v in pinned["refs"].items() if k!="refs/heads/gtm-tenant")
            assert sealed.get("writerFence") is None
            committed(tenant,4,5)
            health()
            retry=json.loads(run(*seal_args,data=json.dumps({"expectedGeneration":4,"engineVersion":"v2.1.7"}).encode(),
                                 check=False,timeout=420))
            assert retry==result,retry.get("reason")
            assert witness.status(tenant)==sealed
            checkpoint=verify(sealed["accountCheckpoint"],witness_pub)
            assert checkpoint["checkpointDigest"]==digest(result["checkpoint"])
            assert checkpoint["anchorDigest"]==sealed["anchorDigest"]
            assert checkpoint["enrollmentDigest"]==digest(sealed["accountEnrollment"])
            handoff_args=[*seal_args[:-1],"--prepare-writer-handoff"]
            def handoff():
                return json.loads(run(*handoff_args,data=json.dumps({"expectedGeneration":5,
                    "engineVersion":"v2.1.7"}).encode(),check=False,timeout=420))
            health()
            assert handoff().get("reason")=="host_account_history_not_promoted"
            assert witness.status(tenant)==sealed
            print("HTTP E2E: promote checkpoint-bound native History metadata on final volume",flush=True)
            history_ns=["nsenter","--mount=/proc/"+str(daemons["history"].pid)+"/ns/mnt"]
            history_root=Path(host_info["history"][1])
            history_repo=history_root/REPOSITORY["history"]
            history_stage=history_root/".gtmd-history-bootstrap"
            def history_identity():
                return run(*history_ns,"stat","-c","%d:%i",history_repo).strip()
            original=history_identity()
            original_config=run(*history_ns,"cat",history_repo/"config")
            assert run(*history_ns,"git","--git-dir",history_stage/"history"/REPOSITORY["history"],
                       "rev-parse","refs/heads/gtm-tenant").decode().strip()==pinned["refs"]["refs/heads/gtm-tenant"]
            assert promote_history(4).get("reason")=="checkpoint_generation_conflict"
            health()
            promoted=promote_history(5)
            assert promoted.get("state")=="account_history_metadata_promoted",promoted.get("reason")
            assert promoted["generation"]==5 and promoted["refsDigest"]==digest(sealed["refs"])
            # The seal CLI returns the checkpoint, not the account digest.
            # Compare the promoted native readback with the independently signed
            # watermark, whose exact envelope was already checked unchanged.
            assert promoted["recordDigest"]==account_watermark(sealed["accountWatermark"],witness_pub,tenant)["recordDigest"]
            assert promoted["checkpoint"]==result["checkpoint"]
            assert promoted["activationAllowed"] is False
            assert history_identity()==original and run(*history_ns,"cat",history_repo/"config")==original_config
            run(*history_ns,"test","!","-e",history_stage)
            run(*history_ns,"test","!","-e",history_root/"app.ini")
            assert run(*history_ns,"stat","-c","%u:%g",history_root).strip()==b"1000:1000"
            hook=run(*history_ns,"cat",history_repo/"hooks/pre-receive.d/gitea")
            assert b"/etc/gitea/app.ini" in hook and b"/stage/" not in hook and b"127.0.0.1" not in hook
            assert promote_history(5)==promoted
            assert witness.status(tenant)==sealed
            committed(tenant,4,5)
            unmount_role_slot("history",history_root)
            assert run(*history_ns,"stat","-c","%u:%g",history_root).strip()==b"0:0"
            health()
            assert http(b,"/api/account",200,token=changed["accessToken"])==view
            assert run(*history_ns,"stat","-c","%u:%g",history_root).strip()==b"1000:1000"
            assert history_identity()==original and witness.status(tenant)==sealed
            verify_node_mounts()
            print("HTTP E2E: verify both native roles and commit exact signed handoff",flush=True)
            health()
            verify_node_mounts()
            ready=handoff()
            assert ready.get("state")=="account_handoff_ready",ready.get("reason")
            assert ready["activationAllowed"] is False
            joined=witness.status(tenant)
            assert joined["accountHandoff"]==ready["receipt"] and joined.get("writerFence") is None
            assert joined["anchor"]==sealed["anchor"] and joined["accountWatermark"]==sealed["accountWatermark"]
            assert joined["accountCheckpoint"]==sealed["accountCheckpoint"]
            receipt=verify(ready["receipt"],witness_pub)
            for role in ROLES:
                proof=verify(receipt["proofs"][role],witness.trust(tenant)[role]["publicKey"])
                assert proof["role"]==role and proof["nativeReady"] is True
                assert proof["checkpointDigest"]==checkpoint["checkpointDigest"]
                assert proof["allocationDigest"]==digest(joined["accountEnrollment"]["allocations"][role])
                assert proof["anchorDigest"]==joined["anchorDigest"]
            from writer_fence import prepare_account_handoff
            for invalid in ({}, {"sync":receipt["proofs"]["history"],"history":receipt["proofs"]["sync"]}):
                try:
                    prepare_account_handoff(witness,tenant,invalid)
                except RecoveryError:
                    pass
                else:
                    raise AssertionError("invalid native handoff proof pair accepted")
                assert witness.status(tenant)==joined
            health()
            assert handoff()==ready
            assert witness.status(tenant)==joined
            try:
                witness.challenge(tenant,"anchor",alias=pinned["accountBootstrapAlias"])
            except RecoveryError as exc:
                assert str(exc)=="account_handoff_pending_writer_admission"
            else:
                raise AssertionError("ordinary account update reopened admitted handoff")
            assert witness.status(tenant)==joined
            close_args=[*seal_args[:-1],"--close-writer-handoff"]
            def cancel(receipt_digest):
                return json.loads(run(*close_args,data=json.dumps({"expectedGeneration":5,
                    "engineVersion":"v2.1.7","receiptDigest":receipt_digest}).encode(),check=False,timeout=420))
            health()
            assert cancel("0"*64).get("reason")=="account_handoff_close_conflict"
            assert witness.status(tenant)==joined
            closed=cancel(digest(ready["receipt"]))
            assert closed.get("state")=="account_handoff_closed",closed.get("reason")
            assert closed["activationAllowed"] is False
            closed_state=witness.status(tenant)
            assert closed_state.get("accountHandoff") is None and closed_state.get("writerFence") is None
            assert closed_state["accountHandoffClosed"]==closed["receipt"]
            for field in ("anchor","accountWatermark","accountCheckpoint","refs","accountEnrollment"):
                assert closed_state[field]==joined[field]
            assert verify(closed["receipt"],witness_pub)["receiptDigest"]==digest(ready["receipt"])
            assert cancel(digest(ready["receipt"]))==closed
            assert witness.status(tenant)==closed_state
            try:
                prepare_account_handoff(witness,tenant,receipt["proofs"])
            except RecoveryError:
                pass
            else:
                raise AssertionError("cancelled handoff replayed")
            assert witness.status(tenant)==closed_state
            health()
            assert http(b,"/api/account",200,token=changed["accessToken"])==view
            after_cancel_password=secrets.token_hex(20)
            updated=http(a,"/api/account/password",200,{"currentPassword":new_password,
                "newPassword":after_cancel_password},token=changed["accessToken"])
            http(a,"/api/storage/logical-history",409,token=updated["accessToken"])
            assert updated["account"]==view
            committed(tenant,5,6)
            advanced=witness.status(tenant)
            assert advanced.get("accountHandoffClosed") is None and advanced.get("accountCheckpoint") is None
            assert advanced.get("writerFence") is None
            http(b,"/api/account",401,token=changed["accessToken"])
            assert http(b,"/api/account",200,token=updated["accessToken"])==view
            # Preserve the cancellation/password regression above, then reseal
            # the same native identity at the new committed account generation.
            resealed=json.loads(run(*seal_args,data=json.dumps({"expectedGeneration":6,"engineVersion":"v2.1.7"}).encode(),
                                    check=False,timeout=420))
            assert resealed.get("state")=="account_sync_checkpoint_anchored",resealed.get("reason")
            assert resealed["generation"]==7
            ready7=json.loads(run(*handoff_args,data=json.dumps({"expectedGeneration":7,"engineVersion":"v2.1.7"}).encode(),
                                  check=False,timeout=420))
            assert ready7.get("state")=="account_handoff_ready",ready7.get("reason")
            before=witness.status(tenant)
            # Real runtime projection: both hosts independently decrypt the
            # same current account and native checkpoint. The trusted
            # approver is a one-shot local operator, not the public API.
            ns="/api/v1/namespaces/"+tenant
            cert_path,key_path,_=certificate(root,"history-runtime",ca,ca_key,"serverAuth",
                                             dns="history."+tenant+".svc.cluster.local")
            seeds={"secret-key":secrets.token_hex(32)}
            for name,kind in (("internal-token","INTERNAL_TOKEN"),("oauth-jwt","JWT_SECRET")):
                seeds[name]=run("podman","run","--rm","--network","none","--user","1000:1000",
                                "--entrypoint","gitea",history_image_id,"generate","secret",kind).decode().strip()
            local_cfg={**cfg,"hosts":{}}
            for role in ROLES:
                host,_,_,_,_,uid=host_info[role]
                known=write(host/"known_hosts",(api_dir/(role+".known")).read_bytes())
                local_cfg["hosts"][uid]={**cfg["hosts"][uid],"identityFile":str(host/"ssh-client"),
                                         "knownHostsFile":known}
            # Exercise the documented one-shot operator CLI with its own
            # approver token, outside both public API containers.
            local_inventory=write(root/"operator-storage.json",storage)
            local_coordinator=write(root/"operator-coordinator.json",local_cfg)
            local_token=write(root/"operator-allocator.token",api_token)
            local_seeds=write(root/"operator-history-seeds.json",seeds)
            project_args=["env","PYTHONPATH="+str(ROOT/"server/integrity")+":"+str(ROOT/"server/storage-controller"),
                sys.executable,"-B",ROOT/"server/integrity/account_coordinator.py",
                "--tenant",tenant,"--alias",pinned["accountBootstrapAlias"],
                "--inventory",local_inventory,"--coordinator-inventory",local_coordinator,
                "--kube-endpoint",kc["server"],"--kube-ca",admission_ca,"--kube-token",local_token,
                "--witness-endpoint",witness_url,"--witness-ca",ca,
                "--alias-cert",certs["alias"][0],"--alias-key",certs["alias"][1],
                "--coordinator-cert",certs["coordinator"][0],"--coordinator-key",certs["coordinator"][1],
                "--apply-development-enrollment","--witness-public",witness_pub,"--prepare-writer-runtime-config",
                "--approver-token",root/"approver.token","--runtime-history-seeds",local_seeds,
                "--runtime-history-ca",ca,"--runtime-history-cert",cert_path,"--runtime-history-key",key_path]
            def project():
                health()
                return json.loads(run(*project_args,data=json.dumps({"expectedGeneration":7,
                        "engineVersion":"v2.1.7"}).encode(),check=False,timeout=420))
            projected=project()
            assert projected["state"]=="account_runtime_config_prepared" and not projected["activationAllowed"]
            assert projected==project()
            assert witness.status(tenant)==before
            settings={"images":pinned_images,"quotaBytes":requests["sync-live"]}
            plan,pods=candidate(approver,before,settings)
            assert plan["runtimeCredentialsDigest"]==projected["runtimeCredentialsDigest"]
            def rejected(fn):
                try:
                    fn()
                except ApiError as exc:
                    assert exc.code in (403,422),exc.code
                else:
                    raise AssertionError("unsafe Kubernetes operation admitted")
            rejected(lambda:creator.request("POST",ns+"/pods",pods["sync"]))
            rejected(lambda:approver.request("POST",ns+"/pods",pods["sync"]))
            assert not obj("-n",tenant,"get","pods")["items"]
            reserve_args=[*seal_args[:-1],"--reserve-writer-admission"]
            def reserve(selected):
                return json.loads(run(*reserve_args,data=json.dumps({"expectedGeneration":7,
                    "engineVersion":"v2.1.7","receiptDigest":digest(ready7["receipt"]),"plan":selected}).encode(),
                    check=False,timeout=420))
            health()
            assert reserve({**plan,"namespaceUid":"wrong-namespace"}).get("reason")=="host_account_admission_plan_binding_mismatch"
            assert witness.status(tenant)==before
            health()
            assert reserve({**plan,"runtimeCredentialsDigest":"0"*64}).get("reason")=="host_account_runtime_credentials_mismatch"
            assert witness.status(tenant)==before
            health()
            reserved=reserve(plan)
            assert reserved.get("state")=="account_admission_reserved",reserved.get("reason")
            assert reserved["activationAllowed"] is False
            after=witness.status(tenant)
            assert after["accountAdmission"]==reserved["reservation"] and after.get("writerFence") is None
            for field in ("anchor","accountWatermark","accountCheckpoint","accountHandoff","refs","accountEnrollment"):
                assert after[field]==before[field]
            assert reserve(plan)==reserved and witness.status(tenant)==after
            assert reserve({**plan,"namespaceUid":"wrong-namespace"}).get("reason")=="account_admission_reservation_conflict"
            denied=json.loads(run(*close_args,data=json.dumps({"expectedGeneration":7,"engineVersion":"v2.1.7",
                "receiptDigest":digest(ready7["receipt"])}).encode(),check=False,timeout=420))
            assert denied.get("reason")=="account_admission_already_reserved"
            from writer_fence import reserve_account_admission
            reserved_payload=verify(reserved["reservation"],witness_pub)
            assert reserve_account_admission(witness,tenant,digest(ready7["receipt"]),plan,
                                              reserved_payload["proofs"])==reserved["reservation"]
            assert witness.status(tenant)==after
            assert not obj("-n",tenant,"get","pods")["items"]
            print("PASS: native paired reservation with exact binder UIDs, retry and cancellation blocked",flush=True)
            client=Client(witness_url,str(ca),certs["coordinator"][0],certs["coordinator"][1])
            try:
                admit(approver,creator,client,witness_pub,tenant,{**settings,"quotaBytes":settings["quotaBytes"]+1})
            except RecoveryError as exc:
                assert str(exc)=="account_admission_reservation_conflict"
            else:
                raise AssertionError("substituted workload admitted")
            assert not obj("-n",tenant,"get","pods")["items"]
            admitted=admit(approver,creator,client,witness_pub,tenant,settings)
            assert admitted["state"]=="account_workloads_gated" and not admitted["activationAllowed"]
            assert admitted==admit(approver,creator,client,witness_pub,tenant,settings)
            for role in ROLES:
                pod=obj("-n",tenant,"get","pod",role+"-0")
                assert pod["metadata"]["uid"]==admitted["identities"][role]["podUid"]
                assert not pod["spec"].get("nodeName") and pod["spec"]["schedulingGates"]==[{"name":GATE}]
                assert not pod.get("status",{}).get("containerStatuses")
                rejected(lambda:creator.patch(ns+"/pods/"+role+"-0",[{"op":"remove","path":"/spec/schedulingGates"}]))
                rejected(lambda:creator.request("POST",ns+"/pods/"+role+"-0/binding",
                         {"apiVersion":"v1","kind":"Binding","metadata":{"name":role+"-0"},
                          "target":{"apiVersion":"v1","kind":"Node","name":"gtm-worker"}}))
                rejected(lambda:approver.request("DELETE",ns+"/podtemplates/gtmd-"+role+"-approved"))
                # Distinct token cannot mutate the approved workload, even
                # in the same patch that removes the scheduling gate.
                rejected(lambda:releaser.patch(ns+"/pods/"+role+"-0",[
                    {"op":"remove","path":"/spec/schedulingGates"},
                    {"op":"replace","path":"/spec/containers/0/image","value":"invalid.example/fake:latest"}]))
                rejected(lambda:releaser.request("POST",ns+"/pods/"+role+"-0/binding",
                         {"apiVersion":"v1","kind":"Binding","metadata":{"name":role+"-0"},
                          "target":{"apiVersion":"v1","kind":"Node","name":"gtm-worker"}}))
            rejected(lambda:approver.request("DELETE",ns+"/secrets/gtmd-sync-runtime"))
            assert len(obj("-n",tenant,"get","pods")["items"])==2 and witness.status(tenant)==after
            print("PASS: immutable configuration, exact paired gated Pods, actual Pod UIDs and no binding/permit",flush=True)
            # Host-published records are derived from the exact original
            # three native mounted filesystems and independently decrypted
            # checkpoint, not from Pod input. The first epoch CAS is exercised
            # through the real private coordinator CLI and native SSH hosts.
            from account_workload import TRUST_ROOT
            from account_coordinator import call_host_request
            from writer_fence import consume_account_admission,permit
            from recovery_crypto import sign,public_der
            reservation_digest=digest(reserved["reservation"])
            consume_args=[*seal_args[:-1],"--consume-writer-admission"]
            consume_input={"expectedGeneration":7,"engineVersion":"v2.1.7",
                           "reservationDigest":reservation_digest}
            startup_request={"tenant":tenant,"alias":pinned["accountBootstrapAlias"],"action":"handoff-startup",
                             "generation":7,"engineVersion":"v2.1.7","reservationDigest":reservation_digest}
            # Obtain one actual signed SSH proof. No record from the other
            # role, permit, or CAS may be inferred from it.
            def role_request(role,request):
                host,_,address,ssh_port,_,_=host_info[role]
                known=host/"known_hosts"
                # Use the same previously pinned public SSH key and exact
                # role endpoint, but root-owned fixture paths outside the API container.
                known.write_text("["+address+"]:"+str(ssh_port)+" "+" ".join((host/"ssh-host.pub").read_text().split()[:2])+"\n")
                return call_host_request({"destination":"root@"+address,"port":ssh_port,
                                          "identityFile":str(host/"ssh-client"),"knownHostsFile":str(known)},request)
            trust=Path(TRUST_ROOT)/tenant
            assert not trust.exists()
            stack.callback(shutil.rmtree,trust,ignore_errors=True)
            health()
            sync_proof=role_request("sync",startup_request)
            assert sync_proof["payload"]["startup"]["identity"]==admitted["identities"]["sync"]
            assert (trust/"sync"/"startup.json").is_file() and not (trust/"history").exists()
            def blocked(fn):
                try:
                    fn()
                except RecoveryError:
                    pass
                else:
                    raise AssertionError("invalid startup admission or permit accepted")
                assert witness.status(tenant)==after
            blocked(lambda:consume_account_admission(witness,tenant,reservation_digest,{"sync":sync_proof}))
            blocked(lambda:consume_account_admission(witness,tenant,reservation_digest,
                          {"sync":sync_proof,"history":sync_proof}))
            key=host_info["sync"][0]/"keys"/(tenant+".pem")
            def lease_request(role):
                return sign({"schema":1,"kind":"writer_permit_request","tenant":tenant,"role":role,
                          "epoch":1,"identity":admitted["identities"][role],"requestId":secrets.token_hex(24),
                          "issuedUnix":int(time.time())},host_info[role][0]/"keys"/(tenant+".pem"))
            blocked(lambda:permit(witness,tenant,"sync",lease_request("sync")))
            # Failed or repeated proof collection has not removed the gate.
            assert len(obj("-n",tenant,"get","pods")["items"])==2
            health()
            history_proof=role_request("history",startup_request)
            proofs={"sync":sync_proof,"history":history_proof}
            for role in ROLES:
                record=json.loads((trust/role/"startup.json").read_text())
                proof=proofs[role]["payload"]
                assert record==proof["startup"] and record["identity"]==admitted["identities"][role]
                assert record["anchor"]==after["anchor"] and record["refs"]==after["refs"]
                assert public_der(trust/role/"witness.pub")==public_der(witness_pub)
                for mount,path in zip(("data","files") if role=="sync" else ("data",),role_mounts[role]):
                    prefix=["nsenter","--mount=/proc/"+str(daemons[role].pid)+"/ns/mnt"]
                    entries=mount_entries(run(*prefix,"cat","/proc/self/mountinfo").decode())
                    assert record["mounts"][mount]==next(m["device"] for m in entries if m["path"]==str(path))
                assert not (trust/role/"permit.json").exists()
            # Even validly signed substitutions and stale observations are denied.
            wrong={**sync_proof["payload"],"startup":{**sync_proof["payload"]["startup"],
                          "identity":{**admitted["identities"]["sync"],"nodeUid":admitted["identities"]["history"]["nodeUid"]}}}
            blocked(lambda:consume_account_admission(witness,tenant,reservation_digest,
                          {**proofs,"sync":sign(wrong,key)}))
            stale={**sync_proof["payload"],"verifiedUnix":int(time.time())-601}
            blocked(lambda:consume_account_admission(witness,tenant,reservation_digest,
                          {**proofs,"sync":sign(stale,key)}))
            blocked(lambda:consume_account_admission(witness,tenant,"0"*64,proofs))
            health()
            consumed=json.loads(run(*consume_args,data=json.dumps(consume_input).encode(),check=False,timeout=420))
            assert consumed.get("state")=="account_admission_consumed",consumed.get("reason")
            final=witness.status(tenant)
            receipt=verify(consumed["receipt"],witness_pub)
            assert receipt["writers"]==admitted["identities"] and receipt["reservationDigest"]==reservation_digest
            assert receipt["plan"]==plan and receipt["planDigest"]==digest(plan)
            assert final["writerFence"]=={"epoch":1,"phase":"open","writers":admitted["identities"],"leases":{},"freeze":None}
            assert final["accountAdmissionConsumed"]==consumed["receipt"]
            assert all(k not in final for k in ("accountAdmission","accountHandoff","accountHandoffClosed","accountCheckpoint"))
            for field in ("anchor","accountWatermark","refs","accountEnrollment"):
                assert final[field]==after[field]
            assert receipt["startupDigests"]=={r:digest(proofs[r]["payload"]["startup"]) for r in ROLES}
            assert json.loads(run(*consume_args,data=json.dumps(consume_input).encode(),check=False,timeout=180))==consumed
            assert witness.status(tenant)==final
            try:
                permit(witness,tenant,"sync",lease_request("sync"))
            except RecoveryError as exc:
                assert str(exc)=="account_writer_requires_initial_permit"
            else:
                raise AssertionError("generic permit bypassed first account epoch")
            assert witness.status(tenant)==final
            # Real role-local initial permit publication, using the narrow
            # new host mTLS action and the existing signed permit publisher.
            # Both Pods retain gates until the distinct guarded release operation.
            permit_args=[*seal_args[:-1],"--publish-writer-permits"]
            permit_input={"consumptionDigest":digest(consumed["receipt"])}
            health()
            permits=json.loads(run(*permit_args,data=json.dumps(permit_input).encode(),check=False,timeout=420))
            assert permits.get("state")=="account_initial_permits_published",permits.get("reason")
            with_permits=witness.status(tenant)
            for role in ROLES:
                envelope=json.loads((trust/role/"permit.json").read_text())
                value=verify(envelope,witness_pub)
                assert value["identity"]==admitted["identities"][role] and value["epoch"]==1
                assert with_permits["writerFence"]["leases"][role]["envelope"]==envelope
                pod=obj("-n",tenant,"get","pod",role+"-0")
                assert pod["spec"]["schedulingGates"]==[{"name":GATE}] and not pod["spec"].get("nodeName")
            print("PASS: real gated Pod UIDs, three native mounts, independent startup publication, atomic consumption and host-published scoped permits; no gate release",flush=True)
            # Releaser is outside the public API containers. Do not mount
            # its token into either API. Reject a substituted consumption.
            release_args=[*project_args[:project_args.index("--prepare-writer-runtime-config")],
                          "--release-writer-gates","--releaser-token",root/"releaser.token"]
            renew_args=[*project_args[:project_args.index("--prepare-writer-runtime-config")],
                        "--renew-writer-permits"]
            def operation(args,value=permit_input):
                health()
                return json.loads(run(*args,data=json.dumps(value).encode(),check=False,timeout=420))
            assert operation(release_args,{"consumptionDigest":"0"*64})["state"]=="blocked"
            for role in ROLES:
                assert obj("-n",tenant,"get","pod",role+"-0")["spec"]["schedulingGates"]==[{"name":GATE}]
            rejected(lambda:releaser.request("POST","/apis/networking.k8s.io/v1/namespaces/"+tenant+"/networkpolicies",
                    {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
                     "metadata":{"name":"gtmd-initial-isolation","namespace":tenant},
                     "spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{}],"egress":[{}]}}))
            # Resume the single operator command at the consumed point,
            # preserving every earlier native negative assertion. The
            # first call must leave both original gates closed and supply
            # only the exact receipt digest for independent host renewal.
            start_args=[("--start-initial-writers" if x=="--prepare-writer-runtime-config" else x)
                        for x in project_args]+["--creator-token",root/"creator.token",
                                                  "--releaser-token",root/"releaser.token"]
            start_input={"expectedGeneration":6,"engineVersion":"v2.1.7","settings":settings}
            prepared=operation(start_args,start_input)
            assert prepared=={"state":"account_initial_writers_prepared","tenant":tenant,"generation":7,
                             "consumptionDigest":permit_input["consumptionDigest"],"activationAllowed":False},prepared.get("reason")
            assert operation(start_args,{**start_input,"confirmConsumptionDigest":"0"*64})["state"]=="blocked"
            for role in ROLES:
                assert obj("-n",tenant,"get","pod",role+"-0")["spec"]["schedulingGates"]==[{"name":GATE}]
            # Disposable fixture renews independently via separate role
            # host calls below; it does not install persistent systemd units.
            start_confirm={**start_input,"confirmConsumptionDigest":permit_input["consumptionDigest"]}
            def disposable_cleanup():
                # Explicit test teardown only, never product cutover. The
                # disposable kind cluster is destroyed by the runner too.
                k("delete","validatingadmissionpolicybinding","gtmd-account-bootstrap-no-writers",
                  "--ignore-not-found",check=False)
                k("-n",tenant,"delete","pod","sync-0","history-0","--wait=true","--timeout=90s",check=False,timeout=100)
            stack.callback(disposable_cleanup)
            mounted=operation(start_args,start_confirm)
            assert mounted=={"state":"account_initial_writer_mounts_verified","tenant":tenant,"generation":7,
                             "consumptionDigest":permit_input["consumptionDigest"],"activationAllowed":False},mounted.get("reason")
            released=operation(release_args)
            assert released.get("state")=="account_writer_gates_released",released.get("reason")
            assert not released["activationAllowed"]
            deadline=time.monotonic()+240
            verified=None
            while time.monotonic()<deadline:
                # The native hosts do the renewal work, independently sign
                # and verify current mounts. No exec/port-forward into Pods.
                result=operation(renew_args)
                if result.get("state")!="account_initial_permits_published":
                    raise RuntimeError("live_renewal_"+str(result.get("reason")))
                local={r:verify(result["proofs"][r],witness.trust(tenant)[r]["publicKey"]) for r in ROLES}
                if all(local[r]["runtimeVerified"] for r in ROLES):
                    logs={r:k("-n",tenant,"logs",r+"-0",check=False).decode(errors="replace") for r in ROLES}
                    if ("startup_preflight_verified" in logs["sync"] and
                            "history_startup_preflight_verified" in logs["history"] and
                            "Gitea archive initialized" in logs["history"]):
                        verified=local
                        break
                time.sleep(2)
            assert verified is not None,"native strict startup not observed"
            # Exact retry, not a second pod, and actual task mounts proved
            # by signed host observations, not the Pod Ready bit.
            assert operation(release_args)==released
            assert operation(start_args,start_confirm)==mounted
            for role in ROLES:
                pod=obj("-n",tenant,"get","pod",role+"-0")
                assert not pod["spec"].get("schedulingGates") and pod["spec"]["restartPolicy"]=="Never"
                assert pod["metadata"]["uid"]==admitted["identities"][role]["podUid"]
                assert pod["spec"]["nodeName"]==host_info[role][4]
            assert witness.status(tenant)["writerFence"]["writers"]==admitted["identities"]
            print("PASS: native scheduling of exact consumed pair, actual CRI task data/trust mounts, strict startup and HTTPS Gitea initialization; routing remains disabled",flush=True)
            # Native E2EE client fixture on the disposable kind worker's
            # network namespace. The actual tenant Pods still deny exec,
            # port-forward and public routing. This is a private synthetic
            # pairing test, not the public account device API.
            from account_coordinator import call_host_request
            from io import BytesIO
            first_sequences={r:witness.status(tenant)["writerFence"]["leases"][r]["sequence"] for r in ROLES}
            started_live=time.monotonic()
            def renew_hosts():
                health()
                for r in ROLES:
                    request={"tenant":tenant,"alias":pinned["accountBootstrapAlias"],"action":"handoff-renew",
                             "consumptionDigest":permit_input["consumptionDigest"]}
                    proof=verify(call_host_request(local_cfg["hosts"][host_info[r][5]],request),
                                 witness.trust(tenant)[r]["publicKey"])
                    lease=witness.status(tenant)["writerFence"]["leases"][r]
                    assert proof["runtimeVerified"] and proof["permitDigest"]==digest(lease["envelope"])
                    assert proof["expiresUnix"]>time.time()+10
            sync_pod=obj("-n",tenant,"get","pod","sync-0")
            sync_ip=sync_pod["status"]["podIP"]
            # Probe a role from the network namespace of its *own* exact
            # kind node. Kubernetes permits node-local traffic to its Pod;
            # cross-node monitoring is not authorized by the initial
            # isolation policy. Do not open metrics ports to other Pods.
            role_netns={r:f"/proc/{int(run('docker','inspect','-f','{{.State.Pid}}',host_info[r][4]))}/ns/net"
                        for r in ROLES}
            assert len(set(role_netns.values()))==2
            netns=role_netns["sync"]
            client_name="gtmd-account-client-"+suffix
            client_root=root/"client"
            for d in (client_root,client_root/"state",client_root/"files"):
                d.mkdir(mode=0o700)
                os.chown(d,1000,1000)
            client_key=secrets.token_hex(24)
            folder_password=secrets.token_hex(32)
            sync_secret=approver.get(ns+"/secrets/gtmd-sync-runtime")
            server_key=base64.b64decode(sync_secret["data"]["api-key"]).decode("ascii")
            # Native client from the same tested Syncthing binary, isolated
            # from the data/trust paths and no role private keys.
            run("podman","run","-d","--name",client_name,"--pull=never","--network","ns:"+netns,
                "--cap-drop=ALL","--user","1000:1000","--entrypoint","syncthing",
                "-v",str(client_root)+":/test",sync_image_id,"serve","--home=/test/state",
                "--no-browser","--no-restart","--no-upgrade","--no-port-probing",
                "--gui-address=127.0.0.1:18384","--gui-apikey="+client_key)
            stack.callback(run,"podman","rm","-f",client_name,check=False)
            def st(host,key,path,body=None,method=None):
                # stdin only so diagnostic exceptions contain no API key or
                # client encryption password; method and body are explicit.
                request={"url":"http://"+host+"/rest/"+path,"key":key,"body":body,
                         "method":method or ("POST" if body is not None else "GET")}
                cmd="""import json,sys,urllib.request
v=json.load(sys.stdin)
r=urllib.request.Request(v['url'],data=json.dumps(v['body']).encode() if v['body'] is not None else None,
 headers={'X-API-Key':v['key'],'Content-Type':'application/json'},method=v['method'])
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=5) as res:
 raw=res.read(4194305)
 if len(raw)>4194304: raise ValueError('oversized REST response')
 print(json.dumps(json.loads(raw) if raw else None))
"""
                raw=run("nsenter","--net="+netns,sys.executable,"-c",cmd,data=json.dumps(request).encode(),timeout=10)
                return json.loads(raw)
            client_addr="127.0.0.1:18384"
            server_addr=sync_ip+":8384"
            deadline=time.monotonic()+120
            while True:
                renew_hosts()
                try:
                    client_id=st(client_addr,client_key,"system/status")["myID"]
                    server_id=st(server_addr,server_key,"system/status")["myID"]
                    break
                except (RuntimeError,ValueError,KeyError):
                    if time.monotonic()>=deadline:
                        raise AssertionError("native Syncthing API unavailable")
                    time.sleep(2)
            assert server_id==json.loads((trust/"sync"/"startup.json").read_text())["deviceId"]
            def repo_cmd(role,*args):
                repo=host_info[role][1]/REPOSITORY[role]
                # Fixture-only synthetic data. Do not interpret Sync's
                # container worktree setting as a host directory.
                return run("nsenter","--mount=/proc/"+str(daemons[role].pid)+"/ns/mnt",
                           "git","-c","safe.directory="+str(repo),"--git-dir",str(repo),"--work-tree=.",*args)
            def private_worker(host,path,expected,key=None,body=None,network=None):
                # Private synthetic test from the kind node namespace; no
                # public route, secret command arguments or raw error log.
                request={"url":"http://"+host+path,"key":key,"body":body}
                code="""import json,sys,urllib.request,urllib.error
v=json.load(sys.stdin)
req=urllib.request.Request(v['url'],data=json.dumps(v['body']).encode() if v['body'] is not None else None,
 headers={'X-API-Key':v['key'],'Content-Type':'application/json'} if v['key'] is not None else {})
try:
 res=urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=12)
except urllib.error.HTTPError as ex:
 res=ex
with res:
 raw=res.read(4194305)
 if len(raw)>4194304: raise ValueError('oversized response')
 print(json.dumps({'status':res.status,'body':raw.decode() if res.status==200 else None}))
"""
                result=json.loads(run("nsenter","--net="+(network or netns),sys.executable,"-c",code,
                    data=json.dumps(request).encode(),timeout=20))
                assert result["status"]==expected,f"private worker {path.split('/')[1]}: expected {expected}, got {result['status']}"
                return result["body"]
            # The actual UID 1000 scanners must publish successful scans
            # on both roles before the native test mutates any Git branch.
            history_ip=obj("-n",tenant,"get","pod","history-0")["status"]["podIP"]
            deadline=time.monotonic()+90
            metrics_ip={"sync":sync_ip,"history":history_ip}
            while True:
                renew_hosts()
                observed={}
                for role in ROLES:
                    try:
                        metrics=private_worker(metrics_ip[role]+":8390","/metrics",200,
                                               network=role_netns[role])
                        match=re.search(r"(?m)^gtmd_git_integrity_last_success_unixtime ([0-9]+\.[0-9]+)$",metrics)
                        if match is None:
                            observed[role]="invalid_metrics"
                        elif float(match.group(1))<=0:
                            observed[role]="never_verified"
                        elif 'gtmd_git_integrity_health{severity="info"} 1' not in metrics:
                            observed[role]="unhealthy"
                        else:
                            observed[role]="verified"
                    except (RuntimeError,ValueError,AssertionError,subprocess.TimeoutExpired):
                        observed[role]="metrics_unavailable"
                if all(v=="verified" for v in observed.values()):
                    break
                if time.monotonic()>=deadline:
                    # Only fixed role names and closed outcome codes. No
                    # raw HTTP body, path, IP, credentials or command output.
                    for role in ROLES:
                        print("native integrity observation:",role,observed[role],flush=True)
                    raise AssertionError("native integrity scanner has no successful scan")
                time.sleep(2)
            print("PASS: real native role scanners published private successful integrity observations",flush=True)
            # Public authenticated vault onboarding. The synthetic opaque
            # envelope tests the real native transfer and full witness ACK,
            # not actual client passphrase/key creation.
            worker=sync_ip+":8385"
            raw_vault=b"GTMV\x01"+secrets.token_bytes(136)
            envelope={"ciphertext":base64.b64encode(raw_vault).decode()}
            token=updated["accessToken"]
            http(a,"/api/vault",401)
            renew_hosts()
            http(a,"/api/vault",404,token=token)
            renew_hosts()
            http(a,"/api/vault",400,{"ciphertext":"invalid"},token=token)
            prior_vault=witness.status(tenant)
            renew_hosts()
            stored=http(a,"/api/vault",200,envelope,token=token)
            assert stored=={**envelope,"replicated":True}
            vaulted=witness.status(tenant)
            assert vaulted["generation"]==prior_vault["generation"]+1
            assert verify(vaulted["accountLiveAnchor"],witness_pub)["vaultCreated"] is True
            renew_hosts()
            assert http(b,"/api/vault",200,token=token)==stored
            renew_hosts()
            assert http(b,"/api/vault",200,envelope,token=token)==stored
            assert witness.status(tenant)["anchor"]==vaulted["anchor"]
            renew_hosts()
            http(a,"/api/vault",409,
                {"ciphertext":base64.b64encode(raw_vault[:-1]+bytes([raw_vault[-1]^1])).decode()},token=token)
            for r in ROLES:
                assert repo_cmd(r,"show","refs/heads/gtm-vault:vault.enc")==raw_vault
                assert repo_cmd(r,"rev-parse","refs/heads/main").strip().decode()==final["refs"]["refs/heads/main"]
            renew_hosts()
            # Same existing private ciphertext queue: real authenticated
            # HTTP ACK only after both native Git refs agree. The synthetic
            # envelope contains no plaintext or user key.
            message={"id":uuid.uuid4().hex,"wrappedKey":secrets.token_hex(32),
                     "nonce":secrets.token_hex(12),"tag":secrets.token_hex(16),
                     "ciphertext":secrets.token_hex(48),"receivedUtc":"2026-12-19T00:00:00Z"}
            mail_id=hashlib.sha256(json.dumps(message,sort_keys=True).encode()).hexdigest()
            path="/mail/"+mail_id
            assert json.loads(private_worker(worker,path,200,key=server_key,body=message))==message
            assert json.loads(private_worker(worker,path,200,key=server_key,body=message))==message
            assert repo_cmd("sync","rev-parse","refs/heads/gtm-mail")==repo_cmd("history","rev-parse","refs/heads/gtm-mail")
            for r in ROLES:
                assert json.loads(repo_cmd(r,"show","refs/heads/gtm-mail:.gtmd/inbox/"+mail_id+".json"))==message
            usage=json.loads(private_worker(worker,"/usage",200,key=server_key))
            assert usage["quotaBytes"]==settings["quotaBytes"] and usage["freeBytes"]>usage["reserveBytes"]
            print("PASS: native authenticated public ciphertext vault with signed witness ACK, exact retry/conflict, dual Git encrypted mail ACK and immutable quota observation",flush=True)
            renew_hosts()
            for addr,key in ((client_addr,client_key),(server_addr,server_key)):
                options=st(addr,key,"config/options")
                options.update(globalAnnounceEnabled=False,localAnnounceEnabled=False,relaysEnabled=False,natEnabled=False)
                st(addr,key,"config/options",options,method="PUT")
            remote=st(server_addr,server_key,"config/defaults/device")
            remote.update(deviceID=client_id,name="disposable-client",addresses=["dynamic"],untrusted=False)
            st(server_addr,server_key,"config/devices",remote)
            remote=st(client_addr,client_key,"config/defaults/device")
            remote.update(deviceID=server_id,name="encrypted-server",addresses=["tcp://"+sync_ip+":22000"],untrusted=True)
            st(client_addr,client_key,"config/devices",remote)
            folder=st(server_addr,server_key,"config/folders/notes")
            assert folder["type"]=="receiveencrypted"
            folder["devices"]=[{"deviceID":server_id},{"deviceID":client_id}]
            st(server_addr,server_key,"config/folders/notes",folder,method="PUT")
            folder=st(client_addr,client_key,"config/defaults/folder")
            folder.update(id="notes",label="synthetic notes",path="/test/files",type="sendreceive",
                          devices=[{"deviceID":client_id},{"deviceID":server_id,"encryptionPassword":folder_password}])
            st(client_addr,client_key,"config/folders",folder)
            plaintext=("PRIVATE_GTMD_"+secrets.token_hex(24)+"\n").encode()
            note=client_root/"files"/"synthetic-note.md"
            note.write_bytes(plaintext)
            # The disposable runner is root with umask 077; the actual
            # Syncthing client runs as 1000 and must own the source note.
            os.chown(note,1000,1000)
            assert note.stat().st_uid==1000 and note.stat().st_mode & 0o400
            deadline=time.monotonic()+240
            while True:
                renew_hosts()
                heads={r:repo_cmd(r,"rev-parse","refs/heads/main").strip() for r in ROLES}
                if heads["sync"]==heads["history"] and heads["sync"].decode()!=final["refs"]["refs/heads/main"]:
                    break
                assert time.monotonic()<deadline,"encrypted sync/HTTPS push did not converge"
                time.sleep(2)
            for r in ROLES:
                tree=repo_cmd(r,"ls-tree","-r","--name-only",heads[r].decode())
                assert tree and b"synthetic-note.md" not in tree
                archive=repo_cmd(r,"archive","--format=tar",heads[r].decode())
                assert plaintext.strip() not in archive
                cipher=client_root/("cipher-"+r)
                cipher.mkdir(mode=0o755)
                with tarfile.open(fileobj=BytesIO(archive)) as tar:
                    tar.extractall(cipher,filter="data")
                (cipher/".stfolder").mkdir(exist_ok=True)
                for base,dirs,files in os.walk(cipher):
                    os.chmod(base,0o755)
                    for name in files:
                        os.chmod(Path(base)/name,0o644)
                restored=client_root/("restored-"+r)
                restored.mkdir(mode=0o700)
                os.chown(restored,1000,1000)
                renew_hosts()
                run("podman","run","--rm","--pull=never","--network","none","--user","1000:1000",
                    "--entrypoint","syncthing","-v",str(cipher)+":/cipher:ro","-v",str(restored)+":/plain",
                    sync_image_id,"decrypt","--folder-id","notes","--password="+folder_password,"--to=/plain","/cipher",
                    timeout=45)
                assert (restored/"synthetic-note.md").read_bytes()==plaintext
            # Sustain the actual process across at least one full original
            # lease lifetime and verify independently advancing sequences.
            while time.monotonic()-started_live<70:
                renew_hosts()
                time.sleep(2)
            renew_hosts()
            for r in ROLES:
                assert witness.status(tenant)["writerFence"]["leases"][r]["sequence"]>first_sequences[r]
                pod=obj("-n",tenant,"get","pod",r+"-0")
                assert pod["status"]["containerStatuses"][0]["restartCount"]==0
            print("PASS: real receiveencrypted client transfer, matching ciphertext Git on both native writer Pods, independent decryptions and sustained scoped permit renewal; no public routing enabled",flush=True)
            # Existing public auth remains usable against unchanged
            # committed tenant.json.age after live encrypted main advances.
            # Both original role hosts independently decrypt it from their
            # actual mounted running repository, without root Git.
            renew_hosts()
            assert http(a,"/api/account",200,token=updated["accessToken"])==view
            renew_hosts()
            assert http(b,"/api/auth/login",200,{**login,"password":after_cancel_password})["account"]==view
            renew_hosts()
            http(a,"/api/auth/login",401,{**login,"password":password})
            print("PASS: live account login and read on both real APIs after encrypted main advances; account mutation and routing remain blocked",flush=True)
            # Independently review and commit the exact FULL append-only
            # refs of the actual running pair, including vault and inbox.
            # The old consumption and strict startup identity stay immutable.
            prior=witness.status(tenant)
            anchor_args=[*project_args[:project_args.index("--prepare-writer-runtime-config")],"--anchor-live-append"]
            append_input={"consumptionDigest":permit_input["consumptionDigest"],"expectedGeneration":prior["generation"],
                          "expectedAnchorDigest":prior["anchorDigest"]}
            assert operation(anchor_args,{**append_input,"expectedAnchorDigest":"0"*64})["state"]=="blocked"
            renew_hosts()
            appended=operation(anchor_args,append_input)
            assert appended.get("state")=="account_live_anchor_verified",appended.get("reason")
            after=witness.status(tenant)
            assert after["generation"]==prior["generation"]+1 and after["anchor"]==appended["anchor"]
            assert after["accountAdmissionConsumed"]==prior["accountAdmissionConsumed"]
            assert after["accountWatermark"]==prior["accountWatermark"] and after["writerFence"]["writers"]==prior["writerFence"]["writers"]
            for r in ROLES:
                lines=repo_cmd(r,"for-each-ref","--format=%(refname) %(objectname)").decode().splitlines()
                assert dict(line.split(" ") for line in lines)==after["refs"]
            assert operation(anchor_args,append_input)["state"]=="account_live_anchor_already_advanced"
            renew_hosts()
            assert http(a,"/api/account",200,token=updated["accessToken"])==view
            renew_hosts()
            print("PASS: existing native dual append-only witness CAS advanced main/mail anchor preserving vault with same running writers, account watermark and live permits; public routing remains disabled",flush=True)

            # Existing witness reservation, exact native protected refs on
            # both original mounted repositories, and dual verified CAS.
            retention_args=[*project_args[:project_args.index("--prepare-writer-runtime-config")],"--confirm-live-retention"]
            hold_id=uuid.uuid4().hex
            ref="refs/gtmd/protected/retention-"+hold_id
            retention_input={"consumptionDigest":permit_input["consumptionDigest"],"expectedGeneration":after["generation"],
                             "expectedAnchorDigest":after["anchorDigest"],"holdId":hold_id}
            renew_hosts()
            protected=operation(retention_args,retention_input)
            assert protected.get("state")=="account_retention_dual_anchored",protected.get("reason")
            hold=protected["hold"]
            assert hold["ref"]==ref and hold["oid"]==after["refs"]["refs/heads/main"]
            assert hold["confirmedGeneration"]==after["generation"]+1
            assert hold["notBeforeUnix"]-hold["protectedSinceUnix"]==7*86400
            assert hold["purgeAllowed"] is False and hold["independentRetentionVerified"] is False
            latest=witness.status(tenant)
            assert latest["generation"]==after["generation"]+1 and latest["anchor"]==protected["anchor"]
            assert latest["refs"]=={**after["refs"],ref:hold["oid"]}
            assert latest["accountAdmissionConsumed"]==after["accountAdmissionConsumed"]
            for role in ROLES:
                lines=repo_cmd(role,"for-each-ref","--format=%(refname) %(objectname)").decode().splitlines()
                assert dict(line.split(" ") for line in lines)==latest["refs"]
            assert operation(retention_args,retention_input)==protected
            assert operation(retention_args,{**retention_input,"holdId":uuid.uuid4().hex})["state"]=="blocked"
            renew_hosts()
            assert http(a,"/api/account",200,token=updated["accessToken"])==view
            print("PASS: native original-pair retention ref CAS and dual signed anchor; exact lost ACK, seven-day logical hold, no purge",flush=True)
            # Public Git-mode account reads the independently measured
            # logical size of the signed generation, including retained
            # roots exactly once and excluding mail/vault/config objects.
            renew_hosts()
            http(a,"/api/storage/logical-history",401)
            usage=http(a,"/api/storage/logical-history",200,token=updated["accessToken"])
            assert usage["generation"]==latest["generation"]
            assert usage["representation"]=="git-ciphertext-blob-bytes" and usage["admissionEnforced"] is False
            assert usage["logicalHistoryBytes"]>0 and usage["blobCount"]>0
            assert usage["quotaBytes"]==view["quotaBytes"] and usage["overQuota"]==(usage["logicalHistoryBytes"]>view["quotaBytes"])
            renew_hosts()
            assert http(b,"/api/storage/logical-history",200,token=updated["accessToken"])==usage
            # The disposable native fixture may inspect its synthetic data
            # directly. Check real Git object sizes of the exact signed roots.
            object_ids=repo_cmd("history","rev-list","--objects","--no-object-names",hold["oid"],latest["refs"]["refs/heads/main"]).decode().splitlines()
            billed=0
            for oid in set(object_ids):
                if repo_cmd("history","cat-file","-t",oid).strip()==b"blob":
                    billed+=int(repo_cmd("history","cat-file","-s",oid))
            assert usage["logicalHistoryBytes"]==billed
            print("PASS: authenticated logical-history accounting from both APIs and independent real native Git roots; no quota-admission claim",flush=True)

            for name in containers:
                run("docker","exec",name,"test","!","-e","/app/data/forbidden.sqlite")
            print("PASS: actual HTTP, two API processes, dual native Git/age/LVM, SSH, mTLS, quorum, SMTP recovery, password change and session invalidation; no SQLite; native first writer epoch",flush=True)
        except Exception:
            # Closed diagnostics only: actual phase, container reason and
            # structured startup/fence codes. Never dump a Pod spec, Secret,
            # full service logs or arbitrary SSH/Git subprocess output.
            for role in (ROLES if "tenant" in locals() else ()):
                try:
                    pod=obj("-n",tenant,"get","pod",role+"-0")
                    status=pod.get("status",{})
                    phase=status.get("phase")
                    if phase in ("Pending","Running","Succeeded","Failed","Unknown"):
                        print("native writer:",role,phase,flush=True)
                    for container in status.get("containerStatuses",[]):
                        for state in ("waiting","terminated"):
                            v=container.get("state",{}).get(state,{})
                            if v.get("reason") in ("ContainerCreating","CrashLoopBackOff","ImagePullBackOff",
                                    "ErrImagePull","CreateContainerConfigError","Error","Completed","OOMKilled"):
                                print("native writer:",role,state,v["reason"],v.get("exitCode"),flush=True)
                    for extra in ((),("--previous",)):
                        raw=k("-n",tenant,"logs",role+"-0",*extra,check=False).decode(errors="replace")
                        for line in raw.splitlines():
                            if not line.startswith("{"):
                                continue
                            try:
                                event=json.loads(line)
                            except ValueError:
                                continue
                            if not isinstance(event,dict):
                                continue
                            if event.get("state") in ("startup_preflight_verified","history_startup_preflight_verified"):
                                print("native writer:",role,event["state"],flush=True)
                            reason=event.get("reason")
                            kind=event.get("event")
                            if kind=="gtmd_git_integrity" and event.get("role")==role:
                                scan_state=event.get("state")
                                if scan_state in ("scanning","verified","unverified","degraded","watchdog"):
                                    print("native integrity scan:",role,scan_state,flush=True)
                                if reason in ("refs_changed_during_scan","packs_changed_during_scan","main_missing",
                                              "repository_missing","external_or_incomplete_object_store","partial_clone",
                                              "pack_index_mismatch","invalid_ref","manifest_mismatch","scan_timeout",
                                              "git_for-each-ref_failed","git_fsck_failed","git_verify-pack_failed",
                                              "OSError","PermissionError","UnicodeDecodeError","FileNotFoundError",
                                              "never_verified","scanner_stalled","corruption_or_scan_failure",
                                              "status_missing_or_invalid","invalid_status","verification_overdue","within_budget"):
                                    print("native integrity scan reason:",role,reason,flush=True)
                            if (kind in ("gtmd_sync_startup","gtmd_history_startup","gtmd_writer_guard","gtmd_sync_entrypoint")
                                    and isinstance(reason,str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,100}",reason)):
                                print("native writer:",role,kind,reason,flush=True)
                except (RuntimeError,ValueError,TypeError,KeyError,subprocess.TimeoutExpired):
                    pass
            for name in containers:
                log = subprocess.run(["docker","logs",name],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
                logs = log.stdout.decode(errors="replace")
                for reason in re.findall(r"Account coordinator blocked: ([a-z][a-z0-9_]{0,100})",logs):
                    print("account coordinator:",reason,flush=True)
            raise


if __name__ == "__main__":
    if sys.argv[1:2] == ["--role-host-namespace"]:
        role_host_namespace(*sys.argv[2:])
        raise SystemExit(1)
    p = argparse.ArgumentParser()
    p.add_argument("--endpoint",action="append",required=True)
    main(p.parse_args().endpoint)
