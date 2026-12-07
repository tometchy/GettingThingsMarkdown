#!/usr/bin/env python3
"""Install one role's fixed account_host command for existing OpenSSH.

Root-only, no daemon, no sshd_config edits, no tenant data. The operator
selects a dedicated AuthorizedKeysFile on the role host. A differing key
requires explicit compare-and-replace; never append an unrestricted key.
"""
import argparse
import base64
import fcntl
import os
from pathlib import Path
import re
import stat
import tempfile
from urllib.parse import urlsplit


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def trusted(path, *, directory=False, private=False):
    p = Path(path)
    require(p.is_absolute() and p == p.resolve(strict=True),
            "account_ssh_untrusted_path")
    for parent in p.parents:
        s = parent.stat()
        require(s.st_uid == 0 and not s.st_mode & 0o022,
                "account_ssh_untrusted_directory")
    s = p.stat()
    require(s.st_uid == 0 and not s.st_mode & (0o077 if private else 0o022)
            and (stat.S_ISDIR(s.st_mode) if directory else
                 stat.S_ISREG(s.st_mode) and s.st_nlink == 1),
            "account_ssh_untrusted_file")
    return p


def public_key(path):
    p = trusted(path)
    require(p.stat().st_size <= 4096, "account_ssh_invalid_public_key")
    fields = p.read_text(encoding="ascii").strip().split()
    require(len(fields) >= 2 and fields[0] == "ssh-ed25519"
            and len(p.read_text(encoding="ascii").strip().splitlines()) == 1,
            "account_ssh_invalid_public_key")
    raw = base64.b64decode(fields[1], validate=True)
    require(len(raw) == 51 and raw[:19] == bytes.fromhex(
            "0000000b7373682d6564323535313900000020")
            and base64.b64encode(raw).decode() == fields[1],
            "account_ssh_invalid_public_key")
    return " ".join(fields[:2])


def endpoint(value):
    u = urlsplit(value)
    require(u.scheme == "https" and u.hostname and not u.username
            and not u.password and not u.query and not u.fragment
            and not any(c.isspace() for c in value),
            "account_ssh_invalid_endpoint")
    return value


def fixed_wrapper(root, code, kube, witness, cri):
    require(Path(cri).is_absolute(), "account_ssh_invalid_cri_socket")
    integrity = trusted(code / "server/integrity", directory=True)
    controller = trusted(code / "server/storage-controller", directory=True)
    # The privileged interpreter imports from these installed directories,
    # never from a developer checkout or a user-controlled PYTHONPATH.
    for directory in (integrity, controller):
        require(re.fullmatch(r"/[A-Za-z0-9_./-]+",str(directory)),
                "account_ssh_invalid_code_path")
        # Python can load bytecode and packages as well as .py files.
        for parent, directories, files in os.walk(directory, followlinks=False):
            for name in directories:
                trusted(Path(parent)/name,directory=True)
            for name in files:
                trusted(Path(parent)/name)
    program = trusted(integrity / "account_host.py")
    fields = {
        "inventory": "storage.json", "pool-inventory": "pool.json",
        "bootstrap-inventory": "bootstrap.json", "authority-key": "authority.pem",
        "kube-ca": "kube.ca", "kube-token": "kube.token",
        "witness-ca": "witness.ca", "witness-cert": "witness.crt",
        "witness-key": "witness.key",
    }
    args = ["/usr/bin/python3", "-s", "-B", str(program),
            "--kube-endpoint", endpoint(kube), "--witness-endpoint", endpoint(witness),
            "--cri-socket", cri, "--replica-key-root",
            str(trusted(root / "keys", directory=True, private=True)),
            "--apply-development-enrollment", "--prepare-development-volumes"]
    for flag, name in fields.items():
        args.extend(("--" + flag, str(trusted(root / name,
                    private=flag in ("authority-key", "kube-token", "witness-key")))))
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
           "PYTHONPATH": str(integrity) + ":" + str(controller)}
    return ("#!/usr/bin/python3 -I\nimport os\nimport sys\n"
            "if len(sys.argv) != 1 or os.environ.get('SSH_ORIGINAL_COMMAND'):\n"
            "    sys.exit(1)\n"
            f"os.execve('/usr/bin/python3', {args!r}, {env!r})\n").encode()


def existing(path, mode):
    if not path.exists() and not path.is_symlink():
        return None
    p = trusted(path, private=True)
    require(stat.S_IMODE(p.stat().st_mode) == mode and p.stat().st_size <= 65536,
            "account_ssh_existing_file_invalid")
    return p.read_bytes()


def publish(path, data, mode, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ssh-install-",
                                     delete=False) as tmp:
        name = Path(tmp.name)
        try:
            os.fchmod(tmp.fileno(), mode)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            if replace:
                os.replace(name, path)
            else:
                os.link(name, path, follow_symlinks=False)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            name.unlink(missing_ok=True)


def install(root, code, key, kube, witness, cri, previous=None):
    require(os.geteuid() == 0, "account_ssh_root_required")
    root = trusted(root, directory=True, private=True)
    code = trusted(code, directory=True)
    # OpenSSH's forced command goes through the account's shell. Use only a
    # fixed absolute command path without shell/authorized_keys metacharacters.
    wrapper = root / "gtmd-account-host"
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(wrapper)),
            "account_ssh_invalid_command_path")
    authorized = root / "authorized_keys"
    script = fixed_wrapper(root, code, kube, witness, cri)
    def entry(keypath):
        return (f'restrict,command="{wrapper}" {public_key(keypath)} gtmd-account\n').encode()
    desired = entry(key)
    expected = entry(previous) if previous is not None else None
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old_script = existing(wrapper, 0o700)
        old_auth = existing(authorized, 0o600)
        require(old_script in (None, script), "account_ssh_wrapper_conflict")
        require(old_auth in (None, desired) if previous is None
                else old_auth in (expected, desired),
                "account_ssh_key_conflict")
        require(old_auth is None or old_script == script,
                "account_ssh_wrapper_missing")
        if old_script is None:
            publish(wrapper, script, 0o700)
        if old_auth != desired:
            publish(authorized, desired, 0o600, replace=old_auth is not None)
    finally:
        os.close(fd)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("config-root", "code-root", "coordinator-public-key",
                 "kube-endpoint", "witness-endpoint", "cri-socket"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--previous-public-key", help="Explicit rotation of this role's transport key")
    a = p.parse_args()
    try:
        install(a.config_root, a.code_root, a.coordinator_public_key,
                a.kube_endpoint, a.witness_endpoint, a.cri_socket, a.previous_public_key)
    except (OSError, ValueError, UnicodeError) as exc:
        # Never echo credential paths, endpoint values or key content.
        print("account_ssh_install_blocked:", str(exc) if type(exc) is ValueError
              and str(exc).startswith("account_ssh_") else type(exc).__name__)
        return 1
    print("account_ssh_files_installed; verify existing sshd configuration before use")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
