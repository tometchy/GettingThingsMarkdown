#!/usr/bin/env python3
"""Real OpenSSH forced command and bounded coordinator sessions (CI only).

No host is contacted outside this ephemeral runner. The forced program is
a JSON transport fixture, not a physical replica or account service.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"server/integrity"),str(ROOT/"server/storage-controller")]
from account_coordinator import call_host_request, host_command, source_session
from recovery_crypto import RecoveryError
from account_ssh_install import install
from account_host import existing_identity, host_io_reason


def run(*args,check=True,input=None):
    return subprocess.run(args,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=30,check=check)


def main():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true"
    with tempfile.TemporaryDirectory(prefix="gtmd-ssh-ci-",dir="/run") as tmp:
        root=Path(tmp)
        # Native missing-file failure: the reason exposes only the static
        # source location and errno, never the missing private path.
        try:
            existing_identity(root,"gtm-"+"a"*32,".pem")
        except OSError as exc:
            reason=host_io_reason(exc)
            assert reason.startswith("account_host_io_failed_startup_mounts_l")
            assert reason.endswith("_enoent") and str(root) not in reason
        else:
            raise AssertionError("missing role identity accepted")
        for name in ("host","client","wrong"):
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(root/name))
        # Exercise the actual root-only installer, with a tiny account_host
        # transport fixture at the installed code path. Native Git/age and
        # volume operations are covered in the separate existing tests.
        code=root/"code"
        integrity=code/"server/integrity"
        integrity.mkdir(parents=True)
        (code/"server/storage-controller").mkdir()
        forced=integrity/"account_host.py"
        forced.write_text("""import json, os, sys
assert os.environ.get("PATH") == "/usr/sbin:/usr/bin:/sbin:/bin"
assert "SSH_ORIGINAL_COMMAND" not in os.environ
assert "--pool-inventory" in sys.argv and "--bootstrap-inventory" in sys.argv
assert "--replica-key-root" in sys.argv
request=json.loads(sys.stdin.buffer.readline())
if request["action"] in ("reject","io-reject","unsafe-io-reject","unsafe-reject","malformed-reject"):
    reason={"reject":"account_pool_vg_mismatch",
            "io-reject":"account_host_io_failed_account_volume_l42_enoent",
            "unsafe-io-reject":"account_host_io_failed_account_volume_l42_secret_should_not_be_logged"
           }.get(request["action"],"secret_should_not_be_logged")
    result={"state":"blocked","reason":reason,"activationAllowed":False}
    if request["action"]=="malformed-reject":
        result["extra"]="secret_should_not_be_logged"
    print(json.dumps(result),flush=True)
    sys.exit(1)
print(json.dumps({"action":request["action"],"proof":"fixture"}),flush=True)
if request["action"]=="bootstrap-source":
    if sys.stdin.buffer.read(1):
        sys.exit(1)
""")
        cfg=root/"config"
        cfg.mkdir(mode=0o700)
        (cfg/"keys").mkdir(mode=0o700)
        for name in ("storage.json","pool.json","bootstrap.json","authority.pem",
                     "kube.ca","kube.token","witness.ca","witness.crt","witness.key"):
            (cfg/name).write_text("fixture")
            (cfg/name).chmod(0o600)
        args=(cfg,code,root/"client.pub","https://kube.example",
              "https://witness.example","/run/containerd/containerd.sock")
        install(*args)
        authorized=cfg/"authorized_keys"
        wrapper=cfg/"gtmd-account-host"
        original=authorized.read_bytes()
        assert wrapper.stat().st_mode & 0o777 == 0o700
        assert authorized.stat().st_mode & 0o777 == 0o600
        install(*args)
        assert authorized.read_bytes()==original
        wrong=(cfg,code,root/"wrong.pub",*args[3:])
        try:
            install(*wrong)
        except ValueError as exc:
            assert str(exc)=="account_ssh_key_conflict"
        else:
            raise AssertionError("unapproved replacement of coordinator key")
        assert authorized.read_bytes()==original
        # Existing wrapper is immutable to the installer, even on key rotation.
        try:
            install(*args[:-1],"/run/different.sock")
        except ValueError as exc:
            assert str(exc)=="account_ssh_wrapper_conflict"
        else:
            raise AssertionError("unexpected command replacement")
        assert authorized.read_bytes()==original
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        known=root/"known_hosts"
        known.write_text("[127.0.0.1]:"+str(port)+" "+(root/"host.pub").read_text())
        conf=root/"sshd_config"
        conf.write_text("\n".join(["Port "+str(port),"ListenAddress 127.0.0.1",
            "HostKey "+str(root/"host"),"PidFile "+str(root/"pid"),
            "AuthorizedKeysFile "+str(authorized),"PermitRootLogin forced-commands-only",
            "PasswordAuthentication no","KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes","UsePAM yes","StrictModes yes",
            "AllowUsers root","PermitTTY no","AllowTcpForwarding no",
            "X11Forwarding no","AllowAgentForwarding no","PermitTunnel no","PermitUserEnvironment no"])+"\n")
        Path("/run/sshd").mkdir(mode=0o755,exist_ok=True)
        run("/usr/sbin/sshd","-t","-f",str(conf))
        with subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(conf)],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as server:
            try:
                deadline=time.monotonic()+10
                while True:
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.5):
                            break
                    except OSError:
                        assert server.poll() is None and time.monotonic()<deadline
                        time.sleep(.1)
                host={"destination":"root@127.0.0.1","identityFile":str(root/"client"),
                      "knownHostsFile":str(known),"port":port}
                with source_session(host,{"action":"bootstrap-source"}) as proof:
                    assert proof=={"action":"bootstrap-source","proof":"fixture"}
                    assert call_host_request(host,{"action":"bootstrap-target"})=={
                        "action":"bootstrap-target","proof":"fixture"}
                # Native SSH exit 1 with a closed known reason is diagnosable;
                # unrecognized or non-closed stdout cannot become a log code.
                for action,expected in (("reject","host_account_pool_vg_mismatch"),
                        ("io-reject","host_account_host_io_failed_account_volume_l42_enoent"),
                        ("unsafe-io-reject","account_host_command_failed"),
                        ("unsafe-reject","account_host_command_failed"),
                        ("malformed-reject","account_host_command_failed")):
                    try:
                        call_host_request(host,{"action":action})
                    except RecoveryError as exc:
                        assert str(exc)==expected
                    else:
                        raise AssertionError("blocked host accepted")
                    try:
                        with source_session(host,{"action":action}):
                            raise AssertionError("blocked source accepted")
                    except RecoveryError as exc:
                        assert str(exc)==(expected if action in ("reject","io-reject") else "account_source_command_failed")
                # A client-supplied command is refused by the fixed program;
                # a shell or alternate command is never invoked.
                assert run(*host_command(host),"echo GTMD-UNRESTRICTED",check=False,
                           input=b"{}\n").returncode!=0
                known.write_text("[127.0.0.1]:"+str(port)+" "+(root/"wrong.pub").read_text())
                try:
                    call_host_request(host,{"action":"bootstrap-target"})
                except RecoveryError as exc:
                    assert str(exc)=="account_host_command_failed"
                else:
                    raise AssertionError("incorrect SSH host key accepted")
                known.write_text("[127.0.0.1]:"+str(port)+" "+(root/"host.pub").read_text())
                # Rotation compares the exact old authorized line, does not
                # change the wrapper, and revokes the old transport key.
                install(*wrong,previous=root/"client.pub")
                install(*wrong,previous=root/"client.pub")
                try:
                    call_host_request(host,{"action":"bootstrap-target"})
                except RecoveryError as exc:
                    assert str(exc)=="account_host_command_failed"
                else:
                    raise AssertionError("old transport key still accepted")
                rotated={**host,"identityFile":str(root/"wrong")}
                assert call_host_request(rotated,{"action":"bootstrap-target"})=={
                    "action":"bootstrap-target","proof":"fixture"}
                print("PASS: installed restricted OpenSSH wrapper, bounded sessions, command override, wrong host key and old transport key denied.")
            finally:
                server.terminate()
                server.wait(timeout=10)


if __name__=="__main__":
    main()
