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


def run(*args,check=True,input=None):
    return subprocess.run(args,input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          timeout=30,check=check)


def main():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true"
    with tempfile.TemporaryDirectory(prefix="gtmd-ssh-ci-",dir="/run") as tmp:
        root=Path(tmp)
        for name in ("host","client","wrong"):
            run("ssh-keygen","-q","-t","ed25519","-N","","-f",str(root/name))
        forced=root/"forced.py"
        forced.write_text("""import json, os, sys
if os.environ.get("SSH_ORIGINAL_COMMAND"):
    sys.exit(1)
request=json.loads(sys.stdin.buffer.readline())
print(json.dumps({"action":request["action"],"proof":"fixture"}),flush=True)
if request["action"]=="bootstrap-source":
    if sys.stdin.buffer.read(1):
        sys.exit(1)
""")
        authorized=root/"authorized_keys"
        authorized.write_text('restrict,command="/usr/bin/python3 -B '+str(forced)+'" '+
                              (root/"client.pub").read_text())
        authorized.chmod(0o600)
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
                print("PASS: actual restricted OpenSSH source session, independent target call, command override and wrong host key denied.")
            finally:
                server.terminate()
                server.wait(timeout=10)


if __name__=="__main__":
    main()
