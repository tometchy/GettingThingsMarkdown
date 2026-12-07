#!/usr/bin/env python3
"""One-shot private final allocation and independent host enrollment.

Native static binder -> role host SSH forced command -> existing witness
account-enroll -> role-local bootstrap -> witness anchor. Account snapshot
is transient; no replica private keys, new service or store.
Trusted infrastructure config only; never expose this command to clients.
"""
import argparse
from contextlib import contextmanager
import selectors
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from account_alias import check_alias
from anchored_git import current
from account_allocator import reconcile, reservation_guard
from controller import inventory
from kube_client import Kube, ApiError
from recovery_crypto import RecoveryError, canonical, decode, read, verify, digest, MAX
from recovery_witness import TENANT, require, account_watermark
from witness_client import Client

ROLES = ("sync", "history")
DESTINATION = re.compile(r"[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*\Z")


def trust_file(value, *, private=False):
    p = Path(value)
    uid = os.geteuid()
    require(p.is_absolute() and p == p.resolve(strict=True)
            and all(parent.stat().st_uid in (0,uid) and not parent.stat().st_mode & 0o022
                    for parent in p.parents), "account_coordinator_untrusted_path")
    s = p.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid in (0,uid)
            and not s.st_mode & (0o077 if private else 0o022),
            "account_coordinator_untrusted_file")
    return str(p)


def host_command(host):
    require(isinstance(host,dict) and set(host) in ({"destination","identityFile","knownHostsFile"},
                                                    {"destination","identityFile","knownHostsFile","port"})
            and type(host.get("port",22)) is int and 1<=host.get("port",22)<=65535
            and isinstance(host["destination"],str) and DESTINATION.fullmatch(host["destination"]),
            "invalid_account_host_transport")
    key = trust_file(host["identityFile"],private=True)
    known = trust_file(host["knownHostsFile"])
    # No shell command, agent, interactive login, forwarding, user config,
    # automatic host trust or password fallback. The authorized_keys entry
    # MUST restrict this key to the host's fixed account_host command.
    return ["ssh","-F","/dev/null","-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes",
            "-o","StrictHostKeyChecking=yes","-o","UserKnownHostsFile="+known,
            "-o","GlobalKnownHostsFile=/dev/null","-o","ConnectTimeout=10",
            "-o","ServerAliveInterval=10","-o","ServerAliveCountMax=2",
            "-o","ClearAllForwardings=yes","-o","ForwardAgent=no",
            "-o","PasswordAuthentication=no","-o","KbdInteractiveAuthentication=no",
            "-p",str(host.get("port",22)),"-i",key,"--",host["destination"]]


def call_host_request(host, request):
    p = subprocess.run(host_command(host), input=canonical(request)+b"\n",
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}, timeout=180)
    require(p.returncode == 0 and len(p.stdout) <= MAX, "account_host_command_failed")
    return decode(p.stdout)


def call_host(host, tenant, alias):
    return call_host_request(host,{"tenant":tenant,"alias":alias})


@contextmanager
def source_session(host, request):
    """A bounded SSH session keeps the source host lock and upload-pack alive."""
    raw=canonical(request)+b"\n"
    require(len(raw)<=MAX,"account_bootstrap_request_too_large")
    with subprocess.Popen(host_command(host),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}) as proc:
        try:
            # Write request and read the single proof line without an
            # unbounded pipe wait. Leave stdin open until B has finished.
            deadline=time.monotonic()+180
            os.set_blocking(proc.stdin.fileno(),False)
            os.set_blocking(proc.stdout.fileno(),False)
            received=bytearray()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdin,selectors.EVENT_WRITE)
                sel.register(proc.stdout,selectors.EVENT_READ)
                sent=0
                while b"\n" not in received:
                    left=deadline-time.monotonic()
                    require(left>0,"account_source_proof_timeout")
                    for key,_ in sel.select(left):
                        if key.fileobj is proc.stdin:
                            sent+=os.write(proc.stdin.fileno(),raw[sent:])
                            if sent==len(raw):
                                sel.unregister(proc.stdin)
                        else:
                            chunk=os.read(proc.stdout.fileno(),65536)
                            require(bool(chunk),"account_source_command_failed")
                            received.extend(chunk)
                            require(len(received)<=MAX,"account_source_proof_too_large")
                require(sent==len(raw) and received.endswith(b"\n") and received.count(b"\n")==1,
                        "invalid_account_source_response")
            yield decode(bytes(received))
            proc.stdin.close()
            require(proc.wait(timeout=180)==0,"account_source_command_failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def match_claim(claim, role, tenant, alias, binding):
    require(isinstance(claim,dict) and claim.get("kind") == "account_repo_allocation"
            and claim.get("tenant") == tenant and claim.get("alias") == alias
            and claim.get("role") == role and claim.get("emptyBareGit") is True
            and claim.get("writersAbsent") is True
            and all(claim.get(k) == binding[k] for k in ("cloud","nodeUid","pvcUid")),
            "account_host_proof_binding_mismatch")


def existing_enrollment(status, tenant, alias, bindings=None):
    e = status.get("accountEnrollment")
    require(status.get("tenant") == tenant and status.get("activationAllowed") is False
            and isinstance(e,dict) and e.get("alias") == alias
            and set(e.get("allocations",{})) == set(ROLES), "account_enrollment_conflict")
    if bindings is not None:
        for role in ROLES:
            match_claim(e["allocations"][role],role,tenant,alias,bindings[role+"-data"])
    require(type(status.get("generation")) is int and status["generation"] >= 0
            and status.get("writerFence") is None, "account_enrollment_not_pre_writer")
    if status["generation"] > 0:
        require(status.get("accountBootstrapAlias") == alias
                and status.get("accountWatermark") is not None, "account_bootstrap_not_anchored")
    return {"tenant":tenant,"state":"account_trust_enrolled","generation":status["generation"],
            "trustDigest":status["trustDigest"],"activationAllowed":False}


def enroll(kube, alias_client, coordinator, storage, cfg, tenant, alias,
           *, clock=time.time, remote=call_host):
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant), "invalid_account_tenant")
    check_alias(alias)
    require(isinstance(cfg,dict) and set(cfg) == {"storageClass","clouds","requests","hosts"},
            "invalid_account_coordinator_inventory")
    request = {"action":"status","tenant":tenant}
    reservation = alias_client.call({"action":"alias-status","alias":alias})
    require(reservation.get("tenant") == tenant, "account_enrollment_reservation_mismatch")
    status = coordinator.call(request,missing_ok=True)
    if status is not None and reservation.get("state") == "bound":
        return existing_enrollment(status,tenant,alias)
    initial = reservation_guard(alias_client,tenant,alias,clock())
    def allocate(apply):
        return reconcile(kube,alias_client,storage,cfg["storageClass"],tenant,alias,
                         cfg["clouds"],cfg["requests"],apply=apply,clock=clock)
    allocation = allocate(status is None)
    if allocation["state"] != "allocated":
        require(status is None, "account_enrolled_allocation_changed")
        return allocation
    bindings = allocation["bindings"]
    if status is not None:
        return existing_enrollment(status,tenant,alias,bindings)
    hosts = {role:cfg["hosts"][bindings[role+"-data"]["nodeUid"]] for role in ROLES}
    require(hosts["sync"]["destination"] != hosts["history"]["destination"]
            and hosts["sync"]["identityFile"] != hosts["history"]["identityFile"],
            "account_hosts_not_independent")
    # Validate both pinned transports before either host can be invoked.
    for host in hosts.values():
        host_command(host)
    def guard():
        require(reservation_guard(alias_client,tenant,alias,clock()) == initial
                and allocate(False) == allocation, "account_enrollment_allocation_changed")
    proofs = {}
    for role in ROLES:
        guard()
        proof = remote(hosts[role],tenant,alias)
        require(isinstance(proof,dict) and set(proof) == {"payload","signature"},
                "invalid_account_host_proof")
        match_claim(proof["payload"],role,tenant,alias,bindings[role+"-data"])
        proofs[role] = proof
    guard()
    # Existing witness verifies BOTH Ed25519 signatures against independent
    # pinned authorities before the signed/watermarked genesis CAS.
    result = coordinator.call({"action":"account-enroll","tenant":tenant,
                               "alias":alias,"allocations":proofs})
    confirmed = existing_enrollment(coordinator.call(request),tenant,alias,bindings)
    require(result == confirmed, "account_enrollment_outcome_uncertain")
    return confirmed


def enrolled_hosts(status,cfg):
    claims=status["accountEnrollment"]["allocations"]
    hosts={role:cfg["hosts"][claims[role]["nodeUid"]] for role in ROLES}
    require(hosts["sync"]["destination"]!=hosts["history"]["destination"]
            and hosts["sync"]["identityFile"]!=hosts["history"]["identityFile"],
            "account_hosts_not_independent")
    for host in hosts.values():
        host_command(host)
    return hosts


def read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,*,receive=call_host_request):
    """Compare independently decrypted snapshots with the same signed watermark."""
    from tenant_config import validate_account, validate_technical
    before=current(coordinator,witness_public,tenant,include_account_watermark=True)
    status=coordinator.call({"action":"status","tenant":tenant})
    enrollment=existing_enrollment(status,tenant,alias)
    watermark=before[1]["accountWatermark"]
    require(enrollment["generation"]==before[1]["generation"] and watermark is not None
            and before[1]["accountBootstrapAlias"]==alias
            and status["trustDigest"]==before[1]["trustDigest"],"account_read_state_changed")
    def bound():
        state=alias_client.call({"action":"alias-status","alias":alias})
        require(state.get("tenant")==tenant and state.get("state")=="bound"
                and state.get("routingAllowed") is False,"account_read_alias_mismatch")
        return state
    reservation=bound()
    hosts=enrolled_hosts(status,cfg)
    records=[]
    for role in ROLES:
        record=receive(hosts[role],{"action":"read","tenant":tenant,"alias":alias})
        require(isinstance(record,dict) and record.get("tenant")==tenant
                and record.get("routingAlias")==alias and record.get("version")==watermark["version"]
                and digest(record)==watermark["recordDigest"],"account_read_watermark_mismatch")
        validate_account(record["account"])
        validate_technical(record["technical"])
        records.append(record)
    require(records[0]==records[1] and bound()==reservation
            and current(coordinator,witness_public,tenant,include_account_watermark=True)==before
            and coordinator.call({"action":"status","tenant":tenant})==status,
            "account_read_state_changed")
    return records[0]


def bootstrap(kube,alias_client,coordinator,storage,cfg,tenant,alias,witness_public,
              technical,account,*,clock=time.time,remote=call_host,
              open_source=source_session,receive=call_host_request):
    """Allocate, enroll, stage A, independently receive B, then commit one anchor."""
    from tenant_config import validate_initial_account, validate_technical
    validate_initial_account(account)
    validate_technical(technical)
    enrolled=enroll(kube,alias_client,coordinator,storage,cfg,tenant,alias,clock=clock,remote=remote)
    if enrolled["state"]!="account_trust_enrolled":
        return enrolled
    if enrolled["generation"]>0:
        record=read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,receive=receive)
        require(record["version"]==1 and record["generation"]==1
                and record["technical"]==technical and record["account"]==account,
                "account_bootstrap_retry_conflict")
        return {"tenant":tenant,"state":"account_bootstrap_anchored","generation":1,
                "recordDigest":digest(record),"activationAllowed":False}
    status=coordinator.call({"action":"status","tenant":tenant})
    hosts=enrolled_hosts(status,cfg)
    ch=coordinator.call({"action":"challenge","tenant":tenant,"kind":"anchor",
                         "targetRole":None,"targetPvcUid":None,"alias":alias})
    signed=verify(ch,witness_public)
    require(signed.get("tenant")==tenant and signed.get("alias")==alias
            and signed.get("purpose")=="account_bootstrap","bootstrap_challenge_mismatch")
    base={"tenant":tenant,"alias":alias,"challenge":ch}
    with open_source(hosts["sync"],{**base,"action":"bootstrap-source",
                                    "technical":technical,"account":account}) as first:
        second=receive(hosts["history"],{**base,"action":"bootstrap-target","sourceProof":first})
    # The existing witness independently verifies both signatures, exact refs,
    # account record digest and reservation in its watermarked CAS.
    anchor=coordinator.call({"action":"anchor","tenant":tenant,"sync":first,"history":second})
    confirmed=coordinator.call({"action":"status","tenant":tenant})
    a=verify(anchor,witness_public)
    watermark=account_watermark(confirmed.get("accountWatermark"),witness_public,tenant)
    require(confirmed["anchor"]==anchor and confirmed["generation"]==1
            and confirmed.get("accountBootstrapAlias")==alias and confirmed.get("writerFence") is None
            and a.get("tenant")==tenant and a.get("generation")==1
            and a["refsDigest"]==digest(confirmed["refs"]) and watermark is not None
            and watermark["version"]==1
            and watermark["recordDigest"]==first["payload"]["accountConfig"]["recordDigest"],
            "account_bootstrap_outcome_uncertain")
    bound=alias_client.call({"action":"alias-status","alias":alias})
    require(bound.get("state")=="bound" and bound.get("tenant")==tenant
            and bound.get("routingAllowed") is False,"account_bootstrap_outcome_uncertain")
    return {"tenant":tenant,"state":"account_bootstrap_anchored","generation":1,
            "recordDigest":watermark["recordDigest"],"activationAllowed":False}


def update(alias_client,coordinator,cfg,tenant,alias,witness_public,expected_version,previous_digest,
           technical,account,*,clock=time.time,open_source=source_session,receive=call_host_request):
    """Update an already committed pre-writer account; exact retry, no early ACK."""
    from tenant_config import validate_account,validate_technical,HASH
    validate_account(account)
    validate_technical(technical)
    require(type(expected_version) is int and expected_version>=1
            and isinstance(previous_digest,str) and HASH.fullmatch(previous_digest),"config_invalid_expected_version")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    watermark=account_watermark(status["accountWatermark"],witness_public,tenant)
    require(watermark is not None,"account_watermark_missing")
    def result(record_digest,generation):
        return {"tenant":tenant,"state":"account_update_anchored","generation":generation,
                "recordDigest":record_digest,"activationAllowed":False}
    if watermark["version"]==expected_version+1:
        record=read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,receive=receive)
        require(record["previousConfig"]==previous_digest and record["technical"]==technical
                and record["account"]==account,"config_update_retry_conflict")
        return result(digest(record),record["generation"])
    require(watermark["version"]==expected_version and watermark["recordDigest"]==previous_digest,
            "config_version_conflict")
    hosts=enrolled_hosts(status,cfg)
    challenge=coordinator.call({"action":"challenge","tenant":tenant,"kind":"anchor",
                                "targetRole":None,"targetPvcUid":None,"alias":alias})
    ch=verify(challenge,witness_public)
    require(ch.get("purpose")=="account_pre_enrollment" and ch.get("tenant")==tenant
            and ch.get("alias")==alias and ch.get("generation")==status["generation"]
            and ch.get("anchorDigest")==status["anchorDigest"]
            and ch.get("previousRefs")==status["refs"] and ch["issuedUnix"]<=clock()<ch["expiresUnix"],
            "account_update_challenge_mismatch")
    base={"tenant":tenant,"alias":alias,"challenge":challenge}
    with open_source(hosts["sync"],{**base,"action":"update-source","expectedVersion":expected_version,
                                   "previousDigest":previous_digest,"technical":technical,"account":account}) as first:
        second=receive(hosts["history"],{**base,"action":"update-target","sourceProof":first})
    proof=first["payload"]["accountConfig"]
    require(proof["version"]==expected_version+1 and proof["previousConfig"]==previous_digest
            and proof["generation"]==ch["generation"]+1,"config_update_source_proof_invalid")
    anchor=coordinator.call({"action":"anchor","tenant":tenant,"sync":first,"history":second})
    committed=current(coordinator,witness_public,tenant,include_account_watermark=True)
    require(verify(anchor,witness_public)==committed[0]
            and committed[1]["generation"]==ch["generation"]+1
            and committed[1]["refs"]==first["payload"]["refs"]
            and committed[1]["accountBootstrapAlias"]==alias
            and committed[1]["accountWatermark"]["version"]==expected_version+1
            and committed[1]["accountWatermark"]["recordDigest"]==proof["recordDigest"],
            "account_update_outcome_uncertain")
    return result(proof["recordDigest"],committed[1]["generation"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","coordinator-inventory","tenant","alias",
                  "kube-endpoint","kube-ca","kube-token","witness-endpoint","witness-ca",
                  "alias-cert","alias-key","coordinator-cert","coordinator-key"):
        p.add_argument("--"+field,required=True)
    p.add_argument("--apply-development-enrollment",action="store_true",required=True)
    operation=p.add_mutually_exclusive_group()
    operation.add_argument("--bootstrap-request-stdin",action="store_true",
                   help="Read closed technical/account JSON from stdin; no secret CLI arguments")
    operation.add_argument("--update-request-stdin",action="store_true",
                   help="Private expectedVersion/previousDigest/technical/account JSON from stdin")
    p.add_argument("--witness-public")
    a = p.parse_args()
    try:
        for k in ("inventory","coordinator_inventory","kube_ca","kube_token","witness_ca",
                  "alias_cert","alias_key","coordinator_cert","coordinator_key"):
            trust_file(getattr(a,k),private=k.endswith("_key") or k=="kube_token")
        require(Path(a.alias_key).resolve() != Path(a.coordinator_key).resolve(),
                "account_witness_scopes_not_independent")
        alias = Client(a.witness_endpoint,a.witness_ca,a.alias_cert,a.alias_key)
        coordinator = Client(a.witness_endpoint,a.witness_ca,a.coordinator_cert,a.coordinator_key)
        args=(Kube(a.kube_endpoint,a.kube_ca,a.kube_token),alias,coordinator,
              inventory(decode(read(a.inventory))),decode(read(a.coordinator_inventory)),a.tenant,a.alias)
        if a.bootstrap_request_stdin:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"technical","account"},
                    "invalid_account_bootstrap_request")
            result=bootstrap(*args,a.witness_public,request["technical"],request["account"])
        elif a.update_request_stdin:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"expectedVersion","previousDigest","technical","account"},
                    "invalid_account_update_request")
            result=update(alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                          request["expectedVersion"],request["previousDigest"],request["technical"],request["account"])
        else:
            result=enroll(*args)
        print(json.dumps(result,separators=(",",":")))
    except (RecoveryError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError,
            RuntimeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,RecoveryError)
                          else type(exc).__name__,"activationAllowed":False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
