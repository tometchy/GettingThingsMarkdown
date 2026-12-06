#!/usr/bin/env python3
"""One-shot private final allocation and independent host enrollment.

Native static binder -> role host SSH forced command -> existing witness
account-enroll. No account data, replica private keys, new service or store.
Trusted infrastructure config only; never expose this command to clients.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

from account_alias import check_alias
from account_allocator import reconcile, reservation_guard
from controller import inventory
from kube_client import Kube, ApiError
from recovery_crypto import RecoveryError, canonical, decode, read, MAX
from recovery_witness import TENANT, require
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
    require(isinstance(host,dict) and set(host) == {"destination","identityFile","knownHostsFile"}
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
            "-i",key,"--",host["destination"]]


def call_host(host, tenant, alias):
    p = subprocess.run(host_command(host), input=canonical({"tenant":tenant,"alias":alias}),
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}, timeout=180)
    require(p.returncode == 0 and len(p.stdout) <= MAX, "account_host_command_failed")
    return decode(p.stdout)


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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","coordinator-inventory","tenant","alias",
                  "kube-endpoint","kube-ca","kube-token","witness-endpoint","witness-ca",
                  "alias-cert","alias-key","coordinator-cert","coordinator-key"):
        p.add_argument("--"+field,required=True)
    p.add_argument("--apply-development-enrollment",action="store_true",required=True)
    a = p.parse_args()
    try:
        for k in ("inventory","coordinator_inventory","kube_ca","kube_token","witness_ca",
                  "alias_cert","alias_key","coordinator_cert","coordinator_key"):
            trust_file(getattr(a,k),private=k.endswith("_key") or k=="kube_token")
        require(Path(a.alias_key).resolve() != Path(a.coordinator_key).resolve(),
                "account_witness_scopes_not_independent")
        alias = Client(a.witness_endpoint,a.witness_ca,a.alias_cert,a.alias_key)
        coordinator = Client(a.witness_endpoint,a.witness_ca,a.coordinator_cert,a.coordinator_key)
        result = enroll(Kube(a.kube_endpoint,a.kube_ca,a.kube_token),alias,coordinator,
                        inventory(decode(read(a.inventory))),decode(read(a.coordinator_inventory)),
                        a.tenant,a.alias)
        print(json.dumps(result,separators=(",",":")))
    except (RecoveryError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError,
            RuntimeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"state":"blocked","reason":str(exc) if isinstance(exc,RecoveryError)
                          else type(exc).__name__,"activationAllowed":False}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
