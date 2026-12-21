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


# A pinned role host may return a closed rejection envelope. Relay only
# fixed diagnostic codes, never arbitrary remote text, paths or stdout.
# These are private operational errors; the public HTTP outcome stays 503.
HOST_DIAGNOSTIC_CODES = frozenset("""
    account_history_not_promoted account_handoff_checkpoint_missing account_handoff_checkpoint_mismatch
    account_handoff_enrollment_missing account_handoff_requires_paired_enrollment
    account_handoff_anchor_mismatch account_handoff_watermark_missing account_handoff_read_only account_handoff_close_conflict account_handoff_closed_mismatch
    account_admission_already_reserved account_admission_receipt_conflict invalid_account_admission_plan account_admission_plan_binding_mismatch
    account_runtime_config_not_current account_runtime_credentials_mismatch account_runtime_sync_key_invalid
    account_gated_namespace_mismatch account_gated_pair_missing account_gated_workload_mismatch account_gated_identity_collision
    account_startup_gated_plan_required account_startup_reservation_mismatch account_startup_binding_mismatch
    account_startup_mount_changed account_startup_state_changed startup_trust_on_tenant_volume
    untrusted_startup_directory startup_trust_not_readable unexpected_initial_startup_files
    startup_witness_public_key_mismatch conflicting_startup_record
    invalid_account_initial_permit_request account_initial_permit_not_current
    account_initial_startup_record_changed account_initial_permit_publication_uncertain
    account_live_identity_mismatch account_live_runtime_identity_mismatch account_live_runtime_changed
    account_live_runtime_mount_mismatch account_live_runtime_trust_mismatch account_live_mount_missing
    account_scheduled_node_mismatch account_live_mount_requires_enrollment account_live_plan_required
    account_live_writer_not_running account_live_writer_terminated account_live_permit_changed account_live_snapshot_changed
    account_live_snapshot_mismatch account_live_config_ref_changed account_live_config_symbolic_ref
    account_live_repository_path_mismatch account_live_git_read_only account_live_git_read_failed
    account_live_append_challenge_required account_live_append_scan_timeout account_live_append_scan_failed account_live_append_scan_mount_leaked
    account_live_append_scan_failed_live_bind_failed
    account_live_append_scan_failed_live_readonly_remount_failed
    account_live_append_scan_failed_live_bind_identity_failed
    account_live_append_scan_failed_live_bind_io_failed
    account_live_append_scan_failed_live_role_exec_failed
    account_live_append_scan_failed_invalid_manifest
    account_live_append_scan_failed_invalid_pinned_repository
    account_live_append_scan_failed_external_or_incomplete_object_store
    account_live_append_scan_failed_repository_missing
    account_live_append_scan_failed_partial_clone
    account_live_append_scan_failed_symbolic_ref
    account_live_append_scan_failed_invalid_ref
    account_live_append_scan_failed_protected_ref_changed
    account_live_append_scan_failed_main_missing
    account_live_append_scan_failed_manifest_mismatch
    account_live_append_scan_failed_pack_index_mismatch
    account_live_append_scan_failed_refs_changed_during_scan
    account_live_append_scan_failed_packs_changed_during_scan
    account_live_append_scan_failed_vault_not_initial_creation
    account_live_append_scan_failed_scan_timeout
    account_live_append_scan_failed_git_for-each-ref_failed
    account_live_append_scan_failed_git_merge-base_failed
    account_live_append_scan_failed_git_fsck_failed
    account_live_append_scan_failed_git_verify-pack_failed
    account_live_append_scan_failed_git_ls-tree_failed
    account_live_append_scan_failed_git_rev-list_failed
    account_live_append_scan_failed_git_cat-file_failed
    account_live_append_scan_failed_git_-c_failed
    account_live_append_scan_failed_OSError
    account_live_append_scan_failed_ValueError
    account_live_append_scan_failed_invalid_retention_roots
    account_live_append_scan_failed_unsafe_retention_path
    account_live_append_scan_failed_retention_root_not_commit
    account_live_append_scan_failed_symbolic_retention_ref
    account_live_append_scan_failed_retention_ref_conflict
    account_live_append_scan_failed_retention_root_not_installed
    account_live_append_scan_failed_PermissionError
    account_live_append_scan_failed_FileNotFoundError
    account_live_append_scan_failed_logical_history_measure_failed account_history_accounting_not_current account_history_accounting_invalid_measurement account_history_accounting_replicas_disagree
    account_retention_ticket_not_current account_retention_root_not_installed
    account_vault_invalid_ciphertext account_vault_ref_changed account_vault_account_changed account_vault_not_authorized
    account_vault_worker_unavailable account_vault_lease_expiring
    writer_permit_expired_or_invalid writer_permit_identity_mismatch returned_permit_identity_mismatch
    invalid_account_host_request invalid_local_cri_socket runtime_inventory_incomplete
    invalid_or_duplicate_sandbox_id runtime_container_without_sandbox account_runtime_writer_present
    insecure_host_lock account_host_identity_mismatch account_host_node_mismatch
    account_pool_slot_not_pinned account_final_allocation_not_verified
    account_host_binding_mismatch account_host_binding_changed account_volume_no_longer_eligible
    account_allocation_reservation_not_pending account_allocation_alias_not_bound
    account_reservation_changed_during_allocation account_namespace_binding_mismatch
    account_writers_present account_pool_vg_mismatch account_lv_size_or_segments_mismatch
    account_lv_device_mismatch account_lv_device_path_missing account_lv_changed_before_device_node
    account_lv_filesystem_probe_failed account_lv_filesystem_mismatch
    account_lv_format_failed account_lv_mount_failed account_lv_not_available
    account_new_lv_not_blank account_mountpoint_or_lv_busy account_mountpoint_not_empty
    account_mount_path_untrusted account_host_mount_alias invalid_startup_mountinfo
    pvc_not_exactly_one_mount pvc_mount_device_or_mode_mismatch unexpected_nested_startup_mount
    invalid_stage_binding_inventory staging_pv_or_host_mapping_mismatch
    lvm_kernel_mapping_mismatch unsupported_lvm_state lvm_volume_not_unique
    account_repo_owner_mismatch account_repo_not_empty account_volume_not_empty
    account_repo_config_invalid account_repo_head_mismatch account_repo_file_invalid
    startup_external_state untrusted_startup_file untrusted_account_host_directory
    untrusted_account_replica_key_root insecure_host_credential insecure_account_replica_key
    insecure_account_age_identity account_age_identity_invalid account_trust_file_on_tenant_volume
    account_repo_init_exit_128 git_rev_parse_exit_128 git_fsck_exit_128
    git_fetch_failed git_for-each-ref_failed manifest_mismatch recovery_refs_not_current_anchor
    account_source_session_not_closed account_enrollment_changed account_enrolled_binding_mismatch
    account_read_watermark_mismatch account_pre_enrollment_not_current
    checkpoint_requires_paired_enrollment invalid_checkpoint_read_request checkpoint_generation_conflict
    checkpoint_candidate_refs_invalid checkpoint_candidate_commit_invalid checkpoint_retry_conflict
    checkpoint_attestations_disagree checkpoint_account_watermark_changed checkpoint_account_not_verified
    checkpoint_engine_version_mismatch checkpoint_native_identity_changed checkpoint_source_changed
    checkpoint_target_diverged checkpoint_anchor_manifest_mismatch checkpoint_binding_mismatch
    checkpoint_state_changed checkpoint_attestation_purpose_mismatch checkpoint_requires_account_keys
    account_sync_native_checkpoint account_sync_native_preparation_failed account_sync_requires_empty_main account_sync_runtime_directory_invalid
    account_host_native_cri_failed account_host_native_lvm_failed account_host_native_failed
    account_host_io_failed account_host_timeout account_host_invalid_value
    kubernetes_http_401 kubernetes_http_403 kubernetes_http_404 kubernetes_http_409
    witness_http_401 witness_http_403 witness_http_409 witness_http_503
""".split())


# The stable IO failure prefix can carry only a known source location and
# fixed errno category, not arbitrary remote exception text or paths.
HOST_IO_DIAGNOSTIC = re.compile(
    r"account_host_io_failed_(?:account_host|account_volume|account_allocator|local_lvm_fence|startup_mounts|stage_mount_guard|lvm_mount_binding|host_runtime_fence|kube_client|witness_client|recovery_crypto|recovery_source|anchored_git|tenant_config|git_integrity|controller|recovery_binding|recovery_witness|sync_startup_record|writer_permit_agent)"
    r"_l[1-9][0-9]{0,4}_(?:eacces|enoent|eperm|eio|ebusy|eagain|etimedout|econnrefused|econnreset|enospc|erofs|einval|epipe|enodev|estale|emfile|enomem|tls|timeout|unknown)"
)


def host_rejection(response, fallback, *, resume=False):
    if (not isinstance(response,dict)
            or set(response)!={"state","reason","activationAllowed"}
            or response["state"]!="blocked" or response["activationAllowed"] is not False
            or not isinstance(response["reason"],str)):
        return fallback
    reason=response["reason"]
    if resume and reason=="account_resume_candidate_missing":
        return reason
    if reason in HOST_DIAGNOSTIC_CODES or HOST_IO_DIAGNOSTIC.fullmatch(reason):
        return "host_"+reason.replace("-","_")
    return fallback


def call_host_request(host, request):
    p = subprocess.run(host_command(host), input=canonical(request)+b"\n",
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}, timeout=180)
    if p.returncode==1 and len(p.stdout)<=MAX:
        try:
            response=decode(p.stdout)
        except RecoveryError:
            response=None
        raise RecoveryError(host_rejection(response,"account_host_command_failed"))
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
            response=decode(bytes(received))
            if isinstance(response,dict) and response.get("state")=="blocked":
                require(False,host_rejection(response,"account_source_command_failed",resume=True))
            yield response
            proc.stdin.close()
            require(proc.wait(timeout=180)==0,"account_source_command_failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def match_claim(claim, role, tenant, alias, binding, live_binding=None):
    require(isinstance(claim,dict) and claim.get("kind") == "account_repo_allocation"
            and claim.get("tenant") == tenant and claim.get("alias") == alias
            and claim.get("role") == role and claim.get("emptyBareGit") is True
            and claim.get("writersAbsent") is True
            and all(claim.get(k) == binding[k] for k in ("cloud","nodeUid","pvcUid"))
            and claim.get("livePvcUid") == (live_binding["pvcUid"] if live_binding else None)
            and (live_binding is None or (role == "sync" and claim.get("schema") == 2
                 and live_binding["nodeUid"] == binding["nodeUid"]
                 and live_binding["cloud"] == binding["cloud"]
                 and live_binding["pvcUid"] != binding["pvcUid"])),
            "account_host_proof_binding_mismatch")


def existing_enrollment(status, tenant, alias, bindings=None):
    e = status.get("accountEnrollment")
    require(status.get("tenant") == tenant and status.get("activationAllowed") is False
            and isinstance(e,dict) and e.get("alias") == alias
            and set(e.get("allocations",{})) == set(ROLES), "account_enrollment_conflict")
    if bindings is not None:
        for role in ROLES:
            match_claim(e["allocations"][role],role,tenant,alias,bindings[role+"-data"],
                        bindings.get("sync-live") if role=="sync" else None)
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
        match_claim(proof["payload"],role,tenant,alias,bindings[role+"-data"],
                    bindings.get("sync-live") if role=="sync" else None)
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


def read_live_account(alias_client,coordinator,cfg,tenant,alias,public,state,*,receive=call_host_request,clock=time.time):
    """Dual read of only the committed account; no writer mutation or route."""
    from tenant_config import live_account_snapshot,validate_account,validate_technical
    consumption_digest=digest(state["accountAdmissionConsumed"])
    def snapshot():
        return live_account_snapshot(coordinator.call({"action":"status","tenant":tenant}),
                                     public,tenant,alias,consumption_digest)
    original=snapshot()
    watermark=original[1]["accountWatermark"]
    def bound():
        current=alias_client.call({"action":"alias-status","alias":alias})
        require(current.get("tenant")==tenant and current.get("state")=="bound"
                and current.get("routingAllowed") is False,"account_read_alias_mismatch")
        return current
    reservation=bound()
    hosts=enrolled_hosts(state,cfg)
    request={"tenant":tenant,"alias":alias,"action":"read-live","consumptionDigest":consumption_digest}
    records=[]
    for role in ROLES:
        record=receive(hosts[role],request)
        require(isinstance(record,dict) and record.get("tenant")==tenant
                and record.get("routingAlias")==alias and record.get("version")==watermark["version"]
                and digest(record)==watermark["recordDigest"],"account_read_watermark_mismatch")
        validate_account(record["account"])
        validate_technical(record["technical"])
        records.append(record)
    require(records[0]==records[1] and bound()==reservation and snapshot()==original,
            "account_live_snapshot_changed")
    return records[0]



def read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,*,receive=call_host_request,
                 account_challenge=None,clock=time.time):
    """Compare independently decrypted snapshots with the same signed watermark."""
    from tenant_config import validate_account, validate_technical
    initial=coordinator.call({"action":"status","tenant":tenant})
    if initial.get("writerFence") is not None:
        require(account_challenge is None,"account_live_update_not_implemented")
        return read_live_account(alias_client,coordinator,cfg,tenant,alias,witness_public,
                                 initial,receive=receive,clock=clock)
    def snapshot():
        return current(coordinator,witness_public,tenant,include_account_watermark=True,
                       account_challenge=account_challenge,clock=clock)
    before=snapshot()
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
    request={"action":"read","tenant":tenant,"alias":alias}
    if account_challenge is not None:
        request["challenge"]=account_challenge
    for role in ROLES:
        record=receive(hosts[role],request)
        require(isinstance(record,dict) and record.get("tenant")==tenant
                and record.get("routingAlias")==alias and record.get("version")==watermark["version"]
                and digest(record)==watermark["recordDigest"],"account_read_watermark_mismatch")
        validate_account(record["account"])
        validate_technical(record["technical"])
        records.append(record)
    require(records[0]==records[1] and bound()==reservation
            and snapshot()==before
            and coordinator.call({"action":"status","tenant":tenant})==status,
            "account_read_state_changed")
    return records[0]


def bootstrap(kube,alias_client,coordinator,storage,cfg,tenant,alias,witness_public,
              technical,account,*,clock=time.time,remote=call_host,
              open_source=source_session,receive=call_host_request,resume=False):
    """Allocate/enroll for a new account, or resume its existing signed Git candidate."""
    from tenant_config import validate_initial_account, validate_technical
    if resume:
        require(technical is None and account is None,"account_resume_payload_forbidden")
        enrolled=existing_enrollment(coordinator.call({"action":"status","tenant":tenant}),tenant,alias)
        require(enrolled["generation"]==0,"account_resume_state_changed")
    else:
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
    payload={"resume":True} if resume else {"technical":technical,"account":account}
    with open_source(hosts["sync"],{**base,"action":"bootstrap-source",**payload}) as first:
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
           technical,account,*,clock=time.time,open_source=source_session,receive=call_host_request,resume=False):
    """Update or finish the existing signed pre-writer candidate; no early ACK."""
    from tenant_config import validate_account,validate_technical,HASH
    if resume:
        require(technical is None and account is None,"account_resume_payload_forbidden")
    else:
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
        require(record["previousConfig"]==previous_digest
                and (resume or (record["technical"]==technical and record["account"]==account)),
                "config_update_retry_conflict")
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
    payload={"resume":True} if resume else {"technical":technical,"account":account}
    with open_source(hosts["sync"],{**base,"action":"update-source","expectedVersion":expected_version,
                                   "previousDigest":previous_digest,**payload}) as first:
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



def seal_sync_checkpoint(alias_client,coordinator,cfg,tenant,alias,witness_public,expected_generation,
                         version,*,clock=time.time,open_source=source_session,receive=call_host_request):
    """Commit a stopped initial checkpoint using existing independent role transports."""
    require(type(expected_generation) is int and expected_generation>0 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),"invalid_checkpoint_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    watermark=status["accountWatermark"]
    hosts=enrolled_hosts(status,cfg)
    def confirmed_checkpoint():
        before=coordinator.call({"action":"status","tenant":tenant})
        require(before["generation"]==expected_generation+1 and before["accountWatermark"]==watermark,
                "checkpoint_anchor_outcome_uncertain")
        anchored=current(coordinator,witness_public,tenant,include_account_watermark=True,clock=clock)
        request={"tenant":tenant,"alias":alias,"action":"checkpoint-read",
                 "generation":expected_generation+1,"engineVersion":version}
        results=[receive(hosts[role],request) for role in ROLES]
        require(results[0]==results[1] and results[0]["generation"]==anchored[1]["generation"]
                and results[0]["refsDigest"]==digest(anchored[1]["refs"])
                and results[0]["recordDigest"]==anchored[1]["accountWatermark"]["recordDigest"]
                and results[0]["activationAllowed"] is False
                and coordinator.call({"action":"status","tenant":tenant})==before,
                "checkpoint_anchor_outcome_uncertain")
        read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,receive=receive,clock=clock)
        return {"tenant":tenant,"state":"account_sync_checkpoint_anchored",
                "generation":expected_generation+1,"checkpoint":results[0]["checkpoint"],
                "activationAllowed":False}
    if status["generation"]==expected_generation+1:
        return confirmed_checkpoint()
    require(status["generation"]==expected_generation,"checkpoint_generation_conflict")
    challenge=coordinator.call({"action":"challenge","tenant":tenant,"kind":"anchor",
        "targetRole":None,"targetPvcUid":None,"alias":alias,"purpose":"account_sync_checkpoint"})
    ch=verify(challenge,witness_public)
    require(ch.get("purpose")=="account_sync_checkpoint" and ch.get("tenant")==tenant
            and ch.get("alias")==alias and ch.get("generation")==expected_generation
            and ch.get("anchorDigest")==status["anchorDigest"] and ch.get("previousRefs")==status["refs"]
            and ch["issuedUnix"]<=clock()<ch["expiresUnix"],"checkpoint_challenge_mismatch")
    base={"tenant":tenant,"alias":alias,"challenge":challenge,"engineVersion":version}
    with open_source(hosts["sync"],{**base,"action":"checkpoint-source"}) as first:
        second=receive(hosts["history"],{**base,"action":"checkpoint-target","sourceProof":first})
    anchor=coordinator.call({"action":"anchor","tenant":tenant,"sync":first,"history":second})
    committed=current(coordinator,witness_public,tenant,include_account_watermark=True)
    final=coordinator.call({"action":"status","tenant":tenant})
    require(verify(anchor,witness_public)==committed[0] and final["anchor"]==anchor
            and committed[1]["generation"]==expected_generation+1
            and committed[1]["refs"]==first["payload"]["refs"]
            and final["accountWatermark"]==watermark and final.get("writerFence") is None,
            "checkpoint_anchor_outcome_uncertain")
    result=confirmed_checkpoint()
    require(result["checkpoint"]==first["payload"]["syncCheckpoint"],"checkpoint_anchor_outcome_uncertain")
    return result


def prepare_writer_handoff(alias_client,coordinator,cfg,tenant,alias,witness_public,expected_generation,
                           version,*,clock=time.time,receive=call_host_request):
    """Existing private transport; two independent role keys, no admission."""
    from writer_fence import account_handoff_binding,account_handoff_receipt
    require(type(expected_generation) is int and expected_generation>1 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),"invalid_checkpoint_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    require(status.get("accountAdmission") is None,"account_admission_already_reserved")
    binding=account_handoff_binding(status,witness_public)
    require(binding["generation"]==expected_generation and status["challenge"] is None
            and status["repair"] is None,"account_handoff_not_stopped")
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    hosts=enrolled_hosts(status,cfg)
    request={"tenant":tenant,"alias":alias,"action":"handoff-ready",
             "generation":expected_generation,"engineVersion":version}
    proofs={role:receive(hosts[role],request) for role in ROLES}
    require(coordinator.call({"action":"status","tenant":tenant})==status,
            "account_handoff_state_changed")
    receipt=coordinator.call({"action":"account-handoff-ready","tenant":tenant,"proofs":proofs})
    confirmed=coordinator.call({"action":"status","tenant":tenant})
    require(confirmed.get("accountHandoff")==receipt and confirmed.get("writerFence") is None
            and account_handoff_binding(confirmed,witness_public)==binding,
            "account_handoff_outcome_uncertain")
    value=account_handoff_receipt(confirmed,witness_public)
    require(status.get("accountHandoff")==receipt or value["proofs"]==proofs,
            "account_handoff_outcome_uncertain")
    return {"state":"account_handoff_ready","tenant":tenant,"generation":expected_generation,
            "receipt":receipt,"activationAllowed":False}


def close_writer_handoff(alias_client,coordinator,cfg,tenant,alias,witness_public,expected_generation,
                         version,receipt_digest,*,clock=time.time,receive=call_host_request):
    """Cancel exact unadmitted receipt with both stopped native roles."""
    from writer_fence import account_handoff_binding,account_handoff_closed
    require(type(expected_generation) is int and expected_generation>1 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version)
            and isinstance(receipt_digest,str) and re.fullmatch(r"[a-f0-9]{64}",receipt_digest),
            "invalid_checkpoint_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    require(status.get("accountAdmission") is None,"account_admission_already_reserved")
    binding=account_handoff_binding(status,witness_public)
    require(binding["generation"]==expected_generation and status["challenge"] is None
            and status["repair"] is None and status.get("writerFence") is None,
            "account_handoff_not_stopped")
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    def outcome(state):
        require(state.get("accountHandoff") is None and state.get("writerFence") is None
                and account_handoff_binding(state,witness_public)==binding
                and state.get("accountHandoffClosed") is not None,
                "account_handoff_close_conflict")
        value=account_handoff_closed(state,witness_public)
        require(value["receiptDigest"]==receipt_digest,"account_handoff_close_conflict")
        return {"state":"account_handoff_closed","tenant":tenant,"generation":expected_generation,
                "receipt":state["accountHandoffClosed"],"activationAllowed":False}
    if status.get("accountHandoff") is None:
        return outcome(status)
    require(digest(status["accountHandoff"])==receipt_digest,"account_handoff_close_conflict")
    hosts=enrolled_hosts(status,cfg)
    request={"tenant":tenant,"alias":alias,"action":"handoff-close","generation":expected_generation,
             "engineVersion":version,"receiptDigest":receipt_digest}
    proofs={role:receive(hosts[role],request) for role in ROLES}
    require(coordinator.call({"action":"status","tenant":tenant})==status,"account_handoff_state_changed")
    result=coordinator.call({"action":"account-handoff-close","tenant":tenant,
                             "receiptDigest":receipt_digest,"proofs":proofs})
    confirmed=coordinator.call({"action":"status","tenant":tenant})
    require(confirmed.get("accountHandoffClosed")==result
            and account_handoff_closed(confirmed,witness_public)["proofsDigest"]==digest(proofs),
            "account_handoff_outcome_uncertain")
    return outcome(confirmed)


def prepare_writer_runtime_config(approver,alias_client,coordinator,cfg,tenant,alias,public,
                                  expected_generation,version,seeds,ca,cert,key,*,clock=time.time,
                                  receive=call_host_request):
    """Use two private enrolled hosts, not values supplied by the workload creator."""
    from account_workload import credentials,prepare_runtime_config
    from writer_fence import account_handoff_receipt
    require(type(expected_generation) is int and expected_generation>1 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),"invalid_checkpoint_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    binding=account_handoff_receipt(status,public)
    require(binding["generation"]==expected_generation and status.get("accountAdmission") is None
            and status.get("writerFence") is None and status["challenge"] is None and status["repair"] is None,
            "account_runtime_config_not_current")
    watermark=account_watermark(status["accountWatermark"],public,tenant)
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    hosts=enrolled_hosts(status,cfg)
    request={"tenant":tenant,"alias":alias,"action":"handoff-runtime-config","generation":expected_generation,
             "engineVersion":version}
    values=[]
    for role in ROLES:
        reply=receive(hosts[role],request)
        value=credentials(reply["credentials"])
        require(reply=={"generation":expected_generation,"anchorDigest":binding["anchorDigest"],
                        "recordDigest":watermark["recordDigest"],"checkpointDigest":binding["checkpointDigest"],
                        "credentials":value},"account_runtime_config_binding_mismatch")
        values.append(value)
    require(values[0]==values[1] and coordinator.call({"action":"status","tenant":tenant})==status,
            "account_runtime_credentials_mismatch")
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    return prepare_runtime_config(approver,coordinator,public,tenant,status,values[0],seeds,ca,cert,key)


def reserve_writer_admission(alias_client,coordinator,cfg,tenant,alias,witness_public,expected_generation,
                             version,receipt_digest,plan,*,clock=time.time,receive=call_host_request):
    """Reserve one exact plan with fresh role-local native evidence; no pods yet."""
    from writer_fence import account_handoff_binding,account_admission_plan,account_admission_reservation
    require(type(expected_generation) is int and expected_generation>1 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),"invalid_checkpoint_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    existing_enrollment(status,tenant,alias)
    binding=account_handoff_binding(status,witness_public)
    require(binding["generation"]==expected_generation and status["challenge"] is None
            and status["repair"] is None and status.get("writerFence") is None,
            "account_handoff_not_stopped")
    require(status.get("accountHandoff") is not None and digest(status["accountHandoff"])==receipt_digest,
            "account_admission_receipt_conflict")
    account_admission_plan(status,plan)
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    def outcome(state):
        value=account_admission_reservation(state,witness_public)
        require(value["receiptDigest"]==receipt_digest and value["plan"]==plan,
                "account_admission_reservation_conflict")
        return {"state":"account_admission_reserved","tenant":tenant,"generation":expected_generation,
                "reservation":state["accountAdmission"],"activationAllowed":False}
    if status.get("accountAdmission") is not None:
        return outcome(status)
    hosts=enrolled_hosts(status,cfg)
    request={"tenant":tenant,"alias":alias,"action":"handoff-admission","generation":expected_generation,
             "engineVersion":version,"receiptDigest":receipt_digest,"plan":plan}
    proofs={role:receive(hosts[role],request) for role in ROLES}
    require(coordinator.call({"action":"status","tenant":tenant})==status,"account_handoff_state_changed")
    result=coordinator.call({"action":"account-admission-reserve","tenant":tenant,
                             "receiptDigest":receipt_digest,"plan":plan,"proofs":proofs})
    confirmed=coordinator.call({"action":"status","tenant":tenant})
    require(confirmed.get("accountAdmission")==result
            and account_admission_reservation(confirmed,witness_public)["proofs"]==proofs,
            "account_handoff_outcome_uncertain")
    return outcome(confirmed)


def consume_writer_admission(kube,alias_client,coordinator,cfg,tenant,alias,witness_public,
                             expected_generation,version,reservation_digest,*,clock=time.time,
                             receive=call_host_request):
    """Both independently published records and actual gated Pod UIDs, or no CAS."""
    from account_workload import gated_identities
    from writer_fence import account_admission_reservation,account_admission_consumed
    require(type(expected_generation) is int and expected_generation>1 and isinstance(version,str)
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version)
            and isinstance(reservation_digest,str) and re.fullmatch(r"[a-f0-9]{64}",reservation_digest),
            "invalid_account_startup_request")
    status=coordinator.call({"action":"status","tenant":tenant})
    def outcome(state):
        value=account_admission_consumed(state,witness_public)
        require(value["alias"]==alias and value["generation"]==expected_generation
                and value["reservationDigest"]==reservation_digest,
                "account_admission_consumption_conflict")
        return {"state":"account_admission_consumed","tenant":tenant,"generation":expected_generation,
                "receipt":state["accountAdmissionConsumed"],"activationAllowed":False}
    if status.get("accountAdmissionConsumed") is not None:
        return outcome(status)
    existing_enrollment(status,tenant,alias)
    reserved=account_admission_reservation(status,witness_public)
    require(reserved["generation"]==expected_generation and digest(status["accountAdmission"])==reservation_digest,
            "account_startup_reservation_mismatch")
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    identities=gated_identities(kube,tenant,reserved["plan"])
    hosts=enrolled_hosts(status,cfg)
    request={"tenant":tenant,"alias":alias,"action":"handoff-startup","generation":expected_generation,
             "engineVersion":version,"reservationDigest":reservation_digest}
    proofs={role:receive(hosts[role],request) for role in ROLES}
    require(all(proofs[role]["payload"]["startup"]["identity"]==identities[role] for role in ROLES)
            and gated_identities(kube,tenant,reserved["plan"])==identities
            and coordinator.call({"action":"status","tenant":tenant})==status,
            "account_startup_state_changed")
    result=coordinator.call({"action":"account-admission-consume","tenant":tenant,
                             "reservationDigest":reservation_digest,"proofs":proofs})
    confirmed=coordinator.call({"action":"status","tenant":tenant})
    require(confirmed.get("accountAdmissionConsumed")==result
            and account_admission_consumed(confirmed,witness_public)["proofsDigest"]==digest(proofs),
            "account_admission_consumption_uncertain")
    return outcome(confirmed)


def publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,consumption_digest,
                           *,clock=time.time,receive=call_host_request,released=False):
    """Paired first-epoch permits published on role hosts; no route change."""
    from account_workload import paired_workloads
    from writer_fence import first_account_writer_state
    from tenant_config import bootstrap_trust
    from writer_guard import Guard
    def current():
        state=coordinator.call({"action":"status","tenant":tenant})
        receipt=first_account_writer_state(state,public,tenant,alias,consumption_digest)
        require((released or state["generation"]==receipt["generation"])
                and paired_workloads(kube,tenant,receipt["plan"],released=released)[0]==receipt["writers"],
                "account_initial_permit_not_current")
        return state,receipt
    state,receipt=current()
    hosts=enrolled_hosts(state,cfg)
    trust=bootstrap_trust(state,{"tenant":tenant,"alias":alias})
    request={"tenant":tenant,"alias":alias,"action":"handoff-renew" if released else "handoff-permit",
             "consumptionDigest":consumption_digest}
    proofs={r:receive(hosts[r],request) for r in ROLES}
    # Native verification on the second host can consume much of the first
    # 60-second lease. Re-observe and, at most twice, ask only the stale role
    # to renew via its original guarded host action. No local extension, and
    # no concurrent lease CAS conflict. If no pair overlaps, fail closed.
    for attempt in range(3):
        state,confirmed=current()
        require(confirmed==receipt,"account_initial_permit_publication_uncertain")
        refresh=[r for r in ROLES if state["writerFence"]["leases"][r]["expiresUnix"]<=clock()+10]
        if not refresh:
            break
        require(attempt<2,"account_initial_permit_publication_uncertain")
        for role in refresh:
            proofs[role]=receive(hosts[role],request)
    for role in ROLES:
        proof=verify(proofs[role],trust[role]["publicKey"])
        lease=state["writerFence"]["leases"][role]
        envelope=lease["envelope"]
        guard=Guard(tenant,role,receipt["writers"][role],public,wall=clock)
        guard.check(envelope)
        require(proof=={"schema":1,"kind":"account_initial_permit_published","tenant":tenant,"role":role,
                       "consumptionDigest":consumption_digest,"startupDigest":receipt["startupDigests"][role],
                       "permitDigest":digest(envelope),"expiresUnix":lease["expiresUnix"],
                       "verifiedUnix":proof["verifiedUnix"],
                       **({"runtimeVerified":proof["runtimeVerified"]} if released else {})}
                and (not released or type(proof["runtimeVerified"]) is bool)
                and type(proof["verifiedUnix"]) is int and clock()-60<=proof["verifiedUnix"]<=clock()+5
                and lease["expiresUnix"]>clock()+10,"account_initial_permit_publication_uncertain")
    return {"state":"account_initial_permits_published","tenant":tenant,
            "consumptionDigest":consumption_digest,"proofs":proofs,"activationAllowed":False}


def anchor_live_append(kube,alias_client,coordinator,cfg,tenant,alias,public,consumption_digest,
                       expected_generation,expected_anchor,*,clock=time.time,receive=call_host_request):
    """Use the existing full independent replica evidence and anchor CAS.

    This is only append-only data while the original native pair is live.
    No account/config update, route activation, deletion, or restart authority.
    """
    from writer_fence import first_account_writer_state,live_append_challenge_matches
    from account_workload import paired_workloads
    from recovery_witness import verify_scan_evidence
    from tenant_config import bootstrap_trust
    require(type(expected_generation) is int and expected_generation>0 and isinstance(expected_anchor,str)
            and re.fullmatch(r"[a-f0-9]{64}",expected_anchor),"account_live_append_generation_conflict")
    def current():
        s=coordinator.call({"action":"status","tenant":tenant})
        receipt=first_account_writer_state(s,public,tenant,alias,consumption_digest)
        pair,phases=paired_workloads(kube,tenant,receipt["plan"],released=True)
        require(pair==receipt["writers"] and all(v=="scheduled" for v in phases.values()),
                "account_live_identity_mismatch")
        return s,receipt
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    state,receipt=current()
    if state["generation"]==expected_generation+1:
        anchor=verify(state["anchor"],public)
        require(anchor["previousDigest"]==expected_anchor and state.get("accountLiveAnchor") is not None,
                "account_live_append_generation_conflict")
        return {"state":"account_live_anchor_already_advanced","tenant":tenant,"anchor":state["anchor"],
                "activationAllowed":False}
    require(state["generation"]==expected_generation and state["anchorDigest"]==expected_anchor,
            "account_live_append_generation_conflict")
    # The independent local renewal path stays valid during this specific
    # signed challenge. Refresh the pair before the bounded scans; never
    # extend a lease locally or hold the witness CAS open during I/O.
    publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,consumption_digest,
                          clock=clock,receive=receive,released=True)
    challenge=coordinator.call({"action":"challenge","tenant":tenant,"kind":"anchor",
                               "targetRole":None,"targetPvcUid":None,"purpose":"account_live_append"})
    ch=verify(challenge,public)
    state,confirmed=current()
    require(confirmed==receipt and ch==state["challenge"] and live_append_challenge_matches(state,ch,consumption_digest)
            and ch["generation"]==expected_generation and ch["anchorDigest"]==expected_anchor,
            "account_live_append_challenge_required")
    hosts=enrolled_hosts(state,cfg)
    trust=bootstrap_trust(state,{"tenant":tenant,"alias":alias})
    request={"tenant":tenant,"alias":alias,"action":"handoff-live-scan","consumptionDigest":consumption_digest,
             "challenge":challenge}
    # Independent host scans must overlap the same short lease window.
    # No concurrent witness writes; both results are checked before one CAS.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending={r:pool.submit(receive,hosts[r],request) for r in ROLES}
        proofs={r:pending[r].result() for r in ROLES}
    refs_by_role={r:verify_scan_evidence(ch,tenant,r,trust[r],proofs[r],int(clock())) for r in ROLES}
    require(refs_by_role["sync"]==refs_by_role["history"],"replicas_disagree")
    before,confirmed=current()
    require(confirmed==receipt and before["challenge"]==ch and before["anchorDigest"]==expected_anchor,
            "account_live_append_challenge_required")
    result=coordinator.call({"action":"anchor","tenant":tenant,**proofs})
    after,confirmed=current()
    anchor=verify(result,public)
    require(confirmed==receipt and after["anchor"]==result and after["challenge"] is None
            and after["refs"]==refs_by_role["sync"] and anchor["refsDigest"]==digest(after["refs"])
            and ((after["generation"]==expected_generation and after["anchorDigest"]==expected_anchor)
                 or (after["generation"]==expected_generation+1 and anchor["previousDigest"]==expected_anchor)),
            "account_live_append_ack_uncertain")
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    return {"state":"account_live_anchor_verified","tenant":tenant,"anchor":result,"activationAllowed":False}


def confirm_live_retention(kube,alias_client,coordinator,cfg,tenant,alias,public,consumption_digest,
                           expected_generation,expected_anchor,hold_id,*,clock=time.time,receive=call_host_request):
    """Private logical hold on the current signed main; never purge authority.

    Reserve in the existing witness, install exact root independently on
    both existing roles and confirm only by the existing full dual CAS.
    """
    from account_workload import paired_workloads
    from retention_protection import HOLD_ID,PREFIX,MIN_SECONDS,inspect_ticket
    from writer_fence import first_account_writer_state
    from writer_guard import Guard
    from tenant_config import bootstrap_trust
    require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
            and type(expected_generation) is int and expected_generation>0
            and isinstance(expected_anchor,str) and re.fullmatch(r"[a-f0-9]{64}",expected_anchor),
            "invalid_retention_request")
    ref=PREFIX+hold_id
    def current():
        reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
        s=coordinator.call({"action":"status","tenant":tenant})
        receipt=first_account_writer_state(s,public,tenant,alias,consumption_digest)
        pair,phases=paired_workloads(kube,tenant,receipt["plan"],released=True)
        require(pair==receipt["writers"] and all(v=="scheduled" for v in phases.values()),
                "account_live_identity_mismatch")
        return s,receipt
    def confirmed():
        s,_=current()
        anchor=verify(s["anchor"],public)
        status=coordinator.call({"action":"retention-status","tenant":tenant,"holdId":hold_id})
        require(anchor["refsDigest"]==digest(s["refs"])
                and status["state"]=="logical_retention_confirmed"
                and status["holdId"]==hold_id and status["ref"]==ref
                and s["refs"].get(ref)==status["oid"] and ref in s["refs"]
                and type(status["protectedSinceUnix"]) is int and status["protectedSinceUnix"]>0
                and status["notBeforeUnix"]==status["protectedSinceUnix"]+MIN_SECONDS
                and type(status["sourceGeneration"]) is int and type(status["confirmedGeneration"]) is int
                and 0<status["sourceGeneration"]<status["confirmedGeneration"]<=s["generation"]
                and status["purgeAllowed"] is False and status["independentRetentionVerified"] is False,
                "account_retention_ack_uncertain")
        return {"state":"account_retention_dual_anchored","tenant":tenant,"anchor":s["anchor"],
                "hold":status,"activationAllowed":False}
    state,receipt=current()
    if state["generation"]==expected_generation+1:
        require(verify(state["anchor"],public)["previousDigest"]==expected_anchor and ref in state["refs"],
                "account_live_append_generation_conflict")
        return confirmed()
    require(state["generation"]==expected_generation and state["anchorDigest"]==expected_anchor,
            "account_live_append_generation_conflict")
    if ref in state["refs"]:
        return confirmed()
    reserved=coordinator.call({"action":"reserve-retention","tenant":tenant,"holdId":hold_id,
                               "generation":expected_generation})
    require(reserved["state"]=="retention_reserved" and reserved["purgeAllowed"] is False,
            "account_retention_ticket_not_current")
    ticket=reserved["ticket"]
    data=inspect_ticket(ticket,public,tenant,int(clock()))
    require(data["holdId"]==hold_id and data["ref"]==ref
            and data["sourceGeneration"]<=expected_generation
            and (data["sourceGeneration"]<expected_generation
                 or (data["sourceAnchorDigest"]==expected_anchor
                     and data["oid"]==state["refs"]["refs/heads/main"])),
            "account_retention_ticket_not_current")
    publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,consumption_digest,
                           clock=clock,receive=receive,released=True)
    state,same=current()
    require(same==receipt and state["generation"]==expected_generation and state["anchorDigest"]==expected_anchor,
            "account_live_append_generation_conflict")
    hosts=enrolled_hosts(state,cfg)
    trust=bootstrap_trust(state,{"tenant":tenant,"alias":alias})
    request={"tenant":tenant,"alias":alias,"action":"handoff-retention-install",
             "consumptionDigest":consumption_digest,"ticket":ticket}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending={r:pool.submit(receive,hosts[r],request) for r in ROLES}
        proofs={r:verify(pending[r].result(),trust[r]["publicKey"]) for r in ROLES}
    before,same=current()
    require(same==receipt and before["generation"]==expected_generation and before["anchorDigest"]==expected_anchor,
            "account_live_append_generation_conflict")
    runtime_ids={}
    for role,proof in proofs.items():
        fields={"schema","kind","tenant","role","ticketDigest","consumptionDigest","startupDigest",
                "permit","runtimeId","verifiedUnix","ref","oid","alreadyPresent"}
        require(isinstance(proof,dict) and set(proof)==fields
                and proof["schema"]==1 and proof["kind"]=="account_retention_root_installed"
                and proof["tenant"]==tenant and proof["role"]==role
                and proof["ticketDigest"]==digest(ticket) and proof["consumptionDigest"]==consumption_digest
                and proof["startupDigest"]==receipt["startupDigests"][role]
                and proof["ref"]==ref and proof["oid"]==data["oid"]
                and type(proof["alreadyPresent"]) is bool and type(proof["verifiedUnix"]) is int
                and data["issuedUnix"]<=proof["verifiedUnix"]<=clock()<data["expiresUnix"]
                and isinstance(proof["runtimeId"],str) and re.fullmatch(r"[a-f0-9]{64}",proof["runtimeId"]),
                "account_retention_root_not_installed")
        guard=Guard(tenant,role,receipt["writers"][role],public,wall=clock)
        guard.check(proof["permit"])
        permit=verify(proof["permit"],public)
        require(permit["issuedUnix"]<=proof["verifiedUnix"]<permit["expiresUnix"]
                and before["writerFence"]["leases"][role]["sequence"]>=permit["sequence"],
                "account_retention_root_not_installed")
        runtime_ids[role]=proof["runtimeId"]
    require(len(set(runtime_ids.values()))==2 and (before.get("accountLiveAnchor") is None
            or verify(before["accountLiveAnchor"],public)["runtimeIds"]==runtime_ids),
            "account_retention_root_not_installed")
    anchor_live_append(kube,alias_client,coordinator,cfg,tenant,alias,public,consumption_digest,
                       expected_generation,expected_anchor,clock=clock,receive=receive)
    return confirmed()


def account_history_accounting(kube,alias_client,coordinator,cfg,tenant,alias,public,record,
                               *,clock=time.time,receive=call_host_request):
    """Authenticated accounting of the current signed generation, not admission.

    Compare both original independently authenticated physical role
    measurements. Return no plaintext, raw Git credentials or ref authority.
    """
    from tenant_config import live_account_snapshot,validate_history_measurement,bootstrap_trust
    from account_workload import paired_workloads
    from writer_guard import Guard
    if record["account"]["emailVerifiedUnix"] is None:
        return {"state":"history_accounting_forbidden"}
    state=coordinator.call({"action":"status","tenant":tenant})
    if state.get("writerFence") is None:
        return {"state":"history_accounting_not_ready"}
    cd=digest(state["accountAdmissionConsumed"])
    def current():
        reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
        s=coordinator.call({"action":"status","tenant":tenant})
        snap=live_account_snapshot(s,public,tenant,alias,cd)
        receipt=snap[1]["receipt"]
        require(snap[1]["accountWatermark"]["recordDigest"]==digest(record)
               and snap[1]["accountWatermark"]["version"]==record["version"],
               "account_history_accounting_not_current")
        pair,phases=paired_workloads(kube,tenant,receipt["plan"],released=True)
        require(pair==receipt["writers"] and all(v=="scheduled" for v in phases.values()),
                "account_live_identity_mismatch")
        return s,snap
    state,snap=current()
    receipt=snap[1]["receipt"]
    hosts=enrolled_hosts(state,cfg)
    trust=bootstrap_trust(state,{"tenant":tenant,"alias":alias})
    request={"tenant":tenant,"alias":alias,"action":"handoff-history-accounting","consumptionDigest":cd,
             "expectedVersion":record["version"],"previousDigest":digest(record),
             "expectedGeneration":state["generation"],"expectedAnchorDigest":state["anchorDigest"]}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending={r:pool.submit(receive,hosts[r],request) for r in ROLES}
        proofs={r:verify(pending[r].result(),trust[r]["publicKey"]) for r in ROLES}
    after,confirmed=current()
    require(snap==confirmed and after["refs"]==state["refs"],
            "account_history_accounting_not_current")
    runtime_ids={}
    measurement={}
    for role,proof in proofs.items():
        fields={"schema","kind","tenant","role","generation","anchorDigest","refsDigest",
                "accountVersion","accountDigest","consumptionDigest","startupDigest","permit",
                "runtimeId","verifiedUnix","measurement"}
        require(isinstance(proof,dict) and set(proof)==fields
                and proof["schema"]==1 and proof["kind"]=="account_history_accounting"
                and proof["tenant"]==tenant and proof["role"]==role
                and proof["generation"]==state["generation"] and proof["anchorDigest"]==state["anchorDigest"]
                and proof["refsDigest"]==digest(state["refs"])
                and proof["accountVersion"]==record["version"] and proof["accountDigest"]==digest(record)
                and proof["consumptionDigest"]==cd and proof["startupDigest"]==receipt["startupDigests"][role]
                and type(proof["verifiedUnix"]) is int and clock()-60<=proof["verifiedUnix"]<=clock()+5
                and isinstance(proof["runtimeId"],str) and re.fullmatch(r"[a-f0-9]{64}",proof["runtimeId"]),
                "account_history_accounting_not_current")
        guard=Guard(tenant,role,receipt["writers"][role],public,wall=clock)
        guard.check(proof["permit"])
        permit=verify(proof["permit"],public)
        require(permit["issuedUnix"]<=proof["verifiedUnix"]<permit["expiresUnix"]
                and after["writerFence"]["leases"][role]["sequence"]>=permit["sequence"],
                "account_history_accounting_not_current")
        runtime_ids[role]=proof["runtimeId"]
        measurement[role]=validate_history_measurement(proof["measurement"],state["refs"])
    require(len(set(runtime_ids.values()))==2 and (after.get("accountLiveAnchor") is None
            or verify(after["accountLiveAnchor"],public)["runtimeIds"]==runtime_ids),
            "account_history_accounting_not_current")
    require(measurement["sync"]==measurement["history"],"account_history_accounting_replicas_disagree")
    data=measurement["sync"]
    return {"state":"history_accounting_verified","tenant":tenant,"version":record["version"],"recordDigest":digest(record),
            "historyAccounting":{"generation":state["generation"],"asOfUnix":snap[0]["committedUnix"],
               **{k:data[k] for k in ("logicalHistoryBytes","blobCount","objectCount","representation")}}}


def account_vault(kube,alias_client,coordinator,cfg,tenant,alias,public,record,ciphertext=None,
                  *,clock=time.time,receive=call_host_request):
    """Only acknowledge a vault committed to both original native writers
    and the signed full-manifest witness. A lost ACK never allows overwrite.
    No general worker proxy or route activation."""
    from tenant_config import live_account_snapshot,vault_ciphertext,vault_entitled
    if ciphertext is not None:
        vault_ciphertext(ciphertext)
        if not vault_entitled(record["account"],clock()):
            return {"state":"vault_forbidden"}
    if record["account"]["emailVerifiedUnix"] is None:
        return {"state":"vault_forbidden"}
    state=coordinator.call({"action":"status","tenant":tenant})
    if state.get("writerFence") is None:
        return {"state":"vault_not_ready"}
    cd=digest(state["accountAdmissionConsumed"])
    def current():
        observed=coordinator.call({"action":"status","tenant":tenant})
        snap=live_account_snapshot(observed,public,tenant,alias,cd)
        require(snap[1]["accountWatermark"]["recordDigest"]==digest(record)
                and snap[1]["accountWatermark"]["version"]==record["version"],
                "account_vault_account_changed")
        reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
        return observed,snap
    state,snap=current()
    request={"tenant":tenant,"alias":alias,"consumptionDigest":cd,
             "expectedVersion":record["version"],"previousDigest":digest(record)}
    def created(observed):
        return observed.get("accountLiveAnchor") is not None and verify(observed["accountLiveAnchor"],public)["vaultCreated"]
    def read_pair(observed,snapshot):
        hosts=enrolled_hosts(observed,cfg)
        results=[receive(hosts[r],{**request,"action":"handoff-vault-read"}) for r in ROLES]
        head=observed["refs"]["refs/heads/gtm-vault"]
        for result in results:
            require(isinstance(result,dict) and set(result)=={"head","ciphertext"} and result["head"]==head,
                    "account_vault_ref_changed")
            if created(observed):
                vault_ciphertext(result["ciphertext"])
            else:
                require(result["ciphertext"] is None,"account_vault_ref_changed")
        require(results[0]==results[1] and current()[1]==snapshot,"account_vault_replicas_disagree")
        existing=results[0]["ciphertext"]
        if existing is None:
            return {"state":"vault_missing"}
        if ciphertext is not None and existing!=ciphertext:
            return {"state":"vault_conflict"}
        return {"state":"vault_found","ciphertext":existing,"replicated":True}
    if ciphertext is None or created(state):
        return read_pair(state,snap)
    publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,cd,clock=clock,receive=receive,released=True)
    require(current()[1]==snap,"account_vault_account_changed")
    hosts=enrolled_hosts(state,cfg)
    result=receive(hosts["sync"],{**request,"action":"handoff-vault-create","ciphertext":ciphertext})
    if result=={"state":"conflict"}:
        # A conflicting *unanchored* write is not a committed vault. The
        # exact original ciphertext may still retry; never report it found.
        return {"state":"vault_conflict"}
    require(result=={"state":"replicated"},"account_vault_worker_unavailable")
    anchor_live_append(kube,alias_client,coordinator,cfg,tenant,alias,public,cd,
                       state["generation"],state["anchorDigest"],clock=clock,receive=receive)
    after,after_snapshot=current()
    require(created(after),"account_vault_ack_uncertain")
    reply=read_pair(after,after_snapshot)
    require(reply.get("state")=="vault_found","account_vault_ack_uncertain")
    return reply


def release_writer_gates(kube,releaser,coordinator,cfg,tenant,alias,public,consumption_digest,
                         *,clock=time.time,receive=call_host_request):
    """Retry-safe, one-way native gate release; never change routing.

    A partial patch is not an activation receipt. Both role-local proofs
    and exact unexpired leases are reviewed again on retry, including when
    a previous request made one role schedulable but lost its ACK.
    """
    from account_workload import GATE,paired_workloads,ensure
    from writer_fence import account_admission_consumed
    from tenant_config import bootstrap_trust
    from writer_guard import Guard
    published=publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,
                        consumption_digest,clock=clock,receive=receive,released=True)
    state=coordinator.call({"action":"status","tenant":tenant})
    receipt=account_admission_consumed(state,public)
    trust=bootstrap_trust(state,{"tenant":tenant,"alias":alias})
    def review():
        current=coordinator.call({"action":"status","tenant":tenant})
        require(current==state and digest(current["accountAdmissionConsumed"])==consumption_digest
                and current["generation"]==receipt["generation"] and current["anchorDigest"]==receipt["anchorDigest"]
                and current["writerFence"]["epoch"]==1 and current["writerFence"]["phase"]=="open"
                and current["writerFence"]["writers"]==receipt["writers"]
                and current["challenge"] is None and current["repair"] is None
                and current.get("providerHandoff") is None,
                "account_gate_release_state_changed")
        pair,phases=paired_workloads(kube,tenant,receipt["plan"],released=True)
        require(pair==receipt["writers"],"account_live_identity_mismatch")
        for role in ROLES:
            proof=verify(published["proofs"][role],trust[role]["publicKey"])
            lease=current["writerFence"]["leases"][role]
            Guard(tenant,role,pair[role],public,wall=clock).check(lease["envelope"])
            require(proof["permitDigest"]==digest(lease["envelope"])
                    and lease["expiresUnix"]>clock()+10,"account_gate_release_lease_expiring")
        return pair,phases
    ns="/api/v1/namespaces/"+tenant
    selector={"gtm.io/tenant":tenant,"app":"history"}
    port={"name":"https","port":3000,"protocol":"TCP","targetPort":3000}
    review()
    # Keep public clients closed. Only DNS and Sync -> History HTTPS are
    # needed during initial startup; a later independently authorized
    # routing transition must replace this startup isolation deliberately.
    policy_spec={"podSelector":{},"policyTypes":["Ingress","Egress"],
        "ingress":[{"from":[{"podSelector":{"matchLabels":{"app":"sync","gtm.io/tenant":tenant}}}],
                    "ports":[{"protocol":"TCP","port":3000}]}],
        "egress":[{"to":[{"podSelector":{"matchLabels":selector}}],"ports":[{"protocol":"TCP","port":3000}]},
                  {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},
                          "podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],
                   "ports":[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]}]}
    ensure(releaser,"/apis/networking.k8s.io/v1/namespaces/"+tenant+"/networkpolicies","gtmd-initial-isolation",
           {"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
            "metadata":{"name":"gtmd-initial-isolation","namespace":tenant},"spec":policy_spec},
           lambda v:v["metadata"].get("namespace")==tenant and v["metadata"].get("name")=="gtmd-initial-isolation"
                and not v["metadata"].get("deletionTimestamp") and v["spec"]==policy_spec)
    ensure(releaser,ns+"/services","history",{"apiVersion":"v1","kind":"Service",
             "metadata":{"name":"history","namespace":tenant},
             "spec":{"type":"ClusterIP","selector":selector,"ports":[port]}},
           lambda v: v["metadata"].get("namespace")==tenant and v["metadata"].get("name")=="history"
                and not v["metadata"].get("deletionTimestamp") and v["spec"]["type"]=="ClusterIP"
                and v["spec"].get("clusterIP") not in (None,"","None")
                and not v["spec"].get("externalIPs") and v["spec"]["selector"]==selector
                and v["spec"]["ports"]==[port])
    for role in ("history","sync"):
        pair,phases=review()
        if phases[role]!="gated":
            continue
        path=ns+"/pods/"+role+"-0"
        pod=kube.get(path)
        m=pod["metadata"]
        require(m["uid"]==pair[role]["podUid"] and pod["spec"]["schedulingGates"]==[{"name":GATE}],
                "account_gate_release_workload_changed")
        releaser.patch(path,[{"op":"test","path":"/metadata/uid","value":m["uid"]},
            {"op":"test","path":"/metadata/resourceVersion","value":m["resourceVersion"]},
            {"op":"test","path":"/spec/schedulingGates","value":[{"name":GATE}]},
            {"op":"remove","path":"/spec/schedulingGates"}])
    _,phases=review()
    require(all(v!="gated" for v in phases.values()),"account_gate_release_incomplete")
    return {"state":"account_writer_gates_released","tenant":tenant,"consumptionDigest":consumption_digest,
            "activationAllowed":False}



def start_initial_writers(kube,approver,creator,releaser,alias_client,coordinator,cfg,tenant,alias,public,
                          expected_generation,version,settings,materials,*,confirm_consumption=None,clock=time.time,
                          receive=call_host_request,open_source=source_session):
    """Operator-only resumable initial account startup, never public route.

    expected_generation identifies the verified account before the initial
    checkpoint. No generation guesses, replacement, cancellation, or
    intervention into a live non-initial epoch. Each stage keeps its
    existing distinct native principal and signed/physical checks.
    """
    from account_workload import (admit,candidate,configuration,secret_data,CONFIG,
                                  validate_history_tls,validate_runtime_seeds,paired_workloads)
    from writer_fence import (account_handoff_binding,account_admission_reservation,
                              first_account_writer_state)
    require(type(expected_generation) is int and expected_generation>0 and
            isinstance(version,str) and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+",version),
            "invalid_checkpoint_request")
    settings=configuration(settings)
    require(confirm_consumption is None or (isinstance(confirm_consumption,str) and
            re.fullmatch(r"[a-f0-9]{64}",confirm_consumption)),"invalid_account_initial_permit_request")
    seeds,ca,cert,key=materials
    validate_runtime_seeds(seeds)
    validate_history_tls(tenant,ca,cert,key)
    require(len({id(v) for v in (kube,approver,creator,releaser)})==4,
            "account_admission_actors_not_independent")
    target=expected_generation+1
    def status():
        s=coordinator.call({"action":"status","tenant":tenant})
        require(s["tenant"]==tenant and s.get("accountBootstrapAlias")==alias
                and s["generation"] in (expected_generation,target)
                and s.get("repair") is None and s.get("providerHandoff") is None,
                "account_initial_start_generation_conflict")
        return s
    def verify_materials():
        # Immutable TLS and infrastructure seeds must match even on an
        # exact retry. Never rotate or replace a reservation's Secrets.
        ns="/api/v1/namespaces/"+tenant+"/secrets/"
        for role,name,expected in (
                ("history","gtmd-history-tls",{"ca.crt":ca,"tls.crt":cert,"tls.key":key}),
                ("sync","gtmd-sync-ca",{"tls.crt":ca}),
                ("history","gtmd-history-runtime",{k:v.encode() for k,v in seeds.items()})):
            kind,keys=CONFIG[role][name]
            actual=secret_data(approver.get(ns+name),tenant,name,kind,keys)
            require(all(actual[k]==v for k,v in expected.items()),"account_initial_start_materials_conflict")
    s=status()
    reservation_guard(alias_client,tenant,alias,clock(),bound_only=True)
    if confirm_consumption is not None:
        require(s.get("accountAdmissionConsumed") is not None
                and digest(s["accountAdmissionConsumed"])==confirm_consumption,
                "account_initial_start_consumption_conflict")
    if s.get("accountAdmissionConsumed") is None:
        require(s.get("writerFence") is None,"account_initial_start_generation_conflict")
        if s["generation"]==expected_generation:
            seal_sync_checkpoint(alias_client,coordinator,cfg,tenant,alias,public,
                                 expected_generation,version,clock=clock,open_source=open_source,receive=receive)
            s=status()
        require(s["generation"]==target,"account_initial_start_generation_conflict")
        account_handoff_binding(s,public)
        if s.get("accountAdmission") is None:
            # Fresh independent ready proofs (or exact lost ACK) precede
            # approving immutable inputs and binding the native manifest.
            try:
                handoff=prepare_writer_handoff(alias_client,coordinator,cfg,tenant,alias,public,
                                               target,version,clock=clock,receive=receive)
            except RecoveryError as exc:
                # The fixed role-host SSH command cannot promote native
                # metadata. Preserve that root-only trust boundary. A
                # checkpoint can already be durable even if History's
                # local promotion or its acknowledgement is absent.
                if str(exc)!="host_account_history_not_promoted":
                    raise
                unchanged=status()
                require(unchanged==s,"account_handoff_state_changed")
                return {"state":"account_initial_history_promotion_required","tenant":tenant,
                        "generation":target,"activationAllowed":False}
            prepare_writer_runtime_config(approver,alias_client,coordinator,cfg,tenant,alias,public,
                                          target,version,*materials,clock=clock,receive=receive)
            s=status()
            plan,_=candidate(approver,s,settings)
            reserve_writer_admission(alias_client,coordinator,cfg,tenant,alias,public,target,version,
                                     digest(handoff["receipt"]),plan,clock=clock,receive=receive)
            s=status()
        verify_materials()
        reserved=account_admission_reservation(s,public)
        require(candidate(approver,s,settings)[0]==reserved["plan"],
                "account_admission_reservation_conflict")
        admitted=admit(approver,creator,coordinator,public,tenant,settings)
        require(admitted["state"]=="account_workloads_gated","account_initial_start_admission_uncertain")
        consume_writer_admission(kube,alias_client,coordinator,cfg,tenant,alias,public,target,version,
                                  digest(s["accountAdmission"]),clock=clock,receive=receive)
        s=status()
    consumption_digest=digest(s["accountAdmissionConsumed"])
    receipt=first_account_writer_state(s,public,tenant,alias,consumption_digest)
    require(receipt["generation"]==target,"account_initial_start_generation_conflict")
    verify_materials()
    require(candidate(approver,s,settings)[0]==receipt["plan"],"account_admission_reservation_conflict")
    pair,phases=paired_workloads(kube,tenant,receipt["plan"],released=True)
    require(pair==receipt["writers"],"account_live_identity_mismatch")
    # Initial permit publication remains a separate explicit review while
    # both Pods are gated. On a partial/lost release ACK, it is not legal
    # to use the stopped-only path; release rechecks the live pair.
    if confirm_consumption is None:
        require(all(v=="gated" for v in phases.values()),"account_initial_start_already_released")
        publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,consumption_digest,
                              clock=clock,receive=receive)
        # Expose only the receipt digest (not tokens or credentials). The
        # operator installs the independent role-local renewal timers with
        # this exact digest BEFORE confirming release. This is the existing
        # runbook's prerequisite, not a way to restart a dead role.
        return {"state":"account_initial_writers_prepared","tenant":tenant,"generation":target,
                "consumptionDigest":consumption_digest,"activationAllowed":False}
    release_writer_gates(kube,releaser,coordinator,cfg,tenant,alias,public,consumption_digest,
                         clock=clock,receive=receive)
    # A successful gate patch is not a successful runtime mount. Keep
    # reviewing both signed role proofs; no logs/readiness inference or
    # manual Pod exec. A concrete bad identity/mount fails immediately;
    # only not-yet-running tasks are allowed the bounded wait.
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        observed=publish_writer_permits(kube,coordinator,cfg,tenant,alias,public,consumption_digest,
                                        clock=clock,receive=receive,released=True)
        if time.monotonic()<=deadline and all(observed["proofs"][role]["payload"]["runtimeVerified"] is True for role in ROLES):
            return {"state":"account_initial_writer_mounts_verified","tenant":tenant,"generation":target,
                    "consumptionDigest":consumption_digest,"activationAllowed":False}
        time.sleep(2)
    require(False,"account_initial_start_runtime_timeout")



def resume_account(alias_client,coordinator,cfg,tenant,alias,witness_public,state,*,clock=time.time):
    """Finish only a signed candidate already on Sync; never allocate or mint credentials."""
    enrollment=existing_enrollment(state,tenant,alias)
    initial=enrollment["generation"]==0
    ch=state.get("challenge")
    require(isinstance(ch,dict) and ch.get("alias")==alias
            and ch.get("purpose")==("account_bootstrap" if initial else "account_pre_enrollment"),
            "account_api_pending_reconciliation")
    if initial:
        return bootstrap(None,alias_client,coordinator,None,cfg,tenant,alias,witness_public,
                         None,None,clock=clock,resume=True)
    watermark=account_watermark(state["accountWatermark"],witness_public,tenant)
    require(watermark is not None,"account_watermark_missing")
    return update(alias_client,coordinator,cfg,tenant,alias,witness_public,
                  watermark["version"],watermark["recordDigest"],None,None,clock=clock,resume=True)


def api_projection(record):
    # Private pipe response only: no technical passwords, recipients or
    # authority evidence cross into the HTTP process.
    return {"state":"found","tenant":record["tenant"],"version":record["version"],
            "recordDigest":digest(record),"account":record["account"]}


def api_request(request,kube,alias_client,coordinator,storage,cfg,witness_public,routing_key,
                registration_emails,*,clock=time.time,sleep=time.sleep):
    """Existing pre-writer operations for the trusted ControlPlane process.

    Never accept arbitrary repository paths, host destinations, technical
    credentials or proofs from HTTP. No arbitrary live writer, DNS or repair authority.
    """
    import secrets
    from account_alias import derive_alias, derive_auth_source
    from tenant_config import validate_account,validate_initial_account,HASH
    require(isinstance(request,dict),"account_api_invalid_request")
    action=request.get("action")
    fields={
        "lookup-email":{"action","email","source"},
        "lookup-id":{"action","tenant"},
        "lookup-id-for-auth":{"action","tenant","source"},
        "create":{"action","tenant","account","source"},
        "update":{"action","tenant","expectedVersion","previousDigest","account"},
        "change-password":{"action","tenant","expectedVersion","previousDigest","account"},
        "history-accounting":{"action","tenant","expectedVersion","previousDigest"},
        "vault-read":{"action","tenant","expectedVersion","previousDigest"},
        "vault-create":{"action","tenant","expectedVersion","previousDigest","ciphertext"}}
    require(isinstance(action,str) and action in fields and set(request)==fields[action],
            "account_api_invalid_request")
    def alias_for(email):
        require(isinstance(email,str) and email.isascii() and 0<len(email)<=254,
                "account_api_invalid_email")
        return derive_alias(email,routing_key)
    def admitted(alias):
        source=derive_auth_source(request["source"],routing_key)
        answer=alias_client.call({"action":"auth-admit","alias":alias,"source":source})
        require(answer in ({"state":"admitted"},{"state":"rate_limited"}),
                "auth_admission_invalid_reply")
        return answer["state"]=="admitted"
    def alias_state(alias):
        state=alias_client.call({"action":"alias-status","alias":alias})
        require(isinstance(state,dict) and state.get("routingAllowed") is False
                and state.get("state") in ("unreserved","pending","expired_pending","bound"),
                "account_api_invalid_alias_state")
        if state["state"]!="unreserved":
            require(isinstance(state.get("tenant"),str) and TENANT.fullmatch(state["tenant"]),
                    "account_api_invalid_tenant")
        return state
    def load(tenant,alias):
        state=coordinator.call({"action":"status","tenant":tenant},missing_ok=True)
        require(state is not None,"account_api_pending_reconciliation")
        resumed=None
        read_options={}
        if state.get("challenge") is not None and state["challenge"].get("purpose")!="account_live_append":
            try:
                resumed=resume_account(alias_client,coordinator,cfg,tenant,alias,witness_public,state,clock=clock)
            except RecoveryError as exc:
                if str(exc)!="account_resume_candidate_missing" or state["generation"]<1:
                    raise
                # A crash before publishing a candidate can leave an existing
                # account challenge active. Return the OLD committed snapshot
                # only if BOTH roles still independently match its exact refs.
                # Never acknowledge or reset an unpublished operation.
                latest=coordinator.call({"action":"status","tenant":tenant})
                require(latest["generation"]==state["generation"]
                        and latest["anchorDigest"]==state["anchorDigest"]
                        and latest.get("challenge") is not None,"account_resume_state_changed")
                ch=coordinator.call({"action":"challenge","tenant":tenant,"kind":"anchor",
                                     "targetRole":None,"targetPvcUid":None,"alias":alias})
                signed=verify(ch,witness_public)
                require(signed.get("generation")==state["generation"]
                        and signed.get("anchorDigest")==state["anchorDigest"],
                        "account_resume_state_changed")
                read_options={"account_challenge":ch,"clock":clock}
        record=read_account(alias_client,coordinator,cfg,tenant,alias,witness_public,**read_options)
        require(record["tenant"]==tenant and alias_for(record["account"]["email"])==alias,
                "account_api_identity_mismatch")
        require(resumed is None or digest(record)==resumed["recordDigest"],
                "account_resume_state_changed")
        return record
    if action=="lookup-email":
        alias=alias_for(request["email"])
        if not admitted(alias):
            return {"state":"rate_limited"}
        state=alias_state(alias)
        if state["state"]=="unreserved":
            return {"state":"missing"}
        require(state["state"] in ("bound","pending"),"account_api_pending_reconciliation")
        record=load(state["tenant"],alias)
        require(record["account"]["email"]==request["email"],"account_api_identity_mismatch")
        return api_projection(record)
    tenant=request["tenant"]
    require(isinstance(tenant,str) and TENANT.fullmatch(tenant),"account_api_invalid_tenant")
    if action=="create":
        account=request["account"]
        validate_initial_account(account)
        # Development only: an explicit synthetic-address allowlist and
        # preallocated static PV pool. No production abuse/capacity waiver.
        require(account["email"] in registration_emails,"account_api_registration_disabled")
        alias=alias_for(account["email"])
        if not admitted(alias):
            return {"state":"rate_limited"}
        state=alias_state(alias)
        if state["state"] in ("bound","pending"):
            # Even a bound alias alone is not proof of a usable account.
            # Finish or read the original account independently on both roles.
            # Never grant a token or replace its UUID/credentials.
            existing=load(state["tenant"],alias)
            require(existing["account"]["email"]==account["email"],
                    "account_api_identity_mismatch")
            return {"state":"conflict"}
        require(state["state"]=="unreserved","account_api_pending_reconciliation")
        reserved=alias_client.call({"action":"alias-reserve","alias":alias,"tenant":tenant})
        require(reserved.get("state")=="pending" and reserved.get("tenant")==tenant
                and reserved.get("routingAllowed") is False,"account_api_reservation_uncertain")
        technical={"historyPasswords":{name:secrets.token_urlsafe(32)
                    for name in ("archive","sync","reader")}}
        # Preserve the identical candidate while the native static binder
        # catches up. No background queue, release or generated replacement UUID.
        deadline=clock()+30
        while True:
            result=bootstrap(kube,alias_client,coordinator,storage,cfg,tenant,alias,
                             witness_public,technical,account,clock=clock)
            if result["state"]=="account_bootstrap_anchored":
                break
            require(result["state"]=="waiting_for_binding" and clock()<deadline,
                    "account_api_allocation_pending")
            sleep(1)
        record=load(tenant,alias)
        require(record["version"]==1 and record["account"]==account
                and record["technical"]==technical
                and digest(record)==result["recordDigest"],"account_api_create_uncertain")
        return api_projection(record)
    status=coordinator.call({"action":"status","tenant":tenant},missing_ok=True)
    if status is None:
        require(action in ("lookup-id","lookup-id-for-auth"),"account_api_missing_update")
        return {"state":"missing"}
    alias=status.get("accountBootstrapAlias")
    check_alias(alias)
    if action=="lookup-id-for-auth" and not admitted(alias):
        return {"state":"rate_limited"}
    record=load(tenant,alias)
    if action in ("lookup-id","lookup-id-for-auth"):
        return api_projection(record)
    if action=="history-accounting":
        require(type(request["expectedVersion"]) is int and request["expectedVersion"]==record["version"]
                and request["previousDigest"]==digest(record),"account_history_accounting_not_current")
        return account_history_accounting(kube,alias_client,coordinator,cfg,tenant,alias,witness_public,record,clock=clock)
    if action in ("vault-read","vault-create"):
        require(type(request["expectedVersion"]) is int and request["expectedVersion"]==record["version"]
                and request["previousDigest"]==digest(record),"account_vault_account_changed")
        if action=="vault-create":
            require(isinstance(request["ciphertext"],str),"account_vault_invalid_ciphertext")
        return account_vault(kube,alias_client,coordinator,cfg,tenant,alias,witness_public,record,
                             request.get("ciphertext"),clock=clock)
    require(status.get("writerFence") is None,"account_live_update_not_implemented")
    account=request["account"]
    validate_account(account)
    expected=request["expectedVersion"]
    previous=request["previousDigest"]
    require(type(expected) is int and expected>=1 and isinstance(previous,str)
            and HASH.fullmatch(previous),"account_api_invalid_version")
    # Separate closed transitions: no change of unrelated business state.
    mutable=({"passwordHash"} if action=="change-password" else
             {"emailVerifiedUnix","trialUntilUnix","verificationTokenHash",
              "verificationExpiresUnix","verificationSentUnix"})
    require(all(record["account"][k]==account[k] for k in account.keys()-mutable),
            "account_api_non_auth_change")
    if record["version"]==expected+1:
        require(record["previousConfig"]==previous and record["account"]==account,
                "account_api_update_conflict")
        return api_projection(record)
    require(record["version"]==expected and digest(record)==previous,
            "account_api_update_conflict")
    prior=record["account"]
    if action=="change-password":
        require(prior["emailVerifiedUnix"] is not None and prior["passwordHash"]!=account["passwordHash"],
                "account_api_invalid_password_change")
    else:
        require(prior["emailVerifiedUnix"] is None,"account_api_already_verified")
        # The shared C# AccountRegistration owns token generation, cooldown
        # and verification. The private bridge also restricts field transitions.
        if account["emailVerifiedUnix"] is not None:
            require(account["verificationTokenHash"] is None
                    and account["verificationExpiresUnix"] is None
                    and account["verificationSentUnix"]==prior["verificationSentUnix"],
                    "account_api_invalid_verification")
        else:
            sent=account["verificationSentUnix"]
            expiry=account["verificationExpiresUnix"]
            require(account["verificationTokenHash"] is not None
                    and sent is not None and expiry is not None
                    and (prior["verificationSentUnix"] is None or
                         sent>=prior["verificationSentUnix"]+600),
                    "account_api_invalid_resend")
            # A recoverable valid token may be sent again after cooldown,
            # but its original expiry must not move. A newly issued token
            # must have the ordinary 24-hour validity.
            same_token=account["verificationTokenHash"]==prior["verificationTokenHash"]
            require((same_token and expiry==prior["verificationExpiresUnix"] and sent<expiry)
                    or (not same_token and expiry==sent+86400),
                    "account_api_invalid_resend")
    result=update(alias_client,coordinator,cfg,tenant,alias,witness_public,expected,previous,
                  record["technical"],account,clock=clock)
    confirmed=load(tenant,alias)
    require(confirmed["version"]==expected+1 and confirmed["account"]==account
            and confirmed["technical"]==record["technical"]
            and digest(confirmed)==result["recordDigest"],"account_api_update_uncertain")
    return api_projection(confirmed)


def api_main(config_path):
    import sys
    try:
        # Fixed operator-owned file. All secrets are separate regular files;
        # never accept paths or configuration from the stdin request.
        cfg=decode(read(trust_file(config_path,private=True)))
        files={"inventory","coordinatorInventory","kubeCa","kubeToken","witnessCa",
               "aliasCert","aliasKey","coordinatorCert","coordinatorKey","witnessPublic","routingKey"}
        private={"kubeToken","aliasKey","coordinatorKey","routingKey"}
        require(isinstance(cfg,dict) and set(cfg)==files|{
                    "kubeEndpoint","witnessEndpoint","registrationEmails"},
                "account_api_invalid_config")
        for field in files:
            trust_file(cfg[field],private=field in private)
        require(len({cfg[k] for k in private})==len(private),
                "account_api_secret_scope_conflict")
        addresses=cfg["registrationEmails"]
        require(isinstance(addresses,list) and len(addresses)<=20
                and all(isinstance(e,str) and e.isascii() and 0<len(e)<=254 for e in addresses)
                and len(set(addresses))==len(addresses),"account_api_invalid_registration_allowlist")
        alias=Client(cfg["witnessEndpoint"],cfg["witnessCa"],cfg["aliasCert"],cfg["aliasKey"])
        coordinator=Client(cfg["witnessEndpoint"],cfg["witnessCa"],cfg["coordinatorCert"],cfg["coordinatorKey"])
        result=api_request(decode(sys.stdin.buffer.read(MAX+1)),
            Kube(cfg["kubeEndpoint"],cfg["kubeCa"],cfg["kubeToken"]),alias,coordinator,
            inventory(decode(read(cfg["inventory"]))),decode(read(cfg["coordinatorInventory"])),
            cfg["witnessPublic"],read(cfg["routingKey"],4096),addresses)
        print(json.dumps(result,separators=(",",":")))
        return 0
    except (RecoveryError,ApiError,OSError,ValueError,TypeError,KeyError,AttributeError,
            RuntimeError,subprocess.SubprocessError) as exc:
        reason=str(exc) if isinstance(exc,RecoveryError) else "account_api_io_failure"
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,100}",reason):
            reason="account_api_blocked"
        print(json.dumps({"state":"blocked","reason":reason}))
        return 1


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
    operation.add_argument("--seal-sync-checkpoint",action="store_true")
    operation.add_argument("--prepare-writer-handoff",action="store_true")
    operation.add_argument("--close-writer-handoff",action="store_true")
    operation.add_argument("--prepare-writer-runtime-config",action="store_true")
    for field in ("approver-token","runtime-history-seeds","runtime-history-ca","runtime-history-cert","runtime-history-key"):
        p.add_argument("--"+field)
    operation.add_argument("--reserve-writer-admission",action="store_true")
    operation.add_argument("--consume-writer-admission",action="store_true")
    operation.add_argument("--publish-writer-permits",action="store_true")
    operation.add_argument("--renew-writer-permits",action="store_true")
    operation.add_argument("--release-writer-gates",action="store_true")
    operation.add_argument("--start-initial-writers",action="store_true")
    operation.add_argument("--anchor-live-append",action="store_true")
    operation.add_argument("--confirm-live-retention",action="store_true")
    p.add_argument("--creator-token")
    p.add_argument("--releaser-token")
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
        if a.start_initial_writers:
            import sys
            trust_file(a.witness_public)
            names=("approver_token","creator_token","releaser_token","runtime_history_seeds",
                   "runtime_history_ca","runtime_history_cert","runtime_history_key")
            for name in names:
                require(getattr(a,name) is not None,"account_runtime_config_inputs_required")
                trust_file(getattr(a,name),private=name.endswith("_token") or name in
                           ("runtime_history_seeds","runtime_history_key"))
            # Path independence alone is insufficient if the same token is
            # copied to different files. All four native credentials must
            # be distinct, including the existing coordinator credential.
            token_paths=[a.kube_token,a.approver_token,a.creator_token,a.releaser_token]
            require(len({Path(t).resolve() for t in token_paths})==4
                    and len({digest(read(t,65536).decode().strip()) for t in token_paths})==4,
                    "account_admission_actors_not_independent")
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request) in (
                    {"expectedGeneration","engineVersion","settings"},
                    {"expectedGeneration","engineVersion","settings","confirmConsumptionDigest"}),
                    "invalid_checkpoint_request")
            approver,creator,releaser=(Kube(a.kube_endpoint,a.kube_ca,t) for t in token_paths[1:])
            result=start_initial_writers(args[0],approver,creator,releaser,alias,coordinator,args[4],
                a.tenant,a.alias,a.witness_public,request["expectedGeneration"],request["engineVersion"],
                request["settings"],(decode(read(a.runtime_history_seeds)),read(a.runtime_history_ca,65536),
                                     read(a.runtime_history_cert,65536),read(a.runtime_history_key,65536)),
                confirm_consumption=request.get("confirmConsumptionDigest"))
        elif a.prepare_writer_runtime_config:
            import sys
            trust_file(a.witness_public)
            for name in ("approver_token","runtime_history_seeds","runtime_history_ca","runtime_history_cert","runtime_history_key"):
                require(getattr(a,name) is not None,"account_runtime_config_inputs_required")
                trust_file(getattr(a,name),private=name in ("approver_token","runtime_history_seeds","runtime_history_key"))
            require(Path(a.approver_token).resolve()!=Path(a.kube_token).resolve(),
                    "account_admission_actors_not_independent")
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"expectedGeneration","engineVersion"},
                    "invalid_checkpoint_request")
            approver=Kube(a.kube_endpoint,a.kube_ca,a.approver_token)
            result=prepare_writer_runtime_config(approver,alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                request["expectedGeneration"],request["engineVersion"],decode(read(a.runtime_history_seeds)),
                read(a.runtime_history_ca,65536),read(a.runtime_history_cert,65536),read(a.runtime_history_key,65536))
        elif a.bootstrap_request_stdin:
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
        elif a.confirm_live_retention:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"consumptionDigest","expectedGeneration","expectedAnchorDigest","holdId"},
                    "invalid_retention_request")
            result=confirm_live_retention(args[0],alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                        request["consumptionDigest"],request["expectedGeneration"],request["expectedAnchorDigest"],
                        request["holdId"])
        elif a.anchor_live_append:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"consumptionDigest","expectedGeneration","expectedAnchorDigest"},
                    "invalid_account_initial_permit_request")
            result=anchor_live_append(args[0],alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                        request["consumptionDigest"],request["expectedGeneration"],request["expectedAnchorDigest"])
        elif a.publish_writer_permits or a.renew_writer_permits or a.release_writer_gates:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"consumptionDigest"},
                    "invalid_account_initial_permit_request")
            if a.release_writer_gates:
                require(a.releaser_token is not None,"account_gate_releaser_required")
                trust_file(a.releaser_token,private=True)
                require(Path(a.releaser_token).resolve()!=Path(a.kube_token).resolve(),
                        "account_admission_actors_not_independent")
                result=release_writer_gates(args[0],Kube(a.kube_endpoint,a.kube_ca,a.releaser_token),
                        coordinator,args[4],a.tenant,a.alias,a.witness_public,request["consumptionDigest"])
            else:
                result=publish_writer_permits(args[0],coordinator,args[4],a.tenant,a.alias,a.witness_public,
                        request["consumptionDigest"],released=a.renew_writer_permits)
        elif a.consume_writer_admission:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            require(isinstance(request,dict) and set(request)=={"expectedGeneration","engineVersion","reservationDigest"},
                    "invalid_account_startup_request")
            result=consume_writer_admission(args[0],alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                       request["expectedGeneration"],request["engineVersion"],request["reservationDigest"])
        elif a.seal_sync_checkpoint or a.prepare_writer_handoff or a.close_writer_handoff or a.reserve_writer_admission:
            import sys
            trust_file(a.witness_public)
            request=decode(sys.stdin.buffer.read(MAX+1))
            fields={"expectedGeneration","engineVersion"}
            if a.close_writer_handoff or a.reserve_writer_admission:
                fields.add("receiptDigest")
            if a.reserve_writer_admission:
                fields.add("plan")
            require(isinstance(request,dict) and set(request)==fields,"invalid_checkpoint_request")
            operation=(reserve_writer_admission if a.reserve_writer_admission else
                       close_writer_handoff if a.close_writer_handoff else
                       seal_sync_checkpoint if a.seal_sync_checkpoint else prepare_writer_handoff)
            extra=[request["receiptDigest"]] if a.close_writer_handoff or a.reserve_writer_admission else []
            if a.reserve_writer_admission:
                extra.append(request["plan"])
            result=operation(alias,coordinator,args[4],a.tenant,a.alias,a.witness_public,
                             request["expectedGeneration"],request["engineVersion"],*extra)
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
    import sys
    if len(sys.argv)==3 and sys.argv[1]=="--api-config":
        raise SystemExit(api_main(sys.argv[2]))
    raise SystemExit(main())
