#!/usr/bin/env python3
"""Private mTLS API for the independent metadata witness.

Only explicitly pinned coordinator certificates may invoke it. The
coordinator still cannot forge replica attestations or enable live cutover.
Initialization remains an offline operator action, not an API endpoint.
"""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import ssl
import threading

from recovery_crypto import RecoveryError, canonical, decode, MAX
from recovery_witness import Witness, config, require, TENANT


RETENTION_ACTIONS={"retention-intent-open","retention-intent-cancel","retention-intent-status","retention-incident-extend"}
ACCOUNT_ALIAS_ACTIONS={"alias-reserve", "alias-status", "auth-admit"}


def dispatch(witness, data):
    if isinstance(data, dict) and isinstance(data.get("action"), str) and data["action"] in ACCOUNT_ALIAS_ACTIONS:
        from account_alias import reserve, status, auth_admit
        if data["action"] == "auth-admit":
            require(set(data) == {"action", "alias", "source"}, "invalid_request_fields")
            return auth_admit(witness,data["alias"],data["source"])
        if data["action"] == "alias-status":
            require(set(data) == {"action", "alias"}, "invalid_request_fields")
            return status(witness, data["alias"])
        require(set(data) == {"action", "alias", "tenant"}, "invalid_request_fields")
        return reserve(witness, data["alias"], data["tenant"])
    require(isinstance(data, dict) and isinstance(data.get("tenant"), str)
            and TENANT.fullmatch(data["tenant"]), "invalid_request")
    tenant = data["tenant"]
    operation = data.get("action")
    base = {"tenant", "action"}
    fields = {"account-enroll": {"alias", "allocations"}, "account-handoff-ready": {"proofs"}, "account-handoff-close": {"receiptDigest","proofs"}, "account-admission-reserve": {"receiptDigest","plan","proofs"}, "account-admission-consume": {"reservationDigest","proofs"}, "status": set(), "challenge": {"kind", "targetRole", "targetPvcUid"},
              "anchor": {"sync", "history"},
              "frozen-anchor-challenge": set(),
              "frozen-anchor-commit": {"challenge","sync","history","expectedRefsDigest"},
              "start-repair": {"evidence"},
              "ticket": {"operation"}, "receipt": {"operation", "evidence"},
              "retire-attempt": {"operation", "evidence"},
              "abort": {"operation"}, "writer-permit": {"role","evidence"}, "account-startup-permit": {"role","evidence"},
              "freeze-writers": {"incident"}, "confirm-writer-stop": {"role","evidence"},
              "cutover-status": set(), "plan-repair": {"incident","targetRole","targetPvcUid"},
              "resume-challenge": set(), "resume-freeze": set(),
              "reserve-retention": {"holdId","generation"}, "retention-status": {"holdId"},
              "retention-intent-open": {"holdId","pathDigest"}, "retention-intent-cancel": {"holdId","pathDigest"},
              "retention-intent-status": {"holdId","pathDigest"}, "retention-incident-extend": {"untilUnix"}}
    require(isinstance(operation, str) and operation in fields, "invalid_request_fields")
    expected = base | fields[operation]
    if operation == "challenge" and "alias" in data:
        expected = expected | {"alias"}
        require(data["alias"] is not None, "invalid_account_alias")
    if operation == "challenge" and "purpose" in data:
        expected = expected | {"purpose"}
        require(data["purpose"] in ("account_sync_checkpoint","account_live_append"), "invalid_challenge_purpose")
    if operation == "plan-repair" and "targetLivePvcUid" in data:
        expected = expected | {"targetLivePvcUid"}
        require(data["targetLivePvcUid"] is not None, "invalid_live_repair_target")
    require(set(data) == expected, "invalid_request_fields")
    if operation == "account-enroll":
        from account_enrollment import enroll
        return enroll(witness, tenant, data["alias"], data["allocations"])
    if operation == "account-handoff-ready":
        from writer_fence import prepare_account_handoff
        return prepare_account_handoff(witness,tenant,data["proofs"])
    if operation == "account-admission-reserve":
        from writer_fence import reserve_account_admission
        return reserve_account_admission(witness,tenant,data["receiptDigest"],data["plan"],data["proofs"])
    if operation == "account-admission-consume":
        from writer_fence import consume_account_admission
        return consume_account_admission(witness,tenant,data["reservationDigest"],data["proofs"])
    if operation == "account-handoff-close":
        from writer_fence import close_account_handoff
        return close_account_handoff(witness,tenant,data["receiptDigest"],data["proofs"])
    if operation in RETENTION_ACTIONS:
        from retention_protection import open_intent,cancel_intent,intent_status,extend_incident,HOLD_ID,PATH_DIGEST
        if operation=="retention-incident-extend":
            return extend_incident(witness,tenant,data["untilUnix"])
        hold_id,path_digest=data["holdId"],data["pathDigest"]
        require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id)
                and isinstance(path_digest,str) and PATH_DIGEST.fullmatch(path_digest),"invalid_retention_intent")
        if operation=="retention-intent-open":
            return open_intent(witness,tenant,hold_id,path_digest)
        if operation=="retention-intent-cancel":
            return cancel_intent(witness,tenant,hold_id,path_digest)
        s=witness.status(tenant)
        h=s.get("retentionHolds",{}).get(hold_id)
        require(h is not None and h.get("intent",{}).get("pathDigest")==path_digest,"retention_intent_missing")
        return intent_status(s,h)
    if operation == "reserve-retention":
        from retention_protection import reserve
        return reserve(witness,tenant,data["holdId"],data["generation"])
    if operation == "retention-status":
        from retention_protection import status, HOLD_ID
        hold_id=data["holdId"]
        require(isinstance(hold_id,str) and HOLD_ID.fullmatch(hold_id),"invalid_hold_id")
        hold=witness.status(tenant).get("retentionHolds",{}).get(hold_id)
        require(hold is not None,"retention_hold_missing")
        return status(hold)
    if operation == "resume-freeze":
        from recovery_crypto import sign
        f = witness.status(tenant).get("writerFence")
        require(f and f["phase"] in ("freezing", "frozen") and f.get("freeze"), "no_active_freeze")
        return sign(f["freeze"]["challenge"], witness.key)
    if operation == "resume-challenge":
        from recovery_crypto import sign
        ch = witness.status(tenant).get("challenge")
        require(ch is not None and witness.now() < ch["expiresUnix"], "no_active_challenge")
        return sign(ch,witness.key)
    if operation=="account-startup-permit":
        from writer_fence import permit
        return permit(witness,tenant,data["role"],data["evidence"],initial_account=True)
    if operation in ("writer-permit","freeze-writers","confirm-writer-stop","cutover-status","plan-repair"):
        import writer_fence as fence
        if operation == "writer-permit":
            return fence.permit(witness,tenant,data["role"],data["evidence"])
        if operation == "plan-repair":
            return fence.freeze(witness,tenant,data["incident"],data["targetRole"],data["targetPvcUid"],
                                data.get("targetLivePvcUid"))
        if operation == "freeze-writers":
            return fence.freeze(witness,tenant,data["incident"])
        if operation == "confirm-writer-stop":
            return fence.confirm_stop(witness,tenant,data["role"],data["evidence"])
        return fence.cutover_status(witness.status(tenant))
    if operation == "status":
        from provider_migration import retention_digest
        s = witness.status(tenant)
        return {"tenant": tenant, "generation": s["generation"], "revision": s["revision"],
                "refs": s["refs"], "trustDigest": s["trustDigest"],
                "retentionDigest": retention_digest(s),
                "anchorDigest": s["anchorDigest"], "anchor": s.get("anchor"), "repair": s["repair"],
                "accountWatermark": s.get("accountWatermark"),
                "accountBootstrapAlias": s.get("accountBootstrapAlias"),
                "accountEnrollment": s.get("accountEnrollment"),
                "challenge": s["challenge"], "writerFence": s.get("writerFence"),
                "providerHandoff": s.get("providerHandoff"), "activationAllowed": False,
                **{k:s[k] for k in ("accountCheckpoint","accountHandoff","accountHandoffClosed","accountAdmission","accountAdmissionConsumed","accountLiveAnchor") if k in s}}
    if operation == "frozen-anchor-challenge":
        from frozen_anchor import challenge
        return challenge(witness,tenant)
    if operation == "frozen-anchor-commit":
        from frozen_anchor import finalize
        expected=data["expectedRefsDigest"]
        require(isinstance(expected,str) and re.fullmatch(r"[a-f0-9]{64}",expected),
                "invalid_final_anchor_review_digest")
        return finalize(witness,tenant,data["challenge"],data["sync"],data["history"],
                        apply=True,expected_refs_digest=expected)
    if operation == "challenge":
        args = {k: data[k] for k in ("alias", "purpose") if k in data}
        return witness.challenge(tenant, data["kind"], data["targetRole"], data["targetPvcUid"], **args)
    if operation == "anchor":
        return witness.anchor(tenant, data["sync"], data["history"])
    if operation == "start-repair":
        return witness.start_repair(tenant, data["evidence"])
    if operation == "ticket":
        raw, sig = witness.ticket(tenant, data["operation"])
        return {"ticket": base64.b64encode(raw).decode(), "signature": base64.b64encode(sig).decode(),
                "activationAllowed": False}
    if operation == "receipt":
        return witness.receipt(tenant, data["operation"], data["evidence"])
    if operation == "retire-attempt":
        return witness.retire_attempt(tenant, data["operation"], data["evidence"])
    return witness.abort(tenant, data["operation"])


class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, addr, handler, tls):
        super().__init__(addr, handler)
        self.tls = tls
        self.slots = threading.BoundedSemaphore(8)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(5)
            with self.tls.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, address)
        except (OSError, ssl.SSLError):
            pass
        finally:
            self.shutdown_request(request)
            self.slots.release()


def make_server(address, tls, witness, fingerprints, retention_fingerprints=None, alias_fingerprints=None,
                account_host_fingerprints=None):
    account_host_fingerprints=set(account_host_fingerprints or ())
    require(not account_host_fingerprints & (set(fingerprints)|set(retention_fingerprints or ())|set(alias_fingerprints or ()))
            and all(re.fullmatch(r"[0-9a-f]{64}",fp) for fp in account_host_fingerprints),
            "invalid_account_host_certificate_fingerprint")
    retention_fingerprints=set(retention_fingerprints or ())
    alias_fingerprints=set(alias_fingerprints or ())
    require(not alias_fingerprints & (set(fingerprints) | retention_fingerprints)
            and all(re.fullmatch(r"[0-9a-f]{64}", fp) for fp in alias_fingerprints),
            "invalid_alias_certificate_fingerprint")
    require(not set(fingerprints)&retention_fingerprints and all(re.fullmatch(r"[0-9a-f]{64}", fp) for fp in retention_fingerprints),"invalid_retention_certificate_fingerprint")
    require(bool(fingerprints) and all(re.fullmatch(r"[0-9a-f]{64}", fp) for fp in fingerprints),
            "invalid_coordinator_certificate_fingerprint")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, code, value):
            payload = canonical(value)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            cert = self.connection.getpeercert(binary_form=True)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                require(0 < size <= MAX and self.headers.get_content_type() == "application/json"
                        and not self.headers.get("Transfer-Encoding"), "invalid_request_size")
                raw = self.rfile.read(size)
                require(len(raw) == size, "truncated_request")
                # Drain only a bounded valid request before rejecting a
                # CA-valid but unapproved cert, avoiding TCP reset on unread
                # payload. Never parse or dispatch unauthorized requests.
                fp=hashlib.sha256(cert).hexdigest() if cert else None
                if fp not in fingerprints and fp not in retention_fingerprints and fp not in alias_fingerprints and fp not in account_host_fingerprints:
                    self.send_json(403, {"error": "coordinator_not_authorized"})
                    return
                if self.path != "/v1/recovery":
                    self.send_json(404, {"error": "not_found"})
                    return
                data=decode(raw)
                if fp in retention_fingerprints and (not isinstance(data,dict) or data.get("action") not in RETENTION_ACTIONS):
                    self.send_json(403,{"error":"retention_client_scope_denied"})
                    return
                action = data.get("action") if isinstance(data,dict) else None
                is_alias = isinstance(action,str) and action in ACCOUNT_ALIAS_ACTIONS
                if fp in account_host_fingerprints:
                    if action not in ("status","alias-status","account-startup-permit"):
                        self.send_json(403,{"error":"account_host_scope_denied"})
                        return
                elif action=="account-startup-permit":
                    self.send_json(403,{"error":"account_host_scope_required"})
                    return
                elif (fp in alias_fingerprints) != is_alias:
                    self.send_json(403,{"error":"alias_client_scope_denied"})
                    return
                self.send_json(200, dispatch(witness, data))
            except (RecoveryError, ValueError, KeyError, TypeError, AttributeError) as exc:
                self.send_json(409, {"error": str(exc) if isinstance(exc, RecoveryError) else "invalid_request"})
            except OSError:
                self.send_json(503, {"error": "witness_unavailable"})
    return BoundedServer(address, Handler, tls)


def tls_context(cert, key, client_ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(cafile=client_ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("config", "key", "cert", "tls-key", "client-ca"):
        p.add_argument("--" + field, required=True)
    backend = p.add_mutually_exclusive_group(required=True)
    backend.add_argument("--state-dir")
    backend.add_argument("--etcd-config")
    p.add_argument("--watermark-dir", help="Independent durable directory for etcd rollback protection")
    p.add_argument("--account-enrollment-config", help="Pinned independent allocation authorities")
    p.add_argument("--allow-unwatermarked-development", action="store_true",
                   help="Explicitly unsafe etcd development mode only")
    p.add_argument("--coordinator-fingerprint", action="append", required=True)
    p.add_argument("--retention-client-fingerprint",action="append",default=[])
    p.add_argument("--alias-client-fingerprint",action="append",default=[])
    p.add_argument("--account-host-fingerprint",action="append",default=[])
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    args = p.parse_args()
    from witness_etcd import EtcdStore
    store = EtcdStore.from_config(args.etcd_config) if args.etcd_config else None
    require(not args.etcd_config or bool(args.watermark_dir) != args.allow_unwatermarked_development,
            "etcd_requires_watermark_or_explicit_development_override")
    require(not args.allow_unwatermarked_development or bool(args.etcd_config),
            "development_override_requires_etcd")
    if args.watermark_dir:
        require(store is not None, "watermark_requires_etcd")
        from witness_watermark import WatermarkedStore
        store = WatermarkedStore(store, args.watermark_dir)
    require(not args.alias_client_fingerprint or bool(args.watermark_dir),
            "alias_requires_watermarked_quorum")
    enrollment = None
    if args.account_enrollment_config:
        from account_enrollment import authorities
        enrollment = authorities(args.account_enrollment_config, args.key)
    w = Witness(args.state_dir, config(args.config, args.key, allow_empty=enrollment is not None),
                args.key, store=store, account_authorities=enrollment)
    tls = tls_context(args.cert, args.tls_key, args.client_ca)
    with make_server((args.bind, args.port), tls, w, set(args.coordinator_fingerprint),set(args.retention_client_fingerprint),
                     set(args.alias_client_fingerprint),set(args.account_host_fingerprint)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
