FROM alpine:3.23
RUN apk add --no-cache python3 openssl ca-certificates && addgroup -g 1000 gtmd && adduser -D -u 1000 -G gtmd gtmd
# Reuse both closed startup record validators in the admission CAS.
COPY server/integrity/sync_startup.py server/integrity/history_startup.py server/integrity/startup_mounts.py server/integrity/sync_identity.py server/integrity/sync_checkpoint_state.py server/integrity/worktree_integrity.py server/integrity/writer_guard.py /app/
COPY server/integrity/recovery_crypto.py server/integrity/recovery_witness.py server/integrity/witness_api.py server/integrity/account_alias.py server/integrity/account_enrollment.py server/integrity/witness_etcd.py server/integrity/witness_watermark.py server/integrity/writer_fence.py server/integrity/retention_protection.py server/integrity/git_integrity.py server/integrity/physical_scrub.py server/integrity/provider_migration.py server/integrity/provider_handoff.py server/integrity/frozen_anchor.py /app/
USER 1000:1000
ENTRYPOINT ["python3", "-B", "/app/witness_api.py"]
