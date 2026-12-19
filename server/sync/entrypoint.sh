#!/bin/sh
set -eu
# Fixed phase-only diagnostics; never print credentials, paths or arbitrary
# child command lines. The guard still supervises and fences PID1.
phase=environment
trap 'rc=$?; if [ "$rc" -ne 0 ]; then printf "{\"event\":\"gtmd_sync_entrypoint\",\"state\":\"blocked\",\"reason\":\"sync_entrypoint_%s\",\"exitCode\":%d}\n" "$phase" "$rc" >&2; fi' EXIT
: "${GTM_SYNCTHING_API_KEY:?Missing Syncthing API key}"
: "${GTM_GIT_URL:?Missing Git HTTPS destination}"
: "${GTM_GIT_PASSWORD:?Missing Git writer password}"
# Required mode runs only under the existing PID1 permit supervisor.
# Verify all restored paths, original identity and exact anchored tree
# BEFORE mkdir, config changes, bootstrap commits or starting any worker.
phase=preflight
if [ "${GTM_WRITER_FENCE_MODE:-development}" = "required" ]; then
  python3 /usr/local/bin/sync_startup.py
else
  mkdir -p /data/files /data/git /data/syncthing
fi

phase=identity
# This config, including cert.pem and key.pem, lives on a persistent PVC.
# Syncthing must never generate a new Device ID on container restart.
if [ ! -f /data/syncthing/config.xml ]; then
  [ "${GTM_WRITER_FENCE_MODE:-development}" != "required" ] || exit 1
  [ ! -e /data/syncthing/cert.pem ] && [ ! -e /data/syncthing/key.pem ] || { echo "Incomplete Syncthing identity; refusing regeneration" >&2; exit 1; }
  syncthing generate --home=/data/syncthing
fi

phase=git_metadata
export GIT_DIR=/data/git
export GIT_WORK_TREE=/data/files
if [ ! -f /data/git/HEAD ]; then
  [ "${GTM_WRITER_FENCE_MODE:-development}" != "required" ] || exit 1
  git init -q -b main
  git config user.name 'GettingThingsMarkdown encrypted archive'
  git config user.email 'archive@localhost.invalid'
fi
git config --local core.bare false
git config --local core.worktree /data/files
git config --local user.name 'GettingThingsMarkdown encrypted archive'
phase=git_exclude
/bin/sh /usr/local/bin/git-runtime-config.sh
phase=git_metadata
if [ "${GTM_GIT_LFS_ENABLED:-false}" = "true" ]; then
  # Git attributes remain outside the Syncthing directory so no clear-text
  # infrastructure metadata enters the folder sent to the encrypted device.
  # Git LFS stores encrypted file contents as S3 objects in History (Gitea).
  git lfs install --local
  printf '%s\n' '* filter=lfs diff=lfs merge=lfs -text' > /data/git/info/attributes
fi
git config --local user.email 'archive@localhost.invalid'
git config --local fetch.fsckObjects true
git config --local transfer.fsckObjects true
# Make the default branch available before receiving the first mail, even
# if no client has paired yet. No files are added in this bootstrap commit.
if ! git rev-parse --verify HEAD >/dev/null 2>&1; then
  [ "${GTM_WRITER_FENCE_MODE:-development}" != "required" ] || exit 1
  git commit -q --allow-empty -m 'Initialize encrypted archive'
fi
phase=git_remote
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "$GTM_GIT_URL"
else
  git remote add origin "$GTM_GIT_URL"
fi
if [ "${GTM_WRITER_FENCE_MODE:-development}" = "required" ]; then
  # Push only the exact protected branch refs. Git's default fetch mapping
  # would otherwise create local refs/remotes/origin/* on each push, which
  # do not exist on History and invalidate the complete dual manifest.
  # There are no tracking refs at initial strict startup. Never delete or
  # rewrite a pre-existing ref to make a later integrity scan succeed.
  git config --unset-all remote.origin.fetch || [ "$?" -eq 5 ]
fi
phase=workers
/usr/local/bin/commit-loop.sh &
# The required initial-account layout has a protected data root and a
# role-local writable sibling for runtime metadata. Legacy layout stays
# unchanged. No monitor status belongs in the user notes or Git objects.
RUNTIME_STATUS="${GTM_RUNTIME_DATA_ROOT:-/data}/integrity.json"
# Read-only local Git integrity scan; structured logs + atomic status.
# The worker does not authorize failover or destructive repair.
python3 /usr/local/bin/git_integrity.py watch /data/git "$RUNTIME_STATUS" --role sync &
python3 /usr/local/bin/git_integrity.py watchdog "$RUNTIME_STATUS" --role sync &
python3 /usr/local/bin/git_integrity.py metrics "$RUNTIME_STATUS" &
# Already encrypted mail has a separate Git branch, never native receiveencrypted bytes.
python3 /usr/local/bin/mail-files.py &
if [ "${GTM_GIT_LFS_ENABLED:-false}" = "true" ]; then
  # Existing tenants may have lost historical A-side LFS blobs from the
  # legacy automatic-prune behavior. Rehydrate from History/S3 on startup.
  /usr/local/bin/lfs-backfill-loop.sh &
fi
if [ -n "${GTM_RECOVERY_AGE_RECIPIENT:-}" ]; then
  # Identical encrypted Syncthing device identity in local Git and remote Gitea.
  # Only the public age recipient is available inside the SaaS data pods.
  /usr/local/bin/identity-backup-loop.sh &
fi
# The administrative REST API is reachable only over a private cluster Service
# restricted by NetworkPolicy. It is not exposed through public ingress.
phase=syncthing
if [ "${GTM_WRITER_FENCE_MODE:-development}" = "required" ]; then
  exec syncthing serve --home=/data/syncthing --no-browser --no-restart --no-upgrade --no-port-probing \
    --gui-address=0.0.0.0:8384 --gui-apikey="$GTM_SYNCTHING_API_KEY"
fi
exec syncthing serve --home=/data/syncthing --no-browser \
  --gui-address=0.0.0.0:8384 --gui-apikey="$GTM_SYNCTHING_API_KEY"
