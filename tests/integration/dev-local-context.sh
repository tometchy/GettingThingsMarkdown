#!/usr/bin/env bash
# No real Kubernetes cluster is contacted.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cp "$root/dev.sh" "$tmp/dev.sh"
cat > "$tmp/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
set -eu
[ "$1" = --context ] && [ "$2" = kind-gtm ] || exit 99
shift 2
printf '%s\n' "$*" >> "$TEST_KUBE_LOG"
EOF
chmod +x "$tmp/bin/kubectl"
export PATH="$tmp/bin:$PATH" TEST_KUBE_LOG="$tmp/calls"
bash "$tmp/dev.sh" status
bash "$tmp/dev.sh" logs
bash "$tmp/dev.sh" expose-sync 12345678-1234-1234-1234-123456789012
grep -Fx 'get pods -A -o wide' "$TEST_KUBE_LOG"
grep -Fx 'get pvc -A' "$TEST_KUBE_LOG"
grep -Fx -- '-n gtm-system logs deploy/controlplane --tail=200' "$TEST_KUBE_LOG"
grep -Fx -- '-n gtm-12345678123412341234123456789012 port-forward --address 127.0.0.1 svc/sync 22000:22000' "$TEST_KUBE_LOG"
# A stale port-forward PID cannot kill a different process.
sleep 120 &
unrelated=$!
trap 'kill "$unrelated" 2>/dev/null || true; rm -rf "$tmp"' EXIT
printf '%s\n' "$unrelated" > "$tmp/.gtm/port-forward.pid"
printf '%s\n' "$unrelated" > "$tmp/.gtm/smtp-port-forward.pid"
bash "$tmp/dev.sh" down
kill -0 "$unrelated"
[ ! -e "$tmp/.gtm/port-forward.pid" ]
[ ! -e "$tmp/.gtm/smtp-port-forward.pid" ]
echo "PASS: local context is pinned and stale PID never kills unrelated process"
