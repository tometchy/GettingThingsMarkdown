#!/usr/bin/env bash
set -euo pipefail
command -v kubectl >/dev/null
command -v jq >/dev/null
command -v curl >/dev/null
api="${GTM_LOCAL_API:-http://127.0.0.1:5080}"
kube=(kubectl)
if [ -n "${GTM_KUBE_CONTEXT:-}" ]; then
  kube+=(--context "$GTM_KUBE_CONTEXT")
fi
tag="$(date +%s)-$RANDOM"
register() {
  local email="$1"
  local response
  response="$(curl -fsS -H 'Content-Type: application/json' \
     -d "$(jq -nc --arg e "$email" \
       '{email:$e, password:"locally generated password of sufficient length", plan:"basic"}')" \
     "$api/api/auth/register")"
  echo "$response"
}

a="$(register "alpha-$tag@example.invalid")"
b="$(register "beta-$tag@example.invalid")"
a_id="$(jq -r '.account.id' <<< "$a")"
b_id="$(jq -r '.account.id' <<< "$b")"
[ "$a_id" != "$b_id" ]
ns_a="gtm-${a_id//-/}"; ns_b="gtm-${b_id//-/}"
echo "Created $ns_a and $ns_b"
{
  printf 'export GTM_E2E_ACCOUNT_ID=%q\n' "$a_id"
  printf 'export GTM_E2E_JWT=%q\n' "$(jq -r '.accessToken' <<< "$a")"
} >/tmp/gtm-kind-e2e-account.env
chmod 600 /tmp/gtm-kind-e2e-account.env
for ns in "$ns_a" "$ns_b"; do
  "${kube[@]}" get namespace "$ns" --request-timeout=10s || {
    echo "Tenant namespace creation is asynchronous, continuing to poll."
  }
done

for i in $(seq 1 30); do
  a_status="$(curl -fsS -H "Authorization: Bearer $(jq -r '.accessToken' <<< "$a")" \
    "$api/api/tenant" | jq -r '.status')"
  b_status="$(curl -fsS -H "Authorization: Bearer $(jq -r '.accessToken' <<< "$b")" \
    "$api/api/tenant" | jq -r '.status')"
  echo "Attempt $i/30: alpha=$a_status beta=$b_status"
  if [ "$a_status" = Ready ] && [ "$b_status" = Ready ]; then break; fi
  sleep 5
done
[ "$a_status" = Ready ] && [ "$b_status" = Ready ] || {
  "${kube[@]}" -n gtm-system logs deploy/controlplane --tail=120 || true
  "${kube[@]}" get pods -A -o wide
  exit 1
}

for ns in "$ns_a" "$ns_b"; do
  [ "$("${kube[@]}" -n "$ns" get statefulsets -o json | jq '.items|length')" = 2 ]
  [ "$("${kube[@]}" -n "$ns" get pvc -o json | jq '.items|length')" = 2 ]
  sync_node="$("${kube[@]}" -n "$ns" get pod sync-0 -o jsonpath='{.spec.nodeName}')"
  history_node="$("${kube[@]}" -n "$ns" get pod history-0 -o jsonpath='{.spec.nodeName}')"
  [ -n "$sync_node" ] && [ -n "$history_node" ]
  [ "$sync_node" != "$history_node" ] || {
    echo "Anti-affinity FAILED in $ns: both on $sync_node" >&2; exit 1
  }
  echo "$ns: Sync=$sync_node, History=$history_node"
done
"${kube[@]}" -n gtm-system exec deploy/controlplane -c controlplane -- test ! -e /app/data/tenants.sqlite
echo "PASS: distinct tenants, two ready isolated StatefulSets, protected data volumes, no provisioning SQLite."
echo "NOTE: this smoke test does NOT yet validate file transfer, E2EE or history restore."
