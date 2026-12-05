#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p .gtm
cluster=gtm
context="kind-$cluster"
export KIND_EXPERIMENTAL_PROVIDER=podman

need() { command -v "$1" >/dev/null || { echo "Missing tool: $1" >&2; exit 1; }; }

# Never apply local development manifests to the operator's current cluster.
local_kube() { command kubectl --context "$context" "$@"; }

cluster_up() {
  if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
    kind create cluster --config infrastructure/kind/config.yaml --name "$cluster"
  fi
}

# Refuse to signal a recycled PID belonging to an unrelated process.
forward_pid() {
  local file="$1" service="$2" ports="$3" pid
  local -a argv=()
  [ -f "$file" ] || return 1
  read -r pid < "$file" || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  [ -r "/proc/$pid/cmdline" ] || return 1
  mapfile -d '' -t argv < "/proc/$pid/cmdline"
  [ "${#argv[@]}" -eq 10 ] || return 1
  [ "${argv[0]##*/}" = kubectl ] || return 1
  [ "${argv[*]:1}" = "--context $context -n gtm-system port-forward --address 127.0.0.1 service/$service $ports" ] || return 1
  printf '%s\n' "$pid"
}

stop_forward() {
  local file="$1" service="$2" ports="$3" pid
  if pid="$(forward_pid "$file" "$service" "$ports")"; then
    kill "$pid" 2>/dev/null || true
  fi
  rm -f "$file"
}

start_forward() {
  local file="$1" log="$2" service="$3" ports="$4" pid
  if pid="$(forward_pid "$file" "$service" "$ports")"; then
    echo "Local $service port-forward already running"
  else
    rm -f "$file"
    nohup kubectl --context "$context" -n gtm-system port-forward --address 127.0.0.1 "service/$service" "$ports" >"$log" 2>&1 </dev/null &
    pid=$!
    printf '%s\n' "$pid" > "$file"
  fi
  for _ in $(seq 1 30); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "Local $service port-forward exited; inspect $log" >&2
      return 1
    fi
    if grep -Fq "Forwarding from 127.0.0.1:${ports%:*} -> ${ports#*:}" "$log"; then
      return 0
    fi
    sleep 1
  done
  echo "Local $service port-forward did not bind; inspect $log" >&2
  stop_forward "$file" "$service" "$ports"
  return 1
}

forward_api() {
  start_forward .gtm/port-forward.pid .gtm/port-forward.log controlplane 5080:8080
}

# Standard archive import works without Docker or a separate registry.
load_dev_image() {
  local image="$1" archive
  archive="$(mktemp -d)"
  if ! podman save --format docker-archive -o "$archive/image.tar" "$image" ||
     ! kind load image-archive --name "$cluster" "$archive/image.tar"; then
    rm -rf "$archive"
    return 1
  fi
  rm -rf "$archive"
}

case "${1:-help}" in
  setup)
    need podman; need kind; need kubectl; need openssl; need jq; need curl
    # The documented JSON schema is stable across Podman 4.x and 5.x.
    # Go template HostInfo field names differ from the JSON names.
    info="$(podman info --format json)"
    if ! jq -e '.host.security.rootless == true' <<<"$info" >/dev/null; then
      echo "Podman must run rootless (without sudo)." >&2; exit 1
    fi
    if ! jq -e '.host.cgroupVersion == "v2"' <<<"$info" >/dev/null; then
      echo "kind rootless requires cgroups v2." >&2; exit 1
    fi
    echo "Rootless Podman + cgroups v2 OK. Run ./dev.sh up"
    ;;
  up)
    "$0" setup
    cluster_up
    echo "Building the control-plane and tenant images..."
    # Match containerd's normalized image names, not Podman's localhost/ default.
    if [ "${2:-}" = "--desktop-only" ]; then
      # Avoid compiling the browser/WASM workload on a small development laptop.
      podman build --target api-runtime -f src/ControlPlane/Dockerfile -t docker.io/gtm/controlplane:dev .
    elif [ -z "${2:-}" ]; then
      podman build --ulimit nofile=65536:65536 -f src/ControlPlane/Dockerfile -t docker.io/gtm/controlplane:dev .
    else
      echo "Unknown up option: $2" >&2; exit 1
    fi
    podman build -f server/sync/Dockerfile -t docker.io/gtm/sync:dev .
    podman build -f server/history/Dockerfile -t docker.io/gtm/history:dev .
    for image in controlplane sync history; do
      load_dev_image "docker.io/gtm/$image:dev"
    done
    local_kube apply -f infrastructure/kubernetes/control-plane.yaml
    if ! local_kube -n gtm-system get secret controlplane-secrets >/dev/null 2>&1; then
      local_kube -n gtm-system create secret generic controlplane-secrets \
        --from-literal=jwt="$(openssl rand -hex 32)" \
        --from-literal=admin="$(openssl rand -hex 32)"
    fi
    local_kube -n gtm-system rollout restart deployment/controlplane
    local_kube -n gtm-system rollout status deployment/controlplane --timeout=240s
    forward_api
    ;;
  preview)
    need dotnet; need sha256sum; need tar
    "$0" up --desktop-only
    ready=false
    for _ in $(seq 1 30); do
      if curl --fail --silent --max-time 2 http://127.0.0.1:5080/readyz >/dev/null; then
        ready=true; break
      fi
      sleep 2
    done
    if [ "$ready" != true ]; then
      echo "Local API not ready. Inspect ./dev.sh status and .gtm/port-forward.log" >&2
      exit 1
    fi
    bash packaging/linux/bundle-syncthing.sh
    export GTM_LOCAL_KIND_PREVIEW=1 GTM_API_URL=http://127.0.0.1:5080/
    exec "$0" desktop
    ;;
  mail-up)
    need podman; need kind; need kubectl; need openssl
    if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
      echo "Run ./dev.sh up first." >&2; exit 1
    fi
    mkdir -p .gtm
    podman build -f src/MailIngress/Dockerfile -t docker.io/gtm/mail-ingress:dev .
    load_dev_image docker.io/gtm/mail-ingress:dev
    if ! local_kube -n gtm-system get secret gtm-mail-tls >/dev/null 2>&1; then
      openssl req -new -newkey rsa:3072 -sha256 -days 14 -nodes -x509 \
        -subj "/CN=inbox.test.invalid" -keyout .gtm/mail-tls.key \
        -out .gtm/mail-tls.crt >/dev/null 2>&1
      chmod 600 .gtm/mail-tls.key
      local_kube -n gtm-system create secret tls gtm-mail-tls \
        --cert=.gtm/mail-tls.crt --key=.gtm/mail-tls.key
      rm -f .gtm/mail-tls.key .gtm/mail-tls.crt
    fi
    if ! local_kube -n gtm-system get secret gtm-mail-secret >/dev/null 2>&1; then
      local_kube -n gtm-system create secret generic gtm-mail-secret \
        --from-literal=mail-ingress-token="$(openssl rand -hex 32)"
    fi
    token="$(local_kube -n gtm-system get secret gtm-mail-secret \
      -o go-template='{{index .data "mail-ingress-token"}}' | base64 -d)"
    local_kube -n gtm-system set env deployment/controlplane \
      GTM_INBOUND_MAIL_DOMAIN=inbox.test.invalid GTM_MAIL_INGRESS_TOKEN="$token"
    local_kube -n gtm-system rollout status deployment/controlplane --timeout=240s
    local_kube apply -f infrastructure/kubernetes/mail-ingress-dev.yaml
    local_kube -n gtm-system rollout status deployment/mail-ingress --timeout=240s
    start_forward .gtm/smtp-port-forward.pid .gtm/smtp-port-forward.log mail-ingress 2525:2525
    echo "Development SMTP on 127.0.0.1:2525 (self-signed STARTTLS; do not expose publicly)."
    echo "Alias domain: inbox.test.invalid. No public mail DNS or MX configured."
    ;;
  mail-down)
    stop_forward .gtm/smtp-port-forward.pid mail-ingress 2525:2525
    echo "Local SMTP port-forward stopped. Encrypted queue and pods retained."
    ;;
  api)
    : "${GTM_JWT_SECRET:?Set GTM_JWT_SECRET to a random 32+-byte secret}"
    export ASPNETCORE_ENVIRONMENT="${ASPNETCORE_ENVIRONMENT:-Development}"
    exec dotnet run --project src/ControlPlane --urls http://127.0.0.1:5080
    ;;
  desktop)
    exec dotnet run --project src/Client/Desktop
    ;;
  browser)
    exec dotnet run --project src/Client/Browser
    ;;
  web-publish)
    dotnet publish src/Client/Browser/GettingThingsMarkdown.Client.Browser.csproj -c Release
    mkdir -p src/ControlPlane/wwwroot/app
    cp -a src/Client/Browser/bin/Release/net10.0-browser/publish/wwwroot/. src/ControlPlane/wwwroot/app/
    ;;
  create-user)
    need curl; need jq
    email="${2:?Usage: ./dev.sh create-user email@example.com [basic|plus|pro]}"
    plan="${3:-basic}"
    if [ -z "${GTM_NEW_USER_PASSWORD:-}" ]; then
      read -rsp "New password (min. 12 chars): " GTM_NEW_USER_PASSWORD
      echo
    fi
    jq -n --arg email "$email" --arg password "$GTM_NEW_USER_PASSWORD" --arg plan "$plan" \
      '{email:$email,password:$password,plan:$plan}' | \
    curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- \
      http://127.0.0.1:5080/api/auth/register | jq '{account: .account, accessToken: .accessToken}'
    ;;
  status)
    local_kube get pods -A -o wide
    local_kube get pvc -A
    ;;
  logs)
    local_kube -n gtm-system logs deploy/controlplane --tail=200
    ;;
  test)
    exec dotnet test tests/ControlPlane.Tests/ControlPlane.Tests.csproj -c Release
    ;;
  integration)
    export GTM_KUBE_CONTEXT="$context" GTM_LOCAL_API=http://127.0.0.1:5080
    exec bash tests/integration/kind-smoke.sh
    ;;
  expose-sync)
    account="${2:?Account UUID is required}"
    port="${3:-22000}"
    if ! [[ "$account" =~ ^[a-fA-F0-9-]{36}$ ]]; then echo "Invalid UUID" >&2; exit 1; fi
    exec kubectl --context "$context" -n "gtm-${account//-/}" port-forward --address 127.0.0.1 svc/sync "$port:22000"
    ;;
  down)
    stop_forward .gtm/port-forward.pid controlplane 5080:8080
    stop_forward .gtm/smtp-port-forward.pid mail-ingress 2525:2525
    echo "Port-forwards stopped. Kubernetes cluster, workloads and data preserved."
    ;;
  destroy)
    if [ "${2:-}" != "--yes-delete-everything" ]; then
      echo "Destructive operation. Use: ./dev.sh destroy --yes-delete-everything" >&2; exit 1
    fi
    "$0" down
    kind delete cluster --name "$cluster"
    echo "The local kind cluster and its PVCs were deleted."
    ;;
  *)
    echo "Commands: setup up preview mail-up mail-down create-user status logs test integration expose-sync down destroy"
    echo "Developer: api desktop browser web-publish"
    exit 1
    ;;
esac
