#!/usr/bin/env bash
# Real rootless Podman/kind and actual GUI launcher on an ephemeral CI runner.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ "${GITHUB_ACTIONS:-}" == true && "$(id -u)" != 0 ]] || {
  echo "owner_preview_launcher_ci_rootless_only" >&2; exit 1;
}
export KIND_EXPERIMENTAL_PROVIDER=podman
tmp="$(mktemp -d)"
export KUBECONFIG="$tmp/kubeconfig"
launcher=""
owned=false
cleanup() {
  rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    tail -100 "$tmp/preview.log" >&2 || true
    if [ "$owned" = true ]; then ./dev.sh status >&2 || true; ./dev.sh logs >&2 || true; fi
  fi
  if [ -n "$launcher" ]; then kill "$launcher" 2>/dev/null || true; fi
  if [ "$owned" = true ]; then
    ./dev.sh down || true
    kind delete cluster --name gtm || true
  fi
  rm -rf "$tmp"
  exit "$rc"
}
trap cleanup EXIT
./dev.sh setup
if kind get clusters | grep -qx gtm; then
  echo "owner_preview_launcher_cluster_already_exists" >&2; exit 1
fi
owned=true
./dev.sh preview >"$tmp/preview.log" 2>&1 &
launcher=$!
ready=false
for _ in $(seq 1 450); do
  if ! kill -0 "$launcher" 2>/dev/null; then
    echo "owner_preview_launcher_exited" >&2; exit 1
  fi
  if xdotool search --onlyvisible --name '^GettingThingsMarkdown$' >/dev/null 2>&1 &&
     curl -fsS --max-time 2 http://127.0.0.1:5080/readyz >/dev/null; then
    ready=true
    break
  fi
  sleep 2
done
[ "$ready" = true ] || { echo "owner_preview_launcher_timeout" >&2; exit 1; }
echo "PASS: real dev.sh preview started rootless Podman/kind API and Avalonia desktop"
case "$(uname -m)" in
  x86_64) runtime=linux-x64 ;;
  aarch64) runtime=linux-arm64 ;;
  *) exit 1 ;;
esac
export GTM_SYNCTHING_BINARY="$PWD/src/Client/Desktop/native/$runtime/syncthing"
dotnet run --project tests/OwnerPreviewSmoke/OwnerPreviewSmoke.csproj -c Release -- --gui
echo "PASS: owner preview GUI on actual rootless Podman/kind"
