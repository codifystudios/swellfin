#!/usr/bin/env bash
# Installs headless swellfin from scratch as docs/headless.md describes, calls
# the API with a third-party client and removes everything again.
set -euo pipefail

cd "$(dirname "$0")/.."

project="swellfin-smoke-$$"
export SWELLFIN_POSTGRES_PASSWORD="smoke-$$"
export SWELLFIN_PUBLISH="127.0.0.1:0"
compose=(docker compose --project-name "$project" -f deploy/compose/compose.headless.yml)
work=$(mktemp -d)

cleanup() {
  status=$?
  [ "$status" = 0 ] || "${compose[@]}" logs --no-color || true
  "${compose[@]}" down --volumes --remove-orphans
  rm -rf "$work"
}
trap cleanup EXIT

"${compose[@]}" build server
"${compose[@]}" run --rm --no-deps server swellfin secrets keyring init --file /etc/swellfin/keys/keyring.json
"${compose[@]}" run --rm --no-deps server \
  swellfin tls init --dir /etc/swellfin/tls --host swellfin --host localhost --host 127.0.0.1
"${compose[@]}" up -d --wait --wait-timeout 180 server worker
"${compose[@]}" run --rm -T server swellfin setup --headless --token-name smoke --token-role owner >"$work/token"
"${compose[@]}" cp server:/etc/swellfin/tls/ca.crt "$work/ca.crt"
printf 'Authorization: Bearer %s\n' "$(cat "$work/token")" >"$work/header"

# curl with its own OpenSSL, not the Go client the server is built with.
call() {
  docker run --rm --network "${project}_default" --user "$(id -u):$(id -g)" -v "$work:/smoke:ro" \
    curlimages/curl:8.21.0 --silent --show-error --cacert /smoke/ca.crt "$@"
}

api=https://swellfin:8443/api/v1/workspaces

call --fail --curves X25519MLKEM768 -H @/smoke/header "$api" | grep -q '"slug":"default"'
test "$(call --output /dev/null --write-out '%{http_code}' "$api")" = 401

if call --curves X25519 -H @/smoke/header "$api"; then
  echo "a classical key exchange was accepted" >&2
  exit 1
fi

echo "headless smoke test passed"
