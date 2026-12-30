# Headless Installation

Headless swellfin serves the HTTP API with [service tokens](service-tokens.md),
without the web app, Valkey or login. Use it as a service next to another one,
for example Tidefly.

## Requirements

- Docker with Compose
- A checkout of this repository; the image is built from it

Clients have to support TLS 1.3 with `X25519MLKEM768` and ML-DSA-65
certificates: Go 1.27, or OpenSSL 3.5 and tools built on it.

## Installation

All commands run in the root of the checkout. Use a password that is safe inside
a URL, for example `openssl rand -hex 32`, and keep it.

```sh
export SWELLFIN_POSTGRES_PASSWORD=…
compose() { docker compose -f deploy/compose/compose.headless.yml "$@"; }

compose build server

# The key that encrypts secrets, and the TLS certificates.
compose run --rm --no-deps server swellfin secrets keyring init --file /etc/swellfin/keys/keyring.json
compose run --rm --no-deps server swellfin tls init --dir /etc/swellfin/tls \
  --host swellfin --host localhost --host 127.0.0.1

# PostgreSQL, migrations, server and worker.
compose up -d --wait server worker

# The first workspace and token.
(umask 077 && compose run --rm -T server swellfin setup --headless \
  --token-name tidefly --token-role owner > swellfin.token)

# The certificate clients have to trust.
compose cp server:/etc/swellfin/tls/ca.crt ./swellfin-ca.crt
```

Add a `--host` for every other name or IP address clients use. `127.0.0.1` is
needed by the health check.

```sh
printf 'Authorization: Bearer %s\n' "$(cat swellfin.token)" |
  curl --cacert swellfin-ca.crt -H @- https://localhost:8443/api/v1/workspaces
```

The API is published on `127.0.0.1:8443`. Set `SWELLFIN_PUBLISH`, for example to
`0.0.0.0:8443`, to reach it from other hosts. The OpenAPI document is at
`/api/openapi.json`.

## Certificates

`swellfin tls init` creates an ML-DSA-65 authority and server certificate, valid
for 365 days. The key of the authority is not kept. The server does not start with
an expired certificate, so renew in time:

```sh
# The image has no shell; a small one removes the old files.
docker run --rm -v swellfin_config:/config busybox:1.37 \
  rm /config/tls/ca.crt /config/tls/server.crt /config/tls/server.key
compose run --rm --no-deps server swellfin tls init --dir /etc/swellfin/tls \
  --host swellfin --host localhost --host 127.0.0.1
compose restart server
compose cp server:/etc/swellfin/tls/ca.crt ./swellfin-ca.crt
```

Clients then need the new `swellfin-ca.crt`.

## Backup

Back up the database and the `config` volume. Without the keyring, stored secrets
cannot be read again. Keep the copies of the two apart.

## Limits

- The connection to PostgreSQL is not encrypted. It stays inside the Compose
  network; do not publish the database.
- Deployment targets and environments are still reachable through the API when
  another system does the deploying.

`bash scripts/smoke-headless.sh` runs this installation from scratch and removes
it again.
