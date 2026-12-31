# Local Development

This guide describes how to develop swellfin locally and run the same categories of checks as the GitHub Actions workflow. swellfin is in early development; this is not a production deployment guide.

## Prerequisites

The repository's [`.prototools`](../.prototools) file is the source of truth for Go, Node.js, pnpm and Moon versions. At the time this guide was written, it specifies:

| Tool | Version |
| --- | --- |
| Go | 1.27.5 |
| Node.js | 24.24.0 |
| pnpm | 12.30.1 |
| Moon | 2.6.6 |

The CI workflow also uses golangci-lint v2.16.0. Install golangci-lint and Docker with a Compose version supporting `up --wait`. PostgreSQL is provided by the repository's Compose configuration; no standalone host installation is required.

If using proto, install the configured toolchain from the repository root with `proto install`. An equivalent local version manager is fine if it supplies the same versions.

## Clone and install dependencies

```bash
git clone https://github.com/codifystudios/swellfin.git
cd swellfin

go mod download
pnpm install --frozen-lockfile
```

Contributors without write access should clone their fork instead.

## Configure the development environment

From the repository root, create a local environment file if one does not already exist:

```bash
test -e .env || cp .env.example .env
```

Review `.env` before using it. The example uses these local addresses and ports:

| Service | Address |
| --- | --- |
| Go server | `127.0.0.1:8080` |
| Worker health endpoints | `127.0.0.1:8081` |
| PostgreSQL | `127.0.0.1:55432` |
| Vite development server | Address printed by Vite (normally `localhost:5173`) |

The relevant configuration includes:

- `SWELLFIN_HTTP_ADDR` for the HTTP server.
- `SWELLFIN_WORKER_HEALTH_ADDR` for worker health and readiness endpoints.
- `SWELLFIN_WORKER_CONCURRENCY` for concurrent worker operations, defaulting to four.
- `SWELLFIN_POSTGRES_USER`, `SWELLFIN_POSTGRES_PASSWORD`, `SWELLFIN_POSTGRES_DB`, `SWELLFIN_POSTGRES_PORT` and `SWELLFIN_DATABASE_URL` for PostgreSQL.
- `SWELLFIN_SESSION_COOKIE_SECURE` for session cookie security.

Keep database URLs containing shell special characters such as `&` quoted in `.env`, as shown in `.env.example`. The example credentials are for local development only. Never commit your real `.env` file.

For local development over plain HTTP, explicitly set `SWELLFIN_SESSION_COOKIE_SECURE=false` in your local `.env` if necessary. Keep secure cookies enabled for HTTPS and non-development environments.

Configure the encryption provider and initialize a local keyring if required. See [Secret Management](secret-management.md) for configuration and keyring initialization.

## Start PostgreSQL

```bash
docker compose --env-file .env \
  -f deploy/compose/compose.dev.yml \
  up -d --wait --wait-timeout 120
```

The Compose file starts PostgreSQL 19, binds its port to the loopback interface and persists development data in a named volume.

Checkouts that ran Valkey before sessions moved to PostgreSQL: apply the database migrations before starting the new server, and log in again. `up -d --remove-orphans` removes the old Valkey container; its volume can then be deleted with `docker volume rm swellfin-dev_valkey_data`.

Check health and status:

```bash
docker compose --env-file .env \
  -f deploy/compose/compose.dev.yml ps
```

## Apply database migrations

The application uses two separate versioned migration mechanisms:

- `swellfin db migrate` applies the versioned SQL migrations of the application schema with [goose](https://github.com/pressly/goose).
- River manages its durable PostgreSQL job queue schema.

Both migration sets use the configured PostgreSQL database and must be applied before starting the worker.

Run the migrations against the configured development database. The subprocess exports the local environment without changing the environment of your outer shell.

```bash
(
  set -e
  set -a
  . ./.env
  set +a

  go run ./cmd/cli db migrate
  go run ./cmd/cli db status

  go run ./cmd/cli jobs migrate
)
```

The equivalent Moon migration tasks are:

```bash
moon run backend:migrate-apply
moon run backend:migrate-status
moon run backend:jobs-migrate
```

River migrations are applied explicitly and track their own migration history. Workers validate the River migration state at startup instead of automatically modifying the database schema.

## Initialize the first account and workspace

Use the administration CLI on a new database to create the first workspace owner:

```bash
go run ./cmd/cli setup \
  --email owner@example.com \
  --name "Local Owner" \
  --workspace "Local Workspace" \
  --slug local
```

Follow the CLI prompts to complete setup. Use a password you choose locally, not a credential embedded in source control or documentation. Replace the example email and workspace metadata as appropriate. Do not repeatedly initialize an existing account or workspace.

For supported options, run `go run ./cmd/cli setup --help`.

## Start the application

Run the Go server, background worker and web application in separate terminals from the root of the repository.

Start the backend:

```bash
moon run backend:dev
```

Start the background worker:

```bash
moon run backend:dev-worker
```

Start the web application:

```bash
moon run web:dev
```

Open the address printed by Vite and sign in with the account created during setup. The Vite development proxy forwards API requests and the event stream to the Go server.

### Worker health and readiness

The worker exposes dedicated health endpoints:

```bash
curl -i http://127.0.0.1:8081/healthz

curl -i http://127.0.0.1:8081/readyz
```

Both endpoints should return HTTP 200 when the worker is running and PostgreSQL is reachable.

The readiness endpoint returns HTTP 503 when the worker is not ready or PostgreSQL is unavailable.

The worker processes durable operations independently of the HTTP server. See [Durable Job Execution](job-execution.md) for lifecycle management, retries, cancellation and reconciliation.

### Build backend executables

```bash
moon run backend:build
moon run backend:build-worker
```

The resulting executables are:

- `bin/swellfin-server`
- `bin/swellfin-worker`

## Quality checks

Run backend formatting, linting and tests:

```bash
moon run backend:format
moon run backend:lint
moon run backend:check-size
moon run backend:test
```

The backend test task is equivalent to `go test ./...`. Tests requiring PostgreSQL may be skipped if their test environment variables are absent. A successful unit-only test run does not demonstrate that integrations have passed.

Run the combined web quality checks:

```bash
pnpm --dir apps/web check
```

This checks formatting, runs Oxlint with warnings treated as failures, and performs TypeScript compilation and a Vite production build. All automated unit and integration tests are written in Go; the web commands are quality checks, not a separate test framework.

## Isolated integration tests

The integration suites use `SWELLFIN_TEST_DATABASE_URL`. Never point this variable at development or production data.

The following subshell reuses the Compose configuration with a separate project name, a separate port and a fresh `swellfin_test` database. It applies the application and River migrations, runs all Go tests without cached results and deletes **only the temporary test stack and its volumes** when the subshell exits.

Run it from the repository root with Bash or Zsh. The example port `55433` must be available. Do not run multiple copies on the same port at the same time.

```bash
(
  set -e

  export SWELLFIN_POSTGRES_PORT=55433
  export SWELLFIN_POSTGRES_USER=swellfin
  export SWELLFIN_POSTGRES_PASSWORD=swellfin_test_postgres
  export SWELLFIN_POSTGRES_DB=swellfin_test

  export SWELLFIN_TEST_DATABASE_URL='postgres://swellfin:swellfin_test_postgres@127.0.0.1:55433/swellfin_test?sslmode=disable&search_path=public'
  export SWELLFIN_DATABASE_URL="$SWELLFIN_TEST_DATABASE_URL"

  compose=(docker compose --project-name "swellfin-test-$$" -f deploy/compose/compose.dev.yml)

  trap '"${compose[@]}" down --volumes --remove-orphans' EXIT

  "${compose[@]}" up -d --wait --wait-timeout 120

  go run ./cmd/cli db migrate
  go run ./cmd/cli db status

  go run ./cmd/cli jobs migrate

  go test -count=1 -v ./...

  go test -race -count=1 -v \
    ./internal/platform/database \
    ./internal/platform/jobs \
    ./internal/modules/operations \
    ./internal/app
)
```

The test passwords above are disposable local values, intentionally unrelated to real credentials. Do not remove the test project override or substitute a development database URL. GitHub Actions uses its own disposable infrastructure with the same test environment variables.

Worker integration tests create isolated test queues. Do not start a development worker against the integration-test database.

### OpenBao integration test

The live OpenBao TLS integration test can be run separately:

```bash
bash scripts/test-openbao.sh
```

It requires a supported container runtime, OpenSSL, curl and Go. The script starts an isolated disposable OpenBao instance.

## Database schema changes

The schema is what the SQL migrations under `db/migrations/` create. GORM reads and writes it through the structs in `internal/platform/model/` and never changes it. When changing the schema:

1. Add `db/migrations/<YYYYMMDDHHMMSS>_<name>.sql` with a version later than the last one. Its first line is `-- +goose Up`, followed by the SQL. A statement that contains semicolons, such as a function, goes between `-- +goose StatementBegin` and `-- +goose StatementEnd`.
2. Change the models to match. A column that can be NULL needs a pointer field.
3. Review the SQL, then apply it to the development database and run the isolated integration tests. One of them compares the models with the migrated tables.

```bash
printf -- '-- +goose Up\n' > "db/migrations/$(date -u +%Y%m%d%H%M%S)_add_example_field.sql"
# write the SQL into the new file
moon run backend:migrate-apply
moon run backend:migrate-status
```

Replace `add_example_field` with a name describing the actual change. The migrations are built into the binary. Commit the migration and the models together. Do not edit a migration that has been released: nothing detects the change, and databases that have it will not run it again.

### Databases that Atlas migrated

Until [#65](https://github.com/codifystudios/swellfin/issues/65) Atlas applied the migrations. The first `swellfin db migrate` on such a database records the versions Atlas applied and then runs only the missing ones. The table of Atlas stays. Do not run Atlas against the database afterwards: its history no longer advances, so it would try to apply newer migrations again. `swellfin db status` shows beforehand what would run and changes nothing.

Back the database up first. The command refuses, without changing anything, when a migration was applied only partly, when versions are missing in between or unknown, or when there are tables without a history.

River migration upgrades are tied to the pinned River module version. Review upstream migration changes before updating River and apply the queue migrations explicitly:

```bash
moon run backend:jobs-migrate
```

Do not manually modify River's generated queue schema through application migrations.

## Dependency checks

Dependabot checks Go modules, pnpm packages, GitHub Actions and Compose images. CI additionally runs Go vulnerability analysis and pnpm auditing. To run the vulnerability checks manually from the root, using the same scanner version and severity threshold as the current workflow:

```bash
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
pnpm audit --audit-level high
```

Inspect the [CI workflow](../.github/workflows/ci.yml) and [Dependabot configuration](../.github/dependabot.yml) for the latest settings. These tools report known vulnerabilities; they cannot establish that the application is free of security issues.

## Stop development services

Stop the server, worker and web development processes with Ctrl+C, then stop infrastructure without deleting its volumes.

The worker performs a graceful shutdown, stops fetching new jobs and allows active operations to complete within its shutdown deadline.

```bash
docker compose --env-file .env \
  -f deploy/compose/compose.dev.yml down
```

Do not add `--volumes` unless you intentionally want to delete all persisted development database and cache data.

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md) for branch conventions, pull requests, testing expectations and engineering conventions. Use [SECURITY.md](../SECURITY.md) for confidential vulnerability reporting.
