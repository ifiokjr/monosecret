# Monosecret Cloud Audit Receiver (`leptoskit`)

A standalone Rust audit receiver for Monosecret's remote audit webhook (`[audit.remote]` / `MONOSECRET_AUDIT_URL`), built directly on published [`leptoskit`](https://github.com/leptoskit/leptoskit) `v0.5.1` primitives instead of a custom Worker implementation.

## LeptosKit Primitives Used

- **`leptoskit_axum` (`0.5.1`)**:
  - `Readiness` (`GET /healthz` and `GET /readyz` probes with a `"migrations"` readiness gate).
  - `GracefulShutdown::new().readiness(&readiness)` to fail `/readyz` on `SIGTERM` before draining in-flight connections via `serve_listener_with`.
  - Re-exported `axum`, `tokio`, `tower`, and `tower_http` (`RequestBodyLimitLayer` capped at 128 KiB).
- **`leptoskit_db` (`0.5.1`)**:
  - `#[table(name = "monosecret_audit_events", public, ...)]` defining an append-only schema (`AuditEventRecord`, `NewAuditEventRecord`, `PublicAuditEventRecord`) with no `update` or `delete` paths and no cascading foreign keys.
  - `migrations!("migrations")` / `migrations!("migrations-postgres")` selected by `db.dialect()` with `db.migrate(...)` for checksum-verified dialect-specific startup migrations.
  - `Db::connect_with(..., PoolOptions)` supporting both SQLite (`default`) and PostgreSQL (`--no-default-features --features postgres`).
- **`leptoskit_rpc` (`0.5.1`)**:
  - `#[rpc::query]` (`list_audit_events`) automatically exposed at `POST /api/list_audit_events` via `leptoskit_rpc::server::Server`.

## Endpoints

| Method & Path                 | Auth                                                                    | Purpose                                                                                              |
| ----------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `POST /v1/events`             | `Authorization: Bearer <token>` + optional `X-Monosecret-Signature-256` | Ingest Monosecret `AuditEvent` JSON (128 KiB limit, value-free validation, idempotent by `event_id`) |
| `GET /v1/events`              | `Authorization: Bearer <token>`                                         | Query stored events (`cloud_env`, `project`, `action`, `outcome`, `limit`)                           |
| `POST /api/list_audit_events` | `Authorization: Bearer <token>` (`leptoskit_rpc`)                       | Typed RPC query matching `list_audit_events` for LeptosKit frontends & generated clients             |
| `GET /healthz`                | Public                                                                  | Process liveness probe (`200 ok`)                                                                    |
| `GET /readyz`                 | Public                                                                  | Readiness probe (`200` once migrations pass; `503` during graceful shutdown)                         |

> **Authentication on `/api/*`**: Every `leptoskit_rpc` route is protected by constant-time `Authorization: Bearer <token>` verification (`AUDIT_INGEST_TOKEN`) via both an Axum middleware layer and a custom `leptoskit_rpc::server::Identify` implementation (`BearerTokenIdentify`), returning `401 Unauthorized` when credentials are missing or invalid. For user-scoped sessions, swap in `leptoskit_auth` or a dedicated `Identify` provider.

## Running Locally (Dogfooding Monosecret)

1. Run the service with Monosecret's own development defaults from `examples/audit-receiver/monosecret.toml`:

   ```bash
   cd examples/audit-receiver
   monosecret run --profile development -- cargo run
   ```

   Or set environment variables directly:

   ```bash
   export AUDIT_INGEST_TOKEN="dev-audit-ingest-token"
   export AUDIT_HMAC_SECRET="dev-audit-hmac-secret"
   export DATABASE_URL="sqlite://monosecret-audit.db"
   cargo run --manifest-path examples/audit-receiver/Cargo.toml
   ```

2. Point a cloud sandbox (or local Monosecret CLI) at the receiver:

   ```bash
   export MONOSECRET_AUDIT_URL="http://127.0.0.1:8787/v1/events"
   export MONOSECRET_AUDIT_TOKEN="dev-audit-ingest-token"
   export MONOSECRET_AUDIT_HMAC_SECRET="dev-audit-hmac-secret"
   monosecret cloud doctor
   ```

3. Support zero-downtime token rotation by providing comma-separated tokens in `AUDIT_INGEST_TOKEN`:

   ```bash
   export AUDIT_INGEST_TOKEN="next-token,current-token"
   ```

## PostgreSQL Support

Enable the `postgres` feature when deploying against managed PostgreSQL:

```bash
cargo build --release --no-default-features --features postgres
```

`migrations/` holds the embedded SQLite migration and `migrations-postgres/` holds the embedded PostgreSQL migration; both mirror the `AuditEventRecord` table. Startup connects to `DATABASE_URL`, selects the migration set for `db.dialect()`, applies pending migrations in a transaction, records their checksums in `_leptoskit_migrations`, and only then passes the `"migrations"` readiness check. If a migration fails, startup fails and `/readyz` stays unavailable. Do not apply DDL manually.

```bash
export DATABASE_URL="postgres://user:password@host:5432/database"
export AUDIT_INGEST_TOKEN="replace-me"
cargo run --release --no-default-features --features postgres
```

### Upgrading Existing Databases

- **SQLite**: Keep the existing database file and restart with the new binary; pending embedded migrations run automatically. The embedded SQLite migration checksum is unchanged.
- **PostgreSQL created by this receiver**: Keep `DATABASE_URL` and restart; pending embedded migrations run automatically.
- **PostgreSQL initialized with the old manual README DDL**: There is a `monosecret_audit_events` table but no migration history. Startup fails closed (migration `0001_audit_events` fails because `monosecret_audit_events` already exists) and rolls the migration back without dropping or overwriting existing rows. Do not drop the table or make the migration ignore conflicts. Back up first, verify the existing table and indexes match `migrations-postgres/0001_audit_events/migration.sql`, then record the baseline migration explicitly:

  1. Start the receiver once so it creates the empty `_leptoskit_migrations` table and fails closed before modifying `monosecret_audit_events`.
  2. After verifying the schema match, compute the checksum of the embedded PostgreSQL SQL and insert the baseline record:

     ```bash
     sha256sum migrations-postgres/0001_audit_events/migration.sql
     ```

     ```sql
     INSERT INTO "_leptoskit_migrations" ("name", "checksum", "applied_at")
     VALUES ('0001_audit_events', '<sha256 from the command above>', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
     ```

  3. Restart the receiver and confirm `/readyz` returns `200`.

  If the existing schema does not match the migration exactly, migrate the data to a fresh database instead; do not drop or rewrite the live table.

## Deploying with LeptosKit Cloud

1. Populate the `[infra]` section in `leptoskit.toml` with your compute provider (`hetzner` or `digitalocean`), Cloudflare zone IDs, and OCI registry details.
2. Supply `AUDIT_INGEST_TOKEN` and `AUDIT_HMAC_SECRET` via Monosecret (`monosecret run --profile production -- lk deploy`) or your operator environment.
3. Provision and deploy:

   ```bash
   lk cloud launch
   lk deploy
   ```

4. On LeptosKit 0.4.0 and later (`leptoskit_axum::service` / `[services.<name>]`), you can also co-locate this crate inside an existing LeptosKit app as `[services.audit]` so `lk dev` and `lk deploy` supervise it automatically alongside your web server.

## Testing

```bash
cargo test --manifest-path examples/audit-receiver/Cargo.toml
cargo test --manifest-path examples/audit-receiver/Cargo.toml --no-default-features --features postgres
cargo clippy --manifest-path examples/audit-receiver/Cargo.toml --all-targets -- -D warnings
```

The opt-in real PostgreSQL regression test runs only when `MONOSECRET_AUDIT_TEST_DATABASE_URL` points at an empty, disposable local database. It accepts only this strict URL subset:

- Scheme `postgres://` or `postgresql://`.
- Optional single `user` or `user:password` userinfo followed by `@`.
- Exactly one explicit loopback host and port: `127.0.0.1:PORT`, `localhost:PORT`, or `[::1]:PORT`. The port must be decimal `1` to `65535` with no leading zeros.
- A single database name containing only ASCII letters, digits, `.`, `_`, or `-`.
- No query string, fragment, extra path segments, or multi-host/authority syntax.

URLs outside that subset—including `host=` or `hostaddr=` query overrides, comma-separated hosts, remote hosts, missing hosts/ports/databases, credentials with extra `@` segments, and malformed or ambiguous values—are rejected before any database connection, and the raw URL or credentials are never logged. The test also refuses to touch a database with an existing audit schema or `_leptoskit_migrations` history.

```bash
MONOSECRET_AUDIT_TEST_DATABASE_URL="postgres://postgres@127.0.0.1:5432/audit_test" \
  cargo test --manifest-path examples/audit-receiver/Cargo.toml \
  --no-default-features --features postgres postgres_startup_replay_and_readback
```
