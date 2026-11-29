# Monosecret Cloud Audit Receiver (`leptoskit`)

A standalone Rust audit receiver for Monosecret's remote audit webhook (`[audit.remote]` / `MONOSECRET_AUDIT_URL`), built directly on published [`leptoskit`](https://github.com/leptoskit/leptoskit) `v0.3.0` primitives instead of a custom Worker implementation.

## LeptosKit Primitives Used

- **`leptoskit_axum` (`0.3.0`)**:
  - `Readiness` (`GET /healthz` and `GET /readyz` probes with a `"migrations"` readiness gate).
  - `GracefulShutdown::new().readiness(&readiness)` to fail `/readyz` on `SIGTERM` before draining in-flight connections via `serve_listener_with`.
  - Re-exported `axum`, `tokio`, `tower`, and `tower_http` (`RequestBodyLimitLayer` capped at 128 KiB).
- **`leptoskit_db` (`0.3.0`)**:
  - `#[table(name = "monosecret_audit_events", public, ...)]` defining an append-only schema (`AuditEventRecord`, `NewAuditEventRecord`, `PublicAuditEventRecord`) with no `update` or `delete` paths and no cascading foreign keys.
  - `migrations!("migrations")` + `db.migrate(MIGRATIONS)` for checksum-verified startup migrations.
  - `Db::connect_with(..., PoolOptions)` supporting both SQLite (`default`) and PostgreSQL (`--no-default-features --features postgres`).
- **`leptoskit_rpc` (`0.3.0`)**:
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

And apply the PostgreSQL DDL equivalent to `migrations/0001_audit_events/migration.sql`:

```sql
CREATE TABLE "monosecret_audit_events" (
	"id" uuid NOT NULL,
	"event_id" varchar(128) NOT NULL CHECK (char_length("event_id") >= 1),
	"schema_version" integer NOT NULL CHECK ("schema_version" >= 1),
	"ts" varchar(64) NOT NULL,
	"session_id" varchar(128) NOT NULL,
	"seq" bigint NOT NULL,
	"action" varchar(64) NOT NULL,
	"outcome" varchar(64) NOT NULL,
	"project" varchar(128) NOT NULL,
	"profile" varchar(128) NOT NULL,
	"scope" varchar(128),
	"declared_action" varchar(128),
	"secret_key" varchar(256),
	"command" varchar(512),
	"provider" varchar(512),
	"error_kind" varchar(128),
	"cloud_env" varchar(64),
	"repo" varchar(256),
	"branch" varchar(256),
	"hostname" varchar(256),
	"actor_user" varchar(128),
	"actor_agent" varchar(64),
	"actor_is_agent" boolean NOT NULL,
	"prev_sha" varchar(128),
	"event_sha" varchar(128),
	"client_version" varchar(64),
	"raw_event" jsonb NOT NULL,
	"received_at" timestamptz NOT NULL DEFAULT now(),
	CONSTRAINT "monosecret_audit_events_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "monosecret_audit_events_event_id_key" ON "monosecret_audit_events" ("event_id");
CREATE INDEX "monosecret_audit_events_cloud_env_ts_idx" ON "monosecret_audit_events" ("cloud_env", "ts");
CREATE INDEX "monosecret_audit_events_project_ts_idx" ON "monosecret_audit_events" ("project", "ts");
CREATE INDEX "monosecret_audit_events_session_id_seq_idx" ON "monosecret_audit_events" ("session_id", "seq");
CREATE INDEX "monosecret_audit_events_action_outcome_idx" ON "monosecret_audit_events" ("action", "outcome");
```

## Deploying with LeptosKit Cloud

1. Populate the `[infra]` section in `leptoskit.toml` with your compute provider (`hetzner` or `digitalocean`), Cloudflare zone IDs, and OCI registry details.
2. Supply `AUDIT_INGEST_TOKEN` and `AUDIT_HMAC_SECRET` via Monosecret (`monosecret run --profile production -- lk deploy`) or your operator environment.
3. Provision and deploy:

   ```bash
   lk cloud launch
   lk deploy
   ```

4. On LeptosKit `main` (post-v0.3.0 `leptoskit_axum::service` / `[services.<name>]`), you can also co-locate this crate inside an existing LeptosKit app as `[services.audit]` so `lk dev` and `lk deploy` supervise it automatically alongside your web server.

## Testing

```bash
cargo test --manifest-path examples/audit-receiver/Cargo.toml
cargo clippy --manifest-path examples/audit-receiver/Cargo.toml --all-targets -- -D warnings
```
