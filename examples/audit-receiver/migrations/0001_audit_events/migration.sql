-- dialect: sqlite
-- Append-only schema for Monosecret remote audit events.
-- Mirrors `AuditEventRecord` in `src/lib.rs` (no UPDATE/DELETE, no cascading FKs).
--
-- PostgreSQL notes (when enabling `--features postgres` without default SQLite):
--   - `id` is `uuid NOT NULL`
--   - `received_at` is `timestamptz NOT NULL DEFAULT now()`
--   - `raw_event` is `jsonb NOT NULL`
--   - `seq` is `bigint`

CREATE TABLE "monosecret_audit_events" (
	"id" BLOB NOT NULL CHECK (length("id") = 16),
	"event_id" TEXT NOT NULL CHECK (length("event_id") >= 1 AND length("event_id") <= 128),
	"schema_version" INTEGER NOT NULL CHECK ("schema_version" >= 1),
	"ts" TEXT NOT NULL CHECK (length("ts") <= 64),
	"session_id" TEXT NOT NULL CHECK (length("session_id") <= 128),
	"seq" INTEGER NOT NULL,
	"action" TEXT NOT NULL CHECK (length("action") <= 64),
	"outcome" TEXT NOT NULL CHECK (length("outcome") <= 64),
	"project" TEXT NOT NULL CHECK (length("project") <= 128),
	"profile" TEXT NOT NULL CHECK (length("profile") <= 128),
	"scope" TEXT CHECK (length("scope") <= 128),
	"declared_action" TEXT CHECK (length("declared_action") <= 128),
	"secret_key" TEXT CHECK (length("secret_key") <= 256),
	"command" TEXT CHECK (length("command") <= 512),
	"provider" TEXT CHECK (length("provider") <= 512),
	"error_kind" TEXT CHECK (length("error_kind") <= 128),
	"cloud_env" TEXT CHECK (length("cloud_env") <= 64),
	"repo" TEXT CHECK (length("repo") <= 256),
	"branch" TEXT CHECK (length("branch") <= 256),
	"hostname" TEXT CHECK (length("hostname") <= 256),
	"actor_user" TEXT CHECK (length("actor_user") <= 128),
	"actor_agent" TEXT CHECK (length("actor_agent") <= 64),
	"actor_is_agent" INTEGER NOT NULL CHECK ("actor_is_agent" IN (0, 1)),
	"prev_sha" TEXT CHECK (length("prev_sha") <= 128),
	"event_sha" TEXT CHECK (length("event_sha") <= 128),
	"client_version" TEXT CHECK (length("client_version") <= 64),
	"raw_event" TEXT NOT NULL CHECK (json_valid("raw_event")),
	"received_at" TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
	CONSTRAINT "monosecret_audit_events_pkey" PRIMARY KEY ("id")
) STRICT;

CREATE UNIQUE INDEX "monosecret_audit_events_event_id_key" ON "monosecret_audit_events" ("event_id");
CREATE INDEX "monosecret_audit_events_cloud_env_ts_idx" ON "monosecret_audit_events" ("cloud_env", "ts");
CREATE INDEX "monosecret_audit_events_project_ts_idx" ON "monosecret_audit_events" ("project", "ts");
CREATE INDEX "monosecret_audit_events_session_id_seq_idx" ON "monosecret_audit_events" ("session_id", "seq");
CREATE INDEX "monosecret_audit_events_action_outcome_idx" ON "monosecret_audit_events" ("action", "outcome");
