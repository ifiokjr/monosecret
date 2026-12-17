-- dialect: postgres
-- Append-only schema for Monosecret remote audit events.
-- Mirrors `AuditEventRecord` in `src/lib.rs` (no UPDATE/DELETE, no cascading FKs).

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
