//! `leptoskit`-powered Monosecret Cloud Audit Receiver.
//!
//! Persists value-free [`AuditEventPayload`] webhook deliveries from
//! `monosecret` into SQLite or PostgreSQL via [`leptoskit_db`], exposes typed
//! [`leptoskit_rpc`] queries (`POST /api/list_audit_events`) alongside a
//! bearer-protected `GET /v1/events` JSON endpoint, and provides `/healthz`
//! and `/readyz` probes via [`leptoskit_axum::Readiness`].

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use hmac::Hmac;
use hmac::Mac;
use leptoskit_axum::Readiness;
use leptoskit_axum::axum::Json;
use leptoskit_axum::axum::Router;
use leptoskit_axum::axum::body::Bytes;
use leptoskit_axum::axum::extract::Query;
use leptoskit_axum::axum::extract::Request;
use leptoskit_axum::axum::extract::State;
use leptoskit_axum::axum::http::HeaderMap;
use leptoskit_axum::axum::http::StatusCode;
use leptoskit_axum::axum::http::header::AUTHORIZATION;
use leptoskit_axum::axum::middleware::Next;
use leptoskit_axum::axum::middleware::from_fn_with_state;
use leptoskit_axum::axum::response::IntoResponse;
use leptoskit_axum::axum::response::Response;
use leptoskit_axum::axum::routing::get;
use leptoskit_axum::axum::routing::post;
use leptoskit_axum::tower_http::limit::RequestBodyLimitLayer;
use leptoskit_db::Context as DbContext;
use leptoskit_db::Db;
use leptoskit_db::DbError;
use leptoskit_db::Dialect;
use leptoskit_db::Id;
use leptoskit_db::Json as DbJson;
use leptoskit_db::Migration;
use leptoskit_db::MigrationError;
use leptoskit_db::PoolOptions;
use leptoskit_db::Timestamp;
use leptoskit_db::migrations;
use leptoskit_db::table;
use leptoskit_rpc as rpc;
use leptoskit_rpc::server::Identify;
use leptoskit_rpc::server::Identity;
use leptoskit_rpc::server::Server as RpcServer;
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Maximum accepted webhook body size (128 KiB).
pub const MAX_EVENT_BODY_BYTES: usize = 128 * 1024;

/// Default maximum number of events returned by query endpoints.
pub const DEFAULT_QUERY_LIMIT: u64 = 100;

/// Hard upper bound on query result counts.
pub const MAX_QUERY_LIMIT: u64 = 500;

/// Header carrying the optional HMAC-SHA256 payload signature (`sha256=<hex>`).
pub const SIGNATURE_HEADER: &str = "X-Monosecret-Signature-256";

/// Embedded `LeptosKit` SQLite migrations from `migrations/`.
pub static MIGRATIONS: &[Migration] = migrations!("migrations");

/// Embedded `LeptosKit` PostgreSQL migrations from `migrations-postgres/`.
pub static POSTGRES_MIGRATIONS: &[Migration] = migrations!("migrations-postgres");

/// Returns the embedded migrations for the connected database dialect.
pub fn migrations_for(db: &Db) -> &'static [Migration] {
	match db.dialect() {
		Dialect::Sqlite => MIGRATIONS,
		Dialect::Postgres => POSTGRES_MIGRATIONS,
	}
}

/// Applies the embedded migrations matching the connected database dialect.
pub async fn migrate_database(db: &Db) -> Result<Vec<String>, MigrationError> {
	db.migrate(migrations_for(db)).await
}

/// Connects to the configured database and applies its embedded migrations before serving.
pub async fn startup_database(
	database_url: &str,
) -> Result<(Db, Vec<String>), Box<dyn std::error::Error + Send + Sync>> {
	let db = Db::connect_with(database_url, PoolOptions { max_connections: 8 }).await?;
	let applied = migrate_database(&db).await?;
	Ok((db, applied))
}

type HmacSha256 = Hmac<Sha256>;

/// Append-only record of a single Monosecret audit event.
///
/// No `update` or `delete` operations are exposed anywhere in this crate, and
/// no cascading foreign keys exist, preserving an append-only audit log.
#[table(
	name = "monosecret_audit_events",
	public,
	index(cloud_env, ts),
	index(project, ts),
	index(session_id, seq),
	index(action, outcome)
)]
#[derive(Clone)]
pub struct AuditEventRecord {
	pub id: Id<Self>,
	#[db(unique, min_len = 1, max_len = 128)]
	pub event_id: String,
	#[db(min = 1)]
	pub schema_version: i32,
	#[db(max_len = 64)]
	pub ts: String,
	#[db(max_len = 128)]
	pub session_id: String,
	pub seq: i64,
	#[db(max_len = 64)]
	pub action: String,
	#[db(max_len = 64)]
	pub outcome: String,
	#[db(max_len = 128)]
	pub project: String,
	#[db(max_len = 128)]
	pub profile: String,
	#[db(max_len = 128)]
	pub scope: Option<String>,
	#[db(max_len = 128)]
	pub declared_action: Option<String>,
	#[db(max_len = 256)]
	pub secret_key: Option<String>,
	#[db(max_len = 512)]
	pub command: Option<String>,
	#[db(max_len = 512)]
	pub provider: Option<String>,
	#[db(max_len = 128)]
	pub error_kind: Option<String>,
	#[db(max_len = 64)]
	pub cloud_env: Option<String>,
	#[db(max_len = 256)]
	pub repo: Option<String>,
	#[db(max_len = 256)]
	pub branch: Option<String>,
	#[db(max_len = 256)]
	pub hostname: Option<String>,
	#[db(max_len = 128)]
	pub actor_user: Option<String>,
	#[db(max_len = 64)]
	pub actor_agent: Option<String>,
	pub actor_is_agent: bool,
	#[db(max_len = 128)]
	pub prev_sha: Option<String>,
	#[db(max_len = 128)]
	pub event_sha: Option<String>,
	#[db(max_len = 64)]
	pub client_version: Option<String>,
	pub raw_event: DbJson<Value>,
	#[db(created_at)]
	pub received_at: Timestamp,
}

/// Configuration for the audit receiver's authentication and verification gates.
#[derive(Clone, Debug, Default)]
pub struct ReceiverConfig {
	/// Accepted Bearer tokens (comma-separated in `AUDIT_INGEST_TOKEN` for zero-downtime rotation).
	pub bearer_tokens: Vec<String>,
	/// Optional shared HMAC-SHA256 secret (`AUDIT_HMAC_SECRET`) required on `POST /v1/events`.
	pub hmac_secret: Option<Vec<u8>>,
}

impl ReceiverConfig {
	/// Builds a config from `AUDIT_INGEST_TOKEN` (supporting comma-separated
	/// tokens for rotation) and optional `AUDIT_HMAC_SECRET`.
	pub fn from_env() -> Result<Self, ConfigError> {
		let raw_tokens = std::env::var("AUDIT_INGEST_TOKEN").unwrap_or_default();
		let bearer_tokens = parse_tokens(&raw_tokens);
		if bearer_tokens.is_empty() {
			return Err(ConfigError::MissingIngestToken);
		}

		let hmac_secret = std::env::var("AUDIT_HMAC_SECRET")
			.ok()
			.filter(|v| !v.is_empty())
			.map(String::into_bytes);

		Ok(Self {
			bearer_tokens,
			hmac_secret,
		})
	}

	/// Creates a config explicitly from a list of bearer tokens and an optional HMAC secret.
	pub fn new<I, S>(tokens: I, hmac_secret: Option<Vec<u8>>) -> Self
	where
		I: IntoIterator<Item = S>,
		S: Into<String>,
	{
		let bearer_tokens = tokens
			.into_iter()
			.map(Into::into)
			.map(|s| s.trim().to_string())
			.filter(|s| !s.is_empty())
			.collect();
		Self {
			bearer_tokens,
			hmac_secret: hmac_secret.filter(|secret| !secret.is_empty()),
		}
	}
}

/// Startup configuration error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
	/// `AUDIT_INGEST_TOKEN` was missing or empty.
	MissingIngestToken,
}

impl std::fmt::Display for ConfigError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::MissingIngestToken => {
				f.write_str("AUDIT_INGEST_TOKEN must contain at least one non-empty bearer token")
			}
		}
	}
}

impl std::error::Error for ConfigError {}

fn parse_tokens(raw: &str) -> Vec<String> {
	raw.split(',')
		.map(str::trim)
		.filter(|token| !token.is_empty())
		.map(ToOwned::to_owned)
		.collect()
}

/// Shared Axum state for webhook ingestion and event querying.
#[derive(Clone)]
pub struct AppState {
	db: Db,
	config: Arc<ReceiverConfig>,
}

impl AppState {
	/// Constructs application state from a migrated [`Db`] and [`ReceiverConfig`].
	pub fn new(db: Db, config: ReceiverConfig) -> Self {
		Self {
			db,
			config: Arc::new(config),
		}
	}

	/// Returns a handle to the underlying database pool.
	pub fn db(&self) -> &Db {
		&self.db
	}
}

/// Actor sub-object emitted in Monosecret audit events.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuditActorPayload {
	#[serde(default)]
	pub user: Option<String>,
	#[serde(default)]
	pub agent: Option<String>,
	#[serde(default)]
	pub is_agent: bool,
}

/// Cloud environment sub-object emitted in Monosecret audit events.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuditEnvironmentPayload {
	pub cloud_env: String,
	#[serde(default)]
	pub hostname: Option<String>,
	#[serde(default)]
	pub repo: Option<String>,
	#[serde(default)]
	pub branch: Option<String>,
}

/// Wire payload emitted by Monosecret's `RemoteAuditSink`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuditEventPayload {
	#[serde(default)]
	pub v: Option<i32>,
	pub id: String,
	pub ts: String,
	#[serde(default)]
	pub session_id: Option<String>,
	#[serde(default)]
	pub seq: Option<i64>,
	pub action: String,
	pub outcome: String,
	#[serde(default)]
	pub project: Option<String>,
	#[serde(default)]
	pub profile: Option<String>,
	#[serde(default)]
	pub scope: Option<String>,
	#[serde(default)]
	pub declared_action: Option<String>,
	#[serde(default)]
	pub key: Option<String>,
	#[serde(default)]
	pub keys: Vec<String>,
	#[serde(default)]
	pub command: Option<String>,
	#[serde(default)]
	pub provider: Option<String>,
	#[serde(default)]
	pub error_kind: Option<String>,
	#[serde(default)]
	pub actor: Option<AuditActorPayload>,
	#[serde(default)]
	pub environment: Option<AuditEnvironmentPayload>,
	#[serde(default)]
	pub version: Option<String>,
	#[serde(default)]
	pub prev: Option<String>,
	#[serde(default)]
	pub sha: Option<String>,
}

/// Response returned by `POST /v1/events`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngestResponse {
	pub accepted: bool,
	pub deduplicated: bool,
	pub event_id: String,
	pub record_id: Id<AuditEventRecord>,
}

/// Query filters shared by `GET /v1/events` and `POST /api/list_audit_events`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct EventQueryParams {
	#[serde(default)]
	pub cloud_env: Option<String>,
	#[serde(default)]
	pub project: Option<String>,
	#[serde(default)]
	pub action: Option<String>,
	#[serde(default)]
	pub outcome: Option<String>,
	#[serde(default)]
	pub limit: Option<u64>,
}

/// Response envelope returned by `GET /v1/events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventsListResponse {
	pub events: Vec<PublicAuditEventRecord>,
	pub count: usize,
}

/// Error JSON payload returned by HTTP endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorBody {
	error: String,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
	(
		status,
		Json(ErrorBody {
			error: message.into(),
		}),
	)
		.into_response()
}

/// Checks `Authorization: Bearer <token>` against configured tokens in constant time.
fn authorize_bearer(headers: &HeaderMap, accepted_tokens: &[String]) -> bool {
	let Some(header_val) = headers.get(AUTHORIZATION) else {
		return false;
	};
	let Ok(header_str) = header_val.to_str() else {
		return false;
	};
	let Some(provided) = header_str
		.strip_prefix("Bearer ")
		.or_else(|| header_str.strip_prefix("bearer "))
	else {
		return false;
	};
	let provided_bytes = provided.trim().as_bytes();
	if provided_bytes.is_empty() {
		return false;
	}

	// Evaluate every token without short-circuiting so token count/positions stay uniform.
	let mut matched = 0_u8;
	for candidate in accepted_tokens {
		let eq = candidate.as_bytes().ct_eq(provided_bytes).unwrap_u8();
		matched |= eq;
	}
	matched == 1
}

/// Verifies `X-Monosecret-Signature-256: sha256=<hex>` in constant time over `body`.
fn verify_hmac_signature(
	headers: &HeaderMap,
	body: &[u8],
	secret: &[u8],
) -> Result<(), &'static str> {
	let Some(header_val) = headers.get(SIGNATURE_HEADER) else {
		return Err("missing X-Monosecret-Signature-256 header");
	};
	let Ok(header_str) = header_val.to_str() else {
		return Err("invalid X-Monosecret-Signature-256 header encoding");
	};
	let Some(hex_sig) = header_str.trim().strip_prefix("sha256=") else {
		return Err("X-Monosecret-Signature-256 must be formatted as sha256=<hex>");
	};
	let Ok(provided_mac) = hex::decode(hex_sig) else {
		return Err("X-Monosecret-Signature-256 contains invalid hex");
	};

	let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "invalid HMAC key")?;
	mac.update(body);
	let expected_mac = mac.finalize().into_bytes();
	if expected_mac.as_slice().ct_eq(&provided_mac).into() {
		Ok(())
	} else {
		Err("invalid X-Monosecret-Signature-256 signature")
	}
}

/// Defense-in-depth check ensuring audit payloads never embed raw secret values.
fn find_forbidden_secret_field(value: &Value, path: &mut Vec<String>) -> Option<String> {
	const FORBIDDEN_KEYS: &[&str] = &[
		"value",
		"secret",
		"secret_value",
		"plaintext",
		"raw_secret",
		"password",
		"private_key",
	];

	match value {
		Value::Object(map) => {
			for (key, child) in map {
				let lower = key.to_ascii_lowercase();
				if FORBIDDEN_KEYS.contains(&lower.as_str()) {
					path.push(key.clone());
					return Some(path.join("."));
				}
				path.push(key.clone());
				if let Some(found) = find_forbidden_secret_field(child, path) {
					return Some(found);
				}
				path.pop();
			}
			None
		}
		Value::Array(items) => {
			for (idx, child) in items.iter().enumerate() {
				path.push(format!("[{idx}]"));
				if let Some(found) = find_forbidden_secret_field(child, path) {
					return Some(found);
				}
				path.pop();
			}
			None
		}
		_ => None,
	}
}

fn validate_payload(payload: &AuditEventPayload, raw: &Value) -> Result<(), String> {
	if let Some(forbidden_path) = find_forbidden_secret_field(raw, &mut Vec::new()) {
		return Err(format!(
			"audit payload rejected: forbidden secret-bearing field `{forbidden_path}`"
		));
	}
	if payload.id.trim().is_empty() || payload.id.len() > 128 {
		return Err("`id` must be 1..=128 characters".to_string());
	}
	if payload.ts.trim().is_empty() || payload.ts.len() > 64 {
		return Err("`ts` must be 1..=64 characters".to_string());
	}
	if payload.action.trim().is_empty() || payload.action.len() > 64 {
		return Err("`action` must be 1..=64 characters".to_string());
	}
	if payload.outcome.trim().is_empty() || payload.outcome.len() > 64 {
		return Err("`outcome` must be 1..=64 characters".to_string());
	}
	if let Some(env) = &payload.environment
		&& (env.cloud_env.trim().is_empty() || env.cloud_env.len() > 64)
	{
		return Err("`environment.cloud_env` must be 1..=64 characters".to_string());
	}
	Ok(())
}

/// Inserts a validated audit payload append-only, returning `deduplicated = true`
/// when `event_id` has already been stored.
pub async fn append_audit_event(
	db: &Db,
	payload: AuditEventPayload,
	raw_event: Value,
) -> Result<(AuditEventRecord, bool), DbError> {
	if let Some(existing) = AuditEventRecord::query()
		.filter(|row| row.event_id.eq(payload.id.as_str()))
		.first(db)
		.await?
	{
		return Ok((existing, true));
	}

	let secret_key = payload.key.clone().or_else(|| {
		(!payload.keys.is_empty()).then(|| {
			let joined = payload.keys.join(",");
			joined.chars().take(256).collect()
		})
	});

	let record = NewAuditEventRecord {
		event_id: payload.id.clone(),
		schema_version: payload.v.unwrap_or(2).max(1),
		ts: payload.ts,
		session_id: payload.session_id.unwrap_or_else(|| "unknown".to_string()),
		seq: payload.seq.unwrap_or(0),
		action: payload.action,
		outcome: payload.outcome,
		project: payload.project.unwrap_or_else(|| "unknown".to_string()),
		profile: payload.profile.unwrap_or_else(|| "default".to_string()),
		scope: payload.scope,
		declared_action: payload.declared_action,
		secret_key,
		command: payload.command,
		provider: payload.provider,
		error_kind: payload.error_kind,
		cloud_env: payload.environment.as_ref().map(|e| e.cloud_env.clone()),
		repo: payload.environment.as_ref().and_then(|e| e.repo.clone()),
		branch: payload.environment.as_ref().and_then(|e| e.branch.clone()),
		hostname: payload
			.environment
			.as_ref()
			.and_then(|e| e.hostname.clone()),
		actor_user: payload.actor.as_ref().and_then(|a| a.user.clone()),
		actor_agent: payload.actor.as_ref().and_then(|a| a.agent.clone()),
		actor_is_agent: payload.actor.as_ref().is_some_and(|a| a.is_agent),
		prev_sha: payload.prev,
		event_sha: payload.sha,
		client_version: payload.version,
		raw_event: DbJson(raw_event),
	};

	match record.insert(db).await {
		Ok(stored) => Ok((stored, false)),
		Err(err) if err.is_conflict() => {
			// Concurrent delivery of the same `event_id` won the race; return it idempotently.
			let existing = AuditEventRecord::query()
				.filter(|row| row.event_id.eq(payload.id.as_str()))
				.one(db)
				.await?;
			Ok((existing, true))
		}
		Err(err) => Err(err),
	}
}

async fn query_events_filtered(
	db: &impl leptoskit_db::Read,
	params: &EventQueryParams,
) -> Result<Vec<PublicAuditEventRecord>, DbError> {
	let mut query = AuditEventRecord::query()
		.order_by(|row| row.ts.desc())
		.order_by(|row| row.seq.desc());

	if let Some(cloud_env) = params
		.cloud_env
		.as_deref()
		.map(str::trim)
		.filter(|v| !v.is_empty())
	{
		query = query.filter(|row| row.cloud_env.eq(cloud_env));
	}
	if let Some(project) = params
		.project
		.as_deref()
		.map(str::trim)
		.filter(|v| !v.is_empty())
	{
		query = query.filter(|row| row.project.eq(project));
	}
	if let Some(action) = params
		.action
		.as_deref()
		.map(str::trim)
		.filter(|v| !v.is_empty())
	{
		query = query.filter(|row| row.action.eq(action));
	}
	if let Some(outcome) = params
		.outcome
		.as_deref()
		.map(str::trim)
		.filter(|v| !v.is_empty())
	{
		query = query.filter(|row| row.outcome.eq(outcome));
	}

	let limit = params
		.limit
		.unwrap_or(DEFAULT_QUERY_LIMIT)
		.clamp(1, MAX_QUERY_LIMIT);
	let rows = query.limit(limit).all(db).await?;
	Ok(rows.into_iter().map(PublicAuditEventRecord::from).collect())
}

/// Typed `leptoskit_rpc` query mounted at `POST /api/list_audit_events`.
#[rpc::query]
pub async fn list_audit_events(
	cx: &rpc::QueryCx,
	#[serde(default)] cloud_env: Option<String>,
	#[serde(default)] project: Option<String>,
	#[serde(default)] action: Option<String>,
	#[serde(default)] outcome: Option<String>,
	#[serde(default)] limit: Option<u64>,
) -> rpc::Result<Vec<PublicAuditEventRecord>> {
	let params = EventQueryParams {
		cloud_env,
		project,
		action,
		outcome,
		limit,
	};
	let events = query_events_filtered(cx.db(), &params).await?;
	Ok(events)
}

async fn ingest_event_handler(
	State(state): State<AppState>,
	headers: HeaderMap,
	body: Bytes,
) -> Response {
	if !authorize_bearer(&headers, &state.config.bearer_tokens) {
		return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
	}

	if let Some(secret) = state.config.hmac_secret.as_deref()
		&& let Err(reason) = verify_hmac_signature(&headers, &body, secret)
	{
		return json_error(StatusCode::UNAUTHORIZED, reason);
	}

	let raw_value: Value = match serde_json::from_slice(&body) {
		Ok(value) => value,
		Err(err) => {
			return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}"));
		}
	};
	if !raw_value.is_object() {
		return json_error(
			StatusCode::BAD_REQUEST,
			"audit event payload must be a JSON object",
		);
	}

	let payload: AuditEventPayload = match serde_json::from_value(raw_value.clone()) {
		Ok(payload) => payload,
		Err(err) => {
			return json_error(
				StatusCode::UNPROCESSABLE_ENTITY,
				format!("invalid audit event fields: {err}"),
			);
		}
	};

	if let Err(reason) = validate_payload(&payload, &raw_value) {
		return json_error(StatusCode::UNPROCESSABLE_ENTITY, reason);
	}

	match append_audit_event(&state.db, payload, raw_value).await {
		Ok((record, deduplicated)) => {
			tracing::info!(
				event_id = %record.event_id,
				action = %record.action,
				outcome = %record.outcome,
				project = %record.project,
				cloud_env = record.cloud_env.as_deref().unwrap_or("-"),
				deduplicated,
				"recorded audit event"
			);
			(
				StatusCode::ACCEPTED,
				Json(IngestResponse {
					accepted: true,
					deduplicated,
					event_id: record.event_id,
					record_id: record.id,
				}),
			)
				.into_response()
		}
		Err(DbError::Invalid(validation)) => {
			json_error(StatusCode::UNPROCESSABLE_ENTITY, validation.to_string())
		}
		Err(err) => {
			tracing::error!(error = %err, "failed to persist audit event");
			json_error(
				StatusCode::INTERNAL_SERVER_ERROR,
				"failed to persist audit event",
			)
		}
	}
}

async fn list_events_handler(
	State(state): State<AppState>,
	headers: HeaderMap,
	Query(params): Query<EventQueryParams>,
) -> Response {
	if !authorize_bearer(&headers, &state.config.bearer_tokens) {
		return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
	}

	match query_events_filtered(&state.db, &params).await {
		Ok(events) => {
			let count = events.len();
			(StatusCode::OK, Json(EventsListResponse { events, count })).into_response()
		}
		Err(err) => {
			tracing::error!(error = %err, "failed to query audit events");
			json_error(
				StatusCode::INTERNAL_SERVER_ERROR,
				"failed to query audit events",
			)
		}
	}
}

#[derive(Clone, Debug)]
struct AuthenticatedBearer;

#[derive(Clone)]
struct BearerTokenIdentify {
	config: Arc<ReceiverConfig>,
}

impl Identify for BearerTokenIdentify {
	fn identify<'a>(
		&'a self,
		request: &'a leptoskit_axum::axum::http::request::Parts,
	) -> Pin<Box<dyn Future<Output = rpc::Result<Identity>> + Send + 'a>> {
		Box::pin(async move {
			if authorize_bearer(&request.headers, &self.config.bearer_tokens) {
				Ok(Identity::new(DbContext::new().with(AuthenticatedBearer))
					.with_caller("audit-bearer"))
			} else {
				Err(rpc::Error::unauthorized("unauthorized"))
			}
		})
	}
}

async fn require_bearer_middleware(
	State(state): State<AppState>,
	request: Request,
	next: Next,
) -> Response {
	if !authorize_bearer(request.headers(), &state.config.bearer_tokens) {
		return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
	}
	next.run(request).await
}

/// Builds the complete Axum router composed of:
/// - `readiness.routes()` (`/healthz`, `/readyz`)
/// - `leptoskit_rpc::server::Server` (`/api/list_audit_events`, bearer-protected)
/// - `POST /v1/events` (with 128 KiB body limit) and `GET /v1/events` (bearer-protected)
pub fn build_router(state: AppState, readiness: &Readiness) -> Router {
	let identify = BearerTokenIdentify {
		config: Arc::clone(&state.config),
	};
	let rpc = RpcServer::new(state.db.clone()).identify(identify);
	let rpc_routes = rpc
		.router::<AppState>()
		.layer(from_fn_with_state(state.clone(), require_bearer_middleware));
	let ingest_routes = Router::new()
		.route("/v1/events", post(ingest_event_handler))
		.layer(RequestBodyLimitLayer::new(MAX_EVENT_BODY_BYTES));
	let query_routes = Router::new().route("/v1/events", get(list_events_handler));

	Router::new()
		.merge(readiness.routes())
		.merge(rpc_routes)
		.merge(ingest_routes)
		.merge(query_routes)
		.with_state(state)
}

/// Computes `sha256=<lowercase-hex>` for an audit payload (helper for tests & clients).
pub fn sign_payload(secret: &[u8], body: &[u8]) -> String {
	let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts keys of any size");
	mac.update(body);
	let digest = mac.finalize().into_bytes();
	format!("sha256={}", hex::encode(digest))
}

/// Runs a quick sanity check that no duplicate token entries exist (utility for callers).
pub fn deduplicate_tokens(tokens: Vec<String>) -> Vec<String> {
	let mut seen = HashSet::new();
	tokens
		.into_iter()
		.filter(|token| seen.insert(token.clone()))
		.collect()
}

#[cfg(test)]
mod tests {
	use http_body_util::BodyExt as _;
	use leptoskit_axum::axum::body::Body;
	use leptoskit_axum::axum::http::Request;
	use leptoskit_axum::tokio;
	use leptoskit_axum::tower::ServiceExt as _;
	use leptoskit_db::Connection as _;
	use leptoskit_db::Read as _;
	use leptoskit_db::Statement;
	use leptoskit_db::Value as DbValue;
	use serde_json::json;

	use super::*;

	fn test_router(db: Db, hmac_secret: Option<&[u8]>) -> (Router, Readiness) {
		let readiness = Readiness::new();
		let migrations_check = readiness.check("migrations");
		migrations_check.pass();
		let config = ReceiverConfig::new(
			["test-token-1", "test-token-2"],
			hmac_secret.map(<[u8]>::to_vec),
		);
		let router = build_router(AppState::new(db, config), &readiness);
		(router, readiness)
	}

	async fn setup_test_router(hmac_secret: Option<&[u8]>) -> (Router, Db, Readiness) {
		let (db, applied) = startup_database("sqlite::memory:")
			.await
			.expect("startup sqlite");
		assert_eq!(applied, vec!["0001_audit_events".to_owned()]);
		let (router, readiness) = test_router(db.clone(), hmac_secret);
		(router, db, readiness)
	}

	fn sample_event_json(event_id: &str, cloud_env: &str) -> Vec<u8> {
		serde_json::to_vec(&json!({
			"v": 2,
			"id": event_id,
			"ts": "2026-11-28T18:00:00Z",
			"session_id": "sess-001",
			"seq": 1,
			"action": "run",
			"outcome": "started",
			"project": "monosecret",
			"profile": "ci",
			"scope": "deploy",
			"declared_action": "deploy-preview",
			"keys": ["DATABASE_URL", "API_TOKEN"],
			"command": "./scripts/deploy.sh",
			"provider": "onepassword+token://CloudAgents",
			"actor": {
				"user": "agent",
				"agent": "claude-code",
				"is_agent": true
			},
			"environment": {
				"cloud_env": cloud_env,
				"hostname": "sandbox-01",
				"repo": "github.com/ifiokjr/monosecret",
				"branch": "main"
			},
			"version": "0.5.0",
			"prev": null,
			"sha": "deadbeef"
		}))
		.expect("serialize sample event")
	}

	async fn read_body(response: Response) -> Value {
		let bytes = response
			.into_body()
			.collect()
			.await
			.expect("collect body")
			.to_bytes();
		serde_json::from_slice(&bytes).expect("parse json response")
	}

	async fn assert_signed_ingest_replay_and_readback(
		router: &Router,
		db: &Db,
		secret: &[u8],
		event_id: &str,
		cloud_env: &str,
	) {
		let router = Router::clone(router);
		let body = sample_event_json(event_id, cloud_env);
		let signature = sign_payload(secret, &body);

		// First delivery (using rotated second token) is persisted.
		let first = router
			.clone()
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-2")
					.header(SIGNATURE_HEADER, &signature)
					.body(Body::from(body.clone()))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(first.status(), StatusCode::ACCEPTED);
		let first_json: IngestResponse =
			serde_json::from_value(read_body(first).await).expect("ingest response");
		assert!(first_json.accepted);
		assert!(!first_json.deduplicated);
		assert_eq!(first_json.event_id, event_id);

		// Replay of the same event_id returns 202 with deduplicated = true.
		let replay = router
			.clone()
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.header(SIGNATURE_HEADER, &signature)
					.body(Body::from(body))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(replay.status(), StatusCode::ACCEPTED);
		let replay_json: IngestResponse =
			serde_json::from_value(read_body(replay).await).expect("replay response");
		assert!(replay_json.accepted);
		assert!(replay_json.deduplicated);
		assert_eq!(replay_json.record_id, first_json.record_id);
		assert_eq!(AuditEventRecord::query().count(db).await.expect("count"), 1);

		// Query via REST GET /v1/events?cloud_env=<cloud_env>.
		let rest_path = format!("/v1/events?cloud_env={cloud_env}");
		let rest_resp = router
			.clone()
			.oneshot(
				Request::get(rest_path)
					.header("authorization", "Bearer test-token-1")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(rest_resp.status(), StatusCode::OK);
		let rest_list: EventsListResponse =
			serde_json::from_value(read_body(rest_resp).await).expect("list response");
		assert_eq!(rest_list.count, 1);
		let first_row = rest_list.events.first().expect("one row");
		assert_eq!(first_row.event_id, event_id);
		assert_eq!(first_row.cloud_env.as_deref(), Some(cloud_env));
		assert_eq!(first_row.declared_action.as_deref(), Some("deploy-preview"));

		// Filter mismatch returns empty list.
		let empty_rest = router
			.clone()
			.oneshot(
				Request::get("/v1/events?cloud_env=antigravity")
					.header("authorization", "Bearer test-token-1")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(empty_rest.status(), StatusCode::OK);
		let empty_list: EventsListResponse =
			serde_json::from_value(read_body(empty_rest).await).expect("empty list");
		assert_eq!(empty_list.count, 0);

		let rpc_body =
			serde_json::to_vec(&json!({ "cloud_env": cloud_env })).expect("serialize rpc request");

		// Unauthenticated leptoskit_rpc POST /api/list_audit_events is rejected with 401.
		let rpc_unauth = router
			.clone()
			.oneshot(
				Request::post("/api/list_audit_events")
					.header("content-type", "application/json")
					.body(Body::from(rpc_body.clone()))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(rpc_unauth.status(), StatusCode::UNAUTHORIZED);

		// Authenticated leptoskit_rpc POST /api/list_audit_events succeeds with 200.
		let rpc_resp = router
			.oneshot(
				Request::post("/api/list_audit_events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.body(Body::from(rpc_body))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(rpc_resp.status(), StatusCode::OK);
		let rpc_rows: Vec<PublicAuditEventRecord> =
			serde_json::from_value(read_body(rpc_resp).await).expect("rpc response");
		assert_eq!(rpc_rows.len(), 1);
		assert_eq!(rpc_rows.first().expect("rpc row").event_id, event_id);
	}

	#[tokio::test]
	async fn selects_dialect_migrations_and_preserves_sqlite_checksum() {
		let db = Db::connect("sqlite::memory:")
			.await
			.expect("connect sqlite");
		assert_eq!(db.dialect(), Dialect::Sqlite);
		assert!(std::ptr::eq(migrations_for(&db), MIGRATIONS));
		assert_eq!(MIGRATIONS.len(), 1);
		assert_eq!(POSTGRES_MIGRATIONS.len(), 1);
		let [sqlite_migration] = MIGRATIONS else {
			panic!("expected one embedded SQLite migration");
		};
		let [postgres_migration] = POSTGRES_MIGRATIONS else {
			panic!("expected one embedded PostgreSQL migration");
		};
		assert_eq!(sqlite_migration.name, "0001_audit_events");
		assert_eq!(postgres_migration.name, "0001_audit_events");
		assert_eq!(
			sqlite_migration.checksum,
			"305a6e3e95f656839eaf7e57a4d91f60e1ded34af9c18d5c3ecae88bd2b65d11"
		);
		assert_ne!(sqlite_migration.checksum, postgres_migration.checksum);
		assert!(sqlite_migration.sql.contains("STRICT"));
		assert!(postgres_migration.sql.contains("jsonb"));
		assert!(postgres_migration.sql.contains("timestamptz"));
		assert!(!postgres_migration.sql.contains("STRICT"));
		assert!(!postgres_migration.sql.contains("IF NOT EXISTS"));
		assert!(!postgres_migration.sql.contains("DROP "));
	}

	#[tokio::test]
	async fn rejects_postgres_migration_on_sqlite_and_selects_sqlite_afterward() {
		let db = Db::connect("sqlite::memory:")
			.await
			.expect("connect sqlite");
		let error = db
			.migrate(POSTGRES_MIGRATIONS)
			.await
			.expect_err("PostgreSQL migration must fail on SQLite");
		match error {
			MigrationError::Failed { name, .. } => assert_eq!(name, "0001_audit_events"),
			other => panic!("unexpected migration error: {other:?}"),
		}
		assert_eq!(
			db.applied_migrations().await.expect("migration history"),
			Vec::<String>::new()
		);

		assert_eq!(
			migrate_database(&db)
				.await
				.expect("apply SQLite migrations"),
			vec!["0001_audit_events".to_owned()]
		);
	}

	#[tokio::test]
	async fn fails_closed_on_invalid_existing_schema_without_dropping_data() {
		let db = Db::connect("sqlite::memory:")
			.await
			.expect("connect sqlite");
		db.execute(Statement {
			sql: "CREATE TABLE \"monosecret_audit_events\" (\"sentinel\" TEXT NOT NULL)".to_owned(),
			args: Vec::new(),
		})
		.await
		.expect("create conflicting table");
		db.execute(Statement {
			sql: "INSERT INTO \"monosecret_audit_events\" (\"sentinel\") VALUES ('keep-me')"
				.to_owned(),
			args: Vec::new(),
		})
		.await
		.expect("insert sentinel row");

		let error = migrate_database(&db)
			.await
			.expect_err("existing incompatible schema must fail closed");
		match error {
			MigrationError::Failed { name, .. } => assert_eq!(name, "0001_audit_events"),
			other => panic!("unexpected migration error: {other:?}"),
		}
		let rows = db
			.fetch(Statement {
				sql: "SELECT \"sentinel\" FROM \"monosecret_audit_events\"".to_owned(),
				args: Vec::new(),
			})
			.await
			.expect("read sentinel row");
		assert_eq!(rows, vec![vec![DbValue::Text("keep-me".to_owned())]]);
		assert_eq!(
			db.applied_migrations().await.expect("migration history"),
			Vec::<String>::new()
		);
	}

	#[cfg(feature = "postgres")]
	const POSTGRES_TEST_DATABASE_URL_ENV: &str = "MONOSECRET_AUDIT_TEST_DATABASE_URL";

	fn parse_local_postgres_test_database_url(raw: &str) -> Result<String, &'static str> {
		if raw.is_empty() {
			return Err("test database URL must not be empty");
		}
		if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
			return Err("test database URL must not contain whitespace or control characters");
		}
		let rest = raw
			.strip_prefix("postgres://")
			.or_else(|| raw.strip_prefix("postgresql://"))
			.ok_or("test database URL must use postgres:// or postgresql://")?;
		if rest.contains('?') || rest.contains('#') {
			return Err("test database URL must not contain query parameters or fragments");
		}
		let (before_path, database) = rest
			.split_once('/')
			.ok_or("test database URL must include a database name")?;
		if database.is_empty()
			|| !database
				.chars()
				.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
		{
			return Err("test database name must be a single ASCII identifier");
		}
		if before_path.contains(',') {
			return Err("test database URL must target a single host");
		}
		let authority = match before_path.rsplit_once('@') {
			Some((userinfo, authority)) => {
				if userinfo.is_empty() || userinfo.contains('@') {
					return Err("test database URL has invalid credentials");
				}
				authority
			}
			None => before_path,
		};
		let port = if let Some(bracketed) = authority.strip_prefix('[') {
			let (host, remainder) = bracketed
				.split_once(']')
				.ok_or("test database URL has an invalid bracketed host")?;
			if host != "::1" {
				return Err("test database URL host must be 127.0.0.1, localhost, or [::1]");
			}
			remainder
				.strip_prefix(':')
				.ok_or("test database URL must include host and port")?
		} else {
			let (host, port) = authority
				.rsplit_once(':')
				.ok_or("test database URL must include host and port")?;
			if !matches!(host, "127.0.0.1" | "localhost") {
				return Err("test database URL host must be 127.0.0.1, localhost, or [::1]");
			}
			port
		};
		if port.is_empty()
			|| port.starts_with('0')
			|| !port.bytes().all(|byte| byte.is_ascii_digit())
		{
			return Err("test database URL port must be an integer from 1 to 65535");
		}
		if port.parse::<u16>().is_err() {
			return Err("test database URL port must be an integer from 1 to 65535");
		}
		Ok(raw.to_owned())
	}

	#[cfg(feature = "postgres")]
	fn opt_in_local_postgres_test_database_url() -> Result<Option<String>, &'static str> {
		match std::env::var(POSTGRES_TEST_DATABASE_URL_ENV) {
			Ok(raw) if raw.is_empty() => Ok(None),
			Ok(raw) => parse_local_postgres_test_database_url(&raw).map(Some),
			Err(std::env::VarError::NotPresent) => Ok(None),
			Err(std::env::VarError::NotUnicode(_)) => Err("test database URL must be valid UTF-8"),
		}
	}

	#[test]
	fn postgres_test_database_url_accepts_only_strict_local_fixture_forms() {
		const ACCEPTED: &[&str] = &[
			"postgres://postgres@127.0.0.1:5432/audit_test",
			"postgresql://postgres@127.0.0.1:5432/audit_test",
			"postgres://postgres@localhost:5432/audit_test",
			"postgres://postgres@[::1]:5432/audit_test",
			"postgres://user:password@127.0.0.1:6432/audit-test_1",
			"postgres://127.0.0.1:5432/audit_test",
		];
		const REJECTED: &[&str] = &[
			"",
			"not-a-url",
			"http://postgres@127.0.0.1:5432/audit_test",
			"POSTGRES://postgres@127.0.0.1:5432/audit_test",
			"postgres://postgres@127.0.0.1/audit_test",
			"postgres://postgres@localhost/audit_test",
			"postgres://postgres@[::1]/audit_test",
			"postgres://postgres@127.0.0.1:0/audit_test",
			"postgres://postgres@127.0.0.1:65536/audit_test",
			"postgres://postgres@127.0.0.1:05432/audit_test",
			"postgres://postgres@127.0.0.1:5432x/audit_test",
			"postgres://postgres@127.0.0.1:5432/",
			"postgres://postgres@127.0.0.1:5432/audit_test/extra",
			"postgres://postgres@10.0.0.1:5432/audit_test",
			"postgres://postgres@127.0.0.2:5432/audit_test",
			"postgres://postgres@db.example.com:5432/audit_test",
			"postgres://postgres@127.0.0.1,127.0.0.1:5432/audit_test",
			"postgres://postgres@localhost,127.0.0.1:5432/audit_test",
			"postgres://postgres@127.0.0.1:5432,127.0.0.1:5432/audit_test",
			"postgres://postgres@[::1,127.0.0.1]:5432/audit_test",
			"postgres://postgres@[127.0.0.1]:5432/audit_test",
			"postgres://postgres@::1:5432/audit_test",
			"postgres://postgres@[::1]:5432/audit_test?host=127.0.0.1",
			"postgres://postgres@127.0.0.1:5432/audit_test?host=evil.example",
			"postgres://postgres@127.0.0.1:5432/audit_test?hostaddr=10.0.0.1",
			"postgres://postgres@127.0.0.1:5432/audit_test?port=6543",
			"postgres://postgres@127.0.0.1:5432/audit_test?sslmode=disable",
			"postgres://postgres@127.0.0.1:5432/audit_test?options=-csearch_path=evil",
			"postgres://postgres@127.0.0.1:5432/audit_test#fragment",
			"postgres://user@name@127.0.0.1:5432/audit_test",
			"postgres://@127.0.0.1:5432/audit_test",
			"postgres://postgres@127.0.0.1:5432/audit%2Ftest",
			"postgres://postgres@127.0.0.1:5432/audit test",
			" postgres://postgres@127.0.0.1:5432/audit_test",
			"postgres://postgres@127.0.0.1:5432/audit_test ",
			"postgres://postgres@127.0.0.1:5432/audit_test\n",
		];
		for url in ACCEPTED {
			assert_eq!(
				parse_local_postgres_test_database_url(url),
				Ok((*url).to_owned())
			);
		}
		for url in REJECTED {
			let error = parse_local_postgres_test_database_url(url)
				.expect_err("test database URL must be rejected");
			assert_ne!(error, "");
		}

		let leaked = parse_local_postgres_test_database_url(
			"postgres://user:do-not-log-this@10.0.0.1:5432/audit_test?host=evil.example",
		)
		.expect_err("non-local URL with credentials must be rejected");
		assert!(!leaked.contains("do-not-log-this"));
		assert!(!leaked.contains("10.0.0.1"));
		assert!(!leaked.contains("evil.example"));
		assert!(!leaked.contains("postgres://"));
	}

	#[cfg(feature = "postgres")]
	#[tokio::test]
	async fn postgres_startup_replay_and_readback_against_opt_in_local_database() {
		let database_url = match opt_in_local_postgres_test_database_url() {
			Ok(Some(url)) => url,
			Ok(None) => {
				eprintln!(
					"skipping real PostgreSQL regression: set {POSTGRES_TEST_DATABASE_URL_ENV} to \
					 an empty disposable local database URL"
				);
				return;
			}
			Err(reason) => panic!("invalid {POSTGRES_TEST_DATABASE_URL_ENV}: {reason}"),
		};

		let inspector = Db::connect(&database_url)
			.await
			.expect("connect opt-in PostgreSQL test database");
		assert_eq!(inspector.dialect(), Dialect::Postgres);
		let existing = inspector
			.fetch(Statement {
				sql: "SELECT to_regclass('monosecret_audit_events') IS NOT NULL OR \
				 to_regclass('_leptoskit_migrations') IS NOT NULL"
					.to_owned(),
				args: Vec::new(),
			})
			.await
			.expect("inspect opt-in PostgreSQL test database");
		assert_eq!(
			existing,
			vec![vec![DbValue::Bool(false)]],
			"refusing to touch pre-existing audit schema or migration history; supply an empty \
			 disposable database"
		);
		drop(inspector);

		let (db, applied) = startup_database(&database_url)
			.await
			.expect("PostgreSQL startup migrations");
		assert_eq!(applied, vec!["0001_audit_events".to_owned()]);
		assert_eq!(db.dialect(), Dialect::Postgres);
		assert!(
			migrations_for(&db)
				.iter()
				.zip(POSTGRES_MIGRATIONS)
				.all(|(selected, expected)| selected == expected)
		);
		assert_eq!(
			migrate_database(&db)
				.await
				.expect("rerun startup migrations"),
			Vec::<String>::new()
		);
		assert_eq!(
			db.applied_migrations().await.expect("migration history"),
			vec!["0001_audit_events".to_owned()]
		);

		let secret = b"pg-regression-secret";
		let (router, _readiness) = test_router(db.clone(), Some(secret));
		assert_signed_ingest_replay_and_readback(
			&router,
			&db,
			secret,
			"evt-pg-valid-001",
			"postgres-ci",
		)
		.await;
	}

	#[tokio::test]
	async fn rejects_missing_or_invalid_bearer_token() {
		let (router, _db, _readiness) = setup_test_router(None).await;
		let body = sample_event_json("evt-unauth-1", "claude-cloud");

		let missing = router
			.clone()
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.body(Body::from(body.clone()))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

		let bad = router
			.clone()
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer wrong-token")
					.body(Body::from(body))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

		let list_unauth = router
			.clone()
			.oneshot(
				Request::get("/v1/events")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(list_unauth.status(), StatusCode::UNAUTHORIZED);

		let rpc_unauth = router
			.clone()
			.oneshot(
				Request::post("/api/list_audit_events")
					.header("content-type", "application/json")
					.body(Body::from(r#"{"cloud_env":"claude-cloud"}"#))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(rpc_unauth.status(), StatusCode::UNAUTHORIZED);

		let rpc_bad_token = router
			.oneshot(
				Request::post("/api/list_audit_events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer wrong-token")
					.body(Body::from(r#"{"cloud_env":"claude-cloud"}"#))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(rpc_bad_token.status(), StatusCode::UNAUTHORIZED);
	}

	#[tokio::test]
	async fn rejects_missing_or_bad_hmac_signature() {
		let secret = b"super-hmac-key";
		let (router, _db, _readiness) = setup_test_router(Some(secret)).await;
		let body = sample_event_json("evt-hmac-1", "claude-cloud");

		let missing_sig = router
			.clone()
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.body(Body::from(body.clone()))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(missing_sig.status(), StatusCode::UNAUTHORIZED);

		let bad_sig = router
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.header(
						SIGNATURE_HEADER,
						"sha256=0000000000000000000000000000000000000000000000000000000000000000",
					)
					.body(Body::from(body))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);
	}

	#[tokio::test]
	async fn rejects_payload_containing_secret_value_fields() {
		let (router, _db, _readiness) = setup_test_router(None).await;
		let body = serde_json::to_vec(&json!({
			"v": 2,
			"id": "evt-secret-leak",
			"ts": "2026-11-28T18:00:00Z",
			"action": "get",
			"outcome": "found",
			"value": "sk_live_should_never_be_logged"
		}))
		.expect("json");

		let resp = router
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.body(Body::from(body))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
	}

	#[tokio::test]
	async fn accepts_signed_event_deduplicates_replay_and_queries_via_rest_and_rpc() {
		let secret = b"signing-secret-xyz";
		let (router, db, _readiness) = setup_test_router(Some(secret)).await;
		assert_signed_ingest_replay_and_readback(
			&router,
			&db,
			secret,
			"evt-valid-001",
			"claude-cloud",
		)
		.await;
	}

	#[tokio::test]
	async fn serves_healthz_and_readyz_via_leptoskit_readiness() {
		let (router, _db, readiness) = setup_test_router(None).await;

		let healthz = router
			.clone()
			.oneshot(
				Request::get("/healthz")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(healthz.status(), StatusCode::OK);

		let readyz_ok = router
			.clone()
			.oneshot(
				Request::get("/readyz")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(readyz_ok.status(), StatusCode::OK);
		let ready_json = read_body(readyz_ok).await;
		assert_eq!(ready_json.get("ready"), Some(&Value::Bool(true)));

		// Simulate graceful shutdown transition: readiness fails with 503.
		readiness.shut_down();
		let readyz_down = router
			.oneshot(
				Request::get("/readyz")
					.body(Body::empty())
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(readyz_down.status(), StatusCode::SERVICE_UNAVAILABLE);
		let down_json = read_body(readyz_down).await;
		assert_eq!(down_json.get("ready"), Some(&Value::Bool(false)));
	}

	#[tokio::test]
	async fn rejects_oversized_payload_over_128_kib() {
		let (router, _db, _readiness) = setup_test_router(None).await;
		let oversized = vec![b'a'; MAX_EVENT_BODY_BYTES + 1];

		let resp = router
			.oneshot(
				Request::post("/v1/events")
					.header("content-type", "application/json")
					.header("authorization", "Bearer test-token-1")
					.body(Body::from(oversized))
					.expect("request"),
			)
			.await
			.expect("response");
		assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
	}
}
