//! Append-only audit logging for secret access.
//!
//! Every secret operation that reaches a provider is recorded as one JSON object
//! per line (JSON Lines). A policy-denied attempt (the `require_reason` gate) is
//! recorded too, so a blocked access still leaves a trace. Auditing is **on by
//! default**; it is configured via the `[audit]` table in the user-global config
//! (see [`crate::config::AuditConfig`]) and written to a single file capped at a
//! fixed size (1 MiB by default). At the cap the file is truncated in place and
//! restarted with whole-line granularity, so the log is a size-bounded record,
//! not a complete history, and never contains a partially written line.
//!
//! Two invariants hold throughout:
//!
//! - **Secret values are never logged.** Only metadata (key name, provider,
//!   outcome, reason, actor) is recorded. Credentials embedded in provider URIs
//!   are redacted via [`redact_uri`].
//! - **Auditing never blocks secret access.** Every failure path (bad path,
//!   write error, serialization error) emits a single `warning:` to stderr and
//!   returns, so a logging problem can never break `get`/`set`/`run`.
//!
//! The log assumes a single writer at a time. Several monosecret processes
//! writing the same log file concurrently may, around the size-cap rotation,
//! interleave or lose entries, because rotation is not synchronized across
//! processes — and each process continues the digest chain from the last entry
//! it saw, so simultaneous writers fork the chain into branches that
//! [`verify_chain`] reports as broken. Operators who need strong guarantees
//! should give each concurrent context its own `[audit] path`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
#[cfg(feature = "http-client")]
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use colored::Colorize;
use data_encoding::HEXLOWER;
use serde::Serialize;
use sha2::Digest as _;
use sha2::Sha256;

use crate::CallerContext;
use crate::MonosecretError;
use crate::Result;
use crate::cloud::CloudAuditContext;
use crate::cloud::effective_cloud_env;
use crate::cloud::validate_remote_endpoint_url;
use crate::config::AuditConfig;
use crate::config::RemoteAuditConfig;
use crate::secrets::detect_agent_id;
use crate::secrets::running_as_agent;

/// Schema version embedded in every event; bump on incompatible field changes.
const SCHEMA_VERSION: u32 = 2;

/// The kind of secret operation being audited.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditAction {
	/// Read a single secret (`monosecret get`).
	Get,
	/// Write a single secret (`monosecret set`).
	Set,
	/// Delete a stored secret value (`monosecret delete`, Monosecret 0.18+).
	Delete,
	/// Validate availability of all secrets (`monosecret check`).
	Check,
	/// Inject all secrets into a subprocess (`monosecret run`).
	Run,
	/// Copy secrets from one provider to another (`monosecret import`).
	Import,
	/// Resolve all secrets and emit them for another tool (`monosecret export`)
	Export,
	/// Delete one or more cached secret values (`monosecret cache clear`, and
	/// the automatic invalidation of an entry a write superseded).
	CacheClear,
	/// Populate or refresh a cached provider route's local entry. Distinct from
	/// `set`: the authoritative store is not written, so a read that refreshes
	/// its cache cannot be mistaken for a secret write.
	CacheRefresh,
}

/// The result of an audited operation.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditOutcome {
	/// The secret was found and returned.
	Found,
	/// The secret was not found in any provider and had no default.
	Missing,
	/// The secret was not found but a configured default was used.
	Default,
	/// The secret was written successfully.
	Written,
	/// A stored secret or cached value was deleted successfully.
	Deleted,
	/// The audited subprocess (`run`) was successfully started with the secrets
	/// injected. Distinct from `found`, which is about a secret lookup.
	Started,
	/// The operation failed; see `error_kind`.
	Error,
}

/// Who performed the operation. Captured once per process.
#[derive(Debug, Clone, Serialize)]
struct Actor {
	/// Local OS username, best-effort from `USER`/`USERNAME`.
	#[serde(skip_serializing_if = "Option::is_none")]
	user: Option<String>,
	/// Detected coding-agent id (e.g. `claude-code`), if any.
	#[serde(skip_serializing_if = "Option::is_none")]
	agent: Option<&'static str>,
	/// Detected or configured cloud coding environment (e.g. `antigravity`,
	/// `claude-cloud`, `cursor-cloud`, `codex-cloud`), if any.
	#[serde(skip_serializing_if = "Option::is_none")]
	cloud_env: Option<String>,
	/// Whether monosecret considers this an agent session.
	is_agent: bool,
}

impl Actor {
	fn current(cloud_env: Option<String>) -> Self {
		// Detect the specific coding agent once; reuse the result for `is_agent`
		// instead of re-scanning the environment. A recognized agent or active
		// cloud environment always implies an agent session, so only fall back
		// to the broader `running_as_agent()` probe when neither is active.
		let agent = detect_agent_id();
		let is_recognized_agent = agent.is_some();
		let in_cloud_env = cloud_env.is_some();
		Actor {
			user: std::env::var("USER")
				.or_else(|_| std::env::var("USERNAME"))
				.ok(),
			agent,
			cloud_env,
			is_agent: in_cloud_env || is_recognized_agent || running_as_agent(),
		}
	}
}

/// The variable, per-call context for one audit event, supplied by the call site.
pub(crate) struct AuditContext<'a> {
	pub project: &'a str,
	pub profile: &'a str,
	/// The active named scope for scope-aware bulk actions.
	pub scope: Option<&'a str>,
	/// The declared `[actions.<name>]` invoked by `monosecret run --action`, if any.
	pub declared_action: Option<&'a str>,
	/// The single secret involved (`get`/`set`/`delete`).
	pub key: Option<&'a str>,
	/// The set of secrets involved in a bulk action
	/// (`check`/`run`/`import`/`export`).
	pub keys: &'a [String],
	/// For `run`, the program that was executed (argv[0] only — never arguments,
	/// which may contain secrets).
	pub command: Option<&'a str>,
	/// The provider URI that served (or was consulted for) the access. Redacted
	/// before it is written.
	pub provider_uri: Option<String>,
	/// Canonical rendering of the secret's native `ref` coordinates, when the
	/// access resolved one (e.g. `item=db field=password`). Keeps per-address
	/// granularity now that `provider` names only the store.
	pub reference: Option<String>,
	pub outcome: AuditOutcome,
	pub error_kind: Option<&'a str>,
	pub interaction: Option<&'a monosecret_rpc::InteractionReference>,
	pub reason: Option<&'a str>,
	pub caller: Option<&'a CallerContext>,
	/// Structured caller context supplied by resolver-mode clients (0.4.0+).
	/// It is audit attribution only, never identity or authorization input.
	pub purpose: Option<AuditPurpose<'a>>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct AuditPurpose<'a> {
	pub consumer: &'a str,
	pub operation: &'a str,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub host: Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub path: Option<&'a str>,
}

/// One serialized audit record (one JSON Lines entry).
#[derive(Serialize)]
struct AuditEvent<'a> {
	/// Schema version.
	v: u32,
	/// Unique event id.
	id: String,
	/// RFC 3339 UTC timestamp.
	ts: String,
	/// Identifier shared by all events from one process invocation.
	session_id: &'a str,
	/// Monotonic sequence within the session.
	seq: u64,
	action: AuditAction,
	project: &'a str,
	profile: &'a str,
	/// Active named scope for `check`, `run`, and `export` (Monosecret 0.17+).
	#[serde(skip_serializing_if = "Option::is_none")]
	scope: Option<&'a str>,
	/// Declared `[actions.<name>]` name when invoked via `monosecret run --action`.
	#[serde(skip_serializing_if = "Option::is_none")]
	declared_action: Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	key: Option<&'a str>,
	/// The set of secrets for a bulk action; omitted for single-key actions.
	#[serde(skip_serializing_if = "<[String]>::is_empty")]
	keys: &'a [String],
	/// For `run`, the executed program (argv[0]); omitted otherwise.
	#[serde(skip_serializing_if = "Option::is_none")]
	command: Option<&'a str>,
	/// Redacted provider URI.
	#[serde(skip_serializing_if = "Option::is_none")]
	provider: Option<String>,
	/// Canonical rendering of the native `ref` coordinates, if any.
	#[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
	reference: Option<&'a str>,
	outcome: AuditOutcome,
	#[serde(skip_serializing_if = "Option::is_none")]
	error_kind: Option<&'a str>,
	/// Opaque provider interaction correlation, never authorization material
	/// (Monosecret 0.4.0+).
	#[serde(skip_serializing_if = "Option::is_none")]
	interaction: Option<&'a monosecret_rpc::InteractionReference>,
	#[serde(skip_serializing_if = "Option::is_none")]
	reason: Option<&'a str>,
	/// Caller-asserted software integration metadata (Monosecret 0.20+).
	#[serde(skip_serializing_if = "Option::is_none")]
	caller: Option<&'a CallerContext>,
	/// Resolver caller context (Monosecret 0.4.0+).
	#[serde(skip_serializing_if = "Option::is_none")]
	purpose: Option<AuditPurpose<'a>>,
	actor: &'a Actor,
	/// Non-secret cloud execution context (`cloud_env`, `hostname`, `repo`, `branch`).
	#[serde(skip_serializing_if = "Option::is_none")]
	environment: Option<&'a CloudAuditContext>,
	/// monosecret version that produced the event.
	version: &'static str,
	/// Digest of the previous chained entry, or null for the first entry of a
	/// chain: the log's first entry, or the first after the size cap restarts
	/// the file. Part of the tamper-evidence chain; see [`verify_chain`].
	prev: Option<&'a str>,
}

/// A destination for audit events.
///
/// Implementations must be fail-open: a write error is handled internally (e.g.
/// reported to stderr) and never propagated, so audit logging can never block
/// secret access.
pub(crate) trait AuditSink: Send + Sync {
	fn write_line(&self, line: &str) -> AuditWrite;
}

/// The sink's result maintains chain continuity without failing secret access.
pub(crate) enum AuditWrite {
	Written,
	Restarted(String),
	Failed { restarted: bool },
}

/// No-op local sink used when only a remote audit webhook is active (for
/// example, on an ephemeral cloud sandbox with a read-only home directory).
struct NullSink;

impl AuditSink for NullSink {
	fn write_line(&self, _line: &str) -> AuditWrite {
		AuditWrite::Written
	}
}

/// Computes the `X-Monosecret-Signature-256` HMAC-SHA256 header value
/// (`sha256=<lowercase-hex>`) over the exact JSON audit payload bytes.
#[cfg(any(test, feature = "http-client"))]
pub(crate) fn sign_audit_payload(secret: &[u8], payload: &[u8]) -> String {
	let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret);
	let tag = aws_lc_rs::hmac::sign(&key, payload);
	format!("sha256={}", HEXLOWER.encode(tag.as_ref()))
}

/// Remote HTTP webhook sink that forwards value-free JSON audit events off
/// ephemeral cloud VMs.
struct RemoteAuditSink {
	config: RemoteAuditConfig,
	url_validation_error: Option<String>,
	#[cfg(feature = "http-client")]
	client: OnceLock<std::result::Result<reqwest::Client, String>>,
}

impl RemoteAuditSink {
	fn new(config: RemoteAuditConfig) -> Self {
		let url_validation_error = validate_remote_endpoint_url(&config.url, "[audit.remote].url")
			.err()
			.map(|e| e.to_string());
		if let Some(err) = &url_validation_error {
			eprintln!("{} {err}", "warning:".yellow());
		}
		Self {
			config,
			url_validation_error,
			#[cfg(feature = "http-client")]
			client: OnceLock::new(),
		}
	}

	const fn is_fail_closed(&self) -> bool {
		self.config.fail_closed
	}

	#[cfg(feature = "http-client")]
	fn bearer_token(&self) -> Option<String> {
		let env_name = self.config.token_env.as_deref()?;
		std::env::var(env_name)
			.ok()
			.filter(|v| !v.trim().is_empty())
	}

	#[cfg(feature = "http-client")]
	fn hmac_secret(&self) -> Option<Vec<u8>> {
		let env_name = self.config.hmac_secret_env.as_deref()?;
		std::env::var(env_name)
			.ok()
			.filter(|v| !v.is_empty())
			.map(String::into_bytes)
	}

	#[cfg(feature = "http-client")]
	fn http_client(&self) -> std::result::Result<&reqwest::Client, String> {
		let timeout = std::time::Duration::from_millis(self.config.timeout_ms.max(100));
		self.client
			.get_or_init(|| {
				reqwest::Client::builder()
					.connect_timeout(timeout)
					.timeout(timeout)
					.redirect(reqwest::redirect::Policy::none())
					.build()
					.map_err(|e| format!("failed to build remote audit HTTP client: {e}"))
			})
			.as_ref()
			.map_err(Clone::clone)
	}

	#[cfg(feature = "http-client")]
	fn send(&self, line: &str) -> std::result::Result<(), String> {
		if let Some(err) = &self.url_validation_error {
			return Err(err.clone());
		}

		let client = self.http_client()?;
		let mut req = client
			.post(&self.config.url)
			.header("Content-Type", "application/json")
			.header(
				"User-Agent",
				concat!("monosecret/", env!("CARGO_PKG_VERSION")),
			)
			.body(line.to_string());

		if let Some(token) = self.bearer_token() {
			req = req.header("Authorization", format!("Bearer {token}"));
		}
		if let Some(secret) = self.hmac_secret() {
			let sig = sign_audit_payload(&secret, line.as_bytes());
			req = req.header("X-Monosecret-Signature-256", sig);
		}

		let fut = async move {
			let resp = req
				.send()
				.await
				.map_err(|e| format!("request failed: {}", e.without_url()))?;
			if !resp.status().is_success() {
				return Err(format!(
					"remote audit endpoint returned HTTP {}",
					resp.status()
				));
			}
			Ok(())
		};

		crate::provider::block_on(fut)
	}

	#[cfg(not(feature = "http-client"))]
	fn send(&self, _line: &str) -> std::result::Result<(), String> {
		if let Some(err) = &self.url_validation_error {
			return Err(err.clone());
		}
		Err(
			"remote audit webhook delivery requires building monosecret with the `http-client` feature"
				.to_string(),
		)
	}
}

/// A JSON Lines sink: a single append-only file capped at a fixed size. When the
/// next line would exceed the cap the file is truncated in place and restarted,
/// so the log is bounded to one file with no rotation history — and, because the
/// cap is enforced with whole-line granularity, it never contains a partially
/// written entry.
struct JsonlSink {
	file: Mutex<std::fs::File>,
	path: PathBuf,
	/// Hard cap on the file size in bytes; a write that would cross it truncates
	/// and restarts the file first.
	max_size_bytes: u64,
}

/// Default log size cap (1 MiB) used when the configured `max_size_bytes` is
/// invalid (zero), which would otherwise truncate the file on every write.
const DEFAULT_MAX_SIZE_BYTES: u64 = 1_048_576;

impl JsonlSink {
	fn new(path: PathBuf, max_size_bytes: u64) -> std::io::Result<Self> {
		// Require a parent directory; a bare root like "/" has none and cannot
		// hold a log. Fail open rather than panic.
		let Some(parent) = path.parent() else {
			return Err(std::io::Error::new(
				std::io::ErrorKind::InvalidInput,
				"audit log path has no parent directory",
			));
		};
		// Keep the audit directory owner-only, matching the 0o600 log file.
		#[cfg(unix)]
		{
			use std::os::unix::fs::DirBuilderExt;
			std::fs::DirBuilder::new()
				.recursive(true)
				.mode(0o700)
				.create(parent)?;
		}
		#[cfg(not(unix))]
		std::fs::create_dir_all(parent)?;

		// A zero cap would truncate the file on every write; fall back to the
		// default and warn rather than render the log useless.
		let max_size_bytes = if max_size_bytes == 0 {
			eprintln!(
				"{} [audit] max_size_bytes = 0 is invalid; using the default of {} bytes",
				"warning:".yellow(),
				DEFAULT_MAX_SIZE_BYTES
			);
			DEFAULT_MAX_SIZE_BYTES
		} else {
			max_size_bytes
		};

		let mut open_options = OpenOptions::new();
		open_options.create(true).append(true);
		#[cfg(unix)]
		{
			use std::os::unix::fs::OpenOptionsExt;
			// Audit logs may reference secret names; keep them owner-only.
			open_options.mode(0o600);
		}
		// Open eagerly so an unwritable location (read-only fs, no permission on an
		// existing dir) surfaces here — the caller then warns and disables auditing
		// instead of silently dropping events.
		let file = open_options.open(&path)?;

		Ok(Self {
			file: Mutex::new(file),
			path,
			max_size_bytes,
		})
	}

	/// Resets the log file to empty at the size cap. The append handle's next
	/// write then lands at the new end-of-file (offset 0).
	#[cfg(not(windows))]
	fn truncate(file: &std::fs::File) -> std::io::Result<()> {
		file.set_len(0)
	}

	/// On Windows an append-only handle lacks `FILE_WRITE_DATA`, so `set_len`
	/// fails with "access is denied". Truncate through a separate write handle
	/// instead; the caller still holds the mutex, so no other writer races us.
	#[cfg(windows)]
	fn truncate(&self, _file: &std::fs::File) -> std::io::Result<()> {
		OpenOptions::new()
			.write(true)
			.truncate(true)
			.open(&self.path)
			.map(|_| ())
	}
}

impl AuditSink for JsonlSink {
	fn write_line(&self, line: &str) -> AuditWrite {
		// A poisoned lock just means a previous writer panicked; the file handle is
		// still usable for appending, so recover the guard rather than give up.
		let mut guard = self
			.file
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner);

		// Enforce the size cap with whole-line granularity: if appending this line
		// would cross the cap, truncate and restart the file first so a line is
		// never split across the boundary. A single line larger than the cap is
		// still written intact (the cap bounds retained history, not one event).
		let projected = line.len() as u64 + 1; // + trailing newline
		let mut restarted = false;

		match guard.metadata().map(|m| m.len()) {
			Ok(size) if size > 0 && size + projected > self.max_size_bytes => {
				// With O_APPEND the next write lands at the new end-of-file (0).
				#[cfg(not(windows))]
				let truncated = Self::truncate(&guard);
				#[cfg(windows)]
				let truncated = self.truncate(&guard);
				match truncated {
					Ok(()) => restarted = true,
					Err(e) => warn_audit_failure(&self.path, &e),
				}
			}

			Ok(_) => {}
			Err(e) => warn_audit_failure(&self.path, &e),
		}

		// A truncated file no longer contains the old predecessor. Rewrite its
		// first chained event as a fresh genesis before writing it.
		let reset = restarted.then(|| restart_chained_line(line)).flatten();
		let emitted = reset.as_ref().map_or(line, |(encoded, _)| encoded.as_str());
		if let Err(e) = writeln!(guard, "{emitted}") {
			warn_audit_failure(&self.path, &e);
			return AuditWrite::Failed { restarted };
		}
		reset.map_or(AuditWrite::Written, |(_, digest)| {
			AuditWrite::Restarted(digest)
		})
	}
}

/// Records secret access to a sink, stamping each event with shared session
/// context (id, monotonic sequence, actor).
pub(crate) struct AuditLogger {
	sink: Box<dyn AuditSink>,
	remote: Option<RemoteAuditSink>,
	session_id: String,
	seq: AtomicU64,
	actor: Actor,
	cloud_context: Option<CloudAuditContext>,
	/// Digest of the last entry this logger (or the log it opened) chained;
	/// `None` until the first chained entry of a chain is written.
	last_hash: Mutex<Option<String>>,
}

impl AuditLogger {
	/// Builds a logger from the effective audit configuration, or `None` when
	/// auditing is disabled or no log location can be established.
	#[cfg(test)]
	pub(crate) fn from_config(config: &AuditConfig) -> Option<Self> {
		Self::from_config_with_cloud(config, None, true)
	}

	/// Builds a logger with optional configured cloud environment attribution
	/// and optional remote HTTP webhook persistence.
	///
	/// When `MONOSECRET_AUDIT_URL` or `[audit.remote]` is configured, remote
	/// auditing remains active even if local `[audit] enabled = false` or the
	/// local filesystem is read-only.
	///
	/// `announce` controls the first-run note on stderr. Credential helpers keep
	/// auditing enabled and suppress that note so protocol stdout stays clean.
	pub(crate) fn from_config_with_cloud(
		config: &AuditConfig,
		configured_cloud_env: Option<&str>,
		announce: bool,
	) -> Option<Self> {
		let remote = config.effective_remote().map(RemoteAuditSink::new);

		if !config.enabled && remote.is_none() {
			return None;
		}

		let (sink, last_hash): (Box<dyn AuditSink>, Option<String>) = if !config.enabled {
			(Box::new(NullSink), None)
		} else if let Some(path) = config.resolved_path() {
			// First-run disclosure: if the log file does not exist yet, announce where
			// it lives and how to disable it. Auditing is on by default, so users must
			// be told a file is being written.
			let first_run = !path.exists();

			match JsonlSink::new(path.clone(), config.max_size_bytes) {
				Ok(sink) => {
					if first_run && announce {
						eprintln!(
							"{} monosecret is now recording secret access to {} \
                                 (disable with [audit] enabled = false in ~/.config/monosecret/config.toml)",
							"note:".cyan(),
							path.display().to_string().bold()
						);
					}
					let prev = last_line_sha(&path);
					(Box::new(sink), prev)
				}
				Err(e) => {
					warn_audit_failure(&path, &e);
					remote.as_ref()?;
					(Box::new(NullSink), None)
				}
			}
		} else {
			if config.has_relative_path() {
				eprintln!(
					"{} [audit] path {} is not absolute; local audit file disabled \
                         (use an absolute path, e.g. ~/.local/state/monosecret/audit.log)",
					"warning:".yellow(),
					config
						.path
						.as_deref()
						.map(|p| p.display().to_string())
						.unwrap_or_default()
						.bold()
				);
			} else {
				eprintln!(
					"{} could not determine a local audit log location \
                         (set [audit] path in ~/.config/monosecret/config.toml)",
					"warning:".yellow()
				);
			}
			remote.as_ref()?;
			(Box::new(NullSink), None)
		};

		let cloud_env = effective_cloud_env(configured_cloud_env);
		let cloud_context = cloud_env.clone().map(CloudAuditContext::capture);

		Some(Self {
			sink,
			remote,
			session_id: uuid::Uuid::new_v4().to_string(),
			seq: AtomicU64::new(0),
			actor: Actor::current(cloud_env),
			cloud_context,
			last_hash: Mutex::new(last_hash),
		})
	}

	/// Returns `true` when a remote audit sink is configured with
	/// `fail_closed = true`.
	pub(crate) fn is_fail_closed(&self) -> bool {
		self.remote
			.as_ref()
			.is_some_and(RemoteAuditSink::is_fail_closed)
	}

	/// Records one event without propagating delivery errors (fail-open).
	#[cfg(test)]
	pub(crate) fn record(&self, action: AuditAction, ctx: &AuditContext<'_>) {
		let _ = self.record_checked(action, ctx);
	}

	/// Records one event and returns `Err(AuditDeliveryFailed)` if a remote
	/// webhook configured with `fail_closed = true` failed to accept it.
	pub(crate) fn record_checked(&self, action: AuditAction, ctx: &AuditContext<'_>) -> Result<()> {
		self.record_inner(action, ctx)
	}

	fn record_inner(&self, action: AuditAction, ctx: &AuditContext<'_>) -> Result<()> {
		// Reading the predecessor, delivering remotely, writing locally, and
		// advancing the digest are one serialized transaction for every thread
		// sharing this logger so concurrent events arrive in exact seq/prev order.
		let mut last_hash = self
			.last_hash
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner);
		let prev = last_hash.clone();
		let event = AuditEvent {
			v: SCHEMA_VERSION,
			id: uuid::Uuid::new_v4().to_string(),
			ts: jiff::Timestamp::now().to_string(),
			session_id: &self.session_id,
			seq: self.seq.fetch_add(1, Ordering::Relaxed),
			action,
			project: ctx.project,
			profile: ctx.profile,
			scope: ctx.scope,
			declared_action: ctx.declared_action,
			key: ctx.key,
			keys: ctx.keys,
			command: ctx.command,
			provider: ctx.provider_uri.as_deref().map(redact_uri),
			reference: ctx.reference.as_deref(),
			outcome: ctx.outcome,
			error_kind: ctx.error_kind,
			interaction: ctx.interaction,
			reason: ctx.reason,
			caller: ctx.caller,
			purpose: ctx.purpose,
			actor: &self.actor,
			environment: self.cloud_context.as_ref(),
			version: env!("CARGO_PKG_VERSION"),
			prev: prev.as_deref(),
		};

		let mut value = match serde_json::to_value(&event) {
			Ok(value) => value,
			Err(e) => {
				eprintln!(
					"{} failed to serialize audit event: {e}; skipping",
					"warning:".yellow()
				);
				return Ok(());
			}
		};
		let digest = chain_digest(prev.as_deref(), &value);
		let serde_json::Value::Object(fields) = &mut value else {
			// A struct serializes to a JSON object; reaching here is impossible.
			eprintln!(
				"{} audit event did not serialize to an object; skipping",
				"warning:".yellow()
			);
			return Ok(());
		};
		fields.insert("sha".to_string(), serde_json::Value::String(digest.clone()));

		let line = match serde_json::to_string(&value) {
			Ok(line) => line,
			Err(e) => {
				eprintln!(
					"{} failed to serialize audit event: {e}; skipping",
					"warning:".yellow()
				);
				return Ok(());
			}
		};

		let mut remote_err: Option<String> = None;
		if let Some(remote) = &self.remote
			&& let Err(err) = remote.send(&line)
		{
			if remote.is_fail_closed() {
				// Deliver fail-closed events BEFORE writing locally or advancing
				// `last_hash` so a rejected fail-closed event never commits a
				// phantom local entry or breaks subsequent `prev` links.
				return Err(MonosecretError::AuditDeliveryFailed(err));
			}
			remote_err = Some(err);
		}

		let written = self.sink.write_line(&line);
		match written {
			AuditWrite::Written => *last_hash = Some(digest),
			AuditWrite::Restarted(actual) => *last_hash = Some(actual),
			AuditWrite::Failed { restarted: true } => *last_hash = None,
			AuditWrite::Failed { restarted: false } => {}
		}
		drop(last_hash);

		if let Some(err) = remote_err {
			eprintln!(
				"{} failed to deliver remote audit event: {err}",
				"warning:".yellow()
			);
		}

		Ok(())
	}
}

/// The tamper-evidence digest of one chained entry: SHA-256 over the previous
/// entry's digest (or `genesis` for the first entry of a chain), a newline, and
/// the entry serialized without its own `sha` field. [`verify_chain`]
/// recomputes exactly this. Sort keys recursively so builds enabling
/// `serde_json::preserve_order` agree with builds using sorted object maps.
fn chain_digest(prev: Option<&str>, entry: &serde_json::Value) -> String {
	let mut hasher = Sha256::new();
	hasher.update(prev.unwrap_or("genesis").as_bytes());
	hasher.update(b"\n");
	let mut canonical = entry.clone();
	canonical.sort_all_objects();
	let core = serde_json::to_string(&canonical).expect("a JSON value reserializes");
	hasher.update(core.as_bytes());
	HEXLOWER.encode(&hasher.finalize())
}

/// Re-anchor a chained event when the size cap has discarded its predecessor.
/// Raw sink lines without a digest keep their original representation.
fn restart_chained_line(line: &str) -> Option<(String, String)> {
	let serde_json::Value::Object(mut fields) = serde_json::from_str(line).ok()? else {
		return None;
	};
	fields.remove("sha")?;
	fields.insert("prev".into(), serde_json::Value::Null);
	let mut value = serde_json::Value::Object(fields);
	let digest = chain_digest(None, &value);
	if let serde_json::Value::Object(fields) = &mut value {
		fields.insert("sha".into(), serde_json::Value::String(digest.clone()));
	}
	Some((serde_json::to_string(&value).ok()?, digest))
}

/// The digest recorded by the last chained line of an existing log, so a new
/// process continues the chain instead of restarting it. Legacy logs written
/// before the chain existed yield `None`, and the next entry starts a fresh
/// chain. Fail-open: an unreadable log starts a fresh chain rather than
/// blocking secret access.
fn last_line_sha(path: &Path) -> Option<String> {
	let content = std::fs::read_to_string(path).ok()?;
	let line = content.lines().rev().find(|line| !line.is_empty())?;
	let value: serde_json::Value = serde_json::from_str(line).ok()?;
	value.get("sha")?.as_str().map(str::to_string)
}

/// Where the audit chain's continuity broke, in user-facing terms.
#[cfg(any(feature = "cli", test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChainBreakKind {
	/// The entry's recorded digest does not match its content: the entry was
	/// edited after it was written.
	DigestMismatch,
	/// The entry names a predecessor other than the previous chained entry:
	/// entries were reordered, removed, or deleted from between.
	BrokenLink,
	/// An entry without a digest appears after chained entries began, which a
	/// legitimately written entry never does.
	UnchainedAfterChained,
	/// The line is not parseable JSON at all.
	Unparseable,
}

/// One discontinuity found by [`verify_chain`], by one-based line number.
#[cfg(any(feature = "cli", test))]
pub(crate) struct ChainBreak {
	pub(crate) line: usize,
	pub(crate) kind: ChainBreakKind,
}

/// The result of walking an audit log's tamper-evidence chain.
#[cfg(any(feature = "cli", test))]
pub(crate) struct ChainReport {
	/// Total lines examined.
	pub(crate) entries: usize,
	/// Entries that carried a digest and verified.
	pub(crate) chained: usize,
	/// Leading entries written before the chain existed, tolerated as-is.
	pub(crate) legacy: usize,
	/// Entries with no predecessor: the log's first chained entry, plus one for
	/// each legitimate restart (the size cap truncates the file) or forced
	/// reset. Counted rather than failed because no on-disk chain can tell a
	/// cap restart from a deletion.
	pub(crate) chain_starts: usize,
	pub(crate) breaks: Vec<ChainBreak>,
}

/// Walks every line of an audit log and verifies the hash chain: each entry
/// from schema v2 records the digest of its own content and of its
/// predecessor, so editing, reordering, or removing an entry inside the log is
/// detectable by [`crate::cli`]'s `audit --verify`.
///
/// Two things no on-disk chain can detect, by construction: deleting the whole
/// file (indistinguishable from a first run) and deleting its tail
/// (indistinguishable from the restart the size cap performs). That is why a
/// missing predecessor counts as a chain *start*, never a break. And the chain
/// carries no secret: an attacker with write access to the log can recompute
/// every digest from the edit point onward. What it catches is partial or
/// sloppy tampering — the common case — and it makes any silent edit of
/// history a deliberate, whole-tail rewrite.
#[cfg(any(feature = "cli", test))]
pub(crate) fn verify_chain(lines: &[&str]) -> ChainReport {
	let mut report = ChainReport {
		entries: lines.len(),
		chained: 0,
		legacy: 0,
		chain_starts: 0,
		breaks: Vec::new(),
	};
	let mut prev: Option<String> = None;
	let mut chained_seen = false;

	for (index, line) in lines.iter().enumerate() {
		let line_number = index + 1;
		let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
			report.breaks.push(ChainBreak {
				line: line_number,
				kind: ChainBreakKind::Unparseable,
			});
			continue;
		};

		let Some(recorded) = value.get("sha").and_then(serde_json::Value::as_str) else {
			if chained_seen {
				report.breaks.push(ChainBreak {
					line: line_number,
					kind: ChainBreakKind::UnchainedAfterChained,
				});
			} else {
				report.legacy += 1;
			}
			continue;
		};
		chained_seen = true;

		let entry_prev = value.get("prev").and_then(serde_json::Value::as_str);
		let mut stripped = value.clone();
		if let Some(fields) = stripped.as_object_mut() {
			fields.remove("sha");
		}
		if chain_digest(entry_prev, &stripped) != recorded {
			report.breaks.push(ChainBreak {
				line: line_number,
				kind: ChainBreakKind::DigestMismatch,
			});
			continue;
		}

		match entry_prev {
			None => report.chain_starts += 1,
			Some(linked) if prev.as_deref() == Some(linked) => {}
			Some(_) => {
				report.breaks.push(ChainBreak {
					line: line_number,
					kind: ChainBreakKind::BrokenLink,
				});
			}
		}
		prev = Some(recorded.to_string());
		report.chained += 1;
	}

	report
}

/// Locates the userinfo of a URI's authority: the span between the scheme
/// separator (after `://` for a hierarchical URI, or after `scheme:` for an
/// opaque one) and the first `@` that precedes any `/`, `?` or `#`. Returns
/// `(userinfo_start, at)` so callers can slice `uri[userinfo_start..at]` (the
/// userinfo) and `uri[at..]` (`@host...`). `None` when there is no userinfo.
///
/// Operates only on byte positions of ASCII delimiters (`:` `/` `?` `#` `@`), so
/// it is correct for non-ASCII hosts/paths and handles the empty-host case
/// (`vault://user:pass@`) that `url`'s component setters refuse.
fn userinfo_span(uri: &str) -> Option<(usize, usize)> {
	let scheme_end = uri.find(':')?;
	let after_scheme = &uri[scheme_end + 1..];

	let (userinfo_start, authority) = match after_scheme.strip_prefix("//") {
		Some(rest) => (scheme_end + 3, rest),
		None => (scheme_end + 1, after_scheme),
	};

	let authority_len = authority.find(['/', '?', '#']).unwrap_or(authority.len());
	// Use the LAST `@` in the authority as the userinfo/host boundary: a host
	// cannot contain `@`, so any earlier `@` belongs to a userinfo credential
	// (e.g. a raw, un-percent-encoded password like `p@ss`). Anchoring to the
	// first `@` would leave the post-`@` portion of such a credential intact.
	let at_rel = authority[..authority_len].rfind('@')?;
	Some((userinfo_start, userinfo_start + at_rel))
}

/// Redacts a `:password` credential from a provider URI's userinfo
/// (`scheme://user:pass@host` becomes `scheme://user@host`), leaving the username,
/// host, path, query and fragment intact.
///
/// Providers encode *non-secret* attribution in those positions — a 1Password
/// account (`onepassword://acct@vault`), an AWS profile/region and `?prefix=`
/// (`awssm://profile@region?prefix=...`). Stripping the whole userinfo/query (as a
/// generic redactor would) corrupts the audit log's provider attribution, e.g.
/// collapsing two different accounts to the same string. The audit log only ever
/// records a provider's own already-secret-free `uri()`, so the only credential
/// that can appear is an explicit `:password`, which this removes.
///
/// A bare userinfo token with no `:` (`scheme://TOKEN@host`) is preserved — it is
/// structurally indistinguishable from an account/profile identifier, so the
/// secret-free guarantee rests on each provider's `uri()`, not on this function.
/// To redact a raw, possibly-credential-bearing URI for display, use
/// [`redact_uri_strict`].
#[cfg_attr(not(feature = "cli"), allow(dead_code))]
pub(crate) fn redact_uri(uri: &str) -> String {
	let Some((userinfo_start, at)) = userinfo_span(uri) else {
		return uri.to_string();
	};
	let userinfo = &uri[userinfo_start..at];

	match userinfo.find(':') {
		// Keep the username (before `:`), drop the password, keep `@host...`.
		Some(colon) => format!("{}{}", &uri[..userinfo_start + colon], &uri[at..]),
		None => uri.to_string(),
	}
}

/// Redacts a raw provider URI for human-facing diagnostics (e.g. a fallback-chain
/// warning) by dropping the entire userinfo and any query or fragment, so a
/// user-authored alias that embeds a credential — `vault+token:s3cr3t@host`,
/// `vault://host?token=...` — is not echoed to the terminal. Unlike [`redact_uri`]
/// it sacrifices attribution detail (account/profile/prefix) for safety, which is
/// acceptable for a transient warning that also names the affected secret.
///
/// Credential-bearing URIs are rejected outright (see
/// [`crate::provider::reject_uri_credential`]); this stays the safety net for
/// diagnostics that echo a URI before or while it is being validated.
pub(crate) fn redact_uri_strict(uri: &str) -> String {
	let without_userinfo = match userinfo_span(uri) {
		// Drop `userinfo@`, keeping the scheme prefix and everything from the host.
		Some((userinfo_start, at)) => format!("{}{}", &uri[..userinfo_start], &uri[at + 1..]),
		None => uri.to_string(),
	};

	let cut = without_userinfo
		.find(['?', '#'])
		.unwrap_or(without_userinfo.len());
	without_userinfo[..cut].to_string()
}

/// Warns that the audit log could not be written, without aborting the operation
/// that triggered it.
fn warn_audit_failure(path: &Path, err: &dyn std::fmt::Display) {
	eprintln!(
		"{} could not write audit log {}: {err}; continuing without auditing this event",
		"warning:".yellow(),
		path.display().to_string().bold()
	);
}

/// In-memory audit helpers shared by this module's tests and by `secrets.rs`
/// tests that need to assert which audit events a `Secrets` operation emits.
#[cfg(test)]
pub(crate) mod test_support {
	use std::sync::Arc;

	use super::*;

	/// A sink that records written lines in memory for assertions.
	#[derive(Clone, Default)]
	pub(crate) struct CollectSink {
		pub(crate) lines: Arc<Mutex<Vec<String>>>,
	}

	impl AuditSink for CollectSink {
		fn write_line(&self, line: &str) -> AuditWrite {
			self.lines.lock().unwrap().push(line.to_string());
			AuditWrite::Written
		}
	}

	impl AuditLogger {
		pub(crate) fn for_test(sink: Box<dyn AuditSink>) -> Self {
			Self {
				sink,
				remote: None,
				session_id: "test-session".to_string(),
				seq: AtomicU64::new(0),
				actor: Actor {
					user: Some("tester".to_string()),
					agent: None,
					cloud_env: None,
					is_agent: false,
				},
				cloud_context: None,
				last_hash: Mutex::new(None),
			}
		}
	}

	/// Builds a logger that collects emitted JSON lines, returning both the
	/// logger and a handle to read the lines back.
	pub(crate) fn collecting_logger() -> (AuditLogger, Arc<Mutex<Vec<String>>>) {
		let sink = CollectSink::default();
		let lines = sink.lines.clone();
		(AuditLogger::for_test(Box::new(sink)), lines)
	}
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // test fixtures: indexing is the assertion
mod tests {
	use super::test_support::CollectSink;
	use super::*;

	#[test]
	fn redact_uri_strips_password_but_keeps_attribution() {
		// A `:password` is removed; the username is kept.
		assert_eq!(
			redact_uri("vault://user:pass@host:8200"),
			"vault://user@host:8200"
		);
		// ...even with an empty host, which `url`'s setters refuse to touch.
		assert_eq!(redact_uri("vault://user:pass@"), "vault://user@");
		// Opaque `:password` is stripped too, username kept.
		assert_eq!(
			redact_uri("vault+token:user:pass@host"),
			"vault+token:user@host"
		);
		// No userinfo / no password: returned unchanged.
		assert_eq!(redact_uri("keyring://"), "keyring://");
		assert_eq!(redact_uri("dotenv:.env"), "dotenv:.env");
		// Provider attribution (1Password account, AWS profile + prefix) is
		// preserved — these are identifiers, not secrets, and stripping them would
		// make two distinct providers indistinguishable in the audit log.
		assert_eq!(
			redact_uri("onepassword://work@Production"),
			"onepassword://work@Production"
		);
		assert_eq!(
			redact_uri("onepassword://personal@Production"),
			"onepassword://personal@Production"
		);
		assert_eq!(
			redact_uri("awssm://prod@us-east-1?prefix=myapp"),
			"awssm://prod@us-east-1?prefix=myapp"
		);

		// A bare userinfo token (structurally identical to an account identifier)
		// is preserved; the audit log's secret-free guarantee rests on the
		// provider's own `uri()`, not on this backstop.
		assert_eq!(
			redact_uri("vault+token:s3cr3t@host"),
			"vault+token:s3cr3t@host"
		);
		// A `:password` that itself contains a literal `@` is still fully removed:
		// the userinfo extends to the LAST `@` before the host, so no fragment of
		// the password survives.
		assert_eq!(redact_uri("vault://user:p@ss@host"), "vault://user@host");
		assert_eq!(
			redact_uri("vault+token:user:p@ss@host"),
			"vault+token:user@host"
		);
	}

	#[test]
	fn redact_uri_strict_drops_userinfo_and_query() {
		// The display redactor (used for fallback-chain warnings) strips the whole
		// userinfo and any query/fragment, so a raw configured alias cannot leak a
		// credential to the terminal.
		assert_eq!(
			redact_uri_strict("vault://user:pass@host:8200"),
			"vault://host:8200"
		);
		assert_eq!(
			redact_uri_strict("vault+token:s3cr3t@host/path"),
			"vault+token:host/path"
		);
		assert_eq!(
			redact_uri_strict("vault://host?token=SECRET"),
			"vault://host"
		);
		assert_eq!(redact_uri_strict("vault://user:pass@"), "vault://");
		// No userinfo / no query: unchanged.
		assert_eq!(redact_uri_strict("keyring://"), "keyring://");
		assert_eq!(redact_uri_strict("dotenv:.env"), "dotenv:.env");
		let strict = redact_uri_strict("vault+token:s3cr3t@host?x=y#f");
		assert_eq!(strict, "vault+token:host");

		assert!(!strict.contains("s3cr3t"));
		// A credential containing a literal `@` is dropped whole — no portion of
		// it survives past the userinfo/host boundary (the last `@`).
		let strict = redact_uri_strict("vault://user:p@ss@host");
		assert_eq!(strict, "vault://host");
		assert!(!strict.contains("p@ss") && !strict.contains("ss@"));
		let strict = redact_uri_strict("vault+token:gh@p_realtoken@host");
		assert_eq!(strict, "vault+token:host");
		assert!(!strict.contains("realtoken"));
	}

	#[test]
	fn records_metadata_but_never_the_value() {
		let sink = CollectSink::default();
		let logger = AuditLogger::for_test(Box::new(sink.clone()));

		logger.record(
			AuditAction::Get,
			&AuditContext {
				project: "demo",
				profile: "production",
				scope: None,
				declared_action: None,
				key: Some("DATABASE_URL"),
				keys: &[],
				command: None,
				provider_uri: Some("vault://user:s3cr3t@host/kv".to_string()),
				reference: None,
				outcome: AuditOutcome::Found,
				error_kind: None,
				interaction: None,
				reason: Some("deploy web frontend"),
				caller: Some(
					&CallerContext::new("git")
						.with_version("2.51.0")
						.with_operation("credential_get")
						.with_resource("github.com"),
				),
				purpose: Some(AuditPurpose {
					consumer: "python-sdk",
					operation: "resolve",
					host: None,
					path: Some("/service"),
				}),
			},
		);

		let lines = sink.lines.lock().unwrap();
		assert_eq!(lines.len(), 1);
		let event: serde_json::Value =
			serde_json::from_str(lines.first().expect("one event")).unwrap();

		assert_eq!(
			event.get("v").and_then(serde_json::Value::as_u64),
			Some(u64::from(SCHEMA_VERSION))
		);
		assert_eq!(event.get("action").unwrap(), "get");
		assert_eq!(event.get("outcome").unwrap(), "found");
		assert_eq!(event.get("project").unwrap(), "demo");
		assert_eq!(event.get("profile").unwrap(), "production");
		assert_eq!(event.get("key").unwrap(), "DATABASE_URL");
		assert_eq!(event.get("reason").unwrap(), "deploy web frontend");
		assert_eq!(
			event
				.get("caller")
				.and_then(|caller| caller.get("name"))
				.unwrap(),
			"git"
		);

		assert_eq!(
			event
				.get("caller")
				.and_then(|caller| caller.get("version"))
				.unwrap(),
			"2.51.0"
		);
		assert_eq!(
			event
				.get("caller")
				.and_then(|caller| caller.get("operation"))
				.unwrap(),
			"credential_get"
		);
		assert_eq!(
			event
				.get("caller")
				.and_then(|caller| caller.get("resource"))
				.unwrap(),
			"github.com"
		);
		assert_eq!(
			event
				.pointer("/purpose/consumer")
				.and_then(serde_json::Value::as_str),
			Some("python-sdk")
		);
		assert_eq!(
			event
				.pointer("/purpose/operation")
				.and_then(serde_json::Value::as_str),
			Some("resolve")
		);
		assert_eq!(
			event
				.pointer("/purpose/path")
				.and_then(serde_json::Value::as_str),
			Some("/service")
		);
		assert_eq!(event.get("session_id").unwrap(), "test-session");
		assert_eq!(
			event.get("seq").and_then(serde_json::Value::as_u64),
			Some(0)
		);
		// Provider credentials (the `:password`) are redacted; the username,
		// host and path — provider attribution — are kept.
		assert_eq!(event.get("provider").unwrap(), "vault://user@host/kv");
		// The secret value never appears anywhere in the record.
		assert!(!lines.first().expect("one event").contains("s3cr3t"));
	}

	#[test]
	fn records_opaque_provider_interaction_correlation() {
		let sink = CollectSink::default();
		let logger = AuditLogger::for_test(Box::new(sink.clone()));
		let interaction = monosecret_rpc::InteractionReference::authorization(
			"apr_7K3M",
			Some(1_786_766_405_000),
		);
		logger.record(
			AuditAction::Get,
			&AuditContext {
				project: "demo",
				profile: "production",
				scope: None,
				declared_action: None,
				key: Some("DATABASE_URL"),
				keys: &[],
				command: None,
				provider_uri: Some("factorseal://default".to_owned()),
				reference: None,
				outcome: AuditOutcome::Error,
				error_kind: Some("interaction_required"),
				interaction: Some(&interaction),
				reason: Some("deploy"),
				caller: None,
				purpose: None,
			},
		);

		let lines = sink.lines.lock().unwrap();
		let Some(line) = lines.first() else {
			panic!("the audit sink should contain one event");
		};
		let event: serde_json::Value = serde_json::from_str(line).unwrap();
		assert_eq!(
			event
				.pointer("/interaction/kind")
				.and_then(serde_json::Value::as_str),
			Some("authorization")
		);
		assert_eq!(
			event
				.pointer("/interaction/id")
				.and_then(serde_json::Value::as_str),
			Some("apr_7K3M")
		);
		assert_eq!(
			event
				.pointer("/interaction/expires_at_unix_ms")
				.and_then(serde_json::Value::as_u64),
			Some(1_786_766_405_000)
		);
	}

	#[test]
	fn bulk_event_records_keys_and_command() {
		let sink = CollectSink::default();
		let logger = AuditLogger::for_test(Box::new(sink.clone()));
		let keys = vec!["DATABASE_URL".to_string(), "API_KEY".to_string()];

		logger.record(
			AuditAction::Run,
			&AuditContext {
				project: "demo",
				profile: "production",
				scope: Some("api"),
				declared_action: None,
				key: None,
				keys: &keys,
				command: Some("./deploy.sh"),
				provider_uri: None,
				reference: None,
				outcome: AuditOutcome::Found,
				error_kind: None,
				interaction: None,
				reason: None,
				caller: None,
				purpose: None,
			},
		);

		let lines = sink.lines.lock().unwrap();
		let event: serde_json::Value =
			serde_json::from_str(lines.first().expect("one event")).unwrap();
		assert_eq!(event.get("action").unwrap(), "run");
		assert_eq!(event.get("scope").unwrap(), "api");
		assert_eq!(event.get("command").unwrap(), "./deploy.sh");
		assert_eq!(event.pointer("/keys/0").unwrap(), "DATABASE_URL");
		assert_eq!(event.pointer("/keys/1").unwrap(), "API_KEY");

		// Single-key field is omitted for bulk actions.
		assert!(event.get("key").is_none());
	}

	#[test]
	fn seq_increments_per_event() {
		let sink = CollectSink::default();
		let logger = AuditLogger::for_test(Box::new(sink.clone()));

		for _ in 0..3 {
			logger.record(
				AuditAction::Set,
				&AuditContext {
					project: "demo",
					profile: "default",
					scope: None,
					declared_action: None,
					key: Some("K"),
					keys: &[],
					command: None,
					provider_uri: None,
					reference: None,
					outcome: AuditOutcome::Written,
					error_kind: None,
					interaction: None,
					reason: None,
					caller: None,
					purpose: None,
				},
			);
		}

		let lines = sink.lines.lock().unwrap();
		let seqs: Vec<u64> = lines
			.iter()
			.map(|l| {
				serde_json::from_str::<serde_json::Value>(l)
					.unwrap()
					.get("seq")
					.and_then(serde_json::Value::as_u64)
					.unwrap()
			})
			.collect();
		assert_eq!(seqs, vec![0, 1, 2]);
	}

	/// A log file that cannot be opened (here: the path already exists as a
	/// directory) must make `JsonlSink::new` fail, so `from_config` warns and
	/// disables auditing — rather than returning a sink whose writes silently
	/// no-op. Using a directory at the log path is root-proof: an unwritable
	/// parent directory is bypassed by root (`CAP_DAC_OVERRIDE`), which causes
	/// the test to fail in CI containers that run as root.
	#[test]
	fn jsonlsink_errors_when_log_file_cannot_be_opened() {
		let dir = tempfile::tempdir().unwrap();
		let log_path = dir.path().join("audit.log");
		// The "log file" is a directory, so opening it for append fails for
		// every user, root included (EISDIR on Unix, access denied on Windows).
		std::fs::create_dir(&log_path).unwrap();

		let result = JsonlSink::new(log_path, 1_048_576);

		assert!(
			result.is_err(),
			"JsonlSink::new must fail when the log file cannot be opened"
		);
	}

	/// At the size cap the file is truncated and restarted with whole-line
	/// granularity: a write that would cross the cap resets the file first, so the
	/// log never grows past the cap and never retains a partial line.
	#[test]
	fn jsonlsink_truncates_and_restarts_at_cap() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		// 20-byte payload + newline = 21 bytes per write; two of them (42) cross
		// the 40-byte cap, forcing a truncate-and-restart on the second write.
		let sink = JsonlSink::new(path.clone(), 40).unwrap();
		let line = "X".repeat(20);

		sink.write_line(&line);
		sink.write_line(&line);

		let contents = std::fs::read_to_string(&path).unwrap();
		// Only the most recent line survives the reset, intact and newline-terminated.
		assert_eq!(contents, format!("{line}\n"));
		assert!(contents.len() as u64 <= 40);
	}

	/// A single line larger than the cap is still written whole, not dropped or
	/// split: the cap bounds retained history, not one event.
	#[test]
	fn jsonlsink_writes_oversized_line_intact() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		let sink = JsonlSink::new(path.clone(), 16).unwrap();
		let big = "Y".repeat(100);

		sink.write_line(&big);

		let contents = std::fs::read_to_string(&path).unwrap();
		assert_eq!(contents, format!("{big}\n"));
	}

	/// A configured `max_size_bytes` of 0 would truncate on every write; it must
	/// fall back to the default cap so writes accumulate normally.
	#[test]
	fn jsonlsink_zero_cap_falls_back_to_default() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		let sink = JsonlSink::new(path.clone(), 0).unwrap();

		sink.write_line("first");
		sink.write_line("second");

		let contents = std::fs::read_to_string(&path).unwrap();
		// Both lines retained -> the zero cap was replaced by the default, not honored.
		assert_eq!(contents, "first\nsecond\n");
	}

	/// The audit log may reference secret names, so it must be created owner-only.
	#[cfg(unix)]
	#[test]
	fn jsonlsink_creates_owner_only_log() {
		use std::os::unix::fs::PermissionsExt;

		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		let sink = JsonlSink::new(path.clone(), 1_048_576).unwrap();
		sink.write_line("{}");

		let mode = std::fs::metadata(&path).unwrap().permissions().mode();
		assert_eq!(mode & 0o777, 0o600);
	}

	/// Auditing disabled in config yields no logger.
	#[test]
	fn from_config_disabled_returns_none() {
		let cfg = AuditConfig {
			enabled: false,
			..Default::default()
		};
		assert!(AuditLogger::from_config(&cfg).is_none());
	}

	/// A relative configured path is rejected (it would scatter the log per-CWD),
	/// so auditing is disabled rather than written to an unexpected location.
	#[test]
	fn from_config_relative_path_disables_auditing() {
		let cfg = AuditConfig {
			enabled: true,
			path: Some(PathBuf::from("relative/audit.log")),
			..Default::default()
		};
		assert!(AuditLogger::from_config(&cfg).is_none());
	}

	/// Enabled with an absolute path builds a logger that creates and writes the
	/// configured file.
	#[test]
	fn from_config_absolute_path_builds_and_writes() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		let cfg = AuditConfig {
			enabled: true,
			path: Some(path.clone()),
			..Default::default()
		};

		let logger = AuditLogger::from_config(&cfg).expect("auditing should be enabled");
		logger.record(
			AuditAction::Get,
			&AuditContext {
				project: "demo",
				profile: "default",
				scope: None,
				declared_action: None,
				key: Some("K"),
				keys: &[],
				command: None,
				provider_uri: None,
				reference: None,
				outcome: AuditOutcome::Found,
				error_kind: None,
				interaction: None,
				reason: None,
				caller: None,
				purpose: None,
			},
		);

		assert!(path.exists());
		let contents = std::fs::read_to_string(&path).unwrap();
		assert!(contents.contains("\"action\":\"get\""));
	}

	#[test]
	fn a_read_only_sink_reports_failed_writes_without_changing_the_log() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.jsonl");
		std::fs::write(&path, "retained history\n").unwrap();
		let sink = JsonlSink {
			file: Mutex::new(std::fs::File::open(&path).unwrap()),
			path: path.clone(),
			// Unix truncates through this same read-only handle. Windows uses
			// a separate write handle, so exercise only the append failure there.
			max_size_bytes: if cfg!(windows) { u64::MAX } else { 1 },
		};
		assert!(matches!(
			sink.write_line("new entry"),
			AuditWrite::Failed { restarted: false }
		));
		assert_eq!(std::fs::read_to_string(path).unwrap(), "retained history\n");
	}

	#[test]
	fn raw_sink_lines_are_not_rewritten_as_chained_events() {
		for line in ["not JSON", "null", "[]", r#"{"action":"legacy"}"#] {
			assert!(restart_chained_line(line).is_none());
		}
	}

	/// A minimal context the chain tests record with; only the chaining of the
	/// produced lines is under test here.
	fn chain_context() -> AuditContext<'static> {
		AuditContext {
			project: "demo",
			profile: "default",
			scope: None,
			declared_action: None,
			key: Some("K"),
			keys: &[],
			command: None,
			provider_uri: None,
			reference: None,
			outcome: AuditOutcome::Found,
			error_kind: None,
			interaction: None,
			reason: None,
			caller: None,
			purpose: None,
		}
	}

	fn recorded_chain(count: usize) -> Vec<String> {
		let (logger, lines) = test_support::collecting_logger();
		for _ in 0..count {
			logger.record(AuditAction::Get, &chain_context());
		}
		let written = lines.lock().unwrap().clone();
		assert_eq!(written.len(), count);
		written
	}

	fn parsed(line: &str) -> serde_json::Value {
		serde_json::from_str(line).expect("recorded lines are JSON")
	}

	#[test]
	fn recorded_entries_form_a_verifying_chain() {
		let written = recorded_chain(3);
		let report = verify_chain(&written.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.entries, 3);
		assert_eq!(report.chained, 3);
		assert_eq!(report.chain_starts, 1);
		assert_eq!(report.legacy, 0);
		assert_eq!(report.breaks.len(), 0);

		// Each entry names its predecessor's digest; the first names none.
		assert!(
			parsed(&written[0])
				.get("prev")
				.is_some_and(serde_json::Value::is_null)
		);
		assert_eq!(parsed(&written[1])["prev"], parsed(&written[0])["sha"]);
		assert_eq!(parsed(&written[2])["prev"], parsed(&written[1])["sha"]);
	}

	#[test]
	fn chain_digest_does_not_depend_on_object_key_order() {
		let first =
			serde_json::from_str(r#"{"reason":"deploy","actor":{"user":"ada","agent":null}}"#)
				.unwrap();
		let second =
			serde_json::from_str(r#"{"actor":{"agent":null,"user":"ada"},"reason":"deploy"}"#)
				.unwrap();
		assert_eq!(chain_digest(None, &first), chain_digest(None, &second));
	}

	#[test]
	fn concurrent_records_from_one_logger_form_one_chain() {
		let (logger, lines) = test_support::collecting_logger();
		let barrier = std::sync::Barrier::new(8);
		std::thread::scope(|scope| {
			for _ in 0..8 {
				let logger = &logger;
				let barrier = &barrier;
				scope.spawn(move || {
					for _ in 0..16 {
						barrier.wait();
						logger.record(AuditAction::Get, &chain_context());
					}
				});
			}
		});
		let written = lines.lock().unwrap();
		let report = verify_chain(&written.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.entries, 128);
		assert_eq!(report.chain_starts, 1);
		assert!(report.breaks.is_empty());
	}

	#[test]
	fn a_failed_write_does_not_advance_the_chain() {
		struct FailSecond {
			calls: std::sync::atomic::AtomicUsize,
			restarted: bool,
			sink: CollectSink,
		}
		impl AuditSink for FailSecond {
			fn write_line(&self, line: &str) -> AuditWrite {
				if self.calls.fetch_add(1, Ordering::Relaxed) == 1 {
					if self.restarted {
						self.sink.lines.lock().unwrap().clear();
					}
					AuditWrite::Failed {
						restarted: self.restarted,
					}
				} else {
					self.sink.write_line(line)
				}
			}
		}
		for restarted in [false, true] {
			let sink = CollectSink::default();
			let logger = AuditLogger::for_test(Box::new(FailSecond {
				calls: std::sync::atomic::AtomicUsize::new(0),
				restarted,
				sink: sink.clone(),
			}));
			for _ in 0..3 {
				logger.record(AuditAction::Get, &chain_context());
			}
			let lines = sink.lines.lock().unwrap();
			let report = verify_chain(&lines.iter().map(String::as_str).collect::<Vec<_>>());
			assert_eq!(report.entries, if restarted { 1 } else { 2 });
			assert_eq!(report.chain_starts, 1);
			assert!(report.breaks.is_empty());
		}
	}

	#[test]
	fn a_size_cap_restart_starts_a_verifiable_chain() {
		let directory = tempfile::tempdir().unwrap();
		let path = directory.path().join("audit.log");
		let config = AuditConfig {
			enabled: true,
			path: Some(path.clone()),
			max_size_bytes: 1,
			remote: None,
		};
		let logger = AuditLogger::from_config(&config).unwrap();
		for _ in 0..3 {
			logger.record(AuditAction::Get, &chain_context());
		}
		let contents = std::fs::read_to_string(path).unwrap();
		let report = verify_chain(&contents.lines().collect::<Vec<_>>());
		assert_eq!(report.entries, 1);
		assert_eq!(report.chain_starts, 1);
		assert!(report.breaks.is_empty());
	}

	#[test]
	fn editing_an_entry_breaks_the_chain_at_the_edit_and_after_it() {
		let mut written = recorded_chain(3);
		let mut edited = parsed(&written[1]);
		edited["reason"] = serde_json::Value::String("cover the tracks".to_string());
		written[1] = serde_json::to_string(&edited).unwrap();

		let report = verify_chain(&written.iter().map(String::as_str).collect::<Vec<_>>());
		let kinds: Vec<&ChainBreakKind> = report.breaks.iter().map(|b| &b.kind).collect();
		assert_eq!(
			kinds,
			[&ChainBreakKind::DigestMismatch, &ChainBreakKind::BrokenLink]
		);
		assert_eq!(report.breaks[0].line, 2);
		assert_eq!(report.breaks[1].line, 3);
	}

	#[test]
	fn removing_a_middle_entry_breaks_the_link() {
		let mut written = recorded_chain(3);
		written.remove(1);

		let report = verify_chain(&written.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.breaks.len(), 1);
		assert_eq!(report.breaks[0].kind, ChainBreakKind::BrokenLink);
		assert_eq!(report.breaks[0].line, 2);
	}

	#[test]
	fn reordering_entries_breaks_the_link() {
		let mut written = recorded_chain(2);
		written.swap(0, 1);

		let report = verify_chain(&written.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.breaks.len(), 1);
		assert_eq!(report.breaks[0].kind, ChainBreakKind::BrokenLink);
		assert_eq!(report.breaks[0].line, 1);
	}

	#[test]
	fn legacy_entries_lead_but_never_follow_chained_ones() {
		let mut written = recorded_chain(2);
		let legacy = r#"{"action":"get","v":1,"project":"demo"}"#.to_string();
		let mut lines = vec![legacy.clone()];
		lines.append(&mut written);
		lines.push(legacy);

		let report = verify_chain(&lines.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.legacy, 1);
		assert_eq!(report.breaks.len(), 1);
		assert_eq!(report.breaks[0].kind, ChainBreakKind::UnchainedAfterChained);
		assert_eq!(report.breaks[0].line, 4);
	}

	#[test]
	fn unparseable_lines_are_breaks() {
		let mut lines = vec!["not json".to_string()];
		lines.extend(recorded_chain(1));

		let report = verify_chain(&lines.iter().map(String::as_str).collect::<Vec<_>>());
		assert_eq!(report.breaks.len(), 1);
		assert_eq!(report.breaks[0].kind, ChainBreakKind::Unparseable);
		assert_eq!(report.breaks[0].line, 1);
		assert_eq!(report.chained, 1);
	}

	#[test]
	fn last_line_sha_reads_only_the_last_chained_entry() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");

		// No log at all: a fresh chain.
		assert_eq!(last_line_sha(&path), None);

		// A log written before the chain existed: still a fresh chain.
		std::fs::write(&path, r#"{"action":"get","v":1}"#).unwrap();
		assert_eq!(last_line_sha(&path), None);

		// A chained entry at the end continues that entry's chain.
		let written = recorded_chain(1);
		let chained_last = written[0].clone();
		std::fs::write(
			&path,
			format!("{}\n{chained_last}\n", r#"{"action":"get","v":1}"#),
		)
		.unwrap();
		assert_eq!(
			last_line_sha(&path).as_deref(),
			parsed(&chained_last)["sha"].as_str()
		);
	}

	#[test]
	fn a_new_process_continues_the_existing_chain() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("audit.log");
		let written = recorded_chain(1);
		std::fs::write(&path, format!("{}\n", written[0])).unwrap();

		let cfg = AuditConfig {
			enabled: true,
			path: Some(path.clone()),
			..Default::default()
		};
		let logger = AuditLogger::from_config(&cfg).expect("auditing should be enabled");
		logger.record(AuditAction::Get, &chain_context());

		let contents = std::fs::read_to_string(&path).unwrap();
		let continued: Vec<&str> = contents.lines().collect();
		assert_eq!(continued.len(), 2);
		assert_eq!(parsed(continued[1])["prev"], parsed(continued[0])["sha"]);
	}
}
