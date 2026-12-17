//! Cloud coding-environment detection, non-secret audit attribution, remote
//! endpoint validation, and managed provider binary resolution (such as
//! on-demand 1Password CLI `op` installation).
//!
//! Cloud agent sandboxes (Claude Code Cloud, Antigravity, Cursor Cloud, `OpenAI`
//! Codex Cloud) are ephemeral and often lack preinstalled provider CLIs. This
//! module provides:
//!
//! - Deterministic detection of cloud agent environments (with an explicit
//!   `MONOSECRET_CLOUD_ENV` override).
//! - Non-secret execution context (`cloud_env`, `hostname`, `repo`, `branch`)
//!   for persistent audit trails.
//! - HTTPS-only endpoint validation for remote audit webhooks and provider
//!   mirrors (allowing plain `http://` only for loopback addresses).
//! - Resolution and verified installation of the official 1Password CLI (`op`)
//!   into Monosecret's per-user managed bin directory
//!   (`~/.local/share/monosecret/bin/op`), so `onepassword+token://` works in
//!   headless sandboxes without modifying system packages.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(feature = "runtime", test))]
use std::process::Command;

#[cfg(any(feature = "runtime", test))]
use data_encoding::HEXLOWER;
use serde::Serialize;
#[cfg(any(feature = "runtime", test))]
use sha2::Digest as _;
#[cfg(any(feature = "runtime", test))]
use sha2::Sha256;

use crate::MonosecretError;
use crate::Result;

/// Explicit cloud environment name override (e.g. `claude-cloud`,
/// `antigravity`, `cursor-cloud`, `codex-cloud`).
pub(crate) const CLOUD_ENV_VAR: &str = "MONOSECRET_CLOUD_ENV";

/// Explicit override for the managed provider binary directory (primarily for
/// tests and custom container images).
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) const MANAGED_BIN_DIR_ENV: &str = "MONOSECRET_MANAGED_BIN_DIR";

/// Opt-in environment variable allowing Monosecret to install missing managed
/// provider CLIs (such as `op`) automatically on demand.
#[cfg(any(feature = "runtime", test))]
pub(crate) const AUTO_INSTALL_PROVIDERS_ENV: &str = "MONOSECRET_AUTO_INSTALL_PROVIDERS";

/// Optional version pin for on-demand 1Password CLI installation.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) const OP_VERSION_ENV: &str = "MONOSECRET_OP_VERSION";

/// Optional download base URL override for 1Password CLI archives (used in
/// corporate mirrors and hermetic tests).
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) const OP_DOWNLOAD_BASE_URL_ENV: &str = "MONOSECRET_OP_DOWNLOAD_BASE_URL";

/// Optional expected lowercase SHA-256 hex digest for 1Password CLI archive downloads.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) const OP_SHA256_ENV: &str = "MONOSECRET_OP_SHA256";

/// Default 1Password CLI v2 version installed by `monosecret cloud install-op`.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) const DEFAULT_OP_VERSION: &str = "2.41.1";

#[cfg(any(feature = "cli", feature = "runtime", test))]
const DEFAULT_OP_DOWNLOAD_BASE_URL: &str = "https://cache.agilebits.com/dist/1P/op2/pkg";

/// Maximum permitted 1Password CLI download size (64 MiB).
#[cfg(any(feature = "cli", feature = "runtime", test))]
const MAX_OP_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of HTTP redirects followed when downloading the 1Password CLI.
#[cfg(all(
	feature = "http-client",
	any(feature = "cli", feature = "runtime", test)
))]
const MAX_OP_DOWNLOAD_REDIRECTS: usize = 5;

/// Returns `true` for truthy environment variable values (`"1"`, `"true"`,
/// `"yes"`, `"on"`, case-insensitive).
pub(crate) fn is_truthy_env(value: &str) -> bool {
	matches!(
		value.trim().to_ascii_lowercase().as_str(),
		"1" | "true" | "yes" | "on"
	)
}

/// Validates a remote HTTPS endpoint URL, rejecting embedded credentials and
/// cleartext `http://` to non-loopback hosts.
///
/// Plain `http://` is permitted exclusively for loopback targets (`localhost`,
/// `127.0.0.1`, `[::1]`) so local receivers and hermetic tests work without
/// self-signed certificates while production traffic is always TLS-protected.
pub(crate) fn validate_remote_endpoint_url(raw: &str, label: &str) -> Result<url::Url> {
	let trimmed = raw.trim();
	if trimmed.is_empty() {
		return Err(MonosecretError::InvalidSpec(format!(
			"{label} cannot be empty"
		)));
	}
	let parsed = url::Url::parse(trimmed)
		.map_err(|e| MonosecretError::InvalidSpec(format!("invalid {label}: {e}")))?;

	if !parsed.username().is_empty() || parsed.password().is_some() {
		return Err(MonosecretError::InvalidSpec(format!(
			"{label} must not embed credentials in the URL; pass secrets via environment variables"
		)));
	}

	match parsed.scheme() {
		"https" | "http" => {}
		other => {
			return Err(MonosecretError::InvalidSpec(format!(
				"{label} has unsupported URL scheme '{other}'; expected https://"
			)));
		}
	}

	let host = parsed.host().ok_or_else(|| {
		MonosecretError::InvalidSpec(format!("{label} must include a valid host"))
	})?;

	let is_loopback = match &host {
		url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
		url::Host::Ipv4(addr) => addr.is_loopback(),
		url::Host::Ipv6(addr) => addr.is_loopback(),
	};

	if parsed.scheme() == "http" && !is_loopback {
		return Err(MonosecretError::InvalidSpec(format!(
			"{label} must use https:// for non-loopback hosts (plain http:// is allowed only for localhost/127.0.0.1/[::1])"
		)));
	}

	Ok(parsed)
}

fn non_empty_truthy(vars: &HashMap<String, String>, key: &str) -> bool {
	vars.get(key).is_some_and(|v| {
		!v.trim().is_empty()
			&& !matches!(
				v.trim().to_ascii_lowercase().as_str(),
				"0" | "false" | "no" | "off"
			)
	})
}

/// Detects the active cloud coding environment from an environment map.
///
/// Only explicit `MONOSECRET_CLOUD_ENV` overrides and cloud-agent-specific
/// environment variables match here, so ordinary local shells and standard CI
/// runners are not misclassified as cloud agent sandboxes.
pub(crate) fn detect_cloud_env_from(vars: &HashMap<String, String>) -> Option<String> {
	if let Some(explicit) = vars
		.get(CLOUD_ENV_VAR)
		.map(|v| v.trim())
		.filter(|v| !v.is_empty())
	{
		return Some(explicit.to_string());
	}

	if non_empty_truthy(vars, "CLAUDE_CODE_REMOTE")
		|| non_empty_truthy(vars, "CLAUDE_CLOUD")
		|| non_empty_truthy(vars, "CLAUDE_CODE_CONTAINER_ID")
	{
		return Some("claude-cloud".to_string());
	}

	if non_empty_truthy(vars, "ANTIGRAVITY_CLOUD")
		|| non_empty_truthy(vars, "ANTIGRAVITY_SESSION_ID")
		|| non_empty_truthy(vars, "JETSKI_CONVERSATION_ID")
	{
		return Some("antigravity".to_string());
	}

	if non_empty_truthy(vars, "CURSOR_CLOUD")
		|| non_empty_truthy(vars, "CURSOR_BACKGROUND_AGENT")
		|| non_empty_truthy(vars, "CURSOR_SANDBOX")
	{
		return Some("cursor-cloud".to_string());
	}

	if non_empty_truthy(vars, "CODEX_CLOUD")
		|| non_empty_truthy(vars, "OPENAI_CODEX_CLOUD")
		|| non_empty_truthy(vars, "CODEX_SANDBOX")
	{
		return Some("codex-cloud".to_string());
	}

	None
}

/// Captures a UTF-8 snapshot of process env vars without panicking on non-UTF-8
/// values.
fn utf8_env() -> HashMap<String, String> {
	env::vars_os()
		.filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
		.collect()
}

/// Detects the active cloud coding environment from the current process
/// environment.
pub(crate) fn detect_cloud_env() -> Option<String> {
	detect_cloud_env_from(&utf8_env())
}

/// Resolves the effective cloud environment label, preferring live environment
/// detection over a persisted global config value.
pub(crate) fn effective_cloud_env(configured: Option<&str>) -> Option<String> {
	detect_cloud_env().or_else(|| {
		configured
			.map(str::trim)
			.filter(|value| !value.is_empty())
			.map(ToOwned::to_owned)
	})
}

/// Non-secret execution context attached to audit records when running inside
/// a cloud environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CloudAuditContext {
	pub(crate) cloud_env: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub(crate) hostname: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub(crate) repo: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub(crate) branch: Option<String>,
}

impl CloudAuditContext {
	/// Captures non-secret context for `cloud_env`. Never reads or records any
	/// secret values; credentials embedded in git remote URLs are stripped.
	pub(crate) fn capture(cloud_env: String) -> Self {
		let hostname = detect_hostname();
		let (repo, branch) = detect_git_context();
		Self {
			cloud_env,
			hostname,
			repo,
			branch,
		}
	}
}

fn detect_hostname() -> Option<String> {
	env::var("HOSTNAME")
		.ok()
		.map(|v| v.trim().to_string())
		.filter(|v| !v.is_empty())
		.or_else(|| {
			fs::read_to_string("/etc/hostname")
				.ok()
				.map(|v| v.trim().to_string())
				.filter(|v| !v.is_empty())
		})
}

fn detect_git_context() -> (Option<String>, Option<String>) {
	let env_repo = env::var("GITHUB_REPOSITORY")
		.ok()
		.map(|v| v.trim().to_string())
		.filter(|v| !v.is_empty());
	let env_branch = env::var("GITHUB_REF_NAME")
		.ok()
		.map(|v| v.trim().to_string())
		.filter(|v| !v.is_empty());

	if env_repo.is_some() && env_branch.is_some() {
		return (env_repo, env_branch);
	}

	let Some(git_dir) = env::current_dir().ok().and_then(|cwd| find_git_dir(&cwd)) else {
		return (env_repo, env_branch);
	};

	let repo = env_repo.or_else(|| read_git_origin_repo(&git_dir));
	let branch = env_branch.or_else(|| read_git_branch(&git_dir));
	(repo, branch)
}

fn find_git_dir(start: &Path) -> Option<PathBuf> {
	let mut dir = start;
	loop {
		let candidate = dir.join(".git");
		if candidate.is_dir() {
			return Some(candidate);
		}
		if candidate.is_file()
			&& let Ok(content) = fs::read_to_string(&candidate)
			&& let Some(rel) = content.trim().strip_prefix("gitdir:")
		{
			let path = PathBuf::from(rel.trim());
			return Some(if path.is_absolute() {
				path
			} else {
				dir.join(path)
			});
		}
		dir = dir.parent()?;
	}
}

fn read_git_branch(git_dir: &Path) -> Option<String> {
	let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
	let trimmed = head.trim();
	if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
		return (!branch.is_empty()).then(|| branch.to_string());
	}
	if trimmed.len() >= 7 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
		return trimmed.get(..12).map(ToOwned::to_owned);
	}
	None
}

fn read_git_origin_repo(git_dir: &Path) -> Option<String> {
	let config = fs::read_to_string(git_dir.join("config")).ok()?;
	let mut in_origin = false;
	for line in config.lines() {
		let trimmed = line.trim();
		if trimmed.starts_with('[') {
			in_origin = trimmed.eq_ignore_ascii_case("[remote \"origin\"]");
			continue;
		}
		if in_origin
			&& let Some(rest) = trimmed.strip_prefix("url")
			&& let Some(value) = rest.trim_start().strip_prefix('=')
		{
			return sanitize_git_remote(value.trim());
		}
	}
	None
}

/// Strips credentials and `.git` suffix from a git remote URL so audit logs
/// carry only `host/owner/repo` (or `owner/repo`) and never an embedded token.
pub(crate) fn sanitize_git_remote(raw: &str) -> Option<String> {
	let trimmed = raw.trim().trim_end_matches(".git");
	if trimmed.is_empty() {
		return None;
	}
	if let Ok(mut parsed) = url::Url::parse(trimmed) {
		let _ = parsed.set_username("");
		let _ = parsed.set_password(None);
		let host = parsed.host_str()?;
		let path = parsed.path().trim_matches('/');
		if path.is_empty() {
			return Some(host.to_string());
		}
		return Some(format!("{host}/{path}"));
	}
	// SCP-like syntax: git@github.com:owner/repo
	if let Some((left, path)) = trimmed.split_once(':') {
		let host = left.rsplit_once('@').map_or(left, |(_, h)| h);
		let clean_path = path.trim_matches('/');
		if !host.is_empty() && !clean_path.is_empty() {
			return Some(format!("{host}/{clean_path}"));
		}
	}
	None
}

/// Returns Monosecret's per-user directory for managed provider binaries
/// (`~/.local/share/monosecret/bin` by default).
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn managed_bin_dir() -> Option<PathBuf> {
	if let Some(dir) = env::var_os(MANAGED_BIN_DIR_ENV)
		&& !dir.is_empty()
	{
		return Some(PathBuf::from(dir));
	}
	use etcetera::app_strategy::AppStrategy;
	use etcetera::app_strategy::AppStrategyArgs;
	use etcetera::app_strategy::choose_app_strategy;
	let strategy = choose_app_strategy(AppStrategyArgs {
		top_level_domain: String::new(),
		author: String::new(),
		app_name: "monosecret".into(),
	})
	.ok()?;
	Some(strategy.data_dir().join("bin"))
}

#[cfg(any(feature = "cli", feature = "runtime", test))]
const fn op_binary_name(is_wsl2: bool) -> &'static str {
	if cfg!(windows) || is_wsl2 {
		"op.exe"
	} else {
		"op"
	}
}

/// Path to the Monosecret-managed 1Password CLI binary.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn managed_op_path(is_wsl2: bool) -> Option<PathBuf> {
	managed_bin_dir().map(|dir| dir.join(op_binary_name(is_wsl2)))
}

/// Checks whether a command name resolves to an existing file on `PATH`.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn find_on_path(binary: &str) -> Option<PathBuf> {
	let path_var = env::var_os("PATH")?;
	for dir in env::split_paths(&path_var) {
		let candidate = dir.join(binary);
		if candidate.is_file() {
			return Some(candidate);
		}
	}
	None
}

/// Resolves which `op` binary to invoke for the 1Password provider:
/// 1. Explicit `MONOSECRET_OPCLI_PATH` (or legacy `SECRETSPEC_OPCLI_PATH` when enabled).
/// 2. `op` (or `op.exe` on WSL2/Windows) on `PATH` (preserves NixOS setgid / system installs).
/// 3. Monosecret-managed `~/.local/share/monosecret/bin/op`.
/// 4. Optional on-demand install when `MONOSECRET_AUTO_INSTALL_PROVIDERS=1`.
/// 5. Fallback bare `"op"` / `"op.exe"` so normal not-installed diagnostics fire.
#[cfg(any(feature = "runtime", test))]
pub(crate) fn resolve_op_command(is_wsl2: bool, allow_legacy_env: bool) -> String {
	if let Ok(explicit) = env::var("MONOSECRET_OPCLI_PATH")
		&& !explicit.is_empty()
	{
		return explicit;
	}
	if allow_legacy_env
		&& let Ok(legacy) = env::var("SECRETSPEC_OPCLI_PATH")
		&& !legacy.is_empty()
	{
		return legacy;
	}

	let bin_name = op_binary_name(is_wsl2);
	if find_on_path(bin_name).is_some() {
		return bin_name.to_string();
	}

	if let Some(managed) = managed_op_path(is_wsl2)
		&& managed.is_file()
	{
		return managed.to_string_lossy().into_owned();
	}

	if env::var(AUTO_INSTALL_PROVIDERS_ENV).is_ok_and(|v| is_truthy_env(&v)) {
		match install_op_cli(None, None, false) {
			Ok(installed) => return installed.to_string_lossy().into_owned(),
			Err(err) => {
				eprintln!("warning: automatic 1Password CLI installation failed: {err}");
			}
		}
	}

	bin_name.to_string()
}

/// Returns the `(os, arch)` pair used by `AgileBits`' 1Password CLI release URLs.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn op_download_target() -> Result<(&'static str, &'static str)> {
	let os = match env::consts::OS {
		"linux" => "linux",
		"macos" => "darwin",
		"windows" => "windows",
		"freebsd" => "freebsd",
		"openbsd" => "openbsd",
		other => {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"Unsupported OS '{other}' for automatic 1Password CLI installation"
			)));
		}
	};
	let arch = match env::consts::ARCH {
		"x86_64" => "amd64",
		"aarch64" => "arm64",
		"x86" => "386",
		"arm" => "arm",
		other => {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"Unsupported architecture '{other}' for automatic 1Password CLI installation"
			)));
		}
	};
	Ok((os, arch))
}

/// Builds the validated 1Password CLI download URL for `version` and returns
/// `(url, is_custom_mirror)`.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn op_archive_url(version: &str, os: &str, arch: &str) -> Result<(String, bool)> {
	let version = version.trim().trim_start_matches('v');
	if version.is_empty()
		|| version.contains("..")
		|| !version
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
	{
		return Err(MonosecretError::ProviderOperationFailed(format!(
			"Invalid 1Password CLI version '{version}'"
		)));
	}
	let custom_base = env::var(OP_DOWNLOAD_BASE_URL_ENV)
		.ok()
		.map(|v| v.trim().to_string())
		.filter(|v| !v.is_empty());
	let is_custom_mirror = custom_base.is_some();
	let base = custom_base.unwrap_or_else(|| DEFAULT_OP_DOWNLOAD_BASE_URL.to_string());

	if base.starts_with("file://") {
		let path_part = base.strip_prefix("file://").unwrap_or("");
		if path_part.is_empty() || !Path::new(path_part).is_absolute() {
			return Err(MonosecretError::InvalidSpec(format!(
				"{OP_DOWNLOAD_BASE_URL_ENV} file:// URL must be an absolute path"
			)));
		}
	} else {
		let parsed = validate_remote_endpoint_url(&base, OP_DOWNLOAD_BASE_URL_ENV)?;
		if parsed.scheme() != "https" {
			// Allow http:// only on loopback for local mirror testing; remote mirrors must use HTTPS.
			let is_loopback = match parsed.host() {
				Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
				Some(url::Host::Ipv4(a)) => a.is_loopback(),
				Some(url::Host::Ipv6(a)) => a.is_loopback(),
				None => false,
			};
			if !is_loopback {
				return Err(MonosecretError::InvalidSpec(format!(
					"{OP_DOWNLOAD_BASE_URL_ENV} must use https://"
				)));
			}
		}
	}

	let base = base.trim_end_matches('/');
	Ok((
		format!("{base}/v{version}/op_{os}_{arch}_v{version}.zip"),
		is_custom_mirror,
	))
}

/// Validates that a user-provided SHA-256 hex string is 64 lowercase/uppercase hex characters.
#[cfg(any(feature = "cli", feature = "runtime", test))]
fn normalize_sha256_hex(raw: &str) -> Result<String> {
	let normalized = raw.trim().to_ascii_lowercase();
	if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
		return Err(MonosecretError::InvalidSpec(format!(
			"Invalid SHA-256 hex digest '{raw}': expected 64 hexadecimal characters"
		)));
	}
	Ok(normalized)
}

/// Downloads, checksum-verifies when required/supplied, and installs the
/// official 1Password CLI (`op`) into `~/.local/share/monosecret/bin/op`.
#[cfg(any(feature = "cli", feature = "runtime", test))]
pub(crate) fn install_op_cli(
	version: Option<&str>,
	expected_sha256: Option<&str>,
	allow_unverified: bool,
) -> Result<PathBuf> {
	let env_version = env::var(OP_VERSION_ENV).ok();
	let version = version
		.map(str::trim)
		.filter(|v| !v.is_empty())
		.or_else(|| {
			env_version
				.as_deref()
				.map(str::trim)
				.filter(|v| !v.is_empty())
		})
		.unwrap_or(DEFAULT_OP_VERSION);
	let env_sha = env::var(OP_SHA256_ENV).ok();
	let effective_sha = expected_sha256
		.map(str::trim)
		.filter(|v| !v.is_empty())
		.or_else(|| env_sha.as_deref().map(str::trim).filter(|v| !v.is_empty()))
		.map(normalize_sha256_hex)
		.transpose()?;

	let (os, arch) = op_download_target()?;
	let (url, is_custom_mirror) = op_archive_url(version, os, arch)?;

	if is_custom_mirror && effective_sha.is_none() && !allow_unverified {
		return Err(MonosecretError::InvalidSpec(format!(
			"{OP_DOWNLOAD_BASE_URL_ENV} is set without a SHA-256 checksum; pass `--sha256 <hex>` \
			 (or set {OP_SHA256_ENV}) or pass `--allow-unverified` explicitly"
		)));
	}

	let bin_dir = managed_bin_dir().ok_or_else(|| {
		MonosecretError::ProviderOperationFailed(
			"Could not determine managed binary directory for 1Password CLI".to_string(),
		)
	})?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::DirBuilderExt;
		fs::DirBuilder::new()
			.recursive(true)
			.mode(0o700)
			.create(&bin_dir)?;
	}
	#[cfg(not(unix))]
	fs::create_dir_all(&bin_dir)?;

	let temp_dir = tempfile::tempdir()?;
	let zip_path = temp_dir.path().join("op.zip");
	let bytes = download_bytes(&url)?;

	if bytes.len() > MAX_OP_ARCHIVE_BYTES {
		return Err(MonosecretError::ProviderOperationFailed(format!(
			"Downloaded 1Password CLI archive exceeds {} MiB size cap",
			MAX_OP_ARCHIVE_BYTES / (1024 * 1024)
		)));
	}

	let digest = HEXLOWER.encode(&Sha256::digest(&bytes));
	if let Some(normalized) = effective_sha
		&& digest != normalized
	{
		return Err(MonosecretError::ProviderOperationFailed(format!(
			"1Password CLI archive SHA-256 mismatch: expected {normalized}, got {digest}"
		)));
	}

	fs::write(&zip_path, &bytes)?;

	let extract_dir = temp_dir.path().join("extract");
	#[cfg(unix)]
	{
		use std::os::unix::fs::DirBuilderExt;
		fs::DirBuilder::new()
			.recursive(true)
			.mode(0o700)
			.create(&extract_dir)?;
	}
	#[cfg(not(unix))]
	fs::create_dir_all(&extract_dir)?;

	extract_zip(&zip_path, &extract_dir)?;

	let binary_name = op_binary_name(false);
	let extracted_bin = extract_dir.join(binary_name);
	let meta = fs::symlink_metadata(&extracted_bin).map_err(|_| {
		MonosecretError::ProviderOperationFailed(format!(
			"Downloaded 1Password CLI archive did not contain '{binary_name}'"
		))
	})?;
	if !meta.file_type().is_file() {
		return Err(MonosecretError::ProviderOperationFailed(format!(
			"Extracted '{binary_name}' entry in 1Password CLI archive is not a regular file"
		)));
	}
	let canonical_dir = fs::canonicalize(&extract_dir)?;
	let canonical_bin = fs::canonicalize(&extracted_bin)?;
	if !canonical_bin.starts_with(&canonical_dir) {
		return Err(MonosecretError::ProviderOperationFailed(
			"Extracted 1Password CLI binary escaped extraction directory".to_string(),
		));
	}

	let dest = bin_dir.join(binary_name);
	let mut staging = tempfile::NamedTempFile::new_in(&bin_dir)?;
	{
		let mut src = fs::File::open(&canonical_bin)?;
		std::io::copy(&mut src, staging.as_file_mut())?;
		staging.as_file().sync_all()?;
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		staging
			.as_file()
			.set_permissions(fs::Permissions::from_mode(0o755))?;
	}
	staging.persist(&dest).map_err(|e| e.error)?;

	Ok(dest)
}

#[cfg(all(
	feature = "http-client",
	any(feature = "cli", feature = "runtime", test)
))]
fn validate_download_hop_url(raw: &str) -> Result<url::Url> {
	let parsed = validate_remote_endpoint_url(raw, "1Password CLI download URL")?;
	if parsed.scheme() != "https" {
		let is_loopback = match parsed.host() {
			Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
			Some(url::Host::Ipv4(a)) => a.is_loopback(),
			Some(url::Host::Ipv6(a)) => a.is_loopback(),
			None => false,
		};
		if !is_loopback {
			return Err(MonosecretError::ProviderOperationFailed(
				"1Password CLI download redirect targeted a non-HTTPS URL".to_string(),
			));
		}
	}
	Ok(parsed)
}

#[cfg(all(
	feature = "http-client",
	any(feature = "cli", feature = "runtime", test)
))]
fn download_bytes(url: &str) -> Result<Vec<u8>> {
	if let Some(path) = url.strip_prefix("file://") {
		let metadata = fs::symlink_metadata(path).map_err(MonosecretError::Io)?;
		if metadata.len() > MAX_OP_ARCHIVE_BYTES as u64 {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password CLI archive at {path} exceeds {} MiB size cap",
				MAX_OP_ARCHIVE_BYTES / (1024 * 1024)
			)));
		}
		return fs::read(path).map_err(MonosecretError::Io);
	}

	let client = reqwest::Client::builder()
		.connect_timeout(std::time::Duration::from_secs(15))
		.timeout(std::time::Duration::from_secs(120))
		.redirect(reqwest::redirect::Policy::none())
		.build()
		.map_err(|e| MonosecretError::ProviderOperationFailed(e.to_string()))?;

	let initial_url = url.to_string();
	let fut = async move {
		let mut current_url = initial_url;
		let mut resp = None;

		for _hop in 0..=MAX_OP_DOWNLOAD_REDIRECTS {
			let validated = validate_download_hop_url(&current_url)?;
			let candidate = client.get(validated.clone()).send().await.map_err(|e| {
				MonosecretError::ProviderOperationFailed(format!(
					"Failed to download 1Password CLI from {current_url}: {}",
					e.without_url()
				))
			})?;
			if candidate.status().is_redirection() {
				let location = candidate
					.headers()
					.get(reqwest::header::LOCATION)
					.and_then(|v| v.to_str().ok())
					.ok_or_else(|| {
						MonosecretError::ProviderOperationFailed(format!(
							"Redirect while downloading 1Password CLI from {current_url} lacked Location header"
						))
					})?;
				let next = validated.join(location).map_err(|e| {
					MonosecretError::ProviderOperationFailed(format!(
						"Invalid redirect Location while downloading 1Password CLI: {e}"
					))
				})?;
				current_url = next.to_string();
				continue;
			}
			resp = Some(candidate);
			break;
		}

		let mut resp = resp.ok_or_else(|| {
			MonosecretError::ProviderOperationFailed(
				"Too many redirects while downloading 1Password CLI".to_string(),
			)
		})?;

		if !resp.status().is_success() {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"Failed to download 1Password CLI from {current_url}: HTTP {}",
				resp.status()
			)));
		}

		if let Some(len) = resp.content_length()
			&& len > MAX_OP_ARCHIVE_BYTES as u64
		{
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password CLI download Content-Length ({len} bytes) exceeds {} MiB limit",
				MAX_OP_ARCHIVE_BYTES / (1024 * 1024)
			)));
		}

		let mut buf = Vec::new();
		while let Some(chunk) = resp.chunk().await.map_err(|e| {
			MonosecretError::ProviderOperationFailed(format!(
				"Failed reading 1Password CLI download body: {e}"
			))
		})? {
			if buf.len().saturating_add(chunk.len()) > MAX_OP_ARCHIVE_BYTES {
				return Err(MonosecretError::ProviderOperationFailed(format!(
					"1Password CLI download exceeded {} MiB limit",
					MAX_OP_ARCHIVE_BYTES / (1024 * 1024)
				)));
			}
			buf.extend_from_slice(&chunk);
		}
		Ok(buf)
	};

	crate::provider::block_on(fut)
}

#[cfg(all(
	not(feature = "http-client"),
	any(feature = "cli", feature = "runtime", test)
))]
fn download_bytes(url: &str) -> Result<Vec<u8>> {
	if let Some(path) = url.strip_prefix("file://") {
		let metadata = fs::symlink_metadata(path).map_err(MonosecretError::Io)?;
		if metadata.len() > MAX_OP_ARCHIVE_BYTES as u64 {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password CLI archive at {path} exceeds {} MiB size cap",
				MAX_OP_ARCHIVE_BYTES / (1024 * 1024)
			)));
		}
		return fs::read(path).map_err(MonosecretError::Io);
	}
	Err(MonosecretError::ProviderOperationFailed(
		"downloading the 1Password CLI over HTTPS requires building monosecret with the `http-client` feature"
			.to_string(),
	))
}

#[cfg(any(feature = "cli", feature = "runtime", test))]
fn extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<()> {
	#[cfg(windows)]
	{
		let status = Command::new("powershell")
			.args([
				"-NoProfile",
				"-NonInteractive",
				"-Command",
				&format!(
					"Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
					zip_path.display(),
					dest_dir.display()
				),
			])
			.status();
		if let Ok(status) = status
			&& status.success()
		{
			return Ok(());
		}
	}

	// Prefer python3 safe extraction when available so symlinks, absolute
	// entries, path traversal, and zip bombs are rejected before hitting disk.
	if find_on_path("python3").is_some() {
		let script = r#"
import os, stat, sys, zipfile
zip_path, dest_dir, max_bytes = sys.argv[1], os.path.realpath(sys.argv[2]), int(sys.argv[3])
total = 0
with zipfile.ZipFile(zip_path, 'r') as zf:
    for info in zf.infolist():
        if stat.S_ISLNK(info.external_attr >> 16):
            raise RuntimeError(f"zip entry {info.filename!r} is a symlink")
        if os.path.isabs(info.filename) or '..' in info.filename.replace('\\', '/').split('/'):
            raise RuntimeError(f"unsafe zip entry path {info.filename!r}")
        if info.file_size > max_bytes:
            raise RuntimeError(f"zip entry {info.filename!r} exceeds size limit")
        total += info.file_size
        if total > max_bytes:
            raise RuntimeError("zip archive uncompressed size exceeds limit")
        target = os.path.realpath(os.path.join(dest_dir, info.filename))
        if target != dest_dir and not target.startswith(dest_dir + os.sep):
            raise RuntimeError(f"zip entry {info.filename!r} escapes destination")
    zf.extractall(dest_dir)
"#;
		let output = Command::new("python3")
			.args(["-c", script])
			.arg(zip_path)
			.arg(dest_dir)
			.arg(MAX_OP_ARCHIVE_BYTES.to_string())
			.output()?;
		if output.status.success() {
			return Ok(());
		}
		let stderr = String::from_utf8_lossy(&output.stderr);
		if stderr.contains("RuntimeError:") {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"Rejected unsafe 1Password CLI zip archive: {}",
				stderr.trim()
			)));
		}
	}

	if find_on_path("unzip").is_some() {
		let status = Command::new("unzip")
			.arg("-oq")
			.arg(zip_path)
			.arg("-d")
			.arg(dest_dir)
			.status()?;
		if status.success() {
			return Ok(());
		}
	}

	if find_on_path("bsdtar").is_some() {
		let status = Command::new("bsdtar")
			.arg("-xf")
			.arg(zip_path)
			.arg("-C")
			.arg(dest_dir)
			.status()?;
		if status.success() {
			return Ok(());
		}
	}

	Err(MonosecretError::ProviderOperationFailed(
		"Could not extract 1Password CLI zip archive: install `python3`, `unzip`, or `bsdtar`"
			.to_string(),
	))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn detects_explicit_and_platform_cloud_environments() {
		let mut vars = HashMap::new();
		assert_eq!(detect_cloud_env_from(&vars), None);

		vars.insert("CLAUDE_CODE_REMOTE".into(), "true".into());
		assert_eq!(
			detect_cloud_env_from(&vars).as_deref(),
			Some("claude-cloud")
		);

		vars.clear();
		vars.insert("JETSKI_CONVERSATION_ID".into(), "conv-123".into());
		assert_eq!(detect_cloud_env_from(&vars).as_deref(), Some("antigravity"));

		vars.clear();
		vars.insert("CURSOR_BACKGROUND_AGENT".into(), "1".into());
		assert_eq!(
			detect_cloud_env_from(&vars).as_deref(),
			Some("cursor-cloud")
		);

		vars.clear();
		vars.insert("CODEX_CLOUD".into(), "1".into());
		assert_eq!(detect_cloud_env_from(&vars).as_deref(), Some("codex-cloud"));

		vars.insert(CLOUD_ENV_VAR.into(), "custom-sandbox".into());
		assert_eq!(
			detect_cloud_env_from(&vars).as_deref(),
			Some("custom-sandbox")
		);
	}

	#[test]
	fn falsy_cloud_flags_do_not_trigger_detection() {
		let mut vars = HashMap::new();
		vars.insert("CLAUDE_CODE_REMOTE".into(), "false".into());
		vars.insert("CURSOR_CLOUD".into(), "0".into());
		assert_eq!(detect_cloud_env_from(&vars), None);
	}

	#[test]
	fn sanitize_git_remote_strips_embedded_credentials() {
		assert_eq!(
			sanitize_git_remote(
				"https://x-access-token:ghs_secret@github.com/ifiokjr/monosecret.git"
			)
			.as_deref(),
			Some("github.com/ifiokjr/monosecret")
		);
		assert_eq!(
			sanitize_git_remote("git@github.com:ifiokjr/monosecret.git").as_deref(),
			Some("github.com/ifiokjr/monosecret")
		);
	}

	#[test]
	fn validate_remote_endpoint_url_enforces_https_and_rejects_credentials() {
		assert!(validate_remote_endpoint_url("https://audit.example.com/v1/events", "url").is_ok());
		assert!(validate_remote_endpoint_url("http://127.0.0.1:8080/v1/events", "url").is_ok());
		assert!(validate_remote_endpoint_url("http://localhost:8080/v1/events", "url").is_ok());
		assert!(validate_remote_endpoint_url("http://[::1]:8080/v1/events", "url").is_ok());

		let cleartext =
			validate_remote_endpoint_url("http://audit.example.com/v1/events", "url").unwrap_err();
		assert!(cleartext.to_string().contains("https://"), "{cleartext}");

		let embedded =
			validate_remote_endpoint_url("https://user:pass@audit.example.com/v1/events", "url")
				.unwrap_err();
		assert!(embedded.to_string().contains("credentials"), "{embedded}");

		let file_scheme = validate_remote_endpoint_url("file:///etc/passwd", "url").unwrap_err();
		assert!(
			file_scheme.to_string().contains("unsupported URL scheme"),
			"{file_scheme}"
		);
	}

	#[test]
	fn op_archive_url_rejects_path_traversal() {
		let err = op_archive_url("../evil", "linux", "amd64").unwrap_err();
		assert!(err.to_string().contains("Invalid 1Password CLI version"));
	}

	#[test]
	fn op_archive_url_builds_official_url() {
		let (url, custom) = op_archive_url("v2.41.1", "linux", "amd64").unwrap();
		assert!(!custom);
		assert!(
			url.ends_with("/v2.41.1/op_linux_amd64_v2.41.1.zip"),
			"{url}"
		);
	}

	#[test]
	fn normalize_sha256_hex_rejects_malformed_digests() {
		assert!(normalize_sha256_hex("short").is_err());
		assert!(
			normalize_sha256_hex(
				"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
			)
			.is_err()
		);
		let valid = normalize_sha256_hex(
			"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		)
		.unwrap();
		assert_eq!(
			valid,
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		);
	}
}
