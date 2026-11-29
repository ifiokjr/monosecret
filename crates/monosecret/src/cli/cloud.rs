//! `monosecret cloud` subcommands for bootstrapping, diagnosing, and managing
//! secret-gated workflows in cloud coding environments (Claude Code Cloud,
//! Antigravity, Cursor Cloud, `OpenAI` Codex Cloud).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use clap::Subcommand;
use clap::ValueEnum;
use colored::Colorize;
use serde::Serialize;

use crate::MonosecretError;
use crate::Result;
use crate::Secrets;
use crate::audit::redact_uri_strict as redact_uri;
use crate::cloud;
use crate::config::AgentAccessPolicy;
use crate::config::AuditConfig;
use crate::config::CloudConfig;
use crate::config::GlobalConfig;
use crate::config::RemoteAuditConfig;
use crate::manifest::ManifestAction;
use crate::manifest::ManifestScope;
use crate::secrets::detect_agent_id;
use crate::secrets::running_as_agent;

/// CLI value enum for `--agent-access` / `--agent-policy` on `monosecret cloud init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliAgentPolicy {
	/// Block `get`, `export`, and `env` for coding agents; allow only `monosecret run`.
	#[value(name = "run_only", alias = "run-only")]
	RunOnly,
	/// Permit all secret-access commands for coding agents (subject to `require_reason`).
	Allow,
}

impl From<CliAgentPolicy> for AgentAccessPolicy {
	fn from(value: CliAgentPolicy) -> Self {
		match value {
			CliAgentPolicy::RunOnly => Self::RunOnly,
			CliAgentPolicy::Allow => Self::Allow,
		}
	}
}

#[derive(Subcommand)]
pub(crate) enum CloudAction {
	/// Configure Monosecret defaults, audit persistence, and agent guardrails for a cloud environment
	Init {
		/// Cloud environment label recorded in audit events (e.g. claude-cloud, antigravity, cursor-cloud, codex-cloud)
		#[arg(long = "env")]
		environment: Option<String>,
		/// Default provider URI (e.g. <onepassword+token://CloudAgents>)
		#[arg(short, long)]
		provider: Option<String>,
		/// Shorthand for `--provider onepassword+token://<VAULT>`
		#[arg(long, conflicts_with = "provider")]
		vault: Option<String>,
		/// Default profile to use (e.g. ci or cloud)
		#[arg(short = 'P', long)]
		profile: Option<String>,
		/// Remote HTTPS webhook URL for persisting audit logs off ephemeral cloud VMs
		#[arg(long)]
		audit_url: Option<String>,
		/// Fail secret access if the remote audit webhook cannot be reached
		#[arg(long)]
		audit_fail_closed: bool,
		/// Agent raw-secret access policy (`run_only` blocks get/export/env for agents; `allow` permits them)
		#[arg(long = "agent-access", alias = "agent-policy", value_enum)]
		agent_access: Option<CliAgentPolicy>,
		/// Download and install the official 1Password CLI (`op`) into Monosecret's managed bin directory
		#[arg(long)]
		install_op: bool,
		/// 1Password CLI version to install when `--install-op` is set
		#[arg(long)]
		op_version: Option<String>,
		/// Expected lowercase SHA-256 hex digest for the downloaded 1Password CLI zip archive
		#[arg(long)]
		op_sha256: Option<String>,
		/// Allow downloading 1Password CLI from a custom mirror without a SHA-256 checksum
		#[arg(long)]
		allow_unverified: bool,
	},
	/// Inspect cloud environment readiness, audit configuration, provider tooling, and declared project actions (value-free)
	Doctor {
		/// Emit the diagnostic report as JSON
		#[arg(long)]
		json: bool,
	},
	/// Download and install the official 1Password CLI (`op`) into ~/.local/share/monosecret/bin/op
	InstallOp {
		/// 1Password CLI version to install (defaults to pinned v2 release or `MONOSECRET_OP_VERSION`)
		#[arg(long)]
		version: Option<String>,
		/// Expected lowercase SHA-256 hex digest of the downloaded zip archive
		#[arg(long)]
		sha256: Option<String>,
		/// Allow downloading from a custom mirror without a SHA-256 checksum
		#[arg(long)]
		allow_unverified: bool,
	},
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorReport {
	cloud_env: Option<String>,
	agent: Option<String>,
	is_agent: bool,
	policies: DoctorPolicies,
	audit: DoctorAudit,
	onepassword: DoctorOnePassword,
	#[serde(skip_serializing_if = "Option::is_none")]
	project: Option<DoctorProject>,
	warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorPolicies {
	agent_access: &'static str,
	output_redaction: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
struct DoctorAudit {
	enabled: bool,
	local_path: Option<String>,
	remote_url: Option<String>,
	remote_token_set: bool,
	remote_hmac_set: bool,
	fail_closed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorOnePassword {
	service_account_token_set: bool,
	op_binary: Option<String>,
	op_installed: bool,
	op_version: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorProject {
	name: String,
	profiles: Vec<String>,
	scopes: BTreeMap<String, ManifestScope>,
	actions: BTreeMap<String, ManifestAction>,
}

pub(crate) fn run(action: CloudAction, file: Option<&Path>) -> Result<()> {
	match action {
		CloudAction::Init {
			environment,
			provider,
			vault,
			profile,
			audit_url,
			audit_fail_closed,
			agent_access,
			install_op,
			op_version,
			op_sha256,
			allow_unverified,
		} => {
			run_init(
				environment,
				provider,
				vault,
				profile,
				audit_url,
				audit_fail_closed,
				agent_access.map(Into::into),
				install_op,
				op_version.as_deref(),
				op_sha256.as_deref(),
				allow_unverified,
			)
		}
		CloudAction::Doctor { json } => run_doctor(file, json),
		CloudAction::InstallOp {
			version,
			sha256,
			allow_unverified,
		} => run_install_op(version.as_deref(), sha256.as_deref(), allow_unverified),
	}
}

#[allow(clippy::too_many_arguments)]
fn run_init(
	environment: Option<String>,
	provider: Option<String>,
	vault: Option<String>,
	profile: Option<String>,
	audit_url: Option<String>,
	audit_fail_closed: bool,
	requested_agent_access: Option<AgentAccessPolicy>,
	install_op: bool,
	op_version: Option<&str>,
	op_sha256: Option<&str>,
	allow_unverified: bool,
) -> Result<()> {
	let mut global = GlobalConfig::load()?.unwrap_or_default();

	let existing_policy = global.cloud.as_ref().and_then(|c| c.agent_access);
	let env_policy = std::env::var("MONOSECRET_AGENT_POLICY")
		.ok()
		.and_then(|v| AgentAccessPolicy::parse_str(&v))
		.unwrap_or_default();
	let in_agent_context = running_as_agent()
		|| global
			.cloud
			.as_ref()
			.and_then(|c| c.environment.as_deref())
			.is_some();

	let agent_access = requested_agent_access
		.or(existing_policy)
		.unwrap_or(AgentAccessPolicy::RunOnly);

	if agent_access == AgentAccessPolicy::Allow
		&& (env_policy == AgentAccessPolicy::RunOnly
			|| (existing_policy == Some(AgentAccessPolicy::RunOnly) && in_agent_context))
	{
		return Err(MonosecretError::InvalidSpec(
			"cannot weaken agent_access from 'run_only' to 'allow' inside a cloud/agent session \
			 or while MONOSECRET_AGENT_POLICY=run_only is active"
				.to_string(),
		));
	}

	let resolved_provider = match (provider, vault) {
		(Some(provider_uri), _) => {
			let trimmed = provider_uri.trim();
			if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
				return Err(MonosecretError::InvalidSpec(
					"--provider cannot be empty or contain control characters".to_string(),
				));
			}
			Some(trimmed.to_string())
		}
		(None, Some(v)) => {
			let trimmed = v.trim();
			if trimmed.is_empty()
				|| trimmed.contains("://")
				|| trimmed.chars().any(char::is_control)
			{
				return Err(MonosecretError::InvalidSpec(format!(
					"invalid --vault '{trimmed}': expected a 1Password vault name (pass --provider for a full URI)"
				)));
			}
			Some(format!("onepassword+token://{trimmed}"))
		}
		(None, None) => None,
	};
	if let Some(provider_uri) = resolved_provider {
		global.defaults.provider = Some(provider_uri);
	}
	if let Some(profile_name) = profile {
		let trimmed = profile_name.trim();
		if trimmed.is_empty() {
			return Err(MonosecretError::InvalidSpec(
				"--profile cannot be empty".to_string(),
			));
		}
		global.defaults.profile = Some(trimmed.to_string());
	}

	let resolved_env = match environment {
		Some(raw) => {
			let trimmed = raw.trim();
			if trimmed.is_empty() {
				return Err(MonosecretError::InvalidSpec(
					"--env cannot be empty".to_string(),
				));
			}
			Some(trimmed.to_string())
		}
		None => cloud::detect_cloud_env(),
	};

	let cloud_cfg = global.cloud.get_or_insert_with(CloudConfig::default);
	if let Some(env_name) = resolved_env {
		cloud_cfg.environment = Some(env_name);
	}
	cloud_cfg.agent_access = Some(agent_access);

	if let Some(url) = audit_url {
		let validated = cloud::validate_remote_endpoint_url(&url, "--audit-url")?;
		let audit_cfg = global.audit.get_or_insert_with(AuditConfig::default);
		audit_cfg.enabled = true;
		let remote = audit_cfg
			.remote
			.get_or_insert_with(RemoteAuditConfig::default);
		remote.url = validated.to_string();
		remote.fail_closed |= audit_fail_closed;
	} else if audit_fail_closed {
		let audit_cfg = global.audit.get_or_insert_with(AuditConfig::default);
		if let Some(remote) = audit_cfg.remote.as_mut() {
			remote.fail_closed = true;
		}
	}

	global.save()?;
	let config_path = GlobalConfig::path()?;

	println!(
		"{} Configured Monosecret cloud environment in {}",
		"✓".green(),
		config_path.display().to_string().bold()
	);
	if let Some(env_name) = global.cloud.as_ref().and_then(|c| c.environment.as_deref()) {
		println!("  cloud env:     {env_name}");
	}
	if let Some(provider_uri) = global.defaults.provider.as_deref() {
		println!("  provider:      {}", redact_uri(provider_uri));
	}
	if let Some(profile_name) = global.defaults.profile.as_deref() {
		println!("  profile:       {profile_name}");
	}
	println!("  agent_access:  {}", agent_access.as_str());
	println!("  output mask:   always (automatic in `monosecret run`)");
	if let Some(remote) = global.audit.as_ref().and_then(|a| a.remote.as_ref()) {
		println!(
			"  remote audit:  {} (fail_closed={})",
			redact_uri(&remote.url),
			remote.fail_closed
		);
	}

	if install_op {
		run_install_op(op_version, op_sha256, allow_unverified)?;
	}

	Ok(())
}

fn run_install_op(
	version: Option<&str>,
	sha256: Option<&str>,
	allow_unverified: bool,
) -> Result<()> {
	let dest = cloud::install_op_cli(version, sha256, allow_unverified)?;
	let detected_version = probe_op_version(&dest.to_string_lossy());
	match detected_version {
		Some(ver) => {
			println!(
				"{} Installed 1Password CLI ({ver}) to {}",
				"✓".green(),
				dest.display().to_string().bold()
			);
		}
		None => {
			println!(
				"{} Installed 1Password CLI to {}",
				"✓".green(),
				dest.display().to_string().bold()
			);
		}
	}
	Ok(())
}

fn probe_op_version(op_bin: &str) -> Option<String> {
	let output = Command::new(op_bin).arg("--version").output().ok()?;
	if !output.status.success() {
		return None;
	}
	let ver = String::from_utf8_lossy(&output.stdout).trim().to_string();
	(!ver.is_empty()).then_some(ver)
}

fn detect_installed_op() -> (Option<String>, Option<String>) {
	if let Ok(explicit) = std::env::var("MONOSECRET_OPCLI_PATH")
		&& !explicit.is_empty()
	{
		let ver = probe_op_version(&explicit);
		return (Some(explicit), ver);
	}
	let is_wsl2 = crate::provider::onepassword::is_wsl2();
	let bin_name = if cfg!(windows) || is_wsl2 {
		"op.exe"
	} else {
		"op"
	};
	if let Some(on_path) = cloud::find_on_path(bin_name) {
		let path_str = on_path.to_string_lossy().into_owned();
		let ver = probe_op_version(&path_str);
		return (Some(path_str), ver);
	}
	if let Some(managed) = cloud::managed_op_path(is_wsl2)
		&& managed.is_file()
	{
		let path_str = managed.to_string_lossy().into_owned();
		let ver = probe_op_version(&path_str);
		return (Some(path_str), ver);
	}
	(None, None)
}

fn run_doctor(file: Option<&Path>, json: bool) -> Result<()> {
	let global = GlobalConfig::load()?.unwrap_or_default();
	let configured_cloud_env = global.cloud.as_ref().and_then(|c| c.environment.as_deref());
	let cloud_env = cloud::effective_cloud_env(configured_cloud_env);
	let agent = detect_agent_id().map(ToOwned::to_owned);
	let is_agent = cloud_env.is_some() || agent.is_some() || running_as_agent();

	let loaded_secrets = match file {
		Some(path) => Secrets::load_from(path).ok(),
		None => Secrets::load().ok(),
	};

	let agent_access = loaded_secrets.as_ref().map_or_else(
		|| {
			let global_policy = global
				.cloud
				.as_ref()
				.and_then(|c| c.agent_access)
				.unwrap_or_default();
			let env_policy = std::env::var("MONOSECRET_AGENT_POLICY")
				.ok()
				.and_then(|v| AgentAccessPolicy::parse_str(&v))
				.unwrap_or_default();
			global_policy.stricter(env_policy)
		},
		Secrets::effective_agent_access,
	);

	let audit_cfg = global.audit.clone().unwrap_or_default();
	let remote_cfg = audit_cfg.effective_remote();
	let remote_token_set = remote_cfg
		.as_ref()
		.and_then(|r| r.token_env.as_deref())
		.is_some_and(|env_name| std::env::var(env_name).is_ok_and(|v| !v.trim().is_empty()));
	let remote_hmac_set = remote_cfg
		.as_ref()
		.and_then(|r| r.hmac_secret_env.as_deref())
		.is_some_and(|env_name| std::env::var(env_name).is_ok_and(|v| !v.is_empty()));

	let service_account_token_set =
		std::env::var("OP_SERVICE_ACCOUNT_TOKEN").is_ok_and(|v| !v.trim().is_empty());
	let (op_binary, op_version) = detect_installed_op();
	let op_installed = op_binary.is_some();

	let project = loaded_secrets.as_ref().map(|secrets| {
		let manifest = secrets.manifest();
		DoctorProject {
			name: manifest.project.name,
			profiles: manifest.profiles.keys().cloned().collect(),
			scopes: manifest.scopes,
			actions: manifest.actions,
		}
	});

	let mut warnings = Vec::new();
	if service_account_token_set && !op_installed {
		warnings.push(
			"OP_SERVICE_ACCOUNT_TOKEN is set, but `op` CLI is not installed. Run `monosecret cloud install-op` or set MONOSECRET_AUTO_INSTALL_PROVIDERS=1."
				.to_string(),
		);
	}
	if let Some(remote) = &remote_cfg {
		if let Err(err) = cloud::validate_remote_endpoint_url(&remote.url, "[audit.remote].url") {
			warnings.push(err.to_string());
		}
		if !remote_token_set && !remote_hmac_set {
			warnings.push(
				"Remote audit URL is configured, but neither MONOSECRET_AUDIT_TOKEN nor MONOSECRET_AUDIT_HMAC_SECRET is set."
					.to_string(),
			);
		}
	} else if cloud_env.is_some() {
		warnings.push(
			"Running in an ephemeral cloud environment without remote audit persistence. Set MONOSECRET_AUDIT_URL or configure [audit.remote] so audit trails survive container teardown."
				.to_string(),
		);
	}
	if cloud_env.is_some() && agent_access != AgentAccessPolicy::RunOnly {
		warnings.push(
			"agent_access is 'allow' in a cloud environment. Consider setting MONOSECRET_AGENT_POLICY=run_only or running `monosecret cloud init --agent-policy run_only`."
				.to_string(),
		);
	}

	let report = DoctorReport {
		cloud_env,
		agent,
		is_agent,
		policies: DoctorPolicies {
			agent_access: agent_access.as_str(),
			output_redaction: "always",
		},
		audit: DoctorAudit {
			enabled: audit_cfg.enabled || remote_cfg.is_some(),
			local_path: audit_cfg.resolved_path().map(|p| p.display().to_string()),
			remote_url: remote_cfg.as_ref().map(|r| redact_uri(&r.url)),
			remote_token_set,
			remote_hmac_set,
			fail_closed: remote_cfg.as_ref().is_some_and(|r| r.fail_closed),
		},
		onepassword: DoctorOnePassword {
			service_account_token_set,
			op_binary,
			op_installed,
			op_version,
		},
		project,
		warnings,
	};

	if json {
		println!("{}", serde_json::to_string_pretty(&report)?);
		return Ok(());
	}

	println!("{}", "Monosecret Cloud Doctor".bold());
	println!(
		"  cloud env:        {}",
		report
			.cloud_env
			.as_deref()
			.unwrap_or("(not detected — set MONOSECRET_CLOUD_ENV or run `monosecret cloud init`)")
	);
	println!(
		"  agent session:    {}{}",
		if report.is_agent { "yes" } else { "no" },
		report
			.agent
			.as_deref()
			.map(|a| format!(" ({a})"))
			.unwrap_or_default()
	);
	println!(
		"  policies:         agent_access={}  output_redaction={}",
		report.policies.agent_access, report.policies.output_redaction
	);
	println!(
		"  local audit:      {}",
		report.audit.local_path.as_deref().unwrap_or("(disabled)")
	);
	println!(
		"  remote audit:     {}",
		match &report.audit.remote_url {
			Some(url) =>
				format!(
					"{url} (bearer={}, hmac={}, fail_closed={})",
					report.audit.remote_token_set,
					report.audit.remote_hmac_set,
					report.audit.fail_closed
				),
			None => "(not configured)".to_string(),
		}
	);
	println!(
		"  1Password token:  {}",
		if report.onepassword.service_account_token_set {
			"set (OP_SERVICE_ACCOUNT_TOKEN)".green().to_string()
		} else {
			"not set".dimmed().to_string()
		}
	);
	println!(
		"  1Password CLI:    {}",
		match (
			&report.onepassword.op_binary,
			&report.onepassword.op_version
		) {
			(Some(bin), Some(ver)) => format!("{bin} (v{ver})"),
			(Some(bin), None) => bin.clone(),
			(None, _) => "not installed (`monosecret cloud install-op`)".to_string(),
		}
	);

	if let Some(proj) = &report.project {
		println!();
		println!("  project:          {}", proj.name.bold());
		if !proj.actions.is_empty() {
			println!("  declared actions:");
			for (name, action) in &proj.actions {
				let mut details = Vec::new();
				if let Some(p) = &action.profile {
					details.push(format!("profile={p}"));
				}
				if let Some(s) = &action.scope {
					details.push(format!("scope={s}"));
				}
				if !action.groups.is_empty() {
					details.push(format!("groups={}", action.groups.join(",")));
				}
				let suffix = if details.is_empty() {
					String::new()
				} else {
					format!(" [{}]", details.join(", "))
				};
				println!("    - {}: {}{}", name.cyan(), action.description, suffix);
				if let Some(cmd) = &action.command {
					println!(
						"      default: monosecret run --action {name}  ({})",
						cmd.join(" ")
					);
				}
			}
		}
	}

	if !report.warnings.is_empty() {
		println!();
		for warning in &report.warnings {
			println!("  {} {warning}", "warning:".yellow());
		}
	}

	Ok(())
}
