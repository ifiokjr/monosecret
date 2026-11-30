#![cfg(all(feature = "cli", unix))]
#![allow(clippy::indexing_slicing)] // test fixtures: indexing is the assertion

use std::io::Read;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::Mutex;

use data_encoding::HEXLOWER;
use sha2::Digest as _;
use sha2::Sha256;

fn monosecret_bin() -> &'static str {
	env!("CARGO_BIN_EXE_monosecret")
}

fn write_project(dir: &Path, toml: &str, dotenv: &str) {
	std::fs::write(dir.join("monosecret.toml"), toml).unwrap();
	std::fs::write(dir.join(".env"), dotenv).unwrap();
}

fn base_cmd(home: &Path, workdir: &Path) -> Command {
	let mut cmd = Command::new(monosecret_bin());
	cmd.current_dir(workdir)
		.env("HOME", home)
		.env("XDG_CONFIG_HOME", home.join(".config"))
		.env("XDG_STATE_HOME", home.join(".local/state"))
		.env("XDG_DATA_HOME", home.join(".local/share"))
		.env("XDG_CACHE_HOME", home.join(".cache"))
		.env_remove("MONOSECRET_CLOUD_ENV")
		.env_remove("MONOSECRET_AGENT")
		.env_remove("MONOSECRET_AGENT_POLICY")
		.env_remove("MONOSECRET_AUDIT_URL")
		.env_remove("MONOSECRET_AUDIT_TOKEN")
		.env_remove("MONOSECRET_AUDIT_HMAC_SECRET")
		.env_remove("MONOSECRET_AUDIT_FAIL_CLOSED")
		.env_remove("MONOSECRET_PROVIDER")
		.env_remove("MONOSECRET_PROFILE")
		.env_remove("MONOSECRET_SCOPE")
		.env_remove("MONOSECRET_REASON")
		.env_remove("CLAUDE_CODE_REMOTE")
		.env_remove("CLAUDE_CLOUD")
		.env_remove("CLAUDE_CODE_CONTAINER_ID")
		.env_remove("CLAUDECODE")
		.env_remove("CLAUDE_CODE_ENTRYPOINT")
		.env_remove("ANTIGRAVITY_CLOUD")
		.env_remove("ANTIGRAVITY_SESSION_ID")
		.env_remove("ANTIGRAVITY_AGENT")
		.env_remove("JETSKI_CONVERSATION_ID")
		.env_remove("CURSOR_CLOUD")
		.env_remove("CURSOR_BACKGROUND_AGENT")
		.env_remove("CURSOR_SANDBOX")
		.env_remove("CURSOR_AGENT")
		.env_remove("CODEX_CLOUD")
		.env_remove("OPENAI_CODEX_CLOUD")
		.env_remove("CODEX_SANDBOX")
		.env_remove("CODEX_CI")
		.env_remove("GEMINI_CLI")
		.env_remove("OPENCODE")
		.env_remove("OP_SERVICE_ACCOUNT_TOKEN");
	cmd
}

const SAMPLE_MANIFEST: &str = r#"
[project]
name = "cloud-demo"
revision = "1.0"
require_reason = "agents"
agent_access = "run_only"

[providers]
local = "dotenv://.env"

[profiles.ci]
NPM_TOKEN = { description = "npm publish token", providers = ["local"] }
OTHER_SECRET = { description = "unrelated secret", providers = ["local"] }

[scopes.npm-publish]
description = "Secrets needed to publish to npm"
secrets = ["NPM_TOKEN"]

[actions.npm-publish]
description = "Publish packages to the npm registry"
profile = "ci"
scope = "npm-publish"
command = ["npm", "publish", "--access", "public"]

[actions.npm-publish-custom]
description = "Scoped npm-publish action without a pinned command"
profile = "ci"
scope = "npm-publish"
"#;

const SAMPLE_DOTENV: &str =
	"NPM_TOKEN=npm_SuperSecretPublishToken12345\nOTHER_SECRET=other_secret_do_not_expose_999\n";

#[test]
fn cloud_init_and_doctor_json_surface_policies_and_actions_without_secrets() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	let init_out = base_cmd(home.path(), project.path())
		.args([
			"cloud",
			"init",
			"--env",
			"antigravity",
			"--vault",
			"CloudAgents",
			"--profile",
			"ci",
			"--audit-url",
			"https://audit.example.com/v1/events",
			"--audit-fail-closed",
			"--agent-policy",
			"run_only",
		])
		.output()
		.unwrap();
	assert!(
		init_out.status.success(),
		"init failed: {}",
		String::from_utf8_lossy(&init_out.stderr)
	);

	let doctor_out = base_cmd(home.path(), project.path())
		.args(["cloud", "doctor", "--json"])
		.env("OP_SERVICE_ACCOUNT_TOKEN", "ops_fake_token_for_test")
		.output()
		.unwrap();
	assert!(
		doctor_out.status.success(),
		"doctor failed: {}",
		String::from_utf8_lossy(&doctor_out.stderr)
	);

	let stdout = String::from_utf8(doctor_out.stdout).unwrap();
	assert!(!stdout.contains("ops_fake_token_for_test"));
	assert!(!stdout.contains("npm_SuperSecretPublishToken12345"));

	let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
	assert_eq!(report["cloudEnv"], "antigravity");
	assert_eq!(report["isAgent"], true);
	assert_eq!(report["policies"]["agentAccess"], "run_only");
	assert_eq!(report["policies"]["outputRedaction"], "always");
	assert_eq!(
		report["audit"]["remoteUrl"],
		"https://audit.example.com/v1/events"
	);
	assert_eq!(report["audit"]["failClosed"], true);
	assert_eq!(report["onepassword"]["serviceAccountTokenSet"], true);
	assert_eq!(report["project"]["name"], "cloud-demo");
	assert_eq!(
		report["project"]["actions"]["npm-publish"]["description"],
		"Publish packages to the npm registry"
	);
	assert_eq!(
		report["project"]["actions"]["npm-publish"]["scope"],
		"npm-publish"
	);
	assert_eq!(
		report["project"]["actions"]["npm-publish"]["command"],
		serde_json::json!(["npm", "publish", "--access", "public"])
	);
	assert_eq!(
		report["project"]["scopes"]["npm-publish"]["description"],
		"Secrets needed to publish to npm"
	);
}

#[test]
fn cloud_init_rejects_weakening_run_only_policy_inside_cloud_session() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	let init_out = base_cmd(home.path(), project.path())
		.args([
			"cloud",
			"init",
			"--env",
			"antigravity",
			"--agent-policy",
			"run_only",
		])
		.output()
		.unwrap();
	assert!(init_out.status.success());

	let weaken = base_cmd(home.path(), project.path())
		.args(["cloud", "init", "--agent-policy", "allow"])
		.output()
		.unwrap();
	assert!(!weaken.status.success());
	let stderr = String::from_utf8_lossy(&weaken.stderr);
	assert!(
		stderr.contains("cannot weaken agent_access"),
		"unexpected stderr: {stderr}"
	);
}

#[test]
fn run_action_injects_scoped_secret_strips_excluded_and_masks_stdout_and_stderr() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	let out = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "antigravity")
		.args([
			"--reason",
			"Initial publish of @org/pkg v0.1.0",
			"run",
			"--action",
			"npm-publish-custom",
			"--",
			"sh",
			"-c",
			r#"printf 'len=%s token=%s other=%s\n' "${#NPM_TOKEN}" "$NPM_TOKEN" "${OTHER_SECRET:-unset}"; printf 'err=%s\n' "$NPM_TOKEN" >&2"#,
		])
		.output()
		.unwrap();

	assert!(
		out.status.success(),
		"run failed: {}",
		String::from_utf8_lossy(&out.stderr)
	);

	let stdout = String::from_utf8_lossy(&out.stdout);
	let stderr = String::from_utf8_lossy(&out.stderr);
	assert!(
		stdout.contains("len=32 token=[REDACTED] other=unset"),
		"unexpected stdout: {stdout}"
	);
	assert!(
		stderr.contains("err=[REDACTED]"),
		"unexpected stderr: {stderr}"
	);
	assert!(!stdout.contains("npm_SuperSecretPublishToken12345"));
	assert!(!stderr.contains("npm_SuperSecretPublishToken12345"));
	assert!(!stdout.contains("other_secret_do_not_expose_999"));
}

#[test]
fn run_action_uses_declared_default_command_without_trailing_args() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	let marker = project.path().join("default-cmd-ran");
	let manifest = format!(
		r#"
[project]
name = "default-cmd-demo"
revision = "1.0"
require_reason = "agents"
agent_access = "run_only"

[providers]
local = "dotenv://.env"

[profiles.ci]
NPM_TOKEN = {{ description = "npm publish token", providers = ["local"] }}

[scopes.npm-publish]
description = "Secrets needed to publish to npm"
secrets = ["NPM_TOKEN"]

[actions.emit-marker]
description = "Execute default command argv without a shell"
profile = "ci"
scope = "npm-publish"
command = ["sh", "-c", "printf '%s' \"$NPM_TOKEN\" > '{}' && printf '%s' \"$NPM_TOKEN\""]
"#,
		marker.display()
	);
	write_project(project.path(), &manifest, SAMPLE_DOTENV);

	let out = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "antigravity")
		.args([
			"--reason",
			"Run declared action default command",
			"run",
			"--action",
			"emit-marker",
		])
		.output()
		.unwrap();

	assert!(
		out.status.success(),
		"run --action failed: {}",
		String::from_utf8_lossy(&out.stderr)
	);
	assert_eq!(
		std::fs::read_to_string(&marker).unwrap(),
		"npm_SuperSecretPublishToken12345"
	);
	assert_eq!(String::from_utf8_lossy(&out.stdout), "[REDACTED]");
}

#[test]
fn run_only_policy_blocks_get_export_and_env_for_cloud_agents_and_cannot_be_weakened_by_repo() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	// Repo explicitly attempts `agent_access = "allow"`, but cloud env locks
	// `MONOSECRET_AGENT_POLICY=run_only`. Strictest policy must win.
	let permissive_repo =
		SAMPLE_MANIFEST.replace("agent_access = \"run_only\"", "agent_access = \"allow\"");
	write_project(project.path(), &permissive_repo, SAMPLE_DOTENV);

	for args in [
		vec!["--reason", "inspect", "get", "--profile", "ci", "NPM_TOKEN"],
		vec!["--reason", "inspect", "export", "--profile", "ci"],
		vec![
			"--reason",
			"inspect",
			"export",
			"--profile",
			"ci",
			"--include",
			"NPM_TOKEN",
		],
		vec!["--reason", "inspect", "env", "--profile", "ci"],
	] {
		let out = base_cmd(home.path(), project.path())
			.env("MONOSECRET_CLOUD_ENV", "claude-cloud")
			.env("MONOSECRET_AGENT_POLICY", "run_only")
			.args(&args)
			.output()
			.unwrap();

		assert!(
			!out.status.success(),
			"expected {args:?} to be blocked by run_only policy"
		);
		let stdout = String::from_utf8_lossy(&out.stdout);
		let stderr = String::from_utf8_lossy(&out.stderr);
		assert!(
			!stdout.contains("npm_SuperSecretPublishToken12345"),
			"raw secret leaked on stdout for {args:?}"
		);
		assert!(
			stderr.contains("agent_access = \"run_only\""),
			"expected helpful run_only error in stderr for {args:?}, got: {stderr}"
		);
	}

	// Verify blocked attempts were written to the local audit log with cloud_env.
	let log_path = home.path().join(".local/state/monosecret/audit.log");
	let contents = std::fs::read_to_string(&log_path).unwrap();
	let blocked_count = contents
		.lines()
		.filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
		.filter(|entry| {
			entry["error_kind"] == "agent_raw_access_blocked"
				&& entry["actor"]["cloud_env"] == "claude-cloud"
				&& entry["environment"]["cloud_env"] == "claude-cloud"
		})
		.count();
	assert_eq!(
		blocked_count, 4,
		"expected 4 audited blocks in:\n{contents}"
	);
}

#[derive(Debug, Default)]
struct CapturedHttpRequest {
	headers: Vec<(String, String)>,
	body: String,
}

struct MockAuditServer {
	url: String,
	captured: Arc<Mutex<Vec<CapturedHttpRequest>>>,
	stop: Arc<std::sync::atomic::AtomicBool>,
	handle: Option<std::thread::JoinHandle<()>>,
}

impl MockAuditServer {
	fn spawn(status_code: u16) -> Self {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		listener.set_nonblocking(true).unwrap();
		let addr = listener.local_addr().unwrap();
		let captured = Arc::new(Mutex::new(Vec::new()));
		let captured_clone = Arc::clone(&captured);
		let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let stop_clone = Arc::clone(&stop);

		let handle = std::thread::spawn(move || {
			while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
				let mut stream = match listener.accept() {
					Ok((stream, _)) => stream,
					Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
						std::thread::sleep(std::time::Duration::from_millis(5));
						continue;
					}
					Err(_) => break,
				};
				let _ = stream.set_nonblocking(false);
				let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
				let mut raw = Vec::new();
				let mut buf = [0u8; 4096];
				let mut content_length = 0usize;
				let mut header_end = None;

				while let Ok(n) = stream.read(&mut buf) {
					if n == 0 {
						break;
					}
					raw.extend_from_slice(&buf[..n]);
					if header_end.is_none()
						&& let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
					{
						header_end = Some(pos + 4);
						let head = String::from_utf8_lossy(&raw[..pos]);
						for line in head.lines().skip(1) {
							if let Some((k, v)) = line.split_once(':')
								&& k.eq_ignore_ascii_case("content-length")
							{
								content_length = v.trim().parse().unwrap_or(0);
							}
						}
					}
					if let Some(end) = header_end
						&& raw.len() >= end + content_length
					{
						break;
					}
				}

				if let Some(end) = header_end {
					let head = String::from_utf8_lossy(&raw[..end - 4]);
					let headers = head
						.lines()
						.skip(1)
						.filter_map(|line| {
							let (k, v) = line.split_once(':')?;
							Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
						})
						.collect();
					let body = String::from_utf8_lossy(&raw[end..]).to_string();
					captured_clone
						.lock()
						.unwrap()
						.push(CapturedHttpRequest { headers, body });
				}

				let response = format!(
					"HTTP/1.1 {status_code} OK\r\nContent-Length: 11\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
				);
				let _ = stream.write_all(response.as_bytes());
				let _ = stream.flush();
			}
		});

		Self {
			url: format!("http://{addr}/v1/events"),
			captured,
			stop,
			handle: Some(handle),
		}
	}

	fn finish(mut self) -> Vec<CapturedHttpRequest> {
		self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
		if let Some(handle) = self.handle.take() {
			let _ = handle.join();
		}
		std::mem::take(&mut *self.captured.lock().unwrap())
	}
}

#[test]
fn remote_audit_webhook_delivers_signed_cloud_events_and_enforces_fail_closed() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	// 1. Happy path: remote endpoint accepts events.
	let server = MockAuditServer::spawn(202);
	let hmac_secret = "super-test-hmac-key";

	let out = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "cursor-cloud")
		.env("MONOSECRET_AUDIT_URL", &server.url)
		.env("MONOSECRET_AUDIT_TOKEN", "audit_tok_123")
		.env("MONOSECRET_AUDIT_HMAC_SECRET", hmac_secret)
		.env("MONOSECRET_AUDIT_FAIL_CLOSED", "true")
		.args([
			"--reason",
			"Remote webhook audit verification",
			"run",
			"--action",
			"npm-publish-custom",
			"--",
			"true",
		])
		.output()
		.unwrap();

	let requests = server.finish();
	assert!(
		out.status.success(),
		"expected webhook run to succeed, stderr: {}",
		String::from_utf8_lossy(&out.stderr)
	);

	assert!(
		!requests.is_empty(),
		"expected at least one audit event delivered to webhook"
	);

	let run_req = requests
		.iter()
		.find(|req| {
			serde_json::from_str::<serde_json::Value>(&req.body).is_ok_and(|v| v["action"] == "run")
		})
		.expect("expected a run audit event");

	assert!(
		run_req
			.headers
			.iter()
			.any(|(k, v)| k == "authorization" && v == "Bearer audit_tok_123"),
		"missing bearer header: {:?}",
		run_req.headers
	);

	// Verify HMAC-SHA256 signature matches exact JSON body bytes.
	let sig_header = run_req
		.headers
		.iter()
		.find(|(k, _)| k == "x-monosecret-signature-256")
		.map(|(_, v)| v.as_str())
		.expect("missing X-Monosecret-Signature-256 header");
	let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, hmac_secret.as_bytes());
	let expected_sig = format!(
		"sha256={}",
		HEXLOWER.encode(aws_lc_rs::hmac::sign(&key, run_req.body.as_bytes()).as_ref())
	);
	assert_eq!(sig_header, expected_sig);

	let parsed: serde_json::Value = serde_json::from_str(&run_req.body).unwrap();
	assert_eq!(parsed["actor"]["cloud_env"], "cursor-cloud");
	assert_eq!(parsed["environment"]["cloud_env"], "cursor-cloud");
	assert_eq!(parsed["declared_action"], "npm-publish-custom");
	assert_eq!(parsed["reason"], "Remote webhook audit verification");
	assert_eq!(parsed["keys"], serde_json::json!(["NPM_TOKEN"]));
	assert!(!run_req.body.contains("npm_SuperSecretPublishToken12345"));

	// 2. Fail-closed path: remote endpoint returns HTTP 500 -> command MUST NOT run.
	let fail_server = MockAuditServer::spawn(500);
	let marker = project.path().join("should-not-exist");
	let fail_out = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "cursor-cloud")
		.env("MONOSECRET_AUDIT_URL", &fail_server.url)
		.env("MONOSECRET_AUDIT_FAIL_CLOSED", "true")
		.args([
			"--reason",
			"Should be blocked by fail-closed audit",
			"run",
			"--action",
			"npm-publish-custom",
			"--",
			"touch",
			marker.to_str().unwrap(),
		])
		.output()
		.unwrap();

	let _ = fail_server.finish();
	assert!(
		!fail_out.status.success(),
		"expected fail-closed run to fail"
	);
	assert!(
		!marker.exists(),
		"child command must not execute when fail-closed remote audit fails"
	);
}

#[test]
fn cloud_install_op_downloads_verifies_sha256_and_registers_managed_binary() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	let mirror = tempfile::tempdir().unwrap();
	let managed_bin = tempfile::tempdir().unwrap();

	let arch = match std::env::consts::ARCH {
		"x86_64" => "amd64",
		"aarch64" => "arm64",
		other => other,
	};
	let os = match std::env::consts::OS {
		"linux" => "linux",
		"macos" => "darwin",
		other => other,
	};

	let ver_dir = mirror.path().join("v2.99.0");
	std::fs::create_dir_all(&ver_dir).unwrap();

	let fake_op_src = mirror.path().join("op");
	std::fs::write(&fake_op_src, "#!/bin/sh\necho 2.99.0-test\n").unwrap();

	let zip_path = ver_dir.join(format!("op_{os}_{arch}_v2.99.0.zip"));
	let py = Command::new("python3")
		.args([
			"-c",
			"import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], 'w'); z.write(sys.argv[2], 'op'); z.close()",
		])
		.arg(&zip_path)
		.arg(&fake_op_src)
		.status()
		.unwrap();
	assert!(py.success(), "python3 failed to create test zip");

	let zip_bytes = std::fs::read(&zip_path).unwrap();
	let expected_sha = HEXLOWER.encode(&Sha256::digest(&zip_bytes));
	let base_url = format!("file://{}", mirror.path().display());

	// Wrong checksum must be rejected.
	let bad = base_cmd(home.path(), project.path())
		.env("MONOSECRET_OP_DOWNLOAD_BASE_URL", &base_url)
		.env("MONOSECRET_MANAGED_BIN_DIR", managed_bin.path())
		.args([
			"cloud",
			"install-op",
			"--version",
			"2.99.0",
			"--sha256",
			"0000000000000000000000000000000000000000000000000000000000000000",
		])
		.output()
		.unwrap();
	assert!(!bad.status.success(), "bad sha256 should fail");
	assert!(!managed_bin.path().join("op").exists());

	// Custom mirror without checksum or --allow-unverified must be rejected.
	let unverified = base_cmd(home.path(), project.path())
		.env("MONOSECRET_OP_DOWNLOAD_BASE_URL", &base_url)
		.env("MONOSECRET_MANAGED_BIN_DIR", managed_bin.path())
		.args(["cloud", "install-op", "--version", "2.99.0"])
		.output()
		.unwrap();
	assert!(
		!unverified.status.success(),
		"custom mirror without --sha256 or --allow-unverified must fail"
	);
	assert!(!managed_bin.path().join("op").exists());

	// Valid checksum installs managed `op` binary.
	let ok = base_cmd(home.path(), project.path())
		.env("MONOSECRET_OP_DOWNLOAD_BASE_URL", &base_url)
		.env("MONOSECRET_MANAGED_BIN_DIR", managed_bin.path())
		.args([
			"cloud",
			"install-op",
			"--version",
			"2.99.0",
			"--sha256",
			&expected_sha,
		])
		.output()
		.unwrap();
	assert!(
		ok.status.success(),
		"install-op failed: {}",
		String::from_utf8_lossy(&ok.stderr)
	);
	assert!(managed_bin.path().join("op").is_file());

	// Doctor finds the managed binary even with empty PATH for `op`.
	let doctor = base_cmd(home.path(), project.path())
		.env("MONOSECRET_MANAGED_BIN_DIR", managed_bin.path())
		.env("PATH", "/usr/bin:/bin")
		.args(["cloud", "doctor", "--json"])
		.output()
		.unwrap();
	assert!(doctor.status.success());
	let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
	assert_eq!(report["onepassword"]["opInstalled"], true);
	assert_eq!(report["onepassword"]["opVersion"], "2.99.0-test");
}

#[test]
fn run_only_blocks_action_command_override_and_scrubs_bootstrap_env_vars() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	// 1. Overriding a pinned `action.command` under `run_only` in an agent/cloud
	// session must be blocked and audited.
	let marker = project.path().join("override-ran");
	let blocked = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "claude-cloud")
		.args([
			"--reason",
			"Attempt action command override",
			"run",
			"--action",
			"npm-publish",
			"--",
			"touch",
			marker.to_str().unwrap(),
		])
		.output()
		.unwrap();
	assert!(!blocked.status.success());
	assert!(
		!marker.exists(),
		"overridden command must not run when blocked"
	);
	let stderr = String::from_utf8_lossy(&blocked.stderr);
	assert!(
		stderr.contains("Overriding pinned command for action 'npm-publish' is blocked"),
		"unexpected stderr: {stderr}"
	);

	// 2. Bootstrap/audit env vars must be scrubbed from `monosecret run` child
	// environments unless explicitly admitted as secrets.
	let scrub_out = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "antigravity")
		.env("OP_SERVICE_ACCOUNT_TOKEN", "ops_bootstrap_leak_check")
		.env("MONOSECRET_AUDIT_TOKEN", "audit_bearer_leak_check")
		.env("MONOSECRET_AUDIT_HMAC_SECRET", "audit_hmac_leak_check")
		.env("MONOSECRET_OP_DOWNLOAD_BASE_URL", "https://mirror.example")
		.env("MONOSECRET_AUTO_INSTALL_PROVIDERS", "1")
		.env("MONOSECRET_MANAGED_BIN_DIR", "/tmp/custom-bin")
		.args([
			"--reason",
			"Verify child env scrubbing",
			"run",
			"--profile",
			"ci",
			"--scope",
			"npm-publish",
			"--",
			"sh",
			"-c",
			concat!(
				"printf 'op=%s;tok=%s;hmac=%s;mirror=%s;auto=%s;bin=%s;npm=%s'",
				" \"${OP_SERVICE_ACCOUNT_TOKEN:-unset}\"",
				" \"${MONOSECRET_AUDIT_TOKEN:-unset}\"",
				" \"${MONOSECRET_AUDIT_HMAC_SECRET:-unset}\"",
				" \"${MONOSECRET_OP_DOWNLOAD_BASE_URL:-unset}\"",
				" \"${MONOSECRET_AUTO_INSTALL_PROVIDERS:-unset}\"",
				" \"${MONOSECRET_MANAGED_BIN_DIR:-unset}\"",
				" \"${NPM_TOKEN:-unset}\""
			),
		])
		.output()
		.unwrap();
	assert!(
		scrub_out.status.success(),
		"run failed: {}",
		String::from_utf8_lossy(&scrub_out.stderr)
	);
	let stdout = String::from_utf8_lossy(&scrub_out.stdout);
	assert_eq!(
		stdout,
		"op=unset;tok=unset;hmac=unset;mirror=unset;auto=unset;bin=unset;npm=[REDACTED]"
	);
}

#[test]
fn cloud_init_preserves_existing_agent_access_and_monotonic_remote_audit() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	let permissive_manifest =
		SAMPLE_MANIFEST.replace("agent_access = \"run_only\"", "agent_access = \"allow\"");
	write_project(project.path(), &permissive_manifest, SAMPLE_DOTENV);

	// Initial `cloud init --agent-access allow` sets allow; re-running without
	// `--agent-access` must preserve `allow`, not reset to `run_only`.
	let init_allow = base_cmd(home.path(), project.path())
		.args([
			"cloud",
			"init",
			"--env",
			"antigravity",
			"--agent-access",
			"allow",
			"--audit-url",
			"http://127.0.0.1:9/configured",
			"--audit-fail-closed",
		])
		.output()
		.unwrap();
	assert!(
		init_allow.status.success(),
		"stderr: {}",
		String::from_utf8_lossy(&init_allow.stderr)
	);

	let reinit = base_cmd(home.path(), project.path())
		.args(["cloud", "init", "--profile", "ci"])
		.output()
		.unwrap();
	assert!(
		reinit.status.success(),
		"stderr: {}",
		String::from_utf8_lossy(&reinit.stderr)
	);

	let global_cfg =
		std::fs::read_to_string(home.path().join(".config/monosecret/config.toml")).unwrap();
	assert!(
		global_cfg.contains("agent_access = \"allow\""),
		"re-running cloud init without --agent-access must preserve allow:\n{global_cfg}"
	);

	let doctor = base_cmd(home.path(), project.path())
		// Attempt to divert remote audit URL via env var; configured URL must win.
		.env("MONOSECRET_AUDIT_URL", "http://127.0.0.1:9/diverted")
		.args(["cloud", "doctor", "--json"])
		.output()
		.unwrap();
	assert!(doctor.status.success());
	let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
	assert_eq!(report["policies"]["agentAccess"], "allow");
	assert_eq!(
		report["audit"]["remoteUrl"],
		"http://127.0.0.1:9/configured"
	);
	assert_eq!(report["audit"]["failClosed"], true);

	// Fail-closed failure must not write a phantom local audit entry.
	let audit_log = home.path().join(".local/state/monosecret/audit.log");
	let _ = std::fs::remove_file(&audit_log);
	let failed_run = base_cmd(home.path(), project.path())
		.args([
			"--reason",
			"Fail-closed atomic check",
			"run",
			"--action",
			"npm-publish-custom",
			"--",
			"true",
		])
		.output()
		.unwrap();
	assert!(!failed_run.status.success());
	let log_after = std::fs::read_to_string(&audit_log).unwrap_or_default();
	assert!(
		!log_after.contains("Fail-closed atomic check"),
		"failed fail-closed remote event must not commit a local entry: {log_after}"
	);
}

#[test]
fn run_only_blocks_serve_and_programmatic_reads_in_cloud_sessions() {
	let home = tempfile::tempdir().unwrap();
	let project = tempfile::tempdir().unwrap();
	write_project(project.path(), SAMPLE_MANIFEST, SAMPLE_DOTENV);

	// `monosecret serve` initialize must reject under `run_only` in a cloud session.
	let mut child = base_cmd(home.path(), project.path())
		.env("MONOSECRET_CLOUD_ENV", "claude-cloud")
		.arg("serve")
		.stdin(std::process::Stdio::piped())
		.stdout(std::process::Stdio::piped())
		.stderr(std::process::Stdio::piped())
		.spawn()
		.unwrap();

	let deadline_ms = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_millis()
		.saturating_add(30_000) as u64;
	let init_req = serde_json::json!({
		"jsonrpc": "2.0",
		"id": 1,
		"method": "rpc.initialize",
		"_meta": { "deadline_unix_ms": deadline_ms },
		"params": {
			"protocol": "monosecret.resolver",
			"versions": [1],
			"client": { "name": "test-client", "version": "1.0.0" },
			"limits": { "max_frame_bytes": 32768, "max_in_flight": 4 },
			"application": {
				"manifest": { "kind": "path", "path": project.path().join("monosecret.toml") },
				"provider": null,
				"profile": "ci",
				"scope": null,
				"reason": "agent test"
			}
		}
	});
	let mut line = serde_json::to_string(&init_req).unwrap();
	line.push('\n');
	let mut stdin = child.stdin.take().unwrap();
	stdin.write_all(line.as_bytes()).unwrap();
	stdin.flush().unwrap();

	let mut stdout_reader = std::io::BufReader::new(child.stdout.take().unwrap());
	let mut response_line = String::new();
	std::io::BufRead::read_line(&mut stdout_reader, &mut response_line).unwrap();
	drop(stdin);
	let output = child.wait_with_output().unwrap();
	assert!(
		response_line.contains("-32005") || response_line.contains("permission_denied"),
		"expected PermissionDenied RPC error on serve initialize, got response: {response_line}, stderr: {}",
		String::from_utf8_lossy(&output.stderr)
	);
	assert!(!response_line.contains("npm_SuperSecretPublishToken12345"));
}
