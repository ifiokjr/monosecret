#![allow(clippy::indexing_slicing)] // test fixtures: missing keys must fail loudly; panic-on-missing is the assertion

use std::fs;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;

use serde_json::Value;
use serde_json::json;
use tempfile::TempDir;

const CLI: &str = env!("CARGO_BIN_EXE_monosecret");
const CARGO: &str = env!("CARGO_BIN_EXE_cargo-credential-monosecret");
const TF: &str = env!("CARGO_BIN_EXE_terraform-credentials-monosecret");

struct Fixture(TempDir);

impl Fixture {
	fn new() -> Self {
		let home = TempDir::new().unwrap();
		fs::write(
			home.path().join("monosecret.toml"),
			"invalid project manifest",
		)
		.unwrap();
		let config = global_config_dir(home.path());
		fs::create_dir_all(&config).unwrap();
		fs::write(
			config.join("config.toml"),
			format!(
				"[defaults]\nprovider = 'file://{}'\n[audit]\npath = '{}'\n",
				forward_slashes(&home.path().join("store")),
				forward_slashes(&home.path().join("audit.log"))
			),
		)
		.unwrap();
		Self(home)
	}

	fn run(&self, exe: &str, args: &[&str], input: &str) -> Output {
		let home = self.0.path();
		let mut child = Command::new(exe)
			.args(args)
			.current_dir(home)
			.env("HOME", home)
			.env("USERPROFILE", home)
			.env("XDG_CONFIG_HOME", home.join("config"))
			.env("XDG_STATE_HOME", home.join("state"))
			.env("APPDATA", home.join("config"))
			.env("LOCALAPPDATA", home.join("state"))
			.env("CARGO_HOME", home.join(".cargo"))
			.env("TF_CLI_CONFIG_FILE", home.join(".terraformrc"))
			.env("AWS_CONFIG_FILE", home.join("aws-config"))
			.env("MONOSECRET_PROVIDER", "null")
			.env("MONOSECRET_FILE", home.join("monosecret.toml"))
			.env("MONOSECRET_PROFILE", "unused")
			.env("MONOSECRET_SCOPE", "unused")
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.stderr(Stdio::piped())
			.spawn()
			.unwrap();
		child
			.stdin
			.take()
			.unwrap()
			.write_all(input.as_bytes())
			.unwrap();
		child.wait_with_output().unwrap()
	}

	fn success(&self, exe: &str, args: &[&str], input: &str) -> String {
		let out = self.run(exe, args, input);
		assert!(
			out.status.success(),
			"{args:?} failed: {}",
			String::from_utf8_lossy(&out.stderr)
		);
		String::from_utf8(out.stdout).unwrap()
	}

	fn failure(&self, exe: &str, args: &[&str], input: &str) {
		let out = self.run(exe, args, input);
		assert!(!out.status.success(), "{args:?} unexpectedly succeeded");
		assert_eq!(out.stdout, b"");
		assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-example"));
	}

	fn cargo(&self, requests: &[Value]) -> Vec<Value> {
		let mut input = String::new();

		for request in requests {
			input.push_str(&request.to_string());
			input.push('\n');
		}

		let stdout = self.success(CARGO, &["--cargo-plugin"], &input);
		let mut lines = stdout
			.lines()
			.map(|l| serde_json::from_str::<Value>(l).unwrap());
		assert_eq!(lines.next().unwrap(), json!({"v":[1]}));
		let result: Vec<_> = lines.collect();
		assert_eq!(result.len(), requests.len());
		result
	}
}

fn global_config_dir(home: &Path) -> PathBuf {
	let directory = home.join("config").join("monosecret");

	if cfg!(windows) {
		directory.join("config")
	} else {
		directory
	}
}

fn forward_slashes(path: &Path) -> String {
	path.display().to_string().replace('\\', "/")
}

#[test]
fn cargo_session_supports_login_get_and_logout_by_index_not_name() {
	let f = Fixture::new();
	let request = |kind: &str, url: &str| json!({"v":1,"kind":kind,"registry":{"index-url":url,"name":"same"},"args":[]});
	let url = "sparse+https://EXAMPLE.org/index/";
	let mut login = request("login", url);
	login["token"] = json!("fake-token");
	let r = f.cargo(&[
		login,
		request("get", "sparse+https://example.org/index/"),
		request("get", "sparse+https://example.org/other/"),
		request("get", "file:///tmp/index"),
		request("logout", url),
		request("get", url),
		request("logout", url),
	]);
	assert_eq!(r[0], json!({"Ok":{"kind":"login"}}));
	assert_eq!(
		r[1],
		json!({"Ok":{"kind":"get","token":"fake-token","cache":"session","operation_independent":true}})
	);

	for i in [2, 5, 6] {
		assert_eq!(r[i]["Err"]["kind"], "not-found");
	}

	assert_eq!(r[3]["Err"]["kind"], "url-not-supported");
	assert_eq!(r[4]["Ok"]["kind"], "logout");
}

#[test]
fn cargo_cli_uses_same_store_and_rejects_malformed_requests() {
	let f = Fixture::new();
	f.success(CLI, &["cargo", "login"], "crates-token\n");
	let request =
		json!({"v":1,"kind":"get","registry":{"index-url":"sparse+https://index.crates.io/"}});
	assert_eq!(
		f.cargo(std::slice::from_ref(&request))[0]["Ok"]["token"],
		"crates-token"
	);
	f.success(CLI, &["cargo", "logout"], "");
	assert_eq!(f.cargo(&[request])[0]["Err"]["kind"], "not-found");
	let output = f.success(CARGO, &["--cargo-plugin"], "sensitive-example\n");
	assert!(output.contains("other") && !output.contains("sensitive-example"));
	f.failure(
		CLI,
		&[
			"cargo",
			"login",
			"--index-url",
			"https://sensitive-example@invalid/",
		],
		"",
	);
}

#[test]
fn terraform_replaces_credentials_and_rejects_unknown_fields_without_losing_token() {
	let f = Fixture::new();
	let get =
		|| serde_json::from_str::<Value>(&f.success(TF, &["get", "example.org"], "")).unwrap();
	assert_eq!(get(), json!({}));
	f.success(CLI, &["terraform", "login", "example.org"], "old");
	assert_eq!(get(), json!({"token":"old"}));
	let out = f.run(TF, &["store", "EXAMPLE.org:443"], r#"{"token":"new"}"#);
	assert!(out.status.success(), "{out:?}");
	assert_eq!(out.stderr, b"", "{out:?}");
	assert_eq!(out.stdout, b"", "{out:?}");
	f.failure(
		TF,
		&["store", "example.org"],
		r#"{"token":"sensitive-example","extension":true}"#,
	);
	f.failure(
		TF,
		&["store", "example.org"],
		r#"{"token":"sensitive-example\nother"}"#,
	);
	f.failure(TF, &["get", "user:pass@example.org"], "");
	f.failure(TF, &["unknown", "example.org"], "");
	assert_eq!(get(), json!({"token":"new"}));
	assert_eq!(f.success(TF, &["get", "example.org:8443"], ""), "{}");
	assert_eq!(f.success(TF, &["forget", "example.org"], ""), "");
	assert_eq!(f.success(TF, &["forget", "example.org"], ""), "");
	assert_eq!(get(), json!({}));
}

#[test]
fn aws_profile_isolated_atomic_and_secret_safe() {
	let f = Fixture::new();
	let login = ["aws", "login", "--profile", "production"];
	let get = ["aws", "credentials", "--profile", "production"];
	let value = json!({"Version":1,"AccessKeyId":"fake-id","SecretAccessKey":"sensitive-example",
					 "SessionToken":"fake-session","Expiration":"2099-01-01T00:00:00Z"});
	let out = f.run(CLI, &login, &value.to_string());
	assert!(out.status.success());
	assert_eq!(out.stdout, b"");
	assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-example"));
	f.failure(CLI, &["aws", "credentials"], "");
	f.failure(CLI, &login, r#"{"SecretAccessKey":"sensitive-example"}"#);
	f.failure(CLI, &login, &value.to_string().replace("2099", "2000"));
	let actual: Value = serde_json::from_str(&f.success(CLI, &get, "")).unwrap();
	assert_eq!(actual, value);
	f.success(
		CLI,
		&login,
		r#"{"AccessKeyId":"new","SecretAccessKey":"new-secret"}"#,
	);
	assert_eq!(
		serde_json::from_str::<Value>(&f.success(CLI, &get, "")).unwrap(),
		json!({"Version":1,"AccessKeyId":"new","SecretAccessKey":"new-secret"})
	);
	f.success(CLI, &["aws", "logout", "--profile", "production"], "");
	f.failure(CLI, &get, "");
}

#[test]
fn cargo_config_preserves_other_providers_and_legacy_path() {
	let f = Fixture::new();
	let path = f.0.path().join(".cargo/config");
	fs::create_dir_all(path.parent().unwrap()).unwrap();
	let original = "# keep\n[registry]\nglobal-credential-providers = [\"cargo:token\"]\n";
	fs::write(&path, original).unwrap();

	for _ in 0..2 {
		f.success(CLI, &["cargo", "configure", "--yes"], "");
	}

	let text = fs::read_to_string(&path).unwrap();
	assert_eq!(text.matches("cargo-credential-monosecret").count(), 1);
	assert!(text.contains("cargo:token"));
	f.success(CLI, &["cargo", "unconfigure", "--yes"], "");
	assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn aws_config_preserves_neighbors_and_rejects_collisions() {
	let f = Fixture::new();
	let path = f.0.path().join("aws-config");
	let original = "[default]\r\ncredential_process = other\r\n[profile work]\r\ns3 =\r\n  max_concurrent_requests = 10\r\n";
	fs::write(&path, original).unwrap();
	f.failure(CLI, &["aws", "configure", "--yes"], "");
	f.failure(
		CLI,
		&["aws", "configure", "--profile", "work\n[bad]", "--yes"],
		"",
	);

	for _ in 0..2 {
		f.success(CLI, &["aws", "configure", "--profile", "work", "--yes"], "");
	}

	assert_eq!(
		fs::read_to_string(&path)
			.unwrap()
			.matches("aws credentials --profile work")
			.count(),
		1
	);
	f.success(
		CLI,
		&["aws", "unconfigure", "--profile", "work", "--yes"],
		"",
	);
	assert_eq!(fs::read_to_string(path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn terraform_manages_only_its_link_and_block_preserving_symlinks() {
	let f = Fixture::new();
	let home = f.0.path();
	let rc = home.join(".terraformrc");
	let file = home.join("real-config");
	std::os::unix::fs::symlink(&file, &rc).unwrap();
	fs::write(&file, "credentials_helper \"other\" {}\n").unwrap();
	f.failure(CLI, &["terraform", "configure", "--yes"], "");
	let original = "disable_checkpoint = true\n";
	fs::write(&file, original).unwrap();
	let link = home.join(".terraform.d/plugins/terraform-credentials-monosecret");

	for _ in 0..2 {
		f.success(CLI, &["terraform", "configure", "--yes"], "");
	}

	assert!(rc.is_symlink() && link.is_symlink());
	assert_eq!(
		fs::read_to_string(&file)
			.unwrap()
			.matches("credentials_helper")
			.count(),
		1
	);
	f.success(CLI, &["terraform", "unconfigure", "--yes"], "");
	assert_eq!(fs::read_to_string(&file).unwrap(), original);
	assert!(!link.is_symlink());
}

#[test]
fn first_store_is_quiet_and_audited_without_the_value() {
	let f = Fixture::new();
	let out = f.run(
		TF,
		&["store", "example.org"],
		r#"{"token":"sensitive-example"}"#,
	);
	assert!(out.status.success(), "{out:?}");
	assert_eq!(out.stderr, b"", "{out:?}");
	assert_eq!(out.stdout, b"", "{out:?}");
	let log = fs::read_to_string(f.0.path().join("audit.log")).unwrap();
	assert!(log.contains("example.org") && log.contains("terraform"));
	assert!(!log.contains("sensitive-example"));
}

#[cfg(unix)]
#[test]
fn terraform_leaves_preexisting_plugin_links_alone() {
	let f = Fixture::new();
	let home = f.0.path();
	let link = home.join(".terraform.d/plugins/terraform-credentials-monosecret");
	fs::create_dir_all(link.parent().unwrap()).unwrap();
	std::os::unix::fs::symlink(TF, &link).unwrap();
	f.failure(CLI, &["terraform", "configure", "--yes"], "");
	assert!(link.is_symlink());
	assert!(!home.join(".terraformrc").exists());
}

#[test]
fn configuration_requires_consent_and_an_embedded_spec() {
	let f = Fixture::new();

	for tool in ["aws", "cargo", "terraform"] {
		f.failure(CLI, &[tool, "configure"], "");
		f.failure(
			CLI,
			&["--file", "monosecret.toml", tool, "configure", "--yes"],
			"",
		);
	}

	for path in ["aws-config", ".cargo/config.toml", ".terraformrc"] {
		assert!(!f.0.path().join(path).exists());
	}
}

#[test]
fn cargo_rejects_unsupported_versions_and_actions_without_mutating_the_store() {
	let f = Fixture::new();
	let request = |version, kind: &str| {
		json!({"v":version,"kind":kind,
		"registry":{"index-url":"https://example.org/index"},"token":"sensitive-example"})
	};
	let out = f.cargo(&[
		request(2, "login"),
		request(1, "unknown"),
		request(1, "get"),
	]);

	for response in &out[..2] {
		assert_eq!(response, &json!({"Err":{"kind":"operation-not-supported"}}));
	}

	assert_eq!(out[2], json!({"Err":{"kind":"not-found"}}));
}

#[test]
fn cargo_keeps_distinct_index_paths_separate() {
	let f = Fixture::new();
	let get = |url: &str| json!({"v":1,"kind":"get","registry":{"index-url":url}});

	for (first, second) in [
		(
			"sparse+https://registry.example.org/index/",
			"sparse+https://registry.example.org/index//",
		),
		(
			"sparse+https://index.crates.io/",
			"sparse+https://index.crates.io//",
		),
		(
			"https://registry.example.org/git",
			"https://registry.example.org/git/",
		),
	] {
		f.success(CLI, &["cargo", "login", "--index-url", first], "dummy");
		let responses = f.cargo(&[get(first), get(second)]);
		assert_eq!(responses[0]["Ok"]["token"], "dummy");
		assert_eq!(responses[1]["Err"]["kind"], "not-found");
	}
}

#[test]
fn terraform_compares_idna_names_without_expanding_numeric_labels() {
	let f = Fixture::new();
	f.success(CLI, &["terraform", "login", "127.0.0.1"], "dummy");

	for host in ["127.1", "0x7f000001", "0177.0.0.1", "2130706433"] {
		assert_eq!(f.success(TF, &["get", host], ""), "{}");
	}

	f.success(CLI, &["terraform", "login", "bücher.example:8443"], "dummy");
	assert_eq!(
		f.success(TF, &["get", "xn--bcher-kva.example:8443"], ""),
		r#"{"token":"dummy"}"#
	);

	for host in [
		"",
		"invalid..example",
		"example.org:0",
		"example.org:65536",
		"user@example.org",
		"example.org/path",
	] {
		f.failure(TF, &["get", host], "");
	}
}

#[test]
fn aws_preserves_indented_options_and_refuses_a_changed_command() {
	let f = Fixture::new();
	let path = f.0.path().join("aws-config");
	let original =
		"[profile work]\n  region = eu-west-2\n  output = json\n[default]\nregion = us-east-1\n";
	fs::write(&path, original).unwrap();
	let configure = ["aws", "configure", "--profile", "work", "--yes"];
	let unconfigure = ["aws", "unconfigure", "--profile", "work", "--yes"];
	f.success(CLI, &configure, "");
	let text = fs::read_to_string(&path).unwrap();
	assert!(text.starts_with("[profile work]\n  region = eu-west-2\n  output = json\n"));
	assert!(text.contains("aws credentials --profile work\n[default]"));
	f.success(CLI, &unconfigure, "");
	assert_eq!(fs::read_to_string(&path).unwrap(), original);
	let modified = text.replace("aws credentials --profile work", "custom-process");
	fs::write(&path, &modified).unwrap();
	f.failure(CLI, &configure, "");
	f.failure(CLI, &unconfigure, "");
	assert_eq!(fs::read_to_string(&path).unwrap(), modified);
}

#[cfg(unix)]
#[test]
fn refresh_managed_paths_after_upgrade_without_overwriting_a_changed_link() {
	let f = Fixture::new();
	let home = f.0.path();
	// Simulate an older installation without copying the debug binaries.
	let marker = |value: &str| {
		use sha2::Digest;
		use sha2::Sha256;
		format!(
			"# Managed by Monosecret {}",
			data_encoding::HEXLOWER.encode(&Sha256::digest(value.as_bytes()))
		)
	};
	let path = home.join("aws-config");
	let old = r#"credential_process = "/old/bin/monosecret" aws credentials --profile default"#;
	fs::write(&path, format!("[default]\n{}\n{old}\n", marker(old))).unwrap();
	f.success(CLI, &["aws", "configure", "--yes"], "");
	let refreshed = fs::read_to_string(&path).unwrap();
	assert!(!refreshed.contains("/old/bin"));
	assert_eq!(refreshed.matches("credential_process").count(), 1);
	let rc = home.join(".terraformrc");
	let link = home.join(".terraform.d/plugins/terraform-credentials-monosecret");
	let previous = "/old/bin/terraform-credentials-monosecret";
	fs::create_dir_all(link.parent().unwrap()).unwrap();
	std::os::unix::fs::symlink(previous, &link).unwrap();
	fs::write(
		&rc,
		format!(
			"{}\r\ncredentials_helper \"monosecret\" {{\r\n  args = []\r\n}}\r\n",
			marker(previous)
		),
	)
	.unwrap();
	f.success(CLI, &["terraform", "configure", "--yes"], "");
	assert_eq!(fs::read_link(&link).unwrap(), fs::canonicalize(TF).unwrap());
	let saved = fs::read_to_string(&rc).unwrap();
	fs::remove_file(&link).unwrap();
	std::os::unix::fs::symlink("/other/terraform-credentials-monosecret", &link).unwrap();

	for action in ["configure", "unconfigure"] {
		f.failure(CLI, &["terraform", action, "--yes"], "");
	}

	assert_eq!(fs::read_to_string(&rc).unwrap(), saved);
	assert_eq!(
		fs::read_link(&link).unwrap(),
		Path::new("/other/terraform-credentials-monosecret")
	);
}

const MAX_INPUT: usize = 1024 * 1024;

fn store_files(dir: &Path) -> Vec<PathBuf> {
	let mut files = Vec::new();

	if !dir.is_dir() {
		return files;
	}

	for entry in fs::read_dir(dir).unwrap() {
		let path = entry.unwrap().path();

		if path.is_dir() {
			files.extend(store_files(&path));
		} else {
			files.push(path);
		}
	}

	files
}

#[test]
fn credential_commands_record_reason_and_caller() {
	let f = Fixture::new();
	f.success(
		CLI,
		&[
			"--reason",
			"rotate registry token",
			"--caller",
			"ci",
			"cargo",
			"login",
		],
		"audited-token\n",
	);
	let log = fs::read_to_string(f.0.path().join("audit.log")).unwrap();
	assert!(log.contains("rotate registry token"), "{log}");
	assert!(log.contains("ci"), "{log}");
	f.success(
		CLI,
		&["--reason", "clear registry token", "cargo", "logout"],
		"",
	);
}

#[test]
fn helpers_reject_oversized_input_and_print_usage() {
	let f = Fixture::new();
	let oversized = "x".repeat(MAX_INPUT + 1);
	f.failure(CLI, &["cargo", "login"], &oversized);
	f.failure(CLI, &["terraform", "login"], &oversized);
	f.failure(
		CLI,
		&["aws", "login"],
		&format!(
			r#"{{"AccessKeyId":"{}","SecretAccessKey":"id"}}"#,
			"a".repeat(MAX_INPUT)
		),
	);
	f.failure(
		TF,
		&["store", "example.org"],
		&format!(r#"{{"token":"{}"}}"#, "t".repeat(MAX_INPUT)),
	);

	let cargo_usage = f.run(CARGO, &[], "");
	assert!(!cargo_usage.status.success());
	assert!(String::from_utf8_lossy(&cargo_usage.stderr).contains("--cargo-plugin"));

	let tf_usage = f.run(TF, &[], "");
	assert!(!tf_usage.status.success());
	assert!(String::from_utf8_lossy(&tf_usage.stderr).contains("get|store|forget"));

	let mut oversized_request = "x".repeat(MAX_INPUT + 1);
	oversized_request.push('\n');
	let cargo_large = f.run(CARGO, &["--cargo-plugin"], &oversized_request);
	assert!(!cargo_large.status.success());
	assert!(String::from_utf8_lossy(&cargo_large.stderr).contains("protocol failed"));
}

#[test]
fn cargo_login_without_a_token_asks_for_stdin() {
	let f = Fixture::new();
	let request =
		json!({"v":1,"kind":"login","registry":{"index-url":"sparse+https://index.crates.io/"}});
	let response = &f.cargo(&[request])[0];
	assert_eq!(response["Err"]["kind"], "other");
	assert!(
		response["Err"]["message"]
			.as_str()
			.unwrap()
			.contains("stdin")
	);
}

#[test]
fn configure_rejects_invalid_files_and_skips_absent_helpers() {
	let f = Fixture::new();
	let cargo_dir = f.0.path().join(".cargo");
	fs::create_dir_all(&cargo_dir).unwrap();
	fs::write(cargo_dir.join("config.toml"), "[[[").unwrap();
	f.failure(CLI, &["cargo", "configure", "--yes"], "");
	fs::write(cargo_dir.join("config.toml"), [0xff, 0xfe, 0xfd]).unwrap();
	f.failure(CLI, &["cargo", "configure", "--yes"], "");
	fs::write(cargo_dir.join("config.toml"), "registry = 1\n").unwrap();
	f.failure(CLI, &["cargo", "configure", "--yes"], "");
	fs::write(
		cargo_dir.join("config.toml"),
		"[registry]\nglobal-credential-providers = \"cargo:token\"\n",
	)
	.unwrap();
	f.failure(CLI, &["cargo", "configure", "--yes"], "");

	fs::remove_file(cargo_dir.join("config.toml")).unwrap();
	f.success(CLI, &["cargo", "unconfigure", "--yes"], "");
	assert!(!cargo_dir.join("config.toml").exists());
	f.success(CLI, &["cargo", "configure", "--yes"], "");
	f.success(CLI, &["cargo", "unconfigure", "--yes"], "");
	let cargo_text = fs::read_to_string(cargo_dir.join("config.toml")).unwrap();
	assert!(!cargo_text.contains("global-credential-providers"));
	assert!(!cargo_text.contains("cargo-credential-monosecret"));

	fs::write(f.0.path().join(".terraformrc"), "{}\n").unwrap();
	f.failure(CLI, &["terraform", "configure", "--yes"], "");
	fs::write(f.0.path().join(".terraformrc"), [0xff, 0xfe]).unwrap();
	f.failure(CLI, &["terraform", "configure", "--yes"], "");
	fs::remove_file(f.0.path().join(".terraformrc")).unwrap();
	f.success(CLI, &["terraform", "unconfigure", "--yes"], "");
	assert!(!f.0.path().join(".terraformrc").exists());
}

#[test]
fn configure_preserves_files_without_a_trailing_newline() {
	let f = Fixture::new();
	fs::write(
		f.0.path().join("aws-config"),
		"[default]\nregion = us-east-1",
	)
	.unwrap();
	f.success(CLI, &["aws", "configure", "--yes"], "");
	let aws = fs::read_to_string(f.0.path().join("aws-config")).unwrap();
	assert!(aws.starts_with("[default]\nregion = us-east-1\n"));
	assert!(aws.contains("credential_process"));

	fs::write(f.0.path().join(".terraformrc"), "disable_checkpoint = true").unwrap();
	f.success(CLI, &["terraform", "configure", "--yes"], "");
	let rc = fs::read_to_string(f.0.path().join(".terraformrc")).unwrap();
	assert!(rc.starts_with("disable_checkpoint = true\n"));
	assert!(rc.contains("credentials_helper"));
}

#[test]
fn aws_config_rejects_malformed_and_duplicate_sections() {
	let f = Fixture::new();
	fs::write(f.0.path().join("aws-config"), "[profile work\n").unwrap();
	f.failure(CLI, &["aws", "configure", "--profile", "work", "--yes"], "");
	fs::write(
		f.0.path().join("aws-config"),
		"[profile work]\nregion = a\n[profile work]\nregion = b\n",
	)
	.unwrap();
	f.failure(CLI, &["aws", "configure", "--profile", "work", "--yes"], "");
}

#[test]
fn aws_login_rejects_invalid_version_and_expiration() {
	let f = Fixture::new();
	f.failure(
		CLI,
		&["aws", "login"],
		r#"{"Version":2,"AccessKeyId":"id","SecretAccessKey":"secret"}"#,
	);
	f.failure(
		CLI,
		&["aws", "login"],
		r#"{"Version":1,"AccessKeyId":"id","SecretAccessKey":"secret","Expiration":"tomorrow"}"#,
	);
	f.failure(
		CLI,
		&["aws", "login"],
		r#"{"Version":1,"AccessKeyId":"","SecretAccessKey":"secret"}"#,
	);
}

#[test]
fn helpers_require_a_default_provider_and_reject_invalid_store_values() {
	let f = Fixture::new();
	let config = global_config_dir(f.0.path()).join("config.toml");
	fs::write(&config, "[audit]\npath = 'audit.log'\n").unwrap();
	f.failure(CLI, &["cargo", "login"], "token\n");

	let f = Fixture::new();
	fs::write(f.0.path().join("store"), "not-a-directory").unwrap();
	f.failure(CLI, &["cargo", "login"], "token\n");

	let f = Fixture::new();
	f.success(CLI, &["cargo", "login"], "good-token\n");
	let files = store_files(&f.0.path().join("store"));
	assert_ne!(files.len(), 0);

	for path in files {
		fs::write(path, "bad\nvalue").unwrap();
	}

	let request =
		json!({"v":1,"kind":"get","registry":{"index-url":"sparse+https://index.crates.io/"}});
	let response = &f.cargo(&[request])[0];
	assert_eq!(response["Err"]["kind"], "other");
}

#[test]
fn terraform_configure_requires_the_helper_binary() {
	let f = Fixture::new();
	let bin = f.0.path().join("bin");
	fs::create_dir(&bin).unwrap();
	let isolated = bin.join(if cfg!(windows) {
		"monosecret.exe"
	} else {
		"monosecret"
	});
	fs::copy(CLI, &isolated).unwrap();
	let out = Command::new(&isolated)
		.args(["terraform", "configure", "--yes"])
		.current_dir(f.0.path())
		.env("HOME", f.0.path())
		.env("USERPROFILE", f.0.path())
		.env("XDG_CONFIG_HOME", f.0.path().join("config"))
		.env("XDG_STATE_HOME", f.0.path().join("state"))
		.env("APPDATA", f.0.path().join("config"))
		.env("LOCALAPPDATA", f.0.path().join("state"))
		.env("TF_CLI_CONFIG_FILE", f.0.path().join(".terraformrc"))
		.output()
		.unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("alongside"));
}

#[cfg(unix)]
#[test]
fn aws_credentials_refuse_to_print_to_a_terminal() {
	let f = Fixture::new();
	f.success(
		CLI,
		&["aws", "login"],
		r#"{"AccessKeyId":"id","SecretAccessKey":"secret"}"#,
	);
	let status = Command::new("python3")
		.args([
			"-c",
			"import os,pty,sys\npid,fd=pty.fork()\nif pid==0:\n os.execvp(sys.argv[1], sys.argv[1:])\n_,status=os.waitpid(pid,0)\nraise SystemExit(os.waitstatus_to_exitcode(status))",
			CLI,
			"aws",
			"credentials",
		])
		.current_dir(f.0.path())
		.env("HOME", f.0.path())
		.env("USERPROFILE", f.0.path())
		.env("XDG_CONFIG_HOME", f.0.path().join("config"))
		.env("XDG_STATE_HOME", f.0.path().join("state"))
		.env("AWS_CONFIG_FILE", f.0.path().join("aws-config"))
		.status()
		.unwrap();
	assert!(!status.success());
}

#[test]
fn helpers_fail_when_the_store_cannot_initialize_read_or_delete() {
	let f = Fixture::new();
	fs::write(
		global_config_dir(f.0.path()).join("config.toml"),
		"[[[invalid",
	)
	.unwrap();
	f.failure(CLI, &["cargo", "login"], "token\n");

	let f = Fixture::new();
	f.success(CLI, &["cargo", "login"], "good-token\n");
	let files = store_files(&f.0.path().join("store"));
	assert_ne!(files.len(), 0);

	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;

		for path in &files {
			fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
		}

		let request =
			json!({"v":1,"kind":"get","registry":{"index-url":"sparse+https://index.crates.io/"}});
		let response = &f.cargo(&[request])[0];
		assert_eq!(response["Err"]["kind"], "other");

		for path in &files {
			fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
		}

		let store = f.0.path().join("store");

		for entry in store_files(&store)
			.into_iter()
			.chain(std::iter::once(store.clone()))
		{
			if entry.is_dir() || entry == store {
				fs::set_permissions(&entry, fs::Permissions::from_mode(0o555)).unwrap();
			}
		}

		for dir in walk_dirs(&store) {
			fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
		}

		f.failure(CLI, &["cargo", "logout"], "");

		for dir in walk_dirs(&store) {
			fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
		}
	}
}

#[cfg(unix)]
fn walk_dirs(dir: &Path) -> Vec<PathBuf> {
	let mut dirs = vec![dir.to_path_buf()];

	if !dir.is_dir() {
		return dirs;
	}

	for entry in fs::read_dir(dir).unwrap() {
		let path = entry.unwrap().path();

		if path.is_dir() {
			dirs.extend(walk_dirs(&path));
		}
	}

	dirs
}

#[test]
fn aws_configure_rejects_an_unsupported_executable_path() {
	let f = Fixture::new();
	let bin = f.0.path().join("bin$aws");
	fs::create_dir(&bin).unwrap();
	let isolated = bin.join(if cfg!(windows) {
		"monosecret.exe"
	} else {
		"monosecret"
	});
	fs::copy(CLI, &isolated).unwrap();
	let out = Command::new(&isolated)
		.args(["aws", "configure", "--yes"])
		.current_dir(f.0.path())
		.env("HOME", f.0.path())
		.env("USERPROFILE", f.0.path())
		.env("XDG_CONFIG_HOME", f.0.path().join("config"))
		.env("XDG_STATE_HOME", f.0.path().join("state"))
		.env("APPDATA", f.0.path().join("config"))
		.env("LOCALAPPDATA", f.0.path().join("state"))
		.env("AWS_CONFIG_FILE", f.0.path().join("aws-config"))
		.output()
		.unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("Unsupported executable path"));
}

// APFS and HFS+ reject illegal UTF-8 path bytes, so this helper path can
// only be constructed on Linux.
#[cfg(target_os = "linux")]
#[test]
fn terraform_configure_rejects_a_non_utf8_plugin_path() {
	use std::ffi::OsString;
	use std::os::unix::ffi::OsStringExt;

	let f = Fixture::new();
	let bin = f.0.path().join(OsString::from_vec(b"bin\xffdir".to_vec()));
	fs::create_dir(&bin).unwrap();
	fs::copy(CLI, bin.join("monosecret")).unwrap();
	fs::copy(TF, bin.join("terraform-credentials-monosecret")).unwrap();
	let out = Command::new(bin.join("monosecret"))
		.args(["terraform", "configure", "--yes"])
		.current_dir(f.0.path())
		.env("HOME", f.0.path())
		.env("USERPROFILE", f.0.path())
		.env("XDG_CONFIG_HOME", f.0.path().join("config"))
		.env("XDG_STATE_HOME", f.0.path().join("state"))
		.env("TF_CLI_CONFIG_FILE", f.0.path().join(".terraformrc"))
		.output()
		.unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("Non-UTF-8"));
}

#[cfg(unix)]
fn run_tty(home: &Path, exe: &str, args: &[&str], writes: &[&str]) -> Output {
	let mut command = Command::new("python3");
	command
		.arg("-c")
		.arg(
			r#"
import os, pty, select, sys, time
exe = sys.argv[1]
args = sys.argv[2:]
sep = args.index("--")
writes = args[sep + 1 :]
args = args[:sep]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(exe, [exe, *args])
out = b""
sent = 0
deadline = time.time() + 8
status = None
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.1)
    if ready:
        try:
            chunk = os.read(fd, 1024)
        except OSError:
            chunk = b""
        if chunk:
            out += chunk
            ready_prompt = (
                b"Token for" in out
                or b"access key" in out
                or b"(y/N)" in out
                or b"Register " in out
                or b"Remove " in out
            )
            if sent < len(writes) and ready_prompt:
                os.write(fd, (writes[sent] + "\n").encode())
                sent += 1
                out += b"\0"
    wpid, raw = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        status = os.waitstatus_to_exitcode(raw)
        break
if status is None:
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    raise SystemExit("tty command timed out: " + out.decode("utf-8", "replace"))
sys.stdout.buffer.write(out)
raise SystemExit(status)
"#,
		)
		.arg(exe)
		.args(args)
		.arg("--")
		.args(writes)
		.current_dir(home)
		.env("HOME", home)
		.env("USERPROFILE", home)
		.env("XDG_CONFIG_HOME", home.join("config"))
		.env("XDG_STATE_HOME", home.join("state"))
		.env("APPDATA", home.join("config"))
		.env("LOCALAPPDATA", home.join("state"))
		.env("CARGO_HOME", home.join(".cargo"))
		.env("TF_CLI_CONFIG_FILE", home.join(".terraformrc"))
		.env("AWS_CONFIG_FILE", home.join("aws-config"))
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
	command.output().unwrap()
}

#[cfg(unix)]
#[test]
fn interactive_prompts_store_tokens_and_can_decline_configuration() {
	let f = Fixture::new();
	let login = run_tty(f.0.path(), CLI, &["cargo", "login"], &["tty-token"]);
	assert!(
		login.status.success(),
		"{}",
		String::from_utf8_lossy(&login.stderr)
	);
	let request =
		json!({"v":1,"kind":"get","registry":{"index-url":"sparse+https://index.crates.io/"}});
	assert_eq!(f.cargo(&[request])[0]["Ok"]["token"], "tty-token");

	let aws = run_tty(
		f.0.path(),
		CLI,
		&["aws", "login"],
		&["AKIATTY", "tty-secret"],
	);
	assert!(
		aws.status.success(),
		"{}",
		String::from_utf8_lossy(&aws.stderr)
	);
	assert_eq!(
		serde_json::from_str::<Value>(&f.success(CLI, &["aws", "credentials"], "")).unwrap()["AccessKeyId"],
		"AKIATTY"
	);

	let declined = run_tty(f.0.path(), CLI, &["cargo", "configure"], &["n"]);
	assert!(
		declined.status.success(),
		"{}",
		String::from_utf8_lossy(&declined.stderr)
	);
	assert!(!f.0.path().join(".cargo/config.toml").exists());

	let accepted = run_tty(f.0.path(), CLI, &["cargo", "configure"], &["y"]);
	assert!(
		accepted.status.success(),
		"{}",
		String::from_utf8_lossy(&accepted.stderr)
	);
	assert!(
		fs::read_to_string(f.0.path().join(".cargo/config.toml"))
			.unwrap()
			.contains("cargo-credential-monosecret")
	);

	let tf_declined = run_tty(f.0.path(), CLI, &["terraform", "configure"], &["n"]);
	assert!(
		tf_declined.status.success(),
		"{}",
		String::from_utf8_lossy(&tf_declined.stderr)
	);
	assert!(!f.0.path().join(".terraformrc").exists());
}
