use std::collections::HashMap;
use std::collections::HashSet;
use std::process::Command;
use std::sync::Mutex;

use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use serde_json::json;

use crate::MonosecretError;
use crate::Result;
use crate::SecretBytes;
use crate::provider::Address;
use crate::provider::BatchReadRequest;
use crate::provider::Provider;
use crate::provider::ProviderCredentials;
use crate::provider::ProviderUrl;
use crate::provider::ProviderValue;
use crate::provider::ReadMode;
use crate::provider::credential_or_env;

/// A section on a `OnePassword` item. Real CLI output emits item-level
/// sections with both `id` and `label`, while a field's `section` back-reference
/// reliably carries only the `id` — the item-level list supplies the
/// id → label mapping for matching sectioned references.
#[derive(Debug, Deserialize)]
struct OnePasswordSection {
	/// Stable section identifier used in `op://` references.
	#[serde(default)]
	id: String,
	/// Optional human-readable section label.
	label: Option<String>,
}

/// Represents a `OnePassword` item retrieved from the CLI.
///
/// This struct deserializes the JSON output from the `op item get` command
/// and contains an array of fields that hold the actual secret data.
#[derive(Debug, Deserialize)]
struct OnePasswordItem {
	/// Stable item identifier returned by batched `op item get` calls.
	///
	/// Single-item reads only need the fields, so this remains optional for
	/// compatibility with older CLI output and focused parser fixtures.
	id: Option<String>,
	/// The item title, used to associate batched `op item get` responses with
	/// the name a reference addressed (titles and ids are both legal).
	title: Option<String>,
	/// Collection of fields within the `OnePassword` item.
	/// Each field represents a piece of data stored in the item.
	fields: Vec<OnePasswordField>,
	/// Sections declared on the item, mapping field section ids to labels.
	#[serde(default)]
	sections: Vec<OnePasswordSection>,
}

/// Represents a single field within a `OnePassword` item.
///
/// Fields can contain various types of data such as passwords, strings,
/// or concealed values. The field's label is used to identify specific
/// data within an item.
#[derive(Debug, Deserialize)]
struct OnePasswordField {
	/// Unique identifier for the field within the item.
	id: String,
	/// The type of field (e.g., "STRING", "CONCEALED", "PASSWORD").
	#[serde(rename = "type")]
	field_type: String,
	/// Optional human-readable label for the field.
	/// Used to identify fields like "value", "password", etc.
	label: Option<String>,
	/// The actual value stored in the field.
	/// May be None for certain field types.
	value: Option<String>,
	/// Live TOTP code emitted by `op item get --format json` for `OTP` fields.
	#[serde(default)]
	totp: Option<String>,
	/// The section the field lives under, by id.
	section: Option<OnePasswordSection>,
}

impl OnePasswordField {
	fn is_otp(&self) -> bool {
		self.field_type.eq_ignore_ascii_case("OTP")
	}
}

fn write_error(message: &'static str) -> MonosecretError {
	MonosecretError::ProviderOperationFailed(message.to_owned())
}

fn malformed_item() -> MonosecretError {
	write_error("1Password returned a malformed item for editing")
}

fn safe_selector(value: &str) -> bool {
	!value.trim().is_empty() && !value.trim_start().starts_with('-') && !value.contains('\0')
}

fn unique_match<T>(mut matches: impl Iterator<Item = T>) -> Result<Option<T>> {
	let first = matches.next();
	if matches.next().is_some() {
		return Err(write_error("Ambiguous 1Password write target"));
	}
	Ok(first)
}

// Template edits can erase passkeys. Login items can have one even when the
// CLI omits it from JSON. Also check nested metadata on other item types.
fn has_passkey(value: &Value) -> bool {
	match value {
		Value::Array(values) => values.iter().any(has_passkey),
		Value::Object(map) => {
			map.iter().any(|(key, value)| {
				let key = key.to_ascii_lowercase();
				key.contains("passkey")
					|| (matches!(key.as_str(), "type" | "purpose" | "kind" | "category")
						&& value
							.as_str()
							.is_some_and(|s| s.to_ascii_lowercase().contains("passkey")))
					|| has_passkey(value)
			})
		}
		_ => false,
	}
}

impl OnePasswordItem {
	/// Validate the typed view, but change only the original JSON so unknown
	/// metadata and unrelated revealed values survive the round trip.
	fn update_field(
		&self,
		document: &mut Value,
		reference: &SecretReference,
		value: &str,
		conceal: bool,
	) -> Result<()> {
		let same = |a: &str, b: &str| a.trim().to_lowercase() == b.trim().to_lowercase();
		let mut sections = HashMap::new();
		for section in &self.sections {
			if section.id.trim().is_empty() || sections.insert(&section.id, section).is_some() {
				return Err(malformed_item());
			}
		}

		let mut field_ids = HashSet::new();
		for field in &self.fields {
			if field.id.trim().is_empty()
				|| field.field_type.trim().is_empty()
				|| !field_ids.insert(field.id.as_str())
			{
				return Err(malformed_item());
			}
			if let Some(section) = &field.section {
				let declared = sections.get(&section.id).ok_or_else(malformed_item)?;
				if section.label.is_some() && section.label != declared.label {
					return Err(malformed_item());
				}
			}
		}

		// Resolve the section before looking at fields. Two sections can share
		// a label even if only one currently contains the requested field.
		let section_id = if let Some(name) = &reference.section {
			let section = unique_match(self.sections.iter().filter(|s| {
				same(&s.id, name) || s.label.as_ref().is_some_and(|label| same(label, name))
			}))?;
			if let Some(section) = section {
				Some(section.id.clone())
			} else {
				let id = uuid::Uuid::new_v4().simple().to_string();
				if document.get("sections").is_none() {
					document["sections"] = json!([]);
				}
				document["sections"]
					.as_array_mut()
					.ok_or_else(malformed_item)?
					.push(json!({"id": id, "label": name}));
				Some(id)
			}
		} else {
			None
		};

		let matches_name = |f: &OnePasswordField| {
			same(&f.id, &reference.field)
				|| f.label
					.as_ref()
					.is_some_and(|label| same(label, &reference.field))
		};
		let index = unique_match(self.fields.iter().enumerate().filter_map(|(index, f)| {
			(matches_name(f) && f.section.as_ref().map(|s| &s.id) == section_id.as_ref())
				.then_some(index)
		}))?;
		let fields = document["fields"]
			.as_array_mut()
			.ok_or_else(malformed_item)?;
		if let Some(index) = index {
			let field = fields.get_mut(index).ok_or_else(malformed_item)?;
			field["value"] = json!(value);
			if conceal {
				field["type"] = json!("CONCEALED");
			}
		} else {
			if section_id.is_none() && self.fields.iter().any(matches_name) {
				return Err(write_error("Specify a section for this 1Password field"));
			}
			let mut field = json!({
				"id": uuid::Uuid::new_v4().simple().to_string(),
				"label": reference.field, "type": "CONCEALED", "value": value,
			});
			if let Some(id) = section_id {
				field
					.as_object_mut()
					.ok_or_else(malformed_item)?
					.insert("section".into(), json!({"id": id}));
			}
			fields.push(field);
		}
		Ok(())
	}
}

/// Template for creating new `OnePassword` items via the CLI.
///
/// This struct is serialized to JSON and passed to the `op item create` command
/// on stdin. It defines the structure and metadata for
/// new secure note items that store secrets.
#[derive(Debug, Serialize)]
struct OnePasswordItemTemplate {
	/// The title of the item, formatted as "monosecret/{project}/{profile}/{key}".
	title: String,
	/// The category of the item. Always "`SECURE_NOTE`" for monosecret items.
	category: String,
	/// Collection of fields to include in the item.
	/// Contains project, key, and value fields.
	fields: Vec<OnePasswordFieldTemplate>,
	/// Tags to help organize and identify monosecret items.
	/// Includes "automated" and the project name.
	tags: Vec<String>,
}

/// Template for individual fields when creating `OnePassword` items.
///
/// Each field represents a piece of data to store in the item.
/// Used within `OnePasswordItemTemplate` to define the item's content.
#[derive(Debug, Serialize)]
struct OnePasswordFieldTemplate {
	/// Human-readable label for the field (e.g., "project", "key", "value").
	label: String,
	/// The field type, "STRING" for metadata or "CONCEALED" for the secret.
	#[serde(rename = "type")]
	field_type: String,
	/// The actual value to store in the field.
	value: String,
}

/// The item/field coordinates a native address resolves against 1Password,
/// consumed by the `op read` / `op item edit` command paths. Built from a
/// secret's `ref` table (see [`crate::config::NativeAddress`]); the vault is
/// resolved separately (the address's `vault` key or the store's default).
#[derive(Debug)]
pub struct SecretReference {
	/// The item name or UUID.
	pub item: String,
	/// Optional section the field lives under.
	pub section: Option<String>,
	/// The field label or ID to read and write.
	pub field: String,
}

/// Whether `name` can be written verbatim in an `op://` secret reference.
///
/// 1Password only allows alphanumerics, `-`, `_`, `.` and whitespace in the
/// vault, item, section and field segments; anything else (a `:` in a vault,
/// a `/` in an item title, ...) cannot be expressed and must be resolved by
/// looking the item up through `op item get` instead.
fn is_op_uri_safe(name: &str) -> bool {
	!name.is_empty()
		&& name
			.chars()
			.all(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '-' | '_' | '.'))
}

/// Whether every segment of a field reference can be expressed as `op://`.
fn reference_is_op_uri_safe(vault: &str, reference: &SecretReference) -> bool {
	is_op_uri_safe(vault)
		&& is_op_uri_safe(&reference.item)
		&& is_op_uri_safe(&reference.field)
		&& reference.section.as_deref().is_none_or(is_op_uri_safe)
}

/// A field reference queued for batched resolution, carrying the vault and
/// item strings the render site already resolved plus the section/field the
/// reference reads. The URI is built from these same strings and is never
/// re-parsed to recover them: item titles may contain `/`, which would make
/// splitting the URI ambiguous. The section/field pair is used only to match
/// values client-side against batched `op item get` reads.
#[derive(Debug, Clone)]
struct BatchRef {
	uri: String,
	vault: String,
	item: String,
	/// Optional section the field lives under.
	section: Option<String>,
	/// The field label or ID to read.
	field: String,
	/// Whether this reference resolves a live OTP code or the stored field value.
	mode: ReadMode,
}

impl BatchRef {
	fn secret_reference(&self) -> SecretReference {
		SecretReference {
			item: self.item.clone(),
			section: self.section.clone(),
			field: self.field.clone(),
		}
	}
}

/// The outcome of the tiered item reads: per-reference values in slice order,
/// plus the indices that still need a follow-up read:
/// - `standard_deferred`: handed to the `op inject` fallback path
/// - `otp_deferred`: handed to dedicated OTP CLI reads (`?attribute=otp` / `--otp`),
///   never to `op inject` and never falling back to a stored `otpauth://` seed.
struct RefResolution {
	values: Vec<Option<SecretBytes>>,
	standard_deferred: Vec<usize>,
	otp_deferred: Vec<usize>,
}

fn format_reference_field(reference: &SecretReference) -> String {
	match &reference.section {
		Some(section) => format!("'{section}/{}'", reference.field),
		None => format!("'{}'", reference.field),
	}
}

fn format_reference_target(vault: &str, reference: &SecretReference) -> String {
	format!(
		"field {} on item '{}' in vault '{vault}'",
		format_reference_field(reference),
		reference.item
	)
}

/// Validates raw OTP output from the 1Password CLI or JSON `totp` field,
/// stripping a single trailing transport newline and refusing empty output or
/// raw `otpauth://` seed URIs.
fn parse_otp_code(raw: &str, target: &str) -> Result<SecretBytes> {
	let value = SecretBytes::from_utf8(raw.trim_end_matches(['\r', '\n']));
	super::validate_otp_code(target, &value)?;
	Ok(value)
}

/// Collision-resistant framing around each `op inject` expression.
///
/// Inject performs textual replacement, so formats such as JSON cannot safely
/// carry arbitrary secret text without a format-aware escaping guarantee. These
/// per-call markers preserve newlines and punctuation verbatim. Parsing also
/// requires each marker exactly once and in order, preventing shifted values.
#[derive(Debug)]
struct InjectTemplate {
	input: String,
	frames: Vec<(String, String)>,
}

impl InjectTemplate {
	fn new(reference_uris: &[String], nonce: &str) -> Self {
		let mut input = String::new();
		let mut frames = Vec::with_capacity(reference_uris.len());

		for (index, reference_uri) in reference_uris.iter().enumerate() {
			let start = format!("__MONOSECRET_OP_{nonce}_{index}_START__");
			let end = format!("__MONOSECRET_OP_{nonce}_{index}_END__");
			input.push_str(&start);
			input.push_str("{{ ");
			input.push_str(reference_uri);
			input.push_str(" }}");
			input.push_str(&end);

			frames.push((start, end));
		}

		Self { input, frames }
	}

	fn parse(&self, output: &str) -> Result<Vec<String>> {
		for (start, end) in &self.frames {
			if output.matches(start).count() != 1 || output.matches(end).count() != 1 {
				return Err(Self::malformed_output());
			}
		}

		let mut remaining = output;
		let mut values = Vec::with_capacity(self.frames.len());

		for (start, end) in &self.frames {
			let Some(after_start) = remaining.strip_prefix(start) else {
				return Err(Self::malformed_output());
			};
			let Some((value, after_end)) = after_start.split_once(end) else {
				return Err(Self::malformed_output());
			};
			values.push(value.to_string());

			remaining = after_end;
		}

		// `op inject` terminates stdout with one newline even when its input
		// does not. Accept only that exact transport suffix so whitespace in
		// the framed secret values remains untouched.
		if !matches!(remaining, "" | "\n" | "\r\n") {
			return Err(Self::malformed_output());
		}

		Ok(values)
	}

	fn malformed_output() -> MonosecretError {
		MonosecretError::ProviderOperationFailed(
			"1Password CLI returned malformed output from 'op inject'".to_string(),
		)
	}
}

/// Configuration for the `OnePassword` provider.
///
/// This struct contains all the necessary configuration options for
/// interacting with `OnePassword` CLI. It supports both interactive authentication
/// and service account tokens for automated workflows.
///
/// # Examples
///
/// ```ignore
/// # use monosecret::provider::onepassword::OnePasswordConfig;
/// // Using default configuration (interactive auth)
/// let config = OnePasswordConfig::default();
///
/// // With a specific vault
/// let config = OnePasswordConfig {
///     default_vault: Some("Development".to_string()),
///     ..Default::default()
/// };
///
/// // With service account token for CI/CD
/// let config = OnePasswordConfig {
///     service_account_token: Some("ops_eyJzaWduSW...".to_string()),
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OnePasswordConfig {
	/// Optional account shorthand (for multiple accounts).
	///
	/// Used with the `--account` flag when you have multiple `OnePassword`
	/// accounts configured. This should match the shorthand shown in
	/// `op account list`.
	pub account: Option<String>,
	/// Default vault to use when profile is "default".
	///
	/// If not set, defaults to "Private" for the default profile.
	/// For non-default profiles, the profile name is used as the vault name.
	pub default_vault: Option<String>,
	/// Service account token (alternative to interactive auth).
	///
	/// When set, this token is passed via the `OP_SERVICE_ACCOUNT_TOKEN`
	/// environment variable to authenticate without user interaction.
	/// Ideal for CI/CD environments.
	pub service_account_token: Option<String>,
	/// Optional folder prefix format string for organizing secrets in `OnePassword`.
	///
	/// Supports placeholders: {project}, {profile}, and {key}.
	/// Defaults to "monosecret/{project}/{profile}/{key}" if not specified.
	pub folder_prefix: Option<String>,
	/// Legacy `op+token://<account>/<basePath>` addressing: these segments are
	/// prepended to a field reference's item path, so a secret's `path` becomes
	/// the *section* within a single shared item. For example
	/// `op+token://Development/Dotfiles` with a secret at `path = ["ai"]` reads
	/// field `ai` of item `Dotfiles` in vault `Development`.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub reference_base_path: Vec<String>,
}

impl TryFrom<&ProviderUrl> for OnePasswordConfig {
	type Error = MonosecretError;

	fn try_from(url: &ProviderUrl) -> std::result::Result<Self, Self::Error> {
		let scheme = url.scheme();

		match scheme {
			"1password" => {
				return Err(MonosecretError::ProviderOperationFailed(
                    "Invalid scheme '1password'. Use 'onepassword' instead (e.g., onepassword://vault)".to_string()
                ));
			}
			"onepassword" | "onepassword+token" | "op" | "op+token" => {}
			_ => {
				return Err(MonosecretError::ProviderOperationFailed(format!(
					"Invalid scheme '{scheme}' for OnePassword provider"
				)));
			}
		}

		// The `onepassword+token://token@vault` form carried a service account
		// token in the URI, which then travelled into committed manifests,
		// shell history, and CI logs. The token now comes from a provider
		// credential or the environment; the scheme itself
		// (`onepassword+token://vault`) still selects service account auth.
		// Checked for both userinfo positions, since the token was accepted in
		// either, and independently of the host so it cannot be reached only
		// through a vault-bearing URI.
		if matches!(scheme, "onepassword+token" | "op+token")
			&& (!url.username().is_empty() || url.password().is_some())
		{
			return Err(MonosecretError::ProviderOperationFailed(
				format!(
					"{scheme}:// no longer accepts the service account token in the URI, \
                     because a URI reaches committed manifests, shell history, and CI \
                     logs. Keep the scheme without the token \
                     (`{scheme}://<vault>`) and supply the token as the \
                     `service_account_token` provider credential (`monosecret config provider \
                     login <alias>`, or `credentials = {{ service_account_token = \"keyring\" }}` \
                     on the alias), or set OP_SERVICE_ACCOUNT_TOKEN. See \
                     https://monosecret.dev/providers/onepassword/#provider-credentials"
				)
				.to_string(),
			));
		}

		let mut config = Self::default();

		// Parse URL components for account@vault format, ignoring dummy localhost
		if let Some(host) = url.host()
			&& host != "localhost"
		{
			let username = url.username();

			// Check if we have username (account) information
			if username.is_empty() {
				// No username, so the host is the vault
				config.default_vault = Some(host);
			} else {
				config.account = Some(username);
				config.default_vault = Some(host);
			}
		}

		// The legacy `op+token://<account>/<basePath>` form treats the URI path
		// as a base path prepended to item references: a secret's `path`
		// becomes a section within a single shared item (see
		// [`OnePasswordConfig::reference_base_path`]). Other schemes reject a
		// path, since items are addressed with a secret's `ref`, not the
		// provider URI.
		if scheme == "op+token" {
			let path = url.path();
			let path = path.trim_matches('/');

			if !path.is_empty() {
				config.reference_base_path = path
					.split('/')
					.filter(|segment| !segment.is_empty())
					.map(str::to_string)
					.collect();
			}

			return Ok(config);
		}

		// Item paths (the `op://vault/item/field` form earlier iterations
		// accepted, including via `onepassword://`) are rejected with the
		// exact `ref` table translation, instead of being silently ignored
		// and reading the conventional layout.
		let path = url.path();
		let path = path.trim_matches('/');

		if !path.is_empty() || scheme == "op" {
			let vault = config.default_vault.as_deref().unwrap_or("<vault>");
			let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

			let hint = match segments.as_slice() {
				[item, field] => {
					crate::config::ref_table_hint(Some(vault), item, None, Some(field))
				}
				[item, section, field] => {
					crate::config::ref_table_hint(Some(vault), item, Some(section), Some(field))
				}
				_ => crate::config::ref_table_hint(Some(vault), "<item>", None, Some("<field>")),
			};
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password items are addressed with a secret's `ref`, not in the provider URI: \
                 use providers = [\"onepassword://{vault}\"] with {hint}"
			)));
		}

		Ok(config)
	}
}

/// Detects if running on Windows Subsystem for Linux 2.
///
/// Checks if the system is running on WSL2 by reading `/proc/sys/kernel/osrelease`
/// and looking for the `-microsoft-standard-WSL2` suffix.
///
/// # Returns
///
/// * `true` - Running on WSL2
/// * `false` - Not running on WSL2 or unable to determine
#[cfg(target_os = "linux")]
pub(crate) fn is_wsl2() -> bool {
	std::fs::read_to_string("/proc/sys/kernel/osrelease")
		.is_ok_and(|content| content.trim().ends_with("-microsoft-standard-WSL2"))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn is_wsl2() -> bool {
	false
}

/// Removes any `OP_SESSION_*` env vars from a spawned `op` invocation.
///
/// `op` treats `OP_SESSION_<account>` as the authoritative session and will not
/// fall back to the desktop app's biometric flow when those tokens expire,
/// returning `"account is not signed in"` instead. Stripping them lets the
/// desktop integration (Settings → Developer → Integrate with 1Password CLI)
/// handle unlock automatically. See
/// <https://github.com/cachix/secretspec/issues/80>.
const OP_NOT_INSTALLED_HELP: &str = "OnePassword CLI (op) is not installed.\n\n\
    To install it:\n  \
    - macOS: brew install 1password-cli\n  \
    - Linux: Download from https://1password.com/downloads/command-line/\n  \
    - Windows: Download from https://1password.com/downloads/command-line/\n  \
    - NixOS: nix-env -iA nixpkgs.onepassword\n\n\
    Then enable desktop integration in the 1Password app under\n  \
    Settings → Developer → \"Integrate with 1Password CLI\".";

const AUTH_REQUIRED_HELP: &str = "OnePassword authentication required.\n\n\
    Recommended: enable desktop integration in the 1Password app under\n  \
    Settings → Developer → \"Integrate with 1Password CLI\", then unlock the app.\n\n\
    Alternatives:\n  \
    - Service account (CI): set OP_SERVICE_ACCOUNT_TOKEN or use the onepassword+token:// scheme\n  \
    - Manual signin: run 'eval $(op signin)' (session expires after 30 minutes of inactivity)";

fn is_auth_error(error_msg: &str) -> bool {
	error_msg.contains("not currently signed in")
		|| error_msg.contains("no active session")
		|| error_msg.contains("could not find session token")
		|| error_msg.contains("account is not signed in")
}

pub(crate) fn strip_op_session_env(cmd: &mut Command) {
	for (key, _) in std::env::vars_os() {
		if key.to_string_lossy().starts_with("OP_SESSION_") {
			cmd.env_remove(&key);
		}
	}
}

/// Provider implementation for `OnePassword` password manager.
///
/// This provider integrates with `OnePassword` CLI (`op`) to store and retrieve
/// secrets. It organizes secrets in a hierarchical structure within `OnePassword`
/// items using a configurable format string that defaults to: `monosecret/{project}/{profile}/{key}`.
///
/// A secret with native `ref` coordinates instead reads the referenced item
/// field via `op read` and writes it via `op item edit`, ignoring the layout
/// above. See [`SecretReference`].
///
/// # Authentication
///
/// The provider supports three authentication methods, in order of preference:
///
/// 1. **Desktop app integration** (recommended for local dev): enable
///    Settings → Developer → "Integrate with 1Password CLI" in the desktop app.
///    `op` calls are unlocked via biometrics with no shell session needed.
/// 2. **Service Account Tokens**: For CI/CD, configure a token in the config
///    or set `OP_SERVICE_ACCOUNT_TOKEN`.
/// 3. **Manual signin** (legacy): run `eval $(op signin)`. The provider strips
///    `OP_SESSION_*` env vars before spawning `op` so that expired session
///    tokens fall back to desktop integration instead of erroring.
///
/// # Storage Structure
///
/// Secrets are stored as Secure Note items in `OnePassword` with:
/// - Title: formatted according to `folder_prefix` configuration
/// - Category: `SECURE_NOTE`
/// - Fields: project, key, value
/// - Tags: "automated", {project}
///
/// # Example Usage
///
/// ```ignore
/// # Desktop integration (recommended): enable in 1Password app, then:
/// monosecret set MY_SECRET --provider onepassword://Development
///
/// # Service account token
/// export OP_SERVICE_ACCOUNT_TOKEN="ops_eyJzaWduSW..."
/// monosecret get MY_SECRET --provider onepassword+token://Development
/// ```
pub struct OnePasswordProvider {
	/// Configuration for the provider including auth settings and default vault.
	config: OnePasswordConfig,
	/// The `OnePassword` CLI command to use (either "op" or a custom path).
	op_command: String,
	/// Credentials supplied by the provider alias.
	credentials: ProviderCredentials,
	/// Bootstrap secrets handed over via `depends_on`, keyed by the child
	/// environment variable they should be exported as (see
	/// [`Provider::configure_dependency_secrets`]). Interior mutability because
	/// delivery is post-construction and the factory shares the provider as an
	/// `Arc` when it registers an auth preflight.
	dependency_env: Mutex<HashMap<String, SecretBytes>>,
	#[cfg(test)]
	command_override: Option<std::sync::Arc<TestOpCommandOverride>>,
}

#[cfg(test)]
type TestOpCommandOverride =
	dyn Fn(&Command, Option<&str>) -> Result<String> + Send + Sync + 'static;

const SERVICE_ACCOUNT_TOKEN: &str = "service_account_token";
const OP_SERVICE_ACCOUNT_TOKEN_ENV: &str = "OP_SERVICE_ACCOUNT_TOKEN";

crate::register_provider! {
	struct: OnePasswordProvider,
	config: OnePasswordConfig,
	name: "onepassword",
	description: "OnePassword password manager",
	schemes: ["onepassword", "onepassword+token", "op", "op+token"],
	examples: ["onepassword://vault", "onepassword://work@Production", "onepassword+token://vault", "op+token://account/basePath"],
	credential_names: [SERVICE_ACCOUNT_TOKEN],
	encrypted_at_rest: true,
	preflight: check_auth,
}

impl OnePasswordProvider {
	/// Creates a new `OnePasswordProvider` with the given configuration.
	///
	/// # Arguments
	///
	/// * `config` - The configuration for the provider
	pub fn new(config: OnePasswordConfig) -> Self {
		let op_command = crate::cloud::resolve_op_command(is_wsl2(), false);
		Self {
			config,
			op_command,
			credentials: ProviderCredentials::new(),
			dependency_env: Mutex::new(HashMap::new()),
			#[cfg(test)]
			command_override: None,
		}
	}

	/// The service account token in effect: the URI-supplied one
	/// (`onepassword+token://`), else an explicitly supplied credential, then
	/// a `depends_on`-delivered bootstrap secret, and only then the
	/// conventional environment variable. When all are absent, `op` falls back
	/// to its own authentication (desktop app or manual signin) exactly as
	/// before. The `depends_on` secret outranks the ambient variable to match
	/// [`OnePasswordEnvProvider`], where the delivered token is exported
	/// explicitly rather than inherited.
	fn effective_service_account_token(&self) -> Option<SecretBytes> {
		self.config
			.service_account_token
			.clone()
			.map(SecretBytes::from)
			.or_else(|| self.credentials.get(SERVICE_ACCOUNT_TOKEN).cloned())
			.or_else(|| {
				self.dependency_env
					.lock()
					.ok()
					.and_then(|env| env.get(OP_SERVICE_ACCOUNT_TOKEN_ENV).cloned())
			})
			.or_else(|| {
				credential_or_env(
					&self.credentials,
					SERVICE_ACCOUNT_TOKEN,
					OP_SERVICE_ACCOUNT_TOKEN_ENV,
				)
			})
			.filter(|token| !token.expose_secret().is_empty())
	}

	/// Run without logging. Write responses and errors may contain the entire item.
	fn run_op_command(
		&self,
		args: &[&str],
		stdin_data: Option<&str>,
	) -> Result<std::process::Output> {
		use std::process::Stdio;

		let mut cmd = Command::new(&self.op_command);
		strip_op_session_env(&mut cmd);

		// Set service account token if provided. Passing an environment-supplied
		// token explicitly is equivalent to `op` inheriting it.
		if let Some(token) = self.effective_service_account_token() {
			cmd.env(
				OP_SERVICE_ACCOUNT_TOKEN_ENV,
				super::credential_env_value(&token)?,
			);
		}

		// Add account if specified
		if let Some(account) = &self.config.account {
			cmd.arg("--account").arg(account);
		}

		cmd.args(args);

		#[cfg(test)]
		if let Some(command_override) = &self.command_override {
			return command_override(&cmd, stdin_data).map(|stdout| {
				std::process::Output {
					status: std::process::ExitStatus::default(),
					stdout: stdout.into_bytes(),
					stderr: Vec::new(),
				}
			});
		}

		// Configure stdio based on whether we have stdin data
		if stdin_data.is_some() {
			cmd.stdin(Stdio::piped());
			cmd.stdout(Stdio::piped());
			cmd.stderr(Stdio::piped());
		}

		let output = if let Some(data) = stdin_data {
			// Spawn process and write to stdin
			let mut child = match cmd.spawn() {
				Ok(child) => child,

				Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
					return Err(MonosecretError::ProviderOperationFailed(
						OP_NOT_INSTALLED_HELP.to_string(),
					));
				}
				Err(e) => return Err(e.into()),
			};

			// Write to stdin; a child that rejects the batch and exits
			// without draining stdin must surface through its exit status
			// below, not kill us on a broken pipe.
			if let Some(stdin) = child.stdin.take() {
				super::write_child_stdin(stdin, data)?;
			}

			child.wait_with_output()?
		} else {
			// No stdin data, use output() directly
			match cmd.output() {
				Ok(output) => output,

				Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
					return Err(MonosecretError::ProviderOperationFailed(
						OP_NOT_INSTALLED_HELP.to_string(),
					));
				}
				Err(e) => return Err(e.into()),
			}
		};

		Ok(output)
	}

	/// Keep write lookups as private as the edit itself. Even a failed command
	/// can echo stdin on stderr, including values unrelated to this update.
	fn execute_write_command(&self, args: &[&str], stdin: Option<&str>) -> Result<Vec<u8>> {
		let failed = || {
			write_error(match args {
				["item", "list", ..] => "1Password item list failed before writing",
				["item", "get", ..] => "1Password item get failed before editing",
				["item", "edit", ..] => "1Password item edit failed",
				_ => "1Password item create failed",
			})
		};
		let output = self.run_op_command(args, stdin).map_err(|_| failed())?;
		if !output.status.success() {
			return Err(failed());
		}
		Ok(output.stdout)
	}

	/// Read commands retain their existing diagnostics and fallback handling.
	fn execute_op_command(&self, args: &[&str], stdin_data: Option<&str>) -> Result<String> {
		tracing::debug!(
			command = %self.op_command,
			args = ?args,
			has_stdin = stdin_data.is_some(),
			has_service_token = self.effective_service_account_token().is_some(),
			account = ?self.config.account,
			vault = ?self.config.default_vault,
			"executing 1Password CLI command"
		);

		let output = self.run_op_command(args, stdin_data)?;
		if !output.status.success() {
			let error_msg = String::from_utf8_lossy(&output.stderr);

			if is_auth_error(&error_msg) {
				tracing::error!(
					status = ?output.status.code(),
					stderr = %error_msg,
					args = ?args,
					"1Password CLI command failed due to authentication"
				);
				return Err(MonosecretError::ProviderOperationFailed(
					AUTH_REQUIRED_HELP.to_string(),
				));
			}

			tracing::warn!(
				status = ?output.status.code(),
				stderr = %error_msg,
				args = ?args,
				"1Password CLI command failed"
			);
			return Err(MonosecretError::ProviderOperationFailed(
				error_msg.to_string(),
			));
		}

		String::from_utf8(output.stdout).map_err(|e| {
			MonosecretError::ProviderOperationFailed(format!(
				"1Password CLI returned non-UTF-8 output: {}",
				crate::error::display_error_chain(&e)
			))
		})
	}

	/// Checks if the user is authenticated with `OnePassword` (uncached).
	///
	/// Uses `op vault list` rather than `op whoami` because the latter only
	/// reports the state of an explicit `op signin` session and reports
	/// `account is not signed in` under desktop-app delegated sessions even
	/// when secret reads via `op item ...` work fine. `op vault list` actually
	/// exercises the access path used for real operations.
	///
	/// # Returns
	///
	/// * `Ok(true)` - User is authenticated
	/// * `Ok(false)` - User is not authenticated
	/// * `Err(_)` - Command execution failed
	fn is_authenticated(&self) -> Result<bool> {
		match self.execute_op_command(&["vault", "list", "--format", "json"], None) {
			Ok(_) => Ok(true),
			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("authentication required") || msg.contains("no account found") =>
			{
				Ok(false)
			}
			Err(e) => Err(e),
		}
	}

	/// Determines the vault name to use.
	///
	/// # Returns
	///
	/// The vault name to use - always returns the configured `default_vault` or "Private"
	fn get_vault_name(&self) -> String {
		self.config
			.default_vault
			.clone()
			.unwrap_or_else(|| "Private".to_string())
	}

	/// Resolves the vault used by operations without turning a whole-item read
	/// into a field read. Entry identity adds the write field separately.
	fn operation_coordinates(&self, addr: Address<'_>) -> Result<crate::config::NativeAddress> {
		let mut coords = self.resolve_coords(addr)?.into_owned();

		if coords.vault.is_none() {
			coords.vault = Some(self.get_vault_name());
		}

		Ok(self.apply_reference_base_path(coords))
	}

	/// Prepends the legacy `op+token://` base path to a field reference's item
	/// path, folding the secret's item into a *section* of the shared base
	/// item. A no-op when no base path is configured (every current scheme
	/// except `op+token`).
	fn apply_reference_base_path(
		&self,
		mut coords: crate::config::NativeAddress,
	) -> crate::config::NativeAddress {
		if self.config.reference_base_path.is_empty() {
			return coords;
		}

		let mut segments = self.config.reference_base_path.clone();
		segments.push(coords.item.clone());

		if let Some(section) = &coords.section {
			segments.extend(section.split('/').map(str::to_string));
		}

		let mut segments = segments.into_iter();
		coords.item = segments.next().expect("base path is non-empty");
		let rest: Vec<String> = segments.collect();
		coords.section = if rest.is_empty() {
			None
		} else {
			Some(rest.join("/"))
		};

		coords
	}

	/// Renders the full `op://` reference string for `op read`.
	///
	/// Names are rendered decoded (spaces and all): the reference is passed to
	/// `op` as a single process argument, so no URL encoding is involved.
	fn reference_uri(vault: &str, reference: &SecretReference) -> String {
		match &reference.section {
			Some(section) => {
				format!(
					"op://{}/{}/{}/{}",
					vault, reference.item, section, reference.field
				)
			}
			None => format!("op://{}/{}/{}", vault, reference.item, reference.field),
		}
	}

	/// Renders an `op://` secret reference requesting the live one-time code
	/// (`?attribute=otp`) instead of the stored `otpauth://` seed.
	fn otp_reference_uri(vault: &str, reference: &SecretReference) -> String {
		format!("{}?attribute=otp", Self::reference_uri(vault, reference))
	}

	/// Reads the pinned reference via `op read` from the given vault.
	///
	/// Returns `Ok(None)` when the referenced item or field does not exist,
	/// mirroring how the conventional layout reports unprovisioned secrets.
	fn read_reference(
		&self,
		vault: &str,
		reference: &SecretReference,
	) -> Result<Option<SecretBytes>> {
		if reference_is_op_uri_safe(vault, reference) {
			self.read_reference_uri(&Self::reference_uri(vault, reference))
		} else {
			self.read_field_via_item(vault, reference)
		}
	}

	/// Reads a live one-time password for a field-addressed reference.
	///
	/// Uses `op read --no-newline op://...?attribute=otp` when the coordinates
	/// fit the `op://` grammar; otherwise inspects the item JSON for an `OTP`
	/// field's computed `totp` value or falls back to an ID-based `?attribute=otp`
	/// / `--otp` read. Never returns a stored `otpauth://` seed.
	fn read_otp_reference(
		&self,
		vault: &str,
		reference: &SecretReference,
	) -> Result<Option<SecretBytes>> {
		if reference_is_op_uri_safe(vault, reference) {
			let uri = Self::otp_reference_uri(vault, reference);
			let target = format_reference_target(vault, reference);
			self.read_otp_reference_uri(&uri, &target)
		} else {
			self.read_otp_field_via_item(vault, reference)
		}
	}

	fn read_otp_reference_uri(
		&self,
		reference_uri: &str,
		target: &str,
	) -> Result<Option<SecretBytes>> {
		match self.execute_op_command(&["read", "--no-newline", reference_uri], None) {
			Ok(output) => parse_otp_code(&output, target).map(Some),
			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("isn't an item") || msg.contains("doesn't have a field") =>
			{
				Ok(None)
			}
			Err(e) => Err(e),
		}
	}

	fn fetch_item_for_field_lookup(
		&self,
		vault: &str,
		item_name: &str,
	) -> Result<Option<OnePasswordItem>> {
		let args = [
			"item", "get", item_name, "--vault", vault, "--format", "json",
		];
		let output = match self.execute_op_command(&args, None) {
			Ok(output) => output,
			Err(MonosecretError::ProviderOperationFailed(msg)) if msg.contains("isn't an item") => {
				return Ok(None);
			}
			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("More than one item") =>
			{
				let Some(item_id) = self.find_item_id(item_name, vault)? else {
					return Ok(None);
				};
				self.execute_op_command(
					&[
						"item", "get", &item_id, "--vault", vault, "--format", "json",
					],
					None,
				)?
			}
			Err(e) => return Err(e),
		};
		let item: OnePasswordItem = serde_json::from_str(&output)?;
		Ok(Some(item))
	}

	/// Reads a field through `op item get` for references whose vault, item,
	/// section or field contains characters `op://` cannot express.
	///
	/// Names travel as separate process arguments, so nothing needs escaping.
	/// The field is matched in the item's JSON by label or id (labels
	/// case-insensitively, like `op read`). Without a section, fields outside
	/// any section win over same-named fields inside one. Returns `Ok(None)`
	/// when the item or field does not exist.
	fn read_field_via_item(
		&self,
		vault: &str,
		reference: &SecretReference,
	) -> Result<Option<SecretBytes>> {
		let Some(item) = self.fetch_item_for_field_lookup(vault, &reference.item)? else {
			return Ok(None);
		};
		Ok(Self::extract_field(
			&item,
			reference.section.as_deref(),
			&reference.field,
		))
	}

	/// Reads a live OTP code for a field reference whose names contain
	/// characters outside the `op://` URI grammar.
	fn read_otp_field_via_item(
		&self,
		vault: &str,
		reference: &SecretReference,
	) -> Result<Option<SecretBytes>> {
		let Some(item) = self.fetch_item_for_field_lookup(vault, &reference.item)? else {
			return Ok(None);
		};
		let Some(found) =
			Self::extract_field_entry(&item, reference.section.as_deref(), &reference.field)
		else {
			return Ok(None);
		};
		let target = format_reference_target(vault, reference);
		if !found.is_otp() {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password field {} on item '{}' has type '{}', expected 'OTP'",
				format_reference_field(reference),
				reference.item,
				found.field_type,
			)));
		}
		if let Some(totp) = found.totp.as_deref()
			&& !totp.trim().is_empty()
		{
			return parse_otp_code(totp, &target).map(Some);
		}
		if is_op_uri_safe(vault)
			&& let Some(item_id) = item.id.as_deref()
			&& is_op_uri_safe(item_id)
			&& is_op_uri_safe(&found.id)
		{
			let uri = format!("op://{vault}/{item_id}/{}?attribute=otp", found.id);
			return self.read_otp_reference_uri(&uri, &target);
		}
		let otp_field_count = item.fields.iter().filter(|f| f.is_otp()).count();
		if otp_field_count == 1 {
			let item_selector = item.id.as_deref().unwrap_or(&reference.item);
			return self.read_item_otp(vault, item_selector);
		}
		Err(MonosecretError::ProviderOperationFailed(format!(
			"1Password item '{}' in vault '{vault}' did not return a live TOTP code for {} \
			 and has multiple OTP fields with non-URI-safe names; refusing to fall back to the OTP seed",
			reference.item,
			format_reference_field(reference),
		)))
	}

	fn extract_field_entry<'a>(
		item: &'a OnePasswordItem,
		section: Option<&str>,
		field: &str,
	) -> Option<&'a OnePasswordField> {
		let name_matches = |f: &OnePasswordField| {
			f.id == field
				|| f.label
					.as_deref()
					.is_some_and(|label| label.eq_ignore_ascii_case(field))
		};
		let in_section = |f: &OnePasswordField, wanted: &str| {
			f.section.as_ref().is_some_and(|s| {
				(!s.id.is_empty() && s.id == wanted)
					|| s.label
						.as_deref()
						.is_some_and(|label| label.eq_ignore_ascii_case(wanted))
					|| (!s.id.is_empty()
						&& item.sections.iter().any(|listed| {
							listed.id == s.id
								&& listed
									.label
									.as_deref()
									.is_some_and(|label| label.eq_ignore_ascii_case(wanted))
						}))
			})
		};
		let mut matches = item.fields.iter().filter(|f| name_matches(f));
		if let Some(wanted) = section {
			matches.find(|f| in_section(f, wanted))
		} else {
			let all: Vec<_> = matches.collect();
			all.iter()
				.find(|f| f.section.is_none())
				.or_else(|| all.first())
				.copied()
		}
	}

	fn extract_field(
		item: &OnePasswordItem,
		section: Option<&str>,
		field: &str,
	) -> Option<SecretBytes> {
		let found = Self::extract_field_entry(item, section, field)?;
		found
			.value
			.as_ref()
			.map(|v| SecretBytes::from_utf8(v.clone()))
	}

	fn read_reference_uri(&self, reference_uri: &str) -> Result<Option<SecretBytes>> {
		match self.execute_op_command(&["read", "--no-newline", reference_uri], None) {
			Ok(output) => Ok(Some(SecretBytes::from_utf8(output))),
			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("isn't an item") || msg.contains("doesn't have a field") =>
			{
				Ok(None)
			}
			Err(e) => Err(e),
		}
	}

	/// Resolves unique field references with the fewest possible `op` reads.
	///
	/// Every reference `op inject` resolves is one billed read against the
	/// service-account rate limits
	/// (<https://www.1password.dev/service-accounts/rate-limits>), so
	/// references that share an item are served from batched `op item get`
	/// reads instead — one read per item, with section and field matched
	/// client-side. Only references the item reads cannot serve are deferred
	/// to [`Self::resolve_refs_via_inject`], the original inject-first path
	/// whose recovery semantics stay authoritative: a failed inject is
	/// classified first, an auth/session error surfaces immediately
	/// ([`inject_error_is_recoverable`]), and any other failure is handed to
	/// [`Self::recover_reference_uris`].
	fn read_reference_uris(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
		if refs.is_empty() {
			return Ok(Vec::new());
		}

		if let [single] = refs {
			return match single.mode {
				ReadMode::Standard => Ok(vec![self.read_reference_uri(&single.uri)?]),
				ReadMode::Otp => {
					Ok(vec![self.read_otp_reference(
						&single.vault,
						&single.secret_reference(),
					)?])
				}
			};
		}

		let RefResolution {
			mut values,
			standard_deferred,
			otp_deferred,
		} = self.read_refs_from_items(refs)?;

		if !standard_deferred.is_empty() {
			let deferred_refs: Vec<BatchRef> = standard_deferred
				.iter()
				.map(|&index| {
					refs.get(index)
						.expect("deferred index comes from refs")
						.clone()
				})
				.collect();
			let deferred_values = self.resolve_refs_via_inject(&deferred_refs)?;

			for (index, value) in standard_deferred.into_iter().zip(deferred_values) {
				*values
					.get_mut(index)
					.expect("deferred index comes from the same slice length") = value;
			}
		}

		if !otp_deferred.is_empty() {
			// OTP references never fall back to `op inject` or stored field values:
			// resolve each deferred OTP entry through the dedicated OTP CLI path.
			let deferred_refs: Vec<BatchRef> = otp_deferred
				.iter()
				.map(|&index| {
					refs.get(index)
						.expect("deferred OTP index comes from refs")
						.clone()
				})
				.collect();
			let deferred_results: Vec<Result<Option<SecretBytes>>> =
				super::map_concurrently(&deferred_refs, super::get_each_concurrency(), |r| {
					self.read_otp_reference(&r.vault, &r.secret_reference())
				});

			for (index, value) in otp_deferred.into_iter().zip(deferred_results) {
				*values
					.get_mut(index)
					.expect("deferred OTP index comes from the same slice length") = value?;
			}
		}

		Ok(values)
	}

	/// Serves field references from batched `op item get` reads.
	///
	/// Tier 1 issues one stdin-batched `op item get` per vault — one child
	/// process and one billed read per referenced item. A single absent or
	/// ambiguous item fails that whole batch, so tier 2 retries each item
	/// individually: healthy items still resolve from their own read, an
	/// absent item's references resolve as `None` exactly the way `op read`
	/// reports them, and anything else (ambiguous titles, unusable output) is
	/// deferred to the mode-appropriate fallback (`op inject` for standard
	/// fields, dedicated `?attribute=otp` / `--otp` reads for OTP fields).
	fn read_refs_from_items(&self, refs: &[BatchRef]) -> Result<RefResolution> {
		use std::collections::BTreeMap;
		use std::collections::HashSet;

		// Reference indices grouped by (vault, item), both BTree-ordered so
		// the child process sequence is deterministic across runs.
		let mut groups: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();

		for (index, batch_ref) in refs.iter().enumerate() {
			groups
				.entry((batch_ref.vault.as_str(), batch_ref.item.as_str()))
				.or_default()
				.push(index);
		}

		let mut by_vault: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

		for &(vault, item) in groups.keys() {
			let items = by_vault.entry(vault).or_default();

			if !items.contains(&item) {
				items.push(item);
			}
		}

		let mut values: Vec<Option<SecretBytes>> = refs.iter().map(|_| None).collect();
		let mut standard_deferred: Vec<usize> = Vec::new();
		let mut otp_deferred: Vec<usize> = Vec::new();
		// Groups already decided by the per-item retries; the fetched-item
		// pass below must not decide them a second time.
		let mut decided: HashSet<(&str, &str)> = HashSet::new();

		let defer_indices = |indices: &[usize],
		                     standard_deferred: &mut Vec<usize>,
		                     otp_deferred: &mut Vec<usize>| {
			for &index in indices {
				match refs.get(index).expect("group index comes from refs").mode {
					ReadMode::Standard => standard_deferred.push(index),
					ReadMode::Otp => otp_deferred.push(index),
				}
			}
		};

		for (vault, items) in by_vault {
			let fetched: Vec<OnePasswordItem> = match self.fetch_items(vault, &items) {
				Ok(fetched) => fetched,
				Err(error) => {
					if !inject_error_is_recoverable(&error) {
						return Err(error);
					}

					let mut fetched = Vec::new();
					for item in items {
						let indices = groups.get(&(vault, item)).expect("group was inserted");

						match self.fetch_item(vault, item) {
							Ok(parsed) => fetched.push(parsed),
							Err(error) => {
								if !inject_error_is_recoverable(&error) {
									return Err(error);
								}

								decided.insert((vault, item));
								if !error_is_missing_item(&error) {
									defer_indices(
										indices,
										&mut standard_deferred,
										&mut otp_deferred,
									);
								}

								// A missing item leaves its references `None`,
								// matching the per-ref `op read` outcome for
								// "isn't an item".
							}
						}
					}

					fetched
				}
			};

			for (item, indices) in groups
				.iter()
				.filter(|((group_vault, _), _)| **group_vault == *vault)
				.map(|((_, item), indices)| (*item, indices))
			{
				if decided.contains(&(vault, item)) {
					continue;
				}

				let Some(parsed) = fetched
					.iter()
					.find(|candidate| item_matches_name(candidate, item))
				else {
					// The vault read succeeded but never returned this item;
					// defer to the mode-appropriate fallback rather than guessing.
					defer_indices(indices, &mut standard_deferred, &mut otp_deferred);
					continue;
				};

				for &index in indices {
					let batch_ref = refs.get(index).expect("group index comes from refs");
					let reference = batch_ref.secret_reference();

					match batch_ref.mode {
						ReadMode::Standard => {
							match Self::resolve_reference_in_item(parsed, &reference) {
								Ok(value) => {
									if let Some(slot) = values.get_mut(index) {
										*slot = value.map(SecretBytes::from_utf8);
									}
								}
								Err(()) => standard_deferred.push(index),
							}
						}
						ReadMode::Otp => {
							match Self::resolve_otp_reference_in_item(parsed, vault, &reference)? {
								Ok(value) => {
									if let Some(slot) = values.get_mut(index) {
										*slot = value;
									}
								}
								Err(()) => otp_deferred.push(index),
							}
						}
					}
				}
			}
		}

		Ok(RefResolution {
			values,
			standard_deferred,
			otp_deferred,
		})
	}

	/// Fetches the named items from one vault with one stdin-batched
	/// `op item get` process.
	fn fetch_items(&self, vault: &str, items: &[&str]) -> Result<Vec<OnePasswordItem>> {
		let mut input = items.join("\n");
		input.push('\n');
		let output = self.execute_op_command(
			&["item", "get", "--vault", vault, "--format", "json"],
			Some(&input),
		)?;
		Self::parse_item_documents(&output)
	}

	/// Fetches a single named item from a vault with the item name as the
	/// direct argument, used when the stdin batch cannot be trusted to
	/// attribute a failure to one item.
	fn fetch_item(&self, vault: &str, item: &str) -> Result<OnePasswordItem> {
		let output = self.execute_op_command(
			&["item", "get", item, "--vault", vault, "--format", "json"],
			None,
		)?;
		Self::parse_item_documents(&output)?
			.into_iter()
			.next()
			.ok_or_else(|| {
				MonosecretError::ProviderOperationFailed(
					"1Password CLI returned an empty item document".to_string(),
				)
			})
	}

	/// Parses `op item get --format json` output: current CLI versions emit a
	/// stream of JSON documents (one per item); an array is accepted as well.
	fn parse_item_documents(output: &str) -> Result<Vec<OnePasswordItem>> {
		match serde_json::from_str::<Vec<OnePasswordItem>>(output) {
			// Accept an array as well as the JSON stream emitted by current
			// CLI versions so this remains compatible with output changes.
			Ok(items) => Ok(items),
			Err(_) => {
				serde_json::Deserializer::from_str(output)
					.into_iter::<OnePasswordItem>()
					.collect::<std::result::Result<_, _>>()
					.map_err(|error| {
						MonosecretError::ProviderOperationFailed(format!(
							"1Password CLI returned invalid batched item JSON: {error}"
						))
					})
			}
		}
	}

	fn find_reference_field<'a>(
		item: &'a OnePasswordItem,
		reference: &SecretReference,
	) -> std::result::Result<Option<&'a OnePasswordField>, ()> {
		let same_name = |a: &str, b: &str| a.trim().to_lowercase() == b.trim().to_lowercase();

		// A field's section normally carries only the id; the item-level
		// sections list supplies the id → label candidates to match against.
		let section_candidates = |section: &OnePasswordSection| -> Vec<String> {
			let mut candidates = vec![section.id.clone()];

			if let Some(label) = &section.label {
				candidates.push(label.clone());
			}

			if let Some(listed) = item.sections.iter().find(|listed| listed.id == section.id)
				&& let Some(label) = &listed.label
			{
				candidates.push(label.clone());
			}
			candidates
		};

		let mut label_found = false;

		for field in &item.fields {
			let label_match = field
				.label
				.as_deref()
				.is_some_and(|label| same_name(label, &reference.field))
				|| same_name(&field.id, &reference.field);

			if !label_match {
				continue;
			}

			label_found = true;

			let section_ok = match (&reference.section, &field.section) {
				(None, None) => true,
				(Some(want), Some(have)) => {
					section_candidates(have)
						.iter()
						.any(|candidate| same_name(candidate, want))
				}
				// The reference grammar puts the section in the URI: a ref
				// that omits it must not reach into a sectioned field, and a
				// sectioned ref must not grab an unsectioned one.
				_ => false,
			};

			if !section_ok {
				continue;
			}

			return Ok(Some(field));
		}

		if label_found { Err(()) } else { Ok(None) }
	}

	/// Matches a reference's section/field grammar against a batch-fetched
	/// item, mirroring `op`'s case-insensitive label resolution.
	///
	/// - `Ok(Some(value))`: the field matched strictly and carries a value.
	/// - `Ok(None)`: no field on the item carries the referenced label or id —
	///   the outcome `op read` reports as "doesn't have a field".
	/// - `Err(())`: a candidate field exists but this item read cannot serve
	///   it (a section shape the strict grammar does not confirm, or no value
	///   in the JSON). Callers defer to `op inject`, whose resolution is
	///   authoritative.
	fn resolve_reference_in_item(
		item: &OnePasswordItem,
		reference: &SecretReference,
	) -> std::result::Result<Option<String>, ()> {
		match Self::find_reference_field(item, reference)? {
			Some(field) => field.value.clone().map(Some).ok_or(()),
			None => Ok(None),
		}
	}

	/// Resolves a live OTP code for a field reference from a batch-fetched item.
	///
	/// - `Err(err)`: matched a non-OTP field, or `totp` contained a raw seed URI.
	/// - `Ok(Ok(Some(code)))`: matched an `OTP` field carrying a valid live `totp`.
	/// - `Ok(Ok(None))`: no field on the item carries the referenced label or id.
	/// - `Ok(Err(()))`: matched an `OTP` field without `totp` (or ambiguous
	///   section shape); caller must resolve via `?attribute=otp` / `--otp` and
	///   never fall back to `field.value` or `op inject`.
	fn resolve_otp_reference_in_item(
		item: &OnePasswordItem,
		vault: &str,
		reference: &SecretReference,
	) -> Result<std::result::Result<Option<SecretBytes>, ()>> {
		let matched = match Self::find_reference_field(item, reference) {
			Ok(Some(field)) => field,
			Ok(None) => return Ok(Ok(None)),
			Err(()) => return Ok(Err(())),
		};

		if !matched.is_otp() {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password field {} on item '{}' has type '{}', expected 'OTP'",
				format_reference_field(reference),
				reference.item,
				matched.field_type,
			)));
		}

		if let Some(totp) = matched.totp.as_deref()
			&& !totp.trim().is_empty()
		{
			let target = format_reference_target(vault, reference);
			return Ok(Ok(Some(parse_otp_code(totp, &target)?)));
		}

		// Never fall back to `matched.value` (the `otpauth://` seed).
		Ok(Err(()))
	}

	/// The original inject-first path, retained as the correctness fallback
	/// for references the batched item reads cannot serve.
	fn resolve_refs_via_inject(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
		if refs.is_empty() {
			return Ok(Vec::new());
		}

		if let [single] = refs {
			return Ok(vec![self.read_reference_uri(&single.uri)?]);
		}

		let uris: Vec<String> = refs.iter().map(|r| r.uri.clone()).collect();
		let nonce = uuid::Uuid::new_v4().simple().to_string();
		let template = InjectTemplate::new(&uris, &nonce);

		match self.execute_op_command(&["inject"], Some(&template.input)) {
			Ok(output) => {
				template.parse(&output).map(|values| {
					values
						.into_iter()
						.map(|value| Some(SecretBytes::from_utf8(value)))
						.collect()
				})
			}
			Err(error) => {
				if !inject_error_is_recoverable(&error) {
					return Err(error);
				}

				self.recover_reference_uris(refs)
			}
		}
	}

	/// Identifies refs whose items are absent from their vault (one
	/// `op item list` per distinct vault), resolves those as missing, and
	/// retries the inject batch once with the remainder. Every path that
	/// cannot positively identify-and-retry lands in the per-secret
	/// fallback, preserving the pre-recovery behavior exactly.
	fn recover_reference_uris(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
		let Some(retained_flags) = self.flag_refs_with_existing_items(refs)? else {
			return self.read_uris_with_fallback(refs);
		};

		if retained_flags.iter().all(|&retained| retained) {
			return self.read_uris_with_fallback(refs);
		}

		let retained: Vec<&BatchRef> = refs
			.iter()
			.zip(&retained_flags)
			.filter_map(|(r, &keep)| keep.then_some(r))
			.collect();

		let retained_values = match retained.as_slice() {
			[] => Vec::new(),
			[single] => vec![self.read_reference_uri(&single.uri)?],
			_ => {
				let uris: Vec<String> = retained.iter().map(|r| r.uri.clone()).collect();
				let nonce = uuid::Uuid::new_v4().simple().to_string();
				let template = InjectTemplate::new(&uris, &nonce);
				match self.execute_op_command(&["inject"], Some(&template.input)) {
					Ok(output) => {
						template
							.parse(&output)?
							.into_iter()
							.map(|value| Some(SecretBytes::from_utf8(value)))
							.collect()
					}
					Err(error) => {
						if !inject_error_is_recoverable(&error) {
							return Err(error);
						}

						let retained_refs: Vec<BatchRef> =
							retained.iter().map(|r| (*r).clone()).collect();
						self.read_uris_with_fallback(&retained_refs)?
					}
				}
			}
		};

		let mut retained_iter = retained_values.into_iter();
		Ok(retained_flags
			.into_iter()
			.map(|keep| {
				if keep {
					retained_iter.next().flatten()
				} else {
					None
				}
			})
			.collect())
	}

	/// The pre-existing bounded per-secret fallback, extracted verbatim.
	fn read_uris_with_fallback(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
		super::map_concurrently(refs, super::get_each_concurrency(), |r| {
			self.read_reference_uri(&r.uri)
		})
		.into_iter()
		.collect()
	}

	/// Returns per-ref "item exists" flags, or `None` when a vault listing
	/// fails for a recoverable reason (caller then treats every ref as retained
	/// via full fallback). Global auth and installation errors are preserved.
	/// A ref is flagged missing ONLY on a successful listing with no match
	/// by id or case-insensitive title — when in doubt, keep it.
	///
	/// Lists with `--include-archive`: archived items are absent from the
	/// default listing but still resolvable by `op read`/`inject`, so
	/// omitting the flag would misclassify their refs as missing.
	fn flag_refs_with_existing_items(&self, refs: &[BatchRef]) -> Result<Option<Vec<bool>>> {
		use std::collections::HashMap;
		use std::collections::HashSet;

		#[derive(Deserialize)]
		struct ListItem {
			id: String,
			title: String,
		}

		let vaults: HashSet<&str> = refs.iter().map(|r| r.vault.as_str()).collect();
		let mut known: HashMap<&str, (HashSet<String>, HashSet<String>)> = HashMap::new();

		for vault in vaults {
			let output = match self.execute_op_command(
				&[
					"item",
					"list",
					"--vault",
					vault,
					"--include-archive",
					"--format",
					"json",
				],
				None,
			) {
				Ok(output) => output,

				Err(error) if inject_error_is_recoverable(&error) => return Ok(None),
				Err(error) => return Err(error),
			};

			let items: Vec<ListItem> = match serde_json::from_str(&output) {
				Ok(items) => items,
				Err(_) => return Ok(None),
			};

			let mut ids = HashSet::new();
			let mut titles = HashSet::new();

			for entry in items {
				ids.insert(entry.id);
				titles.insert(entry.title.trim().to_lowercase());
			}

			known.insert(vault, (ids, titles));
		}

		Ok(Some(
			refs.iter()
				.map(|r| {
					known.get(r.vault.as_str()).is_some_and(|(ids, titles)| {
						ids.contains(&r.item) || titles.contains(&r.item.trim().to_lowercase())
					})
				})
				.collect(),
		))
	}

	/// A failed or incomplete listing must never authorize creation.
	fn find_item_id_for_write(&self, title: &str, vault: &str) -> Result<Option<String>> {
		let output = self.execute_write_command(
			&["item", "list", "--vault", vault, "--format", "json"],
			None,
		)?;
		let invalid = || write_error("1Password returned a malformed item list before writing");
		let items: Vec<Value> = serde_json::from_slice(&output).map_err(|_| invalid())?;
		let mut ids = HashSet::new();
		let mut selected = None;
		for item in &items {
			let id = item
				.get("id")
				.and_then(Value::as_str)
				.filter(|id| safe_selector(id))
				.ok_or_else(invalid)?;
			let name = item
				.get("title")
				.and_then(Value::as_str)
				.filter(|s| !s.trim().is_empty())
				.ok_or_else(invalid)?;
			if !ids.insert(id) {
				return Err(invalid());
			}
			if name == title && selected.replace(id.to_owned()).is_some() {
				return Err(write_error("Ambiguous 1Password item title"));
			}
		}
		Ok(selected)
	}

	fn edit_item(
		&self,
		vault: &str,
		reference: &SecretReference,
		listed_id: Option<&str>,
		value: &str,
		conceal: bool,
	) -> Result<()> {
		let selector = listed_id.unwrap_or(&reference.item);
		if !safe_selector(vault)
			|| !safe_selector(selector)
			|| reference.field.trim().is_empty()
			|| reference
				.section
				.as_ref()
				.is_some_and(|s| s.trim().is_empty())
		{
			return Err(write_error("Invalid 1Password write target"));
		}

		let output = self.execute_write_command(
			&[
				"item", "get", selector, "--vault", vault, "--format", "json", "--reveal",
			],
			None,
		)?;
		let mut document: Value = serde_json::from_slice(&output).map_err(|_| malformed_item())?;
		let category = document
			.get("category")
			.and_then(Value::as_str)
			.filter(|name| !name.trim().is_empty())
			.ok_or_else(malformed_item)?;
		if category.trim().eq_ignore_ascii_case("LOGIN") || has_passkey(&document) {
			return Err(write_error(
				"Edit Login and passkey items in 1Password to preserve passkeys",
			));
		}

		let item = OnePasswordItem::deserialize(&document).map_err(|_| malformed_item())?;
		if item
			.title
			.as_ref()
			.is_none_or(|title| title.trim().is_empty())
		{
			return Err(malformed_item());
		}
		// Serde accepts positional arrays for structs. Only edit named objects.
		for key in ["fields", "sections"] {
			if let Some(entries) = document.get(key).and_then(Value::as_array) {
				for entry in entries {
					if !entry.is_object()
						|| (key == "fields" && entry.get("section").is_some_and(|s| !s.is_object()))
					{
						return Err(malformed_item());
					}
				}
			}
		}
		let id = item
			.id
			.as_deref()
			.filter(|id| safe_selector(id))
			.ok_or_else(malformed_item)?;
		if listed_id.is_some_and(|expected| id != expected)
			|| !item_matches_name(&item, &reference.item)
		{
			return Err(write_error(
				"1Password returned a different item for editing",
			));
		}

		item.update_field(&mut document, reference, value, conceal)?;
		self.execute_write_command(
			&["item", "edit", id, "--vault", vault],
			Some(&document.to_string()),
		)?;
		Ok(())
	}

	/// Builds the internal reference a native address's coordinates describe,
	/// resolving the vault (the address's `vault` overrides the store's
	/// default) and rejecting coordinate combinations 1Password cannot honor.
	/// Without a `field`, the address names a whole item, read like a
	/// convention secret and written through its `value` field.
	///
	/// Takes coordinates already resolved (and therefore validated) by
	/// [`Provider::resolve_coords`].
	fn native_reference(
		&self,
		native: &crate::config::NativeAddress,
	) -> Result<(String, Option<SecretReference>)> {
		let vault = native
			.vault
			.clone()
			.unwrap_or_else(|| self.get_vault_name());
		let reference = if let Some(field) = &native.field {
			Some(SecretReference {
				item: native.item.clone(),
				section: native.section.clone(),
				field: field.clone(),
			})
		} else {
			if native.section.is_some() {
				return Err(MonosecretError::ProviderOperationFailed(
					"onepassword references with a `section` also need a `field`".to_string(),
				));
			}

			None
		};

		Ok((vault, reference))
	}

	/// Reads the primary live one-time password for a whole item via
	/// `op item get <item> --vault <vault> --otp`.
	fn read_item_otp(&self, vault: &str, item_name: &str) -> Result<Option<SecretBytes>> {
		let target = format!("item '{item_name}' in vault '{vault}'");
		let args = ["item", "get", item_name, "--vault", vault, "--otp"];

		match self.execute_op_command(&args, None) {
			Ok(output) => parse_otp_code(&output, &target).map(Some),

			Err(MonosecretError::ProviderOperationFailed(msg)) if msg.contains("isn't an item") => {
				Ok(None)
			}

			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("More than one item") =>
			{
				if let Some(item_id) = self.find_item_id(item_name, vault)? {
					let output = self.execute_op_command(
						&["item", "get", &item_id, "--vault", vault, "--otp"],
						None,
					)?;
					parse_otp_code(&output, &target).map(Some)
				} else {
					Ok(None)
				}
			}

			Err(e) => Err(e),
		}
	}

	/// Reads a whole item by title (or ID) from a vault and extracts its value:
	/// the field labeled "value" first, then password/concealed fields. Shared
	/// by convention reads and whole-item native addresses.
	///
	/// If multiple items share the title, falls back to ID-based lookup for
	/// the first match.
	fn read_item(&self, vault: &str, item_name: &str) -> Result<Option<SecretBytes>> {
		let args = vec![
			"item", "get", item_name, "--vault", vault, "--format", "json",
		];

		match self.execute_op_command(&args, None) {
			Ok(output) => Self::extract_value_from_item(&output),

			Err(MonosecretError::ProviderOperationFailed(msg)) if msg.contains("isn't an item") => {
				Ok(None)
			}

			Err(MonosecretError::ProviderOperationFailed(msg))
				if msg.contains("More than one item") =>
			{
				// Multiple items with same title - fall back to ID-based lookup
				if let Some(item_id) = self.find_item_id(item_name, vault)? {
					let args = vec![
						"item", "get", &item_id, "--vault", vault, "--format", "json",
					];

					match self.execute_op_command(&args, None) {
						Ok(output) => Self::extract_value_from_item(&output),
						Err(e) => Err(e),
					}
				} else {
					Ok(None)
				}
			}
			Err(e) => Err(e),
		}
	}

	/// Finds an item by title in the vault and returns its ID.
	///
	/// Uses `op item list` to search for items, which is more reliable than
	/// `op item get` for existence checking because it doesn't fail when
	/// an item exists but has no extractable value.
	///
	/// # Arguments
	///
	/// * `item_name` - The item title to search for
	/// * `vault` - The vault to search in
	///
	/// # Returns
	///
	/// * `Ok(Some(id))` - Item found, returns its ID
	/// * `Ok(None)` - Item not found
	/// * `Err(_)` - Search failed
	fn find_item_id(&self, item_name: &str, vault: &str) -> Result<Option<String>> {
		let args = vec!["item", "list", "--vault", vault, "--format", "json"];

		let output = self.execute_op_command(&args, None)?;

		#[derive(Deserialize)]
		struct ListItem {
			id: String,
			title: String,
		}

		let items: Vec<ListItem> = serde_json::from_str(&output).unwrap_or_default();

		Ok(items
			.into_iter()
			.find(|item| item.title == item_name)
			.map(|item| item.id))
	}

	/// Formats the item name for storage in `OnePassword`.
	///
	/// Creates a hierarchical name using the `folder_prefix` format string.
	/// Supports placeholders: {project}, {profile}, and {key}.
	/// Defaults to "monosecret/{project}/{profile}/{key}" if not configured.
	///
	/// # Arguments
	///
	/// * `project` - The project name
	/// * `key` - The secret key
	/// * `profile` - The profile name
	///
	/// # Returns
	///
	/// A formatted string based on the configured pattern
	fn format_item_name(&self, project: &str, key: &str, profile: &str) -> String {
		let format_string = self
			.config
			.folder_prefix
			.as_deref()
			.unwrap_or("monosecret/{project}/{profile}/{key}");

		format_string
			.replace("{project}", project)
			.replace("{profile}", profile)
			.replace("{key}", key)
	}

	/// Creates a template for a new `OnePassword` item.
	///
	/// This template is serialized to JSON and used with `op item create`.
	/// The item is created as a Secure Note with structured fields.
	///
	/// # Arguments
	///
	/// * `project` - The project name
	/// * `key` - The secret key
	/// * `value` - The secret value
	/// * `profile` - The profile name
	///
	/// # Returns
	///
	/// A `OnePasswordItemTemplate` ready for serialization
	fn create_item_template(
		&self,
		project: &str,
		key: &str,
		value: &SecretBytes,
		profile: &str,
	) -> Result<OnePasswordItemTemplate> {
		Ok(OnePasswordItemTemplate {
			title: self.format_item_name(project, key, profile),
			category: "SECURE_NOTE".to_string(),
			fields: vec![
				OnePasswordFieldTemplate {
					label: "project".to_string(),
					field_type: "STRING".to_string(),
					value: project.to_string(),
				},
				OnePasswordFieldTemplate {
					label: "key".to_string(),
					field_type: "STRING".to_string(),
					value: key.to_string(),
				},
				OnePasswordFieldTemplate {
					label: "value".to_string(),
					field_type: "CONCEALED".to_string(),
					value: super::require_utf8("onepassword", value)?.to_string(),
				},
			],
			tags: vec!["automated".to_string(), project.to_string()],
		})
	}

	/// Extracts the secret value from a `OnePassword` item JSON.
	///
	/// Looks for a field labeled "value" first, then falls back to
	/// password or concealed fields.
	fn extract_value_from_item(output: &str) -> Result<Option<SecretBytes>> {
		let item: OnePasswordItem = serde_json::from_str(output)?;
		Ok(Self::extract_value(&item))
	}

	fn extract_value(item: &OnePasswordItem) -> Option<SecretBytes> {
		// Look for the "value" field
		for field in &item.fields {
			if field.label.as_deref() == Some("value") {
				return field
					.value
					.as_ref()
					.map(|v| SecretBytes::from_utf8(v.clone()));
			}
		}

		// Fallback: look for password field or first concealed field
		for field in &item.fields {
			if field.field_type == "CONCEALED" || field.id == "password" {
				return field
					.value
					.as_ref()
					.map(|v| SecretBytes::from_utf8(v.clone()));
			}
		}

		None
	}
}

/// Diagnostic prefixes from `op` that indicate the CLI cannot serve ANY
/// request (authentication/session/account problems, or the service-account
/// rate limit). Matching is case-insensitive, after the `[ERROR]` log prefix
/// and optional timestamp. A batch failure matching one of these must surface
/// immediately: retrying or fanning out per-secret reads would repeat the same
/// failure N times — and while throttled, every one of those failed attempts
/// is itself a billed request that extends the lockout.
const AUTH_ERROR_PATTERNS: &[&str] = &[
	// Verbatim fragments pinned in the Findings Log (Task 1, live `op` 2.35.0 probes).
	// execute_op_command's canned AUTH_REQUIRED_HELP is matched exactly below;
	// the pattern also recognizes the equivalent structured `op` diagnostic.
	"authentication required",
	"authorization prompt",
	"error initializing client",
	// Service-account rate limiting: "Too many requests. Your client has
	// been rate-limited. Try again in <duration> seconds."
	"too many requests",
];

fn inject_error_is_recoverable(error: &MonosecretError) -> bool {
	let MonosecretError::ProviderOperationFailed(message) = error else {
		return true;
	};

	if message == OP_NOT_INSTALLED_HELP || message == AUTH_REQUIRED_HELP {
		return false;
	}

	!message.lines().any(|line| {
		let Some(diagnostic) = op_error_diagnostic(line) else {
			return false;
		};
		let diagnostic = diagnostic.to_ascii_lowercase();
		AUTH_ERROR_PATTERNS
			.iter()
			.any(|pattern| diagnostic.starts_with(pattern))
	})
}

/// Extracts the start of an `op` structured diagnostic without scanning its payload,
/// which may contain user-controlled vault, item, section, or field names.
fn op_error_diagnostic(line: &str) -> Option<&str> {
	let line = line.trim_start();
	let diagnostic = line.strip_prefix("[ERROR]")?.trim_start();

	let mut parts = diagnostic.splitn(3, char::is_whitespace);
	let Some(date) = parts.next() else {
		return Some(diagnostic);
	};
	let Some(time) = parts.next() else {
		return Some(diagnostic);
	};
	let Some(message) = parts.next() else {
		return Some(diagnostic);
	};

	let is_date = date.split('/').count() == 3
		&& date.split('/').all(|component| {
			!component.is_empty() && component.chars().all(|c| c.is_ascii_digit())
		});
	let is_time = time.split(':').count() == 3
		&& time.split(':').all(|component| {
			!component.is_empty() && component.chars().all(|c| c.is_ascii_digit())
		});

	if is_date && is_time {
		Some(message.trim_start())
	} else {
		Some(diagnostic)
	}
}

/// Whether an `op item get` failure reports the item as absent — the same
/// outcome `op read` classifies as a missing reference, resolvable as `None`
/// without further round trips.
fn error_is_missing_item(error: &MonosecretError) -> bool {
	let MonosecretError::ProviderOperationFailed(message) = error else {
		return false;
	};
	message.contains("isn't an item")
}

/// Whether a batch-fetched item is the one a reference addressed: references
/// may name the item by id or by title, and titles compare case-insensitively
/// (mirroring [`Self::flag_refs_with_existing_items`] matching).
fn item_matches_name(item: &OnePasswordItem, name: &str) -> bool {
	if item.id.as_deref().is_some_and(|id| id == name) {
		return true;
	}

	item.title
		.as_deref()
		.is_some_and(|title| title.trim().to_lowercase() == name.trim().to_lowercase())
}

impl OnePasswordProvider {
	/// Checks that the user is authenticated with `OnePassword`.
	/// Called by the preflight guard before any provider operations, which
	/// dedupes the probe across instances via [`Provider::auth_scope_key`].
	pub(crate) fn check_auth(&self) -> Result<()> {
		match self.is_authenticated() {
			Ok(true) => Ok(()),
			Ok(false) => {
				Err(MonosecretError::ProviderOperationFailed(
					AUTH_REQUIRED_HELP.to_string(),
				))
			}
			Err(e) => Err(e),
		}
	}
}

impl Provider for OnePasswordProvider {
	/// Receives the provider's `depends_on` bootstrap secrets. The conventional
	/// `OP_SERVICE_ACCOUNT_TOKEN` names the service account token every `op`
	/// child process authenticates with (see
	/// [`Self::effective_service_account_token`]); without it a `depends_on`
	/// provider would run `op` as whichever account the CLI finds signed in —
	/// or fail with "account is not signed in" in CI — instead of the service
	/// account the spec declared.
	fn configure_dependency_secrets(&self, dependencies: &[(String, SecretBytes)]) -> Result<()> {
		let mut env = self.dependency_env.lock().map_err(|error| {
			MonosecretError::ProviderOperationFailed(format!(
				"provider dependency delivery failed: {error}"
			))
		})?;

		for (name, value) in dependencies {
			if name == OP_SERVICE_ACCOUNT_TOKEN_ENV {
				env.insert(name.clone(), value.clone());
			}
		}

		Ok(())
	}

	/// Convention items are titled by the folder-prefix format string,
	/// `monosecret/{project}/{profile}/{key}` by default, in the store's
	/// default vault, and read like whole-item references: the `value` field
	/// first, then password/concealed fields.
	fn convention_address(
		&self,
		project: &str,
		profile: &str,
		key: &str,
	) -> Result<crate::config::NativeAddress> {
		Ok(crate::config::NativeAddress {
			item: self.format_item_name(project, key, profile),
			vault: Some(self.get_vault_name()),
			..Default::default()
		})
	}

	/// `vault` overrides the store's default vault, `section`/`field` address a
	/// component within the item. 1Password items are not versioned.
	fn supported_coords(&self) -> &'static [&'static str] {
		&["field", "vault", "section"]
	}

	fn configured_entry_coordinates<'a>(
		&self,
		addr: Address<'a>,
	) -> Result<std::borrow::Cow<'a, crate::config::NativeAddress>> {
		let mut coords = self.operation_coordinates(addr)?;

		if coords.field.is_none() && coords.section.is_none() {
			coords.field = Some("value".to_string());
		}

		Ok(std::borrow::Cow::Owned(coords))
	}

	fn with_credentials(&mut self, credentials: ProviderCredentials) {
		// Stored, not folded into the config: the token is resolved where it is
		// consumed (`execute_op_command`, `auth_scope_key`), and `uri()` keeps
		// reporting the scheme the user actually configured rather than
		// flipping to `onepassword+token://`.
		self.credentials = credentials;
	}

	fn name(&self) -> &str {
		Self::PROVIDER_NAME
	}

	/// Auth state is per account/token (and `op` binary), not per provider
	/// instance, so the preflight probe is shared across instances with the
	/// same identity. Pinned secret references produce one instance per
	/// referenced secret; without this, N references would run N identical
	/// `op vault list` round-trips.
	fn auth_scope_key(&self) -> Option<String> {
		// The token actually in effect, so two instances supplied with
		// different tokens never share a preflight probe. Hashed rather than
		// embedded: the scope key lives in a process-lifetime cache, and a
		// sourced token is kept as a `SecretBytes` precisely so its
		// plaintext never sits in long-lived memory.
		use std::hash::Hash;
		use std::hash::Hasher;
		let mut hasher = std::collections::hash_map::DefaultHasher::new();
		self.effective_service_account_token()
			.as_ref()
			.map(SecretBytes::expose_secret)
			.hash(&mut hasher);
		let token_scope = hasher.finish();
		Some(format!(
			"{:?}",
			(&self.config.account, token_scope, &self.op_command)
		))
	}

	fn uri(&self) -> String {
		// Reconstruct the URI from the config
		// Format: onepassword://[account@]vault or onepassword+token://vault
		let scheme = if self.config.service_account_token.is_some() {
			"onepassword+token"
		} else {
			"onepassword"
		};

		let mut uri = format!("{scheme}://");

		// A configured service account token (from a provider credential or the
		// environment) selects the scheme but is never written into the URI.
		if self.config.service_account_token.is_some() {
			// Just indicate token auth is being used without exposing the token
			if let Some(ref vault) = self.config.default_vault {
				uri.push_str(&ProviderUrl::encode(vault));
			}
		} else {
			// Regular auth: account@vault format
			if let Some(ref account) = self.config.account {
				uri.push_str(&ProviderUrl::encode(account));
				uri.push('@');
			}

			if let Some(ref vault) = self.config.default_vault {
				uri.push_str(&ProviderUrl::encode(vault));
			}
		}

		uri
	}

	/// The vault is part of the resolved entry coordinates, not the account
	/// container identity. Omitting it here lets an explicit `ref.vault`
	/// override two aliases with different URI defaults.
	fn entry_container_identity(&self) -> String {
		match &self.config.account {
			Some(account) => format!("onepassword://{}@", ProviderUrl::encode(account)),
			None => "onepassword://".to_string(),
		}
	}

	/// Retrieves a secret from `OnePassword`.
	///
	/// If multiple items exist with the same title, falls back to ID-based
	/// lookup to retrieve the first matching item.
	///
	/// # Returns
	///
	/// * `Ok(Some(value))` - The secret value if found
	/// * `Ok(None)` - No secret found at the address
	/// * `Err(_)` - Authentication or retrieval error
	fn get(&self, addr: Address<'_>) -> Result<Option<SecretBytes>> {
		let coords = self.operation_coordinates(addr)?;
		let (vault, reference) = self.native_reference(&coords)?;

		match reference {
			// A field-addressed reference goes through `op read`.
			Some(reference) => self.read_reference(&vault, &reference),
			// A whole-item address (every convention secret, and field-less
			// refs) reads via the value/password field extraction of
			// `op item get`.
			None => self.read_item(&vault, &coords.item),
		}
	}

	fn get_with_mode(&self, addr: Address<'_>, mode: ReadMode) -> Result<Option<ProviderValue>> {
		match mode {
			ReadMode::Standard => self.get_with_metadata(addr),
			ReadMode::Otp => {
				let coords = self.operation_coordinates(addr)?;
				let (vault, reference) = self.native_reference(&coords)?;
				let value = match reference {
					Some(reference) => self.read_otp_reference(&vault, &reference)?,
					None => self.read_item_otp(&vault, &coords.item)?,
				};
				Ok(value.map(|code| ProviderValue::new(code, None).non_cacheable()))
			}
		}
	}

	/// Native references only edit existing items. Convention writes can
	/// create a Secure Note after a successful lookup with no matching title.
	fn set(&self, addr: Address<'_>, value: &SecretBytes) -> Result<()> {
		let text = super::require_utf8("onepassword", value)?;
		if self
			.config
			.account
			.as_deref()
			.is_some_and(|s| !safe_selector(s))
		{
			return Err(write_error("Invalid 1Password account"));
		}
		let Address::Convention {
			project,
			profile,
			key,
		} = addr
		else {
			let coords = self.entry_coordinates(addr)?;
			let (vault, reference) = self.native_reference(&coords)?;
			let reference =
				reference.ok_or_else(|| write_error("Missing 1Password write field"))?;
			return self.edit_item(&vault, &reference, None, text, false);
		};

		let vault = self.get_vault_name();
		let title = self.format_item_name(project, key, profile);
		if !safe_selector(&vault) || title.trim().is_empty() {
			return Err(write_error("Invalid 1Password vault or item title"));
		}
		if let Some(id) = self.find_item_id_for_write(&title, &vault)? {
			let reference = SecretReference {
				item: title,
				section: None,
				field: "value".into(),
			};
			return self.edit_item(&vault, &reference, Some(&id), text, true);
		}
		let template = self.create_item_template(project, key, value, profile)?;
		let json = serde_json::to_string(&template)
			.map_err(|_| write_error("Unable to serialize 1Password item template"))?;
		self.execute_write_command(&["item", "create", "--vault", &vault, "-"], Some(&json))?;
		Ok(())
	}

	/// Retrieves multiple secrets from `OnePassword` in a single batch operation.
	///
	/// Whole-item addresses (every convention secret, and field-less refs)
	/// are served from one item listing plus one batched `op item get` call per
	/// vault. Multiple field-addressed refs are served from one batched
	/// `op item get` per vault — one billed read per referenced item, however
	/// many fields it carries — with the original `op inject` path (and
	/// per-secret reads) retained as the correctness fallback.
	fn get_many(&self, requests: &[(&str, Address<'_>)]) -> Result<HashMap<String, SecretBytes>> {
		let typed: Vec<BatchReadRequest<'_>> = requests
			.iter()
			.map(|&(name, address)| {
				BatchReadRequest {
					name,
					address,
					mode: ReadMode::Standard,
				}
			})
			.collect();
		Ok(self
			.get_many_with_modes(&typed)?
			.into_iter()
			.map(|(name, value)| (name, value.value))
			.collect())
	}

	fn get_many_with_modes(
		&self,
		requests: &[BatchReadRequest<'_>],
	) -> Result<HashMap<String, ProviderValue>> {
		if requests.is_empty() {
			return Ok(HashMap::new());
		}

		// Whole-item standard requests as (request name, item title), grouped by vault.
		let mut whole_items: HashMap<String, Vec<(String, String)>> = HashMap::new();
		// Whole-item OTP requests deduplicated by (vault, item).
		let mut whole_otp_indices: HashMap<(String, String), usize> = HashMap::new();
		let mut whole_otps: Vec<(String, String, Vec<String>)> = Vec::new();
		// Field references retain first-seen order while the index deduplicates
		// identical (address, mode) pairs and records every request name to fan out.
		let mut field_ref_indices: HashMap<(String, ReadMode), usize> = HashMap::new();
		let mut field_refs: Vec<(BatchRef, Vec<String>)> = Vec::new();
		let mut lookup_indices: HashMap<(String, String, Option<String>, String, ReadMode), usize> =
			HashMap::new();
		let mut lookup_refs: Vec<(String, SecretReference, ReadMode, Vec<String>)> = Vec::new();

		for request in requests {
			let coords = self.operation_coordinates(request.address)?;
			let (vault, reference) = self.native_reference(&coords)?;

			match reference {
				Some(reference) if !reference_is_op_uri_safe(&vault, &reference) => {
					let key = (
						vault.clone(),
						reference.item.clone(),
						reference.section.clone(),
						reference.field.clone(),
						request.mode,
					);
					if let Some(index) = lookup_indices.get(&key) {
						lookup_refs
							.get_mut(*index)
							.expect("index was inserted for this key")
							.3
							.push(request.name.to_string());
					} else {
						lookup_indices.insert(key, lookup_refs.len());
						lookup_refs.push((
							vault,
							reference,
							request.mode,
							vec![request.name.to_string()],
						));
					}
				}
				Some(reference) => {
					let reference_uri = Self::reference_uri(&vault, &reference);
					let key = (reference_uri.clone(), request.mode);
					if let Some(index) = field_ref_indices.get(&key) {
						field_refs
							.get_mut(*index)
							.expect("index was inserted for this uri")
							.1
							.push(request.name.to_string());
					} else {
						field_ref_indices.insert(key, field_refs.len());
						let batch_ref = BatchRef {
							uri: reference_uri,
							vault: vault.clone(),
							item: reference.item.clone(),
							section: reference.section.clone(),
							field: reference.field.clone(),
							mode: request.mode,
						};
						field_refs.push((batch_ref, vec![request.name.to_string()]));
					}
				}
				None if request.mode == ReadMode::Otp => {
					let key = (vault.clone(), coords.item.clone());
					if let Some(index) = whole_otp_indices.get(&key) {
						whole_otps
							.get_mut(*index)
							.expect("index was inserted for this whole-item OTP key")
							.2
							.push(request.name.to_string());
					} else {
						whole_otp_indices.insert(key, whole_otps.len());
						whole_otps.push((vault, coords.item, vec![request.name.to_string()]));
					}
				}
				None => {
					whole_items
						.entry(vault)
						.or_default()
						.push((request.name.to_string(), coords.item.clone()));
				}
			}
		}

		let wrap_value = |bytes: SecretBytes, mode: ReadMode| -> ProviderValue {
			let value = ProviderValue::new(bytes, None);
			match mode {
				ReadMode::Standard => value,
				ReadMode::Otp => value.non_cacheable(),
			}
		};

		let mut results = HashMap::new();

		for (vault, items) in whole_items {
			for (name, bytes) in self.get_items_batch(&vault, items)? {
				results.insert(name, ProviderValue::new(bytes, None));
			}
		}

		if !whole_otps.is_empty() {
			let otp_values: Vec<Result<Option<SecretBytes>>> = super::map_concurrently(
				&whole_otps,
				super::get_each_concurrency(),
				|(v, item, _)| self.read_item_otp(v, item),
			);
			for ((_, _, names), value) in whole_otps.iter().zip(otp_values) {
				if let Some(code) = value? {
					let wrapped = ProviderValue::new(code, None).non_cacheable();
					for name in names {
						results.insert(name.clone(), wrapped.clone());
					}
				}
			}
		}

		let refs: Vec<BatchRef> = field_refs.iter().map(|(r, _)| r.clone()).collect();
		let values = self.read_reference_uris(&refs)?;

		for ((batch_ref, names), value) in field_refs.into_iter().zip(values) {
			if let Some(value) = value {
				let wrapped = wrap_value(value, batch_ref.mode);
				for name in names {
					results.insert(name, wrapped.clone());
				}
			}
		}

		let lookup_values: Vec<Result<Option<SecretBytes>>> = super::map_concurrently(
			&lookup_refs,
			super::get_each_concurrency(),
			|(v, r, mode, _)| {
				match mode {
					ReadMode::Standard => self.read_field_via_item(v, r),
					ReadMode::Otp => self.read_otp_field_via_item(v, r),
				}
			},
		);
		for ((_, _, mode, names), value) in lookup_refs.iter().zip(lookup_values) {
			if let Some(value) = value? {
				let wrapped = wrap_value(value, *mode);
				for name in names {
					results.insert(name.clone(), wrapped.clone());
				}
			}
		}

		Ok(results)
	}
}

impl OnePasswordProvider {
	/// Fetches the given `(request name, item title)` pairs from one vault:
	/// lists the vault once to resolve titles to ids, then pipes every matching
	/// id through one `op item get` process and extracts each value/password
	/// field from the returned JSON stream.
	fn get_items_batch(
		&self,
		vault: &str,
		items: Vec<(String, String)>,
	) -> Result<HashMap<String, SecretBytes>> {
		// List all items in the vault once
		let args = vec!["item", "list", "--vault", vault, "--format", "json"];
		let output = self.execute_op_command(&args, None)?;

		#[derive(Deserialize)]
		struct ListItem {
			id: String,
			title: String,
		}

		let listed: Vec<ListItem> = serde_json::from_str(&output).unwrap_or_default();

		// Build a map of item titles to IDs for quick lookup
		let item_map: HashMap<String, String> = listed
			.into_iter()
			.map(|item| (item.title, item.id))
			.collect();

		// Find which titles exist and need to be fetched. Multiple request names
		// may resolve to one physical item, so fetch each id once and fan its
		// value back out afterwards.
		let mut fetch_indices: HashMap<String, usize> = HashMap::new();
		let mut to_fetch: Vec<(String, Vec<String>)> = Vec::new();

		for (name, title) in items {
			let Some(item_id) = item_map.get(&title) else {
				continue;
			};

			if let Some(index) = fetch_indices.get(item_id) {
				to_fetch
					.get_mut(*index)
					.expect("index was inserted for this item")
					.1
					.push(name);
			} else {
				fetch_indices.insert(item_id.clone(), to_fetch.len());
				to_fetch.push((item_id.clone(), vec![name]));
			}
		}

		if to_fetch.is_empty() {
			return Ok(HashMap::new());
		}

		// `op item get` treats each stdin line as an item specifier and emits
		// one JSON document per item. Do not pass `-`: current CLI versions can
		// interpret it as an additional literal item. This keeps desktop-app
		// authentication to one connection instead of spawning one `op`
		// process per secret.
		let mut input = to_fetch
			.iter()
			.map(|(item_id, _)| item_id.as_str())
			.collect::<Vec<_>>()
			.join("\n");
		input.push('\n');
		let output = self.execute_op_command(
			&["item", "get", "--vault", vault, "--format", "json"],
			Some(&input),
		)?;

		let fetched: Vec<OnePasswordItem> = Self::parse_item_documents(&output)?;

		let expected_count = to_fetch.len();
		let mut names_by_id: HashMap<String, Vec<String>> = to_fetch.into_iter().collect();

		let mut results = HashMap::new();

		for item in fetched {
			let item_id = item.id.as_deref().ok_or_else(|| {
				MonosecretError::ProviderOperationFailed(
					"1Password CLI batch response omitted an item ID".to_string(),
				)
			})?;
			let names = names_by_id.remove(item_id).ok_or_else(|| {
				MonosecretError::ProviderOperationFailed(
					"1Password CLI batch response contained an unexpected item".to_string(),
				)
			})?;

			if let Some(value) = Self::extract_value(&item) {
				for name in names {
					results.insert(name, value.clone());
				}
			}
		}

		if !names_by_id.is_empty() {
			return Err(MonosecretError::ProviderOperationFailed(format!(
				"1Password CLI returned {} of {expected_count} requested items",
				expected_count - names_by_id.len()
			)));
		}

		Ok(results)
	}
}

impl Default for OnePasswordProvider {
	/// Creates a `OnePasswordProvider` with default configuration.
	///
	/// Uses interactive authentication and the "Private" vault by default.
	fn default() -> Self {
		Self::new(OnePasswordConfig::default())
	}
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // test fixtures: indexing is the assertion
mod tests {
	use url::Url;

	use super::*;

	fn config(s: &str) -> OnePasswordConfig {
		OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse(s).unwrap())).unwrap()
	}

	#[test]
	fn try_from_parses_account_and_vault() {
		let c = config("onepassword://work@Production");
		assert_eq!(c.account.as_deref(), Some("work"));
		assert_eq!(c.default_vault.as_deref(), Some("Production"));
		assert_eq!(c.service_account_token, None);
	}

	#[test]
	fn try_from_parses_vault_only() {
		let c = config("onepassword://Production");
		assert_eq!(c.account, None);
		assert_eq!(c.default_vault.as_deref(), Some("Production"));
	}

	#[test]
	fn op_token_uri_parses_vault_and_reference_base_path() {
		let c = config("op+token://Development/Dotfiles");
		assert_eq!(c.account, None);
		assert_eq!(c.default_vault.as_deref(), Some("Development"));
		assert_eq!(c.reference_base_path, vec!["Dotfiles"]);
		// A multi-segment base path is preserved as the shared item path.
		let nested = config("op+token://Development/Shared/team");
		assert_eq!(nested.reference_base_path, vec!["Shared", "team"]);
	}

	#[test]
	fn op_token_uri_rejects_a_token_in_the_uri() {
		let err = OnePasswordConfig::try_from(&ProviderUrl::new(
			Url::parse("op+token://acct:ops_tok@Development/Dotfiles").unwrap(),
		))
		.unwrap_err();
		let msg = format!("{err}");
		assert!(
			msg.contains("no longer accepts the service account token in the URI"),
			"expected a token-in-URI refusal, got: {msg}"
		);
	}

	#[test]
	fn op_token_reference_base_path_folds_item_into_section() {
		let provider = OnePasswordProvider::new(config("op+token://Development/Dotfiles"));
		let address = Address::Native(&crate::config::NativeAddress {
			item: "ai".to_string(),
			field: Some("OPENAI_API_KEY".to_string()),
			..Default::default()
		});
		let coords = provider.operation_coordinates(address).unwrap();
		assert_eq!(coords.item, "Dotfiles");
		assert_eq!(coords.section.as_deref(), Some("ai"));
		assert_eq!(coords.field.as_deref(), Some("OPENAI_API_KEY"));
		assert_eq!(coords.vault.as_deref(), Some("Development"));
	}

	#[test]
	fn op_token_reference_base_path_is_a_noop_when_unset() {
		let provider = OnePasswordProvider::new(config("onepassword://Development"));
		let address = Address::Native(&crate::config::NativeAddress {
			item: "ai".to_string(),
			field: Some("OPENAI_API_KEY".to_string()),
			..Default::default()
		});
		let coords = provider.operation_coordinates(address).unwrap();
		assert_eq!(coords.item, "ai");
		assert_eq!(coords.section, None);
		assert_eq!(coords.vault.as_deref(), Some("Development"));
	}

	#[test]
	fn same_entries_treats_an_implicit_vault_as_the_configured_default() {
		let provider = OnePasswordProvider::new(config("onepassword://Production"));
		let implicit = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let explicit = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("credential".to_string()),
			vault: Some("Production".to_string()),
			..Default::default()
		};

		assert!(
			provider
				.same_entries(
					Address::Native(&implicit),
					&provider,
					Address::Native(&explicit),
				)
				.unwrap(),
			"addresses that operations send to one 1Password field must compare equal"
		);
	}

	#[test]
	fn same_entries_treats_an_implicit_field_as_the_value_field() {
		let provider = OnePasswordProvider::new(config("onepassword://Production"));
		let implicit = crate::config::NativeAddress {
			item: "API Key".to_string(),
			..Default::default()
		};
		let explicit = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("value".to_string()),
			..Default::default()
		};

		assert!(
			provider
				.same_entries(
					Address::Native(&implicit),
					&provider,
					Address::Native(&explicit),
				)
				.unwrap()
		);
	}

	#[test]
	fn same_entries_uses_explicit_vaults_instead_of_provider_defaults() {
		let production = OnePasswordProvider::new(config("onepassword://work@Production"));
		let development = OnePasswordProvider::new(config("onepassword://work@Development"));
		let address = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("credential".to_string()),
			vault: Some("Shared".to_string()),
			..Default::default()
		};

		assert!(
			production
				.same_entries(
					Address::Native(&address),
					&development,
					Address::Native(&address),
				)
				.unwrap()
		);
	}

	/// Both userinfo spellings the token scheme used to accept are now refused,
	/// through the real construction path, in an error that says where the token
	/// belongs instead and never repeats the token back.
	///
	/// The two spellings are refused by different checks — the password position
	/// by the shared URI gate, the username position by this provider — so both
	/// are exercised end to end rather than against this module's `try_from`.
	#[test]
	fn try_from_token_scheme_rejects_a_token_in_the_uri() {
		for source in [
			"onepassword+token://ops_tok@Private",
			"onepassword+token://acct:ops_tok@Private",
		] {
			let Err(error) = Box::<dyn Provider>::try_from(source) else {
				panic!("{source} was accepted");
			};
			let message = error.to_string();
			assert!(
				message.contains("service_account_token"),
				"{source}: {message}"
			);
			assert!(!message.contains("ops_tok"), "{source}: {message}");
		}

		// The documented single-token form additionally names the environment
		// fallback and how to keep the scheme.
		let message = config_err("onepassword+token://ops_tok@Private").to_string();
		assert!(message.contains("OP_SERVICE_ACCOUNT_TOKEN"), "{message}");
		assert!(message.contains("onepassword+token://<vault>"), "{message}");
	}

	/// The scheme itself still selects service account authentication; only the
	/// embedded token is gone.
	#[test]
	fn try_from_token_scheme_without_a_token_selects_the_vault() {
		let c = config("onepassword+token://Private");
		assert_eq!(c.default_vault.as_deref(), Some("Private"));
		assert_eq!(c.service_account_token, None);
		assert_eq!(c.account, None);
	}

	#[test]
	fn try_from_ignores_localhost_host() {
		let c = config("onepassword://localhost");
		assert_eq!(c.default_vault, None);
		assert_eq!(c.account, None);
	}

	// Note: the `"1password"` guard arm in `try_from` is effectively unreachable
	// via ProviderUrl, because `Url::parse` rejects schemes that start with a
	// digit (RFC 3986). It therefore cannot be exercised through a real URL.
	#[test]
	fn try_from_rejects_unknown_scheme() {
		let err =
			OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse("keyring://vault").unwrap()))
				.unwrap_err();
		assert!(err.to_string().contains("Invalid scheme"));
	}

	#[test]
	fn get_vault_name_defaults_to_private() {
		let default = OnePasswordProvider::new(OnePasswordConfig::default());
		assert_eq!(default.get_vault_name(), "Private");

		let configured = OnePasswordProvider::new(config("onepassword://Production"));
		assert_eq!(configured.get_vault_name(), "Production");
	}

	#[test]
	fn format_item_name_default_and_custom() {
		let default = OnePasswordProvider::new(OnePasswordConfig::default());
		assert_eq!(
			default.format_item_name("proj", "KEY", "prod"),
			"monosecret/proj/prod/KEY"
		);

		let custom = OnePasswordProvider::new(OnePasswordConfig {
			folder_prefix: Some("{project}-{key}".to_string()),
			..Default::default()
		});
		assert_eq!(custom.format_item_name("proj", "KEY", "prod"), "proj-KEY");
	}

	#[test]
	fn uri_for_account_round_trips() {
		let provider = OnePasswordProvider::new(config("onepassword://work@Production"));
		assert_eq!(provider.uri(), "onepassword://work@Production");
	}

	#[test]
	fn uri_for_token_does_not_leak_secret() {
		// The token now reaches the config from a provider credential or the
		// environment rather than the URI, and still must not resurface in the
		// `uri()` the audit log persists.
		let mut config = config("onepassword+token://Private");
		config.service_account_token = Some("ops_secret_tok".to_string());
		let provider = OnePasswordProvider::new(config);
		let uri = provider.uri();
		assert_eq!(uri, "onepassword+token://Private");
		assert!(!uri.contains("ops_secret_tok"));
	}

	fn config_err(s: &str) -> MonosecretError {
		OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse(s).unwrap())).unwrap_err()
	}

	/// Every URI shape that used to be an instance-level reference now errors
	/// with a pointer at the `ref` table.
	#[test]
	fn item_paths_are_rejected_with_ref_hint() {
		// A full reference gets the exact translation.
		let err = config_err("op://Infra/db/password");
		assert!(
			err.to_string()
				.contains("ref = { vault = \"Infra\", item = \"db\", field = \"password\" }"),
			"{err}"
		);

		// A bare op:// with no path still points at `ref`.
		let err = config_err("op://Infra");
		assert!(
			err.to_string().contains("addressed with a secret's `ref`"),
			"{err}"
		);

		// Odd shapes (single segment, too deep) get the generic pointer.
		let err = config_err("onepassword://vault/Production");
		assert!(
			err.to_string().contains("addressed with a secret's `ref`"),
			"{err}"
		);
		let err = config_err("op://Infra/a/b/c/d");
		assert!(
			err.to_string().contains("addressed with a secret's `ref`"),
			"{err}"
		);
	}

	#[test]
	fn pasted_reference_hint_preserves_spaces() {
		// Spaces in vault and item names must survive into the translation
		// hint, since users paste references straight from the 1Password app.
		let Err(err) = Box::<dyn Provider>::try_from("op://Prod Vault/My Item/field") else {
			panic!("op:// provider spec must be rejected");
		};
		assert!(
			err.to_string().contains(
				"ref = { vault = \"Prod Vault\", item = \"My Item\", field = \"field\" }"
			),
			"{err}"
		);
	}

	/// A native address maps its coordinates onto the internal reference: the
	/// `vault` key overrides the store's default vault, `section` and `field`
	/// carry through.
	#[test]
	fn native_address_maps_coordinates_with_vault_override() {
		let provider = OnePasswordProvider::new(config("onepassword://Personal"));
		let addr = crate::config::NativeAddress {
			item: "db".into(),
			field: Some("password".into()),
			section: Some("api".into()),
			vault: Some("Production".into()),
			..Default::default()
		};
		let (vault, reference) = provider.native_reference(&addr).unwrap();
		assert_eq!(vault, "Production");
		let reference = reference.expect("field-addressed reference");
		assert_eq!(
			OnePasswordProvider::reference_uri(&vault, &reference),
			"op://Production/db/api/password"
		);
	}

	/// Without a `vault` key, the store URI's vault applies.
	#[test]
	fn native_address_vault_defaults_to_store_vault() {
		let provider = OnePasswordProvider::new(config("onepassword://Personal"));
		let addr = crate::config::NativeAddress {
			item: "db".into(),
			field: Some("password".into()),
			..Default::default()
		};
		let (vault, _) = provider.native_reference(&addr).unwrap();
		assert_eq!(vault, "Personal");
	}

	/// A whole-item address (no `field`) resolves to no internal reference:
	/// reads go through the convention item extraction.
	#[test]
	fn native_address_without_field_names_the_whole_item() {
		let provider = OnePasswordProvider::new(config("onepassword://Personal"));
		let addr = crate::config::NativeAddress {
			item: "My API Item".into(),
			..Default::default()
		};
		let (_, reference) = provider.native_reference(&addr).unwrap();
		assert!(reference.is_none());
	}

	/// 1Password items are not versioned; the coordinate is rejected.
	#[test]
	fn native_address_rejects_version() {
		let provider = OnePasswordProvider::new(config("onepassword://Personal"));
		let addr = crate::config::NativeAddress {
			item: "db".into(),
			version: Some("3".into()),
			..Default::default()
		};
		let err = provider.resolve_coords(Address::Native(&addr)).unwrap_err();
		assert!(err.to_string().contains("`version`"), "{err}");
	}

	/// A `section` only makes sense when addressing a `field` within it.
	#[test]
	fn native_address_section_requires_field() {
		let provider = OnePasswordProvider::new(config("onepassword://Personal"));
		let addr = crate::config::NativeAddress {
			item: "db".into(),
			section: Some("api".into()),
			..Default::default()
		};
		let err = provider.native_reference(&addr).unwrap_err();
		assert!(err.to_string().contains("need a `field`"), "{err}");
	}

	fn command_args(command: &Command) -> Vec<String> {
		command
			.get_args()
			.map(|arg| arg.to_string_lossy().into_owned())
			.collect()
	}

	fn command_envs(command: &Command) -> Vec<(String, String)> {
		command
			.get_envs()
			.filter_map(|(key, value)| {
				value.map(|value| {
					(
						key.to_string_lossy().into_owned(),
						value.to_string_lossy().into_owned(),
					)
				})
			})
			.collect()
	}

	/// A `depends_on`-delivered `OP_SERVICE_ACCOUNT_TOKEN` must reach every
	/// `op` child process. Dropping it (the pre-0.3.3 behavior) runs `op` as
	/// whichever account the CLI finds signed in, so a service-account setup
	/// fails with "<vault> isn't a vault in this account" or "account is not
	/// signed in" even though resolution itself succeeded.
	#[test]
	fn dependency_token_is_exported_to_op_children() {
		let mut provider = OnePasswordProvider::new(config("op+token://Development/Dotfiles"));
		provider
			.configure_dependency_secrets(&[
				("IGNORED".into(), SecretBytes::from_utf8("ignored")),
				(
					"OP_SERVICE_ACCOUNT_TOKEN".into(),
					SecretBytes::from_utf8("dependency-token"),
				),
			])
			.unwrap();

		let observed_env = std::sync::Arc::new(Mutex::new(Vec::new()));
		let observed = std::sync::Arc::clone(&observed_env);
		provider.command_override = Some(std::sync::Arc::new(move |command, _stdin| {
			observed.lock().unwrap().extend(command_envs(command));
			let args = command_args(command);
			match args.first().map(String::as_str) {
				// Whole-field reads resolve through `op read op://...`.
				Some("read") => Ok("secret".to_string()),
				_ => Ok(r#"[{"id":"item-id","title":"Dotfiles","fields":[{"id":"password","value":"secret","label":"password"}]}]"#.to_string()),
			}
		}));

		let addr = crate::config::NativeAddress {
			item: "Dotfiles".into(),
			field: Some("password".into()),
			..Default::default()
		};
		let value = provider
			.get(Address::Native(&addr))
			.unwrap()
			.expect("stub returns the item");
		assert_eq!(value.expose_secret(), b"secret");

		let envs = observed_env.lock().unwrap();
		assert!(
			envs.iter().any(|(key, value)| {
				key == "OP_SERVICE_ACCOUNT_TOKEN" && value == "dependency-token"
			}),
			"the dependency token must be exported to every op child: {envs:?}"
		);
	}

	/// An explicitly supplied provider credential outranks the `depends_on`
	/// one, so a deliberate configuration can never be silently overridden by
	/// the bootstrap secret.
	#[test]
	fn credential_service_token_outranks_dependency_token() {
		let config = OnePasswordConfig {
			service_account_token: Some("credential-token".to_string()),
			..OnePasswordConfig::default()
		};
		let provider = OnePasswordProvider::new(config);
		provider
			.configure_dependency_secrets(&[(
				"OP_SERVICE_ACCOUNT_TOKEN".into(),
				SecretBytes::from_utf8("dependency-token"),
			)])
			.unwrap();

		assert_eq!(
			provider
				.effective_service_account_token()
				.as_ref()
				.map(SecretBytes::expose_secret),
			Some(b"credential-token".as_slice()),
		);
	}

	#[test]
	fn dependency_token_outranks_ambient_environment() {
		let _guard = crate::tests::EnvVarGuard::set("OP_SERVICE_ACCOUNT_TOKEN", "ambient-token");
		let provider = OnePasswordProvider::new(config("op+token://Development/Dotfiles"));
		provider
			.configure_dependency_secrets(&[(
				"OP_SERVICE_ACCOUNT_TOKEN".into(),
				SecretBytes::from_utf8("dependency-token"),
			)])
			.unwrap();

		assert_eq!(
			provider
				.effective_service_account_token()
				.as_ref()
				.map(SecretBytes::expose_secret),
			Some(b"dependency-token".as_slice()),
		);
	}

	#[cfg(unix)]
	#[test]
	fn file_credential_bytes_reach_op_without_environment_fallback() {
		use std::os::unix::ffi::OsStrExt;

		use crate::config::CredentialSource;
		use crate::config::NativeAddress;

		let _lock = crate::tests::scrub_resolution_env();
		let _env = crate::tests::EnvVarGuard::set(OP_SERVICE_ACCOUNT_TOKEN_ENV, "another-identity");
		let dir = tempfile::tempdir().unwrap();
		let bytes = b"explicit-token\xff";
		std::fs::write(dir.path().join("token"), bytes).unwrap();
		let secrets = crate::tests::secrets_with_credential_alias(
			"onepassword://",
			HashMap::from([(
				SERVICE_ACCOUNT_TOKEN.into(),
				CredentialSource {
					provider: format!("file://{}", dir.path().display()),
					reference: Some(NativeAddress {
						item: "token".into(),
						..Default::default()
					}),
				},
			)]),
		);
		let credentials = secrets
			.resolve_provider_credentials("target", "default")
			.unwrap();

		let mut provider = OnePasswordProvider::new(OnePasswordConfig::default());
		provider.with_credentials(credentials);
		provider.command_override = Some(std::sync::Arc::new(move |command, _| {
			let token = command
				.get_envs()
				.find(|(key, _)| *key == OP_SERVICE_ACCOUNT_TOKEN_ENV)
				.unwrap()
				.1
				.unwrap();
			assert_eq!(token.as_bytes(), bytes);
			Ok("selected explicit credential".into())
		}));
		assert_eq!(
			provider.execute_op_command(&["whoami"], None).unwrap(),
			"selected explicit credential"
		);

		let scope = provider.auth_scope_key();
		provider.with_credentials(ProviderCredentials::from([(
			SERVICE_ACCOUNT_TOKEN.into(),
			SecretBytes::from_slice(b"explicit-token\xfe"),
		)]));
		assert_ne!(scope, provider.auth_scope_key());
	}

	#[test]
	fn nul_credential_fails_before_op_can_use_another_identity() {
		let _lock = crate::tests::scrub_resolution_env();
		let _env = crate::tests::EnvVarGuard::set(OP_SERVICE_ACCOUNT_TOKEN_ENV, "another-identity");
		let mut provider = OnePasswordProvider::new(OnePasswordConfig::default());
		provider.with_credentials(ProviderCredentials::from([(
			SERVICE_ACCOUNT_TOKEN.into(),
			SecretBytes::from_slice(b"private-token\0"),
		)]));
		provider.command_override = Some(std::sync::Arc::new(|_, _| panic!("op must not run")));
		let error = provider.execute_op_command(&["whoami"], None).unwrap_err();
		assert!(error.to_string().contains("NUL"));
		assert!(!format!("{error:?}: {error}").contains("private-token"));
	}

	#[test]
	fn set_conceals_the_value_field_on_new_items() {
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(std::sync::Arc::new(|command, stdin| {
			let args = command_args(command);
			if args == ["item", "list", "--vault", "Personal", "--format", "json"] {
				return Ok("[]".to_string());
			}
			assert_eq!(args, ["item", "create", "--vault", "Personal", "-"]);
			let template: serde_json::Value = serde_json::from_str(stdin.unwrap()).unwrap();
			assert_eq!(template["title"], "monosecret/proj/prod/API_KEY");
			assert_eq!(template["category"], "SECURE_NOTE");
			assert_eq!(
				template["fields"],
				serde_json::json!([
					{"label": "project", "type": "STRING", "value": "proj"},
					{"label": "key", "type": "STRING", "value": "API_KEY"},
					{"label": "value", "type": "CONCEALED", "value": "test secret"},
				])
			);
			Ok(String::new())
		}));

		provider
			.set(
				Address::Convention {
					project: "proj",
					profile: "prod",
					key: "API_KEY",
				},
				&SecretBytes::from_utf8("test secret"),
			)
			.unwrap();
	}

	fn framed_output(template: &InjectTemplate, values: &[&str]) -> String {
		let mut output = String::new();

		for ((start, end), value) in template.frames.iter().zip(values) {
			output.push_str(start);
			output.push_str(value);
			output.push_str(end);
		}

		output
	}

	fn secret_matches(results: &HashMap<String, SecretBytes>, name: &str, expected: &str) -> bool {
		results
			.get(name)
			.is_some_and(|value| value.expose_secret() == expected.as_bytes())
	}

	#[test]
	fn inject_template_round_trips_arbitrary_utf8_values() {
		let references: Vec<String> = (0..7)
			.map(|index| format!("op://vault/item/{index}"))
			.collect();
		let template = InjectTemplate::new(&references, "deterministic-nonce");
		let values = [
			"contains=equals",
			"\"quoted\"",
			r"back\slash",
			"Zażółć gęślą jaźń 🔐",
			"",
			" spaces stay ",
			"first line\nsecond line\nthird line",
		];

		for reference in &references {
			let expression = format!("{{{{ {reference} }}}}");
			assert_eq!(template.input.matches(&expression).count(), 1);
		}

		assert!(
			values
				.iter()
				.filter(|value| !value.is_empty())
				.all(|value| !template.input.contains(value))
		);

		let parsed = template.parse(&framed_output(&template, &values)).unwrap();
		assert!(
			parsed
				.iter()
				.zip(values)
				.all(|(actual, expected)| actual == expected)
		);
	}

	#[test]
	fn inject_parser_accepts_cli_trailing_newline_without_trimming_values() {
		let references = vec!["op://vault/item/one".to_string()];
		let template = InjectTemplate::new(&references, "deterministic-nonce");
		let value = " secret whitespace stays \n";
		let output = format!("{}\n", framed_output(&template, &[value]));

		assert_eq!(template.parse(&output).unwrap(), [value]);
	}

	#[test]
	fn inject_parser_rejects_malformed_output_without_echoing_it() {
		let references = vec![
			"op://vault/item/one".to_string(),
			"op://vault/item/two".to_string(),
		];
		let template = InjectTemplate::new(&references, "deterministic-nonce");
		let valid = framed_output(&template, &["first", "second"]);
		let (first_start, first_end) = &template.frames[0];
		let (second_start, second_end) = &template.frames[1];
		let sensitive = "DO_NOT_ECHO_PLAINTEXT";
		let malformed = [
			valid.trim_end_matches(second_end).to_string(),
			format!("{valid}{first_start}{first_end}"),
			format!("{second_start}second{second_end}{first_start}first{first_end}"),
			format!("unexpected{valid}"),
			format!("{valid}\n\n"),
			format!("{valid} \n"),
			format!(
				"{first_start}{sensitive}{first_end}{first_end}{second_start}second{second_end}"
			),
		];

		for output in malformed {
			let error = template.parse(&output).unwrap_err().to_string();
			assert_eq!(
				error,
				"Provider operation failed: 1Password CLI returned malformed output from 'op inject'"
			);
			assert!(!error.contains(sensitive));
			assert!(!error.contains(&output));
		}
	}

	#[test]
	fn field_refs_resolve_from_one_item_get_per_vault() {
		use std::sync::Arc;
		use std::sync::Mutex;

		#[derive(Debug)]
		struct ObservedCall {
			args: Vec<String>,
			stdin: Option<String>,
			token_is_set: bool,
		}

		let calls = Arc::new(Mutex::new(Vec::<ObservedCall>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(OnePasswordConfig {
			account: Some("work".to_string()),
			default_vault: Some("Personal Vault".to_string()),
			service_account_token: Some("ops_test_token".to_string()),
			..Default::default()
		});
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let token_is_set = command.get_envs().any(|(key, value)| {
				key == OP_SERVICE_ACCOUNT_TOKEN_ENV
					&& value.is_some_and(|value| value == "ops_test_token")
			});
			let stdin = stdin.map(str::to_string);
			observed.lock().unwrap().push(ObservedCall {
				args: args.clone(),
				stdin: stdin.clone(),
				token_is_set,
			});
			let words: Vec<&str> = args.iter().map(String::as_str).collect();
			match words.as_slice() {
				[
					"--account",
					"work",
					"item",
					"get",
					"--vault",
					"Personal Vault",
					"--format",
					"json",
				] => {
					assert_eq!(stdin.as_deref(), Some("API Key\n"));
					Ok(serde_json::json!([{
						"id": "api-key-id",
						"title": "API Key",
						"fields": [{
							"id": "password",
							"type": "STRING",
							"label": "password",
							"value": "first=\"value\"\\with\nlines 🔐",
						}],
					}])
					.to_string())
				}
				[
					"--account",
					"work",
					"item",
					"get",
					"--vault",
					"Prod Vault",
					"--format",
					"json",
				] => {
					assert_eq!(stdin.as_deref(), Some("Database\n"));
					Ok(serde_json::json!([{
						"id": "database-id",
						"title": "Database",
						"sections": [{"id": "s-1", "label": "API Section"}],
						"fields": [{
							"id": "client secret",
							"type": "STRING",
							"label": "client secret",
							"value": "",
							"section": {"id": "s-1"},
						}],
					}])
					.to_string())
				}
				other => unreachable!("unexpected mocked command: {other:?}"),
			}
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let duplicate = first.clone();
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			section: Some("API Section".to_string()),
			field: Some("client secret".to_string()),
			vault: Some("Prod Vault".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("FIRST_COPY", Address::Native(&duplicate)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(
			calls.len(),
			2,
			"one batched item get per vault, however many references share the item"
		);
		assert_eq!(
			calls[0].args,
			[
				"--account",
				"work",
				"item",
				"get",
				"--vault",
				"Personal Vault",
				"--format",
				"json"
			]
		);
		assert!(calls[0].token_is_set);
		assert_eq!(
			calls[0].stdin.as_deref(),
			Some("API Key\n"),
			"the batch carries the item name exactly once"
		);
		assert_eq!(
			calls[1].args,
			[
				"--account",
				"work",
				"item",
				"get",
				"--vault",
				"Prod Vault",
				"--format",
				"json"
			]
		);
		assert!(secret_matches(
			&results,
			"FIRST",
			"first=\"value\"\\with\nlines 🔐"
		));
		assert!(secret_matches(
			&results,
			"FIRST_COPY",
			"first=\"value\"\\with\nlines 🔐"
		));

		assert!(secret_matches(&results, "SECOND", ""));
	}

	/// The dotfiles shape: a whole profile's secrets pinned as sectioned
	/// references to one shared item cost exactly one item read, not one per
	/// secret (`op inject` resolves each reference as an individually billed
	/// read against the service-account rate limits).
	#[test]
	fn shared_item_manifest_costs_one_item_get() {
		use std::sync::Arc;
		use std::sync::Mutex;

		// (secret name, section path, field) mirroring
		// `op+token://Development/Dotfiles` with `path = [...]` providers.
		let manifest: Vec<(&str, &str, &str)> = vec![
			("GITHUB_TOKEN", "forges", "GITHUB_TOKEN"),
			("NIX_GITHUB_TOKEN", "nix", "GITHUB_TOKEN"),
			("GOOGLE_API_KEY", "google", "GOOGLE_API_KEY"),
			("OPENAI_API_KEY", "ai", "OPENAI_API_KEY"),
			("OLLAMA_CLOUD_API_KEY", "ai", "OLLAMA_CLOUD_API_KEY"),
			("HUGGING_FACE_TOKEN", "ai", "HUGGING_FACE_TOKEN"),
			("XIAOMI_MIMO_API_KEY", "ai", "XIAOMI_MIMO_API_KEY"),
			("PULUMI_TOKEN", "infra", "PULUMI_TOKEN"),
			("NPM_TOKEN", "registries", "NPM_TOKEN"),
			("CARGO_REGISTRY_TOKEN", "registries", "CARGO_REGISTRY_TOKEN"),
			("FLAKEHUB_TOKEN", "registries", "FLAKEHUB_TOKEN"),
			("DISCORD_CLIENT_ID", "discord", "DISCORD_CLIENT_ID"),
			("DISCORD_CLIENT_SECRET", "discord", "DISCORD_CLIENT_SECRET"),
			("BACKBLAZE_KEY_ID", "backblaze", "BACKBLAZE_KEY_ID"),
			("BACKBLAZE_KEY_NAME", "backblaze", "BACKBLAZE_KEY_NAME"),
			(
				"BACKBLAZE_APPLICATION_KEY",
				"backblaze",
				"BACKBLAZE_APPLICATION_KEY",
			),
		];

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let stubbed_manifest = manifest.clone();
		let mut provider = OnePasswordProvider::new(config("op+token://Development/Dotfiles"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			observed
				.lock()
				.unwrap()
				.push((args.clone(), stdin.map(str::to_string)));
			assert_eq!(
				args,
				["item", "get", "--vault", "Development", "--format", "json"]
			);
			assert_eq!(stdin.expect("batched item names on stdin"), "Dotfiles\n");
			let section_fields: Vec<Value> = stubbed_manifest
				.iter()
				.map(|(_name, section, field)| {
					serde_json::json!({
						"id": field,
						"type": "CONCEALED",
						"label": field,
						"value": format!("value-for-{field}"),
						"section": {"id": section},
					})
				})
				.collect();
			let sections: Vec<Value> = stubbed_manifest
				.iter()
				.map(
					|(_name, section, _field)| serde_json::json!({"id": section, "label": section}),
				)
				.collect();
			Ok(serde_json::json!([{
				"id": "dotfiles-id",
				"title": "Dotfiles",
				"sections": sections,
				"fields": section_fields,
			}])
			.to_string())
		}));

		let addresses: Vec<crate::config::NativeAddress> = manifest
			.iter()
			.map(|(_name, section, field)| {
				crate::config::NativeAddress {
					// Under `op+token://Development/Dotfiles`, the address's item
					// is folded into a section of the shared Dotfiles item (see
					// `apply_reference_base_path`).
					item: (*section).to_string(),
					field: Some((*field).to_string()),
					..Default::default()
				}
			})
			.collect();
		let requests: Vec<(&str, Address<'_>)> = manifest
			.iter()
			.zip(&addresses)
			.map(|((name, ..), address)| (*name, Address::Native(address)))
			.collect();

		let results = provider.get_many(&requests).unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(
			calls.len(),
			1,
			"every sectioned reference to one shared item must cost a single item read"
		);

		for (name, _section, field) in &manifest {
			assert!(
				secret_matches(&results, name, &format!("value-for-{field}")),
				"{name} must resolve from the shared item read"
			);
		}
	}

	/// A field the shared item does not carry resolves as absent straight from
	/// the item read — no inject, no vault listing, no per-reference reads.
	#[test]
	fn missing_field_resolves_absent_from_the_item_read() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			let words: Vec<&str> = args.iter().map(String::as_str).collect();
			assert_eq!(
				words,
				["item", "get", "--vault", "Personal", "--format", "json"]
			);
			Ok(
				r#"[{"id":"item-id","title":"Item","fields":[{"id":"present","type":"STRING","label":"present","value":"available"}]}]"#
					.to_string(),
			)
		}));

		let present = crate::config::NativeAddress {
			item: "Item".to_string(),
			field: Some("present".to_string()),
			..Default::default()
		};
		let missing = crate::config::NativeAddress {
			item: "Item".to_string(),
			field: Some("missing".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("PRESENT", Address::Native(&present)),
				("MISSING", Address::Native(&missing)),
				("MISSING_COPY", Address::Native(&missing)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(calls.len(), 1, "one item read serves the whole batch");
		assert!(secret_matches(&results, "PRESENT", "available"));
		assert!(!results.contains_key("MISSING"));
		assert!(!results.contains_key("MISSING_COPY"));
	}

	/// References an absent item points at resolve as `None` from the per-item
	/// reads, without the inject-and-recovery round trips: one read per item,
	/// nothing more.
	#[test]
	fn missing_item_resolves_absent_with_one_read_per_item() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
				0 => {
					// Tier 1: the stdin batch fails because Ghost is absent.
					let words: Vec<&str> = args.iter().map(String::as_str).collect();
					assert_eq!(
						words,
						["item", "get", "--vault", "Personal", "--format", "json"]
					);
					assert_eq!(
						stdin
							.expect("batched item names")
							.lines()
							.collect::<Vec<_>>(),
						["API Key", "Database", "Ghost"]
					);
					Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
				}
				1 => {
					let words: Vec<&str> = args.iter().map(String::as_str).collect();
					assert_eq!(
						words,
						[
							"item", "get", "API Key", "--vault", "Personal", "--format", "json"
						]
					);
					Ok(
						r#"[{"id":"aaa111","title":"API Key","fields":[{"id":"password","type":"STRING","label":"password","value":"alpha"}]}]"#
							.to_string(),
					)
				}
				2 => {
					let words: Vec<&str> = args.iter().map(String::as_str).collect();
					assert_eq!(
						words,
						[
							"item", "get", "Database", "--vault", "Personal", "--format", "json"
						]
					);
					Ok(
						r#"[{"id":"bbb222","title":"Database","fields":[{"id":"secret","type":"STRING","label":"secret","value":"beta"}]}]"#
							.to_string(),
					)
				}
				3 => {
					let words: Vec<&str> = args.iter().map(String::as_str).collect();
					assert_eq!(
						words,
						[
							"item", "get", "Ghost", "--vault", "Personal", "--format", "json"
						]
					);
					Err(MonosecretError::ProviderOperationFailed(
						"[ERROR] \"Ghost\" isn't an item in this vault".to_string(),
					))
				}
				_ => panic!("no inject, vault listing, or per-reference reads expected"),
			}
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		assert_eq!(
			calls.lock().unwrap().len(),
			4,
			"one failed batch read plus one per-item read"
		);
		assert!(secret_matches(&results, "FIRST", "alpha"));
		assert!(secret_matches(&results, "SECOND", "beta"));
		assert!(
			!results.contains_key("GHOST"),
			"missing item resolves as absent"
		);
	}

	/// Titles `op item get` cannot disambiguate defer to the inject path,
	/// which still resolves the values.
	#[test]
	fn ambiguous_titles_fall_back_to_inject() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
				0..=1 => {
					// Tier 1 batch and the per-item retry: the title is
					// ambiguous, so the reads refuse.
					assert!(args.contains(&"item".to_string()));
					Err(MonosecretError::ProviderOperationFailed(
						"More than one item matches the specified item name/version/query. (Item name: 'Item')".to_string(),
					))
				}
				2 => {
					let template = stdin.expect("inject stdin").to_string();
					assert!(args.contains(&"inject".to_string()));
					Ok(template
						.replace("{{ op://Personal/Item/present }}", "injected present")
						.replace("{{ op://Personal/Item/token }}", "injected token"))
				}
				_ => panic!("no further op calls expected"),
			}
		}));

		let first = crate::config::NativeAddress {
			item: "Item".to_string(),
			field: Some("present".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Item".to_string(),
			field: Some("token".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(calls.len(), 3, "two item reads, then the inject batch");
		assert!(secret_matches(&results, "FIRST", "injected present"));
		assert!(secret_matches(&results, "SECOND", "injected token"));
	}

	/// A batch child that exits without draining stdin — how `op item get`
	/// rejects an ambiguous title — must surface through its exit status, not
	/// end resolution on a broken pipe (which, with the CLI's default SIGPIPE
	/// disposition, would kill the process outright).
	#[cfg(unix)]
	#[test]
	fn child_exiting_without_draining_stdin_does_not_break_the_command() {
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.op_command = "/bin/sh".to_string();

		// The child closes its stdin read end at startup and never drains, so
		// the oversized batch is guaranteed to meet the dead pipe regardless
		// of how the spawn-to-write race lands.
		let output = provider
			.execute_op_command(
				&["-c", "exec 0<&-; sleep 0.3"],
				Some(&"x".repeat(128 * 1024)),
			)
			.unwrap();

		assert_eq!(output, "");
	}

	#[test]
	fn one_unique_field_ref_uses_one_read_and_fans_out() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			assert!(stdin.is_none());
			observed.lock().unwrap().push(command_args(command));
			Ok("single value".to_string())
		}));

		let address = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&address)),
				("SECOND", Address::Native(&address)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(calls.len(), 1);
		assert_eq!(
			calls[0],
			["read", "--no-newline", "op://Personal/API Key/password"]
		);
		assert!(secret_matches(&results, "FIRST", "single value"));
		assert!(secret_matches(&results, "SECOND", "single value"));
	}

	#[test]
	fn inject_failure_fallback_preserves_bounded_concurrency() {
		use std::sync::Arc;
		use std::sync::atomic::AtomicUsize;
		use std::sync::atomic::Ordering;
		use std::time::Duration;

		let _lock = crate::tests::scrub_resolution_env();
		let _concurrency =
			crate::tests::EnvVarGuard::set(super::super::GET_EACH_CONCURRENCY_ENV, "3");

		let current = Arc::new(AtomicUsize::new(0));
		let peak = Arc::new(AtomicUsize::new(0));
		let reads = Arc::new(AtomicUsize::new(0));
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new({
			let current = Arc::clone(&current);
			let peak = Arc::clone(&peak);
			let reads = Arc::clone(&reads);
			move |command, _stdin| {
				let args = command_args(command);
				if args.first().is_some_and(|arg| arg == "inject") {
					return Err(MonosecretError::ProviderOperationFailed(
						"one field is missing".to_string(),
					));
				}
				if args.first().is_some_and(|arg| arg == "item") {
					if args.get(1).is_some_and(|arg| arg == "get") {
						// Both batch tiers cannot disambiguate the title, so
						// every reference defers to the inject path.
						return Err(MonosecretError::ProviderOperationFailed(
							"More than one item matches the specified item name/version/query. (Item name: 'Item')".to_string(),
						));
					}

					// Recovery's vault listing: the item exists, so every ref
					// stays retained and falls through to the per-secret reads
					// this test measures the concurrency of.
					return Ok(r#"[{"id":"item-id","title":"Item"}]"#.to_string());
				}

				assert_eq!(args.first().map(String::as_str), Some("read"));
				reads.fetch_add(1, Ordering::SeqCst);
				let active = current.fetch_add(1, Ordering::SeqCst) + 1;
				peak.fetch_max(active, Ordering::SeqCst);
				std::thread::sleep(Duration::from_millis(80));
				current.fetch_sub(1, Ordering::SeqCst);
				Ok(args.last().expect("reference URI").clone())
			}
		}));

		let refs: Vec<BatchRef> = (0..10)
			.map(|index| {
				BatchRef {
					uri: format!("op://Personal/Item/field-{index}"),
					vault: "Personal".to_string(),
					item: "Item".to_string(),
					section: None,
					field: format!("field-{index}"),
					mode: ReadMode::Standard,
				}
			})
			.collect();
		let values = provider.read_reference_uris(&refs).unwrap();

		assert_eq!(reads.load(Ordering::SeqCst), refs.len());
		assert!(
			peak.load(Ordering::SeqCst) <= 3,
			"fallback exceeded the configured concurrency cap"
		);
		assert!(
			peak.load(Ordering::SeqCst) >= 2,
			"fallback unexpectedly processed every reference serially"
		);
		assert!(values.iter().zip(&refs).all(|(value, r)| {
			value
				.as_ref()
				.is_some_and(|value| value.expose_secret() == r.uri.as_bytes())
		}));
	}

	/// An auth failure on the batched item read surfaces immediately, without
	/// retrying either batch tier, injecting, or fanning out per-reference
	/// reads that would each repeat the same failure.
	#[test]
	fn auth_failure_fails_fast_without_fanout() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			observed.lock().unwrap().push(command_args(command));
			Err(MonosecretError::ProviderOperationFailed(
                "[ERROR] 2026/08/14 00:00:00 error initializing client: found no accounts for filter \"x\"".to_string(),
            ))
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let error = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap_err();

		assert!(error.to_string().contains("error initializing client"));
		assert_eq!(
			calls.lock().unwrap().len(),
			1,
			"auth failure must not retry or fan out"
		);
	}

	/// A rate-limited batch surfaces after its single failed request: the
	/// throttled tiers, inject, and per-reference reads would each be another
	/// billed request against an already-exhausted pool.
	#[test]
	fn rate_limited_batch_fails_fast_without_fanout() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			observed.lock().unwrap().push(command_args(command));
			Err(MonosecretError::ProviderOperationFailed(
				"[ERROR] 2026/09/10 01:42:30 Too many requests. Your client has been rate-limited. Try again in 59 seconds"
					.to_string(),
			))
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let error = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap_err();

		assert!(error.to_string().contains("Too many requests"));
		assert_eq!(
			calls.lock().unwrap().len(),
			1,
			"rate limiting must not trigger retries that extend the lockout"
		);
	}

	#[test]
	fn inject_error_classification_separates_auth_from_data() {
		let auth_authentication_required =
			MonosecretError::ProviderOperationFailed(AUTH_REQUIRED_HELP.to_string());
		let auth_authorization_prompt = MonosecretError::ProviderOperationFailed(
			"[ERROR] 2026/08/14 00:00:00 authorization prompt dismissed, please try again"
				.to_string(),
		);
		let auth_error_initializing_client = MonosecretError::ProviderOperationFailed(
            "[ERROR] 2026/08/14 00:00:00 error initializing client: found no accounts for filter \"x\"".to_string(),
        );
		let cli_not_installed =
			MonosecretError::ProviderOperationFailed(OP_NOT_INSTALLED_HELP.to_string());
		let data = MonosecretError::ProviderOperationFailed(
            "[ERROR] 2026/08/14 00:00:00 could not resolve item UUID for item X: could not find item X in vault abc".to_string(),
        );
		assert!(!inject_error_is_recoverable(&auth_authentication_required));

		assert!(!inject_error_is_recoverable(&auth_authorization_prompt));
		assert!(!inject_error_is_recoverable(
			&auth_error_initializing_client
		));
		assert!(!inject_error_is_recoverable(&cli_not_installed));
		assert!(inject_error_is_recoverable(&data));

		// The service-account rate limit must fail fast: every retried or
		// fanned-out attempt is itself a billed request that extends the
		// lockout.
		let rate_limited = MonosecretError::ProviderOperationFailed(
			"[ERROR] 2026/09/10 01:42:30 Too many requests. Your client has been rate-limited. Try again in 59 seconds"
				.to_string(),
		);
		assert!(!inject_error_is_recoverable(&rate_limited));

		for item in [
			"Authentication Required",
			"Authorization Prompt",
			"Error Initializing Client",
		] {
			let missing_item = MonosecretError::ProviderOperationFailed(format!(
				"[ERROR] 2026/08/14 00:00:00 could not resolve item UUID for item {item}: could not find item {item} in vault abc"
			));
			assert!(
				inject_error_is_recoverable(&missing_item),
				"auth-like item name {item:?} must remain a recoverable data error"
			);
		}
	}

	/// When item reads cannot serve the batch (ambiguous titles) and inject
	/// fails on an absent item, recovery drops that item's reference and
	/// retries the inject batch once without it.
	#[test]
	fn missing_item_drops_ref_and_retries_batch_once() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
				0 => {
					assert!(args.contains(&"item".to_string()));
					Err(MonosecretError::ProviderOperationFailed(
						"More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
					))
				}
				1..=3 => {
					assert_eq!(args[0], "item");
					assert_eq!(args[1], "get");
					Err(MonosecretError::ProviderOperationFailed(
						"More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
					))
				}
				4 => {
					assert!(args.contains(&"inject".to_string()));
					Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
				}
				5 => {
					assert_eq!(
						args,
						[
							"item",
							"list",
							"--vault",
							"Personal",
							"--include-archive",
							"--format",
							"json"
						]
					);
					Ok(
						r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#
							.to_string(),
					)
				}
				6 => {
					let template = stdin.expect("retry inject stdin").to_string();
					assert!(args.contains(&"inject".to_string()));
					assert!(
						!template.contains("Ghost"),
						"dropped ref must not be retried"
					);
					Ok(template
						.replace("{{ op://Personal/API Key/password }}", "alpha")
						.replace("{{ op://Personal/Database/secret }}", "beta"))
				}
				_ => panic!("no further op calls expected"),
			}
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		assert_eq!(calls.lock().unwrap().len(), 7);
		assert!(secret_matches(&results, "FIRST", "alpha"));
		assert!(secret_matches(&results, "SECOND", "beta"));
		assert!(
			!results.contains_key("GHOST"),
			"missing item resolves as absent"
		);
	}

	#[test]
	fn missing_item_check_is_case_insensitive_and_retains_match() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
				0 => {
					assert!(args.contains(&"item".to_string()));
					Err(MonosecretError::ProviderOperationFailed(
						"More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
					))
				}
				1..=3 => {
					assert_eq!(args[0], "item");
					assert_eq!(args[1], "get");
					Err(MonosecretError::ProviderOperationFailed(
						"More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
					))
				}
				4 => {
					assert!(args.contains(&"inject".to_string()));
					Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
				}
				5 => {
					assert_eq!(
						args,
						[
							"item",
							"list",
							"--vault",
							"Personal",
							"--include-archive",
							"--format",
							"json"
						]
					);
					// Listing returns the title lower-cased; the ref uses "API Key".
					// The match must be case-insensitive, so this ref stays retained.
					Ok(
						r#"[{"id":"aaa111","title":"api key"},{"id":"bbb222","title":"Database"}]"#
							.to_string(),
					)
				}
				6 => {
					let template = stdin.expect("retry inject stdin").to_string();
					assert!(args.contains(&"inject".to_string()));
					assert!(
						!template.contains("Ghost"),
						"dropped ref must not be retried"
					);
					assert!(
						template.contains("{{ op://Personal/API Key/password }}"),
						"case-different title match must retain the ref for retry"
					);
					Ok(template
						.replace("{{ op://Personal/API Key/password }}", "alpha")
						.replace("{{ op://Personal/Database/secret }}", "beta"))
				}
				_ => panic!("no further op calls expected"),
			}
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		assert_eq!(calls.lock().unwrap().len(), 7);
		assert!(secret_matches(&results, "FIRST", "alpha"));
		assert!(secret_matches(&results, "SECOND", "beta"));
		assert!(
			!results.contains_key("GHOST"),
			"missing item resolves as absent"
		);
	}

	#[test]
	fn multi_vault_recovery_lists_each_vault_once() {
		use std::collections::HashSet;
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			if args.contains(&"get".to_string()) {
				// Both batch tiers cannot disambiguate the item titles.
				return Err(MonosecretError::ProviderOperationFailed(
					"More than one item matches the specified item name/version/query. (Item name: 'x')".to_string(),
				));
			}
			if args.contains(&"inject".to_string()) {
				return Err(MonosecretError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item X: could not find item X in vault abc".to_string(),
                ));
			}
			if args.first().map(String::as_str) == Some("item") {
				let vault = args.get(3).expect("--vault value").as_str();
				let body = match vault {
					"Personal" => r#"[{"id":"aaa111","title":"API Key"}]"#,
					"Work" => r#"[{"id":"bbb222","title":"Secret"}]"#,
					other => panic!("unexpected vault {other}"),
				};
				return Ok(body.to_string());
			}

			assert_eq!(args.first().map(String::as_str), Some("read"));
			assert!(stdin.is_none());
			Ok(format!("value-for-{}", args.last().expect("reference URI")))
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Secret".to_string(),
			field: Some("value".to_string()),
			vault: Some("Work".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		let list_calls: Vec<&Vec<String>> = calls
			.iter()
			.filter(|args| args.first().map(String::as_str) == Some("item"))
			.filter(|args| args.get(1).map(String::as_str) == Some("list"))
			.collect();
		assert_eq!(
			list_calls.len(),
			2,
			"one `item list` call per distinct vault"
		);
		let listed_vaults: HashSet<&str> = list_calls.iter().map(|args| args[3].as_str()).collect();
		assert!(listed_vaults.contains("Personal"));
		assert!(listed_vaults.contains("Work"));
		assert_eq!(
			calls
				.iter()
				.filter(|args| args.first().map(String::as_str) == Some("inject"))
				.count(),
			1
		);
		assert_eq!(
			calls
				.iter()
				.filter(|args| args.first().map(String::as_str) == Some("read"))
				.count(),
			2
		);

		assert!(secret_matches(
			&results,
			"FIRST",
			"value-for-op://Personal/API Key/password"
		));
		assert!(secret_matches(
			&results,
			"SECOND",
			"value-for-op://Work/Secret/value"
		));
	}

	#[test]
	fn failed_retry_falls_back_to_reads_for_retained_refs_only() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
                0..=3 => Err(MonosecretError::ProviderOperationFailed(
                    "More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
                )),
                4 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                5 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Ok(r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#.to_string())
                }
                6 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] item 'Personal/API Key' does not have a field 'password'".to_string(),
                    ))
                }
                index => {
                    assert_eq!(args[0], "read", "post-retry recovery must use per-ref reads");
                    let uri = &args[2];
                    assert!(!uri.contains("Ghost"), "dropped ref must not be individually read");
                    assert!(index <= 8, "exactly one read per retained ref");
                    if uri.contains("API Key") {
                        Err(MonosecretError::ProviderOperationFailed(
                            "[ERROR] item Personal/API Key doesn't have a field password".to_string(),
                        ))
                    } else {
                        Ok("beta".to_string())
                    }
                }
            }
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		assert_eq!(
			calls.lock().unwrap().len(),
			9,
			"batch read, 3 per-item reads, inject, list, retry inject, 2 reads"
		);
		assert!(
			!results.contains_key("GHOST"),
			"listed-missing ref stays absent, never read"
		);
		assert!(
			!results.contains_key("FIRST"),
			"field-miss on read resolves as absent"
		);
		assert!(secret_matches(&results, "SECOND", "beta"));
	}

	#[test]
	fn failed_item_list_falls_back_to_reads_for_all_refs() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
                0..=3 => Err(MonosecretError::ProviderOperationFailed(
                    "More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
                )),
                4 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                5 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] vault listing unavailable".to_string(),
                    ))
                }
                index => {
                    assert_eq!(args[0], "read", "full fallback must use per-ref reads");
                    let uri = &args[2];
                    assert!(index <= 8, "exactly one read per ref, including the dropped one");
                    if uri.contains("Ghost") {
                        Err(MonosecretError::ProviderOperationFailed(
                            "[ERROR] \"Ghost\" isn't an item in this vault".to_string(),
                        ))
                    } else if uri.contains("API Key") {
                        Ok("alpha".to_string())
                    } else {
                        Ok("beta".to_string())
                    }
                }
            }
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		let observed_calls = calls.lock().unwrap();
		assert_eq!(
			observed_calls.len(),
			9,
			"batch, per-item reads, inject, list, 3 reads"
		);
		assert!(
			observed_calls[6..]
				.iter()
				.any(|(args, _)| args[2].contains("Ghost")),
			"an unresolvable vault listing must still individually read every ref, including Ghost"
		);
		drop(observed_calls);
		assert!(
			!results.contains_key("GHOST"),
			"missing item resolves as absent"
		);
		assert!(secret_matches(&results, "FIRST", "alpha"));
		assert!(secret_matches(&results, "SECOND", "beta"));
	}

	#[test]
	fn auth_error_on_item_list_fails_fast() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			let mut calls = observed.lock().unwrap();
			let call_index = calls.len();
			calls.push(args.clone());
			drop(calls);
			match call_index {
                0..=2 => Err(MonosecretError::ProviderOperationFailed(
                    "More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
                )),
                3 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                4 => {
                    assert_eq!(args.first().map(String::as_str), Some("item"));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] error initializing client: found no accounts for filter \"x\""
                            .to_string(),
                    ))
                }
                _ => panic!("no per-reference reads after an auth failure"),
            }
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let error = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
			])
			.unwrap_err();

		assert!(error.to_string().contains("error initializing client"));
		assert_eq!(
			calls.lock().unwrap().len(),
			5,
			"batch, 2 per-item reads, inject, item list"
		);
	}

	#[test]
	fn auth_error_on_retry_inject_fails_fast() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			let mut log = observed.lock().unwrap();
			let call_index = log.len();
			log.push((args.clone(), stdin.map(str::to_string)));
			drop(log);
			match call_index {
                0..=3 => Err(MonosecretError::ProviderOperationFailed(
                    "More than one item matches the specified item name/version/query. (Item name: 'API Key')".to_string(),
                )),
                4 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                5 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Ok(r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#.to_string())
                }
                6 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(MonosecretError::ProviderOperationFailed(
                        "[ERROR] error initializing client: found no accounts for filter \"x\"".to_string(),
                    ))
                }
                _ => panic!("no calls after auth failure"),
            }
		}));

		let first = crate::config::NativeAddress {
			item: "API Key".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let ghost = crate::config::NativeAddress {
			item: "Ghost".to_string(),
			field: Some("credential".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Database".to_string(),
			field: Some("secret".to_string()),
			..Default::default()
		};
		let error = provider
			.get_many(&[
				("FIRST", Address::Native(&first)),
				("GHOST", Address::Native(&ghost)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap_err();

		assert!(error.to_string().contains("error initializing client"));
		assert_eq!(calls.lock().unwrap().len(), 7);
	}

	#[test]
	fn missing_item_check_matches_by_id() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			assert_eq!(
				args,
				[
					"item",
					"list",
					"--vault",
					"Personal",
					"--include-archive",
					"--format",
					"json"
				]
			);
			Ok(r#"[{"id":"aaa111","title":"Something Else"}]"#.to_string())
		}));

		let refs = vec![BatchRef {
			uri: "op://Personal/aaa111/password".to_string(),
			vault: "Personal".to_string(),
			item: "aaa111".to_string(),
			section: None,
			field: "password".to_string(),
			mode: ReadMode::Standard,
		}];

		let flags = provider
			.flag_refs_with_existing_items(&refs)
			.unwrap()
			.unwrap();

		assert_eq!(
			flags,
			[true],
			"a ref whose item matches the listing entry's id (not its title) must be retained, not dropped"
		);
		assert_eq!(calls.lock().unwrap().len(), 1);
	}

	#[test]
	fn mixed_whole_items_and_field_refs_keep_both_batch_paths() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			match args.as_slice() {
				[command, list, ..] if command == "item" && list == "list" => {
					Ok(r#"[{"id":"whole-id","title":"Whole Item"}]"#.to_string())
				}

				// The whole-items path fetches by id (after the listing); the
				// field-reference path fetches by referenced name.
				[command, get, ..] if command == "item" && get == "get" => {
					match stdin.expect("batched item names").trim() {
						"whole-id" => Ok(
							r#"{"id":"whole-id","fields":[{"id":"value","type":"STRING","label":"value","value":"whole value"}]}"#
								.to_string(),
						),
						"Field One\nField Two" => Ok(
							r#"[{"id":"one-id","title":"Field One","fields":[{"id":"password","type":"STRING","label":"password","value":"field one"}]},{"id":"two-id","title":"Field Two","fields":[{"id":"token","type":"STRING","label":"token","value":"field two"}]}]"#
								.to_string(),
						),
						other => unreachable!("unexpected batched item get: {other:?}"),
					}
				}

				_ => unreachable!("unexpected mocked command"),
			}
		}));

		let whole = crate::config::NativeAddress {
			item: "Whole Item".to_string(),
			..Default::default()
		};
		let first = crate::config::NativeAddress {
			item: "Field One".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let second = crate::config::NativeAddress {
			item: "Field Two".to_string(),
			field: Some("token".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("WHOLE", Address::Native(&whole)),
				("FIRST", Address::Native(&first)),
				("SECOND", Address::Native(&second)),
			])
			.unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(
			calls.iter().filter(|args| args[0] == "inject").count(),
			0,
			"field references resolve from batched item reads, not inject"
		);
		assert_eq!(
			calls
				.iter()
				.filter(|args| args.starts_with(&["item".to_string(), "list".to_string()]))
				.count(),
			1
		);
		assert_eq!(
			calls
				.iter()
				.filter(|args| args.starts_with(&["item".to_string(), "get".to_string()]))
				.count(),
			2,
			"one whole-items get and one field-references get"
		);
		assert!(secret_matches(&results, "WHOLE", "whole value"));
		assert!(secret_matches(&results, "FIRST", "field one"));
		assert!(secret_matches(&results, "SECOND", "field two"));
	}

	#[test]
	fn whole_item_batch_uses_one_get_process_and_maps_results_by_id() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let listed = Value::Array(
			(0..10)
				.map(|index| {
					serde_json::json!({
						"id": format!("item-{index}"),
						"title": format!("Secret {index}"),
					})
				})
				.collect(),
		)
		.to_string();
		// `op item get --format json` emits a stream of JSON documents. Use
		// reverse order to prove results are associated by item ID, not by the
		// order in which the CLI returns them.
		let fetched = (0..10)
			.rev()
			.map(|index| {
				serde_json::json!({
					"id": format!("item-{index}"),
					"fields": [{
						"id": "value",
						"type": if index % 2 == 0 { "STRING" } else { "CONCEALED" },
						"label": "value",
						"value": format!("value-{index}"),
					}],
				})
				.to_string()
			})
			.collect::<String>();

		let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			observed
				.lock()
				.unwrap()
				.push((args.clone(), stdin.map(str::to_string)));
			match args.as_slice() {
				[command, list, ..] if command == "item" && list == "list" => {
					assert!(stdin.is_none());
					Ok(listed.clone())
				}

				[command, get, vault_flag, vault, format_flag, format]
					if command == "item"
						&& get == "get" && vault_flag == "--vault"
						&& vault == "Personal"
						&& format_flag == "--format"
						&& format == "json" =>
				{
					assert!(stdin.is_some());
					Ok(fetched.clone())
				}
				_ => unreachable!("unexpected mocked command"),
			}
		}));

		let names: Vec<String> = (0..10).map(|index| format!("SECRET_{index}")).collect();
		let addresses: Vec<crate::config::NativeAddress> = (0..10)
			.map(|index| {
				crate::config::NativeAddress {
					item: format!("Secret {index}"),
					..Default::default()
				}
			})
			.collect();
		let requests: Vec<(&str, Address<'_>)> = names
			.iter()
			.zip(&addresses)
			.map(|(name, address)| (name.as_str(), Address::Native(address)))
			.collect();

		let results = provider.get_many(&requests).unwrap();

		let calls = calls.lock().unwrap();
		assert_eq!(calls.len(), 2, "one list process and one get process");
		assert_eq!(
			calls[1].0,
			["item", "get", "--vault", "Personal", "--format", "json"]
		);
		let batch_input = calls[1].1.as_deref().expect("batch item IDs on stdin");
		assert_eq!(batch_input.lines().count(), 10);

		for index in 0..10 {
			let item_id = format!("item-{index}");
			assert!(batch_input.lines().any(|line| line == item_id));

			assert!(secret_matches(
				&results,
				&format!("SECRET_{index}"),
				&format!("value-{index}")
			));
		}
	}

	#[test]
	fn empty_batch_does_not_invoke_op() {
		use std::sync::Arc;

		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(|_, _| {
			panic!("empty batch must not invoke the command seam")
		}));

		assert!(provider.get_many(&[]).unwrap().is_empty());
	}

	/// A field fixture: `(id, label, value, section id, section label)`.
	type FieldFixture<'a> = (
		&'a str,
		&'a str,
		Option<&'a str>,
		Option<&'a str>,
		Option<&'a str>,
	);

	/// Builds an item like `op item get --format json` emits: field sections
	/// carry only the id, the item-level sections list maps ids to labels.
	fn sectioned_item(sections: &[(&str, &str)], fields: &[FieldFixture<'_>]) -> OnePasswordItem {
		serde_json::from_value(serde_json::json!({
			"id": "item-id",
			"title": "Dotfiles",
			"sections": sections
				.iter()
				.map(|(id, label)| serde_json::json!({"id": id, "label": label}))
				.collect::<Vec<_>>(),
			"fields": fields
				.iter()
				.map(|(id, label, value, section_id, section_label)| {
					serde_json::json!({
						"id": id,
						"type": "STRING",
						"label": label,
						"value": value,
						"section": section_id.map(|id| match section_label {
							Some(label) => serde_json::json!({"id": id, "label": label}),
							None => serde_json::json!({"id": id}),
						}),
					})
				})
				.collect::<Vec<_>>(),
		}))
		.unwrap()
	}

	fn resolves_to(
		item: &OnePasswordItem,
		section: Option<&str>,
		field: &str,
	) -> std::result::Result<Option<String>, ()> {
		OnePasswordProvider::resolve_reference_in_item(
			item,
			&SecretReference {
				item: "Dotfiles".to_string(),
				section: section.map(str::to_string),
				field: field.to_string(),
			},
		)
	}

	#[test]
	fn item_matching_resolves_sections_labels_ids_and_case() {
		let item = sectioned_item(
			&[("s-ai", "ai"), ("s-registries", "registries")],
			&[
				("f1", "OPENAI_API_KEY", Some("openai"), Some("s-ai"), None),
				("f2", "NPM_TOKEN", Some("npm"), Some("s-registries"), None),
				("f3", "plain", Some("unsectioned"), None, None),
			],
		);

		// Section by label, resolved through the item-level list.
		assert_eq!(
			resolves_to(&item, Some("ai"), "OPENAI_API_KEY")
				.unwrap()
				.as_deref(),
			Some("openai")
		);
		// Section by id, matching the id the field carries.
		assert_eq!(
			resolves_to(&item, Some("s-ai"), "OPENAI_API_KEY")
				.unwrap()
				.as_deref(),
			Some("openai")
		);
		// Case-insensitive section and field labels, as `op` resolves them.
		assert_eq!(
			resolves_to(&item, Some("AI"), "openai_api_key")
				.unwrap()
				.as_deref(),
			Some("openai")
		);
		// Field matched by its id.
		assert_eq!(
			resolves_to(&item, Some("registries"), "f2")
				.unwrap()
				.as_deref(),
			Some("npm")
		);
		// Unsectioned reference to an unsectioned field.
		assert_eq!(
			resolves_to(&item, None, "plain").unwrap().as_deref(),
			Some("unsectioned")
		);
	}

	#[test]
	fn item_matching_leaves_gray_areas_to_inject() {
		let item = sectioned_item(
			&[("s-ai", "ai")],
			&[
				("f1", "OPENAI_API_KEY", Some("openai"), Some("s-ai"), None),
				("f2", "valueless", None, Some("s-ai"), None),
				("f3", "plain", Some("unsectioned"), None, None),
			],
		);

		// No field with the referenced label: absent, the outcome `op read`
		// reports as "doesn't have a field".
		assert_eq!(resolves_to(&item, Some("ai"), "MISSING"), Ok(None));
		// The grammar puts the section in the URI: an unsectioned reference to
		// a sectioned field is `op inject`'s call.
		assert_eq!(resolves_to(&item, None, "OPENAI_API_KEY"), Err(()));
		// A sectioned reference cannot grab an unsectioned field.
		assert_eq!(resolves_to(&item, Some("ai"), "plain"), Err(()));
		// A matched field whose value the item JSON omits cannot be served
		// from the read; defer.
		assert_eq!(resolves_to(&item, Some("ai"), "valueless"), Err(()));
	}

	#[test]
	fn op_uri_safety_follows_the_allowed_character_set() {
		assert!(is_op_uri_safe("Prod Vault"));
		assert!(is_op_uri_safe("my-item_1.v2"));
		assert!(!is_op_uri_safe(""));
		assert!(!is_op_uri_safe("team:prod"));
		assert!(!is_op_uri_safe("a/b"));
		assert!(!is_op_uri_safe("quote\""));
	}

	const UNSAFE_ITEM_JSON: &str = r#"{
		"id": "abc123",
		"fields": [
			{"id": "notesPlain", "type": "STRING", "label": "token", "value": "in-section",
			 "section": {"id": "sec1", "label": "Extra"}},
			{"id": "tok", "type": "CONCEALED", "label": "token", "value": "top-level"},
			{"id": "other", "type": "STRING", "label": "other", "value": "x"}
		]
	}"#;

	#[test]
	fn unsafe_names_read_through_item_get_instead_of_op_read() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args);
			Ok(UNSAFE_ITEM_JSON.to_string())
		}));

		let native = crate::config::NativeAddress {
			vault: Some("team:prod".to_string()),
			item: "db/primary".to_string(),
			field: Some("token".to_string()),
			..Default::default()
		};
		let value = provider.get(Address::Native(&native)).unwrap().unwrap();
		assert_eq!(value.expose_secret(), b"top-level");

		let calls = calls.lock().unwrap();
		assert_eq!(
			*calls,
			[[
				"item",
				"get",
				"db/primary",
				"--vault",
				"team:prod",
				"--format",
				"json"
			]]
		);
	}

	#[test]
	fn unsafe_names_select_the_requested_section() {
		use std::sync::Arc;

		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(|_, _| Ok(UNSAFE_ITEM_JSON.to_string())));

		let native = crate::config::NativeAddress {
			item: "db/primary".to_string(),
			section: Some("extra".to_string()),
			field: Some("token".to_string()),
			..Default::default()
		};
		let value = provider.get(Address::Native(&native)).unwrap().unwrap();
		assert_eq!(value.expose_secret(), b"in-section");
	}

	#[test]
	fn unsafe_names_with_missing_item_or_field_resolve_to_none() {
		use std::sync::Arc;

		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(|command, _| {
			if command_args(command).contains(&"gone/item".to_string()) {
				Err(MonosecretError::ProviderOperationFailed(
					"\"gone/item\" isn't an item".to_string(),
				))
			} else {
				Ok(UNSAFE_ITEM_JSON.to_string())
			}
		}));

		let missing_item = crate::config::NativeAddress {
			item: "gone/item".to_string(),
			field: Some("token".to_string()),
			..Default::default()
		};
		assert!(
			provider
				.get(Address::Native(&missing_item))
				.unwrap()
				.is_none()
		);

		let missing_field = crate::config::NativeAddress {
			item: "db/primary".to_string(),
			field: Some("nope".to_string()),
			..Default::default()
		};
		assert!(
			provider
				.get(Address::Native(&missing_field))
				.unwrap()
				.is_none()
		);
	}

	#[test]
	fn get_many_splits_safe_refs_and_unsafe_refs_to_item_get() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			match args.first().map(String::as_str) {
				Some("inject") => {
					Ok(stdin
						.unwrap()
						.replace("{{ op://Personal/One/password }}", "safe-one")
						.replace("{{ op://Personal/Two/password }}", "safe-two"))
				}
				Some("item") if args.contains(&"db/primary".to_string()) => {
					Ok(UNSAFE_ITEM_JSON.to_string())
				}
				Some("item") => {
					Ok(r#"{"id":"one-id","title":"One","fields":[{"id":"password","type":"CONCEALED","label":"password","value":"safe-one"}]}
{"id":"two-id","title":"Two","fields":[{"id":"password","type":"CONCEALED","label":"password","value":"safe-two"}]}"#.to_string())
				}
				_ => unreachable!("unexpected mocked command"),
			}
		}));

		let one = crate::config::NativeAddress {
			item: "One".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let two = crate::config::NativeAddress {
			item: "Two".to_string(),
			field: Some("password".to_string()),
			..Default::default()
		};
		let odd = crate::config::NativeAddress {
			vault: Some("team:prod".to_string()),
			item: "db/primary".to_string(),
			field: Some("token".to_string()),
			..Default::default()
		};
		let results = provider
			.get_many(&[
				("ONE", Address::Native(&one)),
				("TWO", Address::Native(&two)),
				("ODD", Address::Native(&odd)),
				("ODD_COPY", Address::Native(&odd)),
			])
			.unwrap();

		assert!(secret_matches(&results, "ONE", "safe-one"));
		assert!(secret_matches(&results, "TWO", "safe-two"));
		assert!(secret_matches(&results, "ODD", "top-level"));
		assert!(secret_matches(&results, "ODD_COPY", "top-level"));

		let calls = calls.lock().unwrap();
		assert_eq!(
			calls
				.iter()
				.filter(|a| a.contains(&"db/primary".to_string()))
				.count(),
			1,
			"duplicate unsafe refs should share one item get"
		);
	}

	#[test]
	fn otp_field_reference_resolves_live_code_via_attribute_otp() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Development"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			assert_eq!(
				args,
				vec![
					"read",
					"--no-newline",
					"op://Development/Dotfiles/registries/NPM_OTP?attribute=otp",
				]
			);
			Ok("482910".to_string())
		}));

		let addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NPM_OTP".to_string()),
			..Default::default()
		};
		let value = provider
			.get_with_mode(Address::Native(&addr), ReadMode::Otp)
			.unwrap()
			.expect("OTP code should resolve");
		assert_eq!(value.value.expose_secret(), b"482910");
		assert!(
			!value.is_cacheable(),
			"OTP values must be marked non-cacheable"
		);
		assert_eq!(calls.lock().unwrap().len(), 1);
	}

	#[test]
	fn otp_output_must_be_a_numeric_code() {
		for raw in ["FAKEBASE32SEEDAA", "123456789", "12 456", "12345"] {
			assert!(parse_otp_code(raw, "fixture").is_err());
		}
		for raw in ["001234", "01234567\r\n"] {
			assert!(parse_otp_code(raw, "fixture").is_ok());
		}
	}

	#[test]
	fn otp_rejects_raw_otpauth_seed_uri() {
		use std::sync::Arc;

		let mut provider = OnePasswordProvider::new(config("onepassword://Development"));
		provider.command_override = Some(Arc::new(|_command, _stdin| {
			Ok("otpauth://totp/npm:fixture?secret=JBSWY3DPEHPK3PXP".to_string())
		}));

		let addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NPM_OTP".to_string()),
			..Default::default()
		};
		let err = provider
			.get_with_mode(Address::Native(&addr), ReadMode::Otp)
			.err()
			.expect("raw otpauth:// seed must be rejected");
		assert!(
			err.to_string().contains("otpauth://"),
			"expected clear seed refusal, got: {err}"
		);
	}

	#[test]
	fn otp_whole_item_uses_item_get_otp_and_surfaces_missing_or_unsupported_errors() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Development"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			match args.get(2).map(String::as_str) {
				Some("npmjs.com") => {
					assert_eq!(
						args,
						vec![
							"item",
							"get",
							"npmjs.com",
							"--vault",
							"Development",
							"--otp"
						]
					);
					Ok("319204\n".to_string())
				}
				Some("missing-item") => {
					Err(MonosecretError::ProviderOperationFailed(
						"[ERROR] \"missing-item\" isn't an item in the \"Development\" vault"
							.to_string(),
					))
				}
				Some("no-otp-item") => {
					Err(MonosecretError::ProviderOperationFailed(
						"[ERROR] item \"no-otp-item\" doesn't have a one-time password".to_string(),
					))
				}
				_ => unreachable!("unexpected command: {args:?}"),
			}
		}));

		let npm = crate::config::NativeAddress {
			item: "npmjs.com".to_string(),
			..Default::default()
		};
		let value = provider
			.get_with_mode(Address::Native(&npm), ReadMode::Otp)
			.unwrap()
			.expect("whole-item OTP resolves");
		assert_eq!(value.value.expose_secret(), b"319204");
		assert!(!value.is_cacheable());

		let missing = crate::config::NativeAddress {
			item: "missing-item".to_string(),
			..Default::default()
		};
		assert!(
			provider
				.get_with_mode(Address::Native(&missing), ReadMode::Otp)
				.unwrap()
				.is_none()
		);

		let unsupported = crate::config::NativeAddress {
			item: "no-otp-item".to_string(),
			..Default::default()
		};
		let err = provider
			.get_with_mode(Address::Native(&unsupported), ReadMode::Otp)
			.err()
			.expect("item without OTP must error clearly");
		assert!(
			err.to_string().contains("one-time password"),
			"unexpected error: {err}"
		);
	}

	#[test]
	fn otp_batched_item_get_uses_totp_when_present_and_never_falls_back_to_seed() {
		use std::sync::Arc;
		use std::sync::Mutex;

		// Case 1: `totp` present in batched JSON — single `op item get` serves both.
		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Development"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			assert_eq!(args.first().map(String::as_str), Some("item"));
			Ok(serde_json::json!([{
				"id": "dotfiles-id",
				"title": "Dotfiles",
				"sections": [{"id": "registries", "label": "registries"}],
				"fields": [
					{
						"id": "token-id",
						"type": "CONCEALED",
						"label": "NPM_TOKEN",
						"value": "npm_fixture_token",
						"section": {"id": "registries"}
					},
					{
						"id": "otp-id",
						"type": "OTP",
						"label": "NPM_OTP",
						"value": "otpauth://totp/npm:fixture?secret=JBSWY3DPEHPK3PXP",
						"totp": "738291",
						"section": {"id": "registries"}
					}
				]
			}])
			.to_string())
		}));

		let token_addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NPM_TOKEN".to_string()),
			..Default::default()
		};
		let otp_addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NPM_OTP".to_string()),
			..Default::default()
		};
		let values = provider
			.get_many_with_modes(&[
				BatchReadRequest {
					name: "NPM_TOKEN",
					address: Address::Native(&token_addr),
					mode: ReadMode::Standard,
				},
				BatchReadRequest {
					name: "NPM_OTP",
					address: Address::Native(&otp_addr),
					mode: ReadMode::Otp,
				},
			])
			.unwrap();
		assert_eq!(
			values["NPM_TOKEN"].value.expose_secret(),
			b"npm_fixture_token"
		);
		assert!(values["NPM_TOKEN"].is_cacheable());
		assert_eq!(values["NPM_OTP"].value.expose_secret(), b"738291");
		assert!(!values["NPM_OTP"].is_cacheable());
		assert_eq!(
			calls.lock().unwrap().len(),
			1,
			"mixed standard + OTP batch should use a single item get when totp is present"
		);

		// Case 2: `totp` absent in batched JSON — must NOT return `value` seed or
		// call `op inject`; must fall back to `op read ...?attribute=otp`.
		let fallback_calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed_fallback = Arc::clone(&fallback_calls);
		let mut fallback_provider = OnePasswordProvider::new(config("onepassword://Development"));
		fallback_provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed_fallback.lock().unwrap().push(args.clone());
			match args.first().map(String::as_str) {
				Some("item") => {
					Ok(serde_json::json!([{
						"id": "dotfiles-id",
						"title": "Dotfiles",
						"sections": [{"id": "registries", "label": "registries"}],
						"fields": [
							{
								"id": "token-id",
								"type": "CONCEALED",
								"label": "NPM_TOKEN",
								"value": "npm_fixture_token",
								"section": {"id": "registries"}
							},
							{
								"id": "otp-id",
								"type": "OTP",
								"label": "NPM_OTP",
								"value": "otpauth://totp/npm:fixture?secret=JBSWY3DPEHPK3PXP",
								"section": {"id": "registries"}
							}
						]
					}])
					.to_string())
				}
				Some("read") => {
					assert_eq!(
						args,
						vec![
							"read",
							"--no-newline",
							"op://Development/Dotfiles/registries/NPM_OTP?attribute=otp",
						]
					);
					Ok("849102".to_string())
				}
				other => panic!("OTP fallback must never invoke `{other:?}`: {args:?}"),
			}
		}));

		let fallback_values = fallback_provider
			.get_many_with_modes(&[
				BatchReadRequest {
					name: "NPM_TOKEN",
					address: Address::Native(&token_addr),
					mode: ReadMode::Standard,
				},
				BatchReadRequest {
					name: "NPM_OTP",
					address: Address::Native(&otp_addr),
					mode: ReadMode::Otp,
				},
			])
			.unwrap();
		assert_eq!(
			fallback_values["NPM_TOKEN"].value.expose_secret(),
			b"npm_fixture_token"
		);
		assert_eq!(fallback_values["NPM_OTP"].value.expose_secret(), b"849102");
		assert!(!fallback_values["NPM_OTP"].is_cacheable());
		assert_eq!(fallback_calls.lock().unwrap().len(), 2);
	}

	#[test]
	fn otp_batched_item_get_rejects_non_otp_field_type() {
		use std::sync::Arc;

		let mut provider = OnePasswordProvider::new(config("onepassword://Development"));
		provider.command_override = Some(Arc::new(|_command, _stdin| {
			Ok(serde_json::json!([{
				"id": "dotfiles-id",
				"title": "Dotfiles",
				"sections": [{"id": "registries", "label": "registries"}],
				"fields": [
					{
						"id": "token-id",
						"type": "CONCEALED",
						"label": "NPM_TOKEN",
						"value": "npm_fixture_token",
						"section": {"id": "registries"}
					},
					{
						"id": "plain-id",
						"type": "CONCEALED",
						"label": "NOT_AN_OTP",
						"value": "static-value",
						"section": {"id": "registries"}
					}
				]
			}])
			.to_string())
		}));

		let token_addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NPM_TOKEN".to_string()),
			..Default::default()
		};
		let bad_otp_addr = crate::config::NativeAddress {
			item: "Dotfiles".to_string(),
			section: Some("registries".to_string()),
			field: Some("NOT_AN_OTP".to_string()),
			..Default::default()
		};
		let err = provider
			.get_many_with_modes(&[
				BatchReadRequest {
					name: "NPM_TOKEN",
					address: Address::Native(&token_addr),
					mode: ReadMode::Standard,
				},
				BatchReadRequest {
					name: "NOT_AN_OTP",
					address: Address::Native(&bad_otp_addr),
					mode: ReadMode::Otp,
				},
			])
			.err()
			.expect("non-OTP field must error clearly");
		let msg = err.to_string();
		assert!(msg.contains("CONCEALED"), "unexpected error: {msg}");
		assert!(msg.contains("expected 'OTP'"), "unexpected error: {msg}");
		assert!(
			!msg.contains("static-value"),
			"error must never echo secret values: {msg}"
		);
	}

	#[test]
	fn otp_non_uri_safe_field_uses_totp_or_item_otp_without_returning_seed() {
		use std::sync::Arc;
		use std::sync::Mutex;

		let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
		let observed = Arc::clone(&calls);
		let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
		provider.command_override = Some(Arc::new(move |command, _stdin| {
			let args = command_args(command);
			observed.lock().unwrap().push(args.clone());
			if args.contains(&"--otp".to_string()) {
				Ok("551923\n".to_string())
			} else {
				Ok(serde_json::json!({
					"id": "item-id-1",
					"title": "npm/registry",
					"fields": [
						{
							"id": "otp-field-1",
							"type": "OTP",
							"label": "one-time/code",
							"value": "otpauth://totp/npm:fixture?secret=JBSWY3DPEHPK3PXP"
						}
					]
				})
				.to_string())
			}
		}));

		let addr = crate::config::NativeAddress {
			vault: Some("team:prod".to_string()),
			item: "npm/registry".to_string(),
			field: Some("one-time/code".to_string()),
			..Default::default()
		};
		let value = provider
			.get_with_mode(Address::Native(&addr), ReadMode::Otp)
			.unwrap()
			.expect("non-URI-safe OTP resolves via --otp fallback");
		assert_eq!(value.value.expose_secret(), b"551923");
		assert!(!value.is_cacheable());
		assert_eq!(calls.lock().unwrap().len(), 2);
	}
}

#[cfg(all(test, unix))]
mod write_tests;
