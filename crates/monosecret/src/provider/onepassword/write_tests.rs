#![allow(clippy::indexing_slicing)] // JSON fixture assertions

use std::fmt::Write;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use tracing::span::Attributes;
use tracing::span::Id;
use tracing::span::Record;

use super::*;
use crate::config::NativeAddress;

const TITLE: &str = "monosecret/demo/default/KEY";
const SECRET: &str = "new-CANARY\n\"a=b\"\\";
const LIST: &str = "item list --vault Team --format json";
const EDIT: &str = "item edit item-id --vault Team";
const CREATE: &str = "item create --vault Team -";

fn item() -> Value {
	json!({
		"id":"item-id", "title":TITLE, "category":"SECURE_NOTE", "extra":{"keep":[1,true]},
		"sections":[{"id":"s1", "label":"Build", "meta":7}],
		"fields":[
			{"id":"top", "label":"value", "type":"STRING", "value":"old-CANARY"},
			{"id":"token", "label":"Auth.Key", "type":"CONCEALED", "value":"other-CANARY",
			 "section":{"id":"s1"}, "unknown":42}
		]
	})
}

fn native(section: Option<&str>, field: &str) -> NativeAddress {
	NativeAddress {
		item: TITLE.into(),
		section: section.map(str::to_owned),
		field: Some(field.into()),
		..Default::default()
	}
}

fn convention() -> Address<'static> {
	Address::convention("demo", "default", "KEY")
}

fn provider() -> OnePasswordProvider {
	OnePasswordProvider::new(OnePasswordConfig {
		default_vault: Some("Team".into()),
		service_account_token: Some("synthetic-token".into()),
		..Default::default()
	})
}

#[derive(Default)]
struct Calls {
	args: Vec<String>,
	stdin: Option<Value>,
}

fn run(addr: Address<'_>, list: Value, get: Value) -> (Result<()>, Calls) {
	let mut provider = provider();
	let calls = Arc::new(Mutex::new(Calls::default()));
	let log = Arc::clone(&calls);
	provider.command_override = Some(Arc::new(move |cmd, stdin| {
		let mut log = log.lock().unwrap();
		assert!(
			!cmd.get_envs()
				.any(|(_, v)| v.is_some_and(|v| v.to_string_lossy().contains("CANARY")))
		);
		let args = cmd
			.get_args()
			.map(|s| s.to_str().unwrap())
			.collect::<Vec<_>>();
		assert!(args.iter().all(|arg| !arg.contains("CANARY")));
		log.args.push(args.join(" "));
		match args[1] {
			"list" | "get" => {
				assert!(stdin.is_none());
				Ok(if args[1] == "list" { &list } else { &get }.to_string())
			}
			"edit" | "create" => {
				log.stdin = Some(serde_json::from_str(stdin.unwrap()).unwrap());
				Ok(String::new())
			}
			_ => panic!("unexpected command"),
		}
	}));
	let result = provider.set(addr, &SecretBytes::from_utf8(SECRET));
	drop(provider);
	(
		result,
		Arc::into_inner(calls).unwrap().into_inner().unwrap(),
	)
}

#[test]
fn edits_by_id_preserve_the_entire_item_except_the_selected_value() {
	let list = json!([{"id":"item-id","title":TITLE}]);
	let by_label = native(Some("build"), "AUTH.KEY");
	let by_id = native(Some("s1"), "token");
	let whole = NativeAddress {
		item: TITLE.into(),
		..Default::default()
	};
	for (addr, index) in [
		(Address::Native(&by_label), 1),
		(Address::Native(&by_id), 1),
		(Address::Native(&whole), 0),
		(convention(), 0),
	] {
		let (result, calls) = run(addr, list.clone(), item());
		result.unwrap();
		let mut expected = item();
		expected["fields"][index]["value"] = json!(SECRET);
		if addr == convention() {
			expected["fields"][index]["type"] = json!("CONCEALED");
		}
		assert_eq!(calls.stdin.unwrap(), expected);
		let selector = if addr == convention() {
			"item-id"
		} else {
			TITLE
		};
		let get = format!("item get {selector} --vault Team --format json --reveal");
		if addr == convention() {
			assert_eq!(calls.args, [LIST, &get, EDIT]);
		} else {
			assert_eq!(calls.args, [&get, EDIT]);
		}
	}
}

#[test]
fn adds_concealed_fields_and_only_missing_sections() {
	for section in [None, Some("Build"), Some("New")] {
		let addr = native(section, "new.field");
		let (result, calls) = run(Address::Native(&addr), Value::Null, item());
		result.unwrap();
		let mut edited = calls.stdin.unwrap();
		let field = edited["fields"].as_array_mut().unwrap().pop().unwrap();
		assert_eq!(field["type"], "CONCEALED");
		assert_eq!(field["label"], "new.field");
		assert_eq!(field["value"], SECRET);
		assert!(field["id"].as_str().is_some_and(|id| !id.is_empty()));
		match section {
			None => assert!(field.get("section").is_none()),
			Some("Build") => assert_eq!(field["section"]["id"], "s1"),
			_ => {
				let new = edited["sections"].as_array_mut().unwrap().pop().unwrap();
				assert_eq!(new["label"], "New");
				assert_ne!(new["id"], "s1");
				assert_eq!(field["section"]["id"], new["id"]);
			}
		}
		assert_eq!(edited, item());
	}
}

#[test]
fn first_section_is_created_and_linked_to_the_new_field() {
	let addr = native(Some("Build"), "token");
	let doc = json!({"id":"item-id","title":TITLE,"category":"SECURE_NOTE","fields":[]});
	let (result, calls) = run(Address::Native(&addr), Value::Null, doc);
	result.unwrap();
	let edited = calls.stdin.unwrap();
	let id = edited["sections"][0]["id"].as_str().unwrap();
	assert_ne!(id, "");
	assert_eq!(edited["sections"], json!([{"id":id,"label":"Build"}]));
	assert_eq!(edited["fields"][0]["section"]["id"], id);
	assert_eq!(edited["fields"][0]["value"], SECRET);
}

#[test]
fn only_valid_lists_without_a_match_allow_creation() {
	for list in [json!([]), json!([{"id":"other","title":"Unrelated"}])] {
		let (result, calls) = run(convention(), list, Value::Null);
		result.unwrap();
		assert_eq!(calls.args, [LIST, CREATE]);
		let template = calls.stdin.unwrap();
		assert_eq!(template["title"], TITLE);
		assert_eq!(template["fields"][2]["value"], SECRET);
	}

	for list in [
		json!("invalid-CANARY"),
		json!([{}]),
		json!([{"id":"", "title":"other"}]),
		json!([{"id":"--flag", "title":TITLE}]),
		json!([{"id":"one","title":" "}]),
		json!([{"id":"one","title":TITLE},{"id":"one","title":"other"}]),
		json!([{"id":"one","title":TITLE},{"id":"two","title":TITLE}]),
	] {
		let (result, calls) = run(convention(), list, item());
		assert!(!result.unwrap_err().to_string().contains("CANARY"));
		assert_eq!(calls.args, [LIST]);
	}
	let (result, calls) = run(
		convention(),
		json!([{"id":"different","title":TITLE}]),
		item(),
	);
	assert!(result.is_err());
	assert_eq!(calls.args.len(), 2);
	assert!(calls.stdin.is_none());
}

#[test]
fn unsafe_or_ambiguous_targets_never_reach_edit() {
	let addr = native(Some("Build"), "Auth.Key");
	for (key, bad) in [
		("id", json!("--flag")),
		("title", json!("different")),
		("category", Value::Null),
		("category", json!("login")),
		("passkeys", json!([{}])),
		("metadata", json!({"type":"PASSKEY"})),
		("fields", json!("malformed-CANARY")),
		("fields", json!([{}])),
		("fields", json!([{"id":" ","type":"STRING"}])),
		("fields", json!([{"id":"f","type":""}])),
		("fields", json!([["f", "STRING", null, null, null, null]])),
		(
			"fields",
			json!([{"id":"f","type":"STRING","section":["s1","Build"]}]),
		),
		(
			"fields",
			json!([{"id":"f","type":"STRING","section":{"id":"s1","label":"conflict"}}]),
		),
		("fields", json!([item()["fields"][1], item()["fields"][1]])),
		("sections", json!([])),
		("sections", json!([{"id":"s1"},{"id":""}])),
		("sections", json!([{"id":"s1"},{"id":"s1"}])),
		(
			"sections",
			json!([{"id":"s1","label":"Build"},{"id":"s2","label":"BUILD"}]),
		),
		(
			"fields",
			json!([item()["fields"][1], {"id":"second","type":"STRING",
			"label":"Auth.Key","section":{"id":"s1"}}]),
		),
	] {
		let mut doc = item();
		doc[key] = bad;
		let (result, calls) = run(Address::Native(&addr), Value::Null, doc);
		assert!(!result.unwrap_err().to_string().contains("CANARY"));
		assert_eq!(calls.args.len(), 1, "{key}");
	}
	for bad in [
		json!([item(), item()]),
		json!({"id":"item-id","title":TITLE,"fields":[]}),
	] {
		let (result, calls) = run(Address::Native(&addr), Value::Null, bad);
		assert!(result.is_err());
		assert_eq!(calls.args.len(), 1);
	}
	let by_id = NativeAddress {
		item: "item-id".into(),
		..addr.clone()
	};
	for title in [Value::Null, json!(" ")] {
		let mut doc = item();
		doc["title"] = title;
		let (result, calls) = run(Address::Native(&by_id), Value::Null, doc);
		assert!(result.unwrap_err().to_string().contains("malformed item"));
		assert_eq!(calls.args.len(), 1);
	}
	let unsectioned = native(None, "token");
	let (result, calls) = run(Address::Native(&unsectioned), Value::Null, item());
	assert!(result.is_err());
	assert_eq!(calls.args.len(), 1);
	for bad in [
		native(None, " "),
		native(Some(" "), "token"),
		NativeAddress {
			item: "--flag".into(),
			..addr.clone()
		},
		NativeAddress {
			vault: Some("--flag".into()),
			..addr.clone()
		},
	] {
		let (result, calls) = run(Address::Native(&bad), Value::Null, item());
		assert!(result.is_err());
		assert_eq!(calls.args, Vec::<String>::new());
	}
}

#[test]
fn invalid_convention_targets_fail_before_lookup() {
	for (account, vault, prefix) in [
		(Some("--flag"), "Team", None),
		(None, "--flag", None),
		(None, "Team", Some(" ")),
	] {
		let mut provider = provider();
		provider.config.account = account.map(str::to_owned);
		provider.config.default_vault = Some(vault.into());
		provider.config.folder_prefix = prefix.map(str::to_owned);
		provider.command_override = Some(Arc::new(|_, _| panic!("unexpected lookup")));
		assert!(
			provider
				.set(convention(), &SecretBytes::from_utf8(SECRET))
				.is_err()
		);
	}
}

#[test]
fn missing_or_ambiguous_native_items_never_trigger_a_write() {
	let addr = native(None, "value");
	for reason in ["CANARY isn't an item", "multiple items match CANARY"] {
		let mut provider = provider();
		let failure = Mutex::new(Some(write_error(reason)));
		provider.command_override = Some(Arc::new(move |cmd, stdin| {
			assert!(cmd.get_args().eq([
				"item", "get", TITLE, "--vault", "Team", "--format", "json", "--reveal"
			]));
			assert!(stdin.is_none());
			Err(failure.lock().unwrap().take().expect("unexpected retry"))
		}));
		let error = provider
			.set(Address::Native(&addr), &SecretBytes::from_utf8(SECRET))
			.unwrap_err();
		assert!(error.to_string().contains("item get failed"));
		assert!(!error.to_string().contains("CANARY"));
	}
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<String>>);

impl tracing::Subscriber for Capture {
	fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
		true
	}

	fn new_span(&self, _: &Attributes<'_>) -> Id {
		Id::from_u64(1)
	}

	fn record(&self, _: &Id, _: &Record<'_>) {}

	fn record_follows_from(&self, _: &Id, _: &Id) {}

	fn enter(&self, _: &Id) {}

	fn exit(&self, _: &Id) {}

	fn event(&self, event: &tracing::Event<'_>) {
		event.record(
			&mut |_: &tracing::field::Field, value: &dyn std::fmt::Debug| {
				write!(self.0.lock().unwrap(), "{value:?}").unwrap();
			},
		);
	}
}

#[test]
fn cli_and_parse_errors_keep_echoed_input_out_of_errors_and_tracing() {
	let dir = tempfile::tempdir().unwrap();
	let script = dir.path().join("fake-CANARY");
	let mut provider = provider();
	provider.op_command = script.display().to_string();
	let logs = Capture::default();
	tracing::subscriber::with_default(logs.clone(), || {
		tracing::debug!("capture enabled");
		let error = provider
			.execute_write_command(&["item", "create", "--vault", "Team", "-"], Some(SECRET))
			.unwrap_err();
		assert!(error.to_string().contains("item create failed"));
		assert!(!format!("{error:?} {error}").contains("CANARY"));
		for (fail, expected) in [
			("list", "list failed"),
			("get", "get failed"),
			("edit", "edit failed"),
			("create", "create failed"),
			("bad-list", "malformed item list"),
			("bad-get", "malformed item"),
			("invalid-json", "malformed item"),
		] {
			let body = format!(
				r#"#!/bin/sh
set -eu
case "{fail}:$2" in
  bad-list:list) echo '"invalid-CANARY"' ;;
  bad-get:get) echo '{{"category":"SECURE_NOTE","fields":[{{"section":"invalid-CANARY","id":"x","type":"STRING"}}]}}' ;;
  invalid-json:get) echo 'CANARY' ;;
  {fail}:{fail}) echo 'stderr-CANARY' >&2; cat >&2; exit 1 ;;
  create:list) echo '[]' ;;
  *:list) echo '[{{"id":"item-id","title":"{TITLE}"}}]' ;;
  *:get) echo '{}' ;;
  *) exit 2 ;;
esac
"#,
				item()
			);
			fs::write(&script, body).unwrap();
			fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
			let error = provider
				.set(convention(), &SecretBytes::from_utf8(SECRET))
				.unwrap_err();
			assert!(error.to_string().contains(expected), "{fail}: {error}");
			assert!(!format!("{error:?} {error}").contains("CANARY"));
		}
	});
	let captured = logs.0.lock().unwrap();
	assert!(captured.contains("capture enabled"));
	assert!(!captured.contains("CANARY"));
}
