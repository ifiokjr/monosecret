---
name: monosecret
description: Use Monosecret to manage declarative development secrets, cloud agent environments, auditable secret-gated actions, profiles, and provider aliases.
---

Prefer `monosecret.toml` and `MONOSECRET_*` environment variables. Legacy `secretspec.toml` and `SECRETSPEC_*` names are compatibility fallbacks only.

## Find the active configuration

Check `monosecret --version` and locate the manifest, accounting for `--file`,
`MONOSECRET_FILE`, and inherited declarations through `extends`. Preserve the
project name because providers may use it to address secrets. Use
`monosecret config show` to inspect effective settings without fetching values.
Project provider aliases take precedence over user aliases; reads try declared
providers in order, while writes target the first provider.

## Cloud coding-agent playbook

When running inside a cloud coding environment (Claude Code Cloud, Antigravity, Cursor Cloud, OpenAI Codex Cloud):

1. **Inspect readiness first (never prints secret values):**
   ```bash
   monosecret cloud doctor --json
   monosecret manifest --format json
   ```
   Check `policies.agentAccess`, `policies.outputRedaction` (`"always"`), `audit`, `onepassword`, `project.scopes`, `project.actions`, and `warnings` to discover which secret-gated actions exist (for example `npm-publish`, `deploy`, or `release`) and whether they define a pinned `command` array.

2. **Bootstrap missing 1Password CLI (`op`) if needed:**
   If `OP_SERVICE_ACCOUNT_TOKEN` is set and `op` is missing, install the official binary into `~/.local/share/monosecret/bin/op`:
   ```bash
   monosecret cloud install-op
   ```

3. **Always inject secrets via `monosecret run` — never read raw values into context:**
   - Do **not** run `monosecret get`, `monosecret export`, `monosecret env`, or `monosecret serve`, or call programmatic `resolve*`/`load_typed`/`validate` APIs to read raw values into model context. Under `agent_access = "run_only"`, all of those raw-access surfaces are blocked and audited.
   - Always supply a clear, specific `--reason` explaining _why_ the action needs the secret.
   - If `[actions.<name>]` declares a pinned `command = [...]` argv array, run it directly **without** overriding `-- <cmd>` (overriding a pinned `action.command` is blocked and audited under `run_only`):
     ```bash
     # Execute the pinned command declared in [actions.npm-publish]:
     monosecret run \
       --action npm-publish \
       --reason "Initial npm publish of @org/pkg v0.1.0 requested by user"
     ```
   - When an action does not pin `command`, or when selecting profile/scope/groups directly, pass `-- <cmd>`:
     ```bash
     monosecret run \
       --profile ci \
       --scope npm-publish \
       --reason "Initial npm publish of @org/pkg v0.1.0" \
       -- npm publish --access public
     ```
   - `monosecret run` performs always-on streaming output redaction, replacing exact resolved secret values on child `stdout` and `stderr` with `[REDACTED]`, and scrubs Monosecret/provider control variables (`OP_SERVICE_ACCOUNT_TOKEN`, `MONOSECRET_AUDIT_TOKEN`, `MONOSECRET_AUDIT_HMAC_SECRET`, `MONOSECRET_OP_DOWNLOAD_BASE_URL`, `MONOSECRET_AUTO_INSTALL_PROVIDERS`, `MONOSECRET_MANAGED_BIN_DIR`) from the child environment unless explicitly declared as a secret.
   - Never run `printenv`, `env`, or `echo $SECRET` inside `monosecret run`.

4. **Verify secret availability without printing values:**
   ```bash
   monosecret check --profile ci --scope npm-publish --json
   ```

## Core loop (local development)

```nu
monosecret config init          # discover secrets from the environment or .env
monosecret check                # validate every declared secret resolves
monosecret set DATABASE_URL     # store one secret
monosecret run -- your-command  # inject secrets into a command's environment
```

- `monosecret check` previews each write destination and reports what is missing before prompting; `--json` prints the machine-readable resolution report (value-free).
- `monosecret config show` displays the effective computed configuration with provenance without contacting providers.
- `monosecret run` forwards signals to the child process and prompts (hidden input) for required secrets that have no stored value; writable providers persist the answer.
- `monosecret manifest` prints the value-free compiled manifest (profiles, groups, scopes, and actions) used for SDK codegen and agent discovery.

## Declarative features

- Secrets accept `description`, `required`, `default`, `generate` (random values), `composed` (templates), `from`/`extract` (RFC 6901 JSON/INI pointers or typed conversions), `prompt = true` (ask when missing), `as_path`, and `encoding` (base64/base64url/hex).
- Profiles inherit `[profiles.default]` unless they set `inherit = false`.
- `[scopes.<name>]` defines least-privilege allowlists of secret names (`monosecret run --scope <name>` strips excluded manifest secrets from the child environment).
- `[actions.<name>]` declares discoverable secret-gated workflows (`description`, optional `profile`, `scope`, `groups`, `keys`, and `command = ["..."]` argv array) consumable via `monosecret run --action <name> --reason "..."`.
- `[project]` policies: `require_reason` (`"agents"` | `true` | `false`) and `agent_access` (`"allow"` | `"run_only"`). Output redaction in `monosecret run` is always enabled.
- Provider aliases support native `ref` templates, scoped `refs`, `credentials`, and `depends_on` declarations; the `null` provider serves defaults, generated, or prompted values without storage.

## Providers

`keyring`, `dotenv`, `env`, `null`, `file`, `sqlite`, `age`, `sops`, `kdbx`, `onepassword`, `onepassword+token`, `onepassword+env`, `lastpass`, `pass`, `gopass`, `dashlane`, `keeper`, `bws`, `bw`, `bitwarden`, `bt-pws`, `protonpass`, `passbolt`, `vault`, `openbao`, `gcsm`, `awssm`, `awsps`, `akv`, `aac`, `infisical`, `scaleway`, `cloudflare`, `netlify`, `vercel`, `digitalocean`, `convex`, `railway`, `pulumi`, `fly`, `kubernetes`, `systemd-credential`. Provider credentials are never embedded in URIs — use `monosecret config provider login <alias>`, a `credentials` map, or standard env vars like `OP_SERVICE_ACCOUNT_TOKEN`.

## Integrations & auditing

- `monosecret cloud init` / `monosecret cloud doctor` / `monosecret cloud install-op` bootstrap cloud agent VMs with per-environment attribution, remote audit webhooks (`[audit.remote]` / `MONOSECRET_AUDIT_URL`), and managed `op` CLI binaries.
- `monosecret claude`, `monosecret codex`, and `monosecret pi` configure native command-backed AI coding-agent credential helpers.
- `monosecret completions <shell>` emits shell completions (bash, zsh, fish, nushell).
- `docker-credential-monosecret` and `git-credential-monosecret` plug the store into Docker and Git credential helpers; `monosecret docker` / `monosecret git` configure them. Pass `--caller` (plus `--caller-version`/`--caller-operation`) to attribute access in audit records.
- `monosecret cargo`, `monosecret aws`, and `monosecret terraform` store Cargo registry tokens, AWS key pairs, and Terraform CLI host tokens in the user default provider. `cargo-credential-monosecret` and `terraform-credentials-monosecret` speak the native helper protocols.
- `monosecret import` migrates secrets between providers with a preflight, verification, and optional `--delete-source` cleanup that only runs after every write is verified.
- `monosecret audit` inspects local hash-chained JSONL access records (`--verify` checks tamper evidence).

## Typed SDKs

`monosecret_derive::declare_secrets!` generates typed accessors in Rust; per-language SDKs (Dart, Go, Haskell, Node, PHP, Python, Ruby, Swift, .NET) call the same native resolver. See https://ifiokjr.github.io/monosecret/sdk/ for per-language usage.

Documentation: https://ifiokjr.github.io/monosecret/
