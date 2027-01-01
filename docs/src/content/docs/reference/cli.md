---
title: CLI Commands Reference
description: Complete reference for Monosecret CLI commands
---

The Monosecret CLI provides commands for managing secrets across different providers and profiles.

## Global Options

These options are available on every command:

| Option                           | Description                                                                                                                                                                                  |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-f, --file <FILE>`              | Path to `monosecret.toml` (default: auto-detect). Env: `MONOSECRET_FILE`                                                                                                                     |
| `--reason <REASON>`              | Reason for accessing secrets, recorded by providers that support audit logging (e.g. Proton Pass agent sessions). Takes precedence over `PROTON_PASS_AGENT_REASON`. Env: `MONOSECRET_REASON` |
| `--caller <NAME>`                | Software integration invoking Monosecret; recorded separately from the user reason (0.3+)                                                                                                    |
| `--caller-version <VERSION>`     | Version of `--caller`; requires `--caller` (0.3+)                                                                                                                                            |
| `--caller-operation <OPERATION>` | Integration operation; requires `--caller` (0.3+)                                                                                                                                            |
| `--caller-resource <RESOURCE>`   | Non-secret resource being accessed; requires `--caller` (0.3+)                                                                                                                               |

```bash
$ monosecret run --reason "Deploying web frontend" -- ./deploy.sh
```

Monosecret 0.3+ lets a Git integration identify itself without replacing the
user-supplied reason:

```bash
$ monosecret get GITHUB_TOKEN \
    --caller git \
    --caller-version 2.51.0 \
    --caller-operation credential_get \
    --caller-resource github.com \
    --reason "push the release tag"
```

Caller context is caller-asserted audit metadata, not an authenticated identity,
and never satisfies `require_reason`. Do not put credentials or secret values in
these fields.

## Commands

### init

Initialize a new `monosecret.toml` from declarations discovered in a provider.
Dotenv files are supported in every current release. Monosecret 0.2+ accepts
any provider that implements reflection, including age files, AWS Parameter
Store, and Bitwarden Password Manager vaults.

```bash
$ monosecret init [--from <PROVIDER>] [--project <PROJECT>] [--profile <PROFILE>]
```

**Options:**

- `--from <PROVIDER>` - Provider URI to discover (default: `dotenv://.env`);
  use a `dotenv://` URI for dotenv files
- `--project <PROJECT>` - Project used to render the provider namespace
  (Monosecret 0.2+; default: current directory name)
- `-P, --profile <PROFILE>` - Profile used to render the provider namespace
  and written to the manifest (Monosecret 0.2+; default: `default`)

Reflection creates declarations only: values are never written to the
manifest. Configure the discovered provider as the profile's source to keep
using it, or run `monosecret import` afterward to copy the declared values to a
different destination.

**Examples:**

```bash
$ monosecret init --from dotenv://.env.example
✓ Created monosecret.toml with 5 secrets

# Monosecret 0.2+: discover one rendered Parameter Store hierarchy
$ monosecret init \
    --from 'awsps://us-east-1?template=/{profile}/{project}/{key}' \
    --project payments \
    --profile production
✓ Created monosecret.toml with 12 secrets

# Monosecret 0.2+: discover items in one Bitwarden collection
$ monosecret init --from 'bw://dev-secrets?type=login'
✓ Created monosecret.toml with 8 secrets
```

For Bitwarden in Monosecret 0.3+, items under the selected
`monosecret/{project}/{profile}/` title prefix become convention declarations;
bare existing items are emitted with explicit `ref.item` coordinates.

### config global init

Initialize user-global configuration. The explicit `global` namespace is
available in Monosecret 0.2+; without options, the command prompts for the
provider and profile.

```bash
$ monosecret config global init [--provider <PROVIDER>] [--profile <PROFILE>] # 0.2+
```

Monosecret 0.2+ accepts `--provider` and `--profile` so installations can save
both defaults without interaction. Each omitted option still prompts; use
`--profile none` to clear the saved default profile. The corresponding
`MONOSECRET_PROVIDER` and `MONOSECRET_PROFILE` environment variables are also
accepted. Project requirements remain in `monosecret.toml`; the namespace makes
it clear that this command writes user-wide defaults. The legacy
`monosecret config init` spelling remains supported as a hidden alias.

**Example:**

```bash
$ monosecret config global init  # 0.2+
? Select your preferred provider backend:
> keyring: System keychain
? Select your default profile:
> development
✓ Configuration saved to ~/.config/monosecret/config.toml
```

```bash
# Monosecret 0.2+: save both defaults without prompting
$ monosecret config global init --provider env --profile default
✓ Configuration saved to ~/.config/monosecret/config.toml
```

### config show

:::caution[Version compatibility]
Changed in Monosecret 0.5.0 (SecretSpec 0.22 parity): `config show` now
displays computed configuration. In earlier releases it was an alias for
`config global show`, which still displays saved global settings.
:::

Display the effective configuration for the current project after applying CLI
flags, environment overrides, user-global defaults, and built-in defaults. Each
setting includes its source. Provider aliases are merged with project entries
taking precedence over user-global entries.

```bash
$ monosecret config show # 0.5.0+
$ monosecret config show --profile production --scope api # 0.5.0+
$ monosecret --file ../other/monosecret.toml config show --json # 0.5.0+
```

| Option                      | Description                                                                        |
| --------------------------- | ---------------------------------------------------------------------------------- |
| `-p, --provider <PROVIDER>` | Inspect a provider override. Env: `MONOSECRET_PROVIDER`                            |
| `-P, --profile <PROFILE>`   | Inspect a profile selection. Env: `MONOSECRET_PROFILE`                             |
| `-S, --scope <SCOPE>`       | Inspect a scope; an empty value clears an inherited scope. Env: `MONOSECRET_SCOPE` |
| `--json`                    | Print computed values, sources, provider aliases, and selection errors as JSON     |

The global `--file` and `--reason` options are also honored. A project manifest
is required. The command reads configuration without fetching secrets,
constructing providers, prompting for credentials, or initializing audit logging.
It does not require an access reason. Credentials embedded in provider URIs
are redacted, and secret defaults and values are not printed.

The provider field identifies an override or a default; individual secrets may
select different provider routes. Project alias sources include configurations
loaded through `extends`.

When an inherited manifest overrides discovery from the current directory, the
text view shows the discovered path as overridden. JSON includes the selected
`manifest` and the independently `discovered_manifest` path. Invalid profile or
scope selections are printed with their sources and an error, then the command
exits nonzero. In JSON mode stdout remains a JSON object, including `errors`.

### config global show

Display current user-global configuration. The explicit namespace is available
in Monosecret 0.2+.

```bash
$ monosecret config global show # 0.2+
```

**Example:**

```bash
$ monosecret config global show  # 0.2+
Provider: keyring
Profile:  development
```

### config global provider add

Add a provider alias to your user-level configuration (`~/.config/monosecret/config.toml`).

To share aliases with your team, declare them in a top-level `[providers]` table in `monosecret.toml` instead — they take precedence over user-level aliases on name conflict.

:::note[Version compatibility]
Monosecret 0.1 supports adding aliases with `<ALIAS>` and `<URI>`.
The `--credential` option is available starting with Monosecret 0.2.
The explicit `global` namespace is available starting with Monosecret 0.2;
the legacy `config provider add` spelling remains a hidden alias.
:::

```bash
$ monosecret config global provider add <ALIAS> <URI> [--credential NAME=PROVIDER]... # 0.2+
```

**Arguments:**

- `<ALIAS>` - Short name for the provider (e.g., `prod_vault`, `shared`)
- `<URI>` - Provider URI (e.g., `onepassword://Production`, `env://`)

**Options:**

- `--credential <NAME=PROVIDER>` - Declare a [provider credential](/reference/provider-credentials/) and its source. `NAME` is semantic and provider-specific, such as `access_token` or `role_id`. Repeatable. Only the bare-string source form is expressible on the command line; add a `ref` by editing the config.

**Example:**

```bash
$ monosecret config global provider add prod_vault "onepassword://Production" # 0.2+
✓ Provider alias 'prod_vault' added: 'onepassword://Production'

$ monosecret config global provider add bws "bws://project-uuid" --credential access_token=keyring # 0.2+
✓ Provider alias 'bws' added: 'bws://project-uuid'
  credentials: access_token=keyring
  run 'monosecret config provider login bws' to store the credentials
```

### config global provider list

List all configured user-level provider aliases. Project-level aliases declared in `monosecret.toml` are not shown by this command.

```bash
$ monosecret config global provider list # 0.2+
```

**Example:**

```bash
$ monosecret config global provider list  # 0.2+
prod_vault  → onepassword://Production
shared      → onepassword://Shared
env         → env://
```

### config global provider remove

Remove a provider alias from your user-level configuration. To remove a project-level alias, edit the `[providers]` table in `monosecret.toml` directly.

```bash
$ monosecret config global provider remove <ALIAS> # 0.2+
```

**Arguments:**

- `<ALIAS>` - Name of the alias to remove

**Example:**

```bash
$ monosecret config global provider remove prod_vault  # 0.2+
✓ Provider alias 'prod_vault' removed
```

### config provider login

Store the [credentials](/reference/provider-credentials/) a provider alias
declares. Prompts (hidden input) for each credential and writes it to its source
provider at the exact location resolution reads it back from. For an external
provider with no mappings (0.4.0+), starts the endpoint, prompts for the
URI-specific credentials it requests, and stores them in Monosecret's
provider-private operating-system keyring namespace. Runs in a project, like
`set` and `check`.

:::note[Version compatibility]
`config provider login` is available starting with Monosecret 0.2. In
Monosecret 0.1, supply provider credentials through the provider's existing
environment variables.
:::

```bash
$ monosecret config provider login <ALIAS>
```

**Arguments:**

- `<ALIAS>` - Name of the alias whose credentials to store

**Example:**

```bash
$ monosecret config provider login bws
Enter access_token for provider 'bws' (source: keyring): ****
✓ stored access_token in keyring at myproject/default/access_token

Run 'monosecret check --provider bws' to verify authentication.
```

A read-only source provider is rejected. A built-in alias that declares no
credentials reports that there is nothing to store. An external alias with no
mappings may still request credentials dynamically (0.4.0+).

### cargo (0.6.0+)

Manage [Cargo registry tokens](/integrations/cargo/) in your default provider.
Login prompts privately or reads a token from stdin. The default is crates.io.

```bash
monosecret cargo configure [--yes]
monosecret cargo login [--index-url URL]
monosecret cargo logout [--index-url URL]
monosecret cargo unconfigure [--yes]
```

### aws (0.6.0+)

Manage [AWS credentials](/integrations/aws/) for an AWS profile (default
`default`). Login accepts a key pair interactively or version 1 JSON on stdin.
The AWS CLI or SDK invokes `credentials` to read sensitive JSON.

```bash
monosecret aws configure [--profile NAME] [--yes]
monosecret aws login [--profile NAME]
monosecret aws credentials [--profile NAME]
monosecret aws logout [--profile NAME]
monosecret aws unconfigure [--profile NAME] [--yes]
```

### terraform (0.6.0+)

Manage [Terraform CLI tokens](/integrations/terraform/) for a service host
(default `app.terraform.io`). Login prompts privately or reads a token from stdin.

```bash
monosecret terraform configure [--yes]
monosecret terraform login [HOST]
monosecret terraform logout [HOST]
monosecret terraform unconfigure [--yes]
```

For Cargo, AWS and Terraform, `--yes` confirms configuration changes without
a prompt. Logout deletes a provider record. Unconfigure removes registration
and retains stored credentials. All three use embedded specs and reject `--file`.

### docker configure (0.3+)

Configure Docker to retrieve credentials for one registry through Monosecret.

```bash
$ monosecret docker configure --registry <REGISTRY> --username <USERNAME> [OPTIONS]
```

**Options:**

- `--registry <REGISTRY>` - Registry hostname, optionally including a port;
  Docker Hub aliases are normalized to Docker's canonical registry key
- `--username <USERNAME>` - Non-secret registry username; required for the
  embedded store, or as an alternative to `--username-secret` with `--file`
- `--token-secret <KEY>` - Custom manifest key containing the password or
  access token; requires `--file`
- `--username-secret <KEY>` - Custom manifest key containing the username;
  requires `--file` and conflicts with `--username`
- `-P, --profile <PROFILE>` - Custom manifest profile; requires `--file`
- `-p, --provider <PROVIDER>` - Provider override the helper should use
- `-y, --yes` - Confirm the Docker configuration change non-interactively

Without `--file`, the command configures the embedded registry-isolated store
and prints the corresponding `monosecret docker login` command. With `--file`,
`--token-secret` and either username option are required. The command adds a
registry-specific `credHelpers` entry to Docker's `config.json`, prompts with a
default of **No**, and refuses to replace an existing helper.

### docker login (0.3+)

Store a password or token in the embedded Docker credential store:

```bash
$ monosecret docker login <REGISTRY> [--provider <PROVIDER>]
```

The registry is normalized exactly as it is for `configure`. Each registry and
physical Docker configuration pair uses a separate Monosecret project identity.
This command rejects `--file`; use `monosecret set` for custom-manifest
credentials.

### docker logout (0.3+)

Remove a password or token from the embedded Docker credential store:

```bash
$ monosecret docker logout <REGISTRY> [--provider <PROVIDER>]
```

Use the same provider override supplied to `login`. This does not remove the
Docker helper registration; use `unconfigure` for that.

### docker unconfigure (0.3+)

Remove one or all Docker credentials configured by Monosecret in the active
Docker configuration.

```bash
$ monosecret docker unconfigure --registry <REGISTRY>
$ monosecret docker unconfigure --all
```

Use `--yes` to confirm the change non-interactively. `--all` removes only
entries Monosecret owns; it preserves the default credential store, other
registry helpers, stored authentication entries, and unrelated Docker options.
See [Docker credentials](/integrations/docker/) for complete setup, custom
manifest, and ownership details.

### git configure (0.3+)

Configure Git to retrieve an HTTP(S) or SMTP password or token through
Monosecret. Repository-local configuration is the default.

```bash
$ monosecret git configure --url <URL> [OPTIONS]
```

**Options:**

- `--url <URL>` - HTTP(S) or SMTP URL this credential may authenticate; an
  HTTP(S) path limits it to that part of the host, while SMTP requires an
  explicit port
- `--username <USERNAME>` - Non-secret username to keep in the managed Git
  configuration; required for SMTP and must match `sendemail.smtpUser`
- `-p, --provider <PROVIDER>` - Provider override the helper should use
- `--global` - Configure the current user's global Git settings instead
- `-y, --yes` - Confirm a global change non-interactively; requires `--global`

Without `--file`, the command uses the embedded Git manifest with required
`PASSWORD` and optional `USERNAME` declarations. It records no manifest path
and isolates storage by the canonical protocol, host, and configured path.

With `--file`, `--token-secret <KEY>` is required;
`--username-secret <KEY>` and `-P, --profile <PROFILE>` select custom manifest
declarations and conflict with the embedded defaults. `--username-secret`
conflicts with `--username`.

Global changes prompt with a default of **No**. Existing helpers and unrelated
Git configuration are not replaced. See [Git credentials](/integrations/git/)
for setup examples and the ownership model.

### git login (0.3+)

Store an embedded Git password or token, prompting securely on a terminal or
reading it from piped standard input.

```bash
$ monosecret git login <URL> [--username <USERNAME>] [--provider <PROVIDER>]
```

`--username` also stores the optional embedded username. The URL must match the
one passed to `configure`, including a path scope. For SMTP, the username is
read from managed Git configuration unless passed explicitly. `git login`
rejects `--file`; use `monosecret set` for custom manifest declarations.

### git logout (0.3+)

Remove the embedded username and password or token for one exact target without
removing its Git helper configuration.

```bash
$ monosecret git logout <URL> [--username <USERNAME>] [--provider <PROVIDER>]
```

For SMTP, the username is read from managed Git configuration unless passed
explicitly. `git logout` rejects `--file`; use `monosecret delete` for custom
manifest declarations.

### git unconfigure (0.3+)

Remove one or all Git credentials configured by Monosecret in the selected
scope.

```bash
$ monosecret git unconfigure --url <URL>
$ monosecret git unconfigure --all
$ monosecret git unconfigure --all --global
```

Use `--global` to select global configuration and `--yes` to confirm that
global change non-interactively. `--all` removes only entries Monosecret owns;
it does not remove existing helpers, usernames, or unrelated includes.

### claude configure {/* #claude-configure-021 */}

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

Configure Claude Code's `apiKeyHelper` to retrieve an API or gateway credential
through Monosecret. Personal project settings in the Git repository's main
checkout `.claude/settings.local.json` are the default; outside Git, the command
uses the current directory.

```bash
$ monosecret claude configure [OPTIONS]
```

**Options:**

- `--token-secret <KEY>` - Custom manifest key containing the credential;
  requires `--file`
- `-P, --profile <PROFILE>` - Custom manifest profile; requires `--file`
- `-p, --provider <PROVIDER>` - Provider override the helper should use
- `--resource <RESOURCE>` - Non-secret API host recorded in audit caller
  context; defaults to `api.anthropic.com`
- `--global` - Configure `$CLAUDE_CONFIG_DIR/settings.json`, or the current
  user's `~/.claude/settings.json` when the variable is unset
- `-y, --yes` - Confirm a user-level change non-interactively; requires
  `--global`

Without `--file`, the command creates an embedded credential identity isolated
by settings scope and audit resource, then prints the corresponding
`monosecret claude login` command. Changing the resource selects a new embedded
credential without deleting the previous one, so log out before reconfiguring
when the old credential should be removed. With `--file`, `--token-secret` is
required. The command preserves unrelated Claude settings and refuses to
replace an `apiKeyHelper` it does not manage.
User-level changes prompt with a default of **No**. See
[Claude Code](/integrations/claude-code/) for API, gateway, custom-manifest, and
authentication-precedence details.

### claude login {/* #claude-login-021 */}

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

Store an API or gateway credential in the embedded Claude Code credential
store, prompting securely on a terminal or reading it from piped standard
input.

```bash
$ monosecret claude login [--global] [--provider <PROVIDER>]
```

The command selects the current project's managed configuration, or the user
configuration with `--global`, and automatically uses its provider and audit
resource. An explicit provider overrides the recorded provider for this
operation. `claude login` rejects `--file`; use `monosecret set` for a custom
manifest.

### claude logout {/* #claude-logout-021 */}

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

Remove the embedded Claude Code credential without removing `apiKeyHelper`:

```bash
$ monosecret claude logout [--global] [--provider <PROVIDER>]
```

The command uses the same scope, provider, and audit resource selection as
`login`, and remains available after `unconfigure`. `claude logout` rejects
`--file`; use `monosecret delete` for a custom manifest.

### claude unconfigure {/* #claude-unconfigure-021 */}

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

Remove the Monosecret-managed `apiKeyHelper` from the selected Claude Code
settings file.

```bash
$ monosecret claude unconfigure
$ monosecret claude unconfigure --global
```

Use `--yes` to confirm a user-level change non-interactively. The command
preserves the stored credential and unrelated Claude settings. It refuses to
remove an `apiKeyHelper` that changed outside Monosecret.

### codex configure {/* #codex-configure-021 */}

:::note[Version compatibility]
Added in Monosecret 0.5.0.
:::

Configure the current user's OpenAI Codex custom model provider
(`$CODEX_HOME/config.toml` or `~/.codex/config.toml`) to retrieve an OpenAI or
compatible gateway API key through Monosecret:

```bash
$ monosecret codex configure [OPTIONS]
```

**Options:**

- `--token-secret <KEY>` - Custom manifest key containing the API key; requires `--file`
- `-P, --profile <PROFILE>` - Custom manifest profile; requires `--file`
- `-p, --provider <PROVIDER>` - Provider override the credential command should use
- `--base-url <URL>` - OpenAI-compatible Responses API endpoint; defaults to `https://api.openai.com/v1`
- `--model <MODEL>` - Model to set when the user configuration has no top-level `model`
- `-y, --yes` - Confirm the user-level Codex configuration change non-interactively

See [OpenAI Codex](/integrations/codex/) for gateway, custom-manifest,
precedence, and native-login details.

### codex login / logout / unconfigure

```bash
$ monosecret codex login [--provider <PROVIDER>]
$ monosecret codex logout [--provider <PROVIDER>]
$ monosecret codex unconfigure [--yes]
```

`codex login` and `codex logout` manage the embedded API key (rejecting
`--file`; use `monosecret set` / `delete` for a custom manifest). `codex
unconfigure` removes the Monosecret-managed provider and restores the previous
`model_provider` without touching the stored credential.

### pi configure / login / logout / unconfigure

:::note[Version compatibility]
Added in Monosecret 0.5.0 (Monosecret extension).
:::

Configure, store, remove, or undo Pi coding agent's command-backed `!command`
API-key entry in `$PI_CODING_AGENT_DIR/auth.json` for any supported AI provider:

```bash
$ monosecret pi configure --ai-provider <AI_PROVIDER> [--provider <PROVIDER>] [--yes]
$ monosecret pi login --ai-provider <AI_PROVIDER> [--provider <PROVIDER>]
$ monosecret pi logout --ai-provider <AI_PROVIDER> [--provider <PROVIDER>]
$ monosecret pi unconfigure --ai-provider <AI_PROVIDER> [--yes]
```

With `--file`, `pi configure` also accepts `--token-secret <KEY>` (required)
and `--profile <PROFILE>`. See [Pi Coding Agent](/integrations/pi/) and
[AI Coding Agents & Providers](/integrations/ai-agents/).

### check

Check if all required secrets are available, with interactive prompting for missing secrets.

```bash
$ monosecret check [OPTIONS]
```

**Options:**

- `-p, --provider <PROVIDER>` - Provider backend to use
- `-P, --profile <PROFILE>` - Profile to use
- `-S, --scope <SCOPE>` - Resolve only a `[scopes]` subset of the profile (Monosecret 0.2+)
- `-n, --no-prompt` - Don't prompt for missing secrets (exit with error if any are missing)
- `--json` - Print a value-free resolution report as JSON instead of prompting
- `--explain` - Print a value-free, human-readable resolution trace instead of prompting

**Example:**

```bash
$ monosecret check --profile production
✓ DATABASE_URL - Database connection string
✗ API_KEY - API key for external service (required)
# Monosecret 0.2+: the exact write destination is shown before prompting.
Writing secret 'API_KEY' to keyring (profile: production)
  target: item=monosecret/my-app/production/API_KEY
[1/1] Enter value for API_KEY: ****
✓ Secret 'API_KEY' saved to keyring (profile: production)
```

#### Resolution report (`--json` / `--explain`)

> **Changed in v0.5.0.** Derived secrets declared with `from` appear as `converted from SOURCE` or
> `selected from SOURCE` in `--explain`. Source names outside the selected scope
> are redacted. Reports check their dependencies without
> generating identities, converting certificates, or creating temporary files.

`--json` and `--explain` report how every declared secret resolved for the
active profile without prompting and without ever printing a secret value. Both
exit non-zero when a required secret is missing, so they work as a CI gate.

`--explain` prints a human-readable trace:

```bash
$ monosecret check --profile development --explain
profile:  development
provider: keyring://
  DATABASE_URL        ok        source keyring://
  DEV_SESSION_SECRET  ok        default value
  JWT_SECRET          ok        will generate
  SENTRY_DSN          missing   optional
  STRIPE_KEY          MISSING   required
```

Both surfaces resolve without minting anything, so a `generate` secret that no
provider holds yet reads as `will generate` rather than as an existing value.

Since Monosecret 0.3, a **required** `generate` secret is reported as
`MISSING   required` while no provider holds it, and both surfaces exit
non-zero. The value does not exist until a pass writes it, so a preflight that
called it resolved would pass while the store is still empty. Run
`monosecret check` (or `monosecret run`) once to mint and store it; afterwards
the preflight reports it as resolved from its provider. `will generate` is
reserved for the cases where nothing has to be provisioned: an optional
`generate` secret, or a provider such as [`null`](/providers/null/) that never
retains a generated value and therefore mints a fresh one every resolution.

`--json` emits a versioned, machine-readable object for tooling and CI. Each
entry reports the `status` (`resolved`, `missing_required`, `missing_optional`),
whether the value came from a provider (`source_provider`, credential-free), a
generator (`generated`), or a committed default (`default_applied`), and whether
it is exposed `as_path`. No secret values appear. The canonical JSON Schema is
committed at `schema/resolution-report.schema.json`.

```bash
$ monosecret check --profile production --json
{
  "schema_version": 1,
  "provider": "keyring://",
  "profile": "production",
  "secrets": [
    { "name": "DATABASE_URL", "status": "resolved", "required": true, "source_provider": "keyring://", "default_applied": false, "generated": false, "as_path": false },
    { "name": "STRIPE_KEY", "status": "missing_required", "required": true, "default_applied": false, "generated": false, "as_path": false }
  ]
}
```

### verify-history {/* #verify-history-022 */}

:::note[Version compatibility]
Added in Monosecret 0.5.0 (SecretSpec 0.22 parity).
:::

Verify a provider's append-only history ledger without writing to it.

```bash
$ monosecret verify-history [--provider <PROVIDER>] [--profile <PROFILE>] [--json]
```

**Options:**

- `-p, --provider <PROVIDER>` - Provider backend whose history to verify. Accepts aliases from `monosecret.toml`. Env: `MONOSECRET_PROVIDER`
- `-P, --profile <PROFILE>` - Profile to use. Env: `MONOSECRET_PROFILE`
- `--json` - Print the verification report as JSON (value-free)

For the [SQLite provider](/providers/sqlite/#history-022) with `?history=true`,
`verify-history` checks that entries start at sequence 1 with no gaps, that
every entry's hash recomputes and chains to its predecessor, that the head
pointer names the last entry, and that the schema version is supported. On the
first break it prints the sequence and machine-readable reason
(`missing_entry`, `previous_hash_mismatch`, `entry_hash_mismatch`,
`head_mismatch`, or `schema_version_mismatch`) and exits 1 without repairing
anything. Providers without a verifiable history report that and exit 0.

### get

`as_path` secrets use private temporary files. Printed paths persist for the
caller to remove. See [file lifetimes](/reference/configuration/#as_path-option).

:::caution[Version compatibility]
When stdout is a pipe or a file, inline values are written as exact bytes,
including non-UTF-8 data and NULs, without adding a newline. When stdout is a
terminal, a newline follows the value so the shell prompt stays on its own
line. An `as_path` value always prints its materialized filename followed by
a newline.
:::

Get a secret value.

```bash
$ monosecret get [OPTIONS] <NAME>
```

**Options:**

- `-p, --provider <PROVIDER>` - Provider backend to use
- `-P, --profile <PROFILE>` - Profile to use

**Example:**

```bash
$ monosecret get DATABASE_URL --profile production
postgresql://prod.example.com/mydb
```

For a composed secret, `get` resolves its transitive dependencies and prints
the derived value. Available since Monosecret 0.2.

### schema

Emit a single-root JSON Schema for the manifest's typed shape: by default the
union `Monosecret` (safe for any profile); with `--profile`, that profile's exact
fields. Value-free: reads only the manifest, never a provider.

```bash
$ monosecret schema [OPTIONS]
```

**Options:**

- `-P, --profile <PROFILE>` - Emit the schema for this profile's fields instead of the union
- `-o, --output <FILE>` - Write to this file instead of stdout

Rather than ship a typed-accessor generator per language, feed this schema to
[quicktype](https://quicktype.io), which generates an idiomatic type **and**
deserializer for any language. Name the type with `--top-level`. At runtime, hand
the generated deserializer the flat `{SECRET_NAME: value}` map from the SDK's
`fields()` helper:

```bash
$ monosecret schema | quicktype -s schema --top-level Monosecret --lang python -o secrets_gen.py
```

```python
from monosecret import Monosecret
from secrets_gen import Monosecret as Secrets  # quicktype-generated, typed

resolved = Monosecret.builder().with_reason("boot").load()
s = Secrets.from_dict(resolved.fields())
print(s.database_url)   # typed str
```

The same pattern works in every SDK: Go `UnmarshalMonosecret(resolved.FieldsJSON())`,
TypeScript `Convert.toMonosecret(resolved.fieldsJson())`, Ruby
`Monosecret.from_dynamic!(resolved.fields)`.

#### Configuration editor schemas

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

Use `--config project` for the `monosecret.toml` editor schema or `--config global`
for the user `config.toml` editor schema. Both are generated from the installed
CLI's Rust configuration types, with completion descriptions and allowed values.
They require no configuration files and never read secrets or contact providers.

```bash
$ monosecret schema --config project
$ monosecret schema --config global --output config.schema.json
```

`--output` writes to a file instead of stdout. `--config` cannot be combined with
`--profile`. See [editor autocomplete](/reference/configuration/#editor-autocomplete)
for how to associate the generated schemas with TOML files.

### add (0.2+)

:::caution[Version compatibility]
`add` is available starting with Monosecret 0.2. In Monosecret 0.5.0+,
`--optional` and `--required` override the profile's requiredness default.
:::

Add a secret declaration to an existing `monosecret.toml`. This edits only the
selected profile and preserves the manifest's comments, formatting, and
unrelated tables. Unless overridden, the new declaration follows the profile's
defaults; without a `required` profile default, it is required like any other
declaration.

```bash
$ monosecret add <NAME> [--description <DESCRIPTION>] [--profile <PROFILE>] [--optional | --required]
```

**Arguments and options:**

- `<NAME>` - Secret name. It must be a valid identifier: letters, numbers, and
  underscores, without a leading number.
- `-d, --description <DESCRIPTION>` - Human-readable description. When omitted,
  Monosecret prompts for it.
- `-P, --profile <PROFILE>` - Profile to edit. When omitted, Monosecret uses the
  normal active-profile resolution, including `MONOSECRET_PROFILE` and the
  user-global default.
- `--optional` - Write `required = false` (0.5.0+).
- `--required` - Write `required = true`, even when the profile defaults to
  optional (0.5.0+). Cannot be combined with `--optional`.

```bash
$ monosecret add API_KEY --description "API access token" # 0.2+
✓ Added secret 'API_KEY' to profile 'development' in monosecret.toml
Set its value with: monosecret set API_KEY --profile development
```

`add` changes only the declaration; it never asks for or stores the secret
value. Use `monosecret set` afterward to store the value. It rejects names that
are already available in the selected profile, including declarations inherited
from `default` or an extended manifest.

### set

Set a secret value.

:::caution[Version compatibility]
`set` can read exact bytes from a file or stdin with `--from-file`.
:::

```bash
$ monosecret set [OPTIONS] <NAME> [VALUE]
$ monosecret set <NAME> --from-file <FILE|-> # 0.4.0+
```

**Options:**

- `-p, --provider <PROVIDER>` - Provider backend to use
- `-P, --profile <PROFILE>` - Profile to use
- `--from-file <FILE>` - Read the exact value bytes from `FILE`; use `-` for
  stdin (0.4.0+). This conflicts with the positional `VALUE`.

**Example:**

```bash
$ monosecret set API_KEY sk-1234567890 --profile production --provider sops://secrets.enc.yaml
# Monosecret 0.2+:
Writing secret 'API_KEY' to sops://secrets.enc.yaml?format=yaml (profile: production)
  target: /work/my-app/secrets.enc.yaml ["my-app"]["production"]["API_KEY"]
✓ Secret 'API_KEY' saved to sops (profile: production)

$ monosecret set TLS_KEYSTORE --from-file client.p12 # 0.4.0+

$ generate-key | monosecret set TLS_KEYSTORE --from-file - # 0.4.0+
```

In Monosecret 0.2+, `set` shows the resolved provider, profile, and native
write target before reading a piped value or opening the password prompt. For
SOPS this includes the exact encrypted file and `sops set` selector, making a
missing `--profile` visible before the write.

`--from-file` preserves every byte, including NULs, whitespace, and a final
newline. Empty input is rejected. Positional values and interactive prompts
remain text. Piped input without `--from-file` is also read as text, with
surrounding whitespace trimmed as in earlier versions, so
`echo value | monosecret set NAME` stores `value`; use `--from-file -` to keep
every byte. A binary declaration normally uses `as_path = true`; add a manifest
`encoding` when its provider accepts only text.

In Monosecret 0.4.0+, an external IPC provider can request a missing required
password or other authentication credential during `set`. Monosecret prompts
with hidden input, including for piped and noninteractive calls, and stores the
answer in the alias's configured credential source or its provider-private
system-keyring namespace. Existing credentials are reused. Optional requests
do not prompt for provider credentials. If no terminal is available to answer
the prompt, the credential request fails.

`set` rejects composed secrets because their values are derived and read-only.
Available since Monosecret 0.2.

### delete (0.2+)

:::caution[Version compatibility]
`delete` is available starting with Monosecret 0.2. SOPS and SQLite also
support deletion starting in Monosecret 0.5.0.
:::

Delete stored provider values without changing their declarations in
`monosecret.toml`.

```bash
$ monosecret delete <NAME>... [--provider <PROVIDER>] [--profile <PROFILE>]

$ monosecret delete --all [--yes] [--provider <PROVIDER>] [--profile <PROFILE>]
```

**Arguments and options:**

- `<NAME>...` - One or more declared secrets to delete.
- `--all` - Delete every provider-backed secret declared in the active profile.
  It cannot be combined with a name.
- `-y, --yes` - Skip the interactive confirmation for `--all`. Non-interactive
  use of `--all` requires this option.
- `-p, --provider <PROVIDER>` - Delete from this provider instead of the
  manifest's primary write provider.
- `-P, --profile <PROFILE>` - Profile whose values are addressed.

```bash
# Delete one value from its primary write provider
$ monosecret delete API_KEY
Deleted 'API_KEY'
Deleted 1 secret value; 0 already absent

# Delete selected values from an old dotenv provider
$ monosecret delete API_KEY DATABASE_URL --provider dotenv://.env.old

# Explicitly delete every stored value in production
$ monosecret delete --all --profile production --yes
```

Deletion is idempotent: an already-absent value is reported as such and does
not fail the command. Without `--provider`, routing mirrors `set`: only the
primary write provider is changed, never every provider in a fallback chain.
Any cache entry declared for the secret is invalidated so it cannot continue to
serve the deleted value.

The providers that support deletion include keyring, dotenv, file, sqlite
(0.5.0+), pass, gopass, age, SOPS (0.5.0+), Vault, OpenBao, Keeper Secrets
Manager, Doppler, Setec, Azure App Configuration, Kubernetes, Cloudflare, and
the fork platform providers (Vercel, Netlify, Railway, Convex, DigitalOcean,
Pulumi). Other providers return an explicit unsupported-operation error. Vault,
OpenBao, and Keeper refuse to delete native `ref` entries because their
backends would have to destroy a whole externally managed path or record
rather than only the referenced field.

### run

:::caution[Version compatibility]
On Unix, inline secrets are passed as exact environment bytes, including
non-UTF-8 values. NUL bytes are rejected before starting the command. Other
platforms require UTF-8 values. Use `as_path` for binary data that an application
reads from a file.
:::

Run a command with secrets injected as environment variables.

```bash
$ monosecret run [OPTIONS] [--action <ACTION>] [-- <COMMAND>]
```

**Options:**

- `-p, --provider <PROVIDER>` - Provider backend to use
- `-P, --profile <PROFILE>` - Profile to use
- `-S, --scope <SCOPE>` - Inject only a `[scopes]` subset of the profile (Monosecret 0.2+)
- `--include <KEY>` - Ad-hoc secret names to include (repeatable or comma-separated; Monosecret extension)
- `--group <GROUP>` - Declared secret groups to include (repeatable or comma-separated; Monosecret extension)
- `-A, --action <ACTION>` - Declared `[actions.<name>]` entry selecting profile, scope, groups, keys, and optional pinned `command` argv (Monosecret 0.5+; Monosecret extension)
- `--config-env <inherit|clear>` - Preserve or remove the five `MONOSECRET_*` configuration overrides from the child environment; defaults to `inherit` (Monosecret 0.5.0+)

**Examples:**

```bash
# Run npm with secrets available as environment variables
$ monosecret run --profile production -- npm run deploy

# Run a declared [actions.<name>] entry using its pinned command array
$ monosecret run --action npm-publish --reason "Publish @org/pkg v0.1.0"

# Verify secrets are injected (values are automatically redacted in 0.5.0+)
$ monosecret run -- env | grep DATABASE_URL
DATABASE_URL=[REDACTED]

# Inject only the `api` scope's secrets (Monosecret 0.2+); secrets the
# scope excludes are removed from the child even if the parent exported them
$ monosecret run --scope api -- ./api-server

# Ad-hoc and composable group filtering (Monosecret extension)
$ monosecret run --group db,auth --include EXTRA_KEY -- ./worker
```

When `--action` names an entry in `[actions]` with a `command = [...]` array,
omitting `-- <COMMAND>` executes that pinned command directly. Under
`agent_access = "run_only"`, overriding a pinned `action.command` with trailing
`-- <other-cmd>` is blocked and recorded in the audit log. Monosecret also
scrubs control variables (`OP_SERVICE_ACCOUNT_TOKEN`, `MONOSECRET_AUDIT_TOKEN`,
`MONOSECRET_AUDIT_HMAC_SECRET`, `MONOSECRET_OP_DOWNLOAD_BASE_URL`,
`MONOSECRET_AUTO_INSTALL_PROVIDERS`, and `MONOSECRET_MANAGED_BIN_DIR`) from the
spawned child environment unless explicitly declared as a secret in the active
scope/profile.

Monosecret 0.2+ can securely request a declared missing value before the child
starts. The selected provider normally saves the answer; choose `null` when it
must be ephemeral:

```toml title="monosecret.toml"
[profiles.default]
DEPLOY_PASSWORD = { description = "One-time deployment password", required = true, prompt = true, providers = [
  "null",
] }
```

```bash
$ monosecret run -- ./deploy
? Enter value for DEPLOY_PASSWORD (profile: default):
```

The hidden prompt reads from the controlling terminal, leaving the child's
stdin unchanged even when it is piped or redirected. The answer is injected
only for that invocation when the provider is `null`; writable providers save
it and make the prompt a first-use provisioning step. If no controlling
terminal exists, `run` fails before starting the child. Only declarations with
`prompt = true` opt into this behavior; ordinary missing secrets still fail
without a prompt.

On Unix, Monosecret 0.3+ forwards `SIGTERM`, `SIGINT`, and `SIGHUP` to the
started command. This lets applications run their graceful-shutdown handlers
when `monosecret run` is a container entrypoint, including when Monosecret is
PID 1. If the command is terminated by a signal, `run` exits with the
conventional `128 + signal` status (for example, 143 for `SIGTERM`).

The `--provider` override applies to every secret, including those with a
[`ref`](/reference/configuration/#secret-references) field: refs are redirected
to the overriding provider just like convention secrets. This makes it easy to
point refs at fixtures during tests without editing the manifest:

```bash
# Resolve every secret, refs included, from a fixtures file
$ monosecret run --provider dotenv:.env.fixtures -- cargo test
```

:::note[Shell Variable Expansion]
Variables like `$DATABASE_URL` in the command line are expanded by your **shell before** monosecret runs. To use injected secrets in the command itself, wrap it in a subshell:

```bash
# This won't work - $DATABASE_URL is expanded before monosecret runs
$ monosecret run -- echo $DATABASE_URL
# Output: (empty, because DATABASE_URL isn't set in current shell)

# This works - variable expansion happens in the subprocess
$ monosecret run -- sh -c 'echo $DATABASE_URL'
# Output in Monosecret 0.5.0+: [REDACTED]
```

For most use cases, simply run your application and it will read secrets from its environment:

```bash
$ monosecret run -- node app.js  # app.js reads process.env.DATABASE_URL
```

:::

#### Child configuration environment

:::note[Version compatibility]
Added in Monosecret 0.5.0 (SecretSpec 0.22 parity).
:::

By default, `run` forwards ambient configuration variables to the child. Use
`--config-env=clear` when launching an editor, shell, or AI agent whose nested
Monosecret invocations should discover their own project configuration:

```bash
$ monosecret run --config-env=clear -- zed .
$ monosecret run --config-env=inherit -- make deploy
```

`clear` removes `MONOSECRET_FILE`, `MONOSECRET_PROFILE`,
`MONOSECRET_PROVIDER`, `MONOSECRET_SCOPE`, and `MONOSECRET_REASON` from the
spawned child's environment, even if those names are declared as application
secrets, while leaving injected application secrets intact.

#### Output redaction

:::caution[Version compatibility]
Changed in Monosecret 0.5.0 (SecretSpec 0.22 parity): child stdout and stderr
automatically mask exact secret values with `[REDACTED]`. No configuration is
required.
:::

File-backed secrets (`as_path = true`) mask their file contents. Terminal
destinations preserve 7-bit ANSI control syntax while masking text, window
titles, and hyperlink URLs. See
[output redaction](/reference/configuration/#output-redaction) for details,
limits, and shutdown behavior. Other commands (`get`, `export`, `env`) continue
to return unredacted values.

### export

`as_path` secrets use private temporary files. Printed paths persist for the
caller to remove. See [file lifetimes](/reference/configuration/#as_path-option).

Resolve every secret for the active profile and write it to stdout in a chosen format, without running a command. Unlike `run`, it never prompts and exits non-zero when a required secret is missing, so CI can gate on it.

```bash
$ monosecret export [OPTIONS]
```

Options are `-p, --provider <PROVIDER>`, `-P, --profile <PROFILE>`, `-S, --scope <SCOPE>` (a `[scopes]` subset of the profile, Monosecret 0.2+), `--include <KEY>` (ad-hoc secret names, repeatable or comma-separated, 0.6.0+), `--group <GROUP>` (declared secret groups, repeatable or comma-separated, 0.6.0+), and `--format <FORMAT>` (default `shell`).

Secrets marked `ephemeral = true` are skipped by default `export` and `run` invocations and resolved only when explicitly named with `--include`, listed in an active `--scope`, or fetched via `monosecret get NAME`.

Unlike [`run --scope`](#run), `export --scope` only emits the scoped subset; it
unsets nothing, because no output format can express an unset. A shell that
already holds a wider set keeps those values after a scoped `export`, so use
`run --scope` when the point is to narrow an existing environment.

| Format   | Output                                                                                                                                                                           |
| -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `shell`  | `export KEY='value'` lines, ready for `eval "$(monosecret export)"`                                                                                                              |
| `dotenv` | `KEY=value` lines in dotenv syntax. In 0.3+, values are unquoted when they already round-trip and otherwise double-quoted and escaped; `$` remains literal.                      |
| `json`   | a single compact JSON object mapping each secret name to its value                                                                                                               |
| `gha`    | appends `KEY=value` to the file named by `$GITHUB_ENV` and prints an `::add-mask::` command per value to stdout, so later workflow steps and third-party actions see the secrets |

```bash
# Load secrets into the current shell
$ eval "$(monosecret export --profile production)"

# Emit JSON for another tool to consume
$ monosecret export --profile production --format json
{"DATABASE_URL":"postgresql://prod.example.com/mydb"}
```

The `gha` format targets a `monosecret export --format gha` step in a GitHub or Forgejo Actions job: it masks the values in the runner log and persists them to the job environment for the steps that follow.

### import

Import secrets from one provider to another.

```bash
$ monosecret import <FROM_PROVIDER> [--delete-source]
```

The destination provider and profile are determined from your configuration. Secrets that already exist in the destination provider will not be overwritten.

#### Profile selection

_(Available since v0.5.0)_

Use `-P, --profile <PROFILE>` to import the selected profile's secrets. The
selected profile applies to both source and destination addresses, including
secrets inherited from the default profile. The flag overrides
`MONOSECRET_PROFILE` and the configured default profile. Without the flag,
profile selection is unchanged.

```bash
# Import into the production profile (Monosecret 0.5.0+)
$ monosecret import dotenv:.env.production --profile production
```

#### Import behavior

In Monosecret 0.2+, the source and destination resolve their addresses
independently. A source alias can use its own [provider `ref` template or
per-secret scoped ref](/concepts/references/#different-coordinates-per-provider-019),
while the destination uses its selected alias's mapping.

Also in Monosecret 0.2+, a literal source remains convention-addressed, but
`import` warns when it shares a storage container with a defined alias whose
template or active scoped refs resolve any imported secret to a different
entry. The warning is informational: keep the literal to migrate
convention-named entries, or select the alias when its alias-specific
coordinates describe the intended source. Import output retains the selected
alias name alongside its resolved, credential-free provider URI.

**Arguments:**

- `<FROM_PROVIDER>` - Provider to import from (e.g., `env`, `dotenv:/path/to/.env`)
- `--delete-source` - After copying, delete a source value only when the
  destination is verified to contain the same value. Available in Monosecret
  0.2+.

**Example:**

```bash
# Import from environment variables to your default provider
$ monosecret import env
Importing secrets from env to keyring (profile: development)...

✓ DATABASE_URL - Database connection string
○ API_KEY - API key for external service (already exists in target)
✗ REDIS_URL - Redis connection URL (not found in source)

Summary: 1 imported, 1 already exists, 1 not found in source

# Import from a specific .env file
$ monosecret import dotenv:/home/user/old-project/.env

# Move values out of an old provider (Monosecret 0.2+)
$ monosecret import dotenv:/home/user/old-project/.env --delete-source
```

**Use Cases:**

- Migrate from .env files to a secure provider like keyring or 1Password
- Copy secrets between different profiles or projects
- Import existing environment variables into Monosecret management

`import` skips composed secrets because they have no stored value to copy; their
component secrets are imported normally. Available since Monosecret 0.2.

With `--delete-source`, source and destination must resolve to different
physical entries. In Monosecret 0.2+, distinct scoped refs in the same store
are allowed. Monosecret preflights every source and destination, performs all
writes, reads back and validates every copied value, and only then begins
source cleanup. If a destination already contains an identical value, the
source is also safe to delete; if it differs, Monosecret retains the source and
reports the conflict. A source provider that does not support deletion fails
explicitly instead of pretending the migration completed. Source deletion was
introduced in Monosecret 0.2; independent endpoint refs and operation-wide
preflight are available in 0.2+.

### cache clear (0.3+)

:::caution[Version compatibility]
`cache clear` is available starting with Monosecret 0.2.
:::

Delete cached provider values for one secret, or for every cached secret in the
active profile. Authoritative fallback providers are not modified.

```bash
$ monosecret cache clear [NAME] [--profile <PROFILE>]
```

**Arguments and options:**

- `[NAME]` - Cached secret to clear. Omit it to clear all cached secrets in the
  profile.
- `-P, --profile <PROFILE>` - Profile whose logical cache entries are cleared.

The reported count is the number of entries that were actually removed, so a
profile with nothing cached reports `Cleared 0 cache entries`. `--provider` and
`MONOSECRET_PROVIDER` are ignored: clearing always addresses the cache of the
route the manifest declares. When one cache store cannot be cleared, the
remaining secrets are still cleared and the command then reports what failed.

```bash
# Force the next API_KEY read through its authoritative fallback route
$ monosecret cache clear API_KEY
Cleared 1 cache entry

# Clear every cached secret in production
$ monosecret cache clear --profile production
Cleared 4 cache entries
```

See [Provider caching](/concepts/providers/caching/)
for configuration and resolution behavior.

### audit

Show the local [audit log](/concepts/audit/) of secret access.

```bash
$ monosecret audit [--project <NAME>] [--action <ACTION>] [-n <N>] [--json] [--verify]
```

**Options:**

- `--project <NAME>` - Only show entries for this project
- `--action <ACTION>` - Only show entries for this action (`get`, `set`, `check`, `run`, `import`, `export`, `cache_clear` and `cache_refresh` in 0.2+, or `delete` in 0.2+)
- `-n, --tail <N>` - Show only the last N entries
- `--json` - Output raw JSON Lines instead of the formatted summary
- `--verify` - Verify the log's tamper-evidence chain instead of showing entries; exits non-zero when an entry's digest or link is broken (see [audit log tamper evidence](/concepts/audit/#tamper-evidence))

The log location is read from your user-global config (`[audit]` in `~/.config/monosecret/config.toml`), defaulting to the per-user state directory.

**Example:**

```bash
$ monosecret audit --action get -n 5
2026-06-04T18:06:29Z  get    found  GITHUB_TOKEN  (my-app/production)  reason: push release tag  caller: git@2.51.0/credential_get github.com

# Pipe raw entries to jq
$ monosecret audit --json | jq 'select(.outcome == "missing")'
```

### serve {/* #serve-021 */}

:::note[Version compatibility]
Added in Monosecret 0.4.0.
:::

`serve` is available starting with Monosecret 0.4.0.

Run one private [Secret Resolution Protocol](/reference/resolver-protocol/)
session over standard input and standard output. SDKs launch this command
directly and communicate with bounded newline-delimited JSON-RPC frames. It is
not intended for interactive terminal use or as a network listener. See the
[IPC architecture](/reference/ipc-architecture) and
[IPC wire format](/reference/ipc-wire) for the boundary and framing rules.

Before initialization, inspection tooling may call `rpc.discover` (0.4.0+) to
obtain the resolver's self-contained OpenRPC description. Discovery does not
load the selected manifest, contact a provider, prompt, or make the resolver
ready; ordinary SDK clients initialize immediately.

```bash
$ monosecret serve [--read-only]
```

**Options:**

- `--read-only` - Resolve only, never write to a provider (Monosecret 0.4.0+)

The client supplies an absolute path or inline manifest plus immutable
provider, profile, scope, and reason selection during initialization. See the
[Secret Resolution Protocol](/reference/resolver-protocol/) for lifecycle,
least-access resolution, file leases, and reconnect rules.

The session also answers `resolver.set` and `resolver.delete` (0.4.0+), which
store and remove one declared name where that same session resolves it.
`--read-only` withholds both, for an operator who wants a consumer to read a
store it may not change.

Withholding those two methods is not on its own enough to make a session
read-only, so `--read-only` does more than that. Resolving a name is not always
a read: a `generate = true` declaration with no stored value is minted and
written back, and a `prompt = true` one is written back after a person answers.
A `--read-only` session refuses both rather than reaching the store, and the
resolve fails with `permission_denied`. A provider that produces such a value
without storing it is unaffected, since nothing is written. Monosecret's own
cache is also unaffected: populating a derived copy does not change the secret.

### completions (0.3+)

:::caution[Version compatibility]
`completions` is available starting with Monosecret 0.3.
:::

Generate a completion script that asks the same command definition used by
`monosecret --help` for suggestions. Completion results include every command,
option, possible value, and description supported by the target shell. They
also provide contextual suggestions for profile, scope, secret, provider, and
provider-alias names. File arguments complete paths, while `monosecret run`
completes executables and command-argument paths.

When you press Tab, the completion script invokes `monosecret` to calculate the
current suggestions. Monosecret reads the nearest `monosecret.toml` (or the
manifest selected by `--file` or `MONOSECRET_FILE`) and user configuration to
discover names and descriptions. It does not contact providers or read secret
values.

```bash
$ monosecret completions <SHELL>
```

Supported shells are `bash`, `elvish`, `fish`, `nushell`, `powershell`, and
`zsh`. Load completions for the current session with the command for your
shell:

- Bash: `source <(monosecret completions bash)`
- Elvish: `eval (monosecret completions elvish | slurp)`
- Fish: `monosecret completions fish | source`
- PowerShell: `monosecret completions powershell | Out-String | Invoke-Expression`
- Zsh: `autoload -U compinit && compinit && source <(monosecret completions zsh)`

For persistent Bash, Elvish, Fish, PowerShell, or Zsh completions, put the
corresponding command in your shell's startup file. Generating the script at
startup keeps it synchronized after a Monosecret upgrade.

Nushell loads completion modules from a file:

```nu
monosecret completions nushell | save -f ~/.config/nushell/completions-monosecret.nu
use ~/.config/nushell/completions-monosecret.nu *
```

Regenerate that file after upgrading Monosecret.

### cloud (0.5+)

:::note[Version compatibility]
Added in Monosecret 0.5.0 (Monosecret extension).
:::

Bootstrap, diagnose, and manage cloud coding environments (Claude Code Cloud,
Antigravity, Cursor Cloud, OpenAI Codex Cloud).

```bash
$ monosecret cloud init [OPTIONS]
$ monosecret cloud doctor [--json]
$ monosecret cloud install-op [--version <VER>] [--sha256 <HEX>] [--allow-unverified]
```

- `init` configures `~/.config/monosecret/config.toml` with cloud environment
  attribution (`--env`), default provider (`--provider` / `--vault`), default
  profile (`--profile`), remote HTTPS audit webhook (`--audit-url`,
  `--audit-fail-closed`), agent access policy (`--agent-access <run_only|allow>`,
  with `--agent-policy` accepted as an alias), and optional `--install-op`
  (`--op-version`, `--op-sha256`, `--allow-unverified`). Initial creation
  defaults `agent_access` to `run_only`; re-running `init` preserves an existing
  `agent_access` unless `--agent-access` is explicitly passed.
- `doctor` emits a value-free diagnostic report (`policies.agentAccess`,
  `policies.outputRedaction: "always"`, `audit`, `onepassword`, `project.scopes`,
  `project.actions`, and `warnings`).
- `install-op` downloads the official AgileBits 1Password CLI (`op`) zip archive
  over HTTPS (with redirect validation and a 64 MiB download cap) into
  `~/.local/share/monosecret/bin/op`. Custom `MONOSECRET_OP_DOWNLOAD_BASE_URL`
  mirrors require `--sha256` / `MONOSECRET_OP_SHA256` unless `--allow-unverified`
  is explicitly passed.

See [Cloud Agent Environments](/guides/cloud-agents/) for full recipes.

## Environment Variables

| Variable                            | Description                                                                          |
| ----------------------------------- | ------------------------------------------------------------------------------------ |
| `MONOSECRET_PROFILE`                | Default profile to use                                                               |
| `MONOSECRET_PROVIDER`               | Default provider to use                                                              |
| `MONOSECRET_FILE`                   | Path to `monosecret.toml` (same as `--file`)                                         |
| `MONOSECRET_REASON`                 | Reason for accessing secrets (same as `--reason`)                                    |
| `MONOSECRET_CLOUD_ENV`              | Explicit cloud environment label recorded in audit logs                              |
| `MONOSECRET_AGENT_POLICY`           | Floor for agent access policy (`run_only` or `allow`; strictest wins)                |
| `MONOSECRET_AUDIT_URL`              | Remote `https://` (or loopback `http://`) webhook URL for audit events               |
| `MONOSECRET_AUDIT_TOKEN`            | Optional Bearer token sent to `MONOSECRET_AUDIT_URL`                                 |
| `MONOSECRET_AUDIT_HMAC_SECRET`      | Optional HMAC-SHA256 signing key (`X-Monosecret-Signature-256`)                      |
| `MONOSECRET_AUDIT_FAIL_CLOSED`      | Set to `true` to block secret execution if remote audit delivery fails               |
| `MONOSECRET_AUTO_INSTALL_PROVIDERS` | Set to `1`/`true` to install missing managed provider CLIs (`op`) on demand          |
| `MONOSECRET_OP_VERSION`             | Pin version for `monosecret cloud install-op`                                        |
| `MONOSECRET_OP_SHA256`              | Expected SHA-256 hex digest for `monosecret cloud install-op`                        |
| `MONOSECRET_OP_DOWNLOAD_BASE_URL`   | Mirror base URL for `op` archives (requires `--sha256` unless `--allow-unverified`)  |
| `MONOSECRET_MANAGED_BIN_DIR`        | Override managed provider binary directory (default `~/.local/share/monosecret/bin`) |

## Quick Start Workflow

```bash
# Initialize from existing .env
$ monosecret init --from .env

# Set up user-global defaults (0.2+)
$ monosecret config global init

# Import existing secrets (optional)
$ monosecret import env  # or: monosecret import dotenv:.env.old

# Check and set missing secrets
$ monosecret check

# Run your application
$ monosecret run -- npm start
```
