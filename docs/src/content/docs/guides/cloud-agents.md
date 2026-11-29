---
title: Cloud Agent Environments
description: Auditable, least-privilege secret access for Claude Code Cloud, Antigravity, Cursor Cloud, and OpenAI Codex Cloud.
---

Cloud coding environments (Claude Code Cloud, Antigravity, Cursor Cloud, and
OpenAI Codex Cloud) make it easy to build and test code remotely, but executing
actions that require credentials — such as a first-time `npm publish`, a
staging deploy, or calling a gated API — is awkward and risky if you copy raw
tokens into every platform's settings.

Monosecret solves this with **one bootstrap secret per cloud platform**,
**dual-layer auditing** (provider-side + persistent Monosecret audit logs),
**secret-blind execution**, and **discoverable actions** in `monosecret.toml`.

## Architecture overview

1. **One 1Password Service Account per cloud environment** (for example:
   `monosecret-claude-cloud`, `monosecret-antigravity`,
   `monosecret-cursor-cloud`, `monosecret-codex-cloud`).
   - Grant each service account access only to the vault(s) that cloud agents
     are allowed to use (e.g. a dedicated `CloudAgents` vault).
   - Store only that service account's `OP_SERVICE_ACCOUNT_TOKEN` in each cloud
     platform's secrets UI.
   - Every secret read appears in **1Password's Activity Log** attributed to
     the exact cloud environment's service account — even after the ephemeral
     sandbox is destroyed.
2. **One-line bootstrap (`install.sh`)**:
   - Installs `monosecret` and automatically installs the official 1Password
     CLI (`op`) into `~/.local/share/monosecret/bin/op` whenever
     `OP_SERVICE_ACCOUNT_TOKEN` is set (or `--with-op` is passed).
   - Runs `monosecret cloud init` to tag the cloud environment, enforce
     `agent_access = "run_only"` (default on initial creation), and optionally
     connect a persistent remote audit webhook.
3. **Secret-blind execution & declarative actions**:
   - `monosecret.toml` declares `[scopes]` and `[actions]` (such as
     `[actions.npm-publish]`) with an argv `command = [...]` array.
   - The cloud agent discovers available actions with `monosecret cloud doctor --json`
     or `monosecret manifest`.
   - When the agent runs `monosecret run --action npm-publish --reason "..."`,
     Monosecret executes the pinned `action.command` directly, injects only the
     scoped secrets into the child process, scrubs Monosecret/provider control
     variables from the child environment, always redacts exact secret values
     from `stdout`/`stderr` as `[REDACTED]`, and blocks raw-secret access
     (`get`, `export`, `env`, `serve`, and programmatic SDK reads) as well as
     attempts to override a pinned `action.command`.

---

## 1. Declare actions and scopes in `monosecret.toml`

Commit secret declarations, least-privilege scopes, and discoverable actions to
your repository (never secret values):

<!-- monosecret-test: validate -->

```toml title="monosecret.toml"
[project]
name = "my-package"
revision = "1.0"
require_reason = "agents"
agent_access = "run_only"

[providers]
onepassword-cloud = "onepassword+token://CloudAgents"

[profiles.ci]
NPM_TOKEN = {
  description = "Granular npm automation token for publishing @myorg packages",
  providers = ["onepassword-cloud"],
  ref = { item = "npm-publish", field = "NPM_TOKEN" },
}
DEPLOY_TOKEN = {
  description = "Staging deployment token",
  providers = ["onepassword-cloud"],
  ref = { item = "staging-deploy", field = "DEPLOY_TOKEN" },
}

[scopes.npm-publish]
description = "Credentials required to publish packages to npm"
secrets = ["NPM_TOKEN"]

[actions.npm-publish]
description = "Publish packages to the npm registry"
profile = "ci"
scope = "npm-publish"
command = ["npm", "publish", "--access", "public"]
```

If you use `.npmrc` for npm authentication, reference the environment variable
instead of hardcoding a token:

```ini title=".npmrc"
//registry.npmjs.org/:_authToken=${NPM_TOKEN}
```

---

## 2. Bootstrap each cloud environment

Create one 1Password Service Account per platform and add its token as
`OP_SERVICE_ACCOUNT_TOKEN` in that platform's environment secrets.

### Claude Code Cloud

In your Claude Code cloud environment setup script:

```bash
curl -fsSL https://monosecret.dev/install.sh | sh -s -- \
  --cloud claude-cloud \
  --vault CloudAgents
```

### Antigravity / Google Cloud Environments

In your environment setup script or project skill:

```bash
curl -fsSL https://monosecret.dev/install.sh | sh -s -- \
  --cloud antigravity \
  --vault CloudAgents
```

### Cursor Cloud / Background Agents

In `.cursor/environment.json` (`install` command):

```bash
curl -fsSL https://monosecret.dev/install.sh | sh -s -- \
  --cloud cursor-cloud \
  --vault CloudAgents
```

### OpenAI Codex Cloud

In your Codex environment setup script:

```bash
curl -fsSL https://monosecret.dev/install.sh | sh -s -- \
  --cloud codex-cloud \
  --vault CloudAgents
```

:::tip[Verified `op` CLI installation]
`monosecret cloud install-op` downloads the official AgileBits `op` archive over
HTTPS (with redirect validation and a 64 MiB download cap) into
`~/.local/share/monosecret/bin/op`. If you override the mirror with
`MONOSECRET_OP_DOWNLOAD_BASE_URL`, pass `--sha256 <hex>` (or set
`MONOSECRET_OP_SHA256`, or pass `--allow-unverified` explicitly) — unverified
custom mirror downloads are rejected by default. You can also export
`MONOSECRET_AUTO_INSTALL_PROVIDERS=1` so Monosecret installs `op` on first use.
:::

---

## 3. Persist audit logs off ephemeral VMs

1Password's Activity Log already records **which cloud environment's service
account** accessed **which item** and **when**. To also persist Monosecret's
`--reason`, `declared_action`, executed `command`, `profile`, `scope`, and any
blocked agent attempts after the VM shuts down, configure a remote audit
endpoint.

Set these environment variables in your cloud platform (or pass `--audit-url`
to `install.sh` / `monosecret cloud init`):

```bash
MONOSECRET_AUDIT_URL="https://audit.example.com/v1/events"
MONOSECRET_AUDIT_TOKEN="<bearer-token>"
MONOSECRET_AUDIT_HMAC_SECRET="<optional-hmac-signing-key>"
MONOSECRET_AUDIT_FAIL_CLOSED="true" # optional: block execution if audit delivery fails
```

Remote endpoints must use `https://` (`http://` is accepted only for loopback
addresses `localhost`, `127.0.0.1`, and `[::1]`). Configuration is monotonic:
once `[audit.remote].url` is set in `~/.config/monosecret/config.toml`, ambient
`MONOSECRET_AUDIT_URL` cannot divert it, and `fail_closed = true` cannot be
weakened by environment variables.

Every audit event posted to `MONOSECRET_AUDIT_URL` is value-free JSON containing
the SHA-256 tamper-evidence chain, `actor.cloud_env`, `declared_action` (for
`--action` runs), and `environment` (`cloud_env`, `hostname`, credential-stripped
`repo`, `branch`), signed with `X-Monosecret-Signature-256: sha256=<lowercase-hex>`
and `Authorization: Bearer <token>`.

### Monosecret Cloud Audit Receiver (`leptoskit`)

A standalone Rust audit receiver built on [`leptoskit`](https://github.com/leptoskit/leptoskit)
(`v0.3.0`) primitives is included in
[`examples/audit-receiver/`](https://github.com/ifiokjr/monosecret/tree/main/examples/audit-receiver):

- **`leptoskit_axum`**: provides `/healthz` and `/readyz` readiness probes,
  graceful `SIGTERM` shutdown, and a 128 KiB request body limit.
- **`leptoskit_db`**: defines an append-only `monosecret_audit_events` table with
  checksum-verified migrations supporting both SQLite (default) and PostgreSQL
  (`--no-default-features --features postgres`).
- **`leptoskit_rpc`**: exposes `POST /api/list_audit_events` alongside
  `POST /v1/events` and `GET /v1/events`, all protected by Bearer token
  authentication.
- **Dogfooded config & deployment**: ships with its own `monosecret.toml` and
  `leptoskit.toml`, so you can run it locally via `monosecret run --action serve`
  or deploy it via `lk cloud launch` and `lk deploy` (or as a standalone Rust
  binary).

---

## 4. How the cloud agent runs a secret-gated action

When you ask a cloud agent _"Publish `@myorg/pkg` to npm for the first time"_,
the agent follows this flow (also bundled in `@monosecret/skill`):

```bash
# 1. Inspect readiness and declared actions (value-free)
monosecret cloud doctor --json

# 2. Verify required secrets resolve without revealing values
monosecret check --profile ci --scope npm-publish --json

# 3. Execute the pinned action with an explicit audit reason
monosecret run \
  --action npm-publish \
  --reason "First-time publish of @myorg/pkg v0.1.0"
```

When `[actions.<name>]` declares `command = [...]`, `monosecret run --action <name>`
runs that pinned argv vector directly without requiring trailing `-- <cmd>`. Under
`agent_access = "run_only"`, attempting to override a pinned `action.command` with
trailing `-- <other-cmd>` is blocked and recorded in the audit log.

### Guardrails enforced by Monosecret

| Guardrail           | Setting                    | Effect                                                                                                                                                                                                                                                                                            |
| ------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `require_reason`    | `"agents"` (default)       | Refuses secret access until `--reason` or `MONOSECRET_REASON` is supplied.                                                                                                                                                                                                                        |
| `agent_access`      | `"run_only"`               | Blocks `get`, `export`, `env`, `serve`, programmatic `resolve*`/`load_typed`/`validate` reads, and overrides of pinned `action.command` in agent/cloud sessions, recording every blocked attempt.                                                                                                 |
| Output redaction    | Always on in `run`         | Pipes child `stdout`/`stderr` through a streaming redactor that replaces exact resolved secret values (and `as_path` file contents) with `[REDACTED]`.                                                                                                                                            |
| Child env scrubbing | Always on in `run`         | Removes `OP_SERVICE_ACCOUNT_TOKEN`, `MONOSECRET_AUDIT_TOKEN`, `MONOSECRET_AUDIT_HMAC_SECRET`, `MONOSECRET_OP_DOWNLOAD_BASE_URL`, `MONOSECRET_AUTO_INSTALL_PROVIDERS`, and `MONOSECRET_MANAGED_BIN_DIR` from the spawned child unless explicitly declared as a secret in the active scope/profile. |
| `fail_closed`       | `true` on `[audit.remote]` | Refuses to launch `monosecret run` if the remote audit endpoint does not acknowledge the event.                                                                                                                                                                                                   |

Policies use a **strictest-wins** merge across `monosecret.toml`,
`~/.config/monosecret/config.toml` (`[cloud]` and `[audit.remote]`), and
environment variables (`MONOSECRET_AGENT_POLICY=run_only`,
`MONOSECRET_AUDIT_FAIL_CLOSED=true`), so a cloned repository or environment
override can never weaken host-level cloud restrictions.
