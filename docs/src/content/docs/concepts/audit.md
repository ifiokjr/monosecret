---
title: Audit Logging
description: A local, append-only record of every secret access for after-the-fact review
---

monosecret records every secret access to a local audit log so you can review,
after the fact, **what** secret was accessed, **when**, by **whom**, with what
**reason, if supplied**, which software integration called Monosecret (0.3+),
and what the **outcome** was. Auditing is **on by default**.

Secret values are never written to the log. Only metadata is recorded, and any
credentials embedded in a provider URI are redacted.

## Where the log lives

By default the log is written to the per-user state directory, one entry per line
in [JSON Lines](https://jsonlines.org/) format:

| Platform | Default path                          |
| -------- | ------------------------------------- |
| Linux    | `~/.local/state/monosecret/audit.log` |
| macOS    | `~/.local/state/monosecret/audit.log` |

(monosecret follows the XDG state-directory convention on macOS too, matching
where it keeps its config, so the path is the same as on Linux. Set `[audit]
path` to override it.)

The file is created with owner-only permissions (`0600` on Unix), inside an
owner-only directory (`0700`). The first time
monosecret writes to it, it prints a one-time note telling you where the log is
and how to turn it off.

## What a record looks like

```json
{
  "v": 1,
  "id": "386987e6-291f-4e8f-a08b-73db9d80897b",
  "ts": "2026-06-04T17:04:00.893Z",
  "session_id": "d59e0f0f-ed2f-456f-a2b6-be25a24b7ec7",
  "seq": 0,
  "action": "get",
  "project": "my-app",
  "profile": "production",
  "key": "DATABASE_URL",
  "provider": "keyring://",
  "outcome": "found",
  "reason": "deploy web frontend",
  "caller": {
    "name": "git",
    "version": "2.51.0",
    "operation": "credential_get",
    "resource": "github.com"
  },
  "actor": { "user": "alice", "agent": "claude-code", "is_agent": true },
  "version": "0.3.5"
}
```

| Field                 | Meaning                                                                                                                                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `v`                   | Schema version of the record                                                                                                                                                                                                         |
| `id`                  | Unique id for this event                                                                                                                                                                                                             |
| `ts`                  | RFC 3339 UTC timestamp                                                                                                                                                                                                               |
| `session_id`          | Shared by every event from one `monosecret` invocation                                                                                                                                                                               |
| `seq`                 | Monotonic sequence within that invocation                                                                                                                                                                                            |
| `action`              | The operation: `get`, `set`, `check`, `run`, `import`, `export`, `cache_clear` / `cache_refresh` (0.3+), or `delete` (0.3+)                                                                                                          |
| `project` / `profile` | The project and profile in effect                                                                                                                                                                                                    |
| `scope`               | The named scope for a scoped `check`, `run`, or `export`; omitted otherwise (Monosecret 0.3+)                                                                                                                                        |
| `declared_action`     | The `[actions.<name>]` entry executed via `monosecret run --action`; omitted otherwise (Monosecret 0.5+)                                                                                                                             |
| `key`                 | The secret name for single-secret actions (`get`/`set`, and `delete` in 0.3+); never its value                                                                                                                                       |
| `keys`                | The set of secret names for bulk actions (`check`/`run`/`import`/`export`)                                                                                                                                                           |
| `command`             | For `run`, the executed program (argv[0] only — never its arguments, which may contain secrets)                                                                                                                                      |
| `provider`            | The provider URI that served the access, with credentials redacted                                                                                                                                                                   |
| `outcome`             | `found`, `missing`, `default`, `written`, `deleted` (0.3+ cache clear), `started` (a `run` launched its command), or `error`                                                                                                         |
|                       | A cached route writing its local entry is recorded as `cache_refresh`/`written`, never as `set`: no authoritative store was written. Dropping an entry — `cache clear`, or an entry a write superseded — is `cache_clear`/`deleted`. |
| `error_kind`          | A non-sensitive tag when `outcome` is `error`                                                                                                                                                                                        |
| `interaction`         | Opaque provider interaction kind, ID, and optional expiry for an actionable failure (Monosecret 0.4.0+); correlation only, never authorization material                                                                              |
| `reason`              | The reason supplied via `--reason` / `MONOSECRET_REASON` / the SDK, if any                                                                                                                                                           |
| `caller`              | Caller-asserted software integration context: `name`, and optional `version`, `operation`, and non-secret `resource` (Monosecret 0.3+)                                                                                               |
| `purpose`             | Structured resolver-client attribution (`consumer`, `operation`, and optional `host`/`path`); present only for resolver resolution in Monosecret 0.4.0+. It is audit context, never identity or authorization input.                 |
| `actor`               | The OS user, the detected coding agent (if any), optional `cloud_env`, and whether this is an agent session                                                                                                                          |
| `environment`         | Non-secret cloud context (`cloud_env`, `hostname`, credential-stripped `repo`, `branch`) attached in cloud agent sessions (Monosecret 0.5+)                                                                                          |

This pairs naturally with the [`require_reason`](/reference/configuration/#requiring-a-reason-for-secret-access)
policy: when that policy applies, Monosecret requires the caller to state _why_
before proceeding and records the supplied reason alongside the access.

Caller context answers _what software_ requested access; `reason` answers _why
the user_ requested it. Caller context is informational, is not an authenticated
identity, and never satisfies `require_reason`. Integrations must not place a
credential or secret value in any caller field.

## Reading the log

The log is plain JSON Lines, so any tool works (`cat`, `tail -f`, `jq`). The
[`monosecret audit`](/reference/cli/#audit) command reads it for you with filters
and a readable summary:

```bash
# Last 20 entries, formatted
$ monosecret audit -n 20

# Only `run` events for one project
$ monosecret audit --project my-app --action run

# Raw JSON Lines, piped to jq
$ monosecret audit --json | jq 'select(.outcome == "missing")'

# Check the log's tamper-evidence chain
$ monosecret audit --verify
```

## Tamper evidence

From schema version 2, every entry carries two extra fields: `sha`, the SHA-256
digest of the entry's own content, and `prev`, the digest of the entry before
it. Each entry therefore commits to its predecessor, and
`monosecret audit --verify` walks the whole log recomputing every digest.
Editing an entry after it was written, reordering entries, or removing one from
the middle leaves a break that `--verify` reports by line number.

Threads sharing one logger append a single chain. When the size cap restarts
the log, the first retained event starts a fresh chain. Failed writes do not
advance its digest, and hashing uses sorted JSON keys across Rust builds.

The chain is honest about what it cannot prove:

- Deleting the log's tail — or the whole file — is indistinguishable from the
  legitimate restart the [size cap](#size-cap) performs, so a missing
  predecessor is reported as a chain _start_, never a break.
- The chain carries no secret key. An attacker with write access to the log can
  recompute every digest from their edit onward. What the chain catches is
  partial or sloppy edits of history, and it turns any silent edit into a
  deliberate rewrite of the entire tail.
- The log assumes a single writer. Concurrent monosecret processes writing the
  same file can fork the chain; give each concurrent context its own
  `[audit] path`.

Entries written before the chain existed are tolerated as an unhashed prefix
and counted separately.

## Size cap

The log is a single file capped at **1 MiB** by default. When it reaches the cap
it is truncated and started fresh, so disk usage stays bounded without any log
rotation to manage. This makes the log a size-bounded recent record rather than a
complete, permanent history — it is not intended to satisfy long-term compliance
retention on its own. Forward it to a central system if you need that.

## Reliability

Auditing never blocks secret access. If the log cannot be written (for example, a
read-only filesystem), monosecret prints a `warning:` to stderr and continues —
your `get`, `set`, and `run` still work.

## Configuration

Auditing is a per-machine concern, so it is configured in your **user-global
config** (`~/.config/monosecret/config.toml`) under the top-level `[audit]` table —
not in the project's `monosecret.toml`. This means a repository you clone cannot
turn off or redirect your audit log. See the
[configuration reference](/reference/configuration/#audit-logging) for all options.
To turn it off:

```toml title="~/.config/monosecret/config.toml"
[audit]
enabled = false
```

## Remote audit persistence (cloud environments)

In ephemeral cloud coding environments (Claude Code Cloud, Antigravity, Cursor
Cloud, OpenAI Codex Cloud), the local `~/.local/state/monosecret/audit.log`
disappears when the sandbox stops. Configure a remote HTTPS webhook sink under
`[audit.remote]` or via environment variables to persist every value-free,
hash-chained audit event off-VM:

<!-- monosecret-test: global -->

```toml title="~/.config/monosecret/config.toml"
[audit]
enabled = true

[audit.remote]
url = "https://audit.example.com/v1/events"
token_env = "MONOSECRET_AUDIT_TOKEN"
hmac_secret_env = "MONOSECRET_AUDIT_HMAC_SECRET"
timeout_ms = 3000
fail_closed = false
```

Or configure purely through environment variables without editing config files:

- `MONOSECRET_AUDIT_URL`: target `https://` endpoint receiving `POST` requests with `Content-Type: application/json` (`http://` is permitted only for loopback `localhost` / `127.0.0.1` / `[::1]`)
- `MONOSECRET_AUDIT_TOKEN`: optional Bearer token sent in `Authorization: Bearer <token>`
- `MONOSECRET_AUDIT_HMAC_SECRET`: optional HMAC-SHA256 signing key emitted in `X-Monosecret-Signature-256: sha256=<lowercase-hex>`
- `MONOSECRET_AUDIT_FAIL_CLOSED`: set to `true` to refuse secret injection if the remote endpoint does not acknowledge the event

Remote audit configuration is **monotonic**: once `[audit.remote].url` is
configured in `~/.config/monosecret/config.toml`, ambient `MONOSECRET_AUDIT_URL`
cannot divert it, and `fail_closed = true` cannot be weakened by environment
variables.

When running in a detected or configured cloud environment (`MONOSECRET_CLOUD_ENV`
or `[cloud].environment`), every audit event also records `actor.cloud_env`,
`declared_action` (when run with `--action`), and an `environment` block
(`cloud_env`, `hostname`, credential-stripped `repo`, `branch`). See
[Cloud Agent Environments](/guides/cloud-agents/) for full setup recipes and the
`leptoskit`-based audit receiver in
[`examples/audit-receiver/`](https://github.com/ifiokjr/monosecret/tree/main/examples/audit-receiver).

