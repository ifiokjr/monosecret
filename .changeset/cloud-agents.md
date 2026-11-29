---
"rust:monosecret": feat
"rust:monosecret_derive": fix
"@monosecret/skill": feat
---

# Add auditable cloud coding-agent workflows and actions

- **Cloud bootstrap & diagnostics (`monosecret cloud`)**:
  - Add `monosecret cloud init`, `monosecret cloud doctor [--json]`, and `monosecret cloud install-op` for Claude Code Cloud, Antigravity, Cursor Cloud, and OpenAI Codex Cloud.
  - Add `scripts/install.sh` (mirrored at `docs/public/install.sh`) to install `monosecret`, automatically provision the official 1Password CLI (`op`) into `~/.local/share/monosecret/bin/op` with HTTPS/redirect/size/SHA-256 checks, and configure cloud defaults.
- **Secret-blind execution & declarative `[actions]`**:
  - Add `[actions.<name>]` in `monosecret.toml` (with `description`, optional `profile`, `scope`, `groups`, and argv `command = [...]`) and `monosecret run --action <name>`.
  - Enforce monotonic `agent_access = "run_only"` across `get`, `export`, `env`, `serve`, programmatic SDK resolution, and pinned `action.command` overrides, while scrubbing Monosecret/provider control variables from spawned child processes.
- **Remote audit persistence & `leptoskit` receiver**:
  - Add `[audit.remote]` / `MONOSECRET_AUDIT_*` HTTPS webhook delivery with monotonic configuration, `X-Monosecret-Signature-256` HMAC-SHA256 signing, `environment` and `declared_action` metadata, and optional `fail_closed` enforcement.
  - Add the `leptoskit`-powered (`leptoskit_axum`, `leptoskit_db`, `leptoskit_rpc`) audit receiver in `examples/audit-receiver/`, update `@monosecret/skill`, and document cloud agent workflows.
