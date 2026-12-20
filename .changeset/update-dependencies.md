---
"rust:monosecret": fix
"rust:monosecret_rpc": fix
"@monosecret/client": fix
---

# Update dependencies

Refresh the Rust workspace, pnpm workspace, and docs dependencies to their latest releases.

Upgrade the workspace crates to their latest semver-incompatible releases and clear
every ignored RustSec advisory: `rsa` 0.10, `crypto-bigint` 0.7, and
`curve25519-dalek` 5.1 supersede the vulnerable versions, so `deny.toml` now has
no advisory ignores.
