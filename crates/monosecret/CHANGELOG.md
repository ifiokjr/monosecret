# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.6](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.6) (2026-12-20)

### Features

#### Sync upstream SecretSpec fixes and SDK features

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #137](https://github.com/ifiokjr/monosecret/pull/137)

- Sanitize dotenv diagnostics, conceal 1Password values, and harden secret-file access on Windows.
- Preserve provider deletion diagnostics and keep signal handling alive through shutdown.
- Add read-only inline resolution, declaration introspection, and nested Vault field extraction.

### Fixes

#### Keep 1Password secret values out of command arguments

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #135](https://github.com/ifiokjr/monosecret/pull/135)

Monosecret now updates both referenced items and convention-based notes by
passing the full edited item to `op` over stdin. Write errors omit CLI output
that could expose secrets. Edit Login and passkey items in 1Password to avoid
losing passkeys.

#### Update dependencies

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #138](https://github.com/ifiokjr/monosecret/pull/138)

Refresh the Rust workspace, pnpm workspace, and docs dependencies to their latest releases.

Upgrade the workspace crates to their latest semver-incompatible releases and clear
every ignored RustSec advisory: `rsa` 0.10, `crypto-bigint` 0.7, and
`curve25519-dalek` 5.1 supersede the vulnerable versions, so `deny.toml` now has
no advisory ignores.

## [0.5.5](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.5) (2026-12-15)

### Fixes

#### Update the OpenPGP dependency

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #132](https://github.com/ifiokjr/monosecret/pull/132)

Upgrade `pgp` from 0.20.0 to 0.22.1 to include the fix for
[CVE-2026-152081](https://github.com/advisories/GHSA-4vxg-2w9c-g4c9).

Require `serde_json` 1.0.157 to address RUSTSEC-2026-0649, RUSTSEC-2026-0650
and RUSTSEC-2026-0659. Refresh the locked Serde crates to 1.0.230 to avoid
the yanked 1.0.229 release.

## [0.5.4](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.4) (2026-11-30)

### Changed

- **No package-specific changes were recorded; `monosecret` was updated to 0.5.4 as part of group `monosecret`.**

## [0.5.3](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.3) (2026-11-30)

### Features

#### Add ephemeral secrets and 1Password live OTP resolution

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #117](https://github.com/ifiokjr/monosecret/pull/117)

- **1Password OTP resolution (`type = "otp"`)**:
  - Resolve live one-time password codes instead of stored `otpauth://` seeds via `op read --no-newline "op://...?attribute=otp"`, `op item get --otp`, and the `totp` field of batched `op item get --format json` responses.
  - Detect non-`OTP` field types and missing OTP fields with clear errors, and never silently fall back to the `otpauth://` seed or `op inject` on batched or single reads.
  - Reject `monosecret set` and `monosecret delete` on `type = "otp"` declarations so OTP seeds stay managed directly in the provider.
- **Ephemeral on-demand secrets (`ephemeral = true`)**:
  - Exclude `ephemeral = true` declarations from default profile resolution (`run`, `export`, `env`, `check`, `validate`, `resolve`, `import`, and typed codegen), resolving them only when explicitly named via `get`, `--include`, a `[scopes]` list, `resolve_named`, or `serve`.
  - Add `--include` and `--group` filtering to `monosecret export` (`Secrets::export_filtered`), matching `run` and `env`.
  - Structurally refuse caching for `ephemeral = true` and `type = "otp"` secrets at the `cache.rs` boundary (`Cacheability`, `CacheEncodeError::EphemeralSecret`, `CacheEntryStatus::RefusedEphemeral`), on `ProviderValue`, during route planning (`plan.rs`), and in cache read/write helpers (`secrets.rs`).

## [0.5.2](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.2) (2026-11-30)

### Fixes

#### Harden release binaries against RUSTSEC-2026-0620

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #124](https://github.com/ifiokjr/monosecret/pull/124) · _Related issues:_ [#123](https://github.com/ifiokjr/monosecret/issues/123)

Release jobs now force `RUSTUP_TOOLCHAIN=stable`, assert that the active and cross-sysroot `rustc` are stable, and refuse to upload unless every `curve25519-dalek` build-script output carries a backend cfg with no `cargo:rustc-cfg=nightly` and no AVX-512 cfg. The CLI archives and C ABI payloads are staged first and only the verified roster is uploaded.

This is a **binary distribution mitigation**, not a dependency repair. The published release archives and npm platform packages for x86-64 no longer take the affected backend, but source consumers of the crates still resolve `curve25519-dalek` 4.1.3 through `age` 0.12 and `pgp` 0.20: no fixed 4.x release exists (4.2.0 remains in the affected range), and the fixed 5.1.0 needs `ed25519-dalek` 3 / `x25519-dalek` 3 with upstream `age` and `pgp` releases that require `^5`. Source-consumer exposure is tracked in https://github.com/ifiokjr/monosecret/issues/123.

## [0.5.1](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.1) (2026-11-29)

### Features

#### Add auditable cloud coding-agent workflows and actions

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #119](https://github.com/ifiokjr/monosecret/pull/119)

- **Cloud bootstrap & diagnostics (`monosecret cloud`)**:
  - Add `monosecret cloud init`, `monosecret cloud doctor [--json]`, and `monosecret cloud install-op` for Claude Code Cloud, Antigravity, Cursor Cloud, and OpenAI Codex Cloud.
  - Add `scripts/install.sh` (mirrored at `docs/public/install.sh`) to install `monosecret`, automatically provision the official 1Password CLI (`op`) into `~/.local/share/monosecret/bin/op` with HTTPS/redirect/size/SHA-256 checks, and configure cloud defaults.
- **Secret-blind execution & declarative `[actions]`**:
  - Add `[actions.<name>]` in `monosecret.toml` (with `description`, optional `profile`, `scope`, `groups`, and argv `command = [...]`) and `monosecret run --action <name>`.
  - Enforce monotonic `agent_access = "run_only"` across `get`, `export`, `env`, `serve`, programmatic SDK resolution, and pinned `action.command` overrides, while scrubbing Monosecret/provider control variables from spawned child processes.
- **Remote audit persistence & `leptoskit` receiver**:
  - Add `[audit.remote]` / `MONOSECRET_AUDIT_*` HTTPS webhook delivery with monotonic configuration, `X-Monosecret-Signature-256` HMAC-SHA256 signing, `environment` and `declared_action` metadata, and optional `fail_closed` enforcement.
  - Add the `leptoskit`-powered (`leptoskit_axum`, `leptoskit_db`, `leptoskit_rpc`) audit receiver in `examples/audit-receiver/`, update `@monosecret/skill`, and document cloud agent workflows.

#### Sync SecretSpec features, new providers, and AI logins

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #116](https://github.com/ifiokjr/monosecret/pull/116)

- **New & upgraded providers (43 total)**:
  - Add the `sqlite` provider (`sqlite:PATH[?history=true]`) with opt-in append-only SHA-256 hash-chained history and `monosecret verify-history` / `Provider::verify_history()`.
  - Add the hardened, native-async, read-only `bt-pws` (BeyondTrust Password Safe) provider supporting API key + run-as + PAT/MFA and OAuth client credentials, with enforced HTTPS on remote endpoints, disabled redirects, URI credential rejection, and explicit sign-out error reporting.
  - Upgrade the `infisical` provider with Infisical CLI (`>= 0.44.0`) login fallback, `?personal=true` personal overrides, and deferred withheld-value refusal on batch reads.
  - Add Bitwarden (`bw`) `session` provider credential support and SOPS (`sops`) secret deletion support.
- **Core runtime & CLI upgrades**:
  - Add native `AsyncProvider` / `ProviderBase` / `SyncProviderAdapter` / `AsyncProviderAdapter` provider APIs.
  - Add automatic child stdout/stderr output redaction in `monosecret run`, terminal-aware ANSI control preservation (`TerminalRedactionStream`), and `RedactionStream::end_region()`.
  - Add memory-backed `as_path` file delivery (`FileLease`, `FileStorageMode::FileLease`, `Secrets::set_as_path_materializer`) and `file_lease_id` / `release_files` / `read_file` support across FFI and all language SDKs.
  - Add `monosecret config show` (computed configuration with provenance), `monosecret run --config-env <inherit|clear>`, and `monosecret add --optional | --required`.
  - Fix `monosecret check` temp-file cleanup, `monosecret check --json` / `--explain` streaming, and double-wrapped undeclared secret diagnostics.
- **AI coding agent integrations & documentation**:
  - Update `monosecret claude`, add `monosecret codex` (OpenAI Codex CLI native command-backed bearer auth), and add `monosecret pi` (Pi coding agent `!command` auth covering 30+ AI providers).
  - Add comprehensive documentation for AI coding agents (including Google Antigravity CLI, Gemini CLI, and other agents) and a dedicated **Monosecret vs. SecretSpec** comparison guide.

## [0.5.0](https://github.com/ifiokjr/monosecret/releases/tag/v0.5.0) (2026-11-03)

### Features

#### Chain the audit log so edits to history are detectable

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #108](https://github.com/ifiokjr/monosecret/pull/108)

Every audit entry now records the SHA-256 digest of its own content and
the digest of the entry before it, and `monosecret audit --verify` walks
the log recomputing every digest: editing an entry, reordering entries,
or removing one from the middle leaves a break reported by line number.
A new process continues the chain of the log it opens, entries written
before the chain existed are tolerated as an unhashed prefix, and the
restart the size cap performs counts as a new chain start rather than a
break — deleting the tail or the whole file remains indistinguishable
from those, which the docs state plainly, as does the fact that an
unkeyed chain catches partial edits rather than a full rewrite by an
attacker with write access to the log.

Threads sharing a logger append one chain, size-cap restarts create a new genesis, and failed writes leave the chain at the last successful event. Digests use canonical JSON key ordering so builds with different JSON feature sets can verify each other's logs.

#### Sync upstream 0.21.1 and post-release work

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #100](https://github.com/ifiokjr/monosecret/pull/100)

Ports the upstream range accumulated since the 0.4.0 sync, keeping every
fork-specific fix and provider. The headline additions:

- **Credential generators and X.509 identities.** New generation types —
  passphrases and BIP-39 mnemonics, WireGuard and JWK private keys, age
  identities, and self-signed `x509_identity` PKCS#12 archives — plus typed
  conversion targets (`pkcs12`, `pkcs8_private_key`, `x509_certificate`,
  `x509_certificate_chain`, `x509_issuer_chain`) with `from`/`format`/
  `credentials` declarations decoded through the new `typed` module.
- **Transient failure retries.** Provider reads share a bounded exponential
  retry policy across HTTP, SDK, CLI, and external transports; unknown errors
  stay permanent and writes opt in only with a replay-safety guarantee.
  Per-provider hand-rolled retry (Doppler's rate-limit handling) folds into
  the shared policy.
- **Wire compatibility hardening.** The RPC crate accepts additive version 1
  response/result members, bounds JSON integers to the 2^53-1 safe range in
  both directions, and the C resolver mirrors both rules for portable peers.
- **Profile-aware import.** `monosecret import --profile` selects the profile
  both sides of an import resolve against.
- **Unknown-field warnings.** Secret declarations ignore unknown fields with
  a warning instead of silently dropping them.
- **Public provider listing.** `monosecret::providers()` exposes built-in
  provider metadata, including feature-gated entries with their enabling
  feature.

Also ports `monosecret init`'s schema directive on generated manifests,
safer `block_on` for current-thread runtimes, `ResolvedSecret` Debug redaction
(already independently hardened in the fork, whose stronger path redaction is
kept), the fake-provider-CLI test harness that avoids ETXTBSY on Linux, and
removal of the dead root test crate.

Beyond the 50ff51e8 cutoff, the sync also lands the follow-up upstream
fixes: `monosecret check` no longer persists decrypted `as_path` temp
files it never prints (they now drop with the command — verified by
regression tests pinning `get`/`export` persistence), keepass moves to
0.13.21 to fix KDBX DeletionTime serialization, and Proton Pass refs
gain read-only `field` selection (values never travel through pass-cli
arguments, which would expose them in the process list).

Dependency advisories found by `cargo audit` are addressed where a fixed
release exists: rustls 0.23.46 (secret-exposing Debug impls, KEX
downgrade), rustls-webpki 0.103.16 (distrusted-intermediate acceptance),
and webpki-root-certs 1.0.11 (emSign distrust). The legacy rustls 0.21
chain pinned under the AWS SDK stack and the unfixed `rsa` Marvin
advisory remain and are tracked as accepted risk.

- **Add a small Rust client for native and Wasm hosts.** The `client` feature with `default-features = false` provides zeroizing access to host-resolved UTF-8 values, or named environment entries injected by `monosecret run` on native targets. Its normal dependency graph is only `secrecy` and `zeroize`; native resolution, process launching, crypto generators, and providers belong to the `runtime` feature. Default CLI/provider builds still include that runtime. Consumers that previously disabled defaults for native resolution must now enable `runtime` explicitly.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #112](https://github.com/ifiokjr/monosecret/pull/112)

### Fixes

#### Refuse caches that would store secrets in plaintext

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #109](https://github.com/ifiokjr/monosecret/pull/109)

A cached provider alias whose cache provider does not store values
encrypted at rest is now refused at planning time: the cache envelope
is the secret's value in base64, so a plaintext store would hold a
plaintext copy of every secret it serves. Providers declare encryption
in their registry metadata — keyring, age, sops, and every managed
secret store declare it; env, dotenv, file, and Kubernetes (whose etcd
keeps secrets base64-encoded unless the cluster turns on encryption)
deliberately do not — and an undeclared or external store is refused
rather than assumed safe. An alias that accepts the tradeoff says so
explicitly with `cache.allow_plaintext = true` (0.4.5+), and the error
names the encrypted providers that need no opt-in.

#### ejson timeout tests no longer fail on a loaded machine

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #76](https://github.com/ifiokjr/monosecret/pull/76)

The two tests that prove a hung or exited `ejson` CLI is stopped at its timeout
read the stub's descendant-PID file with `unwrap`, and a loaded runner could
kill the process group before the shell wrote it — so the suite failed with "No
such file or directory" on a machine that was busy with something else. They now
wait for the file with a bounded retry, which keeps the assertion (the stub must
record its descendant, and the descendant must be gone) while removing the race,
and the exit-path test's timeout is generous because what it checks is the cost
relative to the deadline rather than how fast the stub runs.

No runtime behavior changes: the provider's timeout handling is untouched.

#### Allow cold macOS SDK validation to finish

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #105](https://github.com/ifiokjr/monosecret/pull/105)

The macOS test job has a two-hour budget for environment setup, Rust and
Dart tests, and native language SDK builds and tests. This avoids cancelling
successful cold runs during Swift compilation. Linux keeps its existing
one-hour budget, and every test suite still runs.

#### Block core dumps and ptrace while the CLI holds secrets

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #107](https://github.com/ifiokjr/monosecret/pull/107)

The `monosecret`, `git-credential-monosecret`, and
`docker-credential-monosecret` binaries now disable core dumps on every
Unix and, on Linux, mark the process non-dumpable, so a same-user process
cannot read the resolver's memory or `/proc/<pid>/environ` during the
window secrets are loaded. Working on monosecret itself is still possible
by setting `MONOSECRET_ALLOW_DUMPABLE=1`. The library embedding path (FFI
and the language SDKs) deliberately does not change the dumpability of a
host application's process.

#### Free runner disk space before packaging

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #110](https://github.com/ifiokjr/monosecret/pull/110)

The packaging workflow now removes unused hosted-runner SDKs and Docker
images before installing its development environment. This avoids running
out of disk before the package validation steps can start.

#### `depends_on` cycles no longer overflow the stack

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #71](https://github.com/ifiokjr/monosecret/pull/71) · _Closed issues:_ [#70](https://github.com/ifiokjr/monosecret/issues/70)

Forcing a provider that declares `depends_on` (e.g. `monosecret run
--provider op`) applied the session-wide override to the bootstrap secret too,
so building the provider needed the provider: unbounded recursion ending in
`thread 'main' has overflowed its stack` with no error to report or retry
against. The same abort happened for genuine configuration cycles (a
`depends_on` secret routed back at its own provider directly or through
profile defaults).

Bootstrap secrets now resolve from their own declared routes — the
`--provider` flag, the builder override, and `MONOSECRET_PROVIDER` are ignored
while they resolve — so `--provider op` reads `OP_SERVICE_ACCOUNT_TOKEN` from
where it is configured and then queries 1Password. Re-entrant construction is
tracked per thread and fails with a `provider dependency cycle: store ->
TOKEN -> store` error naming the chain, and config loading rejects the direct
form up front (`monosecret check` reports it before anything runs). Six
regression tests cover the flag, the environment variable, both config-cycle
spellings, and static validation.

- **Keep release preparation within runner disk space.** Release preparation and tagging now free the hosted runner's unused SDK and image space before entering devenv. The full development environment otherwise exhausts the disk while building the musl toolchain, preventing the MonoChange bot from creating or refreshing its release PR.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #111](https://github.com/ifiokjr/monosecret/pull/111)

#### Harden secret handling and clear workspace clippy warnings

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #81](https://github.com/ifiokjr/monosecret/pull/81)

Env files and dotenv stores are written owner-only (0600) through staged,
fsynced, atomically renamed temporaries, and symlinked store paths are refused
rather than written through. HTTP redirect refusal moves into the shared
provider client builder, closing the gap for the Railway, Pulumi ESC, Vercel,
and Netlify providers that had none, and the redundant per-provider policies
are dropped. `Debug` renderings of resolved secrets no longer print `value` or
`path` for any payload type, and GitHub `::add-mask::` commands are
percent-encoded and split one per line so multi-line values cannot leak into
job logs. The keyring username lookup is cached per process. The conformance
runner is clippy-clean (indexing/slicing, pass-by-value, unnecessary wraps),
its package renamed to kebab-case `monosecret-rpc-conformance` to silence the
cargo manifest warning, and `cargo clippy` and `cargo check` now emit zero
warnings across the workspace.

#### Security hardening from the deep audit

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #101](https://github.com/ifiokjr/monosecret/pull/101)

Fixes every actionable finding from a second, line-by-line security audit
of the provider layer, secret lifecycle, CLI surface, C resolver, and
packaging:

- **bws**: `monosecret set` against `bws://` is now opt-in behind
  `MONOSECRET_BWS_ALLOW_ARGV_VALUES=1`. The bws CLI only accepts a secret
  value as a command-line argument, which exposes it in the process list;
  the same reasoning already made Proton Pass field refs read-only.
- **env/export integrity**: `monosecret env` now refuses non-UTF-8 secrets
  with the `as_path` guidance instead of silently emitting lossy
  replacement characters that differ from what `run` injects; non-ASCII
  secret names are rejected at emission (bash cannot source them);
  `env --output` refuses symlinked paths, tightens a pre-existing loose
  file to 0600, and `monosecret init` refuses a symlinked `monosecret.toml`.
- **dotenv/age**: parse errors now report position and kind only — the
  dependency's error Display prints the raw offending line, which in age's
  case is decrypted plaintext. dotenv and age stores refuse symlinked
  paths on read as well as write, and the age store writes atomically
  (staged 0600 + fsync + rename) instead of a world-readable in-place
  truncate.
- **file provider**: entries are read with `O_NOFOLLOW`, closing the
  check-then-read window where a racing writer could swap an entry for a
  symlink.
- **vault/openbao**: `tls=false` is refused for non-loopback hosts — the
  request token would cross the network in cleartext.
- **manifests**: `generate.length`/`generate.bytes` are bounded
  (1..=4096) so a fat-fingered length errors instead of aborting the
  process on an uncatchable allocation failure; case-folded duplicate
  secret names are rejected because the Windows environment collapses
  them nondeterministically; `init --from dotenv://` skips keys that are
  not valid secret names instead of writing a manifest that fails its own
  validation.
- **hygiene**: value-bearing wire structs (Bitwarden items, Cloudflare and
  Setec payloads) print `[REDACTED]` in Debug; the shell export buffer is
  zeroized; `ValidationErrors` Debug no longer carries default values;
  the docker credential helper writes diagnostics to stderr per the
  helper protocol; `monosecret run`'s env is unchanged.
- **C resolver**: returned buffers are defensively NUL-terminated (an
  unterminated allocation let error strings overread adjacent heap);
  `ss_set_error` keeps truncated messages instead of dropping them; the
  server-advertised methods array is capped so the pairwise duplicate
  check cannot be driven quadratically by a hostile endpoint; prompt
  answers reject embedded NUL like every other string field; the header
  now documents that frees must be serialized with in-flight calls on the
  same client.
- **PHP FFI installer**: a failed checksum-sidecar fetch now fails closed
  instead of installing the library unverified.
- **tempfile**: the `getrandom` feature is restored so temp-file names
  reseed from OS entropy in minimal/FFI builds.

#### Gate every pull request on the dependency advisory database

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #104](https://github.com/ifiokjr/monosecret/pull/104)

CI now runs `cargo deny` against the whole workspace lockfile: RustSec
advisories, the license allow list in `deny.toml`, duplicate-version and
wildcard policy, and permitted registry sources. The first run surfaced
seventeen live advisories nobody had seen.

The AWS Secrets Manager and Parameter Store providers no longer pull the
end-of-life hyper 0.14 + rustls 0.21 TLS client, which carried four
unpatched certificate-verification and session-secret advisories; they use
the same rustls 0.23 + aws-lc stack as every other HTTP provider. Lockfile
updates clear the remaining fixable advisories in `tokio`, `ctutils`, and a
yanked `yoke-derive` and `async-executor` releases. The PHP extension uses
ext-php-rs 0.16 with ZIP 9 and zstd 0.14, removing the vulnerable archive
build dependencies and their advisory exceptions. Only the `rsa` and
`crypto-bigint` timing advisories during local key generation remain
ignored in `deny.toml`, with an exposure assessment and the condition that
retires each ignore.

#### Prepare runner disk space for every Ubuntu job

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #108](https://github.com/ifiokjr/monosecret/pull/108)

Development-environment setup now frees unused Ubuntu runner SDKs and
Docker images by default. This gives documentation, lint, benchmark, and
feature-check jobs the same disk preparation as builds and coverage, so
installing the shared environment does not exhaust the runner's disk.
Other platforms are unaffected, and callers can still opt out explicitly.

### Documentation

#### Keep the README's provider count pinned to the registry

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #103](https://github.com/ifiokjr/monosecret/pull/103)

The README claimed eleven storage backends while the provider registry
ships forty-one, and the repository layout omitted the eight non-Rust
language SDKs, the conformance suite, and the schema directory. The
README now states the real count and describes the real layout, a new
registry test fails whenever the advertised count drifts from the
registered providers, and the one-off agent session reports committed to
the repository root (`context.md`, `PR-CHANGES.md`, `sync-report.txt`)
are gone along with their ignore-list entries. mdt's machine-local index
cache is no longer tracked, so `mdt check` and `dprint` stop rewriting
each other's output.

### Other

- **Avoid "Text file busy" in passbolt provider tests.** The passbolt test fixture wrote its fake CLI script through a file handle that stayed open in this process. A subprocess forked by another test thread could inherit that handle, and running the script then failed with `ETXTBSY`. The fixture now writes a scratch file and renames it into place, the same approach the bws provider tests already use. Only test code changes.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #94](https://github.com/ifiokjr/monosecret/pull/94)

#### Benchmark the hot paths and gate pull requests on them

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #105](https://github.com/ifiokjr/monosecret/pull/105)

A criterion suite now covers the paths every invocation pays for: parsing
and validating `monosecret.toml`, composing the manifest, building the
derive macro's intermediate representation, resolving a profile through
the `env` provider both directly and via `resolve_json`, encoding and
classifying cache envelopes, and rendering `monosecret env` output. The
`perf` CI job benchmarks the base commit and the change on one runner and
fails when a median is more than 25% slower with the difference outside
three standard errors, and it keeps the workspace dependency graph under
a budget so compile time and binary size cannot creep up one crate at a
time. The crate gains a hidden `__bench` feature that exposes thin,
tested wrappers over the crate-private cache codec for the benchmarks;
it is not a public API.

## [0.4.4](https://github.com/ifiokjr/monosecret/releases/tag/v0.4.4) (2026-10-12)

### Features

- **Rename the monosecret-ipc crate to monosecret_rpc.** The published crate is monosecret_rpc everywhere: underscore in code and in the Cargo.toml dependency key, matching how the crate is imported. crates.io treats dashes and underscores as one name, so monosecret-ipc and monosecret_ipc are the same occupied crate and a genuinely new name was required. The wire protocol, schema paths, and resolver tooling keep their IPC naming; nothing protocol-level changes. monosecret-ipc 0.4.0 through 0.4.3 remain on crates.io un-yanked so published monosecret releases keep resolving.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #89](https://github.com/ifiokjr/monosecret/pull/89)

#### Batch DigitalOcean reads and address keys with `path`

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #87](https://github.com/ifiokjr/monosecret/pull/87) · _Related issues:_ [#84](https://github.com/ifiokjr/monosecret/issues/84)

The `digitalocean` provider now overrides `Provider::get_many`: every key a
resolution needs from one secret object is validated first and then served
from a single `GET /v2/security/secrets/{name}?region=…`, however many
declarations point into it. A profile of eight secrets previously cost eight
requests; it now costs one, and `exists_many` reuses the same read.

Provider references with `path` and `key`, and `ref` tables with `section`
and `field`, are now supported. DigitalOcean stores flat string maps, so the
coordinates become a key prefix inside the object selected by the URI, joined
with a double underscore:

```toml
[providers]
do = { uri = "digitalocean://monochange-dev?region=lon1", depends_on = [
  { secret = "DIGITALOCEAN_ACCESS_TOKEN" },
] }

[profiles.production]
JWT_SECRET = { providers = [
  { provider = "do", path = [
    "auth",
  ] },
] } # key auth__JWT_SECRET
GITHUB_TOKEN = { providers = [
  { provider = "do", path = [
    "github",
  ], key = "token" },
] } # key github__token
```

Convention addresses and `ref = { item = "KEY" }` keep reading `KEY`
unchanged. `configured_entry_coordinates` reports the flat key, so two
spellings of one key are recognised as the same entry, and a `version`
coordinate is rejected because secrets are read at their latest version. The
provider guide adds a "use one DigitalOcean secret per project" walkthrough
and a cache example for the inline `cache` form.

#### Add Railway and Pulumi ESC providers

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #90](https://github.com/ifiokjr/monosecret/pull/90)

Two new default-enabled providers: `railway://PROJECT_ID?environment=…`
manages environment variables on one Railway environment and service (or its
shared variables) through the GraphQL API, with name-to-ID resolution,
unrendered reads, sealed-variable reporting, and project-token
authentication; `pulumi://ORG[/PROJECT]/ENVIRONMENT` manages one Pulumi ESC
environment's `values` through the Pulumi Cloud REST API, wrapping writes as
`fn::secret`, reading back through the decrypt endpoint, and retrying
ETag-conflicted read-modify-write cycles. Both support read, write, delete,
discovery, the `token` provider credential with environment fallbacks, and
full documentation.

### Fixes

#### Authenticate DigitalOcean from `depends_on` tokens

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #87](https://github.com/ifiokjr/monosecret/pull/87) · _Related issues:_ [#84](https://github.com/ifiokjr/monosecret/issues/84)

A `digitalocean` alias declaring
`depends_on = [{ secret = "DIGITALOCEAN_ACCESS_TOKEN" }]` resolved the token
and then dropped it, because the provider did not implement
`configure_dependency_secrets`. It only worked when the same token also
happened to be in the process environment. The provider now accepts a
dependency named `DIGITALOCEAN_ACCESS_TOKEN` or `DIGITALOCEAN_TOKEN`. The
token precedence is the `token` credential, then the `depends_on` token, then
the environment variables.

Hardening in the same provider:

- Secret names made only of dots (`.`, `..`) are rejected when the URI is
  parsed. They would be normalized out of the request path and send the token
  to a different API endpoint.
- A malformed success response reports only the parse error's category and
  position. serde's message can quote the body, which carries plaintext
  values.
- A rejected write replaces every value the request carried with
  `[REDACTED]` in the quoted API error, before the detail is truncated.
- The request and response types that hold values no longer derive `Debug`.

## [0.4.3](https://github.com/ifiokjr/monosecret/releases/tag/v0.4.3) (2026-10-10)

### Features

- **Add DigitalOcean Secrets Manager and Convex providers.** Two new default-enabled providers: digitalocean://SECRET_NAME?region=REGION manages the key-value pairs inside one DigitalOcean Secrets Manager secret with merge writes and version-conflict retries, and convex://DEPLOYMENT manages per-deployment environment variables through the Convex deployment API with batch upserts and null-value deletes. Both support read, write, delete, discovery, the token provider credential with environment fallbacks, and full documentation.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #84](https://github.com/ifiokjr/monosecret/pull/84)

## [0.4.2](https://github.com/ifiokjr/monosecret/releases/tag/v0.4.2) (2026-10-09)

### Changed

- **No package-specific changes were recorded; `monosecret` was updated to 0.4.2 as part of group `monosecret`.**

## [0.4.1](https://github.com/ifiokjr/monosecret/releases/tag/v0.4.1) (2026-10-07)

### Fixes

- **Monostyle style pass.** Blank-line breathing room around control flow and returns, group splits, and collapsed blank runs, applied by `monostyle fix` and kept where each language's formatter puts them. No behavior change.
  _Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #74](https://github.com/ifiokjr/monosecret/pull/74)

## [0.4.0](https://github.com/ifiokjr/monosecret/releases/tag/v0.4.0) (2026-09-26)

### Fixes

#### ejson timeout tests no longer fail on a loaded machine

The two tests that prove a hung or exited `ejson` CLI is stopped at its timeout
read the stub's descendant-PID file with `unwrap`, and a loaded runner could
kill the process group before the shell wrote it — so the suite failed with "No
such file or directory" on a machine that was busy with something else. They now
wait for the file with a bounded retry, which keeps the assertion (the stub must
record its descendant, and the descendant must be gone) while removing the race,
and the exit-path test's timeout is generous because what it checks is the cost
relative to the deadline rather than how fast the stub runs.

No runtime behavior changes: the provider's timeout handling is untouched.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #76](https://github.com/ifiokjr/monosecret/pull/76)

#### `depends_on` cycles no longer overflow the stack

Forcing a provider that declares `depends_on` (e.g. `monosecret run
--provider op`) applied the session-wide override to the bootstrap secret too,
so building the provider needed the provider: unbounded recursion ending in
`thread 'main' has overflowed its stack` with no error to report or retry
against. The same abort happened for genuine configuration cycles (a
`depends_on` secret routed back at its own provider directly or through
profile defaults).

Bootstrap secrets now resolve from their own declared routes — the
`--provider` flag, the builder override, and `MONOSECRET_PROVIDER` are ignored
while they resolve — so `--provider op` reads `OP_SERVICE_ACCOUNT_TOKEN` from
where it is configured and then queries 1Password. Re-entrant construction is
tracked per thread and fails with a `provider dependency cycle: store ->
TOKEN -> store` error naming the chain, and config loading rejects the direct
form up front (`monosecret check` reports it before anything runs). Six
regression tests cover the flag, the environment variable, both config-cycle
spellings, and static validation.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #71](https://github.com/ifiokjr/monosecret/pull/71) · _Closed issues:_ [#70](https://github.com/ifiokjr/monosecret/issues/70) · _Related issues:_ [#71](https://github.com/ifiokjr/monosecret/issues/71)

## [0.3.5](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.5) (2026-09-12)

### Fixes

#### Resolution no longer dies on SIGPIPE when a provider CLI exits without draining stdin

The CLI restores SIGPIPE's default disposition (`monosecret check | head`), but
every provider that pipes data into a child CLI — `op item get` batch reads,
`op inject`, `pass insert`, `lpass add`, `pass-cli` — spawned the child and then
wrote to its stdin. If the child rejected the input and exited without draining
stdin (exactly how `op item get` refuses a batch with an ambiguous title), the
write could land after the child's exit and terminate monosecret with SIGPIPE
mid-resolution: no error message, no inject fallback, exit by signal. The window
is normally won by the writer, so regular CI passed; the slower
coverage-instrumented build on Linux reliably lost it.

Child stdin writes now run with SIGPIPE blocked on the writing thread (the
process disposition stays untouched, so sibling batch threads and shell pipes
keep their semantics) and a broken pipe is treated as the child's verdict: the
child's exit status and stderr flow through the existing error classification,
so an ambiguous-title batch still defers to the inject fallback. A regression
test drives a child that closes its read end without draining an oversized
batch, which pins the fix deterministically.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #64](https://github.com/ifiokjr/monosecret/pull/64)

## [0.3.4](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.4) (2026-09-10)

### Fixes

#### Cut 1Password service-account reads from one-per-secret to one-per-item

Every secret reference `op inject` resolves is an individually billed read
against the 1Password service-account rate limits. Manifests that pin a whole
profile to one shared item (`op+token://Vault/Item`, with `path`-routed
secrets) paid one request per secret on every resolve, `run`, and devenv
startup — the global dotfiles manifest (17 secrets) spent ~18 reads per run,
nifty's development profile ~20 — which drains the account-wide daily pool.

Field references are now served from batched `op item get` reads: one billed
read per _item_, however many secrets read fields of it, with section and
field matched client-side. The full-resolution budget for a shared-item
manifest is two requests per run (auth preflight + one item read), and `op
inject` plus the per-secret read recovery remain as the correctness fallback
for references the item reads cannot serve (ambiguous titles, unusable
output, fields present but unservable).

`Too many requests` is also classified as a global failure alongside auth
errors. While throttled, every retried or fanned-out attempt is itself a
billed request that extends the lockout, so a rate-limited batch now surfaces
the error after its single failed request instead of cascading.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #56](https://github.com/ifiokjr/monosecret/pull/56)

## [0.3.3](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.3) (2026-09-08)

### Fixes

#### Fix keyring lookups and 1Password `depends_on` tokens broken in 0.3.2

Two regressions broke every keyring-backed secret for specs whose providers
declare `depends_on` (e.g. an `op+token` provider bootstrapped from a
keyring-stored service account token):

- **whoami compiled without its `std` feature**: the workspace dependency
  `whoami = { default-features = false }` selected whoami's stub platform
  backend, which reports `"anonymous"` as the current username on every
  native platform. The keyring provider addresses convention entries by
  `(service = monosecret/{project}/{profile}/{key}, account = username)`, so
  every lookup silently missed and every `set` would have written to a
  non-existent account. Default features are restored (the `std` feature is
  what compiles the real macOS/Windows/Linux backend), and a regression test
  asserts the resolved username is not the stub value.

- **`PreflightGuard` dropped `depends_on` bootstrap secrets**: the guard
  wrapping providers with auth preflights forwarded `set_reason`,
  `set_profile`, and `with_base_dir`, but not
  `Provider::configure_dependency_secrets` — so the trait's no-op default
  swallowed every resolved dependency. A provider declared with
  `depends_on = [{ secret = "OP_SERVICE_ACCOUNT_TOKEN" }]` resolved the token
  correctly and then discarded it, running every `op` child tokenless (which
  fails with `"<vault>" isn't a vault in this account` or `account is not
  signed in`). The guard now forwards the call, and the `onepassword` provider
  (`op+token://`) implements it: a delivered `OP_SERVICE_ACCOUNT_TOKEN` is
  exported to every `op` child process, ranked after an explicitly supplied
  provider credential and ahead of the ambient environment variable, matching
  `onepassword+env`'s existing behavior. Forwarding and token-precedence
  regression tests included.
- **`Arc` wrapping dropped the same hook one layer deeper** (caught by the
  new end-to-end regression tests): providers registered with a preflight are
  built as `Box<Arc<P>>`, and the blanket `impl Provider for Arc<T>` cannot
  forward a `&mut self` hook — an `Arc` gives no `&mut` access — so the
  delivery died at that layer even with the guard fixed.
  `configure_dependency_secrets` is now a `&self` hook with interior
  mutability (matching `set_reason`/`set_profile`), forwarded explicitly by
  the `Arc` blanket impl and `PreflightGuard`. This also fixes the
  `onepassword+env` provider, whose pre-existing implementation was silently
  swallowed by the same wrapper stack.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #50](https://github.com/ifiokjr/monosecret/pull/50)

### Other

#### End-to-end regression tests for provider `depends_on` delivery

Adds `crates/monosecret/tests/provider_dependency_token.rs`, two integration
tests that run the real CLI binary against a temporary manifest mirroring the
dotfiles setup that broke in 0.3.2: an `op+token` provider alias bootstrapped
from a `depends_on` secret stored in another provider, with the `op` CLI
replaced by a stub that records the `OP_SERVICE_ACCOUNT_TOKEN` it was
exported.

- **`depends_on_token_reaches_op_child_through_full_resolution`** resolves a
  secret through the full pipeline (manifest parsing, fallback planning,
  `PreflightGuard`, the `Arc`-wrapped concrete provider, child-process
  environment) and asserts every `op` child ran with the delivered token and
  the value resolved. This test caught the `Arc` layer of the 0.3.2
  regression after the isolated unit tests all passed — a refactor that
  builds providers through a path that skips dependency delivery fails here
  even when wrapper-level tests stay green.
- **`missing_dependency_secret_fails_resolution_loudly`** asserts a missing
  bootstrap secret fails resolution hard with the
  `requires secret '<name>'` error, rather than silently continuing
  tokenless.

Together with the wrapper-level unit tests on PR #50 (guard forwarding,
`Arc` forwarding, child-env export, precedence), every layer of the delivery
path is pinned so the regression cannot return unnoticed on a future release.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #51](https://github.com/ifiokjr/monosecret/pull/51) · _Related issues:_ [#50](https://github.com/ifiokjr/monosecret/issues/50)

## [0.3.2](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.2) (2026-09-05)

### Fixes

#### Refresh cargo, pnpm, dart, and devenv dependencies

`cargo update`, `pnpm update --latest` (vitest 4 → 5, tsdown 0.22 → 0.23,
oxfmt 0.63 → 0.66, oxlint 1.78 → 1.81), `dart pub upgrade`, and
`devenv update` (devenv CLI, git-hooks.nix, custom nixpkgs inputs).

`keepass` is pinned to `=0.13.17`: the 0.13.25 release depends on a
cipher/cbc combination that `aes` 0.8 does not implement, which broke the
kdbx provider's build.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #49](https://github.com/ifiokjr/monosecret/pull/49)

#### Eliminate every clippy warning and promote lint groups to deny

Fixed ~1330 clippy warnings across the workspace (format-arg inlining,
doc-comment backticks, digit-separated literals, redundant
qualifications/closures, needless borrows, `let … else`, internal
pass-by-value → references, `#[must_use]` additions, unnecessary `Result`
wraps, dead code) and converted `indexing_slicing` in production parsers to
bounds-checked access with error propagation, so malformed provider responses
can no longer panic. Fixed a latent `cached_route` panic (inline-URI alias
caching into its own store), a pre-existing flaky Infisical TCP test, and
reverted a clippy `--fix` regression that flipped the vault missing-`tls`
default.

All clippy groups (`complexity`, `pedantic`, `perf`, `style`, `suspicious`)
are now `deny`, the ffi/node/php/python crates inherit the workspace lints,
and CI clippy runs with `-D warnings`.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #45](https://github.com/ifiokjr/monosecret/pull/45)

## [0.3.1](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.1) (2026-08-28)

### Changed

- No package-specific changes were recorded; `monosecret` was updated to 0.3.1 as part of group `monosecret`.

## [0.3.0](https://github.com/ifiokjr/monosecret/releases/tag/v0.3.0) (2026-08-15)

### Changed

- No package-specific changes were recorded; `monosecret` was updated to 0.3.0 as part of group `monosecret`.

## [0.2.1](https://github.com/ifiokjr/monosecret/releases/tag/v0.2.1) (2026-08-14)

### Changed

- No package-specific changes were recorded; `monosecret` was updated to 0.2.1 as part of group `monosecret`.

## [0.2.0](https://github.com/ifiokjr/monosecret/releases/tag/v0.2.0) (2026-08-13)

### Documentation

#### Fix the `depends_on` docs example and validate docs snippets

The `depends_on` example in the configuration reference used a
`service_token = { secret = "..." }` shape that did not deserialize into
`ProviderDependency`, so anyone copying it hit a parse error. Use the correct
`secret = "..."` form, make the example a complete copy-pasteable config, and
document the optional `as` field for injecting a dependency under a different
env-var name.

Add an integration test (`docs_snippets`) that scans the docs for TOML snippets
marked with an invisible `<!-- monosecret-test: ... -->` marker and parses /
validates them against the `Config`, `GlobalConfig`, and `Project` schemas, so
reference examples can't silently drift from the schema again. The harness is
opt-in (no false positives on partial snippets) and a no-op when the docs tree
isn't present.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #27](https://github.com/ifiokjr/monosecret/pull/27)

#### Repair stale documentation links and installation guidance

Point historical issue references to the original `cachix/secretspec` repository, restore the original SecretSpec announcement and devenv integration URLs, and replace the unavailable custom installer with the published `@monosecret/cli` npm package.

_Owner:_ Ifiok Jr. · _Review:_ [PR #29](https://github.com/ifiokjr/monosecret/pull/29) · _Related issues:_ [#23](https://github.com/ifiokjr/monosecret/issues/23), [#27](https://github.com/ifiokjr/monosecret/issues/27), [#28](https://github.com/ifiokjr/monosecret/issues/28)

## [0.1.0](https://github.com/ifiokjr/monosecret/releases/tag/v0.1.0) (2026-07-05)

### Features

- Port upstream audit log support

#### `monosecret env`: load secrets into any shell

Add `monosecret env` (alias `load-env`) to load resolved secrets into the
surrounding shell or a CI environment with one command. A `--shell` flag
selects the output format:

- `bash`/`sh`/`zsh` — `export KEY='value';` (apply with `eval "$(...)"`)
- `fish` — `set -gx KEY 'value';` (apply with `| source`)
- `powershell`/`pwsh` — `$env:KEY='value';` (apply with `| iex`)
- `nushell`/`nu` — `load-env { KEY: "value" }`
- `github` — appends `KEY<<DELIM` heredoc blocks to `$GITHUB_ENV` and prints
  `::add-mask::` so values are masked in the run log
- `gitlab`/`dotenv` — portable `KEY="value"` for `artifacts:reports:dotenv`

Values are escaped per the target shell's rules. Reuses the same secret
resolution path and `require_reason` policy as `monosecret run`, and supports
`--include`/`--group` filtering and `--output` to write to a file.

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #14](https://github.com/ifiokjr/monosecret/pull/14)

- Add a secret-value-free manifest command for SDK code generation, introduce a build_runner-based Dart typed SDK generator, reorganize source by ecosystem into `crates/`, `npm/`, and `dart/`, and wire Rust, Dart, and npm coverage reports with package-level Codecov flags.

#### Sync upstream secretspec 0.12.2 support

Merge upstream/main through 0.12.2.

- Restore the `monosecret audit` CLI command (`show_audit_log`,
  `filter_audit_entries`, `sanitize_field`, `format_audit_line`) that was
  dropped during the rebrand merge, plus the `audit` field on `GlobalConfig`
  so the log path can be resolved from the user-global `[audit]` config.
- port the `pass` provider `store_dir` query parameter
  (`PASSWORD_STORE_DIR` scoped per invocation) and the shared
  `query_value` / `encode_query` / `QUERY_ENCODE_SET` helpers so query
  values round-trip through form-urlencoded parsing (awssm `prefix` too).

_Owner:_ [@ifiokjr](https://github.com/ifiokjr) · _Review:_ [PR #13](https://github.com/ifiokjr/monosecret/pull/13)

### Fixes

- Update Monosecret documentation and CLI website links to the GitHub Pages site.
