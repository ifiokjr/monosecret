#!/bin/sh
# Monosecret bootstrap installer for local machines and cloud coding environments
# (Claude Code Cloud, Antigravity, Cursor Cloud, OpenAI Codex Cloud).
#
# Usage:
#   curl -fsSL https://monosecret.dev/install.sh | sh
#   curl -fsSL https://monosecret.dev/install.sh | sh -s -- \
#     --cloud antigravity \
#     --vault CloudAgents \
#     --audit-url https://audit.example.com/v1/events
#
# Environment variables:
#   MONOSECRET_VERSION         Release tag to install (default: latest)
#   MONOSECRET_INSTALL_DIR     Destination directory for `monosecret` (default: ~/.local/bin)
#   MONOSECRET_REPO            GitHub repository slug (default: ifiokjr/monosecret)
#   OP_SERVICE_ACCOUNT_TOKEN   If set, automatically installs the 1Password CLI (`op`)
#                              unless `--no-op` is passed.

set -eu

REPO="${MONOSECRET_REPO:-ifiokjr/monosecret}"
VERSION="${MONOSECRET_VERSION:-latest}"
INSTALL_DIR="${MONOSECRET_INSTALL_DIR:-}"
WITH_OP="auto"
OP_VERSION="${MONOSECRET_OP_VERSION:-2.41.1}"
OP_SHA256="${MONOSECRET_OP_SHA256:-}"
ALLOW_UNVERIFIED="false"
CLOUD_ENV="${MONOSECRET_CLOUD_ENV:-}"
PROVIDER=""
VAULT=""
PROFILE=""
AUDIT_URL="${MONOSECRET_AUDIT_URL:-}"
AUDIT_FAIL_CLOSED="false"
AGENT_ACCESS=""
VERIFY_ATTESTATION="false"

usage() {
	cat <<'EOF'
Monosecret installer

Options:
  --version <tag>          Install a specific release tag (e.g. v0.5.0; default: latest)
  --install-dir <dir>      Directory to place the monosecret binary (default: ~/.local/bin)
  --with-op                Install official 1Password CLI (`op`) into Monosecret's managed bin dir
  --no-op                  Skip installing 1Password CLI even if OP_SERVICE_ACCOUNT_TOKEN is set
  --op-version <ver>       1Password CLI version to install (default: 2.41.1)
  --op-sha256 <hex>        Expected SHA-256 checksum for the 1Password CLI zip archive
  --allow-unverified       Allow custom MONOSECRET_OP_DOWNLOAD_BASE_URL without --op-sha256
  --cloud <name>           Run `monosecret cloud init --env <name>` after installation
                           (e.g. claude-cloud, antigravity, cursor-cloud, codex-cloud)
  --provider <uri>         Default provider URI for `monosecret cloud init`
  --vault <name>           Shorthand for `--provider onepassword+token://<name>`
  --profile <name>         Default profile for `monosecret cloud init`
  --audit-url <url>        Remote HTTPS webhook URL for persistent audit logs
  --audit-fail-closed      Fail secret access if the remote audit webhook is unreachable
  --agent-access <mode>    Agent raw-access policy: run_only (default on init) or allow
  --agent-policy <mode>    Alias for --agent-access
  --verify-attestation     Verify GitHub artifact provenance attestation using `gh`
  -h, --help               Show this help text
EOF
}

log() {
	printf '[monosecret-install] %s\n' "$*" >&2
}

die() {
	printf '[monosecret-install] error: %s\n' "$*" >&2
	exit 1
}

need_cmd() {
	command -v "$1" >/dev/null 2>&1 || die "required command '$1' was not found on PATH"
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version)
			[ "$#" -ge 2 ] || die "--version requires a value"
			VERSION="$2"
			shift 2
			;;
		--install-dir)
			[ "$#" -ge 2 ] || die "--install-dir requires a value"
			INSTALL_DIR="$2"
			shift 2
			;;
		--with-op)
			WITH_OP="yes"
			shift
			;;
		--no-op)
			WITH_OP="no"
			shift
			;;
		--op-version)
			[ "$#" -ge 2 ] || die "--op-version requires a value"
			OP_VERSION="$2"
			shift 2
			;;
		--op-sha256)
			[ "$#" -ge 2 ] || die "--op-sha256 requires a value"
			OP_SHA256="$2"
			shift 2
			;;
		--allow-unverified)
			ALLOW_UNVERIFIED="true"
			shift
			;;
		--cloud)
			[ "$#" -ge 2 ] || die "--cloud requires a value"
			CLOUD_ENV="$2"
			shift 2
			;;
		--provider)
			[ "$#" -ge 2 ] || die "--provider requires a value"
			PROVIDER="$2"
			shift 2
			;;
		--vault)
			[ "$#" -ge 2 ] || die "--vault requires a value"
			VAULT="$2"
			shift 2
			;;
		--profile)
			[ "$#" -ge 2 ] || die "--profile requires a value"
			PROFILE="$2"
			shift 2
			;;
		--audit-url)
			[ "$#" -ge 2 ] || die "--audit-url requires a value"
			AUDIT_URL="$2"
			shift 2
			;;
		--audit-fail-closed)
			AUDIT_FAIL_CLOSED="true"
			shift
			;;
		--agent-access | --agent-policy)
			[ "$#" -ge 2 ] || die "$1 requires a value"
			AGENT_ACCESS="$2"
			shift 2
			;;
		--verify-attestation)
			VERIFY_ATTESTATION="true"
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			die "unknown option: $1 (run with --help for usage)"
			;;
	esac
done

need_cmd curl
need_cmd tar
need_cmd uname

detect_target() {
	os="$(uname -s)"
	arch="$(uname -m)"

	case "$os" in
		Linux)
			case "$arch" in
				x86_64 | amd64)
					# Prefer static musl builds on Linux for maximum container portability.
					printf '%s' "x86_64-unknown-linux-musl"
					;;
				aarch64 | arm64)
					printf '%s' "aarch64-unknown-linux-musl"
					;;
				*)
					die "unsupported Linux architecture: $arch"
					;;
			esac
			;;
		Darwin)
			case "$arch" in
				x86_64)
					printf '%s' "x86_64-apple-darwin"
					;;
				arm64 | aarch64)
					printf '%s' "aarch64-apple-darwin"
					;;
				*)
					die "unsupported macOS architecture: $arch"
					;;
			esac
			;;
		*)
			die "unsupported OS: $os (use npm install -g @monosecret/cli or winget on Windows)"
			;;
	esac
}

resolve_release_tag() {
	if [ "$VERSION" != "latest" ]; then
		case "$VERSION" in
			v*) printf '%s' "$VERSION" ;;
			*) printf 'v%s' "$VERSION" ;;
		esac
		return
	fi

	# Follow the GitHub latest release redirect without needing jq or API quota.
	effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
	tag="${effective_url##*/}"
	if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
		die "could not resolve latest release tag from https://github.com/${REPO}/releases/latest"
	fi
	printf '%s' "$tag"
}

sha256_file() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	else
		return 1
	fi
}

TARGET="$(detect_target)"
TAG="$(resolve_release_tag)"
ASSET_TAG="${TAG#v}"

if [ -z "$INSTALL_DIR" ]; then
	INSTALL_DIR="${HOME}/.local/bin"
fi
mkdir -p "$INSTALL_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE_NAME="monosecret-${TARGET}-${TAG}.tar.gz"
DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE_NAME}"
ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"

log "Downloading monosecret ${TAG} (${TARGET})..."
if ! curl -fsSL "$DOWNLOAD_URL" -o "$ARCHIVE_PATH"; then
	# Fallback to unprefixed asset tag naming if needed.
	ARCHIVE_NAME="monosecret-${TARGET}-${ASSET_TAG}.tar.gz"
	DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE_NAME}"
	ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"
	curl -fsSL "$DOWNLOAD_URL" -o "$ARCHIVE_PATH" || die "failed to download ${DOWNLOAD_URL}"
fi

# Verify checksum if published alongside the archive.
SHA_URL="${DOWNLOAD_URL}.sha256"
if curl -fsSL "$SHA_URL" -o "${ARCHIVE_PATH}.sha256" 2>/dev/null; then
	expected="$(awk '{print $1}' "${ARCHIVE_PATH}.sha256")"
	if actual="$(sha256_file "$ARCHIVE_PATH")"; then
		if [ "$expected" != "$actual" ]; then
			die "SHA-256 mismatch for ${ARCHIVE_NAME}: expected ${expected}, got ${actual}"
		fi
		log "Verified SHA-256 checksum."
	fi
fi

if [ "$VERIFY_ATTESTATION" = "true" ]; then
	need_cmd gh
	log "Verifying GitHub artifact attestation..."
	gh attestation verify "$ARCHIVE_PATH" --repo "$REPO"
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

BIN_SRC="$(find "$EXTRACT_DIR" -type f -name 'monosecret' | head -n 1)"
[ -n "$BIN_SRC" ] || die "release archive did not contain a monosecret binary"

chmod 0755 "$BIN_SRC"
mv "$BIN_SRC" "${INSTALL_DIR}/monosecret"
MONOSECRET_BIN="${INSTALL_DIR}/monosecret"
log "Installed monosecret to ${MONOSECRET_BIN}"

# Determine whether to install 1Password CLI (`op`).
SHOULD_INSTALL_OP="false"
if [ "$WITH_OP" = "yes" ]; then
	SHOULD_INSTALL_OP="true"
elif [ "$WITH_OP" = "auto" ]; then
	if [ -n "${OP_SERVICE_ACCOUNT_TOKEN:-}" ] || [ -n "$VAULT" ]; then
		if ! command -v op >/dev/null 2>&1; then
			SHOULD_INSTALL_OP="true"
		fi
	fi
fi

if [ -n "$CLOUD_ENV" ] || [ -n "$PROVIDER" ] || [ -n "$VAULT" ] || [ -n "$AUDIT_URL" ]; then
	log "Configuring cloud environment defaults..."
	set -- cloud init
	[ -n "$CLOUD_ENV" ] && set -- "$@" --env "$CLOUD_ENV"
	[ -n "$PROVIDER" ] && set -- "$@" --provider "$PROVIDER"
	[ -n "$VAULT" ] && set -- "$@" --vault "$VAULT"
	[ -n "$PROFILE" ] && set -- "$@" --profile "$PROFILE"
	[ -n "$AUDIT_URL" ] && set -- "$@" --audit-url "$AUDIT_URL"
	[ "$AUDIT_FAIL_CLOSED" = "true" ] && set -- "$@" --audit-fail-closed
	[ -n "$AGENT_ACCESS" ] && set -- "$@" --agent-access "$AGENT_ACCESS"
	if [ "$SHOULD_INSTALL_OP" = "true" ]; then
		set -- "$@" --install-op --op-version "$OP_VERSION"
		[ -n "$OP_SHA256" ] && set -- "$@" --op-sha256 "$OP_SHA256"
		[ "$ALLOW_UNVERIFIED" = "true" ] && set -- "$@" --allow-unverified
	fi
	"$MONOSECRET_BIN" "$@"
elif [ "$SHOULD_INSTALL_OP" = "true" ]; then
	log "Installing 1Password CLI (v${OP_VERSION}) into Monosecret managed bin dir..."
	set -- cloud install-op --version "$OP_VERSION"
	[ -n "$OP_SHA256" ] && set -- "$@" --sha256 "$OP_SHA256"
	[ "$ALLOW_UNVERIFIED" = "true" ] && set -- "$@" --allow-unverified
	"$MONOSECRET_BIN" "$@"
fi

case ":${PATH}:" in
	*":${INSTALL_DIR}:"*) ;;
	*)
		log "Note: add ${INSTALL_DIR} to PATH (e.g. export PATH=\"${INSTALL_DIR}:\$PATH\")."
		;;
esac

log "Done! Run 'monosecret cloud doctor' to verify readiness."
