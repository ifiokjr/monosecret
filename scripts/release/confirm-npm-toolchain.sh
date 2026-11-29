#!/usr/bin/env bash
#
# Gate the shell that will publish npm packages, and pin pnpm's npm.
#
# npm trusted publishing needs npm >= 11.5.1 and Node >= 22.14.0 when npm
# performs the OIDC exchange. pnpm performs the exchange itself for pnpm
# publishes, and its `npm-path` setting (NPM_CONFIG_NPM_PATH) decides which npm
# it spawns for the provenance/publish child. Asserting the versions here and
# exporting the absolute path keeps both the ordinary tag publish and the npm
# recovery on the same, vetted CLI. No token fallback exists or is added: OIDC
# is the only credential.
set -euo pipefail

echo "node=$(node --version) npm=$(npm --version) pnpm=$(pnpm --version)"

node -e 'const [major, minor] = process.versions.node.split(".").map(Number); if (major < 22 || (major === 22 && minor < 14)) { console.error(`node ${process.versions.node} is below 22.14.0`); process.exit(1); }'

if ! printf '%s\n%s\n' "11.5.1" "$(npm --version)" | sort -V -C; then
	echo "::error::npm $(npm --version) is below 11.5.1, so it cannot perform the trusted-publishing OIDC exchange" >&2
	exit 1
fi

npm_path="$(command -v npm)"
case "$npm_path" in
/*) ;;
*)
	echo "::error::npm resolved to a non-absolute path: $npm_path" >&2
	exit 1
	;;
esac

if [ -n "${GITHUB_ENV:-}" ]; then
	echo "NPM_CONFIG_NPM_PATH=$npm_path" >>"$GITHUB_ENV"
fi
echo "npm-path=$npm_path"
