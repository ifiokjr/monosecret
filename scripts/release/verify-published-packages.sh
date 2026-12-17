#!/usr/bin/env bash
#
# Assert that every exact package version in a prepared monochange release
# record is positively visible in its public registry.
#
# `monochange step publish-readiness` answers "what would happen if we published
# now?", so a version that still needs publishing reports as ready. The publish
# workflow used it as its final gate, which let a failed registry publish finish
# green: in the v0.5.0 run npm failed with `npm error code ENEEDAUTH`, the
# workflow downgraded that to a warning, readiness still passed, and npm stayed
# at 0.4.4 while crates.io and pub.dev moved to 0.5.0. This script asks each
# registry for the version itself instead. It is read-only (GET requests only,
# no temporary files) and treats presence as success regardless of when the
# version was published, so re-running a partially completed publish passes as
# soon as every version exists.

set -euo pipefail

prog=$(basename "$0")

expected_path=""
attempts=8
retry_delay=5
fixtures_path=""
dry_run=false

usage() {
	cat <<EOF
usage: $prog --expected <path> [--attempts <n>] [--retry-delay <secs>] [--fixtures <path>] [--dry-run]

Verify that every package version in an expected-publications document is
visible in its public registry.

  --expected <path>     JSON document: {"packages": [{"package", "ecosystem", "registry", "version"}, ...]}
  --attempts <n>        visibility rounds before giving up (default 8)
  --retry-delay <secs>  base seconds for the bounded backoff: the delay before round k+1 is min(base*k, 60) (default 5)
  --fixtures <path>     replay canned responses instead of contacting registries
  --dry-run             print the expected publications and exit without a request
EOF
}

usage_error() {
	printf 'error: %s\n' "$1" >&2
	usage >&2
	exit 2
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--expected)
		[ "$#" -ge 2 ] || usage_error "--expected requires a path"
		expected_path="$2"
		shift 2
		;;
	--attempts)
		[ "$#" -ge 2 ] || usage_error "--attempts requires a value"
		attempts="$2"
		shift 2
		;;
	--retry-delay)
		[ "$#" -ge 2 ] || usage_error "--retry-delay requires a value"
		retry_delay="$2"
		shift 2
		;;
	--fixtures)
		[ "$#" -ge 2 ] || usage_error "--fixtures requires a path"
		fixtures_path="$2"
		shift 2
		;;
	--dry-run)
		dry_run=true
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage_error "unknown argument: $1"
		;;
	esac
done

case "$attempts" in
'' | *[!0-9]*) usage_error "--attempts must be a positive integer" ;;
esac
case "$retry_delay" in
'' | *[!0-9]*) usage_error "--retry-delay must be a non-negative integer" ;;
esac
[ "$attempts" -ge 1 ] || usage_error "--attempts must be at least 1"

[ -n "$expected_path" ] || usage_error "--expected is required"

command -v jq >/dev/null 2>&1 || {
	printf 'error: jq is required\n' >&2
	exit 2
}

if [ ! -f "$expected_path" ]; then
	printf 'error: expected publications file not found: %s\n' "$expected_path" >&2
	exit 2
fi
if ! jq empty "$expected_path" >/dev/null 2>&1; then
	printf 'error: %s is not valid JSON\n' "$expected_path" >&2
	exit 2
fi
if [ "$(jq -r '.packages | type' "$expected_path")" != "array" ]; then
	printf 'error: %s: "packages" must be an array\n' "$expected_path" >&2
	exit 2
fi

package_count=$(jq -r '.packages | length' "$expected_path")
if [ "$package_count" -eq 0 ]; then
	printf 'error: %s: "packages" is empty, so there is nothing to verify\n' "$expected_path" >&2
	exit 2
fi

validation_errors=$(jq -r '
	def blank: if type == "string" then test("^[[:space:]]*$") else true end;
	.packages
	| to_entries
	| map(
		.key as $index
		| .value as $entry
		| if ($entry | type) != "object" then
			"  packages[\($index)]: expected an object, found \($entry | type)"
		  else
			["package", "ecosystem", "registry", "version"]
			| map(. as $field | if ($entry[$field] | blank) then "  packages[\($index)]: field \"\($field)\" must be a non-empty string" else empty end)
			| .[]
		  end
	  )
	| .[]
' "$expected_path")
if [ -n "$validation_errors" ]; then
	printf 'error: %s: invalid expected publications\n' "$expected_path" >&2
	printf '%s\n' "$validation_errors" >&2
	exit 2
fi

if [ -n "$fixtures_path" ]; then
	if [ ! -f "$fixtures_path" ]; then
		printf 'error: fixtures file not found: %s\n' "$fixtures_path" >&2
		exit 2
	fi
	if ! jq -e '.responses | type == "object"' "$fixtures_path" >/dev/null 2>&1; then
		printf 'error: %s: "responses" must be an object\n' "$fixtures_path" >&2
		exit 2
	fi
fi

registries=()
names=()
versions=()
statuses=()
details=()

while IFS=$'\t' read -r registry name version; do
	registries[${#registries[@]}]="$registry"
	names[${#names[@]}]="$name"
	versions[${#versions[@]}]="$version"
	statuses[${#statuses[@]}]="pending"
	details[${#details[@]}]=""
done < <(jq -r '.packages[] | [.registry, .package, .version] | @tsv' "$expected_path")

if [ "$dry_run" = true ]; then
	i=0
	while [ "$i" -lt "$package_count" ]; do
		printf 'DRY RUN %s %s %s\n' "${registries[$i]}" "${names[$i]}" "${versions[$i]}"
		i=$((i + 1))
	done
	printf 'dry run: %d expected publication(s), no registry requests made\n' "$package_count"
	exit 0
fi

# Live checks need curl; a dry run never gets here and never needs it.
if [ -z "$fixtures_path" ]; then
	command -v curl >/dev/null 2>&1 || {
		printf 'error: curl is required unless --fixtures or --dry-run is used\n' >&2
		exit 2
	}
fi

# One HTTP GET per check. No temporary files: the status code is appended to
# the response with -w and split off in the caller.
read_live_response() {
	local url="$1" output
	RESPONSE_ERROR=""
	if ! output=$(curl -sS --max-time 30 -H 'User-Agent: monosecret-release-verify' -w '\n%{http_code}' "$url" 2>/dev/null); then
		RESPONSE_STATUS="000"
		RESPONSE_BODY=""
		RESPONSE_ERROR="request failed or timed out"
		return 0
	fi
	case "$output" in
	*$'\n'*)
		RESPONSE_STATUS="${output##*$'\n'}"
		RESPONSE_BODY="${output%$'\n'*}"
		;;
	*)
		RESPONSE_STATUS="000"
		RESPONSE_BODY="$output"
		RESPONSE_ERROR="no HTTP status returned"
		;;
	esac
	case "$RESPONSE_STATUS" in
	'' | *[!0-9]*)
		RESPONSE_STATUS="000"
		RESPONSE_ERROR="no HTTP status returned"
		;;
	esac
	return 0
}

# Fixture responses are replayed by round: round k uses index k-1, clamped to
# the last recorded response. Nothing here touches the network.
read_fixture_response() {
	local url="$1" length index response
	length=$(jq -r --arg url "$url" '.responses[$url] | if type == "array" then length else 0 end' "$fixtures_path")
	if [ "$length" -lt 1 ]; then
		RESPONSE_STATUS="000"
		RESPONSE_BODY=""
		RESPONSE_ERROR="no fixture response for $url"
		return 0
	fi
	index=$((CHECK_ROUND - 1))
	if [ "$index" -ge "$length" ]; then
		index=$((length - 1))
	fi
	response=$(jq -c --arg url "$url" --argjson index "$index" '.responses[$url][$index]' "$fixtures_path")
	RESPONSE_STATUS=$(printf '%s' "$response" | jq -r '.status')
	RESPONSE_BODY=$(printf '%s' "$response" | jq -c '.body')
	RESPONSE_ERROR=""
	case "$RESPONSE_STATUS" in
	'' | *[!0-9]*)
		RESPONSE_STATUS="000"
		RESPONSE_ERROR="invalid fixture status"
		;;
	esac
	return 0
}

RESPONSE_STATUS=""
RESPONSE_BODY=""
RESPONSE_ERROR=""
CHECK_STATUS=""
CHECK_DETAIL=""
CHECK_ROUND=1

check_package() {
	local registry="$1" name="$2" version="$3" url
	CHECK_STATUS=""
	CHECK_DETAIL=""

	case "$registry" in
	npm)
		url="https://registry.npmjs.org/${name//\//%2f}"
		;;
	crates_io)
		url="https://crates.io/api/v1/crates/${name}/${version}"
		;;
	pub_dev)
		url="https://pub.dev/api/packages/${name}"
		;;
	*)
		CHECK_STATUS="error"
		CHECK_DETAIL="unsupported registry '$registry'"
		return 0
		;;
	esac

	if [ -n "$fixtures_path" ]; then
		read_fixture_response "$url"
	else
		read_live_response "$url"
	fi

	if [ -n "$RESPONSE_ERROR" ]; then
		CHECK_STATUS="error"
		CHECK_DETAIL="HTTP $RESPONSE_STATUS ($RESPONSE_ERROR)"
		return 0
	fi

	case "$RESPONSE_STATUS" in
	200)
		if ! printf '%s' "$RESPONSE_BODY" | jq -e 'type == "object"' >/dev/null 2>&1; then
			CHECK_STATUS="error"
			CHECK_DETAIL="unparsable HTTP 200 body"
			return 0
		fi
		;;
	404)
		CHECK_STATUS="missing"
		CHECK_DETAIL="HTTP 404"
		return 0
		;;
	*)
		CHECK_STATUS="error"
		CHECK_DETAIL="HTTP $RESPONSE_STATUS"
		return 0
		;;
	esac

	case "$registry" in
	npm)
		if printf '%s' "$RESPONSE_BODY" | jq -e --arg version "$version" '.versions[$version] != null' >/dev/null 2>&1; then
			CHECK_STATUS="pass"
		else
			CHECK_STATUS="missing"
			CHECK_DETAIL="HTTP 200 without versions[\"$version\"]"
		fi
		;;
	crates_io)
		if printf '%s' "$RESPONSE_BODY" | jq -e --arg version "$version" '.version.num == $version' >/dev/null 2>&1; then
			CHECK_STATUS="pass"
		else
			CHECK_STATUS="missing"
			CHECK_DETAIL="HTTP 200 without version.num == $version"
		fi
		;;
	pub_dev)
		if printf '%s' "$RESPONSE_BODY" | jq -e --arg version "$version" '[.versions[].version] | index($version) != null' >/dev/null 2>&1; then
			CHECK_STATUS="pass"
		else
			CHECK_STATUS="missing"
			CHECK_DETAIL="HTTP 200 without $version in versions[].version"
		fi
		;;
	esac
	return 0
}

round=1
while [ "$round" -le "$attempts" ]; do
	pending=0
	i=0
	while [ "$i" -lt "$package_count" ]; do
		if [ "${statuses[$i]}" != "pass" ]; then
			pending=$((pending + 1))
		fi
		i=$((i + 1))
	done
	if [ "$pending" -eq 0 ]; then
		break
	fi

	printf 'round %d/%d: %d pending\n' "$round" "$attempts" "$pending"
	CHECK_ROUND="$round"

	i=0
	while [ "$i" -lt "$package_count" ]; do
		if [ "${statuses[$i]}" != "pass" ]; then
			check_package "${registries[$i]}" "${names[$i]}" "${versions[$i]}"
			case "$CHECK_STATUS" in
			pass)
				statuses[$i]="pass"
				details[$i]=""
				printf 'PASS %s %s %s\n' "${registries[$i]}" "${names[$i]}" "${versions[$i]}"
				;;
			missing)
				statuses[$i]="missing"
				details[$i]="$CHECK_DETAIL"
				;;
			*)
				statuses[$i]="error"
				details[$i]="$CHECK_DETAIL"
				;;
			esac
		fi
		i=$((i + 1))
	done

	pending=0
	i=0
	while [ "$i" -lt "$package_count" ]; do
		if [ "${statuses[$i]}" != "pass" ]; then
			pending=$((pending + 1))
		fi
		i=$((i + 1))
	done
	if [ "$pending" -eq 0 ] || [ "$round" -ge "$attempts" ]; then
		break
	fi

	sleep_seconds=$((retry_delay * round))
	if [ "$sleep_seconds" -gt 60 ]; then
		sleep_seconds=60
	fi
	if [ "$sleep_seconds" -gt 0 ]; then
		sleep "$sleep_seconds"
	fi
	round=$((round + 1))
done

verified=0
unresolved=0
i=0
while [ "$i" -lt "$package_count" ]; do
	if [ "${statuses[$i]}" = "pass" ]; then
		verified=$((verified + 1))
	else
		unresolved=$((unresolved + 1))
		if [ "${statuses[$i]}" = "error" ]; then
			label="REGISTRY ERROR"
			reason="registry error: ${details[$i]}"
		else
			label="MISSING"
			reason="missing: ${details[$i]}"
		fi
		printf '%s %s %s %s: %s\n' "$label" "${registries[$i]}" "${names[$i]}" "${versions[$i]}" "${details[$i]}"
		printf '::error::%s %s %s: %s\n' "${registries[$i]}" "${names[$i]}" "${versions[$i]}" "$reason"
	fi
	i=$((i + 1))
done

if [ "$unresolved" -gt 0 ]; then
	printf 'verified %d/%d published, %d unresolved\n' "$verified" "$package_count" "$unresolved"
	exit 1
fi

printf 'verified %d/%d published\n' "$verified" "$package_count"
exit 0
