#!/usr/bin/env bash
#
# Hermetic tests for scripts/release/verify-published-packages.sh.
#
# Every case replays fixture responses through --fixtures (or uses --dry-run),
# so the suite never contacts a registry and runs offline.

set -uo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
verifier="$repo_root/scripts/release/verify-published-packages.sh"
fixtures="$repo_root/tests/fixtures/release/published"

passed=0
failed=0
output=""
status=0
current_case=""

run_verifier() {
	output=$("$verifier" "$@" 2>&1)
	status=$?
}

pass() {
	passed=$((passed + 1))
	printf 'PASS %s\n' "$1"
}

fail() {
	failed=$((failed + 1))
	printf 'FAIL %s\n' "$1"
	if [ "$#" -ge 2 ] && [ -n "$2" ]; then
		printf '     %s\n' "$2"
	fi
}

expect_status() {
	if [ "$status" -eq "$1" ]; then
		pass "$current_case: exit $1"
	else
		fail "$current_case: exit $1" "actual exit $status"
	fi
}

expect_contains() {
	case "$output" in
	*"$1"*) pass "$current_case: output contains '$1'" ;;
	*) fail "$current_case: output contains '$1'" "not found in output" ;;
	esac
}

expect_not_contains() {
	case "$output" in
	*"$1"*) fail "$current_case: output omits '$1'" "found in output" ;;
	*) pass "$current_case: output omits '$1'" ;;
	esac
}

expect_line_count() {
	local expected="$1" prefix="$2" actual
	actual=$(printf '%s\n' "$output" | awk -v prefix="$prefix" 'index($0, prefix) == 1 { count++ } END { print count + 0 }')
	if [ "$actual" -eq "$expected" ]; then
		pass "$current_case: $expected line(s) starting with '$prefix'"
	else
		fail "$current_case: $expected line(s) starting with '$prefix'" "found $actual"
	fi
}

current_case="complete"
run_verifier --expected "$fixtures/expected.json" --attempts 2 --retry-delay 0 --fixtures "$fixtures/complete/responses.json"
expect_status 0
expect_line_count 6 "PASS "
expect_contains "PASS npm @monosecret/cli 0.5.1"
expect_contains "PASS npm @monosecret/cli-linux-x64-gnu 0.5.1"
expect_contains "PASS npm @monosecret/skill 0.5.1"
expect_contains "PASS crates_io monosecret 0.5.1"
expect_contains "PASS crates_io monosecret_rpc 0.5.1"
expect_contains "PASS pub_dev monosecret 0.5.1"
expect_contains "verified 6/6 published"

current_case="already-published"
run_verifier --expected "$fixtures/expected.json" --attempts 2 --retry-delay 0 --fixtures "$fixtures/already-published/responses.json"
expect_status 0
expect_line_count 6 "PASS "
expect_not_contains "::error::"
expect_contains "verified 6/6 published"

current_case="npm-missing"
run_verifier --expected "$fixtures/expected.json" --attempts 2 --retry-delay 0 --fixtures "$fixtures/npm-missing/responses.json"
expect_status 1
expect_contains "MISSING npm @monosecret/cli 0.5.1"
expect_contains "::error::npm @monosecret/cli 0.5.1"
expect_line_count 5 "PASS "
expect_contains "PASS crates_io monosecret 0.5.1"
expect_contains "PASS pub_dev monosecret 0.5.1"
expect_contains "verified 5/6 published, 1 unresolved"

current_case="registry-error"
run_verifier --expected "$fixtures/expected.json" --attempts 2 --retry-delay 0 --fixtures "$fixtures/registry-error/responses.json"
expect_status 1
expect_contains "REGISTRY ERROR"
expect_contains "registry error"
expect_contains "round 1/2"
expect_contains "round 2/2"
expect_not_contains "round 3"
expect_contains "::error::npm @monosecret/skill 0.5.1"

current_case="dry-run"
run_verifier --expected "$fixtures/expected.json" --dry-run
expect_status 0
expect_line_count 6 "DRY RUN "
expect_contains "DRY RUN npm @monosecret/cli 0.5.1"
expect_contains "DRY RUN crates_io monosecret 0.5.1"
expect_contains "DRY RUN pub_dev monosecret 0.5.1"

current_case="invalid expected"
run_verifier --expected "$fixtures/empty-expected.json" --attempts 1 --retry-delay 0 --fixtures "$fixtures/complete/responses.json"
expect_status 2
expect_contains "packages"

printf '\n%d passed, %d failed\n' "$passed" "$failed"
if [ "$failed" -ne 0 ]; then
	exit 1
fi
exit 0
