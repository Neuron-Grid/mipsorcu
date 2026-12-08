#!/usr/bin/env bash

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

readonly DEFAULT_AUDIT_UI_REPO_DIR="${FAILURE_REPO_ROOT}/../mipsorcu-audit-ui"
readonly AUDIT_UI_REPO_DIR="${MIPSORCU_AUDIT_UI_REPO_DIR:-${DEFAULT_AUDIT_UI_REPO_DIR}}"
readonly AUDIT_UI_COMMIT="110336572a7baf1f9558246b005bc71d209b548f"
readonly BUN_IMAGE="docker.io/oven/bun@sha256:1d22548f177f4ff38e0c15baa3c2c46c6c2060ba2d1bc573bb4720b407548f1d"

require_failure_injection_allowed
require_command "git"
require_command "docker"

[[ -z "${DOCKER_HOST+x}${DOCKER_CONTEXT+x}${DOCKER_TLS_VERIFY+x}${DOCKER_CERT_PATH+x}" ]] \
    || fail "ambient Docker connection overrides are forbidden"
docker_endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
[[ "${docker_endpoint}" == unix:///* && -S "${docker_endpoint#unix://}" ]] \
    || fail "Docker must use a local Unix socket"

readonly -a GIT_READ=(git --no-lazy-fetch --no-replace-objects -C "${AUDIT_UI_REPO_DIR}")
export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0
readonly -a SNAPSHOT_PATHS=("scripts/assert-readonly-ui.ts" "src")

"${GIT_READ[@]}" ls-tree -r "${AUDIT_UI_COMMIT}" -- "${SNAPSHOT_PATHS[@]}" \
    | awk '$2 != "blob" || ($1 != "100644" && $1 != "100755") { invalid = 1 }
           END { exit invalid || NR < 2 }' \
    || fail "pinned audit-ui source is missing or includes non-regular files"

log_info "Scenario 10: audit-ui guard at ${AUDIT_UI_COMMIT}"

guard_check="$(cat <<'SH'
fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

mkdir /tmp/audit-ui
cd /tmp/audit-ui
tar -xf -

check_baseline() {
    if ! output="$(bun --no-env-file run scripts/assert-readonly-ui.ts 2>&1)" ||
        [ "$output" != "readonly UI guard passed" ]; then
        fail "audit-ui guard did not pass on the committed snapshot"
    fi
}

check_baseline
printf '%s\n' "Committed audit-ui snapshot passed the guard"

taint_file="src/__tainted_for_guard_test__.ts"
(set -C; printf '%s\n' 'export const guardTestFixture = { method: "POST" };' > "$taint_file") ||
    fail "unable to create the disposable guard fixture"

guard_exit=0
output="$(bun --no-env-file run scripts/assert-readonly-ui.ts 2>&1)" || guard_exit=$?
expected="$taint_file: write-capable HTTP method is forbidden (/method\s*:\s*['\"]POST['\"]/i)"
[ "$guard_exit" -eq 1 ] && [ "$output" = "$expected" ] ||
    fail "audit-ui guard did not report the expected POST fixture"
printf '%s\n' "Audit-ui guard rejected the POST fixture with the expected diagnostic"

rm -- "$taint_file"
check_baseline
printf '%s\n' "Audit-ui snapshot passed after fixture removal"
SH
)"

"${GIT_READ[@]}" archive --format=tar "${AUDIT_UI_COMMIT}" -- "${SNAPSHOT_PATHS[@]}" \
    | docker --host "${docker_endpoint}" run --rm --interactive --pull=never \
        --network none --read-only --user 65534:65534 --cap-drop ALL \
        --security-opt no-new-privileges --pids-limit 64 --memory 256m --cpus 1 \
        --tmpfs "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777" --env HOME=/tmp \
        --entrypoint /usr/bin/timeout "${BUN_IMAGE}" 45 /bin/sh -euc "${guard_check}"

log_ok "Scenario 10 passed"
