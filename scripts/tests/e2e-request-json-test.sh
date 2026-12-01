#!/usr/bin/env bash
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
readonly TEMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "${TEMP_DIR}"' EXIT
readonly MOCK_BIN="${TEMP_DIR}/bin"
readonly RESPONSE_TMP="${TEMP_DIR}/responses"
readonly FAKE_CURL="${MOCK_BIN}/curl"
mkdir -m 700 "${MOCK_BIN}" "${RESPONSE_TMP}"

cat >"${FAKE_CURL}" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

output_file=''
connect_timeout=''
max_time=''
while (($#)); do
    case "$1" in
        -o) output_file="$2"; shift 2 ;;
        --connect-timeout) connect_timeout="$2"; shift 2 ;;
        --max-time) max_time="$2"; shift 2 ;;
        -w) [[ "$2" == '%{http_code}' ]] || exit 99; shift 2 ;;
        *) shift ;;
    esac
done
[[ -n "$output_file" ]] || exit 99
[[ "$connect_timeout" == 5 && "$max_time" == 30 ]] || exit 99

case "${TASK_FAKE_CURL_MODE}" in
    success)
        printf '%s' '{"ok":true}' >"${output_file}"
        printf '200'
        ;;
    non2xx)
        printf '%s' 'private-response-body' >"${output_file}"
        printf '403'
        ;;
    connect-failure)
        printf '000'
        exit 7
        ;;
    partial-timeout)
        printf '%s' '{"plaintext_hex":"private-partial-response' >"${output_file}"
        printf '200'
        exit 28
        ;;
    curl-terminated)
        printf '%s' '{"plaintext_hex":"private-partial-response' >"${output_file}"
        printf '200'
        exit 143
        ;;
    *) exit 99 ;;
esac
SH
chmod 700 "${FAKE_CURL}"

source "${REPO_ROOT}/scripts/e2e/lib.sh"

assert_no_response_temp_dirs() {
    local found
    found="$(find "${RESPONSE_TMP}" -mindepth 1 -maxdepth 1 -name 'mipsorcu-e2e-response.*' -print -quit)"
    [[ -z "${found}" ]] || { printf 'HTTP response temporary directory was not removed: %s\n' "${found##*/}" >&2; return 1; }
}

run_case() {
    local mode="$1"
    local expected_status="$2"
    local output_file="${TEMP_DIR}/${mode}.stdout"
    local error_file="${TEMP_DIR}/${mode}.stderr"
    local actual_status=0

    if TASK_FAKE_CURL_MODE="${mode}" TMPDIR="${RESPONSE_TMP}" PATH="${MOCK_BIN}:${PATH}" \
        request_json GET 'http://127.0.0.1:3000/test' 'synthetic-bearer-token' \
        >"${output_file}" 2>"${error_file}"; then
        actual_status=0
    else
        actual_status=$?
    fi
    [[ "${actual_status}" == "${expected_status}" ]] || {
        printf 'unexpected status for %s: %s\n' "${mode}" "${actual_status}" >&2
        return 1
    }
    assert_no_response_temp_dirs
    if grep -Eq 'private-response-body|private-partial-response|synthetic-bearer-token' "${output_file}" "${error_file}"; then
        printf 'response or credential material leaked for %s\n' "${mode}" >&2
        return 1
    fi
}

TASK_FAKE_CURL_MODE=success TMPDIR="${RESPONSE_TMP}" PATH="${MOCK_BIN}:${PATH}" \
    request_json GET 'http://127.0.0.1:3000/test' 'synthetic-bearer-token' >"${TEMP_DIR}/success.stdout"
[[ "$(cat "${TEMP_DIR}/success.stdout")" == '{"ok":true}' ]]
assert_no_response_temp_dirs

run_case non2xx 1
run_case connect-failure 1
run_case partial-timeout 1
run_case curl-terminated 1

printf 'E2E request cleanup checks passed\n'
