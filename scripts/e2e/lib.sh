#!/usr/bin/env bash

set -euo pipefail

readonly E2E_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly E2E_REPO_ROOT="$(cd "${E2E_LIB_DIR}/../.." && pwd)"
readonly DEFAULT_E2E_STATE_DIR="/tmp/mipsorcu-e2e-state"
readonly MIPSORCU_BASE_URL="${MIPSORCU_BASE_URL:-http://127.0.0.1:3000}"
readonly MIPSORCU_E2E_STATE_DIR="${MIPSORCU_E2E_STATE_DIR:-${STATE_DIR:-${DEFAULT_E2E_STATE_DIR}}}"
readonly E2E_MODE="${MIPSORCU_E2E_MODE:-container}"
readonly SIGNATURE_KEY_VERSION="${MIPSORCU_SIGNATURE_KEY_VERSION:-1}"
readonly FORBIDDEN_RESPONSE_PATTERN='plaintext|secret_body|service_role|master_key'

log_info() {
    printf '[e2e] %s\n' "$*" >&2
}

log_error() {
    printf '[e2e] ERROR: %s\n' "$*" >&2
}

fail() {
    log_error "$*"
    exit 1
}

require_command() {
    local command_name="$1"

    command -v "${command_name}" >/dev/null 2>&1 \
        || fail "required command not found: ${command_name}"
}

require_env() {
    local variable_name="$1"

    [[ -n "${!variable_name:-}" ]] \
        || fail "required environment variable is empty: ${variable_name}"
}

validate_mode() {
    case "${E2E_MODE}" in
        container | host) ;;
        *) fail "MIPSORCU_E2E_MODE must be 'container' or 'host'" ;;
    esac
}

validate_secret_env() {
    validate_mode
    require_env "MIPSORCU_JWT"
}

validate_auditor_env() {
    validate_mode
    require_env "MIPSORCU_AUDITOR_JWT"
}

validate_common_env() {
    validate_mode
}

require_state_dir() {
    [[ -d "${MIPSORCU_E2E_STATE_DIR}" ]] \
        || fail "state directory does not exist: ${MIPSORCU_E2E_STATE_DIR}"
}

reset_state_dir() {
    case "${MIPSORCU_E2E_STATE_DIR}" in
        "" | "/" | ".")
            fail "refusing to reset unsafe state directory: ${MIPSORCU_E2E_STATE_DIR}"
            ;;
    esac

    rm -rf "${MIPSORCU_E2E_STATE_DIR}"
    mkdir -p "${MIPSORCU_E2E_STATE_DIR}"
}

state_path() {
    local name="$1"

    printf '%s/%s\n' "${MIPSORCU_E2E_STATE_DIR}" "${name}"
}

write_state() {
    local name="$1"
    local value="$2"

    printf '%s\n' "${value}" >"$(state_path "${name}")"
}

read_state() {
    local name="$1"
    local path

    path="$(state_path "${name}")"
    [[ -f "${path}" ]] || fail "missing E2E state file: ${name}"
    cat "${path}"
}

request_json() (
    set -euo pipefail

    local method="$1"
    local url="$2"
    local bearer_token="$3"
    local data="${4:-}"
    local response_dir=''
    local response_file
    local status
    local curl_status=0
    local cleanup_complete=0

    cleanup_request() {
        (( cleanup_complete == 0 )) || return 0
        cleanup_complete=1
        if [[ -n "${response_dir}" ]]; then
            rm -rf -- "${response_dir}"
        fi
    }
    handle_request_signal() {
        local exit_status="$1"
        trap - EXIT INT TERM
        cleanup_request
        exit "${exit_status}"
    }
    trap cleanup_request EXIT
    trap 'handle_request_signal 130' INT
    trap 'handle_request_signal 143' TERM

    response_dir="$(mktemp -d "${TMPDIR:-/tmp}/mipsorcu-e2e-response.XXXXXX")" \
        || fail "could not create private HTTP response directory"
    response_file="${response_dir}/body"

    if ! command -v curl >/dev/null 2>&1; then
        fail "required command not found: curl"
    fi

    if [[ -n "${data}" ]]; then
        if status="$(curl -sS \
            --connect-timeout 5 \
            --max-time 30 \
            -o "${response_file}" \
            -w '%{http_code}' \
            -X "${method}" \
            -H "Authorization: Bearer ${bearer_token}" \
            -H "Content-Type: application/json" \
            --data "${data}" \
            "${url}" 2>/dev/null)"; then
            :
        else
            curl_status=$?
        fi
    else
        if status="$(curl -sS \
            --connect-timeout 5 \
            --max-time 30 \
            -o "${response_file}" \
            -w '%{http_code}' \
            -X "${method}" \
            -H "Authorization: Bearer ${bearer_token}" \
            "${url}" 2>/dev/null)"; then
            :
        else
            curl_status=$?
        fi
    fi

    if (( curl_status != 0 )); then
        fail "HTTP ${method} request failed (curl exit ${curl_status})"
    fi
    if [[ ! "${status}" =~ ^[0-9]{3}$ ]]; then
        fail "HTTP ${method} request returned an invalid status"
    fi
    if [[ ! "${status}" =~ ^2[0-9]{2}$ ]]; then
        fail "HTTP ${method} request returned status ${status}"
    fi

    cat "${response_file}"
)

run_mipsorcu_cli() {
    case "${E2E_MODE}" in
        container)
            (
                cd "${E2E_REPO_ROOT}"
                docker compose exec -T "mipsorcu" mipsorcu "$@"
            )
            ;;
        host)
            mipsorcu "$@"
            ;;
    esac
}

sha256_hex_bytes() {
    local hex_value="$1"

    printf '%s' "${hex_value}" \
        | xxd -r -p \
        | shasum -a 256 \
        | awk '{print $1}'
}

assert_no_forbidden_response_material() {
    local label="$1"
    local value="$2"

    if printf '%s' "${value}" | grep -qiE "${FORBIDDEN_RESPONSE_PATTERN}"; then
        fail "${label} contains forbidden plaintext or secret key markers"
    fi
}
