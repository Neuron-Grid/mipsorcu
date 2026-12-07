#!/usr/bin/env bash

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

require_command "curl"
require_command "jq"
require_env "MIPSORCU_JWT"
require_env "MIPSORCU_AUDITOR_JWT"

log_info "Scenario 4: non-auditor user attempts to read /audit/v1 endpoints"

result="$(
    http_request \
        -X GET \
        -H "Authorization: Bearer ${MIPSORCU_JWT}" \
        "${MIPSORCU_BASE_URL}/audit/v1/audit-events?limit=100&offset=0"
)"
status="${result%%|*}"
body="${result#*|}"

assert_status_exact "403" "${status}"
assert_no_forbidden_material "audit-events non-auditor response body" "${body}"
events_request_id="$(error_request_id "${body}")"

result="$(
    http_request \
        -X GET \
        -H "Authorization: Bearer ${MIPSORCU_JWT}" \
        "${MIPSORCU_BASE_URL}/audit/v1/ledger-entries?limit=100&offset=0"
)"
status="${result%%|*}"
body="${result#*|}"

assert_status_exact "403" "${status}"
assert_no_forbidden_material "ledger-entries non-auditor response body" "${body}"
ledger_request_id="$(error_request_id "${body}")"

[[ "${events_request_id}" != "${ledger_request_id}" ]] \
    || fail "non-auditor responses reused a request ID"
assert_audit_ui_read_failure_recorded "${events_request_id}"
assert_audit_ui_read_failure_recorded "${ledger_request_id}"

log_ok "Scenario 4 passed"
