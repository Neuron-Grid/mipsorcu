#!/usr/bin/env bash
# Synthetic provider command and driver; mounted at four paths by the isolated runner.
set -euo pipefail
readonly ROOT=/run/mipsorcu FIXTURE_TMP=/tmp/mipsorcu-provider-fixtures
readonly TASK_ID=00000000-0000-0000-0000-000000000001
readonly OPERATION_ID=00000000-0000-0000-0000-000000000002
readonly INVOCATION_ID=00000000-0000-0000-0000-000000000003
readonly SESSION_ID=00000000-0000-0000-0000-000000000004
readonly BINARY=/work/mipsorcu-orchestrator

fail() { printf 'provider fixture failure: %s\n' "$1" >&2; exit 1; }

codex_jsonl() {
    local final_message=$1 escaped_message
    escaped_message=$(printf '%s' "$final_message" | sed 's/"/\\"/g')
    printf '%s\n' \
        '{"type":"thread.started","thread_id":"00000000-0000-0000-0000-000000000005"}' \
        '{"type":"turn.started"}'
    printf '{"type":"item.completed","item":{"type":"agent_message","text":"%s"}}\n' "$escaped_message"
    printf '%s\n' '{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":2}}'
}

check_environment() {
    local runtime=$1 workdir=$2
    [[ "$PWD" == "$workdir" && "$HOME" == "$runtime" && "$TMPDIR" == "$runtime" ]] || exit 90
    [[ "$PATH" == /usr/local/bin:/usr/bin:/bin ]] || exit 91
    [[ -z "${FIXTURE_CANARY+x}" && -z "${OPENAI_API_KEY+x}" && -z "${CODEX_API_KEY+x}" ]] || exit 92
    [[ -z "${ANTHROPIC_API_KEY+x}" && -z "${DEEPSEEK_API_KEY+x}" ]] || exit 93
}

fake_provider() {
    local provider=${0##*/} runtime arg mode task operation invocation session workdir stage final_message
    if [[ "$provider" == dsh ]]; then runtime="$ROOT/deepseek"; else runtime="$ROOT/$provider"; fi
    printf '%s\n' "$provider $*" >> "$FIXTURE_TMP/calls"
    case "$provider" in
        codex)
            if [[ "${6:-}" == workspace-write ]]; then workdir=/workspace; stage=implement; else workdir=/source; stage=plan; fi
            check_environment "$runtime" "$workdir"
            [[ "$CODEX_HOME" == "$runtime" ]] || exit 94
            if [[ "$stage" == implement ]]; then
                local -a expected=(exec --json --ephemeral --ignore-user-config --sandbox workspace-write --skip-git-repo-check --output-schema "$runtime/output-schema.json" --output-last-message "$runtime/final-$INVOCATION_ID.json" -)
            else
                local -a expected=(exec --json --ephemeral --ignore-user-config --sandbox read-only --skip-git-repo-check --output-schema "$runtime/output-schema.json" --output-last-message "$runtime/final-$INVOCATION_ID.json" -)
            fi
            [[ "$#" == "${#expected[@]}" ]] || exit 95
            local i=0; for arg in "$@"; do [[ "$arg" == "${expected[$i]}" ]] || exit 96; i=$((i + 1)); done
            cat > "$FIXTURE_TMP/stdin-codex"
            grep -Fq "Invocation ID: $INVOCATION_ID" "$FIXTURE_TMP/stdin-codex" || exit 97
            grep -Fq "Task ID: $TASK_ID" "$FIXTURE_TMP/stdin-codex" || exit 97
            grep -Fq "Operation ID: $OPERATION_ID" "$FIXTURE_TMP/stdin-codex" || exit 97
            grep -Fq "Stage: $stage" "$FIXTURE_TMP/stdin-codex" || exit 97
            [[ -s "$runtime/output-schema.json" ]] || exit 98
            mode=$(sed -n 's/.*fixture prompt codex \([a-z]*\).*/\1/p' "$FIXTURE_TMP/stdin-codex")
            if [[ "$stage" == implement ]]; then
                local -a workspace_entries
                shopt -s nullglob dotglob
                workspace_entries=(/workspace/*)
                ! grep -Fq '"plan"' "$runtime/output-schema.json" || exit 98
                if printf 'synthetic source write probe\n' > /source/.mipsorcu-write-probe 2>/dev/null; then
                    rm -f /source/.mipsorcu-write-probe
                    exit 98
                fi
                if [[ "$mode" == normal ]]; then
                    [[ "${#workspace_entries[@]}" == 0 ]] || exit 98
                elif [[ "$mode" == artifact ]]; then
                    [[ "${#workspace_entries[@]}" == 1 && "${workspace_entries[0]}" == /workspace/mipsorcu-source-fixture.txt ]] || exit 98
                    printf 'mipsorcu provider source fixture\n' > "$FIXTURE_TMP/expected-source"
                    cmp -s "$FIXTURE_TMP/expected-source" /source/mipsorcu-source-fixture.txt || exit 98
                    cmp -s "$FIXTURE_TMP/expected-source" /workspace/mipsorcu-source-fixture.txt || exit 98
                else
                    exit 99
                fi
                printf 'mipsorcu offline implement fixture\n' > /workspace/mipsorcu-implement-probe.txt
                if [[ "$mode" == artifact ]]; then
                    cmp -s "$FIXTURE_TMP/expected-source" /source/mipsorcu-source-fixture.txt || exit 98
                    cmp -s "$FIXTURE_TMP/expected-source" /workspace/mipsorcu-source-fixture.txt || exit 98
                fi
                final_message="{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"completed\"}"
            else
                if [[ "$mode" == nonzero ]]; then printf 'synthetic codex nonzero\n'; printf 'synthetic stderr\n' >&2; exit 23; fi
                if [[ "$mode" == oversized ]]; then head -c 1048577 /dev/zero; exit 0; fi
                [[ "$mode" == normal ]] || exit 99
                final_message="{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"completed\",\"plan\":{\"requirements\":[\"synthetic requirement\"],\"steps\":[\"synthetic step\"]}}"
            fi
            codex_jsonl "$final_message"
            printf '%s' "$final_message" > "$runtime/final-$INVOCATION_ID.json"
            printf 'synthetic stderr\n' >&2
            ;;
        claude)
            check_environment "$runtime" /source
            [[ "$CLAUDE_CONFIG_DIR" == "$runtime" ]] || exit 100
            local -a expected=(-p --restricted --safe-mode --no-session-persistence --session-id "$SESSION_ID" --strict-mcp-config --permission-mode plan --permission-prompts none --tools Read,Grep,Glob --output-format json --json-schema)
            [[ "$#" == "$(( ${#expected[@]} + 1 ))" ]] || exit 101
            local i=0; for arg in "${@:1:${#expected[@]}}"; do [[ "$arg" == "${expected[$i]}" ]] || exit 102; i=$((i + 1)); done
            [[ "${!#}" == '{"type":"object","properties":{"task_id":{"type":"string"},"operation_id":{"type":"string"},"invocation_id":{"type":"string"},"outcome":{"type":"string","enum":["approved","changes_requested"]},"findings":{"type":"array","items":{"type":"string","maxLength":2048},"maxItems":32}},"required":["task_id","operation_id","invocation_id","outcome","findings"],"additionalProperties":false}' ]] || exit 103
            cat > "$FIXTURE_TMP/stdin-claude"
            grep -Fq "Invocation ID: $INVOCATION_ID" "$FIXTURE_TMP/stdin-claude" || exit 104
            mode=$(sed -n 's/.*fixture prompt claude \([a-z]*\).*/\1/p' "$FIXTURE_TMP/stdin-claude")
            if [[ "$mode" == malformed ]]; then printf '{'; exit 0; fi
            if [[ "$mode" == oversized ]]; then head -c 1048577 /dev/zero; exit 0; fi
            [[ "$mode" == normal ]] || exit 105
            printf '%s\n' "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"session_id\":\"$SESSION_ID\",\"structured_output\":{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"approved\",\"findings\":[]},\"modelUsage\":{\"synthetic-model\":{\"inputTokens\":1,\"outputTokens\":2,\"cacheReadInputTokens\":0,\"cacheCreationInputTokens\":0}}}"
            printf 'synthetic stderr\n' >&2
            ;;
        dsh)
            check_environment "$runtime" /source
            [[ "$DSH_HOME" == "$runtime" ]] || exit 106
            if [[ "$#" == 1 && "$1" == --version ]]; then
                [[ /dev/stdin -ef /dev/null ]] || exit 106
                if [[ -e "$FIXTURE_TMP/reject-deepseek-version" ]]; then printf '0.2.2-rc.4\n'; else printf '0.2.2-rc.5\n'; fi
                exit 0
            fi
            [[ "$#" == 3 && "$1" == --profile && "$2" == headless && "$3" == --json ]] || exit 107
            cat > "$FIXTURE_TMP/stdin-dsh"
            task=$(sed -n 's/.*"task_id":"\([^"]*\)".*/\1/p' "$FIXTURE_TMP/stdin-dsh")
            operation=$(sed -n 's/.*"operation_id":"\([^"]*\)".*/\1/p' "$FIXTURE_TMP/stdin-dsh")
            invocation=$(sed -n 's/.*"invocation_id":"\([^"]*\)".*/\1/p' "$FIXTURE_TMP/stdin-dsh")
            [[ "$task" == "$TASK_ID" && "$operation" == "$OPERATION_ID" && "$invocation" == "$INVOCATION_ID" ]] || exit 108
            grep -Fq 'fixture prompt deepseek normal' "$FIXTURE_TMP/stdin-dsh" || exit 109
            local port task_prompt
            port=$(cat "$FIXTURE_TMP/experiential-port")
            task_prompt=$(sed -n 's/.*"prompt":"\([^"]*\)".*/\1/p' "$FIXTURE_TMP/stdin-dsh")
            [[ "$task_prompt" == 'fixture prompt deepseek normal' ]] || exit 109
            printf '{"model":"deepseek-plan-fixture","messages":[{"role":"system","content":"Synthetic planner"},{"role":"user","content":"%s"}],"stream":true,"max_tokens":1024}' "$task_prompt" \
                | "$BINARY" offline-experiential-plan-transport "$port" > "$FIXTURE_TMP/experiential-response" || exit 109
            grep -Fxq 'data: [DONE]' "$FIXTURE_TMP/experiential-response" || exit 109
            [[ -s "$FIXTURE_TMP/experiential-verified" ]] || exit 109
            session="session-$INVOCATION_ID"
            printf '%s\n' \
                "{\"type\":\"session\",\"sessionId\":\"$session\",\"cwd\":\"/source\"}" \
                '{"type":"status","phase":"turn_start","turn":1}' \
                '{"type":"status","phase":"step_start","turn":1,"step":1}' \
                '{"type":"status","phase":"step_end","turn":1,"step":1,"usage":{"inputTokens":1,"outputTokens":2,"totalTokens":3}}' \
                '{"type":"status","phase":"turn_end","turn":1,"reason":{"kind":"completed"}}' \
                "{\"type\":\"final\",\"sessionId\":\"$session\",\"reason\":{\"kind\":\"completed\"},\"text\":\"{\\\"stage\\\":\\\"plan\\\",\\\"task_id\\\":\\\"$TASK_ID\\\",\\\"operation_id\\\":\\\"$OPERATION_ID\\\",\\\"invocation_id\\\":\\\"$INVOCATION_ID\\\",\\\"attempt\\\":0,\\\"outcome\\\":\\\"planned\\\",\\\"requirements\\\":[\\\"synthetic requirement\\\"],\\\"steps\\\":[\\\"synthetic step\\\"]}\"}"
            printf 'synthetic stderr\n' >&2
            ;;
        *) exit 110 ;;
    esac
}

write_input() {
    local file=$1 role=$2 stage=$3 prompt=$4
    printf 'Task ID: %s\nOperation ID: %s\nInvocation ID: %s\nRole: %s\nStage: %s\nAttempt: 0\nSynthetic fixture instructions.\n\n%s' \
        "$TASK_ID" "$OPERATION_ID" "$INVOCATION_ID" "$role" "$stage" "$prompt" > "$file"
}

invoke() {
    local mode=$1 argument=$2 input=$3 output=$4 error=$5; shift 5
    if [[ "$argument" == - ]]; then
        env "$@" "$BINARY" "$mode" < "$input" > "$output" 2> "$error"
    else
        env "$@" "$BINARY" "$mode" "$argument" < "$input" > "$output" 2> "$error"
    fi
}

start_experiential_fixture() {
    cat > "$FIXTURE_TMP/experiential-listener.pl" <<'PERL'
use strict;
use warnings;
use IO::Socket::INET;

my ($port_path, $verified_path) = @ARGV;
my $listener = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    LocalPort => 0,
    Listen => 1,
    ReuseAddr => 1,
) or die "fixture listener unavailable\n";
open my $port_file, '>', $port_path or die "fixture port file unavailable\n";
print {$port_file} $listener->sockport or die "fixture port write failed\n";
close $port_file or die "fixture port close failed\n";

local $SIG{ALRM} = sub { die "fixture request timed out\n" };
alarm 12;
my $client = $listener->accept or die "fixture accept failed\n";
binmode $client;
my $headers = '';
while (index($headers, "\r\n\r\n") < 0) {
    length($headers) < 8192 or die "fixture headers too large\n";
    my $byte = '';
    read($client, $byte, 1) == 1 or die "fixture headers incomplete\n";
    $headers .= $byte;
}
my ($request_line, $header_block) = split /\r\n/, $headers, 2;
$request_line eq 'POST /v1/chat/completions HTTP/1.1' or die "fixture request target mismatch\n";
my %header;
for my $line (split /\r\n/, $header_block) {
    last if $line eq '';
    my ($name, $value) = split /:\s*/, $line, 2;
    defined $value or die "fixture malformed header\n";
    $header{lc $name} = $value;
}
!exists $header{authorization} or die "fixture received authorization\n";
($header{'x-explabs-storage'} // '') eq 'none' or die "fixture storage header mismatch\n";
($header{'content-type'} // '') =~ m{\Aapplication/json(?:\s*;|\z)}i or die "fixture content type mismatch\n";
($header{'transfer-encoding'} // '') eq '' or die "fixture unexpected transfer encoding\n";
my $length = $header{'content-length'};
defined $length && $length =~ /\A[0-9]{1,6}\z/ && $length <= 131072
    or die "fixture content length invalid\n";
my $body = '';
while (length($body) < $length) {
    my $read = read($client, my $chunk, $length - length($body));
    defined $read && $read > 0 or die "fixture request body incomplete\n";
    $body .= $chunk;
}
my $expected = '{"gateway":{"retry":{"backoff":{"type":"none"},"max_attempts_per_route":1,"max_total_attempts":1},"routing":{"allow_fallbacks":false,"route_id":"rt_offline_plan_fixture"}},"max_tokens":256,"messages":[{"content":"Synthetic planner","role":"system"},{"content":"fixture prompt deepseek normal","role":"user"}],"model":"deepseek-plan-fixture","stream":true,"stream_options":{"include_usage":true}}';
$body eq $expected or die "fixture request body mismatch\n";
open my $verified, '>', $verified_path or die "fixture verification marker unavailable\n";
print {$verified} "verified\n";
close $verified or die "fixture verification marker close failed\n";
my $reply = "data: {\"choices\":[],\"usage\":{\"total_tokens\":5}}\n\ndata: [DONE]\n\n";
print {$client} "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: "
    . length($reply) . "\r\nConnection: close\r\n\r\n" . $reply
    or die "fixture response write failed\n";
close $client;
alarm 0;
PERL
    perl "$FIXTURE_TMP/experiential-listener.pl" \
        "$FIXTURE_TMP/experiential-port" "$FIXTURE_TMP/experiential-verified" \
        > "$FIXTURE_TMP/experiential-listener.stdout" 2> "$FIXTURE_TMP/experiential-listener.stderr" &
    EXPERIENTIAL_LISTENER_PID=$!
    for _ in {1..100}; do
        [[ -s "$FIXTURE_TMP/experiential-port" ]] && return 0
        kill -0 "$EXPERIENTIAL_LISTENER_PID" 2>/dev/null || fail 'Experiential fixture listener stopped before binding'
        sleep 0.02
    done
    fail 'Experiential fixture listener did not bind in time'
}

reset_runtime() { rm -rf "$ROOT/$1"; mkdir -m 700 "$ROOT/$1"; }

check_codex_frame() {
    local output=$1 expected_stdout=$2 expected_final=$3 error=$4 stdout_len final_len hex
    stdout_len=$(wc -c < "$expected_stdout" | tr -d ' ')
    final_len=$(wc -c < "$expected_final" | tr -d ' ')
    hex=$(printf '%08x%08x' "$stdout_len" "$final_len")
    printf 'MIPCOD01' > "$FIXTURE_TMP/expected-header"
    printf '%b' "\\x${hex:0:2}\\x${hex:2:2}\\x${hex:4:2}\\x${hex:6:2}\\x${hex:8:2}\\x${hex:10:2}\\x${hex:12:2}\\x${hex:14:2}" >> "$FIXTURE_TMP/expected-header"
    dd if="$output" of="$FIXTURE_TMP/header" bs=16 count=1 status=none
    cmp -s "$FIXTURE_TMP/expected-header" "$FIXTURE_TMP/header" || fail 'Codex frame header mismatch'
    [[ "$(wc -c < "$output" | tr -d ' ')" == "$((16 + stdout_len + final_len))" ]] || fail 'Codex frame length mismatch'
    dd if="$output" of="$FIXTURE_TMP/actual-stdout" bs=1 skip=16 count="$stdout_len" status=none
    dd if="$output" of="$FIXTURE_TMP/actual-final" bs=1 skip=$((16 + stdout_len)) count="$final_len" status=none
    cmp -s "$expected_stdout" "$FIXTURE_TMP/actual-stdout" || fail 'Codex JSONL framing mismatch'
    cmp -s "$expected_final" "$FIXTURE_TMP/actual-final" || fail 'Codex final message mismatch'
    [[ ! -s "$error" ]] || fail 'Codex stderr escaped'
}

driver() {
    local output error input expected mode calls_before
    EXPERIENTIAL_LISTENER_PID=
    [[ -x "$BINARY" && -d "$ROOT" && ! -e "$FIXTURE_TMP" ]] || fail 'fixture mount or tmpfs invalid'
    mkdir -m 700 "$FIXTURE_TMP"
    trap 'if [[ -n "$EXPERIENTIAL_LISTENER_PID" ]]; then kill "$EXPERIENTIAL_LISTENER_PID" 2>/dev/null || true; wait "$EXPERIENTIAL_LISTENER_PID" 2>/dev/null || true; fi; rm -rf "$FIXTURE_TMP" "$ROOT/codex" "$ROOT/claude" "$ROOT/deepseek" "$ROOT/start-gate"' EXIT
    output="$FIXTURE_TMP/output"; error="$FIXTURE_TMP/error"; input="$FIXTURE_TMP/input"

    # Closed common gate rejects before any CLI launcher is called.
    printf 'synthetic closed-gate probe\n' | env FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic \
        "$BINARY" offline-codex-plan-worker "$INVOCATION_ID" > "$output" 2> "$error" && fail 'closed gate passed'
    [[ ! -e "$FIXTURE_TMP/calls" && ! -s "$output" ]] || fail 'closed gate reached a provider or emitted output'
    [[ "$(cat "$error")" == 'error: start gate unavailable' ]] || fail 'closed gate error was not the static expected error'
    printf 1 > "$ROOT/start-gate"

    reset_runtime codex
    write_input "$input" implementer plan 'fixture prompt codex normal'
    invoke offline-codex-plan-worker "$INVOCATION_ID" "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic CODEX_API_KEY=synthetic || fail 'Codex launcher rejected the valid fixture'
    cmp -s "$input" "$FIXTURE_TMP/stdin-codex" || fail 'Codex stdin changed across launcher boundary'
    printf '%s' "{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"completed\",\"plan\":{\"requirements\":[\"synthetic requirement\"],\"steps\":[\"synthetic step\"]}}" > "$FIXTURE_TMP/expected-final"
    codex_jsonl "$(cat "$FIXTURE_TMP/expected-final")" > "$FIXTURE_TMP/expected-stdout"
    check_codex_frame "$output" "$FIXTURE_TMP/expected-stdout" "$FIXTURE_TMP/expected-final" "$error"

    for mode in nonzero oversized; do
        reset_runtime codex; write_input "$input" implementer plan "fixture prompt codex $mode"
        if invoke offline-codex-plan-worker "$INVOCATION_ID" "$input" "$output" "$error" FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic CODEX_API_KEY=synthetic; then fail "Codex $mode accepted"; fi
        [[ ! -s "$output" ]] || fail "Codex $mode leaked partial output"
        if [[ "$mode" == nonzero ]]; then expected='error: provider exited unsuccessfully'; else expected='error: provider output failed'; fi
        [[ "$(cat "$error")" == "$expected" ]] || fail "Codex $mode returned an unexpected error"
    done

    [[ -d /workspace ]] || fail 'Codex Implement tmpfs workspace is missing'
    reset_runtime codex
    printf 'synthetic stale workspace entry\n' > /workspace/mipsorcu-stale-probe.txt
    write_input "$input" implementer implement 'fixture prompt codex normal'
    calls_before=$(wc -l < "$FIXTURE_TMP/calls" | tr -d ' ')
    if invoke offline-codex-implement-worker "$INVOCATION_ID" "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic CODEX_API_KEY=synthetic; then
        fail 'Codex Implement accepted a nonempty workspace'
    fi
    [[ ! -s "$output" && "$(cat "$error")" == 'error: probe workspace not empty' ]] || fail 'Codex Implement nonempty-workspace error mismatch'
    [[ "$(wc -l < "$FIXTURE_TMP/calls" | tr -d ' ')" == "$calls_before" ]] || fail 'Codex ran with a nonempty workspace'
    rm -f /workspace/mipsorcu-stale-probe.txt

    reset_runtime codex
    invoke offline-codex-implement-worker "$INVOCATION_ID" "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic CODEX_API_KEY=synthetic || fail 'Codex Implement launcher rejected the valid fixture'
    cmp -s "$input" "$FIXTURE_TMP/stdin-codex" || fail 'Codex Implement stdin changed across launcher boundary'
    printf '%s' "{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"completed\"}" > "$FIXTURE_TMP/expected-final"
    codex_jsonl "$(cat "$FIXTURE_TMP/expected-final")" > "$FIXTURE_TMP/expected-stdout"
    check_codex_frame "$output" "$FIXTURE_TMP/expected-stdout" "$FIXTURE_TMP/expected-final" "$error"
    printf 'mipsorcu offline implement fixture\n' > "$FIXTURE_TMP/expected-workspace-file"
    cmp -s "$FIXTURE_TMP/expected-workspace-file" /workspace/mipsorcu-implement-probe.txt || fail 'Codex Implement workspace artifact mismatch'

    printf 'mipsorcu provider source fixture\n' > "$FIXTURE_TMP/expected-source"
    cmp -s "$FIXTURE_TMP/expected-source" /source/mipsorcu-source-fixture.txt || fail 'Codex artifact source fixture missing or changed before launch'
    reset_runtime codex
    rm -f /workspace/mipsorcu-implement-probe.txt
    cp /source/mipsorcu-source-fixture.txt /workspace/mipsorcu-source-fixture.txt
    write_input "$input" implementer implement 'fixture prompt codex artifact'
    invoke offline-codex-implement-artifact-worker "$INVOCATION_ID" "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic OPENAI_API_KEY=synthetic CODEX_API_KEY=synthetic || fail 'Codex artifact launcher rejected the seeded workspace'
    cmp -s "$input" "$FIXTURE_TMP/stdin-codex" || fail 'Codex artifact stdin changed across launcher boundary'
    codex_jsonl "$(cat "$FIXTURE_TMP/expected-final")" > "$FIXTURE_TMP/expected-stdout"
    check_codex_frame "$output" "$FIXTURE_TMP/expected-stdout" "$FIXTURE_TMP/expected-final" "$error"
    printf 'mipsorcu offline implement fixture\n' > "$FIXTURE_TMP/expected-workspace-file"
    cmp -s "$FIXTURE_TMP/expected-workspace-file" /workspace/mipsorcu-implement-probe.txt || fail 'Codex artifact workspace output mismatch'
    cmp -s "$FIXTURE_TMP/expected-source" /workspace/mipsorcu-source-fixture.txt || fail 'Codex artifact changed the seeded source copy'
    cmp -s "$FIXTURE_TMP/expected-source" /source/mipsorcu-source-fixture.txt || fail 'Codex artifact changed the read-only source'

    reset_runtime claude; write_input "$input" reviewer review 'fixture prompt claude normal'
    invoke offline-claude-review-worker "$SESSION_ID" "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic ANTHROPIC_API_KEY=synthetic || fail 'Claude launcher rejected the valid fixture'
    cmp -s "$input" "$FIXTURE_TMP/stdin-claude" || fail 'Claude stdin changed across launcher boundary'
    expected="{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"session_id\":\"$SESSION_ID\",\"structured_output\":{\"task_id\":\"$TASK_ID\",\"operation_id\":\"$OPERATION_ID\",\"invocation_id\":\"$INVOCATION_ID\",\"outcome\":\"approved\",\"findings\":[]},\"modelUsage\":{\"synthetic-model\":{\"inputTokens\":1,\"outputTokens\":2,\"cacheReadInputTokens\":0,\"cacheCreationInputTokens\":0}}}"
    [[ "$(cat "$output")" == "$expected" && ! -s "$error" ]] || fail 'Claude result or stderr boundary mismatch'
    for mode in malformed oversized; do
        reset_runtime claude; write_input "$input" reviewer review "fixture prompt claude $mode"
        if invoke offline-claude-review-worker "$SESSION_ID" "$input" "$output" "$error" FIXTURE_CANARY=synthetic ANTHROPIC_API_KEY=synthetic; then fail "Claude $mode accepted"; fi
        [[ ! -s "$output" ]] || fail "Claude $mode leaked output"
        if [[ "$mode" == malformed ]]; then expected='error: provider output invalid'; else expected='error: provider output failed'; fi
        [[ "$(cat "$error")" == "$expected" ]] || fail "Claude $mode returned an unexpected error"
    done

    reset_runtime deepseek
    start_experiential_fixture
    printf '{"protocol":"mipsorcu.deepseek.v1","invocation":{"task_id":"%s","operation_id":"%s","invocation_id":"%s","stage":"plan","attempt":0},"task":{"prompt":"fixture prompt deepseek normal"},"instructions":"synthetic fixture instructions"}' "$TASK_ID" "$OPERATION_ID" "$INVOCATION_ID" > "$input"
    invoke offline-deepseek-plan-worker - "$input" "$output" "$error" \
        FIXTURE_CANARY=synthetic DEEPSEEK_API_KEY=synthetic || fail 'DeepSeek launcher rejected the valid fixture'
    cmp -s "$input" "$FIXTURE_TMP/stdin-dsh" || fail 'DeepSeek stdin changed across launcher boundary'
    grep -Fq '"type":"session"' "$output" || fail 'DeepSeek session framing missing'
    grep -Fq '"phase":"turn_end","turn":1,"reason":{"kind":"completed"}' "$output" || fail 'DeepSeek terminal status missing'
    grep -Fq "\\\"invocation_id\\\":\\\"$INVOCATION_ID\\\"" "$output" || fail 'DeepSeek invocation binding missing'
    [[ "$(wc -l < "$output" | tr -d ' ')" == 6 ]] || fail 'DeepSeek JSONL line framing mismatch'
    [[ ! -s "$error" ]] || fail 'DeepSeek stderr escaped'
    wait "$EXPERIENTIAL_LISTENER_PID" || fail 'Experiential fixture listener rejected the wire request'
    [[ ! -s "$FIXTURE_TMP/experiential-listener.stderr" ]] || fail 'Experiential fixture listener reported an error'
    grep -Fxq 'verified' "$FIXTURE_TMP/experiential-verified" || fail 'Experiential wire request was not verified'

    reset_runtime deepseek; : > "$FIXTURE_TMP/calls"; : > "$FIXTURE_TMP/reject-deepseek-version"
    if invoke offline-deepseek-plan-worker - "$input" "$output" "$error" FIXTURE_CANARY=synthetic DEEPSEEK_API_KEY=synthetic; then fail 'unsupported DeepSeek version accepted'; fi
    [[ "$(wc -l < "$FIXTURE_TMP/calls" | tr -d ' ')" == 1 ]] || fail 'DeepSeek launched after version rejection'
    [[ ! -s "$output" && "$(cat "$error")" == 'error: unsupported provider version' ]] || fail 'DeepSeek version rejection leaked output or returned an unexpected error'
    printf '%s\n' 'Isolated offline provider launcher fixtures passed'
}

case "${0##*/}" in
    codex|claude|dsh) fake_provider "$@" ;;
    *) driver ;;
esac
