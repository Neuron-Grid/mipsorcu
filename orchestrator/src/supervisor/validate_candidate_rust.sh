while [ ! -s /run/mipsorcu/start-gate ]; do
    sleep 0.02
done

git --no-lazy-fetch --version >/dev/null 2>&1 || exit 125

for cargo_config in \
    /source/.cargo/config \
    /source/.cargo/config.toml \
    /source/orchestrator/.cargo/config \
    /source/orchestrator/.cargo/config.toml; do
    if [ -e "$cargo_config" ] || [ -L "$cargo_config" ]; then
        exit 125
    fi
done

if [ ! -f /source/Cargo.toml ] || [ ! -f /source/Cargo.lock ] ||
    [ ! -f /source/orchestrator/Cargo.toml ] ||
    [ ! -f /source/orchestrator/Cargo.lock ]; then
    exit 125
fi

components="$(rustup component list --installed --toolchain 1.95.0 2>/dev/null)" || exit 125
printf '%s\n' "$components" | grep -q '^rustfmt-' || exit 125
printf '%s\n' "$components" | grep -q '^clippy-' || exit 125

mkdir -m 0700 /tmp/cargo || exit 125
if [ -d /opt/mipsorcu/registry ]; then
    mkdir -m 0700 /tmp/cargo/registry || exit 125
    cp -R /opt/mipsorcu/registry/. /tmp/cargo/registry/ || exit 125
fi

export CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

# cargo-fmt 1.95.0 omits signalled rustfmt children from its exit-code
# reduction. Record completed formatter invocations before candidate code can
# execute; the pinned parent prints one verbose command line per edition.
fmt_binary="$(rustup which --toolchain 1.95.0 rustfmt 2>/dev/null)" || exit 125
case "$fmt_binary" in
    /usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustfmt|\
    /usr/local/rustup/toolchains/1.95.0-aarch64-unknown-linux-gnu/bin/rustfmt) ;;
    *) exit 125 ;;
esac
[ -f "$fmt_binary" ] && [ -x "$fmt_binary" ] || exit 125
fmt_root=/tmp/mipsorcu-fmt
mkdir -m 0700 "$fmt_root" || exit 125
# An existing empty config selects the pinned rustfmt defaults and prevents
# candidate configuration discovery, including local dependencies.
fmt_config="$fmt_root/rustfmt.toml"
(umask 077; : > "$fmt_config") || exit 125
cat > "$fmt_root/guard" <<'RUSTFMT_GUARD' || exit 125
#!/bin/sh
# Only a completed rustfmt child can write a record. Its stdout and stderr
# cannot contribute to the parent's verbose-plan count.
status=0
"$MIPSORCU_RUSTFMT_BINARY" "$@" >/dev/null 2>&1 || status=$?
case "$status" in
    0|1)
        printf 'done %s\n' "$status" >> "$MIPSORCU_RUSTFMT_COMPLETED" || exit 125
        exit "$status"
        ;;
    *) exit 125 ;;
esac
RUSTFMT_GUARD
chmod 0700 "$fmt_root/guard" || exit 125

checked_fmt() {
    fmt_dir="$fmt_root/$1"
    shift
    # A missing config would otherwise be reported like a formatting failure.
    [ -f "$fmt_config" ] && [ ! -L "$fmt_config" ] && \
        [ -r "$fmt_config" ] && [ ! -s "$fmt_config" ] || return 125
    mkdir -m 0700 "$fmt_dir" || return 125
    (umask 077; : > "$fmt_dir/completed" && : > "$fmt_dir/planned") || return 125
    fmt_status=0
    RUSTFMT="$fmt_root/guard" MIPSORCU_RUSTFMT_BINARY="$fmt_binary" \
        MIPSORCU_RUSTFMT_COMPLETED="$fmt_dir/completed" \
        /usr/local/cargo/bin/cargo +1.95.0 fmt --verbose "$@" -- --check \
        --config-path "$fmt_config" > "$fmt_dir/planned" 2>/dev/null || fmt_status=$?
    planned="$(LC_ALL=C grep -c '^rustfmt --edition ' "$fmt_dir/planned")" || return 125
    completed="$(wc -l < "$fmt_dir/completed")" || return 125
    valid="$(LC_ALL=C grep -c -x -e 'done 0' -e 'done 1' "$fmt_dir/completed")" || return 125
    [ "$planned" -ge 1 ] && [ "$planned" -le 4 ] && \
        [ "$planned" -eq "$completed" ] && [ "$planned" -eq "$valid" ] || return 125
    # Unknown/missing/extra completions take precedence over a reported
    # formatting failure. A newline in a source path can only add plan lines.
    case "$fmt_status" in
        0)
            successful="$(LC_ALL=C grep -c -x 'done 0' "$fmt_dir/completed")" || return 125
            [ "$successful" -eq "$planned" ] || return 125
            return 0 ;;
        1)
            LC_ALL=C grep -q -x 'done 1' "$fmt_dir/completed" || return 125
            return 101 ;;
        *) return 125 ;;
    esac
}

# Finish formatting both crates before any build script, proc-macro or
# test from the candidate can execute. A successful fmt checks only the
# range selected by rustfmt: skip attributes, unexpanded macros and includes
# need not be formatted. The later checks still run arbitrary candidate code;
# their success is not independent proof of correctness.
checked_fmt root --all --manifest-path /source/Cargo.toml || exit "$?"
checked_fmt orchestrator --manifest-path /source/orchestrator/Cargo.toml || exit "$?"

if ! /usr/local/cargo/bin/cargo +1.95.0 clippy \
    --offline \
    --locked \
    --manifest-path /source/Cargo.toml \
    --all-targets \
    --all-features \
    --jobs 1 \
    -- -D warnings >/dev/null 2>&1; then
    exit 101
fi

if ! /usr/local/cargo/bin/cargo +1.95.0 clippy \
    --offline \
    --locked \
    --manifest-path /source/orchestrator/Cargo.toml \
    --all-targets \
    --all-features \
    --jobs 1 \
    -- -D warnings >/dev/null 2>&1; then
    exit 101
fi

if ! RUST_TEST_THREADS=1 /usr/local/cargo/bin/cargo +1.95.0 test \
    --offline \
    --locked \
    --manifest-path /source/Cargo.toml \
    --jobs 1 \
    --quiet >/dev/null 2>&1; then
    exit 101
fi

if ! RUST_TEST_THREADS=1 /usr/local/cargo/bin/cargo +1.95.0 test \
    --offline \
    --locked \
    --manifest-path /source/orchestrator/Cargo.toml \
    --jobs 1 \
    --quiet >/dev/null 2>&1; then
    exit 101
fi

exit 0
