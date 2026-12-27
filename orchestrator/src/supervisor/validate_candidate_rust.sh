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

# Finish formatting both crates before any build script, proc-macro or
# test from the candidate can execute. The later checks still run arbitrary
# candidate code; their success is not independent proof of correctness.
if ! /usr/local/cargo/bin/cargo +1.95.0 fmt \
    --all \
    --manifest-path /source/Cargo.toml \
    -- --check >/dev/null 2>&1; then
    exit 101
fi

if ! /usr/local/cargo/bin/cargo +1.95.0 fmt \
    --manifest-path /source/orchestrator/Cargo.toml \
    -- --check >/dev/null 2>&1; then
    exit 101
fi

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
