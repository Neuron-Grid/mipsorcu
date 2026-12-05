while [ ! -s /run/mipsorcu/start-gate ]; do
    sleep 0.02
done

if [ -e /source/.cargo/config ] || [ -L /source/.cargo/config ] ||
    [ -e /source/.cargo/config.toml ] || [ -L /source/.cargo/config.toml ]; then
    exit 125
fi

if [ ! -f /source/Cargo.toml ] || [ ! -f /source/Cargo.lock ]; then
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

if ! /usr/local/cargo/bin/cargo +1.95.0 fmt \
    --all \
    --manifest-path /source/Cargo.toml \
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

if ! RUST_TEST_THREADS=1 /usr/local/cargo/bin/cargo +1.95.0 test \
    --offline \
    --locked \
    --manifest-path /source/Cargo.toml \
    --jobs 1 \
    --quiet >/dev/null 2>&1; then
    exit 101
fi

exit 0
