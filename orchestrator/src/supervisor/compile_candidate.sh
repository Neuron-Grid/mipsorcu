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

mkdir -p /tmp/cargo
if [ -d /opt/mipsorcu/registry ]; then
    mkdir -p /tmp/cargo/registry
    cp -R /opt/mipsorcu/registry/. /tmp/cargo/registry/
fi

exec /usr/local/cargo/bin/cargo +1.95.0 check \
    --offline \
    --locked \
    --all-targets \
    --all-features \
    --manifest-path /source/Cargo.toml \
    >/dev/null 2>&1
