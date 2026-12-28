#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Offline opt-in build/guard test. No network, clock changes or NTP.
set -euo pipefail
if [[ $# -ne 2 ]]; then
    echo "usage: $0 <authenticated-chrony-4.9.tar.gz> <built-mipsorcu-orchestrator>" >&2
    exit 2
fi
vendor="$(cd "$(dirname "$0")/.." && pwd -P)"
archive="$(realpath "$1")"
renderer="$(realpath "$2")"
[[ -f "$archive" && -x "$renderer" ]]
# This exact checksum is supplemental to the independently checked upstream
# release signature. No download is performed by this test.
printf '%s  %s\n' 4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0 "$archive" | sha256sum -c -
work="$(mktemp -d "$(pwd -P)/.nts-vendor-test.XXXXXX")"
cleanup() {
    # Only the single directory returned by mktemp for this invocation.
    [[ -d "$work" && ! -L "$work" && "$(basename "$work")" == .nts-vendor-test.* ]] && rm -r -- "$work"
}
trap cleanup EXIT
chmod 700 "$work"
cd "$work"
mkdir -m 700 fixtures
# Disposable synthetic keys and certificates only; never use real secrets.
# Operators A/B deliberately share a root, but have distinct leaf keys.
umask 077
for root in ab c; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Fixture $root Root" \
       -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
       -keyout "fixtures/$root-root.key" -out "fixtures/$root-root.pem" >/dev/null 2>&1
done
for op in a b c; do
    root=ab
    [[ "$op" == c ]] && root=c
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=Fixture $op CA" \
       -keyout "fixtures/$op-ca.key" -out "fixtures/$op-ca.csr" >/dev/null 2>&1
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > fixtures/ca.ext
    openssl x509 -req -in "fixtures/$op-ca.csr" -CA "fixtures/$root-root.pem" \
       -CAkey "fixtures/$root-root.key" -CAcreateserial -days 2 -extfile fixtures/ca.ext \
       -out "fixtures/$op-ca.pem" >/dev/null 2>&1
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=ke.$op.example" \
       -keyout "fixtures/$op-leaf.key" -out "fixtures/$op-leaf.csr" >/dev/null 2>&1
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:ke.%s.example\n' "$op" > fixtures/leaf.ext
    openssl x509 -req -in "fixtures/$op-leaf.csr" -CA "fixtures/$op-ca.pem" \
       -CAkey "fixtures/$op-ca.key" -CAcreateserial -days 1 -extfile fixtures/leaf.ext \
       -out "fixtures/$op-leaf.pem" >/dev/null 2>&1
    openssl x509 -in "fixtures/$op-leaf.pem" -outform DER -out "fixtures/$op-leaf.der"
    openssl x509 -in "fixtures/$op-ca.pem" -outform DER -out "fixtures/$op-ca.der"
    openssl x509 -in "fixtures/$op-leaf.pem" -pubkey -noout | openssl pkey -pubin -outform DER > "fixtures/$op-spki.der"
done
# Validly signed certificate with the same A key but the wrong hostname.
# This isolates hostname confirmation from the separate SPKI requirement.
openssl req -new -key fixtures/a-leaf.key -subj '/CN=wrong.example' \
    -out fixtures/a-wrong-host.csr >/dev/null 2>&1
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:wrong.example\n' > fixtures/wrong-host.ext
openssl x509 -req -in fixtures/a-wrong-host.csr -CA fixtures/a-ca.pem \
    -CAkey fixtures/a-ca.key -CAcreateserial -days 1 -extfile fixtures/wrong-host.ext \
    -out fixtures/a-wrong-host.pem >/dev/null 2>&1
openssl x509 -in fixtures/a-wrong-host.pem -outform DER -out fixtures/a-wrong-host.der
openssl x509 -in fixtures/a-wrong-host.pem -pubkey -noout | openssl pkey -pubin -outform DER > fixtures/a-wrong-host-spki.der
cmp fixtures/a-spki.der fixtures/a-wrong-host-spki.der
cat fixtures/a-ca.pem fixtures/ab-root.pem > fixtures/cert1.pem
cat fixtures/b-ca.pem fixtures/ab-root.pem > fixtures/cert2.pem
cat fixtures/c-ca.pem fixtures/c-root.pem > fixtures/cert3.pem
python3 - <<'PY'
from pathlib import Path
import hashlib, json
operators = []
for i, op in enumerate("abc", 1):
    operators.append(dict(
        operator_id=op, ke_hostname=f"ke.{op}.example",
        ke_endpoint=f"192.0.2.{i}:4460",
        ntp_hostname=f"ke.{op}.example", ntp_endpoint=f"192.0.2.{i}:123",
        certificate_set_sha3=hashlib.sha3_256(Path(f"fixtures/cert{i}.pem").read_bytes()).hexdigest(),
        leaf_spki_sha3=hashlib.sha3_256(Path(f"fixtures/{op}-spki.der").read_bytes()).hexdigest(),
    ))
raw = json.dumps(dict(version=1,purpose="native_nts_peer_enrollment",operators=operators),sort_keys=True,separators=(",", ":")).encode()
p = Path("fixtures/enrollment.json")
p.write_bytes(raw)
p.chmod(0o600)
Path("fixtures/enrollment.sha3").write_text(hashlib.sha3_256(raw).hexdigest()+"\n")
PY
tar xzf "$archive"
(
    cd chrony-4.9
    patch --batch --forward --fuzz=0 -p1 < "$vendor/chrony-4.9-fixed-peer-spki.patch"
)
digest="$(cat fixtures/enrollment.sha3)"
# Self-computed pin is appropriate for this synthetic fixture only.
"$renderer" render-native-nts-spki-table "$work/fixtures/enrollment.json" "$digest" \
    > chrony-4.9/mipsorcu_nts_spki_pins.inc
if "$renderer" render-native-nts-spki-table "$work/fixtures/enrollment.json" \
    "$(printf '%064d' 1)" > fixtures/refused.out 2>/dev/null; then
    echo "Wrong independent pin accepted" >&2
    exit 1
fi
[[ ! -s fixtures/refused.out ]]
(
    cd chrony-4.9
    ./configure > configure-test.log
    make -j2 > build-test.log
    ./chronyd -v
)
# Actual patched object and real GnuTLS key operations. The post-handshake
# test substitutes only the handshake result, ALPN/status and peer input;
# no call creates a socket or contacts a remote service.
cc -O2 -Wall -Wextra -Werror -Ichrony-4.9 "$vendor/tests/peer-key.c" \
    $(pkg-config --cflags --libs gnutls) -o peer-key
cc -O2 -Wall -Wextra -Werror -Ichrony-4.9 "$vendor/tests/tls-guards.c" \
    chrony-4.9/tls_gnutls.o $(pkg-config --cflags --libs gnutls) -o tls-guards
cc -O2 -Wall -Wextra -Werror -Ichrony-4.9 "$vendor/tests/post-handshake.c" \
    chrony-4.9/tls_gnutls.o $(pkg-config --cflags --libs gnutls) \
    -Wl,--wrap=gnutls_handshake,--wrap=gnutls_alpn_get_selected_protocol,--wrap=gnutls_session_get_verify_cert_status,--wrap=gnutls_protocol_get_version,--wrap=gnutls_certificate_get_peers,--wrap=gnutls_session_is_resumed,--wrap=gnutls_certificate_type_get2 -o post-handshake
for op in a b c; do
    ./peer-key "ke.$op.example" "fixtures/$op-leaf.der" yes
    ./peer-key "ke.$op.example" "fixtures/$op-ca.der" no
    ./peer-key wrong.example "fixtures/$op-leaf.der" no
done
./peer-key ke.a.example fixtures/b-leaf.der no
./peer-key ke.b.example fixtures/a-leaf.der no
./peer-key ke.a.example fixtures/a-wrong-host.der no
./tls-guards
./post-handshake
# Compiler must reject absent or non-three-entry table; create only
# alternative test copies, never modify the successful build tree.
mkdir missing-table bad-table
cp chrony-4.9/mipsorcu_nts_spki.h missing-table/
cp chrony-4.9/mipsorcu_nts_spki.h bad-table/
head -n 3 chrony-4.9/mipsorcu_nts_spki_pins.inc > bad-table/mipsorcu_nts_spki_pins.inc
for path in missing-table bad-table; do
    if cc -O2 -Wall -Wextra -Werror -I"$path" "$vendor/tests/peer-key.c" \
        $(pkg-config --cflags --libs gnutls) -o "$path/should-not-build" > "$path/compiler.log" 2>&1; then
        echo "Invalid fixed table unexpectedly compiled" >&2
        exit 1
    fi
done
echo "35 vendor conditions, CLI wrong-pin rejection, and missing/two-row table negatives passed"
