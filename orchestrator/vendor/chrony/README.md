# Fixed chrony 4.9 NTS collector build inputs

This directory contains a patch for the upstream GPL-2.0-only chrony 4.9
TLS implementation. It is a separate vendor build, not code linked into
the Apache-2.0 Rust orchestrator. The patch and its C glue are provided
under GPL-2.0-only; all upstream notices and the upstream COPYING file must
be retained with any resulting distribution. No chrony executable or
generated production enrollment table is checked into this repository.

## Independent enrollment before build

Choose three independent time-service operators and independently verify
the public NTS-KE host, exact TCP and negotiated NTP UDP endpoints, selected
certificate set and leaf public key. Each `leaf_spki_sha3` is SHA3-256 over
the DER SubjectPublicKeyInfo, not a certificate hash or the raw public key.
Select the enrollment file's expected SHA3-256 separately from its bytes.
The enrollment is a trust input, not proof of operator independence,
certificate revocation status, accuracy, host trust or execution permission.
Keep it in an operator-owned private directory.

Enrollment schema, with placeholder values (not a usable deployment):

```json
{
  "version": 1,
  "purpose": "native_nts_peer_enrollment",
  "operators": [
    {
      "operator_id": "source-a",
      "ke_hostname": "ke.a.example",
      "ke_endpoint": "192.0.2.1:4460",
      "ntp_hostname": "ntp.a.example",
      "ntp_endpoint": "192.0.2.2:123",
      "certificate_set_sha3": "<independent PEM bundle SHA3-256>",
      "leaf_spki_sha3": "<independent DER SPKI SHA3-256>"
    }
  ]
}
```

The array must contain exactly three entries; the two omitted entries must
have distinct operator identifiers, hostnames, addresses, certificate-set
hashes and SPKI hashes. A KE and NTP endpoint of a single operator may share
an address. No automatic discovery, DNS, key rotation or authorization is
performed by the renderer.

## Build, then bind final artifacts

1. In a disposable Linux build environment, obtain the upstream chrony
   4.9 release from the official provider, validate its release signature
   against an independently selected upstream key and its exact SHA-256
   `4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0`.
2. Apply `chrony-4.9-fixed-peer-spki.patch` to a fresh copy of the
   authenticated source. The generated initializer file is intentionally
   absent, so the patched TLS build without the enrollment fails. Render it
   only using the independently selected enrollment:
   ```sh
   mipsorcu-orchestrator render-native-nts-spki-table \
     /absolute/private/enrollment.json "$INDEPENDENT_ENROLLMENT_SHA3" \
     > chrony-4.9/mipsorcu_nts_spki_pins.inc
   ```
   A failed renderer or build invalidates the result; never reuse partially
   written output.
3. Build with required NTS, platform-specific isolation support, verified
   dependency inputs and fixed build flags. Preserve the complete source
   and build records. A syntax check or a reported version does not
   establish deployment qualification.
4. Construct a separately pinned final collector descriptor (version 2,
   purpose `native_nts_collector`) containing `chrony_version: "4.9"`,
   `chrony_release_sha256`, `chrony_patch_sha3`, `enrollment_sha3`,
   `spki_table_sha3`, `chronyd_sha3` and `chronyc_sha3`. All hash fields
   except the release SHA-256 are SHA3-256 over exact artifact bytes.
   The Rust parser compares the release, embedded vendor patch and
   deterministic table to the final descriptor and separately checked
   enrollment. It does not prove build provenance or mint authority.
   Enrollment precedes the build and does not include its output hashes,
   avoiding a circular input.
5. Before using the collector, independently qualify the build provenance,
   executable and configuration identities, declared file and network
   boundaries, fixed certificate bundle bytes, no clock-writing capability,
   initial independently trusted coarse time, exact NTS traffic, stopped
   collector and live measurements. The current parser and generated
   plan alone cannot authorize any execution.

The patched TLS stack requires the standard GnuTLS verification of
certificate, hostname and validity period, plus TLS 1.3 and ALPN. It
additionally rejects resumed sessions and non-X.509 peer certificates,
requires the leading certificate to match the requested hostname, and
compares that leaf SPKI before the NTS-KE application protocol can send
a request. The fixed peer table is a compile-time input.
It rejects unknown hosts and time-check bypass, server credentials,
default/system trust, missing/duplicate certificate sets and certificate
directory input. The operator must provide exactly three independently
pinned regular-file trust bundles.

For two operators using the same public CA, distinct leaf key pins provide
a further check; they do not establish that initial enrollment occurred
independently of public PKI. The certificate files may include a separately
verified root and intermediate with different bytes per operator. Do not
treat intermediate-only trust as guaranteed to accept a full peer chain.
No automatic key repinning or date-check relaxation is permitted if the
provider rotates keys. Certificate revocation checking is outside this
patch and must not be represented as verified. Clock bootstrap accuracy
and freshness must be qualified independently. A changed network endpoint
or key must lead to refusal, not fallback.

## Offline build and guard regression test

With a locally authenticated release archive, the built Rust renderer,
Linux compiler and GnuTLS development files already available, run:

```sh
bash orchestrator/vendor/chrony/tests/test-fixed-spki.sh \
  /absolute/chrony-4.9.tar.gz /absolute/mipsorcu-orchestrator
```

The test creates its own private temporary directory beneath the current
operator-controlled directory, generates disposable synthetic certificates,
checks the release checksum, renders and builds the patched source, and
checks the exact compiled TLS guard and SPKI functions. The deliberately
wrapped post-handshake inputs test the fail-closed gate without a socket.
It also rejects a wrong independently supplied enrollment digest, a missing
pin table and a two-row table. It does not download packages, connect to a
time server or prove a deployed collector's isolation, freshness or actual
NTS exchange. Its temporary synthetic keys and artifacts are deleted at
exit; never supply production credentials to the test.
