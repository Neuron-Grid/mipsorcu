//! Fixed chrony 4.9 read-only NTS collection plan.
//!
//! NTS authenticates packets to a session participant, not to a later
//! independent verifier. The selected collector itself is a trust boundary.
//! This module checks separately pinned inputs and emits only a configuration
//! plan; it neither executes chrony nor attests that files, TLS handshakes,
//! clocks, time sources, or measurements are genuine.

pub mod runtime;

use std::{collections::BTreeSet, net::SocketAddr, path::Path};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};

use crate::provider_task_input::decode_disclosure_hash;

const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024;
/// Source release independently selected before any build.
pub const CHRONY_RELEASE_SHA256: &str =
    "4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0";
const CHRONY_VENDOR_PATCH: &[u8] =
    include_bytes!("../vendor/chrony/chrony-4.9-fixed-peer-spki.patch");
const MAX_CERTIFICATE_BYTES: usize = 1024 * 1024;
// Linux sockaddr_un.sun_path is 108 bytes including NUL.  Keep a
// conservative 100-byte ceiling for both server and chronyc client paths.
// chrony 4.9 client.c uses a decimal int PID and 16 alphanumeric chars.
const MAX_SOCKET_PATH_BYTES: usize = 100;
const MAX_CLIENT_SOCKET_SUFFIX: &str = "/cmd/chronyc.2147483647/AAAAAAAAAAAAAAAA/sock";
// Avoid Linux's usual unmapped/overflow UID/GID (65534). A live
// qualification must still verify the actual uid_map/gid_map and that
// the configured overflow IDs differ from this guest identity.
pub const NTS_RUN_UID: u32 = 10001;
pub const NTS_RUN_GID: u32 = 10001;
pub const NTS_ACCOUNT: &str = "ntscollector";
pub const NTS_PASSWD: &str = "ntscollector:x:10001:10001:NTS collector:/:/nonexistent\n";
pub const NTS_GROUP: &str = "ntscollector:x:10001:\n";
pub const NTS_COMMAND_DIR_MODE: u32 = 0o700;
pub const NTS_CHILD_UMASK: u32 = 0o077;
/// Fixed virtual frequency adjustment ceiling, in ppm.
pub(crate) const MAX_DRIFT_PPM: u64 = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsCollectorError {
    InvalidPin,
    InvalidLayout,
}

impl std::fmt::Display for NtsCollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native NTS collector pin is invalid",
            Self::InvalidLayout => "native NTS collector layout is invalid",
        })
    }
}
impl std::error::Error for NtsCollectorError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    version: u32,
    purpose: String,
    chrony_version: String,
    chrony_release_sha256: String,
    chrony_patch_sha3: String,
    enrollment_sha3: String,
    spki_table_sha3: String,
    chronyd_sha3: String,
    chronyc_sha3: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEnrollmentRecord {
    version: u32,
    purpose: String,
    operators: [OperatorRecord; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorRecord {
    operator_id: String,
    ke_hostname: String,
    ke_endpoint: String,
    ntp_hostname: String,
    ntp_endpoint: String,
    certificate_set_sha3: String,
    leaf_spki_sha3: String,
}

/// Operator-selected identity, not proof of operator independence or accuracy.
/// The NTP destination may differ from the TLS NTS-KE destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsOperator {
    operator_id: String,
    ke_hostname: String,
    ke_endpoint: SocketAddr,
    ntp_hostname: String,
    ntp_endpoint: SocketAddr,
    certificate_set_sha3: [u8; 32],
    leaf_spki_sha3: [u8; 32],
}

impl NtsOperator {
    pub fn operator_id(&self) -> &str {
        &self.operator_id
    }

    pub fn ke_endpoint(&self) -> SocketAddr {
        self.ke_endpoint
    }

    pub fn ntp_endpoint(&self) -> SocketAddr {
        self.ntp_endpoint
    }

    pub fn leaf_spki_sha3(&self) -> &[u8; 32] {
        &self.leaf_spki_sha3
    }
}

/// The independently supplied digest selects exact descriptor bytes.
/// Merely hashing a caller's own descriptor does not establish this trust.
pub struct PinnedNtsCollector {
    digest: [u8; 32],
    chronyd_sha3: [u8; 32],
    chronyc_sha3: [u8; 32],
    enrollment: PinnedNtsPeerEnrollment,
}

/// Independently selected source/key enrollment for building the fixed
/// collector. It deliberately does not include hashes of binary outputs;
/// otherwise a pre-build input would depend on its own build's result.
/// A pin establishes byte identity, not independent provenance, revocation
/// status, time source accuracy, or approval to perform a connection.
pub struct PinnedNtsPeerEnrollment {
    digest: [u8; 32],
    operators: [NtsOperator; 3],
}

fn pin(value: &str) -> Result<[u8; 32], NtsCollectorError> {
    let digest = decode_disclosure_hash(value).map_err(|_| NtsCollectorError::InvalidPin)?;
    if digest == [0; 32] {
        return Err(NtsCollectorError::InvalidPin);
    }
    Ok(digest)
}

fn valid_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<std::net::IpAddr>().is_err()
        && value
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().any(|b| b.is_ascii_lowercase()))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn endpoint(value: &str) -> Result<SocketAddr, NtsCollectorError> {
    let endpoint: SocketAddr = value.parse().map_err(|_| NtsCollectorError::InvalidPin)?;
    let ip = endpoint.ip();
    if endpoint.to_string() != value
        || endpoint.port() == 0
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || matches!(endpoint, SocketAddr::V6(v6)
            if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some() || v6.ip().is_unicast_link_local())
        || matches!(endpoint, SocketAddr::V4(v4)
            if v4.ip().is_link_local() || v4.ip().is_broadcast())
    {
        return Err(NtsCollectorError::InvalidPin);
    }
    Ok(endpoint)
}

impl PinnedNtsPeerEnrollment {
    /// Private operator file with independently supplied expected digest.
    /// This is a read-only enrollment loader, not key enrollment approval.
    pub fn load_operator_file(path: &Path, expected: [u8; 32]) -> Result<Self, NtsCollectorError> {
        let bytes = crate::provider_task_input::read_private_operator_file(path)
            .map_err(|_| NtsCollectorError::InvalidPin)?;
        Self::parse(&bytes, expected)
    }

    pub fn parse(bytes: &[u8], expected: [u8; 32]) -> Result<Self, NtsCollectorError> {
        use NtsCollectorError::InvalidPin;
        if bytes.is_empty()
            || bytes.len() > MAX_DESCRIPTOR_BYTES
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected
        {
            return Err(InvalidPin);
        }
        let raw: PeerEnrollmentRecord = serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        if raw.version != 1 || raw.purpose != "native_nts_peer_enrollment" {
            return Err(InvalidPin);
        }
        let mut digests = BTreeSet::from([expected]);
        let mut names = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let mut operators = Vec::with_capacity(3);
        for operator in raw.operators {
            let ke = endpoint(&operator.ke_endpoint)?;
            let ntp = endpoint(&operator.ntp_endpoint)?;
            let cert = pin(&operator.certificate_set_sha3)?;
            let spki = pin(&operator.leaf_spki_sha3)?;
            if operator.operator_id.is_empty()
                || operator.operator_id.len() > 64
                || !operator.operator_id.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                })
                || !names.insert(operator.operator_id.clone())
                || !valid_hostname(&operator.ke_hostname)
                || !valid_hostname(&operator.ntp_hostname)
                || !hosts.insert(operator.ke_hostname.clone())
                || (operator.ntp_hostname != operator.ke_hostname
                    && !hosts.insert(operator.ntp_hostname.clone()))
                || (operator.ntp_hostname == operator.ke_hostname && ke.ip() != ntp.ip())
                || !ips.insert(ke.ip())
                || (ntp.ip() != ke.ip() && !ips.insert(ntp.ip()))
                || !digests.insert(cert)
                || !digests.insert(spki)
            {
                return Err(InvalidPin);
            }
            operators.push(NtsOperator {
                operator_id: operator.operator_id,
                ke_hostname: operator.ke_hostname,
                ke_endpoint: ke,
                ntp_hostname: operator.ntp_hostname,
                ntp_endpoint: ntp,
                certificate_set_sha3: cert,
                leaf_spki_sha3: spki,
            });
        }
        Ok(Self {
            digest: expected,
            operators: operators.try_into().map_err(|_| InvalidPin)?,
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn operators(&self) -> &[NtsOperator; 3] {
        &self.operators
    }

    /// Exact C initializer fragment for the fixed chrony vendor patch.
    /// Hostnames passed the injection-free lexical validation; the bytes
    /// of each digest are separately formatted as integer constants.
    pub fn render_spki_table(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("/* Generated from pinned NTS peer enrollment. */\n");
        for operator in &self.operators {
            write!(out, "  {{\"{}\", {{", operator.ke_hostname).expect("String write");
            for (i, byte) in operator.leaf_spki_sha3.iter().enumerate() {
                if i != 0 {
                    out.push_str(", ");
                }
                write!(out, "0x{byte:02x}").expect("String write");
            }
            out.push_str("}},\n");
        }
        out
    }

    pub fn spki_table_digest(&self) -> [u8; 32] {
        Sha3_256::digest(self.render_spki_table().as_bytes()).into()
    }
}

pub fn chrony_vendor_patch_digest() -> [u8; 32] {
    Sha3_256::digest(CHRONY_VENDOR_PATCH).into()
}

impl PinnedNtsCollector {
    /// The final runtime pin binds independently selected enrollment,
    /// exact generated build table, known vendor patch and binary bytes.
    /// Old v1 plans lacking fixed leaf keys are not accepted as v2.
    /// Build provenance and live runtime qualification remain separate.
    pub fn parse(
        bytes: &[u8],
        expected: [u8; 32],
        enrollment: PinnedNtsPeerEnrollment,
    ) -> Result<Self, NtsCollectorError> {
        use NtsCollectorError::InvalidPin;
        if bytes.is_empty()
            || bytes.len() > MAX_DESCRIPTOR_BYTES
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected
        {
            return Err(InvalidPin);
        }
        let raw: Descriptor = serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        if raw.version != 2
            || raw.purpose != "native_nts_collector"
            || raw.chrony_version != "4.9"
            || raw.chrony_release_sha256 != CHRONY_RELEASE_SHA256
            || pin(&raw.chrony_patch_sha3)? != chrony_vendor_patch_digest()
            || pin(&raw.enrollment_sha3)? != *enrollment.digest()
            || pin(&raw.spki_table_sha3)? != enrollment.spki_table_digest()
        {
            return Err(InvalidPin);
        }
        let chronyd_sha3 = pin(&raw.chronyd_sha3)?;
        let chronyc_sha3 = pin(&raw.chronyc_sha3)?;
        let mut digests = BTreeSet::from([
            expected,
            chronyd_sha3,
            chronyc_sha3,
            *enrollment.digest(),
            enrollment.spki_table_digest(),
            chrony_vendor_patch_digest(),
        ]);
        if digests.len() != 6 {
            return Err(InvalidPin);
        }
        for operator in enrollment.operators() {
            if !digests.insert(operator.certificate_set_sha3)
                || !digests.insert(operator.leaf_spki_sha3)
            {
                return Err(InvalidPin);
            }
        }
        Ok(Self {
            digest: expected,
            chronyd_sha3,
            chronyc_sha3,
            enrollment,
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn enrollment(&self) -> &PinnedNtsPeerEnrollment {
        &self.enrollment
    }

    pub fn operators(&self) -> &[NtsOperator; 3] {
        self.enrollment.operators()
    }

    /// Check presented bytes only. This does not prove open-file identity,
    /// immutability, executable selection, or certificate validity.
    pub fn check_artifacts(
        &self,
        chronyd: &[u8],
        chronyc: &[u8],
        certificate_sets: [&[u8]; 3],
    ) -> Result<(), NtsCollectorError> {
        use NtsCollectorError::InvalidPin;
        if chronyd.is_empty()
            || chronyc.is_empty()
            || <[u8; 32]>::from(Sha3_256::digest(chronyd)) != self.chronyd_sha3
            || <[u8; 32]>::from(Sha3_256::digest(chronyc)) != self.chronyc_sha3
        {
            return Err(InvalidPin);
        }
        for (operator, bytes) in self.operators().iter().zip(certificate_sets) {
            if bytes.is_empty()
                || bytes.len() > MAX_CERTIFICATE_BYTES
                || <[u8; 32]>::from(Sha3_256::digest(bytes)) != operator.certificate_set_sha3
            {
                return Err(InvalidPin);
            }
        }
        Ok(())
    }

    /// An exact proposed private layout. The eventual launcher must enforce
    /// canonical non-aliased owned paths, held file identity, no clock-setting
    /// capability, hosts-only name resolution and an independent TCP/UDP
    /// destination allowlist (NTS-KE can negotiate another NTP destination).
    /// No credential, external command, file write, or network access here.
    pub fn plan(&self, root: &Path) -> Result<NtsCollectorPlan, NtsCollectorError> {
        let root = root.to_str().ok_or(NtsCollectorError::InvalidLayout)?;
        // Strict lexical form avoids chrony directive injection and leaves
        // space for the longer temporary chronyc reply socket pathname.
        if root.len() < 2
            || !root.starts_with('/')
            || root[1..].split('/').any(|s| {
                s.is_empty()
                    || s == "."
                    || s == ".."
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
            || root.len() + MAX_CLIENT_SOCKET_SUFFIX.len() > MAX_SOCKET_PATH_BYTES
        {
            return Err(NtsCollectorError::InvalidLayout);
        }
        let config_path = format!("{root}/chrony.conf");
        let command_dir = format!("{root}/cmd");
        let command_socket = format!("{command_dir}/chronyd.sock");
        let mut config = format!(
            "pidfile /\nuser {NTS_ACCOUNT}\nbindcmdaddress {command_socket}\nport 0\ncmdport 0\nauthselectmode require\nminsources 3\ncombinelimit 0\nmaxdistance 2.0\nmaxdrift {MAX_DRIFT_PPM}\nnosystemcert\nnocerttimecheck 0\nrefresh 0\nntsrefresh 3600\n"
        );
        let mut hosts = String::new();
        let certificate_paths = std::array::from_fn(|i| format!("{root}/cert{}.pem", i + 1));
        for (i, operator) in self.operators().iter().enumerate() {
            use std::fmt::Write as _;
            let set = i + 1;
            writeln!(config, "ntstrustedcerts {set} {}", certificate_paths[i])
                .expect("String write");
            writeln!(
                config,
                "server {} nts ntsport {} port {} certset {set} require iburst minpoll 4 maxpoll 4 maxdelay 2.0",
                operator.ke_hostname,
                operator.ke_endpoint.port(),
                operator.ntp_endpoint.port(),
            )
            .expect("String write");
            // The NTS-KE client appends a trailing dot to a negotiated
            // DNS name before resolution. NSS files (glibc 2.41) compares
            // names/aliases literally, case-insensitive; pin both forms
            // to the same address. No extra address or domain is allowed.
            writeln!(
                hosts,
                "{} {} {}.",
                operator.ke_endpoint.ip(),
                operator.ke_hostname,
                operator.ke_hostname
            )
            .expect("String write");
            if operator.ntp_hostname != operator.ke_hostname {
                writeln!(
                    hosts,
                    "{} {} {}.",
                    operator.ntp_endpoint.ip(),
                    operator.ntp_hostname,
                    operator.ntp_hostname
                )
                .expect("String write");
            }
        }
        Ok(NtsCollectorPlan {
            authority_sha3: self.digest,
            chronyd_sha3: self.chronyd_sha3,
            chronyc_sha3: self.chronyc_sha3,
            config,
            hosts,
            certificate_paths,
            command_dir,
            command_socket,
            daemon_args: [
                "-4".to_owned(),
                "-U".to_owned(),
                "-x".to_owned(),
                "-d".to_owned(),
                "-f".to_owned(),
                config_path,
                "-t".to_owned(),
                "90".to_owned(),
            ],
            tcp_peers: std::array::from_fn(|i| self.operators()[i].ke_endpoint),
            udp_peers: std::array::from_fn(|i| self.operators()[i].ntp_endpoint),
        })
    }
}

/// Only read-only monitoring requests are exposed by the launch plan.
/// No time steering, refresh, manual source insertion, or other command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsMonitorQuery {
    NtpData,
    AuthData,
    Sources,
    Tracking,
}

impl NtsMonitorQuery {
    fn command(self) -> &'static str {
        match self {
            Self::NtpData => "ntpdata",
            Self::AuthData => "authdata",
            Self::Sources => "sources",
            Self::Tracking => "tracking",
        }
    }
}

/// Fixed executable names within the independently qualified readonly
/// collector root. No caller-selected path or PATH search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsChronyExecutable {
    Daemon,
    Monitor,
}

impl NtsChronyExecutable {
    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Daemon => "chronyd",
            Self::Monitor => "chronyc",
        }
    }
}

/// Pure configuration, not an authorized launch or an NTS attestation.
pub struct NtsCollectorPlan {
    authority_sha3: [u8; 32],
    chronyd_sha3: [u8; 32],
    chronyc_sha3: [u8; 32],
    config: String,
    hosts: String,
    certificate_paths: [String; 3],
    command_dir: String,
    command_socket: String,
    daemon_args: [String; 8],
    tcp_peers: [SocketAddr; 3],
    udp_peers: [SocketAddr; 3],
}

impl NtsCollectorPlan {
    pub fn authority_digest(&self) -> &[u8; 32] {
        &self.authority_sha3
    }

    pub(crate) fn executable_digest(&self, role: NtsChronyExecutable) -> [u8; 32] {
        match role {
            NtsChronyExecutable::Daemon => self.chronyd_sha3,
            NtsChronyExecutable::Monitor => self.chronyc_sha3,
        }
    }

    pub fn config(&self) -> &str {
        &self.config
    }

    pub fn hosts(&self) -> &str {
        &self.hosts
    }

    pub fn certificate_paths(&self) -> &[String; 3] {
        &self.certificate_paths
    }

    /// Only this child may be mounted writable. Config/certs and its
    /// containing root must be separate, independently held read-only paths.
    pub fn command_dir(&self) -> &str {
        &self.command_dir
    }

    pub fn command_socket(&self) -> &str {
        &self.command_socket
    }

    pub fn daemon_args(&self) -> &[String; 8] {
        &self.daemon_args
    }

    pub fn tcp_peers(&self) -> &[SocketAddr; 3] {
        &self.tcp_peers
    }

    pub fn udp_peers(&self) -> &[SocketAddr; 3] {
        &self.udp_peers
    }

    /// The private socket is the only destination. No default local daemon
    /// or UDP fallback is requested. Actual socket-peer/process binding
    /// remains a separate live qualification. chrony's Unix command
    /// socket is full-access, not a read-only ACL. These four fixed
    /// requests must be issued only by the trusted, pinned monitor.
    /// One chronyc process and one explicit Unix destination for the complete
    /// report bracket. Each command is a single argv item in -m mode.
    /// Output is not framed by chronyc; the separate strict batch parser
    /// must require every expected row and the complete child outcome.
    pub fn monitor_batch_args(&self) -> Vec<String> {
        let mut args = vec![
            "-n".to_owned(),
            "-c".to_owned(),
            "-h".to_owned(),
            self.command_socket.clone(),
            "-m".to_owned(),
        ];
        args.extend(
            [
                "tracking",
                "ntpdata",
                "authdata -a",
                "sources -a",
                "ntpdata",
                "authdata -a",
                "sources -a",
                "tracking",
            ]
            .map(str::to_owned),
        );
        args
    }

    pub fn monitor_args(&self, query: NtsMonitorQuery) -> Vec<String> {
        let mut args = vec![
            "-n".to_owned(),
            "-c".to_owned(),
            "-h".to_owned(),
            self.command_socket.clone(),
            query.command().to_owned(),
        ];
        // chronyc normally hides unresolved IPADDR_ID sources. Ask for
        // every source, including unresolved sources, so the report's
        // exact three-peer check cannot silently omit a fourth source.
        // This is a command option, not a top-level chronyc flag.
        if matches!(query, NtsMonitorQuery::Sources | NtsMonitorQuery::AuthData) {
            args.push("-a".to_owned());
        }
        args
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn hex(bytes: &[u8]) -> String {
        Sha3_256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn enrollment_value() -> Value {
        json!({
            "version":1,"purpose":"native_nts_peer_enrollment",
            "operators":[
                {"operator_id":"a","ke_hostname":"ke.a.example","ke_endpoint":"192.0.2.1:4460","ntp_hostname":"ntp.a.example","ntp_endpoint":"192.0.2.2:4123","certificate_set_sha3":hex(b"cert-a"),"leaf_spki_sha3":"a1".repeat(32)},
                {"operator_id":"b","ke_hostname":"b.example","ke_endpoint":"192.0.2.3:4460","ntp_hostname":"b.example","ntp_endpoint":"192.0.2.3:123","certificate_set_sha3":hex(b"cert-b"),"leaf_spki_sha3":"a2".repeat(32)},
                {"operator_id":"c","ke_hostname":"c.example","ke_endpoint":"[2001:db8::1]:4460","ntp_hostname":"c.example","ntp_endpoint":"[2001:db8::1]:123","certificate_set_sha3":hex(b"cert-c"),"leaf_spki_sha3":"a3".repeat(32)}
            ]
        })
    }

    fn parse_enrollment(value: &Value) -> Result<PinnedNtsPeerEnrollment, NtsCollectorError> {
        let raw = serde_json::to_vec(value).unwrap();
        PinnedNtsPeerEnrollment::parse(&raw, Sha3_256::digest(&raw).into())
    }

    fn digest_hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn descriptor(enrollment: &PinnedNtsPeerEnrollment) -> Value {
        json!({
            "version":2,"purpose":"native_nts_collector","chrony_version":"4.9",
            "chrony_release_sha256":CHRONY_RELEASE_SHA256,
            "chrony_patch_sha3":digest_hex(&chrony_vendor_patch_digest()),
            "enrollment_sha3":digest_hex(enrollment.digest()),
            "spki_table_sha3":digest_hex(&enrollment.spki_table_digest()),
            "chronyd_sha3":hex(b"daemon"),"chronyc_sha3":hex(b"client")
        })
    }

    fn parsed() -> Result<PinnedNtsCollector, NtsCollectorError> {
        let enrollment = parse_enrollment(&enrollment_value())?;
        let raw = serde_json::to_vec(&descriptor(&enrollment)).unwrap();
        PinnedNtsCollector::parse(&raw, Sha3_256::digest(&raw).into(), enrollment)
    }

    #[test]
    fn plan_is_exact_read_only_and_checks_pinned_artifacts() {
        let descriptor = parsed().unwrap();
        descriptor
            .check_artifacts(b"daemon", b"client", [b"cert-a", b"cert-b", b"cert-c"])
            .unwrap();
        assert!(
            descriptor
                .check_artifacts(b"client", b"daemon", [b"cert-a", b"cert-b", b"cert-c"])
                .is_err()
        );
        assert!(
            descriptor
                .check_artifacts(b"daemon", b"client", [b"cert-b", b"cert-a", b"cert-c"])
                .is_err()
        );
        let plan = descriptor.plan(Path::new("/private/nts")).unwrap();
        assert_eq!(plan.authority_digest(), descriptor.digest());
        assert_eq!(NtsChronyExecutable::Daemon.filename(), "chronyd");
        assert_eq!(NtsChronyExecutable::Monitor.filename(), "chronyc");
        assert_eq!(
            plan.executable_digest(NtsChronyExecutable::Daemon),
            <[u8; 32]>::from(Sha3_256::digest(b"daemon"))
        );
        assert_eq!(
            plan.executable_digest(NtsChronyExecutable::Monitor),
            <[u8; 32]>::from(Sha3_256::digest(b"client"))
        );

        assert_eq!(
            plan.daemon_args,
            [
                "-4",
                "-U",
                "-x",
                "-d",
                "-f",
                "/private/nts/chrony.conf",
                "-t",
                "90"
            ]
        );
        assert_eq!(NTS_RUN_UID, 10001);
        assert_eq!(NTS_RUN_GID, 10001);
        assert_eq!(
            NTS_PASSWD,
            "ntscollector:x:10001:10001:NTS collector:/:/nonexistent\n"
        );
        assert_eq!(NTS_GROUP, "ntscollector:x:10001:\n");
        assert_eq!(NTS_CHILD_UMASK, 0o077);
        assert_eq!(plan.command_dir(), "/private/nts/cmd");
        assert_eq!(plan.command_socket, "/private/nts/cmd/chronyd.sock");
        assert_eq!(
            plan.monitor_batch_args(),
            [
                "-n",
                "-c",
                "-h",
                "/private/nts/cmd/chronyd.sock",
                "-m",
                "tracking",
                "ntpdata",
                "authdata -a",
                "sources -a",
                "ntpdata",
                "authdata -a",
                "sources -a",
                "tracking"
            ]
        );

        assert_eq!(
            plan.monitor_args(NtsMonitorQuery::NtpData),
            ["-n", "-c", "-h", "/private/nts/cmd/chronyd.sock", "ntpdata"]
        );
        assert_eq!(
            plan.monitor_args(NtsMonitorQuery::AuthData),
            [
                "-n",
                "-c",
                "-h",
                "/private/nts/cmd/chronyd.sock",
                "authdata",
                "-a"
            ]
        );
        assert_eq!(
            plan.monitor_args(NtsMonitorQuery::Sources),
            [
                "-n",
                "-c",
                "-h",
                "/private/nts/cmd/chronyd.sock",
                "sources",
                "-a"
            ]
        );
        assert_eq!(
            plan.monitor_args(NtsMonitorQuery::Tracking),
            [
                "-n",
                "-c",
                "-h",
                "/private/nts/cmd/chronyd.sock",
                "tracking"
            ]
        );
        assert_eq!(
            plan.config,
            concat!(
                "pidfile /\nuser ntscollector\n",
                "bindcmdaddress /private/nts/cmd/chronyd.sock\n",
                "port 0\ncmdport 0\nauthselectmode require\nminsources 3\ncombinelimit 0\nmaxdistance 2.0\nmaxdrift 1000\nnosystemcert\nnocerttimecheck 0\nrefresh 0\nntsrefresh 3600\n",
                "ntstrustedcerts 1 /private/nts/cert1.pem\n",
                "server ke.a.example nts ntsport 4460 port 4123 certset 1 require iburst minpoll 4 maxpoll 4 maxdelay 2.0\n",
                "ntstrustedcerts 2 /private/nts/cert2.pem\n",
                "server b.example nts ntsport 4460 port 123 certset 2 require iburst minpoll 4 maxpoll 4 maxdelay 2.0\n",
                "ntstrustedcerts 3 /private/nts/cert3.pem\n",
                "server c.example nts ntsport 4460 port 123 certset 3 require iburst minpoll 4 maxpoll 4 maxdelay 2.0\n",
            )
        );
        assert_eq!(
            plan.hosts,
            "192.0.2.1 ke.a.example ke.a.example.\n192.0.2.2 ntp.a.example ntp.a.example.\n192.0.2.3 b.example b.example.\n2001:db8::1 c.example c.example.\n"
        );
        assert_eq!(plan.tcp_peers[0].to_string(), "192.0.2.1:4460");
        assert_eq!(plan.udp_peers[0].to_string(), "192.0.2.2:4123");
    }

    #[test]
    fn enrollment_checks_distinct_spki_and_exact_safe_table() {
        let e = parse_enrollment(&enrollment_value()).unwrap();
        let expected = format!(
            "/* Generated from pinned NTS peer enrollment. */\n  {{\"ke.a.example\", {{{}}}}},\n  {{\"b.example\", {{{}}}}},\n  {{\"c.example\", {{{}}}}},\n",
            ["0xa1"; 32].join(", "),
            ["0xa2"; 32].join(", "),
            ["0xa3"; 32].join(", "),
        );
        assert_eq!(e.render_spki_table(), expected);
        assert_eq!(
            e.spki_table_digest(),
            <[u8; 32]>::from(Sha3_256::digest(expected.as_bytes()))
        );
        assert_eq!(e.operators()[0].leaf_spki_sha3(), &[0xa1; 32]);
        let mut bad = enrollment_value();
        bad["operators"][0]
            .as_object_mut()
            .unwrap()
            .remove("leaf_spki_sha3");
        assert!(parse_enrollment(&bad).is_err());
    }

    #[test]
    fn rejects_wrong_pin_and_unsafe_or_aliased_enrollment() {
        let raw = serde_json::to_vec(&enrollment_value()).unwrap();
        assert!(PinnedNtsPeerEnrollment::parse(&raw, [0; 32]).is_err());
        assert!(PinnedNtsPeerEnrollment::parse(&raw, [1; 32]).is_err());
        for (path, value) in [
            ("/version", json!(2)),
            ("/purpose", json!("native_roughtime_authority")),
            ("/operators/1/operator_id", json!("a")),
            ("/operators/1/ke_hostname", json!("ke.a.example")),
            ("/operators/1/ke_endpoint", json!("192.0.2.2:4460")),
            ("/operators/1/certificate_set_sha3", json!(hex(b"cert-a"))),
            ("/operators/1/leaf_spki_sha3", json!("a1".repeat(32))),
            ("/operators/1/leaf_spki_sha3", json!(hex(b"cert-a"))),
            ("/operators/0/leaf_spki_sha3", json!("00".repeat(32))),
            ("/operators/0/ke_hostname", json!("ke.a.example\nallow all")),
            ("/operators/0/ke_hostname", json!("ke.a.example\"}},evil")),
            ("/operators/0/ke_hostname", json!("KE.a.example")),
            ("/operators/0/ke_hostname", json!("127.001.0.1")),
            ("/operators/0/ke_endpoint", json!("127.0.0.1:4460")),
            ("/operators/0/ntp_endpoint", json!("192.0.2.2:0")),
            ("/operators/0/ntp_endpoint", json!("[::ffff:192.0.2.2]:123")),
            ("/operators/1/ntp_endpoint", json!("192.0.2.99:123")),
            ("/operators/0/ntp_endpoint", json!("[fe80::1]:123")),
        ] {
            let mut bad = enrollment_value();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(parse_enrollment(&bad).is_err(), "{path}");
        }
        let mut bad = enrollment_value();
        bad["nocerttimecheck"] = json!(1);
        assert!(parse_enrollment(&bad).is_err());
        let mut bad = enrollment_value();
        bad["operators"].as_array_mut().unwrap().pop();
        assert!(parse_enrollment(&bad).is_err());
    }

    #[test]
    fn runtime_pin_rejects_old_versions_wrong_or_substituted_build_inputs() {
        let raw = serde_json::to_vec(&descriptor(&parse_enrollment(&enrollment_value()).unwrap()))
            .unwrap();
        for wrong in [[0; 32], [1; 32]] {
            assert!(
                PinnedNtsCollector::parse(
                    &raw,
                    wrong,
                    parse_enrollment(&enrollment_value()).unwrap()
                )
                .is_err()
            );
        }
        for (path, value) in [
            ("/version", json!(1)),
            ("/purpose", json!("native_roughtime_authority")),
            ("/chrony_version", json!("4.8")),
            ("/chrony_release_sha256", json!("12".repeat(32))),
            ("/chrony_patch_sha3", json!("13".repeat(32))),
            ("/enrollment_sha3", json!("14".repeat(32))),
            ("/spki_table_sha3", json!("15".repeat(32))),
            ("/chronyc_sha3", json!(hex(b"daemon"))),
            ("/chronyd_sha3", json!("a1".repeat(32))),
        ] {
            let e = parse_enrollment(&enrollment_value()).unwrap();
            let mut bad = descriptor(&e);
            *bad.pointer_mut(path).unwrap() = value;
            let raw = serde_json::to_vec(&bad).unwrap();
            assert!(
                PinnedNtsCollector::parse(&raw, Sha3_256::digest(&raw).into(), e).is_err(),
                "{path}"
            );
        }
        let mut changed = enrollment_value();
        changed["operators"][0]["leaf_spki_sha3"] = json!("aa".repeat(32));
        let e = parse_enrollment(&changed).unwrap();
        assert!(PinnedNtsCollector::parse(&raw, Sha3_256::digest(&raw).into(), e).is_err());
        let e = parse_enrollment(&enrollment_value()).unwrap();
        let mut bad = descriptor(&e);
        bad["operators"] = enrollment_value()["operators"].clone();
        let raw = serde_json::to_vec(&bad).unwrap();
        assert!(PinnedNtsCollector::parse(&raw, Sha3_256::digest(&raw).into(), e).is_err());
    }

    #[test]
    fn layout_cannot_inject_directives_or_escape_scope() {
        let descriptor = parsed().unwrap();
        for bad in [
            "relative",
            "/",
            "/unsafe/../outside",
            "/private/./nts",
            "/private//nts",
            "/private/nts/",
            "/tmp/nts\nallow all",
            "/tmp/nts extra",
        ] {
            assert!(descriptor.plan(Path::new(bad)).is_err(), "{bad}");
        }
        let max_root = MAX_SOCKET_PATH_BYTES - MAX_CLIENT_SOCKET_SUFFIX.len();
        let boundary = format!("/{}", "x".repeat(max_root - 1));
        assert!(descriptor.plan(Path::new(&boundary)).is_ok());
        let too_long = format!("{boundary}x");
        assert!(descriptor.plan(Path::new(&too_long)).is_err());
        let long = format!("/{}", "x".repeat(100));
        assert!(descriptor.plan(Path::new(&long)).is_err());
    }
}
