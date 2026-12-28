//! Conservative clock-window arithmetic for an independently attested UTC
//! interval. This module does not select or authenticate a time authority.
//! A caller-supplied attestation remains a statement, not proof of its
//! provenance, a runtime qualification, or permission to run a worker.

use std::{collections::BTreeSet, net::SocketAddr, time::Duration};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{provider_task_input::decode_disclosure_hash, run_preflight::RunMode};

const NANO: u64 = 1_000_000_000;
const PPM: u128 = 1_000_000;
// Qualification must independently establish this rate bound for BOTH
// clocks against elapsed real time. A bound cannot be inferred from a
// comparison of two clocks sharing the same oscillator.
const RATE_MARGIN_PPM: u128 = 10_000;
const MAX_AGE_NS: u64 = 3600 * NANO;
const MAX_UTC_WIDTH_NS: u64 = 5 * NANO;
const MAX_SAMPLE_SPAN_NS: u64 = 250_000_000;
const MAX_RECORD_BYTES: usize = 8 * 1024;
const MAX_QUORUM_BYTES: usize = 32 * 1024;
const MAX_AUTHORITY_BYTES: usize = 8 * 1024;
const MAX_QUORUM_COLLECTION_NS: u64 = 10 * NANO;
const MAX_ROUGHTIME_PROBE_NS: u64 = 2 * NANO;
// Independent local evidence envelope, not a Roughtime wire encoding.
const PACKET_EVIDENCE_MAGIC: &[u8; 8] = b"MIPUTC01";
const MAX_RAW_TIME_PACKET: usize = 8 * 1024;
const MAX_PACKET_EVIDENCE: usize = 8 + 32 + 3 * (64 + 8 + 2 * MAX_RAW_TIME_PACKET);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeClockAnchorError {
    InvalidPin,
    InvalidClock,
    InvalidWindow,
    InvalidQuorum,
}
impl std::fmt::Display for NativeClockAnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native operator clock anchor pin is invalid",
            Self::InvalidClock => "native operator clock anchor is stale or inconsistent",
            Self::InvalidWindow => {
                "native operator attested UTC window does not cover the policy runtime"
            }
            Self::InvalidQuorum => "native operator UTC quorum claims are inconsistent",
        })
    }
}
impl std::error::Error for NativeClockAnchorError {}

/// Independently selected bindings. `authority_sha3` is the expected
/// provenance descriptor identity, NOT proof that the descriptor is trusted.
pub struct NativeClockAnchorBinding<'a> {
    pub task_id: Uuid,
    pub mode: RunMode,
    pub intent_sha3: [u8; 32],
    pub target_sha3: [u8; 32],
    pub authority_sha3: [u8; 32],
    pub owner: &'a str,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
/// A recorded observation, not proof that a clock or sampler is trusted.
pub struct MonotonicSample {
    pub boot_id: Uuid,
    pub time_namespace_device: u64,
    pub time_namespace_inode: u64,
    pub boottime_before_ns: u64,
    pub monotonic_raw_ns: u64,
    pub boottime_after_ns: u64,
}

impl MonotonicSample {
    pub(crate) fn valid(self) -> bool {
        !self.boot_id.is_nil()
            && self.time_namespace_inode != 0
            && self.boottime_before_ns <= self.boottime_after_ns
            && self.boottime_after_ns - self.boottime_before_ns <= MAX_SAMPLE_SPAN_NS
    }
    fn same_clock(self, other: Self) -> bool {
        self.boot_id == other.boot_id
            && self.time_namespace_device == other.time_namespace_device
            && self.time_namespace_inode == other.time_namespace_inode
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Run,
    Resume,
}
impl From<RunMode> for Mode {
    fn from(value: RunMode) -> Self {
        match value {
            RunMode::Run => Self::Run,
            RunMode::Resume => Self::Resume,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    purpose: String,
    task_id: String,
    mode: Mode,
    intent_sha3: String,
    target_sha3: String,
    authority_sha3: String,
    owner: String,
    sample: MonotonicSample,
    utc_lower_unix_ns: u64,
    utc_upper_unix_ns: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumManifest {
    version: u32,
    purpose: String,
    task_id: String,
    mode: Mode,
    intent_sha3: String,
    target_sha3: String,
    authority_sha3: String,
    anchor_sha3: String,
    owner: String,
    sources: [QuorumSourceClaim; 3],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumSourceClaim {
    operator_id: String,
    public_key_sha3: String,
    nonce_sha3: String,
    packet_evidence_sha3: String,
    sent: MonotonicSample,
    received: MonotonicSample,
    midpoint_unix_ns: u64,
    radius_ns: u64,
}

/// Preselected server and request nonce for offline signature verification.
/// The operator must obtain these from a trusted key configuration and fresh
/// request collector, not from the packet evidence or its claimed digest.
/// Merely supplying this value does not establish either provenance or time.
pub struct ExpectedRoughtimeSource<'a> {
    pub operator_id: &'a str,
    pub public_key: [u8; 32],
    pub request_nonce: [u8; 32],
}

/// A server identity selected independently of the evidence. Distinct IDs
/// and keys are necessary, not proof of operators' actual independence.
pub struct ExpectedRoughtimeOperator<'a> {
    pub operator_id: &'a str,
    pub public_key: [u8; 32],
}

/// Fixed transport destination and verification identity. This descriptor
/// does not establish the operator's actual independence or trustworthiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedRoughtimeOperator {
    operator_id: String,
    public_key: [u8; 32],
    endpoint: SocketAddr,
}

impl PinnedRoughtimeOperator {
    pub fn operator_id(&self) -> &str {
        &self.operator_id
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityDescriptor {
    version: u32,
    purpose: String,
    operators: [AuthorityOperator; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityOperator {
    operator_id: String,
    public_key: String,
    endpoint: String,
}

/// An independently digest-pinned descriptor, not an authenticated authority.
/// The expected digest must come from a trusted configuration channel, NOT
/// from the observed clock, manifest, packets, or a self-generated hash.
pub struct PinnedRoughtimeAuthority {
    digest: [u8; 32],
    operators: [PinnedRoughtimeOperator; 3],
}

impl PinnedRoughtimeAuthority {
    pub fn parse(bytes: &[u8], expected: [u8; 32]) -> Result<Self, NativeClockAnchorError> {
        use NativeClockAnchorError::InvalidPin;

        if bytes.is_empty()
            || bytes.len() > MAX_AUTHORITY_BYTES
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected
        {
            return Err(InvalidPin);
        }
        let descriptor: AuthorityDescriptor =
            serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        if descriptor.version != 1 || descriptor.purpose != "native_roughtime_authority" {
            return Err(InvalidPin);
        }
        let mut names = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let mut operators = Vec::with_capacity(3);
        for operator in descriptor.operators {
            let key = decode_disclosure_hash(&operator.public_key).map_err(|_| InvalidPin)?;
            let endpoint: SocketAddr = operator.endpoint.parse().map_err(|_| InvalidPin)?;
            let ip = endpoint.ip();
            if operator.operator_id.is_empty()
                || operator.operator_id.len() > 64
                || !operator
                    .operator_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !names.insert(operator.operator_id.clone())
                || key == [0; 32]
                || !keys.insert(key)
                || endpoint.to_string() != operator.endpoint
                || endpoint.port() == 0
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || matches!(endpoint, SocketAddr::V6(v6)
                    if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some())
                || !ips.insert(ip)
            {
                return Err(InvalidPin);
            }
            operators.push(PinnedRoughtimeOperator {
                operator_id: operator.operator_id,
                public_key: key,
                endpoint,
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

    pub fn operators(&self) -> &[PinnedRoughtimeOperator; 3] {
        &self.operators
    }
}

/// Exact request/response frames and claimed local collection observations.
pub struct RoughtimeProbe<'a> {
    pub request: &'a [u8],
    pub response: &'a [u8],
    pub sent: MonotonicSample,
    pub received: MonotonicSample,
}

/// Strict offline verification input for two passes over three selected
/// servers, in the same order. Random values must be independently supplied
/// by a fresh CSPRNG-backed collector, never selected from the evidence.
/// This type does not establish collector or server provenance.
pub struct RoughtimeMeasurement<'a> {
    pub operators: [ExpectedRoughtimeOperator<'a>; 3],
    pub random: [[u8; 32]; 6],
    pub probes: [RoughtimeProbe<'a>; 6],
}

/// A statement with an independently matched digest and bindings; it grants
/// no authority and is never named `TrustedUtc`. Only an independently
/// verified real time source and clock-rate qualification could make its
/// interval suitable for production execution.
pub struct OperatorClockAnchor {
    digest: [u8; 32],
    record: Record,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorUtcInterval {
    pub earliest_unix_ns: u64,
    pub latest_unix_ns: u64,
}

/// Rechecks are tied to the original attestation and deadline. Neither wall
/// time nor a replacement pin may mint a fresh authorization window.
pub struct CheckedOperatorClockWindow {
    anchor: OperatorClockAnchor,
    not_before_ns: u64,
    expires_ns: u64,
    runtime_ns: u64,
    original_deadline_ns: u64,
    initial: MonotonicSample,
}

fn ceil_div(n: u128, d: u128) -> Option<u128> {
    n.checked_add(d.checked_sub(1)?)?.checked_div(d)
}
pub(crate) fn advance_lower(n: u64) -> Option<u64> {
    u64::try_from(
        u128::from(n)
            .checked_mul(PPM)?
            .checked_div(PPM + RATE_MARGIN_PPM)?,
    )
    .ok()
}
pub(crate) fn advance_upper(n: u64) -> Option<u64> {
    u64::try_from(ceil_div(
        u128::from(n).checked_mul(PPM)?,
        PPM - RATE_MARGIN_PPM,
    )?)
    .ok()
}
fn conservative_boot_duration(real_ns: u64) -> Option<u64> {
    u64::try_from(
        u128::from(real_ns)
            .checked_mul(PPM - RATE_MARGIN_PPM)?
            .checked_div(PPM)?,
    )
    .ok()
}

// Conservative elapsed time bounds under the independently required rate
// qualification. RAW is an anomaly check only, not a tighter UTC upper bound.
pub(crate) fn elapsed_clock_bounds(
    earlier: MonotonicSample,
    now: MonotonicSample,
) -> Result<(u64, u64), NativeClockAnchorError> {
    let error = NativeClockAnchorError::InvalidClock;
    if !earlier.valid() || !now.valid() || !earlier.same_clock(now) {
        return Err(error);
    }
    let raw_elapsed = now
        .monotonic_raw_ns
        .checked_sub(earlier.monotonic_raw_ns)
        .ok_or(error)?;
    let boot_min = now
        .boottime_before_ns
        .checked_sub(earlier.boottime_after_ns)
        .ok_or(error)?;
    let boot_max = now
        .boottime_after_ns
        .checked_sub(earlier.boottime_before_ns)
        .ok_or(error)?;
    let raw_lower = advance_lower(raw_elapsed).ok_or(error)?;
    let raw_upper = advance_upper(raw_elapsed).ok_or(error)?;
    let lower = advance_lower(boot_min).ok_or(error)?;
    let upper = advance_upper(boot_max).ok_or(error)?;
    // CLOCK_MONOTONIC_RAW excludes suspend. Even a small suspend may
    // fit within the overlapping rate intervals, so never use RAW's
    // upper bound to propagate UTC or the age of an attestation.
    // BOOTTIME includes suspend; RAW is an independent anomaly check,
    // not a replacement for the conservative BOOTTIME interval.
    if upper > MAX_AGE_NS || raw_lower > upper || raw_upper < lower {
        return Err(error);
    }
    Ok((lower, upper))
}

// The local envelope uses big-endian bounded lengths. The opaque packet
// must have one complete RFC 10049 outer frame (ROUGHTIM + little-endian
// message length). This is a structural check, not a Roughtime parser.
fn take_raw_time_packet(raw: &[u8]) -> Result<(&[u8], &[u8]), NativeClockAnchorError> {
    use NativeClockAnchorError::InvalidQuorum;
    let (len, rest) = raw.split_at_checked(4).ok_or(InvalidQuorum)?;
    let len = u32::from_be_bytes(len.try_into().map_err(|_| InvalidQuorum)?) as usize;
    if !(16..=MAX_RAW_TIME_PACKET).contains(&len) {
        return Err(InvalidQuorum);
    }
    let (packet, rest) = rest.split_at_checked(len).ok_or(InvalidQuorum)?;
    if packet.get(..8) != Some(b"ROUGHTIM") {
        return Err(InvalidQuorum);
    }
    let declared = u32::from_le_bytes(
        packet
            .get(8..12)
            .ok_or(InvalidQuorum)?
            .try_into()
            .map_err(|_| InvalidQuorum)?,
    ) as usize;
    if declared != len - 12 || !declared.is_multiple_of(4) {
        return Err(InvalidQuorum);
    }
    Ok((packet, rest))
}

impl OperatorClockAnchor {
    /// Validate exact, independently pinned bytes without using local wall
    /// time or any network service. Caller must separately enforce private
    /// operator-file boundaries and verify actual provenance before use.
    pub fn parse(
        bytes: &[u8],
        expected: [u8; 32],
        binding: &NativeClockAnchorBinding<'_>,
    ) -> Result<Self, NativeClockAnchorError> {
        let invalid = NativeClockAnchorError::InvalidPin;
        if bytes.is_empty()
            || bytes.len() > MAX_RECORD_BYTES
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected
            || binding.task_id.is_nil()
            || binding.owner.is_empty()
            || binding.owner.len() > 64
            || !binding
                .owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(invalid);
        }
        let record: Record = serde_json::from_slice(bytes).map_err(|_| invalid)?;
        let digest = |text: &str, pin: [u8; 32]| {
            pin != [0; 32] && decode_disclosure_hash(text).ok() == Some(pin)
        };
        if record.version != 1
            || record.purpose != "native_operator_utc_anchor"
            || record.task_id != binding.task_id.to_string()
            || record.mode != binding.mode.into()
            || !digest(&record.intent_sha3, binding.intent_sha3)
            || !digest(&record.target_sha3, binding.target_sha3)
            || !digest(&record.authority_sha3, binding.authority_sha3)
            || record.owner != binding.owner
            || !record.sample.valid()
            || record.utc_lower_unix_ns == 0
            || record
                .utc_upper_unix_ns
                .checked_sub(record.utc_lower_unix_ns)
                .is_none_or(|w| w > MAX_UTC_WIDTH_NS)
        {
            return Err(invalid);
        }
        Ok(Self {
            digest: expected,
            record,
        })
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    /// Check the exact arithmetic of a separately pinned three-source UTC
    /// quorum claim at this anchor's original sample. Does not authenticate
    /// any packet, operator, nonce, clock-rate qualification or clock
    /// observation. In particular this is NOT a trusted UTC authorization.
    /// The median interval contains the true instant only if at least two
    /// independently authenticated sources' intervals actually contain it.
    pub fn check_quorum_claims(
        &self,
        raw: &[u8],
        expected_sha3: [u8; 32],
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        use NativeClockAnchorError::{InvalidPin, InvalidQuorum};
        use std::collections::BTreeSet;
        if raw.is_empty()
            || raw.len() > MAX_QUORUM_BYTES
            || expected_sha3 == [0; 32]
            || expected_sha3 == self.digest
            || <[u8; 32]>::from(Sha3_256::digest(raw)) != expected_sha3
        {
            return Err(InvalidPin);
        }
        let q: QuorumManifest = serde_json::from_slice(raw).map_err(|_| InvalidPin)?;
        let pin = |value: &str| {
            decode_disclosure_hash(value)
                .ok()
                .filter(|v| *v != [0; 32])
                .ok_or(InvalidPin)
        };
        let authority = pin(&self.record.authority_sha3)?;
        let intent = pin(&self.record.intent_sha3)?;
        let target = pin(&self.record.target_sha3)?;
        if q.version != 1
            || q.purpose != "native_operator_utc_quorum_claims"
            || q.task_id != self.record.task_id
            || q.mode != self.record.mode
            || q.owner != self.record.owner
            || pin(&q.intent_sha3)? != intent
            || pin(&q.target_sha3)? != target
            || pin(&q.authority_sha3)? != authority
            || pin(&q.anchor_sha3)? != self.digest
        {
            return Err(InvalidPin);
        }
        let mut operators = BTreeSet::new();
        let mut seen = BTreeSet::from([self.digest, expected_sha3, intent, target, authority]);
        if seen.len() != 5 {
            return Err(InvalidPin);
        }
        let mut intervals = [(0, 0); 3];
        for (slot, source) in intervals.iter_mut().zip(q.sources) {
            if source.operator_id.is_empty()
                || source.operator_id.len() > 64
                || !source
                    .operator_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !operators.insert(source.operator_id)
                || !seen.insert(pin(&source.public_key_sha3)?)
                || !seen.insert(pin(&source.nonce_sha3)?)
                || !seen.insert(pin(&source.packet_evidence_sha3)?)
                || source.midpoint_unix_ns == 0
                || source.radius_ns == 0
            {
                return Err(InvalidQuorum);
            }
            elapsed_clock_bounds(source.sent, source.received)?;
            elapsed_clock_bounds(source.received, self.record.sample)?;
            let (_, upper) = elapsed_clock_bounds(source.sent, self.record.sample)?;
            if upper > MAX_QUORUM_COLLECTION_NS {
                return Err(InvalidQuorum);
            }
            let lower = source
                .midpoint_unix_ns
                .checked_sub(source.radius_ns)
                .ok_or(InvalidQuorum)?;
            let upper = source
                .midpoint_unix_ns
                .checked_add(source.radius_ns)
                .and_then(|v| v.checked_add(upper))
                .ok_or(InvalidQuorum)?;
            *slot = (lower, upper);
        }
        if !(0..3).any(|i| {
            (i + 1..3)
                .any(|j| intervals[i].0.max(intervals[j].0) <= intervals[i].1.min(intervals[j].1))
        }) {
            return Err(InvalidQuorum);
        }
        let mut lows = intervals.map(|v| v.0);
        let mut highs = intervals.map(|v| v.1);
        lows.sort_unstable();
        highs.sort_unstable();
        let (earliest, latest) = (lows[1], highs[1]);
        if earliest == 0
            || latest
                .checked_sub(earliest)
                .is_none_or(|width| width > MAX_UTC_WIDTH_NS)
            || earliest != self.record.utc_lower_unix_ns
            || latest != self.record.utc_upper_unix_ns
        {
            return Err(InvalidQuorum);
        }
        Ok(OperatorUtcInterval {
            earliest_unix_ns: earliest,
            latest_unix_ns: latest,
        })
    }

    /// Byte binding only, never signature/nonce/authority authentication.
    /// The independent quorum manifest binds the raw key and nonce hashes
    /// plus a domain-separated digest of each exact framed packet pair.
    /// The evidence file has its own independent digest and binds the
    /// quorum digest, ordered slots, and full request/response outer frames.
    /// No Roughtime tag, signature, or signed timestamp is interpreted here.
    pub fn check_quorum_packet_evidence(
        &self,
        quorum_raw: &[u8],
        quorum_sha3: [u8; 32],
        evidence: &[u8],
        evidence_sha3: [u8; 32],
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        self.check_packet_evidence(quorum_raw, quorum_sha3, evidence, evidence_sha3, None)
    }

    /// In addition to exact byte binding, verify three RFC 10049 v1 signed
    /// assertions against separately selected keys/nonces. This verifies the
    /// asserted MIDP and RADI, not source independence, nonce freshness,
    /// authentic collection samples, oscillator bounds or true UTC. It does
    /// not mint any runtime qualification or execution authority.
    pub fn check_signed_quorum_packet_evidence(
        &self,
        quorum_raw: &[u8],
        quorum_sha3: [u8; 32],
        evidence: &[u8],
        evidence_sha3: [u8; 32],
        expected: &[ExpectedRoughtimeSource<'_>; 3],
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        self.check_packet_evidence(
            quorum_raw,
            quorum_sha3,
            evidence,
            evidence_sha3,
            Some(expected),
        )
    }

    /// Verify the pinned three-source quorum using the second round of a
    /// six-probe RFC 10049 section 8.2 measurement. The first probe nonce is
    /// the independently supplied randomness; each subsequent nonce hashes
    /// the previous full response and its independent random value. Check
    /// every causal pair, recorded clock ordering and bounded RTT, then bind
    /// the second round's exact frames and samples to the original quorum.
    ///
    /// This is an offline diagnostic, NOT a collector, proof of fresh
    /// randomness, verified clock rate, true UTC or execution authority.
    /// No network or clock operation is performed.
    pub fn check_chained_quorum_packet_evidence(
        &self,
        quorum_raw: &[u8],
        quorum_sha3: [u8; 32],
        evidence: &[u8],
        evidence_sha3: [u8; 32],
        measurement: &RoughtimeMeasurement<'_>,
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        use NativeClockAnchorError::{InvalidPin, InvalidQuorum};
        use std::collections::BTreeSet;

        // Bound and bind the existing input before processing any new data.
        self.check_quorum_packet_evidence(quorum_raw, quorum_sha3, evidence, evidence_sha3)?;
        let quorum: QuorumManifest = serde_json::from_slice(quorum_raw).map_err(|_| InvalidPin)?;
        let mut operators = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for operator in &measurement.operators {
            if operator.operator_id.is_empty()
                || operator.operator_id.len() > 64
                || !operator
                    .operator_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || !operators.insert(operator.operator_id)
                || operator.public_key == [0; 32]
                || !keys.insert(operator.public_key)
            {
                return Err(InvalidQuorum);
            }
        }
        let probes = &measurement.probes;
        let (_, total) = elapsed_clock_bounds(probes[0].sent, self.record.sample)?;
        if total > MAX_QUORUM_COLLECTION_NS {
            return Err(InvalidQuorum);
        }
        let mut random_seen = BTreeSet::new();
        let mut nonce_seen = BTreeSet::new();
        let mut nonces = [[0; 32]; 6];
        let mut max_lower = 0;
        let mut second_evidence = PACKET_EVIDENCE_MAGIC.to_vec();
        second_evidence.extend_from_slice(&quorum_sha3);
        for (i, probe) in probes.iter().enumerate() {
            let random = measurement.random[i];
            if random == [0; 32] || !random_seen.insert(random) {
                return Err(InvalidQuorum);
            }
            if i > 0 {
                elapsed_clock_bounds(probes[i - 1].received, probe.sent)?;
            }
            let (_, rtt) = elapsed_clock_bounds(probe.sent, probe.received)?;
            elapsed_clock_bounds(probe.received, self.record.sample)?;
            if rtt > MAX_ROUGHTIME_PROBE_NS {
                return Err(InvalidQuorum);
            }
            let nonce = if i == 0 {
                random
            } else {
                crate::native_roughtime::chained_nonce(probes[i - 1].response, &random)
            };
            if !nonce_seen.insert(nonce) {
                return Err(InvalidQuorum);
            }
            nonces[i] = nonce;
            let operator = &measurement.operators[i % 3];
            let signed = crate::native_roughtime::verify_pair(
                &operator.public_key,
                &nonce,
                probe.request,
                probe.response,
            )
            .map_err(|_| InvalidQuorum)?;
            let lower = signed
                .midpoint_unix_ns
                .checked_sub(signed.radius_ns)
                .ok_or(InvalidQuorum)?;
            let upper = signed
                .midpoint_unix_ns
                .checked_add(signed.radius_ns)
                .ok_or(InvalidQuorum)?;
            // Equivalent to checking every earlier lower bound against
            // this upper bound; adjacent-only checks are insufficient.
            if max_lower > upper {
                return Err(InvalidQuorum);
            }
            max_lower = max_lower.max(lower);
            if i >= 3 {
                let source = &quorum.sources[i - 3];
                if source.operator_id != operator.operator_id
                    || source.sent != probe.sent
                    || source.received != probe.received
                {
                    return Err(InvalidQuorum);
                }
                second_evidence.extend_from_slice(&operator.public_key);
                second_evidence.extend_from_slice(&nonce);
                for packet in [probe.request, probe.response] {
                    let len = u32::try_from(packet.len()).map_err(|_| InvalidQuorum)?;
                    second_evidence.extend_from_slice(&len.to_be_bytes());
                    second_evidence.extend_from_slice(packet);
                }
            }
        }
        // Same key and nonce alone do not imply the same signed response.
        // Use byte equality, including full original framed requests.
        if second_evidence != evidence {
            return Err(InvalidQuorum);
        }
        let expected = std::array::from_fn(|i| ExpectedRoughtimeSource {
            operator_id: measurement.operators[i].operator_id,
            public_key: measurement.operators[i].public_key,
            request_nonce: nonces[i + 3],
        });
        self.check_signed_quorum_packet_evidence(
            quorum_raw,
            quorum_sha3,
            evidence,
            evidence_sha3,
            &expected,
        )
    }

    /// Bind the existing diagnostic to an independently configured authority.
    /// The endpoint pins constrain future collection; an offline transcript
    /// cannot establish which endpoints were actually contacted.
    pub fn check_pinned_chained_quorum_packet_evidence(
        &self,
        quorum_raw: &[u8],
        quorum_sha3: [u8; 32],
        evidence: &[u8],
        evidence_sha3: [u8; 32],
        authority: &PinnedRoughtimeAuthority,
        measurement: &RoughtimeMeasurement<'_>,
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        use NativeClockAnchorError::InvalidPin;
        if decode_disclosure_hash(&self.record.authority_sha3).map_err(|_| InvalidPin)?
            != *authority.digest()
            || measurement
                .operators
                .iter()
                .zip(authority.operators())
                .any(|(measured, pinned)| {
                    measured.operator_id != pinned.operator_id()
                        || measured.public_key != *pinned.public_key()
                })
        {
            return Err(InvalidPin);
        }
        self.check_chained_quorum_packet_evidence(
            quorum_raw,
            quorum_sha3,
            evidence,
            evidence_sha3,
            measurement,
        )
    }

    fn check_packet_evidence(
        &self,
        quorum_raw: &[u8],
        quorum_sha3: [u8; 32],
        evidence: &[u8],
        evidence_sha3: [u8; 32],
        expected: Option<&[ExpectedRoughtimeSource<'_>; 3]>,
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        use NativeClockAnchorError::{InvalidPin, InvalidQuorum};
        use std::collections::BTreeSet;
        let interval = self.check_quorum_claims(quorum_raw, quorum_sha3)?;
        if evidence.len() > MAX_PACKET_EVIDENCE
            || evidence_sha3 == [0; 32]
            || evidence_sha3 == quorum_sha3
            || evidence_sha3 == self.digest
            || <[u8; 32]>::from(Sha3_256::digest(evidence)) != evidence_sha3
        {
            return Err(InvalidPin);
        }
        let quorum: QuorumManifest = serde_json::from_slice(quorum_raw).map_err(|_| InvalidPin)?;
        let digest = |value: &str| decode_disclosure_hash(value).map_err(|_| InvalidPin);
        if [
            digest(&quorum.intent_sha3)?,
            digest(&quorum.target_sha3)?,
            digest(&quorum.authority_sha3)?,
        ]
        .contains(&evidence_sha3)
        {
            return Err(InvalidPin);
        }
        let rest = evidence
            .strip_prefix(PACKET_EVIDENCE_MAGIC)
            .ok_or(InvalidQuorum)?;
        let mut rest = rest.strip_prefix(&quorum_sha3).ok_or(InvalidQuorum)?;
        let mut distinct_packets = BTreeSet::new();
        for (index, source) in quorum.sources.into_iter().enumerate() {
            let entry = rest;
            let (key, remaining) = rest.split_at_checked(32).ok_or(InvalidQuorum)?;
            let (nonce, remaining) = remaining.split_at_checked(32).ok_or(InvalidQuorum)?;
            if key == [0; 32]
                || nonce == [0; 32]
                || <[u8; 32]>::from(Sha3_256::digest(key)) != digest(&source.public_key_sha3)?
                || <[u8; 32]>::from(Sha3_256::digest(nonce)) != digest(&source.nonce_sha3)?
            {
                return Err(InvalidQuorum);
            }
            let (request, remaining) = take_raw_time_packet(remaining)?;
            let (response, remaining) = take_raw_time_packet(remaining)?;
            if let Some(expected) = expected {
                let selected = &expected[index];
                if selected.operator_id != source.operator_id
                    || key != selected.public_key
                    || nonce != selected.request_nonce
                {
                    return Err(InvalidQuorum);
                }
                let signed = crate::native_roughtime::verify_pair(
                    &selected.public_key,
                    &selected.request_nonce,
                    request,
                    response,
                )
                .map_err(|_| InvalidQuorum)?;
                if signed.midpoint_unix_ns != source.midpoint_unix_ns
                    || signed.radius_ns != source.radius_ns
                {
                    return Err(InvalidQuorum);
                }
            }
            if !distinct_packets.insert(<[u8; 32]>::from(Sha3_256::digest(request)))
                || !distinct_packets.insert(<[u8; 32]>::from(Sha3_256::digest(response)))
            {
                return Err(InvalidQuorum);
            }
            let consumed = entry
                .len()
                .checked_sub(remaining.len())
                .ok_or(InvalidQuorum)?;
            let mut hasher = Sha3_256::new();
            hasher.update(PACKET_EVIDENCE_MAGIC);
            hasher.update(entry.get(..consumed).ok_or(InvalidQuorum)?);
            if <[u8; 32]>::from(hasher.finalize()) != digest(&source.packet_evidence_sha3)?
                || [
                    digest(&source.public_key_sha3)?,
                    digest(&source.nonce_sha3)?,
                    digest(&source.packet_evidence_sha3)?,
                ]
                .contains(&evidence_sha3)
            {
                return Err(InvalidQuorum);
            }
            rest = remaining;
        }
        if !rest.is_empty() {
            return Err(InvalidQuorum);
        }
        Ok(interval)
    }

    fn interval_at(
        &self,
        now: MonotonicSample,
    ) -> Result<(OperatorUtcInterval, u64), NativeClockAnchorError> {
        let error = NativeClockAnchorError::InvalidClock;
        let (lower, upper) = elapsed_clock_bounds(self.record.sample, now)?;
        let interval = OperatorUtcInterval {
            earliest_unix_ns: self
                .record
                .utc_lower_unix_ns
                .checked_add(lower)
                .ok_or(error)?,
            latest_unix_ns: self
                .record
                .utc_upper_unix_ns
                .checked_add(upper)
                .ok_or(error)?,
        };
        Ok((interval, upper))
    }
    fn window_at(
        &self,
        now: MonotonicSample,
        not_before: u64,
        expires: u64,
        runtime: u64,
    ) -> Result<(OperatorUtcInterval, u64), NativeClockAnchorError> {
        let error = NativeClockAnchorError::InvalidWindow;
        let (interval, age_upper) = self.interval_at(now)?;
        let needed = advance_upper(runtime).ok_or(error)?;
        if not_before >= expires
            || runtime == 0
            || interval.earliest_unix_ns < not_before
            || interval
                .latest_unix_ns
                .checked_add(needed)
                .is_none_or(|end| end >= expires)
            || age_upper
                .checked_add(needed)
                .is_none_or(|end| end > MAX_AGE_NS)
        {
            return Err(error);
        }
        let remaining = expires
            .checked_sub(interval.latest_unix_ns)
            .and_then(|n| n.checked_sub(1))
            .ok_or(error)?;
        let deadline = now
            .boottime_before_ns
            .checked_add(
                conservative_boot_duration(remaining.min(MAX_AGE_NS - age_upper)).ok_or(error)?,
            )
            .ok_or(error)?;
        if now
            .boottime_after_ns
            .checked_add(runtime)
            .is_none_or(|end| end > deadline)
        {
            return Err(error);
        }
        Ok((interval, deadline))
    }
    fn check_at(
        self,
        now: MonotonicSample,
        not_before_unix_s: u64,
        expires_unix_s: u64,
        max_runtime: Duration,
    ) -> Result<CheckedOperatorClockWindow, NativeClockAnchorError> {
        let error = NativeClockAnchorError::InvalidWindow;
        let not_before_ns = not_before_unix_s.checked_mul(NANO).ok_or(error)?;
        let expires_ns = expires_unix_s.checked_mul(NANO).ok_or(error)?;
        let runtime_ns = u64::try_from(max_runtime.as_nanos()).map_err(|_| error)?;
        let (_, deadline) = self.window_at(now, not_before_ns, expires_ns, runtime_ns)?;
        Ok(CheckedOperatorClockWindow {
            anchor: self,
            not_before_ns,
            expires_ns,
            runtime_ns,
            original_deadline_ns: deadline,
            initial: now,
        })
    }
    /// Local metadata/monotonic observation only; no local realtime read.
    pub fn check_window(
        self,
        not_before_unix_s: u64,
        expires_unix_s: u64,
        max_runtime: Duration,
    ) -> Result<CheckedOperatorClockWindow, NativeClockAnchorError> {
        self.check_at(
            observe_monotonic()?,
            not_before_unix_s,
            expires_unix_s,
            max_runtime,
        )
    }
}

impl CheckedOperatorClockWindow {
    fn recheck_at(
        &self,
        now: MonotonicSample,
    ) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        let error = NativeClockAnchorError::InvalidWindow;
        if !self.initial.same_clock(now)
            || now.boottime_before_ns < self.initial.boottime_before_ns
            || now.monotonic_raw_ns < self.initial.monotonic_raw_ns
            || now
                .boottime_after_ns
                .checked_add(self.runtime_ns)
                .is_none_or(|end| end > self.original_deadline_ns)
        {
            return Err(error);
        }
        self.anchor
            .window_at(now, self.not_before_ns, self.expires_ns, self.runtime_ns)
            .map(|(interval, _)| interval)
    }
    /// Recheck against the same boot and immutable initial deadline.
    pub fn recheck(&self) -> Result<OperatorUtcInterval, NativeClockAnchorError> {
        self.recheck_at(observe_monotonic()?)
    }
    pub fn anchor_digest(&self) -> &[u8; 32] {
        self.anchor.digest()
    }
}

fn observe_monotonic() -> Result<MonotonicSample, NativeClockAnchorError> {
    use rustix::time::{ClockId, clock_gettime};
    use std::{fs, io::Read, os::unix::fs::MetadataExt};
    let error = NativeClockAnchorError::InvalidClock;
    let clock = |id: ClockId| -> Result<u64, NativeClockAnchorError> {
        let t = clock_gettime(id);
        let seconds = u64::try_from(t.tv_sec).map_err(|_| error)?;
        let nanos = u64::try_from(t.tv_nsec).map_err(|_| error)?;
        if nanos >= NANO {
            return Err(error);
        }
        seconds
            .checked_mul(NANO)
            .and_then(|v| v.checked_add(nanos))
            .ok_or(error)
    };
    let identity = || -> Result<(Uuid, u64, u64), NativeClockAnchorError> {
        let mut buf = Vec::new();
        fs::File::open("/proc/sys/kernel/random/boot_id")
            .map_err(|_| error)?
            .take(65)
            .read_to_end(&mut buf)
            .map_err(|_| error)?;
        let text = std::str::from_utf8(&buf)
            .map_err(|_| error)?
            .strip_suffix('\n')
            .ok_or(error)?;
        let boot_id = Uuid::parse_str(text).map_err(|_| error)?;
        if boot_id.to_string() != text || boot_id.is_nil() {
            return Err(error);
        }
        let ns = fs::metadata("/proc/self/ns/time").map_err(|_| error)?;
        if ns.ino() == 0 {
            return Err(error);
        }
        Ok((boot_id, ns.dev(), ns.ino()))
    };
    let (boot_id, time_namespace_device, time_namespace_inode) = identity()?;
    let sample = MonotonicSample {
        boot_id,
        time_namespace_device,
        time_namespace_inode,
        boottime_before_ns: clock(ClockId::Boottime)?,
        monotonic_raw_ns: clock(ClockId::MonotonicRaw)?,
        boottime_after_ns: clock(ClockId::Boottime)?,
    };
    if !sample.valid() || identity()? != (boot_id, time_namespace_device, time_namespace_inode) {
        return Err(error);
    }
    Ok(sample)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    const UTC: u64 = 1_800_000_000;
    fn binding() -> NativeClockAnchorBinding<'static> {
        NativeClockAnchorBinding {
            task_id: Uuid::from_u128(1),
            mode: RunMode::Run,
            intent_sha3: [1; 32],
            target_sha3: [2; 32],
            authority_sha3: [3; 32],
            owner: "operator",
        }
    }
    #[test]
    fn independent_authority_descriptor_rejects_aliases_and_unpinned_bytes() {
        let value = json!({
            "version":1,"purpose":"native_roughtime_authority",
            "operators":[
                {"operator_id":"a","public_key":"01".repeat(32),"endpoint":"192.0.2.1:2002"},
                {"operator_id":"b","public_key":"02".repeat(32),"endpoint":"192.0.2.2:2002"},
                {"operator_id":"c","public_key":"03".repeat(32),"endpoint":"[2001:db8::3]:2002"}
            ]
        });
        let raw = serde_json::to_vec(&value).unwrap();
        let pin = Sha3_256::digest(&raw).into();
        let authority = PinnedRoughtimeAuthority::parse(&raw, pin).unwrap();
        assert_eq!(authority.digest(), &pin);
        assert_eq!(authority.operators()[0].operator_id(), "a");
        assert_eq!(authority.operators()[0].public_key(), &[1; 32]);
        assert_eq!(
            authority.operators()[2].endpoint().to_string(),
            "[2001:db8::3]:2002"
        );
        assert!(PinnedRoughtimeAuthority::parse(&raw, [0; 32]).is_err());
        let mut trailing = raw.clone();
        trailing.push(b' ');
        assert!(PinnedRoughtimeAuthority::parse(&trailing, pin).is_err());
        for (field, invalid) in [
            ("operator_id", json!("a")),
            ("operator_id", json!("b/c")),
            ("public_key", json!("01".repeat(32))),
            ("public_key", json!("00".repeat(32))),
            ("public_key", json!("AB".repeat(32))),
            ("endpoint", json!("192.0.2.1:2003")),
            ("endpoint", json!("example.org:2002")),
            ("endpoint", json!("0.0.0.0:2002")),
            ("endpoint", json!("192.0.2.2:0")),
            ("endpoint", json!("[::ffff:192.0.2.1]:2002")),
            ("endpoint", json!("127.0.0.1:2002")),
            ("endpoint", json!("224.0.0.1:2002")),
            ("unknown", json!(true)),
        ] {
            let mut mutated = value.clone();
            mutated["operators"][1][field] = invalid;
            let raw = serde_json::to_vec(&mutated).unwrap();
            assert!(PinnedRoughtimeAuthority::parse(&raw, Sha3_256::digest(&raw).into()).is_err());
        }
    }

    fn fixture() -> Value {
        json!({
            "version":1,"purpose":"native_operator_utc_anchor","task_id":Uuid::from_u128(1).to_string(),"mode":"run",
            "intent_sha3":"01".repeat(32),"target_sha3":"02".repeat(32),"authority_sha3":"03".repeat(32),"owner":"operator",
            "sample":{"boot_id":Uuid::from_u128(2),"time_namespace_device":1,"time_namespace_inode":2,"boottime_before_ns":100*NANO,"monotonic_raw_ns":90*NANO,"boottime_after_ns":100*NANO+1_000_000},
            "utc_lower_unix_ns":UTC*NANO,"utc_upper_unix_ns":(UTC+2)*NANO
        })
    }
    fn parse(v: &Value) -> Result<OperatorClockAnchor, NativeClockAnchorError> {
        let bytes = serde_json::to_vec(v).unwrap();
        OperatorClockAnchor::parse(&bytes, Sha3_256::digest(&bytes).into(), &binding())
    }
    fn sample(boot: u64, raw: u64) -> MonotonicSample {
        MonotonicSample {
            boot_id: Uuid::from_u128(2),
            time_namespace_device: 1,
            time_namespace_inode: 2,
            boottime_before_ns: boot * NANO,
            monotonic_raw_ns: raw * NANO,
            boottime_after_ns: boot * NANO + 1_000_000,
        }
    }
    #[test]
    fn pinned_statement_requires_exact_intent_target_authority_and_mode() {
        let value = fixture();
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(OperatorClockAnchor::parse(&bytes, [0; 32], &binding()).is_err());
        assert!(OperatorClockAnchor::parse(&bytes, [4; 32], &binding()).is_err());
        assert!(parse(&value).is_ok());
        for (field, substitution) in [
            ("task_id", json!(Uuid::from_u128(7))),
            ("mode", json!("resume")),
            ("intent_sha3", json!("09".repeat(32))),
            ("target_sha3", json!("09".repeat(32))),
            ("authority_sha3", json!("09".repeat(32))),
            ("owner", json!("another")),
            ("purpose", json!("execution_authorized")),
            ("version", json!(2)),
        ] {
            let mut wrong = value.clone();
            wrong[field] = substitution;
            assert!(parse(&wrong).is_err(), "{field}");
        }
        let mut wrong = value.clone();
        wrong["trusted_initial_utc_verified"] = json!(true);
        assert!(parse(&wrong).is_err());
        let mut wrong = value;
        wrong["utc_upper_unix_ns"] = json!((UTC + 6) * NANO);
        assert!(parse(&wrong).is_err());
    }
    #[test]
    fn six_probe_chained_measurement_binds_causal_order_and_exact_last_round() {
        use crate::native_roughtime::tests::{Vector, bytes};
        #[derive(Deserialize)]
        struct Case {
            label: String,
            random: [String; 6],
            probes: [Vector; 6],
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../tests/fixtures/roughtime-v1-measurement.json"
        ))
        .unwrap();
        let json_sample = |x: MonotonicSample| {
            json!({
                "boot_id":x.boot_id,"time_namespace_device":x.time_namespace_device,
                "time_namespace_inode":x.time_namespace_inode,"boottime_before_ns":x.boottime_before_ns,
                "monotonic_raw_ns":x.monotonic_raw_ns,"boottime_after_ns":x.boottime_after_ns
            })
        };
        let hex_digest = |data: &[u8]| {
            Sha3_256::digest(data)
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>()
        };
        let anchor_sample = sample(100, 90);
        let at = |ns: u64| MonotonicSample {
            boottime_before_ns: 99 * NANO + ns,
            monotonic_raw_ns: 89 * NANO + ns,
            boottime_after_ns: 99 * NANO + ns + 1_000_000,
            ..anchor_sample
        };
        for case in cases {
            let keys: [[u8; 32]; 6] =
                std::array::from_fn(|i| bytes(&case.probes[i].key).try_into().unwrap());
            let nonces: [[u8; 32]; 6] =
                std::array::from_fn(|i| bytes(&case.probes[i].nonce).try_into().unwrap());
            let requests: [Vec<u8>; 6] = std::array::from_fn(|i| bytes(&case.probes[i].request));
            let responses: [Vec<u8>; 6] = std::array::from_fn(|i| bytes(&case.probes[i].response));
            // Independently signed semantic controls: every pair is valid.
            for i in 0..6 {
                assert!(
                    crate::native_roughtime::verify_pair(
                        &keys[i],
                        &nonces[i],
                        &requests[i],
                        &responses[i]
                    )
                    .is_ok()
                );
            }
            let mut measurement = RoughtimeMeasurement {
                operators: std::array::from_fn(|i| ExpectedRoughtimeOperator {
                    operator_id: ["synthetic-0", "synthetic-1", "synthetic-2"][i],
                    public_key: keys[i],
                }),
                random: std::array::from_fn(|i| bytes(&case.random[i]).try_into().unwrap()),
                probes: std::array::from_fn(|i| RoughtimeProbe {
                    request: &requests[i],
                    response: &responses[i],
                    sent: at(i as u64 * 100_000_000),
                    received: at(i as u64 * 100_000_000 + 50_000_000),
                }),
            };
            let mut entries = Vec::new();
            let mut lows = [0; 3];
            let mut highs = [0; 3];
            let mut sources = Vec::new();
            for i in 3..6 {
                let mut entry = keys[i].to_vec();
                entry.extend_from_slice(&nonces[i]);
                for packet in [&requests[i], &responses[i]] {
                    entry.extend_from_slice(&(packet.len() as u32).to_be_bytes());
                    entry.extend_from_slice(packet);
                }
                let mut framed = PACKET_EVIDENCE_MAGIC.to_vec();
                framed.extend_from_slice(&entry);
                let mid = case.probes[i].midpoint * NANO;
                let rad = case.probes[i].radius * NANO;
                let (_, delta) =
                    elapsed_clock_bounds(measurement.probes[i].sent, anchor_sample).unwrap();
                lows[i - 3] = mid - rad;
                highs[i - 3] = mid + rad + delta;
                sources.push(json!({
                    "operator_id":measurement.operators[i-3].operator_id,
                    "public_key_sha3":hex_digest(&keys[i]),"nonce_sha3":hex_digest(&nonces[i]),
                    "packet_evidence_sha3":hex_digest(&framed),
                    "sent":json_sample(measurement.probes[i].sent),
                    "received":json_sample(measurement.probes[i].received),
                    "midpoint_unix_ns":mid,"radius_ns":rad
                }));
                entries.push(entry);
            }
            lows.sort_unstable();
            highs.sort_unstable();
            let mut value = fixture();
            value["sample"] = json_sample(anchor_sample);
            value["utc_lower_unix_ns"] = json!(lows[1]);
            value["utc_upper_unix_ns"] = json!(highs[1]);
            if case.label == "radius_three" {
                // Even correctly signed claims cannot silently widen the
                // existing five-second authorization diagnostic.
                assert!(highs[1] - lows[1] >= 6 * NANO);
                assert!(parse(&value).is_err());
                continue;
            }
            let authority_value = json!({
                "version":1,"purpose":"native_roughtime_authority",
                "operators":(0..3).map(|i| json!({
                    "operator_id":measurement.operators[i].operator_id,
                    "public_key":keys[i].iter().map(|v|format!("{v:02x}")).collect::<String>(),
                    "endpoint":format!("192.0.2.{}:2002", i + 1)
                })).collect::<Vec<_>>()
            });
            let authority_raw = serde_json::to_vec(&authority_value).unwrap();
            let authority_pin = Sha3_256::digest(&authority_raw).into();
            let authority = PinnedRoughtimeAuthority::parse(&authority_raw, authority_pin).unwrap();
            value["authority_sha3"] = json!(hex_digest(&authority_raw));
            let mut bound = binding();
            bound.authority_sha3 = authority_pin;
            let anchor_raw = serde_json::to_vec(&value).unwrap();
            let anchor = OperatorClockAnchor::parse(
                &anchor_raw,
                Sha3_256::digest(&anchor_raw).into(),
                &bound,
            )
            .unwrap();
            let q = json!({"version":1,"purpose":"native_operator_utc_quorum_claims",
                "task_id":value["task_id"],"mode":value["mode"],"intent_sha3":value["intent_sha3"],
                "target_sha3":value["target_sha3"],"authority_sha3":value["authority_sha3"],
                "anchor_sha3":anchor.digest().iter().map(|v|format!("{v:02x}")).collect::<String>(),
                "owner":value["owner"],"sources":sources});
            let raw = serde_json::to_vec(&q).unwrap();
            let pin: [u8; 32] = Sha3_256::digest(&raw).into();
            let mut evidence = PACKET_EVIDENCE_MAGIC.to_vec();
            evidence.extend_from_slice(&pin);
            for entry in entries {
                evidence.extend_from_slice(&entry);
            }
            let evidence_pin = Sha3_256::digest(&evidence).into();
            let expected = std::array::from_fn(|i| ExpectedRoughtimeSource {
                operator_id: ["synthetic-0", "synthetic-1", "synthetic-2"][i],
                public_key: keys[i + 3],
                request_nonce: nonces[i + 3],
            });
            // Old single-round diagnostic intentionally cannot establish
            // all causal pairs. The six-probe path must distinguish them.
            assert!(
                anchor
                    .check_signed_quorum_packet_evidence(
                        &raw,
                        pin,
                        &evidence,
                        evidence_pin,
                        &expected
                    )
                    .is_ok()
            );
            let check = |m: &RoughtimeMeasurement<'_>| {
                anchor.check_chained_quorum_packet_evidence(&raw, pin, &evidence, evidence_pin, m)
            };
            let pinned_check = |m: &RoughtimeMeasurement<'_>| {
                anchor.check_pinned_chained_quorum_packet_evidence(
                    &raw,
                    pin,
                    &evidence,
                    evidence_pin,
                    &authority,
                    m,
                )
            };
            if case.label == "nonadjacent_inconsistent" {
                assert!(check(&measurement).is_err());
                assert!(pinned_check(&measurement).is_err());
                continue;
            }
            assert_eq!(case.label, "consistent");
            assert_eq!(
                check(&measurement).unwrap(),
                OperatorUtcInterval {
                    earliest_unix_ns: lows[1],
                    latest_unix_ns: highs[1]
                }
            );
            assert_eq!(pinned_check(&measurement), check(&measurement));
            // The same signed transcript cannot substitute a new descriptor.
            let mut alternate = authority_value.clone();
            alternate["operators"][0]["endpoint"] = json!("192.0.2.99:2002");
            let alternate = serde_json::to_vec(&alternate).unwrap();
            let alternate_authority =
                PinnedRoughtimeAuthority::parse(&alternate, Sha3_256::digest(&alternate).into())
                    .unwrap();
            assert!(
                anchor
                    .check_pinned_chained_quorum_packet_evidence(
                        &raw,
                        pin,
                        &evidence,
                        evidence_pin,
                        &alternate_authority,
                        &measurement,
                    )
                    .is_err()
            );
            measurement.random[0][0] ^= 1;
            assert!(check(&measurement).is_err());
            measurement.random[0][0] ^= 1;
            measurement.random[2][0] ^= 1;
            assert!(check(&measurement).is_err());
            measurement.random[2][0] ^= 1;
            let saved_random = measurement.random[3];
            measurement.random[3] = measurement.random[0];
            assert!(check(&measurement).is_err());
            measurement.random[3] = saved_random;
            measurement.operators[1].operator_id = "synthetic-0";
            assert!(check(&measurement).is_err());
            measurement.operators[1].operator_id = "synthetic-1";
            measurement.operators[1].public_key = keys[0];
            assert!(check(&measurement).is_err());
            measurement.operators[1].public_key = keys[1];
            measurement.probes[1].sent = measurement.probes[0].sent;
            assert!(check(&measurement).is_err());
            measurement.probes[1].sent = at(100_000_000);
            measurement.probes[1].received.boot_id = Uuid::from_u128(5);
            assert!(check(&measurement).is_err());
            measurement.probes[1].received = at(150_000_000);
            measurement.probes[0].sent = sample(96, 86);
            assert!(check(&measurement).is_err()); // RTT, even within total window
            measurement.probes[0].sent = at(0);
            measurement.probes[4].sent = at(401_000_000);
            assert!(check(&measurement).is_err()); // exact final-round sample binding
            measurement.probes[4].sent = at(400_000_000);
            measurement.probes[5].response = &responses[2];
            assert!(check(&measurement).is_err()); // replay from first round
            measurement.probes[5].response = &responses[5];
            assert!(check(&measurement).is_ok());
        }
    }
    #[test]
    fn three_source_quorum_claim_is_exact_arithmetic_not_authenticated_time() {
        let mut value = fixture();
        // Two sources cover the same synthetic instant; third is signed
        // only in a separate offline prototype, here deliberately a claim.
        let anchor_sample = sample(100, 90);
        let sent = MonotonicSample {
            boottime_before_ns: 99 * NANO + 900_000_000,
            boottime_after_ns: 99 * NANO + 901_000_000,
            monotonic_raw_ns: 89 * NANO + 900_000_000,
            ..anchor_sample
        };
        let recv = MonotonicSample {
            boottime_before_ns: 99 * NANO + 950_000_000,
            boottime_after_ns: 99 * NANO + 951_000_000,
            monotonic_raw_ns: 89 * NANO + 950_000_000,
            ..anchor_sample
        };
        let json_sample = |x: MonotonicSample| json!({"boot_id":x.boot_id,"time_namespace_device":x.time_namespace_device,"time_namespace_inode":x.time_namespace_inode,"boottime_before_ns":x.boottime_before_ns,"boottime_after_ns":x.boottime_after_ns,"monotonic_raw_ns":x.monotonic_raw_ns});
        let (_, upper) = elapsed_clock_bounds(sent, anchor_sample).unwrap();
        let mid = UTC * NANO;
        let lower = mid - NANO;
        let latest = mid + NANO + upper;
        value["sample"] = json_sample(anchor_sample);
        value["utc_lower_unix_ns"] = json!(lower);
        value["utc_upper_unix_ns"] = json!(latest);
        let a = parse(&value).unwrap();
        let digest = |v: u8| format!("{v:02x}").repeat(32);
        let sources=(0..3).map(|i|json!({"operator_id":format!("synthetic-{i}"),"public_key_sha3":digest(40+i),"nonce_sha3":digest(50+i),"packet_evidence_sha3":digest(60+i),"sent":json_sample(sent),"received":json_sample(recv),"midpoint_unix_ns":mid+if i==2{20*NANO}else{0},"radius_ns":NANO})).collect::<Vec<_>>();
        let q = json!({"version":1,"purpose":"native_operator_utc_quorum_claims","task_id":value["task_id"],"mode":value["mode"],"intent_sha3":value["intent_sha3"],"target_sha3":value["target_sha3"],"authority_sha3":value["authority_sha3"],"anchor_sha3":a.digest().iter().map(|v|format!("{v:02x}")).collect::<String>(),"owner":value["owner"],"sources":sources});
        let checked = |value: &serde_json::Value| {
            let raw = serde_json::to_vec(value).unwrap();
            a.check_quorum_claims(&raw, Sha3_256::digest(&raw).into())
        };
        let result = checked(&q).unwrap();
        assert_eq!(
            result,
            OperatorUtcInterval {
                earliest_unix_ns: lower,
                latest_unix_ns: latest
            }
        );
        assert!(result.earliest_unix_ns <= mid && mid <= result.latest_unix_ns);
        for (field, wrong) in [
            ("purpose", json!("execution")),
            ("mode", json!("resume")),
            ("anchor_sha3", json!(digest(90))),
            ("owner", json!("wrong")),
            ("authority_authenticated", json!(true)),
        ] {
            let mut bad = q.clone();
            bad[field] = wrong;
            assert!(checked(&bad).is_err(), "{field}");
        }
        for (field, wrong) in [
            ("operator_id", q["sources"][0]["operator_id"].clone()),
            (
                "public_key_sha3",
                q["sources"][0]["public_key_sha3"].clone(),
            ),
            ("nonce_sha3", q["sources"][0]["nonce_sha3"].clone()),
            (
                "packet_evidence_sha3",
                q["sources"][0]["packet_evidence_sha3"].clone(),
            ),
            ("radius_ns", json!(0)),
            ("midpoint_unix_ns", json!(u64::MAX)),
            ("signature_verified", json!(true)),
        ] {
            let mut bad = q.clone();
            bad["sources"][1][field] = wrong;
            assert!(checked(&bad).is_err(), "{field}");
        }
        let mut bad = q.clone();
        bad["sources"][0]["sent"]["boot_id"] = json!(Uuid::from_u128(900));
        assert!(checked(&bad).is_err());
        let mut bad = q.clone();
        bad["sources"][0]["received"]["monotonic_raw_ns"] = json!(0);
        assert!(checked(&bad).is_err());
        let mut bad = q.clone();
        bad["sources"][1]["midpoint_unix_ns"] = json!(mid + 40 * NANO);
        assert!(checked(&bad).is_err());
        let mut bad = q.clone();
        for source in bad["sources"].as_array_mut().unwrap() {
            source["radius_ns"] = json!(3 * NANO);
        }
        assert!(checked(&bad).is_err());
        let mut bad = q.clone();
        bad["sources"][1]["midpoint_unix_ns"] = json!(mid + 1);
        assert!(checked(&bad).is_err()); // not exact anchor
        let raw = serde_json::to_vec(&q).unwrap();
        assert!(a.check_quorum_claims(&raw, [0; 32]).is_err());
        assert!(a.check_quorum_claims(&raw, *a.digest()).is_err());

        // Deliberately unauthentic, opaque outer frames. The new evidence
        // diagnostic binds bytes, and must not be confused with RFC crypto.
        let hex = |bytes: &[u8]| {
            Sha3_256::digest(bytes)
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>()
        };
        let mut entries = Vec::new();
        for i in 0..3_u8 {
            let mut entry = vec![40 + i; 32];
            entry.extend_from_slice(&[50 + i; 32]);
            for marker in [1 + i, 11 + i] {
                entry.extend_from_slice(&16_u32.to_be_bytes());
                entry.extend_from_slice(b"ROUGHTIM");
                entry.extend_from_slice(&4_u32.to_le_bytes());
                entry.extend_from_slice(&[marker; 4]);
            }
            entries.push(entry);
        }
        let make = |entries: &[Vec<u8>]| {
            let mut bound = q.clone();
            for (i, entry) in entries.iter().enumerate() {
                bound["sources"][i]["public_key_sha3"] = json!(hex(&entry[..32]));
                bound["sources"][i]["nonce_sha3"] = json!(hex(&entry[32..64]));
                let mut framed = PACKET_EVIDENCE_MAGIC.to_vec();
                framed.extend_from_slice(entry);
                bound["sources"][i]["packet_evidence_sha3"] = json!(hex(&framed));
            }
            let raw = serde_json::to_vec(&bound).unwrap();
            let pin: [u8; 32] = Sha3_256::digest(&raw).into();
            let mut evidence = PACKET_EVIDENCE_MAGIC.to_vec();
            evidence.extend_from_slice(&pin);
            for entry in entries {
                evidence.extend_from_slice(entry);
            }
            (raw, pin, evidence)
        };
        let (raw, pin, evidence) = make(&entries);
        let evidence_pin: [u8; 32] = Sha3_256::digest(&evidence).into();
        assert_eq!(
            a.check_quorum_packet_evidence(&raw, pin, &evidence, evidence_pin)
                .unwrap(),
            result
        );
        for offset in [0, 8, 40, 72, 104, 108, 116, 120, 124, 127] {
            let mut bad = evidence.clone();
            bad[offset] ^= 1;
            assert!(
                a.check_quorum_packet_evidence(&raw, pin, &bad, Sha3_256::digest(&bad).into())
                    .is_err(),
                "{offset}"
            );
        }
        for length in [0, 40, evidence.len() - 1] {
            let bad = &evidence[..length];
            assert!(
                a.check_quorum_packet_evidence(&raw, pin, bad, Sha3_256::digest(bad).into())
                    .is_err()
            );
        }
        let mut trailing = evidence.clone();
        trailing.push(0);
        assert!(
            a.check_quorum_packet_evidence(
                &raw,
                pin,
                &trailing,
                Sha3_256::digest(&trailing).into()
            )
            .is_err()
        );
        assert!(
            a.check_quorum_packet_evidence(&raw, pin, &evidence, [1; 32])
                .is_err()
        );
        let mut malformed = entries.clone();
        malformed[1][64..68].copy_from_slice(&u32::MAX.to_be_bytes());
        let (raw, pin, evidence) = make(&malformed);
        assert!(
            a.check_quorum_packet_evidence(
                &raw,
                pin,
                &evidence,
                Sha3_256::digest(&evidence).into()
            )
            .is_err()
        );
        let mut duplicate = entries.clone();
        duplicate[1][64..84].copy_from_slice(&entries[0][64..84]);
        let (raw, pin, evidence) = make(&duplicate);
        assert!(
            a.check_quorum_packet_evidence(
                &raw,
                pin,
                &evidence,
                Sha3_256::digest(&evidence).into()
            )
            .is_err()
        );

        // Same exact arithmetic and local envelope, now backed by independent
        // synthetic Ed25519 vectors. The byte-only diagnostic must still
        // accept its opaque test frames, but the signature path must not.
        use crate::native_roughtime::tests::{bytes, vectors};
        let signed_vectors: Vec<_> = vectors().into_iter().filter(|v| v.valid).collect();
        let selected: [ExpectedRoughtimeSource<'_>; 3] =
            std::array::from_fn(|i| ExpectedRoughtimeSource {
                operator_id: ["synthetic-0", "synthetic-1", "synthetic-2"][i],
                public_key: bytes(&signed_vectors[i].key).try_into().unwrap(),
                request_nonce: bytes(&signed_vectors[i].nonce).try_into().unwrap(),
            });
        let signed_entries: Vec<Vec<u8>> = signed_vectors
            .iter()
            .zip(&selected)
            .map(|(v, selected)| {
                let mut entry = selected.public_key.to_vec();
                entry.extend_from_slice(&selected.request_nonce);
                for packet in [bytes(&v.request), bytes(&v.response)] {
                    entry.extend_from_slice(&(packet.len() as u32).to_be_bytes());
                    entry.extend_from_slice(&packet);
                }
                entry
            })
            .collect();
        let (raw, pin, evidence) = make(&signed_entries);
        let signed =
            |raw: &[u8], pin, evidence: &[u8], selected: &[ExpectedRoughtimeSource<'_>; 3]| {
                a.check_signed_quorum_packet_evidence(
                    raw,
                    pin,
                    evidence,
                    Sha3_256::digest(evidence).into(),
                    selected,
                )
            };
        assert_eq!(signed(&raw, pin, &evidence, &selected).unwrap(), result);
        let mut wrong = selected;
        wrong[0].request_nonce[0] ^= 1;
        assert!(signed(&raw, pin, &evidence, &wrong).is_err());
        wrong[0].request_nonce[0] ^= 1;
        wrong[0].public_key[0] ^= 1;
        assert!(signed(&raw, pin, &evidence, &wrong).is_err());
        wrong[0].public_key[0] ^= 1;
        wrong[0].operator_id = "different-operator";
        assert!(signed(&raw, pin, &evidence, &wrong).is_err());
        wrong[0].operator_id = "synthetic-0";
        // Re-pin corrupted packet bytes and the entire envelope. Old byte
        // binding accepts this; signature validation must reject it.
        let mut bad = signed_entries.clone();
        *bad[0].last_mut().unwrap() ^= 1;
        let (raw, pin, evidence) = make(&bad);
        assert!(
            a.check_quorum_packet_evidence(
                &raw,
                pin,
                &evidence,
                Sha3_256::digest(&evidence).into()
            )
            .is_ok()
        );
        assert!(signed(&raw, pin, &evidence, &wrong).is_err());
        // The third outlier does not change the median. A modified claimed
        // timestamp can pass the arithmetic but must fail the signature path.
        let (raw, _pin, evidence) = make(&signed_entries);
        let mut altered: Value = serde_json::from_slice(&raw).unwrap();
        altered["sources"][2]["midpoint_unix_ns"] = json!((UTC + 30) * NANO);
        let raw = serde_json::to_vec(&altered).unwrap();
        let pin: [u8; 32] = Sha3_256::digest(&raw).into();
        let mut evidence = evidence;
        evidence[8..40].copy_from_slice(&pin);
        assert!(
            a.check_quorum_packet_evidence(
                &raw,
                pin,
                &evidence,
                Sha3_256::digest(&evidence).into()
            )
            .is_ok()
        );
        assert!(signed(&raw, pin, &evidence, &wrong).is_err());
    }

    #[test]
    fn packet_evidence_outer_framing_is_bounded_and_exact() {
        let mut data = 16_u32.to_be_bytes().to_vec();
        data.extend_from_slice(b"ROUGHTIM");
        data.extend_from_slice(&4_u32.to_le_bytes());
        data.extend_from_slice(&[1; 4]);
        data.push(99);
        assert_eq!(
            take_raw_time_packet(&data).unwrap(),
            (&data[4..20], &[99][..])
        );
        for bad in [&data[..3], &data[..19]] {
            assert!(take_raw_time_packet(bad).is_err());
        }
        let mut bad = data.clone();
        bad[12] = 8;
        assert!(take_raw_time_packet(&bad).is_err());
        let mut bad = data.clone();
        bad[4] = 0;
        assert!(take_raw_time_packet(&bad).is_err());
        let mut bad = data.clone();
        bad[..4].copy_from_slice(&((MAX_RAW_TIME_PACKET + 1) as u32).to_be_bytes());
        assert!(take_raw_time_packet(&bad).is_err());
    }

    #[test]
    fn attested_window_contains_entire_runtime_with_margin() {
        let a = parse(&fixture()).unwrap();
        let (interval, _) = a.interval_at(sample(110, 100)).unwrap();
        assert!(interval.earliest_unix_ns < (UTC + 10) * NANO);
        assert!(interval.latest_unix_ns > (UTC + 12) * NANO);
        let max = Duration::from_secs(600);
        assert!(
            a.window_at(sample(110, 100), UTC * NANO, (UTC + 610) * NANO, 600 * NANO)
                .is_err()
        );
        assert!(
            a.window_at(
                sample(110, 100),
                (UTC + 10) * NANO,
                (UTC + 1000) * NANO,
                600 * NANO
            )
            .is_err()
        );
        let window = a.check_at(sample(110, 100), UTC, UTC + 1000, max).unwrap();
        assert!(window.recheck_at(sample(120, 110)).is_ok());
        assert!(window.recheck_at(sample(109, 99)).is_err());
        assert!(window.recheck_at(sample(600, 590)).is_err());
    }
    #[test]
    fn small_overlapping_suspend_never_uses_raw_to_extend_utc_deadline() {
        let a = parse(&fixture()).unwrap();
        let mut recent = sample(110, 100);
        recent.boottime_before_ns += 100_000_000;
        recent.boottime_after_ns += 100_000_000;
        let (interval, age_upper) = a.interval_at(recent).unwrap();
        let raw_upper = advance_upper(10 * NANO).unwrap();
        let boot_upper = advance_upper(10 * NANO + 101_000_000).unwrap();
        assert!(age_upper > raw_upper);
        assert_eq!(age_upper, boot_upper);
        assert_eq!(interval.latest_unix_ns, (UTC + 2) * NANO + boot_upper);
    }

    #[test]
    fn boot_namespace_future_suspend_stale_and_divergent_samples_fail_closed() {
        let a = parse(&fixture()).unwrap();
        for now in [
            MonotonicSample {
                boot_id: Uuid::from_u128(3),
                ..sample(110, 100)
            },
            MonotonicSample {
                time_namespace_inode: 9,
                ..sample(110, 100)
            },
            MonotonicSample {
                time_namespace_device: 9,
                ..sample(110, 100)
            },
            sample(99, 89),
            sample(600, 100),
            sample(110, 300),
            sample(3800, 3790),
            MonotonicSample {
                boottime_after_ns: 111 * NANO,
                ..sample(110, 100)
            },
        ] {
            assert!(a.interval_at(now).is_err(), "{now:?}");
        }
    }
    #[test]
    fn arithmetic_overflow_or_window_beyond_anchor_age_is_rejected() {
        let mut v = fixture();
        v["utc_lower_unix_ns"] = json!(u64::MAX - 1);
        v["utc_upper_unix_ns"] = json!(u64::MAX);
        let a = parse(&v).unwrap();
        assert!(a.interval_at(sample(110, 100)).is_err());
        let a = parse(&fixture()).unwrap();
        assert!(
            a.check_at(sample(110, 100), UTC, u64::MAX, Duration::from_secs(600))
                .is_err()
        );
        let a = parse(&fixture()).unwrap();
        assert!(
            a.check_at(
                sample(110, 100),
                UTC,
                UTC + 10_000,
                Duration::from_secs(3600)
            )
            .is_err()
        );
    }
    #[test]
    #[ignore = "metadata-only local Linux boot and time namespace observations; no UTC trust is asserted"]
    fn actual_monotonic_sample_only_has_local_identity() {
        let a = observe_monotonic().unwrap();
        let b = observe_monotonic().unwrap();
        assert!(a.valid() && b.valid() && a.same_clock(b));
        assert!(
            b.boottime_before_ns >= a.boottime_before_ns
                && b.monotonic_raw_ns >= a.monotonic_raw_ns
        );
    }
}
