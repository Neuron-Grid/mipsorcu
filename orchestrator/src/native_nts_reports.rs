//! Strict, source-specific report cross-check for the pinned chrony 4.9
//! collector. The reports are statements by a trusted collector, not
//! independent packet-authentication evidence. No clock is read, no
//! process is started, and no UTC or execution authority is produced.

pub mod live;

use std::net::{IpAddr, SocketAddr};

use crate::{
    native_clock_anchor::{
        MonotonicSample, OperatorUtcInterval, advance_lower, advance_upper, elapsed_clock_bounds,
    },
    native_nts_collector::{MAX_DRIFT_PPM, NtsMonitorQuery, PinnedNtsCollector},
};

const MAX_REPORT_BYTES: usize = 16 * 1024;
const MAX_SAMPLE_AGE: u64 = 20;
const MAX_KE_AGE: u64 = 90;
const NANO: u64 = 1_000_000_000;
// Outward allowance for the 25-bit signed coefficient in chrony's
// command-monitor protocol plus the 6/9 decimal place CSV formatting.
// This is a conversion margin only, not a clock error qualification.
const ROUND_MARGIN_NS: u64 = 4_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidNtsReport;

impl std::fmt::Display for InvalidNtsReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native NTS collector reports are invalid or inconsistent")
    }
}
impl std::error::Error for InvalidNtsReport {}

/// Observed child outcome, not a proof of process identity or stop.
/// A supervisor-initiated abort remains an abort even if the child
/// handles the signal and happens to exit with status zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsMonitorOutcome {
    Exited(i32),
    Signalled(i32),
    Aborted,
    Unknown,
}

/// One pinned chronyc invocation. A trusted observer must independently
/// obtain the query, outcome and full bounded stdout/stderr; these public
/// data fields cannot authenticate a live child or an output channel.
#[derive(Clone, Copy)]
pub struct NtsCommandOutput<'a> {
    pub query: NtsMonitorQuery,
    pub outcome: NtsMonitorOutcome,
    /// Both streams reached EOF without truncation, read error, overflow
    /// or cancellation. An incomplete observation must be false.
    pub streams_complete: bool,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
}

impl<'a> NtsCommandOutput<'a> {
    fn checked_stdout(self, expected: NtsMonitorQuery) -> Result<&'a [u8], InvalidNtsReport> {
        if self.query != expected
            || self.outcome != NtsMonitorOutcome::Exited(0)
            || !self.streams_complete
            || !self.stderr.is_empty()
            || self.stdout.is_empty()
            || self.stdout.len() > MAX_REPORT_BYTES
        {
            return Err(InvalidNtsReport);
        }
        Ok(self.stdout)
    }
}

#[derive(Clone, Copy)]
pub struct NtsReportBytes<'a> {
    pub ntpdata: NtsCommandOutput<'a>,
    pub authdata: NtsCommandOutput<'a>,
    pub sources: NtsCommandOutput<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PacketReport {
    endpoint: SocketAddr,
    stratum: u64,
    offset_ns: i64,
    root_delay_ns: u64,
    root_dispersion_ns: u64,
    peer_delay_ns: u64,
    peer_dispersion_ns: u64,
    counters: [u64; 8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AuthReport {
    ip: IpAddr,
    key_id: u64,
    algorithm: u64,
    key_bits: u64,
    last_ke_age: u64,
    attempts: u64,
    cookies: u64,
    cookie_length: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SourceReport {
    ip: IpAddr,
    selected: bool,
    stratum: u64,
    reach: u64,
    age: u64,
    adjusted_offset_ns: i64,
    original_offset_ns: i64,
    reported_error_ns: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedNtsSourceReport {
    packet: PacketReport,
    auth: AuthReport,
    source: SourceReport,
    conditional_error_ns: u64,
}

impl CheckedNtsSourceReport {
    pub fn endpoint(&self) -> SocketAddr {
        self.packet.endpoint
    }
    /// Positive offsets mean the collector's cooked local clock was ahead
    /// of the remote source. The time basis is NOT raw CLOCK_REALTIME.
    pub fn adjusted_offset_ns(&self) -> i64 {
        self.source.adjusted_offset_ns
    }
    /// Seconds since the last good sample as reported by chrony. The
    /// underlying timestamp is rounded to seconds; this is not a precise
    /// collection timestamp and still needs a conservative age margin.
    pub fn reported_age_seconds(&self) -> u64 {
        self.source.age
    }
    /// Conditional root distance with outward conversion margin, not a
    /// hard bound on remote clock accuracy, sampling provenance or drift.
    pub fn conditional_error_ns(&self) -> u64 {
        self.conditional_error_ns
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedNtsReports {
    authority_digest: [u8; 32],
    sources: [CheckedNtsSourceReport; 3],
}

impl CheckedNtsReports {
    pub fn authority_digest(&self) -> &[u8; 32] {
        &self.authority_digest
    }
    pub fn sources(&self) -> &[CheckedNtsSourceReport; 3] {
        &self.sources
    }
}

fn rows<const N: usize>(raw: &[u8]) -> Result<[[&str; N]; 3], InvalidNtsReport> {
    if raw.is_empty() || raw.len() > MAX_REPORT_BYTES || raw.last() != Some(&b'\n') {
        return Err(InvalidNtsReport);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| InvalidNtsReport)?;
    let mut result = Vec::with_capacity(3);
    for line in raw.strip_suffix('\n').ok_or(InvalidNtsReport)?.split('\n') {
        if line.is_empty() || !line.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(InvalidNtsReport);
        }
        // Chrony prints its fields separated by literal commas, not RFC CSV
        // quoting. Unexpected commas (including in refid text) fail closed.
        let fields: [&str; N] = line
            .split(',')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| InvalidNtsReport)?;
        result.push(fields);
    }
    result.try_into().map_err(|_| InvalidNtsReport)
}

fn uint(value: &str, max: u64) -> Result<u64, InvalidNtsReport> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InvalidNtsReport);
    }
    let n = value.parse::<u64>().map_err(|_| InvalidNtsReport)?;
    if n > max {
        return Err(InvalidNtsReport);
    }
    Ok(n)
}

fn signed_int(value: &str, min: i64, max: i64) -> Result<i64, InvalidNtsReport> {
    let raw = value.strip_prefix('-').unwrap_or(value);
    uint(raw, i64::MAX as u64)?;
    let n = value.parse::<i64>().map_err(|_| InvalidNtsReport)?;
    if n < min || n > max {
        return Err(InvalidNtsReport);
    }
    Ok(n)
}

fn decimal_ns(value: &str, digits: u32, max_seconds: u64) -> Result<i64, InvalidNtsReport> {
    let negative = value.starts_with('-');
    let raw = value.strip_prefix('-').unwrap_or(value);
    let (whole, frac) = raw.split_once('.').ok_or(InvalidNtsReport)?;
    if frac.len() != digits as usize || digits > 9 {
        return Err(InvalidNtsReport);
    }
    let whole = uint(whole, max_seconds)?;
    let frac = uint(frac, 10u64.pow(digits) - 1)?;
    let n = whole
        .checked_mul(NANO)
        .and_then(|v| v.checked_add(frac * 10u64.pow(9 - digits)))
        .ok_or(InvalidNtsReport)?;
    if n > max_seconds.checked_mul(NANO).ok_or(InvalidNtsReport)? {
        return Err(InvalidNtsReport);
    }
    let n = i64::try_from(n).map_err(|_| InvalidNtsReport)?;
    Ok(if negative { -n } else { n })
}

fn nonnegative(value: &str, digits: u32, max: u64) -> Result<u64, InvalidNtsReport> {
    u64::try_from(decimal_ns(value, digits, max)?).map_err(|_| InvalidNtsReport)
}

fn ip(value: &str) -> Result<IpAddr, InvalidNtsReport> {
    value.parse().map_err(|_| InvalidNtsReport)
}

fn refid(value: &str) -> Result<(), InvalidNtsReport> {
    if value.len() != 8
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return Err(InvalidNtsReport);
    }
    Ok(())
}

// client.c:process_cmd_ntpdata + print_report in chrony 4.9.
// The authenticated flag reflects configuration; test5 plus authdata
// are additionally required, together with all other packet tests.
fn packet(f: [&str; 38]) -> Result<PacketReport, InvalidNtsReport> {
    let remote = ip(f[0])?;
    refid(f[1])?;
    let port = u16::try_from(uint(f[2], u16::MAX as u64)?).map_err(|_| InvalidNtsReport)?;
    if port == 0 {
        return Err(InvalidNtsReport);
    }
    ip(f[3])?;
    refid(f[4])?;
    if f[5] != "Normal"
        || f[6] != "4"
        || f[7] != "Server"
        || f[23..26] != ["111", "111", "1111"]
        || f[26] != "No"
        || f[27] != "Yes"
        || !matches!(f[28], "Daemon" | "Kernel" | "Hardware")
        || !matches!(f[29], "Daemon" | "Kernel" | "Hardware")
    {
        return Err(InvalidNtsReport);
    }
    let stratum = uint(f[8], 15)?;
    if stratum == 0 {
        return Err(InvalidNtsReport);
    }
    signed_int(f[9], -6, 24)?;
    uint(f[10], 1 << 24)?;
    signed_int(f[11], -64, 0)?;
    nonnegative(f[12], 9, 1)?;
    let root_delay_ns = nonnegative(f[13], 6, 5)?;
    let root_dispersion_ns = nonnegative(f[14], 6, 5)?;
    refid(f[15])?;
    if f[16].len() > 4 {
        return Err(InvalidNtsReport);
    }
    if nonnegative(f[17], 9, 10_000_000_000)? == 0 {
        return Err(InvalidNtsReport);
    }
    let offset_ns = decimal_ns(f[18], 9, 86_400)?;
    let peer_delay_ns = nonnegative(f[19], 9, 2)?;
    let peer_dispersion_ns = nonnegative(f[20], 9, 5)?;
    nonnegative(f[21], 9, 2)?;
    let jitter_asymmetry = decimal_ns(f[22], 2, 1)?;
    if jitter_asymmetry.unsigned_abs() > NANO / 2 {
        return Err(InvalidNtsReport);
    }
    let mut counters = [0; 8];
    for (slot, v) in counters.iter_mut().zip(&f[30..]) {
        *slot = uint(v, u32::MAX as u64)?;
    }
    let [tx, rx, valid, good, ktx, krx, htx, hrx] = counters;
    if good == 0
        || good > valid
        || valid > rx
        || good > tx
        || ktx > tx
        || krx > rx
        || htx > tx
        || hrx > rx
    {
        return Err(InvalidNtsReport);
    }
    Ok(PacketReport {
        endpoint: SocketAddr::new(remote, port),
        stratum,
        offset_ns,
        root_delay_ns,
        root_dispersion_ns,
        peer_delay_ns,
        peer_dispersion_ns,
        counters,
    })
}

fn auth(f: [&str; 10]) -> Result<AuthReport, InvalidNtsReport> {
    // Fresh bounded collector only: context_id starts at zero, increments
    // for each successful KE; attempts reset to zero on a verified
    // response (nts_ntp_client.c). Require the first context and no
    // pending retry. A source-address reset can also reset the context,
    // so this is not independent proof of a first handshake; live
    // qualification must prohibit source reconfiguration and cache use.
    if f[1] != "NTS" || f[2] != "1" || f[6] != "0" || f[7] != "0" {
        return Err(InvalidNtsReport);
    }
    let key_bits = uint(f[4], 512)?;
    let algorithm = uint(f[3], u16::MAX as u64)?;
    let cookies = uint(f[8], 8)?;
    let cookie_length = uint(f[9], 256)?;
    // Chrony 4.9 supports AEAD_AES_SIV_CMAC_256 and AES-GCM-SIV,
    // exact qualified algorithm selection remains a live property.
    if !matches!((algorithm, key_bits), (15, 256) | (30, 128)) || cookies == 0 || cookie_length == 0
    {
        return Err(InvalidNtsReport);
    }
    Ok(AuthReport {
        ip: ip(f[0])?,
        key_id: uint(f[2], u32::MAX as u64)?,
        algorithm,
        key_bits,
        last_ke_age: uint(f[5], MAX_KE_AGE)?,
        attempts: uint(f[6], u16::MAX as u64)?,
        cookies,
        cookie_length,
    })
}

fn source(f: [&str; 10]) -> Result<SourceReport, InvalidNtsReport> {
    if f[0] != "^" || !matches!(f[1], "*" | "-") {
        return Err(InvalidNtsReport);
    }
    let stratum = uint(f[3], 15)?;
    if stratum == 0
        || f[4] != "4"
        || f[5].is_empty()
        || !f[5].bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return Err(InvalidNtsReport);
    }
    let reach = u64::from_str_radix(f[5], 8).map_err(|_| InvalidNtsReport)?;
    if reach > 255 || reach & 1 == 0 {
        return Err(InvalidNtsReport);
    }
    Ok(SourceReport {
        ip: ip(f[2])?,
        selected: f[1] == "*",
        stratum,
        reach,
        age: uint(f[6], MAX_SAMPLE_AGE)?,
        adjusted_offset_ns: decimal_ns(f[7], 9, 86_400)?,
        original_offset_ns: decimal_ns(f[8], 9, 86_400)?,
        reported_error_ns: nonnegative(f[9], 9, 5)?,
    })
}

/// All three independently selected destinations must have a matching row,
/// one selected and two selectable, latest valid-and-good NTS measurement,
/// matching original offset, and mutually consistent root distance claims.
/// This does not establish that the report came from the qualified process
/// or that the clock/measurement is fresh. That requires a separate live
/// identity and time-bracket check; it does not mint an execution authority.
pub fn check_steady_reports(
    authority: &PinnedNtsCollector,
    before: NtsReportBytes<'_>,
    after: NtsReportBytes<'_>,
) -> Result<CheckedNtsReports, InvalidNtsReport> {
    let parse = |bytes: NtsReportBytes<'_>| -> Result<CheckedNtsReports, InvalidNtsReport> {
        let packets = rows::<38>(bytes.ntpdata.checked_stdout(NtsMonitorQuery::NtpData)?)?
            .map(packet)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        let auths = rows::<10>(bytes.authdata.checked_stdout(NtsMonitorQuery::AuthData)?)?
            .map(auth)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        let sources = rows::<10>(bytes.sources.checked_stdout(NtsMonitorQuery::Sources)?)?
            .map(source)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        if sources.iter().filter(|s| s.selected).count() != 1 {
            return Err(InvalidNtsReport);
        }
        let mut checked = Vec::with_capacity(3);
        for operator in authority.operators() {
            let target = operator.ntp_endpoint();
            let [packet] = packets
                .iter()
                .filter(|p| p.endpoint == target)
                .collect::<Vec<_>>()[..]
            else {
                return Err(InvalidNtsReport);
            };
            let [auth] = auths
                .iter()
                .filter(|a| a.ip == target.ip())
                .collect::<Vec<_>>()[..]
            else {
                return Err(InvalidNtsReport);
            };
            let [source] = sources
                .iter()
                .filter(|s| s.ip == target.ip())
                .collect::<Vec<_>>()[..]
            else {
                return Err(InvalidNtsReport);
            };
            if packet.stratum != source.stratum
                || packet.offset_ns.checked_neg() != Some(source.original_offset_ns)
            {
                return Err(InvalidNtsReport);
            }
            let distance = packet
                .root_delay_ns
                .checked_add(packet.peer_delay_ns)
                .ok_or(InvalidNtsReport)?
                .div_ceil(2)
                .checked_add(packet.root_dispersion_ns)
                .and_then(|v| v.checked_add(packet.peer_dispersion_ns))
                .ok_or(InvalidNtsReport)?;
            let margin = ROUND_MARGIN_NS + distance.div_ceil(1 << 20);
            if distance.abs_diff(source.reported_error_ns) > margin {
                return Err(InvalidNtsReport);
            }
            let conditional_error_ns = distance
                .max(source.reported_error_ns)
                .checked_add(margin)
                .ok_or(InvalidNtsReport)?;
            if conditional_error_ns > (5 * NANO) / 2 {
                return Err(InvalidNtsReport);
            }
            checked.push(CheckedNtsSourceReport {
                packet: packet.clone(),
                auth: auth.clone(),
                source: source.clone(),
                conditional_error_ns,
            });
        }
        Ok(CheckedNtsReports {
            authority_digest: *authority.digest(),
            sources: checked.try_into().map_err(|_| InvalidNtsReport)?,
        })
    };
    let mut first = parse(before)?;
    let last = parse(after)?;
    for (a, b) in first.sources.iter_mut().zip(&last.sources) {
        // Age changes are the only permitted differences. A live caller
        // must also prove that all reports were bracketed tightly in time.
        if b.source.age < a.source.age
            || b.source.age - a.source.age > 2
            || b.auth.last_ke_age < a.auth.last_ke_age
            || b.auth.last_ke_age - a.auth.last_ke_age > 2
        {
            return Err(InvalidNtsReport);
        }
        a.source.age = b.source.age;
        a.auth.last_ke_age = b.auth.last_ke_age;
    }
    if first != last {
        return Err(InvalidNtsReport);
    }
    Ok(last)
}

// The host's independent rate qualification must bound raw elapsed time by
// 10,000 ppm. The pinned chrony maxdrift is 1,000 ppm; allow twice that
// for frequency excursions (chrony.conf 4.9 authselectmode documentation).
// 13,000 ppm rounds outward the multiplicative combined rate bound.
// None of these assumptions are certified by the command-monitor reports.
const COOKED_RATE_MARGIN_PPM: u64 = 13_000;
const PPM: u128 = 1_000_000;
const MAX_BRACKET_NS: u64 = 2 * NANO;
const MAX_UTC_WIDTH_NS: u64 = 5 * NANO;

#[derive(Clone, Debug, Eq, PartialEq)]
struct TrackingReport {
    refid: String,
    selected_ip: IpAddr,
    stratum: u64,
    ref_time_ns: u64,
    correction_ns: i64,
    last_offset_ns: i64,
    rms_offset_ns: u64,
    frequency: i64,
    residual_frequency: i64,
    skew: u64,
    root_delay_ns: u64,
    root_dispersion_ns: u64,
    update_interval_ns: u64,
}

fn tracking(raw: &[u8]) -> Result<TrackingReport, InvalidNtsReport> {
    if raw.is_empty() || raw.len() > MAX_REPORT_BYTES || raw.last() != Some(&b'\n') {
        return Err(InvalidNtsReport);
    }
    let line = std::str::from_utf8(&raw[..raw.len() - 1]).map_err(|_| InvalidNtsReport)?;
    if !line.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(InvalidNtsReport);
    }
    let f: [&str; 14] = line
        .split(',')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| InvalidNtsReport)?;
    refid(f[0])?;
    let stratum = uint(f[2], 15)?;
    let ref_time_ns = nonnegative(f[3], 9, 10_000_000_000)?;
    if f[0] == "00000000" || stratum < 2 || ref_time_ns == 0 || f[13] != "Normal" {
        return Err(InvalidNtsReport);
    }
    Ok(TrackingReport {
        refid: f[0].to_owned(),
        selected_ip: ip(f[1])?,
        stratum,
        ref_time_ns,
        correction_ns: decimal_ns(f[4], 9, 86_400)?,
        last_offset_ns: decimal_ns(f[5], 9, 86_400)?,
        rms_offset_ns: nonnegative(f[6], 9, 86_400)?,
        // Decimal parser scales by 1e9 even for ppm. These fields are
        // compared as encoded integers, not treated as seconds.
        frequency: decimal_ns(f[7], 3, MAX_DRIFT_PPM)?,
        residual_frequency: decimal_ns(f[8], 3, 100_000)?,
        skew: nonnegative(f[9], 3, 100_000)?,
        root_delay_ns: nonnegative(f[10], 9, 5)?,
        root_dispersion_ns: nonnegative(f[11], 9, 5)?,
        update_interval_ns: nonnegative(f[12], 1, 90)?,
    })
}

/// External sampler's realtime observation inside the corresponding
/// BOOTTIME bracket. It must be read between those monotonic samples,
/// in the same process/clock namespace as the qualified collector.
/// Caller-provided values are not live proof of any of these conditions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsClockObservation {
    pub monotonic: MonotonicSample,
    pub realtime_unix_ns: u64,
}

/// Required query order: first_clock, first_tracking, first_reports,
/// last_reports, last_tracking, last_clock. All observations must come
/// from the same independently qualified fresh collector and private
/// command socket. This struct only represents the observations.
pub struct NtsIntervalEvidence<'a> {
    pub first_clock: NtsClockObservation,
    pub first_tracking: NtsCommandOutput<'a>,
    pub first_reports: NtsReportBytes<'a>,
    pub last_reports: NtsReportBytes<'a>,
    pub last_tracking: NtsCommandOutput<'a>,
    pub last_clock: NtsClockObservation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Conditional UTC hull at the LAST observation, not an authenticated
/// timestamp or execution permit. The assumptions of trusted collector,
/// independently qualified local clock rate and accurate time sources
/// must be established outside this parser.
pub struct ConditionalNtsInterval {
    authority_digest: [u8; 32],
    sample: MonotonicSample,
    hull: OperatorUtcInterval,
    intervals: [OperatorUtcInterval; 3],
}

impl ConditionalNtsInterval {
    pub fn authority_digest(&self) -> &[u8; 32] {
        &self.authority_digest
    }
    pub fn sample(&self) -> MonotonicSample {
        self.sample
    }
    pub fn hull(&self) -> OperatorUtcInterval {
        self.hull
    }
    pub fn intervals(&self) -> &[OperatorUtcInterval; 3] {
        &self.intervals
    }
}

/// Captured stdout from the exact fixed eight-command chronyc -m invocation.
/// The live runner must independently establish the executable, arguments,
/// child identity and stop, deadline, complete streams and original socket.
/// This pure data type proves none of those facts.
#[derive(Clone, Copy)]
pub struct NtsBatchOutput<'a> {
    pub outcome: NtsMonitorOutcome,
    pub streams_complete: bool,
    pub stdout: &'a [u8],
    pub stderr: &'a [u8],
}

/// Independently observed pipe channel. The exec-status pipe must be
/// CLOEXEC in the child and have no bytes on a successful exec; any data
/// on stderr or the exec-status pipe is a failed collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsCaptureChannel {
    Stdout,
    Stderr,
    ExecStatus,
}

impl NtsCaptureChannel {
    fn index(self) -> usize {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
            Self::ExecStatus => 2,
        }
    }
}

/// Bounded capture state for the future trusted monitor. It does not read
/// clocks, pipes or a pidfd itself. The caller must independently prove the
/// actual child, exact pipe endpoints, actual blocking/EOF/error outcomes,
/// deadline clock namespace, full stop and idle socket before adoption.
pub struct NtsMonitorCapture {
    last_ns: u64,
    deadline_ns: u64,
    eof: [bool; 3],
    reaped: bool,
    failed: bool,
    stdout: Vec<u8>,
}

/// A complete, framed capture of the supplied observations, not a live
/// execution, UTC or stop authorization. No partial output is exposed.
pub struct NtsOwnedBatch {
    stdout: Vec<u8>,
}
impl NtsOwnedBatch {
    pub fn as_output(&self) -> NtsBatchOutput<'_> {
        NtsBatchOutput {
            outcome: NtsMonitorOutcome::Exited(0),
            streams_complete: true,
            stdout: &self.stdout,
            stderr: b"",
        }
    }
}

impl NtsMonitorCapture {
    pub fn new(start_ns: u64, deadline_ns: u64) -> Result<Self, InvalidNtsReport> {
        let span = deadline_ns.checked_sub(start_ns).ok_or(InvalidNtsReport)?;
        if start_ns == 0 || span == 0 || span > MAX_BRACKET_NS {
            return Err(InvalidNtsReport);
        }
        Ok(Self {
            last_ns: start_ns,
            deadline_ns,
            eof: [false; 3],
            reaped: false,
            failed: false,
            stdout: Vec::new(),
        })
    }

    fn reject<T>(&mut self) -> Result<T, InvalidNtsReport> {
        self.failed = true;
        self.stdout.clear();
        Err(InvalidNtsReport)
    }

    /// An explicit timeout, read error, signal/cancellation or uncertainty
    /// is irreversible, even if a later exit status happens to be zero.
    pub fn abort(&mut self) {
        self.failed = true;
        self.stdout.clear();
    }

    fn observe_time(&mut self, now_ns: u64) -> Result<(), InvalidNtsReport> {
        if self.failed || now_ns < self.last_ns || now_ns >= self.deadline_ns {
            return self.reject();
        }
        self.last_ns = now_ns;
        Ok(())
    }

    /// Feed one positive read, not a zero-length EOF or transient EAGAIN.
    /// A real runner must independently apply the same deadline to polling
    /// and all reads; callers cannot use this checker as a timer.
    pub fn read(
        &mut self,
        now_ns: u64,
        channel: NtsCaptureChannel,
        data: &[u8],
    ) -> Result<(), InvalidNtsReport> {
        self.observe_time(now_ns)?;
        if self.eof[channel.index()]
            || data.is_empty()
            || channel != NtsCaptureChannel::Stdout
            || data.len() > MAX_REPORT_BYTES.saturating_sub(self.stdout.len())
        {
            return self.reject();
        }
        self.stdout.extend_from_slice(data);
        Ok(())
    }

    /// Only an actual zero-length pipe read counts as EOF. Poll HUP, child
    /// exit, descriptor close and an interrupted read are not EOF.
    pub fn eof(&mut self, now_ns: u64, channel: NtsCaptureChannel) -> Result<(), InvalidNtsReport> {
        self.observe_time(now_ns)?;
        if self.eof[channel.index()] {
            return self.reject();
        }
        self.eof[channel.index()] = true;
        Ok(())
    }

    /// A trusted runner must call this only after reaping the original
    /// child via its held pidfd; exit notification alone is insufficient.
    pub fn reaped(
        &mut self,
        now_ns: u64,
        outcome: NtsMonitorOutcome,
    ) -> Result<(), InvalidNtsReport> {
        self.observe_time(now_ns)?;
        if self.reaped || outcome != NtsMonitorOutcome::Exited(0) {
            return self.reject();
        }
        self.reaped = true;
        Ok(())
    }

    pub fn finish(mut self, now_ns: u64) -> Result<NtsOwnedBatch, InvalidNtsReport> {
        self.observe_time(now_ns)?;
        if !self.reaped || self.eof != [true; 3] {
            return self.reject();
        }
        let owned = NtsOwnedBatch {
            stdout: self.stdout,
        };
        // Framing is checked before exposing even the complete capture.
        // Actual report semantics and interval still require the parser.
        split_batch(owned.as_output())?;
        Ok(owned)
    }
}

fn split_batch(batch: NtsBatchOutput<'_>) -> Result<[&[u8]; 8], InvalidNtsReport> {
    if batch.outcome != NtsMonitorOutcome::Exited(0)
        || !batch.streams_complete
        || !batch.stderr.is_empty()
        || batch.stdout.is_empty()
        || batch.stdout.len() > MAX_REPORT_BYTES
        || batch.stdout.last() != Some(&b'\n')
    {
        return Err(InvalidNtsReport);
    }
    // chrony 4.9 CSV emits no per-command delimiters. Exactly three rows
    // per peer report and one per tracking report, no extra/partial row.
    let mut remaining = batch.stdout;
    let mut groups = [b"".as_slice(); 8];
    for (index, count) in [1usize, 3, 3, 3, 3, 3, 3, 1].into_iter().enumerate() {
        let mut end = 0usize;
        for _ in 0..count {
            let tail = remaining.get(end..).ok_or(InvalidNtsReport)?;
            let line = tail
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(InvalidNtsReport)?;
            if line == 0 || !tail[..line].iter().all(|b| (0x20..=0x7e).contains(b)) {
                return Err(InvalidNtsReport);
            }
            end = end.checked_add(line + 1).ok_or(InvalidNtsReport)?;
        }
        (groups[index], remaining) = remaining.split_at(end);
    }
    if !remaining.is_empty() {
        return Err(InvalidNtsReport);
    }
    Ok(groups)
}

/// Decode one complete batch in the fixed command order and independently
/// validate each report with the existing strict conditional interval parser.
/// A successful early command followed by quit can make chronyc -m exit 0;
/// exact count, schema, peer identity and coherence checks still reject.
/// No live authority or time-source authentication is issued.
pub fn check_conditional_batch(
    authority: &PinnedNtsCollector,
    first_clock: NtsClockObservation,
    last_clock: NtsClockObservation,
    batch: NtsBatchOutput<'_>,
) -> Result<ConditionalNtsInterval, InvalidNtsReport> {
    let groups = split_batch(batch)?;
    let output = |index: usize, query| NtsCommandOutput {
        query,
        outcome: batch.outcome,
        streams_complete: batch.streams_complete,
        stdout: groups[index],
        stderr: batch.stderr,
    };
    let reports = |start| NtsReportBytes {
        ntpdata: output(start, NtsMonitorQuery::NtpData),
        authdata: output(start + 1, NtsMonitorQuery::AuthData),
        sources: output(start + 2, NtsMonitorQuery::Sources),
    };
    check_conditional_interval(
        authority,
        NtsIntervalEvidence {
            first_clock,
            first_tracking: output(0, NtsMonitorQuery::Tracking),
            first_reports: reports(1),
            last_reports: reports(4),
            last_tracking: output(7, NtsMonitorQuery::Tracking),
            last_clock,
        },
    )
}

fn ceil_ratio(n: u128, d: u128) -> Result<u64, InvalidNtsReport> {
    u64::try_from(n.div_ceil(d)).map_err(|_| InvalidNtsReport)
}

fn rounding_ns(value: i64) -> u64 {
    // Signed 25-bit coefficient and nine decimal CSV digits. A deliberately
    // larger relative allowance (2^-23) plus 2 ns covers both conversions.
    value.unsigned_abs().div_ceil(1 << 23) + 2
}

fn conditional_bracket(
    first: NtsClockObservation,
    last: NtsClockObservation,
) -> Result<u64, InvalidNtsReport> {
    let (lo, hi) =
        elapsed_clock_bounds(first.monotonic, last.monotonic).map_err(|_| InvalidNtsReport)?;
    let wall = last
        .realtime_unix_ns
        .checked_sub(first.realtime_unix_ns)
        .ok_or(InvalidNtsReport)?;
    if first.realtime_unix_ns == 0
        || hi > MAX_BRACKET_NS
        || advance_lower(wall).ok_or(InvalidNtsReport)? > hi
        || advance_upper(wall).ok_or(InvalidNtsReport)? < lo
    {
        return Err(InvalidNtsReport);
    }
    Ok(hi)
}

/// Check a strictly bounded report batch and compute a conservative hull,
/// conditional on the stated trust and clock-rate assumptions. Repeated
/// matching claims are not proof of freshness or actual collector identity.
/// This function does not read clocks or issue runtime authorization.
pub fn check_conditional_interval(
    authority: &PinnedNtsCollector,
    evidence: NtsIntervalEvidence<'_>,
) -> Result<ConditionalNtsInterval, InvalidNtsReport> {
    let bracket_ns = conditional_bracket(evidence.first_clock, evidence.last_clock)?;
    let reports = check_steady_reports(authority, evidence.first_reports, evidence.last_reports)?;
    let first = tracking(
        evidence
            .first_tracking
            .checked_stdout(NtsMonitorQuery::Tracking)?,
    )?;
    let last = tracking(
        evidence
            .last_tracking
            .checked_stdout(NtsMonitorQuery::Tracking)?,
    )?;
    let selected = reports
        .sources
        .iter()
        .find(|s| s.source.selected)
        .ok_or(InvalidNtsReport)?;
    if last.selected_ip != selected.endpoint().ip()
        || last.stratum != selected.source.stratum + 1
        || first.refid != last.refid
        || first.selected_ip != last.selected_ip
        || first.stratum != last.stratum
        || first.ref_time_ns != last.ref_time_ns
        || first.last_offset_ns != last.last_offset_ns
        || first.rms_offset_ns != last.rms_offset_ns
        || first.frequency != last.frequency
        || first.residual_frequency != last.residual_frequency
        || first.skew != last.skew
        || first.update_interval_ns != last.update_interval_ns
    {
        return Err(InvalidNtsReport);
    }
    // Correction may drift continuously in -x mode. Compare the two
    // endpoints using a generous outward margin; an observed larger
    // jump is invalid, and unobserved compensating steps are outside
    // this claim (the local host and qualified collector are trusted).
    let correction_change_limit = ceil_ratio(
        u128::from(bracket_ns) * u128::from(COOKED_RATE_MARGIN_PPM),
        PPM,
    )?
    .checked_add(rounding_ns(first.correction_ns))
    .and_then(|v| v.checked_add(rounding_ns(last.correction_ns)))
    .ok_or(InvalidNtsReport)?;
    if first.correction_ns.abs_diff(last.correction_ns) > correction_change_limit {
        return Err(InvalidNtsReport);
    }
    let raw = i128::from(evidence.last_clock.realtime_unix_ns);
    let cooked = raw + i128::from(last.correction_ns);
    // A valid reference must not be in the future of the query bracket
    // or date from outside the bounded fresh-process collection window.
    let reference = i128::from(last.ref_time_ns);
    if reference > cooked + i128::from(bracket_ns) + i128::from(NANO)
        || cooked - reference > i128::from(120 * NANO)
    {
        return Err(InvalidNtsReport);
    }
    let mut ranges = Vec::with_capacity(3);
    for source in reports.sources() {
        // LastRx is based on the cooked time and on whole-second sample
        // times. Add two seconds, invert the lowest allowed rate and
        // include the full observation bracket. No filtered skew or
        // root dispersion is assumed to be a guaranteed drift bound.
        let age = (source.reported_age_seconds() + 2) * NANO;
        let max_age_ns = ceil_ratio(
            u128::from(age) * PPM,
            PPM - u128::from(COOKED_RATE_MARGIN_PPM),
        )?
        .checked_add(bracket_ns)
        .ok_or(InvalidNtsReport)?;
        let drift = ceil_ratio(
            u128::from(max_age_ns) * u128::from(COOKED_RATE_MARGIN_PPM),
            PPM,
        )?;
        let adjusted = source.adjusted_offset_ns();
        let radius = source
            .conditional_error_ns()
            .checked_add(drift)
            .and_then(|n| n.checked_add(rounding_ns(adjusted)))
            .and_then(|n| n.checked_add(rounding_ns(last.correction_ns)))
            // Cover the entire unobserved command timing interval rather
            // than infer a precise tracking timestamp from the output.
            .and_then(|n| n.checked_add(bracket_ns))
            .ok_or(InvalidNtsReport)?;
        let center = cooked - i128::from(adjusted);
        let earliest = u64::try_from(center - i128::from(radius)).map_err(|_| InvalidNtsReport)?;
        let latest = u64::try_from(center + i128::from(radius)).map_err(|_| InvalidNtsReport)?;
        if earliest == 0 {
            return Err(InvalidNtsReport);
        }
        ranges.push(OperatorUtcInterval {
            earliest_unix_ns: earliest,
            latest_unix_ns: latest,
        });
    }
    let intervals: [OperatorUtcInterval; 3] = ranges.try_into().map_err(|_| InvalidNtsReport)?;
    let shared_lo = intervals
        .iter()
        .map(|i| i.earliest_unix_ns)
        .max()
        .ok_or(InvalidNtsReport)?;
    let shared_hi = intervals
        .iter()
        .map(|i| i.latest_unix_ns)
        .min()
        .ok_or(InvalidNtsReport)?;
    let earliest_unix_ns = intervals
        .iter()
        .map(|i| i.earliest_unix_ns)
        .min()
        .ok_or(InvalidNtsReport)?;
    let latest_unix_ns = intervals
        .iter()
        .map(|i| i.latest_unix_ns)
        .max()
        .ok_or(InvalidNtsReport)?;
    // Do not narrow the reported uncertainty to the optimistic common
    // intersection. Require consistency AND bound the entire outer hull.
    if shared_lo > shared_hi || latest_unix_ns - earliest_unix_ns > MAX_UTC_WIDTH_NS {
        return Err(InvalidNtsReport);
    }
    Ok(ConditionalNtsInterval {
        authority_digest: *authority.digest(),
        sample: evidence.last_clock.monotonic,
        hull: OperatorUtcInterval {
            earliest_unix_ns,
            latest_unix_ns,
        },
        intervals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha3::{Digest, Sha3_256};

    fn authority() -> PinnedNtsCollector {
        let ops: Vec<_> = (1..=3)
            .map(|i| {
                json!({
                    "operator_id":format!("o{i}"),
                    "ke_hostname":format!("nts{i}.example"),
                    "ke_endpoint":format!("192.0.2.{i}:4460"),
                    "ntp_hostname":format!("nts{i}.example"),
                    "ntp_endpoint":format!("192.0.2.{i}:123"),
                    "certificate_set_sha3":format!("{i:02x}").repeat(32),
                    "leaf_spki_sha3":format!("{:02x}", i+10).repeat(32)
                })
            })
            .collect();
        use crate::native_nts_collector::{
            CHRONY_RELEASE_SHA256, PinnedNtsPeerEnrollment, chrony_vendor_patch_digest,
        };
        let value = json!({"version":1,"purpose":"native_nts_peer_enrollment","operators":ops});
        let raw = serde_json::to_vec(&value).unwrap();
        let enrollment =
            PinnedNtsPeerEnrollment::parse(&raw, Sha3_256::digest(&raw).into()).unwrap();
        let digest_hex =
            |bytes: &[u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let descriptor = json!({
            "version":2,"purpose":"native_nts_collector","chrony_version":"4.9",
            "chrony_release_sha256":CHRONY_RELEASE_SHA256,
            "chrony_patch_sha3":digest_hex(&chrony_vendor_patch_digest()),
            "enrollment_sha3":digest_hex(enrollment.digest()),
            "spki_table_sha3":digest_hex(&enrollment.spki_table_digest()),
            "chronyd_sha3":"a1".repeat(32),"chronyc_sha3":"a2".repeat(32)
        });
        let raw = serde_json::to_vec(&descriptor).unwrap();
        PinnedNtsCollector::parse(&raw, Sha3_256::digest(&raw).into(), enrollment).unwrap()
    }

    fn completed(query: NtsMonitorQuery, stdout: &[u8]) -> NtsCommandOutput<'_> {
        NtsCommandOutput {
            query,
            outcome: NtsMonitorOutcome::Exited(0),
            streams_complete: true,
            stdout,
            stderr: b"",
        }
    }

    #[derive(Clone)]
    struct Fixture {
        ntpdata: String,
        authdata: String,
        sources: String,
    }

    impl Fixture {
        fn new() -> Self {
            let mut ntpdata = String::new();
            let mut authdata = String::new();
            let mut sources = String::new();
            for i in 1..=3 {
                use std::fmt::Write as _;
                let state = if i == 1 { "*" } else { "-" };
                writeln!(ntpdata,"192.0.2.{i},C000020{i},123,192.0.2.10,C000020A,Normal,4,Server,1,4,16,-24,0.000000060,0.002000,0.001000,47505300,GPS,1800000000.000000000,-0.001000000,0.010000000,0.000100000,0.000010000,0.00,111,111,1111,No,Yes,Kernel,Kernel,6,6,6,6,6,6,0,0").unwrap();
                writeln!(authdata, "192.0.2.{i},NTS,1,15,256,5,0,0,8,100").unwrap();
                writeln!(
                    sources,
                    "^,{state},192.0.2.{i},1,4,17,2,0.001000000,0.001000000,0.007100000"
                )
                .unwrap();
            }
            Self {
                ntpdata,
                authdata,
                sources,
            }
        }
        fn report(&self) -> NtsReportBytes<'_> {
            NtsReportBytes {
                ntpdata: completed(NtsMonitorQuery::NtpData, self.ntpdata.as_bytes()),
                authdata: completed(NtsMonitorQuery::AuthData, self.authdata.as_bytes()),
                sources: completed(NtsMonitorQuery::Sources, self.sources.as_bytes()),
            }
        }
        fn change(&mut self, kind: usize, row: usize, column: usize, value: &str) {
            let text = match kind {
                0 => &mut self.ntpdata,
                1 => &mut self.authdata,
                _ => &mut self.sources,
            };
            let mut fields: Vec<Vec<String>> = text
                .lines()
                .map(|l| l.split(',').map(str::to_owned).collect())
                .collect();
            fields[row][column] = value.to_owned();
            *text = fields.into_iter().map(|f| f.join(",") + "\n").collect();
        }
    }

    #[test]
    fn accepts_coherent_fixed_three_rows_but_no_utc_authority() {
        let a = authority();
        let before = Fixture::new();
        let mut after = before.clone();
        after.change(2, 0, 6, "3");
        after.change(1, 0, 5, "6");
        let checked = check_steady_reports(&a, before.report(), after.report()).unwrap();
        assert_eq!(checked.authority_digest(), a.digest());
        assert_eq!(checked.sources()[0].endpoint().to_string(), "192.0.2.1:123");
        assert_eq!(checked.sources()[0].adjusted_offset_ns(), 1_000_000);
        assert_eq!(checked.sources()[0].reported_age_seconds(), 3);
        assert!(checked.sources()[0].conditional_error_ns() >= 7_100_000);
    }

    #[test]
    fn rejects_unauthenticated_bad_stale_inconsistent_or_substituted_rows() {
        let a = authority();
        for (kind, row, col, value) in [
            (0, 0, 27, "No"),
            (0, 0, 24, "011"),
            (0, 0, 25, "1110"),
            (0, 0, 5, "Not synchronised"),
            (0, 0, 26, "Yes"),
            (0, 0, 0, "192.0.2.9"),
            (0, 0, 2, "4123"),
            (0, 1, 0, "192.0.2.1"),
            (0, 0, 19, "-0.010000000"),
            (0, 0, 14, "NaN"),
            (0, 0, 33, "0"),
            (0, 0, 33, "7"),
            (1, 0, 1, "SK"),
            (1, 0, 2, "0"),
            (1, 0, 2, "2"),
            (1, 0, 6, "1"),
            (1, 0, 5, "4294967295"),
            (1, 0, 7, "1"),
            (1, 0, 8, "0"),
            (1, 0, 3, "30"),
            (1, 0, 9, "257"),
            (2, 0, 6, "21"),
            (2, 0, 5, "16"),
            (2, 0, 5, "399"),
            (2, 1, 1, "x"),
            (2, 0, 1, "-"),
            (2, 1, 1, "*"),
            (2, 0, 8, "0.001100000"),
            (2, 0, 9, "0.000100000"),
        ] {
            let mut b = Fixture::new();
            b.change(kind, row, col, value);
            assert!(
                check_steady_reports(&a, b.report(), b.report()).is_err(),
                "{kind}/{row}/{col} {value}"
            );
        }
        let mut b = Fixture::new();
        b.ntpdata.pop();
        assert!(check_steady_reports(&a, b.report(), b.report()).is_err());
        let mut b = Fixture::new();
        b.authdata.push_str("unexpected\n");
        assert!(check_steady_reports(&a, b.report(), b.report()).is_err());
    }

    #[test]
    fn rejects_complete_stdout_when_any_observed_command_did_not_complete() {
        let a = authority();
        let f = Fixture::new();
        let good = || NtsIntervalEvidence {
            first_clock: clock(NANO, WALL),
            first_tracking: completed(NtsMonitorQuery::Tracking, TRACK.as_bytes()),
            first_reports: f.report(),
            last_reports: f.report(),
            last_tracking: completed(NtsMonitorQuery::Tracking, TRACK.as_bytes()),
            last_clock: clock(NANO + 50_000_000, WALL + 50_000_000),
        };
        assert!(check_conditional_interval(&a, good()).is_ok());
        for kind in 0..8 {
            for failure in 0..7 {
                let mut evidence = good();
                let output = match kind {
                    0 => &mut evidence.first_tracking,
                    1 => &mut evidence.first_reports.ntpdata,
                    2 => &mut evidence.first_reports.authdata,
                    3 => &mut evidence.first_reports.sources,
                    4 => &mut evidence.last_reports.ntpdata,
                    5 => &mut evidence.last_reports.authdata,
                    6 => &mut evidence.last_reports.sources,
                    _ => &mut evidence.last_tracking,
                };
                match failure {
                    0 => output.outcome = NtsMonitorOutcome::Exited(1),
                    1 => output.outcome = NtsMonitorOutcome::Signalled(15),
                    2 => output.outcome = NtsMonitorOutcome::Aborted,
                    3 => output.outcome = NtsMonitorOutcome::Unknown,
                    4 => output.streams_complete = false,
                    5 => output.stderr = b"chronyc diagnostic\n",
                    _ => {
                        output.query = if output.query == NtsMonitorQuery::Tracking {
                            NtsMonitorQuery::Sources
                        } else {
                            NtsMonitorQuery::Tracking
                        }
                    }
                }
                assert!(
                    check_conditional_interval(&a, evidence).is_err(),
                    "{kind}/{failure}"
                );
            }
        }
    }

    #[test]
    fn refuses_partial_error_duplicate_or_unresolved_source_rows() {
        let a = authority();
        for kind in 0..3 {
            for failure in 0..5 {
                let mut f = Fixture::new();
                let text = match kind {
                    0 => &mut f.ntpdata,
                    1 => &mut f.authdata,
                    _ => &mut f.sources,
                };
                let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
                match failure {
                    0 => lines.push("506 Cannot talk to daemon".to_owned()),
                    1 => lines[2] = "503 No such source".to_owned(),
                    2 => lines[2] = lines[1].clone(),
                    3 => {
                        let mut fields: Vec<&str> = lines[2].split(',').collect();
                        fields[if kind == 2 { 2 } else { 0 }] = "ID#0000000004";
                        lines[2] = fields.join(",");
                    }
                    _ => {
                        let mut fields: Vec<&str> = lines[2].split(',').collect();
                        fields[if kind == 2 { 2 } else { 0 }] = "ID#0000000004";
                        lines.push(fields.join(","));
                    }
                }
                *text = lines.join("\n") + "\n";
                assert!(
                    check_steady_reports(&a, f.report(), f.report()).is_err(),
                    "{kind}/{failure}"
                );
            }
        }
    }

    #[test]
    fn rejects_measurement_changes_or_age_rollback_between_observations() {
        let a = authority();
        let before = Fixture::new();
        for (kind, row, col, value) in [
            (0, 0, 30, "7"),
            (0, 0, 13, "0.002001"),
            (1, 0, 2, "2"),
            (1, 0, 5, "4"),
            (2, 0, 6, "1"),
            (2, 0, 6, "5"),
            (2, 0, 7, "0.001000001"),
        ] {
            let mut after = before.clone();
            after.change(kind, row, col, value);
            assert!(
                check_steady_reports(&a, before.report(), after.report()).is_err(),
                "{kind}/{row}/{col} {value}"
            );
        }
    }
    fn clock(at: u64, wall: u64) -> NtsClockObservation {
        NtsClockObservation {
            monotonic: MonotonicSample {
                boot_id: uuid::Uuid::from_u128(1),
                time_namespace_device: 10,
                time_namespace_inode: 11,
                boottime_before_ns: at,
                monotonic_raw_ns: at + 500_000,
                boottime_after_ns: at + 1_000_000,
            },
            realtime_unix_ns: wall,
        }
    }

    const WALL: u64 = 1_800_000_000 * NANO;
    const TRACK: &str = "C0000201,192.0.2.1,2,1800000000.000000000,0.100000000,0.001000000,0.001000000,20.000,0.000,1.000,0.002000000,0.001000000,16.0,Normal\n";

    fn interval(
        a: &PinnedNtsCollector,
        fixture: &Fixture,
        first: &str,
        last: &str,
        last_clock: NtsClockObservation,
    ) -> Result<ConditionalNtsInterval, InvalidNtsReport> {
        check_conditional_interval(
            a,
            NtsIntervalEvidence {
                first_clock: clock(NANO, WALL),
                first_tracking: completed(NtsMonitorQuery::Tracking, first.as_bytes()),
                first_reports: fixture.report(),
                last_reports: fixture.report(),
                last_tracking: completed(NtsMonitorQuery::Tracking, last.as_bytes()),
                last_clock,
            },
        )
    }

    #[test]
    fn conditional_hull_applies_cooked_clock_correction_and_outward_age() {
        let a = authority();
        let f = Fixture::new();
        let last_clock = clock(NANO + 50_000_000, WALL + 50_000_000);
        let result = interval(&a, &f, TRACK, TRACK, last_clock).unwrap();
        assert_eq!(result.authority_digest(), a.digest());
        assert_eq!(result.sample(), last_clock.monotonic);
        // +0.100 system correction -0.001 adjusted source offset.
        let center = last_clock.realtime_unix_ns + 99_000_000;
        let hull = result.hull();
        assert_eq!(hull.earliest_unix_ns + hull.latest_unix_ns, 2 * center);
        assert!(hull.latest_unix_ns - center > 100_000_000);
        assert!(hull.latest_unix_ns - hull.earliest_unix_ns < 500_000_000);
        assert!(result.intervals().iter().all(|r| *r == hull));
        let mut older = f.clone();
        for i in 0..3 {
            older.change(2, i, 6, "10");
        }
        let aged = interval(&a, &older, TRACK, TRACK, last_clock)
            .unwrap()
            .hull();
        assert!(aged.earliest_unix_ns < hull.earliest_unix_ns);
        assert!(aged.latest_unix_ns > hull.latest_unix_ns);
    }

    #[test]
    fn conditional_hull_rejects_steps_inconsistent_tracking_and_wrong_boot() {
        let a = authority();
        let f = Fixture::new();
        let last = clock(NANO + 50_000_000, WALL + 50_000_000);
        for alternate in [
            TRACK.replace("1800000000.000000000", "1800000000.000000001"),
            TRACK.replace("20.000,0.000", "21.000,0.000"),
            TRACK.replace("20.000,0.000", "1000.001,0.000"),
            TRACK.replace("0.100000000", "0.200000000"),
            TRACK.replace("192.0.2.1,2", "192.0.2.2,2"),
            TRACK.replace(",Normal", ",Not synchronised"),
            TRACK.trim_end().to_owned(),
            format!("{TRACK}{TRACK}"),
        ] {
            assert!(
                interval(&a, &f, TRACK, &alternate, last).is_err(),
                "{alternate}"
            );
        }
        let mut other = last;
        other.monotonic.boot_id = uuid::Uuid::from_u128(2);
        assert!(interval(&a, &f, TRACK, TRACK, other).is_err());
        other = last;
        other.monotonic.time_namespace_inode += 1;
        assert!(interval(&a, &f, TRACK, TRACK, other).is_err());
        assert!(interval(&a, &f, TRACK, TRACK, clock(NANO + 50_000_000, WALL + NANO)).is_err());
        assert!(interval(&a, &f, TRACK, TRACK, clock(5 * NANO, WALL + 4 * NANO)).is_err());
    }

    #[test]
    fn capture_requires_real_eof_reap_and_irreversible_deadline_failure() {
        let f = Fixture::new();
        let good = format!(
            "{TRACK}{}{}{}{}{}{}{TRACK}",
            f.ntpdata, f.authdata, f.sources, f.ntpdata, f.authdata, f.sources
        );
        let start = 100;
        let deadline = start + MAX_BRACKET_NS;
        let new = || NtsMonitorCapture::new(start, deadline).unwrap();
        let mut capture = new();
        capture.eof(start, NtsCaptureChannel::ExecStatus).unwrap();
        capture
            .read(start + 1, NtsCaptureChannel::Stdout, &good.as_bytes()[..7])
            .unwrap();
        // A reaped child may still have buffered data; require actual EOF.
        capture
            .reaped(start + 2, NtsMonitorOutcome::Exited(0))
            .unwrap();
        capture
            .read(start + 3, NtsCaptureChannel::Stdout, &good.as_bytes()[7..])
            .unwrap();
        capture.eof(start + 4, NtsCaptureChannel::Stdout).unwrap();
        capture.eof(start + 5, NtsCaptureChannel::Stderr).unwrap();
        assert_eq!(
            capture.finish(start + 6).unwrap().as_output().stdout,
            good.as_bytes()
        );

        for missing in 0..4 {
            let mut capture = new();
            capture
                .read(start, NtsCaptureChannel::Stdout, good.as_bytes())
                .unwrap();
            for (i, channel) in [
                NtsCaptureChannel::Stdout,
                NtsCaptureChannel::Stderr,
                NtsCaptureChannel::ExecStatus,
            ]
            .into_iter()
            .enumerate()
            {
                if i != missing {
                    capture.eof(start, channel).unwrap();
                }
            }
            if missing != 3 {
                capture.reaped(start, NtsMonitorOutcome::Exited(0)).unwrap();
            }
            assert!(capture.finish(start).is_err());
        }

        let mut capture = new();
        assert!(
            capture
                .read(start, NtsCaptureChannel::ExecStatus, b"exec error")
                .is_err()
        );
        assert!(
            capture
                .reaped(start + 1, NtsMonitorOutcome::Exited(0))
                .is_err()
        );
        let mut capture = new();
        assert!(
            capture
                .read(start, NtsCaptureChannel::Stderr, b"error")
                .is_err()
        );
        assert!(capture.finish(start + 1).is_err());
        let mut capture = new();
        capture.eof(start, NtsCaptureChannel::Stdout).unwrap();
        assert!(
            capture
                .read(start, NtsCaptureChannel::Stdout, b"late")
                .is_err()
        );
        let mut capture = new();
        assert!(
            capture
                .read(deadline, NtsCaptureChannel::Stdout, good.as_bytes())
                .is_err()
        );
        assert!(
            capture
                .reaped(deadline + 1, NtsMonitorOutcome::Exited(0))
                .is_err()
        );
        let mut capture = new();
        capture
            .read(start + 1, NtsCaptureChannel::Stdout, b"partial")
            .unwrap();
        assert!(capture.eof(start, NtsCaptureChannel::Stdout).is_err());
        let mut capture = new();
        assert!(
            capture
                .read(
                    start,
                    NtsCaptureChannel::Stdout,
                    &vec![0u8; MAX_REPORT_BYTES + 1]
                )
                .is_err()
        );
        let mut capture = new();
        capture.abort();
        assert!(capture.reaped(start, NtsMonitorOutcome::Exited(0)).is_err());
        assert!(NtsMonitorCapture::new(0, 1).is_err());
        assert!(NtsMonitorCapture::new(start, start).is_err());
        assert!(NtsMonitorCapture::new(start, deadline + 1).is_err());
    }

    #[test]
    fn multi_batch_requires_all_twenty_rows_exact_order_and_clean_exit() {
        let a = authority();
        let f = Fixture::new();
        let first = clock(NANO, WALL);
        let last = clock(NANO + 50_000_000, WALL + 50_000_000);
        let good = format!(
            "{TRACK}{}{}{}{}{}{}{TRACK}",
            f.ntpdata, f.authdata, f.sources, f.ntpdata, f.authdata, f.sources
        );
        let run = |bytes: &[u8], outcome, complete, stderr: &[u8]| {
            check_conditional_batch(
                &a,
                first,
                last,
                NtsBatchOutput {
                    outcome,
                    streams_complete: complete,
                    stdout: bytes,
                    stderr,
                },
            )
        };
        assert_eq!(good.lines().count(), 20);
        let expected = interval(&a, &f, TRACK, TRACK, last).unwrap();
        assert_eq!(
            run(good.as_bytes(), NtsMonitorOutcome::Exited(0), true, b"").unwrap(),
            expected
        );
        for outcome in [
            NtsMonitorOutcome::Exited(1),
            NtsMonitorOutcome::Signalled(15),
            NtsMonitorOutcome::Aborted,
            NtsMonitorOutcome::Unknown,
        ] {
            assert!(run(good.as_bytes(), outcome, true, b"").is_err());
        }
        assert!(run(good.as_bytes(), NtsMonitorOutcome::Exited(0), false, b"").is_err());
        assert!(
            run(
                good.as_bytes(),
                NtsMonitorOutcome::Exited(0),
                true,
                b"warning"
            )
            .is_err()
        );
        for bad in [
            TRACK.to_owned(),
            good.trim_end().to_owned(),
            format!("{good}\n"),
            format!("{good}506 Cannot talk to daemon\n"),
            good.replacen(TRACK, "506 Cannot talk to daemon\n", 1),
            good.replacen(&f.ntpdata, &f.authdata, 1),
            format!(
                "{TRACK}{}{}{}{}{}{}{TRACK}",
                f.ntpdata, f.sources, f.authdata, f.ntpdata, f.authdata, f.sources
            ),
        ] {
            assert!(run(bad.as_bytes(), NtsMonitorOutcome::Exited(0), true, b"").is_err());
        }
        let oversized = vec![b'a'; MAX_REPORT_BYTES + 1];
        assert!(run(&oversized, NtsMonitorOutcome::Exited(0), true, b"").is_err());
    }

    #[test]
    fn conditional_hull_requires_consistency_and_outer_width_not_intersection() {
        let a = authority();
        let last = clock(NANO + 50_000_000, WALL + 50_000_000);
        let mut f = Fixture::new();
        f.change(2, 1, 7, "1.000000000");
        assert!(interval(&a, &f, TRACK, TRACK, last).is_err());
        // Individually <5s wide and overlapping, but outer hull >5s.
        for i in 0..3 {
            f.change(0, i, 14, "2.200000");
            f.change(2, i, 9, "2.206100000");
        }
        assert!(check_steady_reports(&a, f.report(), f.report()).is_ok());
        assert!(interval(&a, &f, TRACK, TRACK, last).is_err());
        f.change(2, 1, 7, "0.001000000");
        assert!(interval(&a, &f, TRACK, TRACK, last).is_ok());
    }
}
