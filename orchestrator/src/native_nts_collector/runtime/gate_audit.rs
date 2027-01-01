//! Consistency checks for a proposed closed-gate observation transcript.
//! The claim-only path accepts decoded data. The typed path additionally
//! requires held historical mount inspections and a separately held clock
//! coordinate report. Gate-event times, labels, credential coordinate
//! and creator provenance remain claims. No executable policy, live file
//! descriptor, launch grant, or indication a gate may be released is returned.

use super::argv::NtsChronyArgvClaim;
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use super::mounts::live::{
    NtsEffectiveMountInspection,
    clock_coordinate::{NtsHeldMountClockCoordinate, NtsMountClockCoordinateData},
};
#[cfg(any(
    test,
    all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
use super::mounts::{NtsEffectiveMountTarget, NtsMountCredentialCoordinate, NtsMountTargetClaims};
use super::{
    BAD, Checked, NtsRuntimeArch, PinnedNtsRuntimeManifest,
    elf::NtsElfClosureInspection,
    mounts::{
        NtsMountInventory, NtsMountTargetRule, target_metadata_digest, valid_mount_flags,
        valid_path,
    },
};
use crate::native_nts_collector::{NtsChronyExecutable, NtsCollectorPlan};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

const MAX_POLICY_BYTES: usize = 4096 * 8;
const MAX_BRACKET_NS: u64 = 5_000_000_000;

/// Independently selected correlation labels. The subject label must be
/// supplied by a future issuer bound to the actual held process and gate
/// objects; this module cannot establish that provenance. Digests must be
/// fixed separately from the observations being compared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsGateCorrelation {
    pub subject: [u8; 32],
    pub runtime_manifest: [u8; 32],
    pub launch_plan: [u8; 32],
    pub mount_namespace: u64,
    pub root_mount: u64,
}

/// Supplied policy-loading route, not an observation of actual argv.
/// Only deferred --seccomp can enter this pre-transmission checklist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsGatePolicyRoute {
    DeferredSeccomp,
    EagerAddSeccompFd,
}

/// A claimed observation before policy transmission. Empty queued bytes and
/// held endpoints do NOT establish that a reader is blocked, that nothing was
/// previously transmitted, that aliases are absent, or that EOF is impossible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsGateClaim {
    pub correlation: NtsGateCorrelation,
    pub policy_route: NtsGatePolicyRoute,
    pub sample_label: [u8; 32],
    pub boottime_ns: u64,
    pub queued_policy_bytes: u32,
    pub reader_held: bool,
    pub writer_held: bool,
    pub eof_observed: bool,
    pub transmission_attempted: bool,
}

/// Separately selected labels for the claimed before and after samples.
/// These are not authenticated timestamps, nonces or kernel object handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsGateSampleOrder {
    pub before: [u8; 32],
    pub after: [u8; 32],
}

/// Claimed association of one decoded inventory with its sample and time.
/// Separate values and labels detect inconsistent claims, not fake evidence.
#[derive(Clone, Copy)]
pub struct NtsGateMountSample<'a> {
    pub label: [u8; 32],
    pub boottime_ns: u64,
    pub profile_binding: [u8; 32],
    pub inventory: &'a NtsMountInventory,
}

/// A borrowed, historically inspected mount set and separately supplied
/// correlation claims. In the typed check, the claimed BOOTTIME must be
/// exactly the measured mount interval's end, not an observed gate event.
/// The label and credential coordinate are still supplied claims.
/// Holding this value is not authorization.
///
/// A decoded inventory alone cannot substitute for the held inspection:
/// ```compile_fail,E0308
/// use mipsorcu_orchestrator::native_nts_collector::runtime::{
///     gate_audit::NtsGateHeldMountSample,
///     mounts::{NtsMountCredentialCoordinate, NtsMountInventory},
/// };
/// fn substitute(inventory: &NtsMountInventory, coordinate: NtsMountCredentialCoordinate)
///     -> NtsGateHeldMountSample<'_, '_> {
///     NtsGateHeldMountSample {
///         label: [1; 32], boottime_ns: 1, profile_binding: [2; 32],
///         coordinate, inspection: inventory,
///     }
/// }
/// ```
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Clone, Copy)]
pub struct NtsGateHeldMountSample<'a, 'ns> {
    pub label: [u8; 32],
    /// Claim of the measured mount interval end, not a gate timestamp.
    pub boottime_ns: u64,
    pub profile_binding: [u8; 32],
    /// Claimed observation coordinate, not a measured namespace/mapping.
    pub coordinate: NtsMountCredentialCoordinate,
    pub inspection: &'a NtsEffectiveMountInspection<'ns>,
}

#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl NtsGateHeldMountSample<'_, '_> {
    fn claims(&self) -> NtsGateMountSample<'_> {
        NtsGateMountSample {
            label: self.label,
            boottime_ns: self.boottime_ns,
            profile_binding: self.profile_binding,
            inventory: self.inspection.inventory(),
        }
    }

    fn clock_sample(&self) -> ClockBracketSample {
        let bracket = self.inspection.boottime_bracket();
        let (before, after) = self.inspection.clock_coordinates();
        ClockBracketSample {
            coordinate: [
                ClockCoordinate::from_observed(before),
                ClockCoordinate::from_observed(after),
            ],
            started_ns: bracket.started_ns(),
            completed_ns: bracket.completed_ns(),
            claimed_end_ns: self.boottime_ns,
        }
    }
}

/// Separately acquired historical clock coordinate and independently
/// supplied credential coordinate claim. The caller declares that its
/// numerical gate-time values are expressed in this clock coordinate;
/// the anchor itself has no measurement of a gate event or its time.
///
/// A copied decoded coordinate cannot substitute for a held observation:
/// ```compile_fail,E0308
/// use mipsorcu_orchestrator::native_nts_collector::runtime::{
///     gate_audit::NtsGateHeldCoordinates,
///     mounts::{NtsMountCredentialCoordinate, live::clock_coordinate::NtsMountClockCoordinateData},
/// };
/// fn substitute(clock: &NtsMountClockCoordinateData, credential: NtsMountCredentialCoordinate)
///     -> NtsGateHeldCoordinates<'_, '_> {
///     NtsGateHeldCoordinates { clock, credential }
/// }
/// ```
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub struct NtsGateHeldCoordinates<'a, 'held> {
    pub clock: &'a NtsHeldMountClockCoordinate<'held>,
    pub credential: NtsMountCredentialCoordinate,
}

// These private numeric values support only comparisons of historical
// data; the production path derives them from nonconstructible reports.
#[cfg(any(
    test,
    all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ClockCoordinate {
    boot_id: [u8; 16],
    time_namespace_id: u64,
    device_inode: (u64, u64),
}

#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl ClockCoordinate {
    fn from_observed(data: &NtsMountClockCoordinateData) -> Self {
        Self {
            boot_id: data.boot_id(),
            time_namespace_id: data.time_namespace_id(),
            device_inode: data.time_namespace_device_inode(),
        }
    }
}

#[cfg(any(
    test,
    all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[derive(Clone, Copy)]
struct ClockBracketSample {
    coordinate: [ClockCoordinate; 2],
    started_ns: u64,
    completed_ns: u64,
    claimed_end_ns: u64,
}

#[cfg(any(
    test,
    all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn check_clock_brackets(
    opened_ns: u64,
    deadline_ns: u64,
    anchor: ClockCoordinate,
    before: ClockBracketSample,
    after: ClockBracketSample,
) -> Checked<()> {
    if anchor.boot_id == [0; 16]
        || matches!(anchor.time_namespace_id, 0 | u64::MAX)
        || anchor.device_inode.1 == 0
        || opened_ns == 0
        || !deadline_ns
            .checked_sub(opened_ns)
            .is_some_and(|duration| (1..=MAX_BRACKET_NS).contains(&duration))
        || before.started_ns < opened_ns
        || before.completed_ns >= after.started_ns
        || after.completed_ns >= deadline_ns
        || [before, after].iter().any(|sample| {
            sample.coordinate != [anchor; 2]
                || sample.started_ns >= sample.completed_ns
                || sample.claimed_end_ns != sample.completed_ns
        })
    {
        return Err(BAD);
    }
    Ok(())
}

/// Static expectation selected separately from creation and observation.
/// Dynamic mount IDs, parent IDs and device labels are not normative.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsGateMountRule {
    pub point: String,
    pub root: String,
    pub filesystem: String,
    pub filesystem_magic: u64,
    pub superblock_flags: u32,
    pub attributes: u64,
}

/// Separately selected normative mount/target metadata and independently
/// fixed target metadata pin. Public claims, not qualified observations.
pub struct NtsGateMountProfile {
    pub mount_rules: Vec<NtsGateMountRule>,
    pub target_metadata: Vec<NtsMountTargetRule>,
    pub expected_target_metadata_digest: [u8; 32],
}

impl NtsGateMountProfile {
    fn checked(&self) -> Checked<BTreeMap<String, NtsGateMountRule>> {
        let rules = checked_rules(&self.mount_rules)?;
        if self.expected_target_metadata_digest == [0; 32]
            || target_metadata_digest(&self.target_metadata)?
                != self.expected_target_metadata_digest
            || rules.len() != self.target_metadata.len()
            || self
                .target_metadata
                .iter()
                .any(|r| !rules.contains_key(&r.point))
        {
            return Err(BAD);
        }
        Ok(rules)
    }
}

struct GateProfile {
    order: NtsGateSampleOrder,
    rules: BTreeMap<String, NtsGateMountRule>,
    #[cfg(any(
        test,
        all(
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    target_metadata: Vec<NtsMountTargetRule>,
    #[cfg(any(
        test,
        all(
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    target_metadata_digest: [u8; 32],
    static_digest: [u8; 32],
    digest: [u8; 32],
}

fn checked_rules(expected: &[NtsGateMountRule]) -> Checked<BTreeMap<String, NtsGateMountRule>> {
    if expected.is_empty() || expected.len() > 128 {
        return Err(BAD);
    }
    let rules: BTreeMap<_, _> = expected
        .iter()
        .map(|r| (r.point.clone(), r.clone()))
        .collect();
    if rules.len() != expected.len()
        || rules.get("/").is_none_or(|r| r.attributes & 0xf != 7)
        || rules.values().any(|r| {
            !valid_path(&r.point)
                || !valid_path(&r.root)
                || r.filesystem.is_empty()
                || r.filesystem.len() > 64
                || !r
                    .filesystem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || r.filesystem_magic == 0
                || !valid_mount_flags(r.superblock_flags, r.attributes)
        })
    {
        return Err(BAD);
    }
    Ok(rules)
}

fn hash_rules(h: &mut Sha3_256, rules: &BTreeMap<String, NtsGateMountRule>) {
    h.update((rules.len() as u64).to_le_bytes());
    for r in rules.values() {
        for s in [&r.point, &r.root, &r.filesystem] {
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        h.update(r.filesystem_magic.to_le_bytes());
        h.update(r.superblock_flags.to_le_bytes());
        h.update(r.attributes.to_le_bytes());
    }
}

fn valid_policy_pin(policy_pin: [u8; 32], policy_bytes: usize) -> bool {
    policy_pin != [0; 32]
        && policy_bytes != 0
        && policy_bytes <= MAX_POLICY_BYTES
        && policy_bytes.is_multiple_of(8)
}

/// Independently fixed role-specific declaration pins, not observed argv.
#[derive(Clone, Copy)]
pub struct NtsGateArgvPins {
    pub daemon: [u8; 32],
    pub monitor: [u8; 32],
}
impl NtsGateArgvPins {
    fn valid(self) -> bool {
        self.daemon != [0; 32] && self.monitor != [0; 32] && self.daemon != self.monitor
    }
}
fn launch_descriptor(
    arch: NtsRuntimeArch,
    runtime_pin: [u8; 32],
    policy_pin: [u8; 32],
    policy_bytes: usize,
    rules: &BTreeMap<String, NtsGateMountRule>,
    target_metadata_pin: [u8; 32],
    argv_pins: NtsGateArgvPins,
) -> Checked<Vec<u8>> {
    if runtime_pin == [0; 32] || !valid_policy_pin(policy_pin, policy_bytes) || !argv_pins.valid() {
        return Err(BAD);
    }
    let mut rule_hash = Sha3_256::new();
    rule_hash.update(b"mipsorcu/nts/launch-mount-rules/v1\0");
    hash_rules(&mut rule_hash, rules);
    // Fixed v3 binary schema. Exactly one route field; no free-form argv.
    // The descriptor is not executable and cannot represent a live FD.
    let mut bytes = b"mipsorcu/nts/gate-launch/v3\0".to_vec();
    bytes.push(match arch {
        NtsRuntimeArch::X86_64 => 1,
        NtsRuntimeArch::Aarch64 => 2,
    });
    bytes.extend_from_slice(b"--seccomp\0");
    bytes.extend_from_slice(&runtime_pin);
    bytes.extend_from_slice(&policy_pin);
    bytes.extend_from_slice(&(policy_bytes as u64).to_le_bytes());
    bytes.extend_from_slice(&rule_hash.finalize());
    bytes.extend_from_slice(&target_metadata_pin);
    bytes.extend_from_slice(&argv_pins.daemon);
    bytes.extend_from_slice(&argv_pins.monitor);
    Ok(bytes)
}

/// Canonical bytes of a proposed launch descriptor, not command arguments.
/// The independently selected architecture is a claim; the runtime pin
/// identifies bytes, not a verified host; binding the descriptor requires
/// a matching parsed manifest and ELF declaration report separately.
/// This deterministic format eliminates alternative/duplicate route fields,
/// trailing bytes and unknown fields by exact equality. No launch permitted.
pub fn canonical_launch_descriptor(
    arch: NtsRuntimeArch,
    runtime_pin: [u8; 32],
    policy_pin: [u8; 32],
    policy_bytes: usize,
    expected: &NtsGateMountProfile,
    argv_pins: NtsGateArgvPins,
) -> Checked<Vec<u8>> {
    launch_descriptor(
        arch,
        runtime_pin,
        policy_pin,
        policy_bytes,
        &expected.checked()?,
        expected.expected_target_metadata_digest,
        argv_pins,
    )
}

fn static_digest(
    launch_pin: [u8; 32],
    runtime_pin: [u8; 32],
    policy_pin: [u8; 32],
    policy_bytes: usize,
    rules: &BTreeMap<String, NtsGateMountRule>,
    target_metadata_pin: [u8; 32],
    argv_pins: NtsGateArgvPins,
) -> Checked<[u8; 32]> {
    if [launch_pin, runtime_pin].contains(&[0; 32])
        || !valid_policy_pin(policy_pin, policy_bytes)
        || !argv_pins.valid()
    {
        return Err(BAD);
    }
    let mut h = Sha3_256::new();
    h.update(b"mipsorcu/nts/static-gate-profile/v4\0");
    h.update([1]); // deferred route only
    h.update(launch_pin);
    h.update(runtime_pin);
    h.update(policy_pin);
    h.update((policy_bytes as u64).to_le_bytes());
    hash_rules(&mut h, rules);
    h.update(target_metadata_pin);
    h.update(argv_pins.daemon);
    h.update(argv_pins.monitor);
    Ok(h.finalize().into())
}

/// Canonical static profile identifier, computable before any run exists.
/// A separately trusted configuration source must pin this identifier;
/// computing it from the untrusted input under test is not authentication.
pub fn static_profile_digest(
    launch_pin: [u8; 32],
    runtime_pin: [u8; 32],
    policy_pin: [u8; 32],
    policy_bytes: usize,
    expected: &NtsGateMountProfile,
    argv_pins: NtsGateArgvPins,
) -> Checked<[u8; 32]> {
    static_digest(
        launch_pin,
        runtime_pin,
        policy_pin,
        policy_bytes,
        &expected.checked()?,
        expected.expected_target_metadata_digest,
        argv_pins,
    )
}

impl GateProfile {
    fn matches(&self, inventory: &NtsMountInventory) -> bool {
        inventory.records().len() == self.rules.len()
            && inventory.records().values().all(|r| {
                self.rules.get(&r.point).is_some_and(|e| {
                    e.root == r.root
                        && e.filesystem == r.filesystem
                        && e.filesystem_magic == r.filesystem_magic
                        && e.superblock_flags == r.superblock_flags
                        && e.attributes == r.attributes
                })
            })
    }
}

/// Exact runtime descriptor bytes, parsed manifest and parser-issued
/// ELF declaration report, associated with a separately selected expected
/// architecture. These are static declarations, not runtime observations.
#[derive(Clone, Copy)]
pub struct NtsGateRuntimeDeclaration<'a> {
    pub bytes: &'a [u8],
    pub manifest: &'a PinnedNtsRuntimeManifest,
    pub closure: &'a NtsElfClosureInspection,
    pub expected_arch: NtsRuntimeArch,
    pub collector_plan: &'a NtsCollectorPlan,
    pub daemon: NtsChronyArgvClaim<'a>,
    pub monitor: NtsChronyArgvClaim<'a>,
}

/// Independently pinned policy metadata and a bounded observation bracket.
/// Not a BPF validator. Even this constructor accepts caller-provided labels
/// and bytes, so creating the plan does not confer any trusted status.
pub struct NtsGateAuditPlan {
    correlation: NtsGateCorrelation,
    policy_digest: [u8; 32],
    policy_bytes: usize,
    opened_ns: u64,
    deadline_ns: u64,
    profile: Option<GateProfile>,
}

impl NtsGateAuditPlan {
    pub fn new(
        correlation: NtsGateCorrelation,
        expected_policy_digest: [u8; 32],
        expected_policy_bytes: usize,
        opened_ns: u64,
        deadline_ns: u64,
    ) -> Checked<Self> {
        if [
            correlation.subject,
            correlation.runtime_manifest,
            correlation.launch_plan,
            expected_policy_digest,
        ]
        .contains(&[0; 32])
            || correlation.mount_namespace == 0
            || correlation.root_mount <= (1 << 31)
            || correlation.root_mount == u64::MAX
            || expected_policy_bytes == 0
            || expected_policy_bytes > MAX_POLICY_BYTES
            || !expected_policy_bytes.is_multiple_of(8)
            || opened_ns == 0
            || !deadline_ns
                .checked_sub(opened_ns)
                .is_some_and(|duration| (1..=MAX_BRACKET_NS).contains(&duration))
        {
            return Err(BAD);
        }
        Ok(Self {
            correlation,
            policy_digest: expected_policy_digest,
            policy_bytes: expected_policy_bytes,
            opened_ns,
            deadline_ns,
            profile: None,
        })
    }

    /// Checks exact byte identity only, not the BPF instruction semantics,
    /// architecture, installation or safety of a partial transmission.
    pub fn check_policy_identity(&self, policy: &[u8]) -> Checked<()> {
        if policy.len() != self.policy_bytes
            || <[u8; 32]>::from(Sha3_256::digest(policy)) != self.policy_digest
        {
            return Err(BAD);
        }
        Ok(())
    }

    fn check_claims(&self, before: NtsGateClaim, after: NtsGateClaim) -> Checked<()> {
        if before.sample_label == [0; 32]
            || after.sample_label == [0; 32]
            || before.sample_label == after.sample_label
            || before.boottime_ns < self.opened_ns
            || before.boottime_ns >= after.boottime_ns
            || after.boottime_ns >= self.deadline_ns
            || [before, after].iter().any(|claim| {
                claim.correlation != self.correlation
                    || claim.policy_route != NtsGatePolicyRoute::DeferredSeccomp
                    || claim.queued_policy_bytes != 0
                    || !claim.reader_held
                    || !claim.writer_held
                    || claim.eof_observed
                    || claim.transmission_attempted
            })
        {
            return Err(BAD);
        }
        Ok(())
    }

    /// Check exact canonical v3 launch descriptor content, expected
    /// architecture claim, exact runtime bytes, parsed manifest and its
    /// parser-issued ELF declaration report and both chrony argv claims against independent pins
    /// and an independently pinned static expected mount profile.
    /// No observation is an input here. The static pin must not be derived
    /// from the submitted claims. This does not authenticate actual argv,
    /// runtime or provenance.
    pub fn bind_profile(
        self,
        launch: &[u8],
        runtime: NtsGateRuntimeDeclaration<'_>,
        expected: &NtsGateMountProfile,
        order: NtsGateSampleOrder,
        expected_static_digest: [u8; 32],
        argv_pins: NtsGateArgvPins,
    ) -> Checked<Self> {
        runtime.manifest.check_elf_declaration(
            self.correlation.runtime_manifest,
            runtime.expected_arch,
            runtime.closure,
        )?;
        runtime.manifest.check_chrony_argv_claim(
            runtime.collector_plan,
            NtsChronyExecutable::Daemon,
            &runtime.daemon,
            argv_pins.daemon,
        )?;
        runtime.manifest.check_chrony_argv_claim(
            runtime.collector_plan,
            NtsChronyExecutable::Monitor,
            &runtime.monitor,
            argv_pins.monitor,
        )?;
        self.bind_static_claims(
            launch,
            (runtime.bytes, runtime.expected_arch),
            expected,
            order,
            expected_static_digest,
            argv_pins,
        )
    }

    // Internal pure comparison after all production declarations are checked.
    // Synthetic mount tests exercise the static stage independently.
    fn bind_static_claims(
        mut self,
        launch: &[u8],
        runtime: (&[u8], NtsRuntimeArch),
        expected: &NtsGateMountProfile,
        order: NtsGateSampleOrder,
        expected_static_digest: [u8; 32],
        argv_pins: NtsGateArgvPins,
    ) -> Checked<Self> {
        let (runtime_bytes, expected_arch) = runtime;
        const MAX_DESCRIPTOR: usize = 128 * 1024;
        if self.profile.is_some()
            || launch.is_empty()
            || launch.len() > MAX_DESCRIPTOR
            || runtime_bytes.is_empty()
            || runtime_bytes.len() > MAX_DESCRIPTOR
            || <[u8; 32]>::from(Sha3_256::digest(launch)) != self.correlation.launch_plan
            || <[u8; 32]>::from(Sha3_256::digest(runtime_bytes))
                != self.correlation.runtime_manifest
            || order.before == [0; 32]
            || order.after == [0; 32]
            || order.before == order.after
            || expected_static_digest == [0; 32]
        {
            return Err(BAD);
        }
        let rules = expected.checked()?;
        if launch
            != launch_descriptor(
                expected_arch,
                self.correlation.runtime_manifest,
                self.policy_digest,
                self.policy_bytes,
                &rules,
                expected.expected_target_metadata_digest,
                argv_pins,
            )?
        {
            return Err(BAD);
        }
        let static_digest = static_digest(
            self.correlation.launch_plan,
            self.correlation.runtime_manifest,
            self.policy_digest,
            self.policy_bytes,
            &rules,
            expected.expected_target_metadata_digest,
            argv_pins,
        )?;
        if static_digest != expected_static_digest {
            return Err(BAD);
        }
        let mut h = Sha3_256::new();
        h.update(b"mipsorcu/nts/gate-run-binding/v1\0");
        h.update(static_digest);
        // Claimed per-run correlation labels, not normative mount facts.
        h.update(self.correlation.subject);
        h.update(self.correlation.mount_namespace.to_le_bytes());
        h.update(self.correlation.root_mount.to_le_bytes());
        h.update(self.opened_ns.to_le_bytes());
        h.update(self.deadline_ns.to_le_bytes());
        h.update(order.before);
        h.update(order.after);
        self.profile = Some(GateProfile {
            order,
            rules,
            #[cfg(any(
                test,
                all(
                    target_endian = "little",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            target_metadata: expected.target_metadata.clone(),
            #[cfg(any(
                test,
                all(
                    target_endian = "little",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            ))]
            target_metadata_digest: expected.expected_target_metadata_digest,
            static_digest,
            digest: h.finalize().into(),
        });
        Ok(self)
    }

    #[cfg(test)]
    pub(super) fn bind_mount_fixture(
        self,
        launch: &[u8],
        runtime: (&[u8], NtsRuntimeArch),
        expected: &NtsGateMountProfile,
        order: NtsGateSampleOrder,
        pin: [u8; 32],
        argv_pins: NtsGateArgvPins,
    ) -> Checked<Self> {
        self.bind_static_claims(launch, runtime, expected, order, pin, argv_pins)
    }

    /// Static identifier compared with the supplied independent pin.
    /// No per-run observation or identity is included.
    pub fn static_profile_binding(&self) -> Checked<[u8; 32]> {
        Ok(self.profile.as_ref().ok_or(BAD)?.static_digest)
    }

    /// Canonical per-run identifier of supplied claims only, not authority.
    pub fn profile_binding(&self) -> Checked<[u8; 32]> {
        Ok(self.profile.as_ref().ok_or(BAD)?.digest)
    }

    // Pure comparison, using the normative target metadata already bound
    // into the static profile and the separately supplied creator claims.
    #[cfg(any(
        test,
        all(
            target_endian = "little",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    fn check_historical_target_data(
        &self,
        inventory: &NtsMountInventory,
        checked_targets: &BTreeMap<u64, NtsEffectiveMountTarget>,
        coordinate: NtsMountCredentialCoordinate,
        creator: NtsMountTargetClaims<'_>,
        observed_coordinate: NtsMountCredentialCoordinate,
    ) -> Checked<()> {
        let profile = self.profile.as_ref().ok_or(BAD)?;
        let (namespace, root_id) = inventory.identity_labels();
        if (namespace, root_id)
            != (
                self.correlation.mount_namespace,
                self.correlation.root_mount,
            )
            || checked_targets.iter().any(|(&id, target)| id != target.id)
        {
            return Err(BAD);
        }
        let targets: Vec<_> = checked_targets.values().cloned().collect();
        inventory.check_target_claims(
            &profile.target_metadata,
            profile.target_metadata_digest,
            coordinate,
            creator,
            NtsMountTargetClaims {
                namespace,
                root_id,
                coordinate: observed_coordinate,
                targets: &targets,
            },
        )
    }

    /// Check two independently obtained held mount inspections against the
    /// existing claimed gate bounds and static normative mount/target profile.
    /// Both actual historical measured intervals must be strictly ordered,
    /// non-overlapping, inside the claimed bounds, and in the same observed
    /// boot and time namespace coordinate as the separately held anchor.
    /// The claimed sample times must equal the measured interval ends;
    /// this never authenticates a gate event, its time or the claimed bounds.
    /// The same independently supplied creator identity claims and expected
    /// credential coordinate must match both sets. Labels, creator claims,
    /// credential coordinate/mapping, gate state, freshness and atomicity
    /// are NOT established by this adapter.
    /// This is a historical consistency check, not authority, and returns
    /// only unit. No real deployment calls this path yet.
    #[cfg(all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn check_held_mount_consistency(
        &self,
        policy: &[u8],
        order: NtsGateSampleOrder,
        before: (NtsGateClaim, NtsGateHeldMountSample<'_, '_>),
        after: (NtsGateClaim, NtsGateHeldMountSample<'_, '_>),
        coordinates: NtsGateHeldCoordinates<'_, '_>,
        creator: NtsMountTargetClaims<'_>,
    ) -> Checked<()> {
        self.check_consistency(
            policy,
            order,
            before.0,
            before.1.claims(),
            after.0,
            after.1.claims(),
        )?;
        check_clock_brackets(
            self.opened_ns,
            self.deadline_ns,
            ClockCoordinate::from_observed(coordinates.clock.observed()),
            before.1.clock_sample(),
            after.1.clock_sample(),
        )?;
        for sample in [before.1, after.1] {
            self.check_historical_target_data(
                sample.inspection.inventory(),
                sample.inspection.checked_targets(),
                coordinates.credential,
                creator,
                sample.coordinate,
            )?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn check_historical_target_fixture(
        &self,
        inventory: &NtsMountInventory,
        targets: &BTreeMap<u64, NtsEffectiveMountTarget>,
        coordinate: NtsMountCredentialCoordinate,
        creator: NtsMountTargetClaims<'_>,
        observed_coordinate: NtsMountCredentialCoordinate,
    ) -> Checked<()> {
        self.check_historical_target_data(
            inventory,
            targets,
            coordinate,
            creator,
            observed_coordinate,
        )
    }

    /// Rejects inconsistent claimed pre-transmission state on either side of
    /// two supplied, completely decoded mount inventories. The inventories
    /// themselves are not authenticated. An unchanged pair is not an atomic
    /// snapshot. A successful result is intentionally unit, not a capability,
    /// and MUST NOT be connected to a release operation or authority issuer.
    pub fn check_consistency(
        &self,
        policy: &[u8],
        order: NtsGateSampleOrder,
        before: NtsGateClaim,
        mounts_before: NtsGateMountSample<'_>,
        after: NtsGateClaim,
        mounts_after: NtsGateMountSample<'_>,
    ) -> Checked<()> {
        self.check_policy_identity(policy)?;
        self.check_claims(before, after)?;
        let profile = self.profile.as_ref().ok_or(BAD)?;
        let expected = (
            self.correlation.mount_namespace,
            self.correlation.root_mount,
        );
        if profile.order != order
            || mounts_before.profile_binding != profile.digest
            || mounts_after.profile_binding != profile.digest
            || !profile.matches(mounts_before.inventory)
            || !profile.matches(mounts_after.inventory)
            || order.before != before.sample_label
            || order.after != after.sample_label
            || mounts_before.label != order.before
            || mounts_after.label != order.after
            || mounts_before.boottime_ns != before.boottime_ns
            || mounts_after.boottime_ns != after.boottime_ns
            || std::ptr::eq(mounts_before.inventory, mounts_after.inventory)
            || mounts_before.inventory.identity_labels() != expected
            || mounts_after.inventory.identity_labels() != expected
        {
            return Err(BAD);
        }
        mounts_before.inventory.recheck(mounts_after.inventory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn correlation() -> NtsGateCorrelation {
        NtsGateCorrelation {
            subject: [1; 32],
            runtime_manifest: [2; 32],
            launch_plan: [3; 32],
            mount_namespace: 77,
            root_mount: (1 << 31) + 1,
        }
    }

    fn policy() -> [u8; 8] {
        // Opaque synthetic bytes, intentionally not a usable filter.
        [123; 8]
    }

    fn plan() -> NtsGateAuditPlan {
        NtsGateAuditPlan::new(correlation(), Sha3_256::digest(policy()).into(), 8, 10, 100).unwrap()
    }

    fn claim(time: u64) -> NtsGateClaim {
        let mut sample_label = [0; 32];
        sample_label[..8].copy_from_slice(&time.to_le_bytes());
        NtsGateClaim {
            correlation: correlation(),
            policy_route: NtsGatePolicyRoute::DeferredSeccomp,
            sample_label,
            boottime_ns: time,
            queued_policy_bytes: 0,
            reader_held: true,
            writer_held: true,
            eof_observed: false,
            transmission_attempted: false,
        }
    }

    #[test]
    fn native_nts_gate_audit_correlates_only_same_clock_bracket_end_data() {
        let anchor = ClockCoordinate {
            boot_id: [7; 16],
            time_namespace_id: 1 << 40,
            device_inode: (1, 2),
        };
        let before = ClockBracketSample {
            coordinate: [anchor; 2],
            started_ns: 10,
            completed_ns: 20,
            claimed_end_ns: 20,
        };
        let after = ClockBracketSample {
            coordinate: [anchor; 2],
            started_ns: 21,
            completed_ns: 99,
            claimed_end_ns: 99,
        };
        let check = |b, a| check_clock_brackets(10, 100, anchor, b, a);
        check(before, after).unwrap();
        for foreign in [
            ClockCoordinate {
                boot_id: [8; 16],
                ..anchor
            },
            ClockCoordinate {
                time_namespace_id: anchor.time_namespace_id + 1,
                ..anchor
            },
            ClockCoordinate {
                device_inode: (2, 2),
                ..anchor
            },
            ClockCoordinate {
                device_inode: (1, 3),
                ..anchor
            },
        ] {
            assert!(check_clock_brackets(10, 100, foreign, before, after).is_err());
            for coordinates in [[foreign, anchor], [anchor, foreign], [foreign; 2]] {
                assert!(
                    check(
                        ClockBracketSample {
                            coordinate: coordinates,
                            ..before
                        },
                        after
                    )
                    .is_err()
                );
                assert!(
                    check(
                        before,
                        ClockBracketSample {
                            coordinate: coordinates,
                            ..after
                        }
                    )
                    .is_err()
                );
            }
        }
        for invalid in [
            ClockCoordinate {
                boot_id: [0; 16],
                ..anchor
            },
            ClockCoordinate {
                time_namespace_id: 0,
                ..anchor
            },
            ClockCoordinate {
                time_namespace_id: u64::MAX,
                ..anchor
            },
            ClockCoordinate {
                device_inode: (1, 0),
                ..anchor
            },
        ] {
            let b = ClockBracketSample {
                coordinate: [invalid; 2],
                ..before
            };
            let a = ClockBracketSample {
                coordinate: [invalid; 2],
                ..after
            };
            assert!(check_clock_brackets(10, 100, invalid, b, a).is_err());
        }
        for wrong in [
            ClockBracketSample {
                started_ns: 9,
                ..before
            },
            ClockBracketSample {
                started_ns: 20,
                ..before
            },
            ClockBracketSample {
                started_ns: 21,
                ..before
            },
            ClockBracketSample {
                claimed_end_ns: 19,
                ..before
            },
            ClockBracketSample {
                claimed_end_ns: 21,
                ..before
            },
            ClockBracketSample {
                completed_ns: 21,
                claimed_end_ns: 21,
                ..before
            },
        ] {
            assert!(check(wrong, after).is_err());
        }
        for wrong in [
            ClockBracketSample {
                started_ns: 19,
                ..after
            },
            ClockBracketSample {
                started_ns: 20,
                ..after
            },
            ClockBracketSample {
                started_ns: 99,
                ..after
            },
            ClockBracketSample {
                claimed_end_ns: 98,
                ..after
            },
            ClockBracketSample {
                claimed_end_ns: 100,
                ..after
            },
            ClockBracketSample {
                completed_ns: 100,
                claimed_end_ns: 100,
                ..after
            },
            ClockBracketSample {
                completed_ns: u64::MAX,
                claimed_end_ns: u64::MAX,
                ..after
            },
        ] {
            assert!(check(before, wrong).is_err());
        }
        assert!(check(after, before).is_err());
        assert!(check(before, before).is_err());
        assert!(check(after, after).is_err());
        assert!(check_clock_brackets(0, 100, anchor, before, after).is_err());
        assert!(check_clock_brackets(10, 10 + MAX_BRACKET_NS + 1, anchor, before, after).is_err());
        assert!(check_clock_brackets(100, 10, anchor, before, after).is_err());
    }

    #[test]
    fn native_nts_gate_audit_checks_only_opaque_policy_identity() {
        let p = plan();
        assert!(p.check_policy_identity(&policy()).is_ok());
        assert!(p.check_policy_identity(&policy()[..7]).is_err());
        assert!(p.check_policy_identity(&[124; 8]).is_err());
        assert!(p.check_policy_identity(&[123; 16]).is_err());
        for len in [0, 1, 9, MAX_POLICY_BYTES + 8, usize::MAX] {
            assert!(NtsGateAuditPlan::new(correlation(), [4; 32], len, 10, 100).is_err());
        }
        assert!(NtsGateAuditPlan::new(correlation(), [0; 32], 8, 10, 100).is_err());
        for invalid in [
            NtsGateCorrelation {
                subject: [0; 32],
                ..correlation()
            },
            NtsGateCorrelation {
                runtime_manifest: [0; 32],
                ..correlation()
            },
            NtsGateCorrelation {
                launch_plan: [0; 32],
                ..correlation()
            },
            NtsGateCorrelation {
                mount_namespace: 0,
                ..correlation()
            },
            NtsGateCorrelation {
                root_mount: 1 << 31,
                ..correlation()
            },
            NtsGateCorrelation {
                root_mount: u64::MAX,
                ..correlation()
            },
        ] {
            assert!(NtsGateAuditPlan::new(invalid, [4; 32], 8, 10, 100).is_err());
        }
        for (start, stop) in [(0, 100), (100, 100), (100, 99), (1, MAX_BRACKET_NS + 2)] {
            assert!(NtsGateAuditPlan::new(correlation(), [4; 32], 8, start, stop).is_err());
        }
    }

    #[test]
    fn native_nts_gate_audit_refuses_eager_policy_route_in_either_sample() {
        let p = plan();
        let before = claim(10);
        let after = claim(99);
        assert!(p.check_claims(before, after).is_ok());
        let eager_before = NtsGateClaim {
            policy_route: NtsGatePolicyRoute::EagerAddSeccompFd,
            ..before
        };
        let eager_after = NtsGateClaim {
            policy_route: NtsGatePolicyRoute::EagerAddSeccompFd,
            ..after
        };
        assert!(p.check_claims(eager_before, after).is_err());
        assert!(p.check_claims(before, eager_after).is_err());
        assert!(p.check_claims(eager_before, eager_after).is_err());
    }

    #[test]
    fn native_nts_gate_audit_rejects_claim_changes_and_unbounded_brackets() {
        let p = plan();
        assert!(p.check_claims(claim(10), claim(99)).is_ok());
        for (a, b) in [(9, 99), (10, 10), (99, 10), (10, 100), (10, u64::MAX)] {
            assert!(p.check_claims(claim(a), claim(b)).is_err());
        }
        let good = claim(50);
        for bad in [
            NtsGateClaim {
                queued_policy_bytes: 1,
                ..good
            },
            NtsGateClaim {
                reader_held: false,
                ..good
            },
            NtsGateClaim {
                writer_held: false,
                ..good
            },
            NtsGateClaim {
                eof_observed: true,
                ..good
            },
            NtsGateClaim {
                transmission_attempted: true,
                ..good
            },
            NtsGateClaim {
                correlation: NtsGateCorrelation {
                    subject: [5; 32],
                    ..correlation()
                },
                ..good
            },
            NtsGateClaim {
                correlation: NtsGateCorrelation {
                    runtime_manifest: [5; 32],
                    ..correlation()
                },
                ..good
            },
            NtsGateClaim {
                correlation: NtsGateCorrelation {
                    launch_plan: [5; 32],
                    ..correlation()
                },
                ..good
            },
            NtsGateClaim {
                correlation: NtsGateCorrelation {
                    mount_namespace: 78,
                    ..correlation()
                },
                ..good
            },
            NtsGateClaim {
                correlation: NtsGateCorrelation {
                    root_mount: (1 << 31) + 2,
                    ..correlation()
                },
                ..good
            },
        ] {
            assert!(p.check_claims(claim(10), bad).is_err());
            assert!(p.check_claims(bad, claim(99)).is_err());
        }
    }
}
