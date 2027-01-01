//! Read-only own-namespace statmount/listmount transport. Never setns,
//! mount, enumerate other namespaces, or accept an observation as launch
//! authority. The caller must already hold a separately qualified private
//! namespace FD, immutable source-root and independently selected exact
//! target identities. An external watchdog must bound synchronous reads.
//! No real syscall is made by the synthetic tests.

pub mod clock_coordinate;

use clock_coordinate::{
    NtsHeldMountClockCoordinate, NtsMountClockCoordinateData, inspect_mount_clock_coordinate,
};

use super::{
    BAD, Checked, FIXED, MASK, MAX_RESPONSE, NtsExpectedMount, NtsMountInventory, NtsMountList,
    NtsMountNamespaceInfo, NtsMountPages, PAGE, decode_namespace_info, unique, valid_path,
};
use rustix::{
    fd::{AsFd, AsRawFd, OwnedFd},
    fs::{
        AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags, fstat, fstatfs,
        makedev, openat2, statx,
    },
    io::{FdFlags, fcntl_getfd},
    time::{ClockId, DynamicClockId, Timespec, clock_gettime_dynamic},
};
use std::collections::BTreeMap;

// Fixed ba32401d1a42 x86_64 and asm-generic AArch64 syscall tables.
const STATMOUNT: libc::c_long = 457;
const LISTMOUNT: libc::c_long = 458;
const LSMT_ROOT: u64 = u64::MAX;
const MNT_ID_UNIQUE: u32 = 0x4000;
const NSFS_MAGIC: u64 = 0x6e73_6673;
const NS_GET_NSTYPE: libc::c_ulong = 0xb703;
const NS_MNT_GET_INFO: libc::c_ulong = 0x8010_b70a;
const CLONE_NEWNS: libc::c_int = 0x0002_0000;

const NANO: u64 = 1_000_000_000;
// An acquisition longer than the gate's existing five-second maximum
// cannot fit into that later bracket. This is only a post-read bound,
// not a timeout, watchdog or gate association.
const MAX_OBSERVATION_NS: u64 = 5 * NANO;

fn timespec_ns(t: Timespec) -> Checked<u64> {
    if !(0..NANO as i64).contains(&t.tv_nsec) {
        return Err(BAD);
    }
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(NANO))
        .and_then(|ns| ns.checked_add(t.tv_nsec as u64))
        .filter(|ns| *ns != 0)
        .ok_or(BAD)
}

fn boottime_ns() -> Checked<u64> {
    timespec_ns(clock_gettime_dynamic(DynamicClockId::Known(ClockId::Boottime)).map_err(|_| BAD)?)
}

/// Historical CLOCK_BOOTTIME interval of one successful mount acquisition.
/// The enclosing inspection holds separately checked historical observer
/// clock coordinates before and after the measured interval. Copied
/// bracket values alone do not convey that association, freshness,
/// clock qualification or launch proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsMountObservationBracket {
    started_ns: u64,
    completed_ns: u64,
}

impl NtsMountObservationBracket {
    fn from_samples(started_ns: u64, completed_ns: u64) -> Checked<Self> {
        if started_ns == 0
            || !completed_ns
                .checked_sub(started_ns)
                .is_some_and(|elapsed| (1..=MAX_OBSERVATION_NS).contains(&elapsed))
        {
            return Err(BAD);
        }
        Ok(Self {
            started_ns,
            completed_ns,
        })
    }

    pub fn started_ns(&self) -> u64 {
        self.started_ns
    }

    pub fn completed_ns(&self) -> u64 {
        self.completed_ns
    }
}

#[repr(C)]
struct Request {
    size: u32,
    namespace_fd: u32,
    id: u64,
    param: u64,
    namespace_id: u64,
}
const _: () = assert!(std::mem::size_of::<Request>() == 32);
impl Request {
    fn own(id: u64, param: u64) -> Self {
        Self {
            size: 32,
            namespace_fd: 0,
            id,
            param,
            namespace_id: 0,
        }
    }
}

fn list() -> Checked<NtsMountList> {
    let mut p = NtsMountPages::default();
    loop {
        let cursor = p.cursor()?;
        let req = Request::own(LSMT_ROOT, cursor);
        let mut ids = [0u64; PAGE];
        // SAFETY: exact fixed little-endian 64-bit kernel ABI and writable
        // PAGE-element array; request is borrowed only during the call.
        let ret = unsafe { libc::syscall(LISTMOUNT, &req, ids.as_mut_ptr(), ids.len(), 0u32) };
        let n = usize::try_from(ret).map_err(|_| BAD)?;
        if n > PAGE || ids[n..].iter().any(|id| *id != 0) {
            return Err(BAD);
        }
        p.push_page(cursor, &ids[..n])?;
        if n == 0 {
            return p.finish();
        }
    }
}

fn stat(id: u64) -> Checked<Vec<u8>> {
    if !unique(id) {
        return Err(BAD);
    }
    let req = Request::own(id, MASK);
    let mut raw = vec![0u8; MAX_RESPONSE];
    // SAFETY: exact fixed little-endian ABI, initialized bounded output
    // allocation, live for the syscall. No fallback on any error.
    let ret = unsafe { libc::syscall(STATMOUNT, &req, raw.as_mut_ptr(), raw.len(), 0u32) };
    if ret != 0 {
        return Err(BAD);
    }
    let n = usize::try_from(super::u32_at(&raw, 0)?).map_err(|_| BAD)?;
    if n <= FIXED || n >= MAX_RESPONSE || raw[n..].iter().any(|b| *b != 0) {
        return Err(BAD);
    }
    raw.truncate(n);
    Ok(raw)
}

fn namespace_info(fd: &OwnedFd, expected: u64) -> Checked<NtsMountNamespaceInfo> {
    if expected == 0
        || fcntl_getfd(fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(NSFS_MAGIC)
    {
        return Err(BAD);
    }
    // SAFETY: exact no-data NS_GET_NSTYPE ioctl on the held nsfs FD.
    let typ = unsafe { libc::ioctl(fd.as_raw_fd(), NS_GET_NSTYPE, 0u32) };
    if typ != CLONE_NEWNS {
        return Err(BAD);
    }
    let mut aligned = [0u64; 2];
    // SAFETY: exact _IOR(nsfs, 10, 16-byte struct) and live writable
    // 16-byte output with native 64-bit alignment. No NEXT/PREV ioctl.
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), NS_MNT_GET_INFO, aligned.as_mut_ptr()) };
    if ret != 0 {
        return Err(BAD);
    }
    let mut raw = [0u8; 16];
    raw[..8].copy_from_slice(&aligned[0].to_le_bytes());
    raw[8..].copy_from_slice(&aligned[1].to_le_bytes());
    decode_namespace_info(&raw, expected)
}

pub use super::NtsEffectiveMountTarget;
fn check_target(fd: impl AsFd, target: &NtsEffectiveMountTarget) -> Checked<()> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let fields = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::NLINK
        | StatxFlags::INO
        | StatxFlags::from_bits_retain(MNT_ID_UNIQUE);
    let sx =
        statx(&fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, fields).map_err(|_| BAD)?;
    if !unique(target.id)
        || target.inode == 0
        || fcntl_getfd(&fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || !StatxFlags::from_bits_retain(sx.stx_mask).contains(fields)
        || !sx.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
        || !sx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)
        || sx.stx_attributes.contains(StatxAttributes::AUTOMOUNT)
        || sx.stx_mnt_id != target.id
        || sx.stx_dev_major != target.device_major
        || sx.stx_dev_minor != target.device_minor
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
        || sx.stx_ino != target.inode
        || sx.stx_ino != st.st_ino
        || sx.stx_nlink == 0
        || u128::from(sx.stx_nlink) != u128::from(st.st_nlink)
        || u32::from(sx.stx_mode) != target.mode
        || u32::from(sx.stx_mode) != st.st_mode
        || sx.stx_uid != target.uid
        || sx.stx_uid != st.st_uid
        || sx.stx_gid != target.gid
        || sx.stx_gid != st.st_gid
        || sx.stx_rdev_major != target.rdev_major
        || sx.stx_rdev_minor != target.rdev_minor
        || makedev(sx.stx_rdev_major, sx.stx_rdev_minor) != st.st_rdev
        || !matches!(target.mode & 0o170000, 0o040000 | 0o100000 | 0o020000)
    {
        return Err(BAD);
    }
    Ok(())
}
fn root() -> Checked<OwnedFd> {
    openat2(
        CWD,
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| BAD)
}
fn target_from(root: &OwnedFd, target: &NtsEffectiveMountTarget) -> Checked<OwnedFd> {
    if !valid_path(&target.point) {
        return Err(BAD);
    }
    if target.point == "/" {
        return self::root();
    }
    // Deliberately cross only the independently enumerated and expected
    // mount boundaries. O_PATH never opens a character device for I/O.
    openat2(
        root,
        &target.point[1..],
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| BAD)
}
fn sample(
    nsfd: &OwnedFd,
    expected_ns: u64,
    root_id: u64,
    expected: &[NtsExpectedMount],
) -> Checked<NtsMountInventory> {
    let before = namespace_info(nsfd, expected_ns)?;
    let ids = list()?;
    let raw = ids
        .ids()
        .iter()
        .map(|id| stat(*id))
        .collect::<Checked<Vec<_>>>()?;
    if namespace_info(nsfd, expected_ns)? != before {
        return Err(BAD);
    }
    NtsMountInventory::check(before, root_id, &ids, &raw, expected)
}

/// Result of the actual mount adapter, distinct from the public synthetic
/// inventory decoder. The namespace handle must outlive this result. The
/// checked root and target handles remain held until it is dropped.
///
/// Holding handles pins the referenced objects, not their future metadata,
/// namespace membership, mount layout, or path resolution. The creator's
/// claims, host trust, watchdog, and any later re-observation still require
/// separate qualification. No launch or gate authorization is conveyed.
///
/// The pure decoder cannot be converted into an inspection:
/// ```compile_fail,E0308
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::{
///     NtsMountInventory, live::NtsEffectiveMountInspection,
/// };
/// fn counterfeit(inventory: NtsMountInventory) -> NtsEffectiveMountInspection<'static> {
///     inventory
/// }
/// ```
/// Its fields cannot be supplied by callers, even with owned descriptors:
/// ```compile_fail,E0451
/// use std::{collections::BTreeMap, os::fd::OwnedFd};
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::{
///     NtsMountInventory, live::{
///         NtsEffectiveMountInspection, NtsMountObservationBracket,
///         clock_coordinate::NtsHeldMountClockCoordinate,
///     },
/// };
/// fn forge<'a>(inventory: NtsMountInventory, ns: &'a OwnedFd, root: OwnedFd,
///     bracket: NtsMountObservationBracket, before: NtsHeldMountClockCoordinate<'a>,
///     after: NtsHeldMountClockCoordinate<'a>) -> NtsEffectiveMountInspection<'a> {
///     NtsEffectiveMountInspection {
///         inventory, checked_targets: BTreeMap::new(), bracket,
///         clock_before: before, clock_after: after,
///         _namespace: ns, _root: root, _targets: Vec::new(),
///     }
/// }
/// ```
///
/// Its measured interval cannot be replaced by a supplied value:
/// ```compile_fail,E0616
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::live::{
///     NtsEffectiveMountInspection, NtsMountObservationBracket,
/// };
/// fn replace(report: &mut NtsEffectiveMountInspection<'_>, bracket: NtsMountObservationBracket) {
///     report.bracket = bracket;
/// }
/// ```
///
/// The held clock observation cannot be replaced by a caller:
/// ```compile_fail,E0616
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::live::{
///     NtsEffectiveMountInspection, clock_coordinate::NtsHeldMountClockCoordinate,
/// };
/// fn replace<'a>(report: &mut NtsEffectiveMountInspection<'a>, observation: NtsHeldMountClockCoordinate<'a>) {
///     report.clock_before = observation;
/// }
/// ```
///
/// The inspection is not cloneable:
/// ```compile_fail,E0277
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::live::NtsEffectiveMountInspection;
/// fn require_clone<T: Clone>() {}
/// require_clone::<NtsEffectiveMountInspection<'static>>();
/// ```
pub struct NtsEffectiveMountInspection<'a> {
    bracket: NtsMountObservationBracket,
    clock_before: NtsHeldMountClockCoordinate<'a>,
    clock_after: NtsHeldMountClockCoordinate<'a>,
    inventory: NtsMountInventory,
    checked_targets: BTreeMap<u64, NtsEffectiveMountTarget>,
    _namespace: &'a OwnedFd,
    _root: OwnedFd,
    _targets: Vec<OwnedFd>,
}

impl NtsEffectiveMountInspection<'_> {
    /// Measurements around all live mount/target operations of this
    /// acquisition, not caller-supplied observations. They are historical
    /// local BOOTTIME values, bounded by matching historical observer
    /// coordinate acquisitions. No uninterrupted membership, qualified
    /// freshness or cross-time-ns correlation is proved. A blocked syscall
    /// still requires an external watchdog.
    pub fn boottime_bracket(&self) -> &NtsMountObservationBracket {
        &self.bracket
    }

    /// Matched historical coordinates acquired before/after the measured
    /// interval. The enclosing report retains both held time FDs; copied
    /// coordinate data alone do not preserve that association.
    pub fn clock_coordinates(
        &self,
    ) -> (&NtsMountClockCoordinateData, &NtsMountClockCoordinateData) {
        (self.clock_before.observed(), self.clock_after.observed())
    }

    /// Returns the decoded sample as data; copying it does not preserve this
    /// inspection's held-object association.
    pub fn inventory(&self) -> &NtsMountInventory {
        &self.inventory
    }

    /// Namespace and root ID of the two matching inventory samples.
    pub fn identity_labels(&self) -> (u64, u64) {
        self.inventory.identity_labels()
    }

    /// Exact supplied target identities checked against the held FDs and
    /// fresh path lookups. These are historical matching fields, not a
    /// fresh statx result or independent creator provenance.
    pub fn checked_targets(&self) -> &BTreeMap<u64, NtsEffectiveMountTarget> {
        &self.checked_targets
    }
}

/// Independently supplied expectation, not an observed clock coordinate.
pub struct NtsMountClockExpectation<'a> {
    pub proc_root: &'a OwnedFd,
    pub time_namespace: &'a OwnedFd,
    pub boot_id: [u8; 16],
    pub time_namespace_id: u64,
}

impl<'a> NtsMountClockExpectation<'a> {
    fn inspect(&self) -> Checked<NtsHeldMountClockCoordinate<'a>> {
        inspect_mount_clock_coordinate(
            self.proc_root,
            self.time_namespace,
            self.boot_id,
            self.time_namespace_id,
        )
    }
}

/// Actual read-only adapter for a separately trusted, already-constructed
/// own mount namespace. This must run in that own namespace with the
/// independently held nsfs handle. Every statmount result is bound to
/// its exact namespace ID and count. No hidden/unreachable extra mounts
/// are accepted beyond the kernel's excluded namespace root. Detached
/// FDs remain outside the scope and require independent FD hygiene.
/// Not called from production and not executed by tests.
pub fn inspect_effective_mounts<'a>(
    nsfd: &'a OwnedFd,
    expected_ns: u64,
    root_id: u64,
    expected: &[NtsExpectedMount],
    targets: &[NtsEffectiveMountTarget],
    clock: NtsMountClockExpectation<'a>,
) -> Checked<NtsEffectiveMountInspection<'a>> {
    if expected.len() != targets.len() || expected.is_empty() || expected.len() > super::MAX_MOUNTS
    {
        return Err(BAD);
    }
    let targets: BTreeMap<_, _> = targets.iter().map(|t| (t.id, t)).collect();
    if targets.len() != expected.len() {
        return Err(BAD);
    }
    let root_target = targets.get(&root_id).ok_or(BAD)?;
    if root_target.point != "/" || root_target.mode != 0o040555 {
        return Err(BAD);
    }
    let clock_before = clock.inspect()?;
    let started_ns = boottime_ns()?;
    let root = self::root()?;
    check_target(&root, root_target)?;
    let mut held = Vec::new();
    for e in expected {
        let target = *targets.get(&e.id).ok_or(BAD)?;
        if e.point != target.point
            || e.device_major != target.device_major
            || e.device_minor != target.device_minor
        {
            return Err(BAD);
        }
        let fd = target_from(&root, target)?;
        check_target(&fd, target)?;
        held.push((fd, target));
    }
    let first = sample(nsfd, expected_ns, root_id, expected)?;
    for (fd, target) in &held {
        check_target(fd, target)?;
        check_target(target_from(&root, target)?, target)?;
    }
    let second = sample(nsfd, expected_ns, root_id, expected)?;
    for (fd, target) in &held {
        check_target(fd, target)?;
        check_target(target_from(&root, target)?, target)?;
    }
    check_target(&root, root_target)?;
    check_target(self::root()?, root_target)?;
    first.recheck(&second)?;
    let bracket = NtsMountObservationBracket::from_samples(started_ns, boottime_ns()?)?;
    let clock_after = clock.inspect()?;
    clock_before.check_same_observer(&clock_after)?;
    Ok(NtsEffectiveMountInspection {
        bracket,
        clock_before,
        clock_after,
        inventory: first,
        checked_targets: targets.into_iter().map(|(id, t)| (id, t.clone())).collect(),
        _namespace: nsfd,
        _root: root,
        _targets: held.into_iter().map(|(fd, _)| fd).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_nts_mount_observation_bracket_checks_clock_values_and_duration() {
        let to_ns = |tv_sec, tv_nsec| timespec_ns(Timespec { tv_sec, tv_nsec });
        assert_eq!(to_ns(1, 2).unwrap(), NANO + 2);
        let limit_seconds = (u64::MAX / NANO) as i64;
        let limit_nanos = (u64::MAX % NANO) as i64;
        assert_eq!(to_ns(limit_seconds, limit_nanos).unwrap(), u64::MAX);
        for (seconds, nanos) in [
            (0, 0),
            (-1, 0),
            (1, -1),
            (1, NANO as i64),
            (i64::MAX, 0),
            (limit_seconds, limit_nanos + 1),
        ] {
            assert!(to_ns(seconds, nanos).is_err());
        }
        for (start, end) in [
            (1, 2),
            (1, 1 + MAX_OBSERVATION_NS),
            (u64::MAX - 1, u64::MAX),
        ] {
            let bracket = NtsMountObservationBracket::from_samples(start, end).unwrap();
            assert_eq!(bracket.started_ns(), start);
            assert_eq!(bracket.completed_ns(), end);
        }
        for (start, end) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (1, 2 + MAX_OBSERVATION_NS),
            (1, u64::MAX),
        ] {
            assert!(NtsMountObservationBracket::from_samples(start, end).is_err());
        }
    }
}
