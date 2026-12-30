//! Historical read-only identity of the observer's active time namespace.
//! The trusted launcher must independently supply a genuine held procfs
//! root and expected time-ns handle, boot identity and unique namespace ID.
//! This does not authenticate a later clock reading or a gate operation.
//! The procfs root is for the trusted observer only, never the collector.

use super::{BAD, Checked, MNT_ID_UNIQUE, NS_GET_NSTYPE, NSFS_MAGIC, unique};
use rustix::{
    fd::{AsRawFd, OwnedFd},
    fs::{
        AtFlags, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags, fstat, fstatfs, makedev,
        openat, openat2, readlinkat, statx,
    },
    io::{FdFlags, fcntl_getfd},
};
use std::{fs::File, io::Read};

const PROC_MAGIC: u64 = 0x9fa0;
const CLONE_NEWTIME: libc::c_int = 0x80;
const NS_GET_ID: libc::c_ulong = 0x8008_b70d;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Node {
    device: u64,
    inode: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimeIdentity {
    node: Node,
    id: u64,
}

fn proc_root_identity(fd: &OwnedFd) -> Checked<(Node, u64)> {
    let st = fstat(fd).map_err(|_| BAD)?;
    let fields = StatxFlags::INO | StatxFlags::TYPE | StatxFlags::from_bits_retain(MNT_ID_UNIQUE);
    let sx = statx(fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, fields).map_err(|_| BAD)?;
    if fcntl_getfd(fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(PROC_MAGIC)
        || !StatxFlags::from_bits_retain(sx.stx_mask).contains(fields)
        || !sx.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
        || !sx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)
        || sx.stx_attributes.contains(StatxAttributes::AUTOMOUNT)
        || st.st_mode & 0o170000 != 0o040000
        || u32::from(sx.stx_mode) & 0o170000 != 0o040000
        || st.st_ino == 0
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
        || !unique(sx.stx_mnt_id)
    {
        return Err(BAD);
    }
    Ok((
        Node {
            device: st.st_dev,
            inode: st.st_ino,
        },
        sx.stx_mnt_id,
    ))
}

fn child(proc: &OwnedFd, path: &str, flags: OFlags) -> Checked<OwnedFd> {
    let fd = openat2(
        proc,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)?;
    if u64::try_from(fstatfs(&fd).map_err(|_| BAD)?.f_type).ok() != Some(PROC_MAGIC) {
        return Err(BAD);
    }
    Ok(fd)
}

fn canonical_boot_id(bytes: &[u8]) -> Checked<[u8; 16]> {
    if bytes.len() != 37 {
        return Err(BAD);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| BAD)?
        .strip_suffix('\n')
        .ok_or(BAD)?;
    let id = uuid::Uuid::parse_str(text).map_err(|_| BAD)?;
    if id.is_nil() || text != id.hyphenated().to_string() {
        return Err(BAD);
    }
    Ok(*id.as_bytes())
}

fn read_boot_id(proc: &OwnedFd) -> Checked<[u8; 16]> {
    let fd = child(
        proc,
        "sys/kernel/random/boot_id",
        OFlags::RDONLY | OFlags::NONBLOCK,
    )?;
    if fstat(&fd).map_err(|_| BAD)?.st_mode & 0o170000 != 0o100000 {
        return Err(BAD);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(38)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD)?;
    canonical_boot_id(&bytes)
}

fn check_thread_links(pid: i32, tid: i32, process: &[u8], thread: &[u8]) -> Checked<()> {
    if pid <= 0
        || tid <= 0
        || process != pid.to_string().as_bytes()
        || thread != format!("{pid}/task/{tid}").as_bytes()
    {
        return Err(BAD);
    }
    Ok(())
}

fn check_current_thread(proc: &OwnedFd, pid: i32, tid: i32) -> Checked<()> {
    let process = readlinkat(proc, "self", Vec::new()).map_err(|_| BAD)?;
    let thread = readlinkat(proc, "thread-self", Vec::new()).map_err(|_| BAD)?;
    // SAFETY: read-only Linux current process/thread identifiers; no input.
    let (current_pid, current_tid) = unsafe { (libc::getpid(), libc::gettid()) };
    if (current_pid, current_tid) != (pid, tid) {
        return Err(BAD);
    }
    check_thread_links(pid, tid, process.as_bytes(), thread.as_bytes())
}

fn checked_time_identity(
    kind: libc::c_int,
    result: libc::c_int,
    id: u64,
    node: Node,
) -> Checked<TimeIdentity> {
    if kind != CLONE_NEWTIME || result != 0 || matches!(id, 0 | u64::MAX) || node.inode == 0 {
        return Err(BAD);
    }
    Ok(TimeIdentity { node, id })
}

fn time_identity(fd: &OwnedFd) -> Checked<TimeIdentity> {
    if fcntl_getfd(fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(NSFS_MAGIC)
    {
        return Err(BAD);
    }
    let st = fstat(fd).map_err(|_| BAD)?;
    // SAFETY: fixed no-pointer read-only NS_GET_NSTYPE on held nsfs FD.
    let kind = unsafe { libc::ioctl(fd.as_raw_fd(), NS_GET_NSTYPE, 0u32) };
    if kind != CLONE_NEWTIME {
        return Err(BAD);
    }
    let mut id = u64::MAX;
    // SAFETY: exact fixed NS_GET_ID ioctl, one initialized aligned u64.
    // Both the borrowed FD and output remain live throughout the call.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), NS_GET_ID, &mut id as *mut u64) };
    checked_time_identity(
        kind,
        result,
        id,
        Node {
            device: st.st_dev,
            inode: st.st_ino,
        },
    )
}

/// Historical clock-coordinate fields, not a qualified clock or current
/// namespace proof. Copying these values conveys no held-object provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsMountClockCoordinateData {
    boot_id: [u8; 16],
    time: TimeIdentity,
    thread: (i32, i32),
}
impl NtsMountClockCoordinateData {
    /// Process and thread IDs in the matched procfs PID coordinate.
    /// These are historical labels, not independently reusable handles.
    pub fn observer_process_thread(&self) -> (i32, i32) {
        self.thread
    }
    pub fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }
    pub fn time_namespace_id(&self) -> u64 {
        self.time.id
    }
    pub fn time_namespace_device_inode(&self) -> (u64, u64) {
        (self.time.node.device, self.time.node.inode)
    }
}

fn check_time_link(inode: u64, before: &[u8], after: &[u8]) -> Checked<()> {
    let expected = format!("time:[{inode}]");
    if inode == 0 || before != expected.as_bytes() || after != expected.as_bytes() {
        return Err(BAD);
    }
    Ok(())
}

fn observe(proc: &OwnedFd) -> Checked<(NtsMountClockCoordinateData, OwnedFd)> {
    // SAFETY: read-only Linux current process/thread identifiers; no input.
    let (pid, tid) = unsafe { (libc::getpid(), libc::gettid()) };
    check_current_thread(proc, pid, tid)?;
    let ns = child(
        proc,
        &format!("{pid}/task/{tid}/ns"),
        OFlags::PATH | OFlags::DIRECTORY,
    )?;
    // Permit traversal of the fixed active-time basename only. The
    // before/after readlink spelling checks reject a static non-link alias,
    // not intervening privileged changes or uninterrupted lookup history.
    let before = readlinkat(&ns, "time", Vec::new()).map_err(|_| BAD)?;
    let fd =
        openat(&ns, "time", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|_| BAD)?;
    let time = time_identity(&fd)?;
    let boot_id = read_boot_id(proc)?;
    let after = readlinkat(&ns, "time", Vec::new()).map_err(|_| BAD)?;
    check_time_link(time.node.inode, before.as_bytes(), after.as_bytes())?;
    check_current_thread(proc, pid, tid)?;
    Ok((
        NtsMountClockCoordinateData {
            boot_id,
            time,
            thread: (pid, tid),
        },
        fd,
    ))
}

fn checked_pair(
    expected_boot: [u8; 16],
    expected_id: u64,
    expected_held: TimeIdentity,
    first: NtsMountClockCoordinateData,
    second: NtsMountClockCoordinateData,
) -> Checked<NtsMountClockCoordinateData> {
    if expected_boot == [0; 16]
        || matches!(expected_id, 0 | u64::MAX)
        || expected_held.id != expected_id
        || expected_held.node.inode == 0
        || first.thread.0 <= 0
        || first.thread.1 <= 0
        || first != second
        || first.boot_id != expected_boot
        || first.time != expected_held
    {
        return Err(BAD);
    }
    Ok(first)
}

/// Observed historical own-thread time namespace tied to held objects.
/// No caller-provided numeric coordinate can construct or modify this report.
/// No BOOTTIME sample, freshness, UTC, gate or launch authorization is issued.
///
/// ```compile_fail,E0616
/// use mipsorcu_orchestrator::native_nts_collector::runtime::mounts::live::clock_coordinate::{
///     NtsHeldMountClockCoordinate, NtsMountClockCoordinateData,
/// };
/// fn forge(report: &mut NtsHeldMountClockCoordinate<'_>, data: NtsMountClockCoordinateData) {
///     report.observed = data;
/// }
/// ```
pub struct NtsHeldMountClockCoordinate<'a> {
    observed: NtsMountClockCoordinateData,
    proc_identity: (Node, u64),
    _proc: &'a OwnedFd,
    _expected_time: &'a OwnedFd,
    _observed_time: OwnedFd,
}
impl NtsHeldMountClockCoordinate<'_> {
    pub fn observed(&self) -> &NtsMountClockCoordinateData {
        &self.observed
    }

    // Compare two separately acquired historical reports only. Neither
    // their equality nor held handles prove uninterrupted membership.
    pub(super) fn check_same_observer(&self, other: &Self) -> Checked<()> {
        check_observer_pair(
            self.observed,
            other.observed,
            self.proc_identity,
            other.proc_identity,
        )
    }
}

fn check_observer_pair(
    before: NtsMountClockCoordinateData,
    after: NtsMountClockCoordinateData,
    before_proc: (Node, u64),
    after_proc: (Node, u64),
) -> Checked<()> {
    if before != after || before_proc != after_proc {
        return Err(BAD);
    }
    Ok(())
}

/// Read the current thread's active time namespace via a separately held
/// trusted procfs root. A differing proc PID coordinate fails closed.
/// Compare two independent lookups, actual canonical boot ID and exact
/// held-namespace identities. Host trust and independent pins are required;
/// a root FD is never handed to the collector. No live caller is wired.
/// Tests do not execute this adapter.
pub fn inspect_mount_clock_coordinate<'a>(
    proc: &'a OwnedFd,
    expected_time: &'a OwnedFd,
    expected_boot: [u8; 16],
    expected_namespace_id: u64,
) -> Checked<NtsHeldMountClockCoordinate<'a>> {
    let proc_identity = proc_root_identity(proc)?;
    let expected = time_identity(expected_time)?;
    let (first, held) = observe(proc)?;
    let (second, fresh) = observe(proc)?;
    if proc_root_identity(proc)? != proc_identity
        || time_identity(expected_time)? != expected
        || time_identity(&held)? != first.time
        || time_identity(&fresh)? != second.time
    {
        return Err(BAD);
    }
    let observed = checked_pair(
        expected_boot,
        expected_namespace_id,
        expected,
        first,
        second,
    )?;
    Ok(NtsHeldMountClockCoordinate {
        observed,
        proc_identity,
        _proc: proc,
        _expected_time: expected_time,
        _observed_time: held,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_nts_mount_clock_coordinate_requires_same_observer_across_bracket() {
        let node = Node {
            device: 1,
            inode: 2,
        };
        let time = checked_time_identity(CLONE_NEWTIME, 0, 1 << 40, node).unwrap();
        let sample = NtsMountClockCoordinateData {
            boot_id: [8; 16],
            time,
            thread: (123, 456),
        };
        let proc = (
            Node {
                device: 3,
                inode: 4,
            },
            (1 << 40) + 1,
        );
        check_observer_pair(sample, sample, proc, proc).unwrap();
        for other in [
            NtsMountClockCoordinateData {
                thread: (124, 456),
                ..sample
            },
            NtsMountClockCoordinateData {
                thread: (123, 457),
                ..sample
            },
            NtsMountClockCoordinateData {
                boot_id: [9; 16],
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    id: time.id + 1,
                    ..time
                },
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    node: Node { device: 5, ..node },
                    ..time
                },
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    node: Node { inode: 5, ..node },
                    ..time
                },
                ..sample
            },
        ] {
            assert!(check_observer_pair(sample, other, proc, proc).is_err());
            assert!(check_observer_pair(other, sample, proc, proc).is_err());
        }
        for other_proc in [
            (
                Node {
                    device: 5,
                    ..proc.0
                },
                proc.1,
            ),
            (Node { inode: 5, ..proc.0 }, proc.1),
            (proc.0, proc.1 + 1),
        ] {
            assert!(check_observer_pair(sample, sample, proc, other_proc).is_err());
            assert!(check_observer_pair(sample, sample, other_proc, proc).is_err());
        }
    }

    #[test]
    fn native_nts_mount_clock_coordinate_requires_canonical_active_time_link() {
        let good = b"time:[4026531834]";
        check_time_link(4026531834, good, good).unwrap();
        for wrong in [
            b"".as_slice(),
            b"time:[04026531834]",
            b"time:[4026531835]",
            b"time_for_children:[4026531834]",
            b"time:[4026531834]\n",
            b"time:[4026531834]\0",
            b"time:[4026531834]extra",
            b"time:4026531834",
            b"time:[+4026531834]",
            b"/proc/self/ns/time",
        ] {
            assert!(check_time_link(4026531834, wrong, good).is_err());
            assert!(check_time_link(4026531834, good, wrong).is_err());
            assert!(check_time_link(4026531834, wrong, wrong).is_err());
        }
        assert!(check_time_link(0, b"time:[0]", b"time:[0]").is_err());
    }

    #[test]
    fn native_nts_mount_clock_coordinate_rejects_bad_boot_thread_and_namespace() {
        let good = b"12345678-1234-5678-90ab-cdef12345678\n";
        let boot = canonical_boot_id(good).unwrap();
        for bytes in [
            b"12345678-1234-5678-90AB-cdef12345678\n".as_slice(),
            b"00000000-0000-0000-0000-000000000000\n",
            b"12345678-1234-5678-90ab-cdef12345678",
            b"12345678-1234-5678-90ab-cdef12345678\n\n",
            b"12345678-1234-5678-90ab-cdef12345678\0",
        ] {
            assert!(canonical_boot_id(bytes).is_err());
        }
        check_thread_links(123, 456, b"123", b"123/task/456").unwrap();
        for (pid, tid, process, thread) in [
            (0, 456, b"0".as_slice(), b"0/task/456".as_slice()),
            (123, 0, b"123", b"123/task/0"),
            (123, 456, b"0123", b"123/task/456"),
            (123, 456, b"123", b"123/task/123"),
            (123, 456, b"456", b"456/task/456"),
            (123, 456, b"123", b"123/task/456/ns/time"),
        ] {
            assert!(check_thread_links(pid, tid, process, thread).is_err());
        }
        let node = Node {
            device: 1,
            inode: 2,
        };
        let time = checked_time_identity(CLONE_NEWTIME, 0, 1 << 40, node).unwrap();
        for (kind, result, id, n) in [
            (libc::CLONE_NEWNS, 0, time.id, node),
            (CLONE_NEWTIME, -1, time.id, node),
            (CLONE_NEWTIME, 1, time.id, node),
            (CLONE_NEWTIME, 0, 0, node),
            (CLONE_NEWTIME, 0, u64::MAX, node),
            (CLONE_NEWTIME, 0, time.id, Node { inode: 0, ..node }),
        ] {
            assert!(checked_time_identity(kind, result, id, n).is_err());
        }
        let sample = NtsMountClockCoordinateData {
            boot_id: boot,
            time,
            thread: (123, 456),
        };
        let observed = checked_pair(boot, time.id, time, sample, sample).unwrap();
        assert_eq!(observed.boot_id(), boot);
        assert_eq!(observed.observer_process_thread(), (123, 456));
        assert_eq!(observed.time_namespace_id(), 1 << 40);
        assert_eq!(observed.time_namespace_device_inode(), (1, 2));
        assert!(checked_pair([0; 16], time.id, time, sample, sample).is_err());
        assert!(checked_pair(boot, time.id + 1, time, sample, sample).is_err());
        // A different legitimate thread is not an independently pinned
        // value. Matching claims alone do not establish an actual thread;
        // observe() independently checks the real current thread on both
        // sides, while equality rules out changes between the reports.
        let other_thread = NtsMountClockCoordinateData {
            thread: (124, 457),
            ..sample
        };
        assert!(checked_pair(boot, time.id, time, sample, other_thread).is_err());
        assert!(checked_pair(boot, time.id, time, other_thread, sample).is_err());
        assert!(checked_pair(boot, time.id, time, other_thread, other_thread).is_ok());
        for wrong in [
            NtsMountClockCoordinateData {
                thread: (0, 456),
                ..sample
            },
            NtsMountClockCoordinateData {
                thread: (123, 0),
                ..sample
            },
            NtsMountClockCoordinateData {
                boot_id: [9; 16],
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    id: time.id + 1,
                    ..time
                },
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    node: Node { device: 9, ..node },
                    ..time
                },
                ..sample
            },
            NtsMountClockCoordinateData {
                time: TimeIdentity {
                    node: Node { inode: 9, ..node },
                    ..time
                },
                ..sample
            },
        ] {
            assert!(checked_pair(boot, time.id, time, wrong, sample).is_err());
            assert!(checked_pair(boot, time.id, time, sample, wrong).is_err());
            assert!(checked_pair(boot, time.id, time, wrong, wrong).is_err());
        }
    }
}
