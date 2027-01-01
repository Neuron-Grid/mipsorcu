//! Fixed Linux 6.18 clone-time monitor launch. No issuer of launch
//! authority exists yet: the separate trusted launcher must qualify the
//! dedicated single-thread observer, original cgroup and daemon socket,
//! immutable ELF interpreter/libraries, namespaces and outer clock first.
//! This source adapter has no numeric PID migration or path-exec fallback.

use super::{
    BAD, Checked, NtsMonitorCollection, NtsOriginalMonitorChild, NtsReapedMonitorChild,
    NtsUnresolvedMonitorChild, before, boottime, fstat, pipe_identity, scope::NtsHeldMonitorCgroup,
};
use crate::native_nts_collector::{NtsChronyExecutable, NtsCollectorPlan};
use crate::native_nts_command_scope::observer::NtsHeldChronyBinary;
use rustix::{
    fd::{AsRawFd, FromRawFd, OwnedFd},
    fs::{OFlags, fcntl_getfl, fcntl_setfl, makedev},
    io::{FdFlags, fcntl_getfd, write},
};
use std::{ffi::CString, marker::PhantomData, mem, ptr, rc::Rc};

const CLONE_PIDFD: u64 = 0x0000_1000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
const CLONE_FLAGS: u64 = CLONE_PIDFD | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP;
const RELEASE: u8 = 0x61;

// Linux UAPI clone_args VER2, all eleven aligned u64 fields (88 bytes).
// libc's historical signed constants must not narrow the high two bits.
#[repr(C, align(8))]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}
const _: () = assert!(mem::size_of::<CloneArgs>() == 88);
impl CloneArgs {
    fn new(cgroup: i32, output: &mut i32) -> Checked<Self> {
        if cgroup < 3 {
            return Err(BAD);
        }
        Ok(Self {
            flags: CLONE_FLAGS,
            pidfd: output as *mut i32 as u64,
            exit_signal: libc::SIGCHLD as u64,
            cgroup: cgroup as u64,
            ..Self::default()
        })
    }
}

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}
fn pipe(nonblock_read: bool) -> Checked<Pipe> {
    let mut fds = [-1; 2];
    // SAFETY: Linux pipe2 writes two i32 descriptors to a live array.
    // Success transfers two distinct descriptors into exclusive ownership.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(BAD);
    }
    // SAFETY: the successful pipe2 owns both descriptors, neither was
    // adopted previously; convert immediately before any fallible check.
    let result = unsafe {
        Pipe {
            read: OwnedFd::from_raw_fd(fds[0]),
            write: OwnedFd::from_raw_fd(fds[1]),
        }
    };
    if nonblock_read {
        let old = fcntl_getfl(&result.read).map_err(|_| BAD)?;
        fcntl_setfl(&result.read, old | OFlags::NONBLOCK).map_err(|_| BAD)?;
    }
    if fcntl_getfd(&result.read).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || fcntl_getfd(&result.write).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || fcntl_getfl(&result.write)
            .map_err(|_| BAD)?
            .contains(OFlags::NONBLOCK)
    {
        return Err(BAD);
    }
    Ok(result)
}
fn stdio_occupied() -> Checked<()> {
    for fd in 0..=2 {
        // SAFETY: no pointer argument; F_GETFD is a read-only descriptor check.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(BAD);
        }
    }
    Ok(())
}
fn distinct_sources(fds: &[i32]) -> Checked<()> {
    for (i, &fd) in fds.iter().enumerate() {
        if fd < 3 || fds[..i].contains(&fd) {
            return Err(BAD);
        }
    }
    Ok(())
}
fn parent_signals() -> Checked<()> {
    // The caller is independently qualified as the sole dedicated waiter.
    // Explicit SIG_IGN/SA_NOCLDWAIT would make child exit unobservable.
    // SIGPIPE must be ignored in the parent so a failed gate write cannot
    // kill the waiter. The child resets it to SIG_DFL before exec.
    for (signal, expected) in [
        (libc::SIGCHLD, libc::SIG_DFL),
        (libc::SIGPIPE, libc::SIG_IGN),
    ] {
        // SAFETY: valid signal and output storage; null new-action means read-only.
        let mut action: libc::sigaction = unsafe { mem::zeroed() };
        if unsafe { libc::sigaction(signal, ptr::null(), &mut action) } != 0
            || action.sa_sigaction != expected
            || (signal == libc::SIGCHLD && action.sa_flags & libc::SA_NOCLDWAIT != 0)
        {
            return Err(BAD);
        }
    }
    Ok(())
}

struct FixedExec {
    args: Vec<CString>,
    argv: Vec<*const libc::c_char>,
    envp: [*const libc::c_char; 1],
}
impl FixedExec {
    fn new(plan: &NtsCollectorPlan) -> Checked<Self> {
        let args: Vec<_> = std::iter::once("chronyc".to_owned())
            .chain(plan.monitor_batch_args())
            .map(|s| CString::new(s).map_err(|_| BAD))
            .collect::<Checked<Vec<_>>>()?;
        if args.len() != 14 {
            return Err(BAD);
        }
        let argv = args
            .iter()
            .map(|s| s.as_ptr())
            .chain(std::iter::once(ptr::null()))
            .collect();
        Ok(Self {
            args,
            argv,
            envp: [ptr::null()],
        })
    }
    fn valid(&self) -> bool {
        self.args.len() == 14
            && self.argv.len() == 15
            && self.argv.last() == Some(&ptr::null())
            && self
                .args
                .iter()
                .zip(&self.argv)
                .all(|(s, &p)| s.as_ptr() == p)
            && self.envp == [ptr::null()]
    }
}

#[derive(Clone, Copy)]
struct ChildFds {
    stdin: i32,
    stdout: i32,
    stderr: i32,
    exec: i32,
    status: i32,
    gate: i32,
    // Preserved only through the pre-exec gate. Every other fd >=3 is
    // closed, not merely hidden at exec; all retained fds are CLOEXEC.
    keep: [u32; 3],
}
impl ChildFds {
    fn new(
        stdin: i32,
        stdout: i32,
        stderr: i32,
        exec: i32,
        status: i32,
        gate: i32,
    ) -> Checked<Self> {
        distinct_sources(&[stdin, stdout, stderr, exec, status, gate])?;
        let mut keep = [exec as u32, status as u32, gate as u32];
        keep.sort_unstable();
        Ok(Self {
            stdin,
            stdout,
            stderr,
            exec,
            status,
            gate,
            keep,
        })
    }
}

// Child-side helpers must contain no allocation, locks, Rust unwinding,
// formatting, environment lookup, destructor or caller-selected command.
// The dedicated GNU/Linux monitor is single-threaded; the creator must
// separately ensure no unsafe inherited signal state or other waiter.
unsafe fn child_failed(status: i32) -> ! {
    let marker = [1u8];
    // SAFETY: status is the original private CLOEXEC write end, any marker
    // (or write error followed by nonzero/signal exit) rejects output.
    unsafe {
        libc::write(status, marker.as_ptr().cast(), 1);
        libc::_exit(127);
    }
}
unsafe fn reset_signals() -> bool {
    // CLONE_CLEAR_SIGHAND resets caught dispositions but not SIG_IGN.
    // glibc reserves Linux realtime signals 32/33; dedicated launcher
    // must not use raw dispositions on those internal signals.
    let mut action: libc::sigaction = unsafe { mem::zeroed() };
    action.sa_sigaction = libc::SIG_DFL;
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
        return false;
    }
    for sig in 1..=64 {
        if matches!(sig, libc::SIGKILL | libc::SIGSTOP | 32 | 33) {
            continue;
        }
        if unsafe { libc::sigaction(sig, &action, ptr::null_mut()) } != 0 {
            return false;
        }
    }
    let mut mask: libc::sigset_t = unsafe { mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask) == 0
            && libc::sigprocmask(libc::SIG_SETMASK, &mask, ptr::null_mut()) == 0
    }
}
unsafe fn close_except(keep: [u32; 3]) -> bool {
    let mut first = 3u32;
    for fd in keep {
        if first < fd && unsafe { libc::syscall(libc::SYS_close_range, first, fd - 1, 0u32) } != 0 {
            return false;
        }
        // fd <= INT_MAX, proven before clone.
        first = fd + 1;
    }
    unsafe {
        libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) == 0
            && libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == 0
    }
}
unsafe fn child_before(start: u64, deadline: u64) -> bool {
    let mut t: libc::timespec = unsafe { mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0
        || t.tv_sec < 0
        || !(0..1_000_000_000).contains(&t.tv_nsec)
    {
        return false;
    }
    (t.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(t.tv_nsec as u64))
        .is_some_and(|n| n >= start && n < deadline)
}
unsafe fn child_exec(fds: ChildFds, fixed: &FixedExec, start: u64, deadline: u64) -> ! {
    // SAFETY: only fixed descriptors >=3 are used as sources; no source
    // can collide with the destinations or any other source. Raw syscalls
    // and async-signal-safe libc calls only.
    unsafe {
        if libc::dup3(fds.stdin, 0, 0) != 0
            || libc::dup3(fds.stdout, 1, 0) != 1
            || libc::dup3(fds.stderr, 2, 0) != 2
            || !close_except(fds.keep)
            || !reset_signals()
        {
            child_failed(fds.status);
        }
        // The child's own copy of the gate write end was closed above.
        // Only the original parent can send exactly one release byte.
        let mut gate = [0u8; 2];
        if libc::read(fds.gate, gate.as_mut_ptr().cast(), 2) != 1
            || gate[0] != RELEASE
            || libc::read(fds.gate, gate.as_mut_ptr().cast(), 1) != 0
            || libc::close(fds.gate) != 0
            || !child_before(start, deadline)
        {
            child_failed(fds.status);
        }
        libc::syscall(
            libc::SYS_execveat,
            fds.exec,
            c"".as_ptr(),
            fixed.argv.as_ptr(),
            fixed.envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
        child_failed(fds.status)
    }
}

/// Unissued one-use authorization. Only a separate independently
/// qualified launch path may construct these private fields in the
/// future. In particular a held cgroup observation alone cannot mint it.
/// The binary/plan are retained until the original child is collected.
#[must_use]
pub struct NtsMonitorLaunchAuthority {
    scope: NtsHeldMonitorCgroup,
    plan: NtsCollectorPlan,
    binary: NtsHeldChronyBinary,
    stdin_null: OwnedFd,
    stdin_pin: (u64, u64),
    start_ns: u64,
    deadline_ns: u64,
    _single_thread: PhantomData<Rc<()>>,
}

struct Prepared {
    out: Pipe,
    err: Pipe,
    status: Pipe,
    gate: Pipe,
    fixed: FixedExec,
    child_fds: ChildFds,
    reader_ids: [(u64, u64); 3],
    prepared_ns: u64,
}
impl NtsMonitorLaunchAuthority {
    fn prepare(&self) -> Checked<Prepared> {
        super::NtsMonitorCapture::new(self.start_ns, self.deadline_ns)?;
        stdio_occupied()?;
        parent_signals()?;
        self.scope.observe_empty()?;
        self.binary
            .recheck_for_plan(&self.plan, NtsChronyExecutable::Monitor)
            .map_err(|_| BAD)?;
        let st = fstat(&self.stdin_null).map_err(|_| BAD)?;
        if (st.st_dev, st.st_ino) != self.stdin_pin
            || st.st_ino == 0
            || st.st_mode & 0o170000 != 0o020000
            || st.st_rdev != makedev(1, 3)
            || fcntl_getfd(&self.stdin_null).map_err(|_| BAD)? != FdFlags::CLOEXEC
            || fcntl_getfl(&self.stdin_null)
                .map_err(|_| BAD)?
                .intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::PATH)
        {
            return Err(BAD);
        }
        let out = pipe(true)?;
        let err = pipe(true)?;
        let status = pipe(true)?;
        let gate = pipe(false)?;
        let exec = self.binary.fd().as_raw_fd();
        distinct_sources(&[
            self.stdin_null.as_raw_fd(),
            exec,
            self.scope.original_directory().as_raw_fd(),
            out.read.as_raw_fd(),
            out.write.as_raw_fd(),
            err.read.as_raw_fd(),
            err.write.as_raw_fd(),
            status.read.as_raw_fd(),
            status.write.as_raw_fd(),
            gate.read.as_raw_fd(),
            gate.write.as_raw_fd(),
        ])?;
        let child_fds = ChildFds::new(
            self.stdin_null.as_raw_fd(),
            out.write.as_raw_fd(),
            err.write.as_raw_fd(),
            exec,
            status.write.as_raw_fd(),
            gate.read.as_raw_fd(),
        )?;
        let reader_ids = [
            pipe_identity(&out.read)?,
            pipe_identity(&err.read)?,
            pipe_identity(&status.read)?,
        ];
        if reader_ids[0] == reader_ids[1]
            || reader_ids[0] == reader_ids[2]
            || reader_ids[1] == reader_ids[2]
        {
            return Err(BAD);
        }
        let fixed = FixedExec::new(&self.plan)?;
        if !fixed.valid() {
            return Err(BAD);
        }
        let prepared_ns = before(self.deadline_ns, self.start_ns)?;
        Ok(Prepared {
            out,
            err,
            status,
            gate,
            fixed,
            child_fds,
            reader_ids,
            prepared_ns,
        })
    }

    /// No call is possible until a trusted scope issuer exists. The gate
    /// remains closed until the original clone result and exact single
    /// child population in the held leaf are verified. No fallback.
    pub fn spawn(self) -> NtsMonitorLaunchResult {
        let prepared = match self.prepare() {
            Ok(p) => p,
            Err(_) => return NtsMonitorLaunchResult::NotStarted(self.scope),
        };
        let mut raw_pidfd = -1i32;
        let args = match CloneArgs::new(self.scope.original_directory().as_raw_fd(), &mut raw_pidfd)
        {
            Ok(a) => a,
            Err(_) => return NtsMonitorLaunchResult::NotStarted(self.scope),
        };
        // SAFETY: fixed 88-byte Linux clone_args, no CLONE_VM or CLONE_FILES,
        // live aligned pidfd output, original held cgroup fd. Child branch
        // executes only the non-returning raw setup routine and no Rust drop.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, mem::size_of::<CloneArgs>()) };
        if pid == 0 {
            unsafe {
                child_exec(
                    prepared.child_fds,
                    &prepared.fixed,
                    self.start_ns,
                    self.deadline_ns,
                )
            }
        }
        if pid < 0 {
            return NtsMonitorLaunchResult::NotStarted(self.scope);
        }
        let Prepared {
            out,
            err,
            status,
            gate,
            reader_ids,
            prepared_ns,
            ..
        } = prepared;
        // Close parent copies of all output write ends and gate read end.
        drop(out.write);
        drop(err.write);
        drop(status.write);
        drop(gate.read);
        if raw_pidfd < 0 {
            // Kernel success with no usable original handle is unresolved.
            // Dropping the gate writer prevents exec; scope retained.
            drop(gate.write);
            return NtsMonitorLaunchResult::Unresolved {
                scope: self.scope,
                original: None,
            };
        }
        // SAFETY: successful clone3 returned the original, owned pidfd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };
        if raw_pidfd < 3 {
            drop(gate.write);
            return NtsMonitorLaunchResult::Unresolved {
                scope: self.scope,
                original: Some(pidfd),
            };
        }
        let id = match fstat(&pidfd) {
            Ok(s) if s.st_ino != 0 => (s.st_dev, s.st_ino),
            _ => {
                drop(gate.write);
                return NtsMonitorLaunchResult::Unresolved {
                    scope: self.scope,
                    original: Some(pidfd),
                };
            }
        };
        let mut child = NtsOriginalMonitorChild {
            pidfd,
            pidfd_identity: id,
            readers: [Some(out.read), Some(err.read), Some(status.read)],
            reader_identities: reader_ids,
            start_ns: self.start_ns,
            last_ns: prepared_ns,
            deadline_ns: self.deadline_ns,
            reaped: None,
            _single_thread: PhantomData,
        };
        let qualified = u32::try_from(pid).ok().filter(|p| *p > 0).is_some_and(|p| {
            child.verify_channels().is_ok()
                && self.scope.observe_single_child(p).is_ok()
                && self
                    .binary
                    .recheck_for_plan(&self.plan, NtsChronyExecutable::Monitor)
                    .is_ok()
        });
        let mut released = false;
        if qualified && let Ok(anchor) = before(self.deadline_ns, prepared_ns) {
            released = write(&gate.write, &[RELEASE]) == Ok(1);
            if let Ok(after) = before(self.deadline_ns, anchor) {
                child.last_ns = after;
            } else {
                released = false;
            }
        }
        drop(gate.write);
        if !released {
            child.stop_after_failure();
            let invalid = match child.reaped {
                Some(outcome) => NtsMonitorCollection::InvalidReaped(NtsReapedMonitorChild {
                    pidfd: child.pidfd,
                    outcome,
                    _single_thread: PhantomData,
                }),
                None => NtsMonitorCollection::Unresolved(NtsUnresolvedMonitorChild { child }),
            };
            return NtsMonitorLaunchResult::Aborted {
                scope: self.scope,
                child: invalid,
            };
        }
        NtsMonitorLaunchResult::Started(Box::new(NtsSpawnedMonitor {
            authority: self,
            child,
        }))
    }
}

#[must_use]
pub enum NtsMonitorLaunchResult {
    NotStarted(NtsHeldMonitorCgroup),
    Aborted {
        scope: NtsHeldMonitorCgroup,
        child: NtsMonitorCollection,
    },
    Unresolved {
        scope: NtsHeldMonitorCgroup,
        original: Option<OwnedFd>,
    },
    Started(Box<NtsSpawnedMonitor>),
}
/// A private, original-child launch result. Even after successful direct
/// reap the same original leaf and binary must be rechecked within the
/// original BOOTTIME bracket. No UTC or execution permission is issued.
#[must_use]
pub struct NtsSpawnedMonitor {
    authority: NtsMonitorLaunchAuthority,
    child: NtsOriginalMonitorChild,
}
impl NtsSpawnedMonitor {
    pub fn collect(self) -> (NtsHeldMonitorCgroup, NtsMonitorCollection) {
        let Self { authority, child } = self;
        let result = match child.collect() {
            NtsMonitorCollection::Framed { child, batch } => {
                let stable = boottime()
                    .ok()
                    .filter(|n| *n >= authority.start_ns && *n < authority.deadline_ns)
                    .is_some_and(|n| {
                        authority.scope.observe_empty().is_ok()
                            && authority
                                .binary
                                .recheck_for_plan(&authority.plan, NtsChronyExecutable::Monitor)
                                .is_ok()
                            && before(authority.deadline_ns, n).is_ok()
                    });
                if stable {
                    NtsMonitorCollection::Framed { child, batch }
                } else {
                    NtsMonitorCollection::InvalidReaped(child)
                }
            }
            invalid => invalid,
        };
        (authority.scope, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launch_abi_and_descriptor_map_are_fixed() {
        let mut p = -1;
        let a = CloneArgs::new(17, &mut p).unwrap();
        assert_eq!(mem::size_of::<CloneArgs>(), 88);
        assert_eq!(a.flags, 0x3000_01000);
        assert_eq!(a.exit_signal, libc::SIGCHLD as u64);
        assert_eq!(a.cgroup, 17);
        assert_eq!(a.pidfd, (&mut p as *mut i32) as u64);
        assert_eq!(
            (
                a.stack,
                a.stack_size,
                a.child_tid,
                a.parent_tid,
                a.tls,
                a.set_tid,
                a.set_tid_size
            ),
            (0, 0, 0, 0, 0, 0, 0)
        );
        assert!(CloneArgs::new(2, &mut p).is_err());
        let f = ChildFds::new(8, 7, 6, 15, 4, 5).unwrap();
        assert_eq!(f.keep, [4, 5, 15]);
        assert!(ChildFds::new(0, 7, 6, 15, 4, 5).is_err());
        assert!(ChildFds::new(8, 7, 6, 15, 4, 4).is_err());
        assert!(distinct_sources(&[3, 4, 5, 3]).is_err());
    }
}
