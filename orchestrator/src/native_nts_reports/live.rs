//! Bounded Linux collection of an original, launcher-owned child. This
//! module does not issue a launch handle, start chronyc, establish an NTS
//! socket peer, or prove that the child's entire scope has stopped.
//! Those are separate qualifications. Never construct an original-child
//! handle from a numeric PID, a caller-supplied FD or a report DTO.

pub mod scope;
#[cfg(all(
    target_env = "gnu",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod spawn;

use super::{
    InvalidNtsReport, NtsCaptureChannel, NtsMonitorCapture, NtsMonitorOutcome, NtsOwnedBatch,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::{AsFd, OwnedFd},
    fs::{OFlags, fcntl_getfl, fstat, fstatfs},
    io::{Errno, FdFlags, fcntl_getfd, read},
    process::{Signal, WaitId, WaitIdOptions, pidfd_send_signal, waitid},
    time::{
        ClockId, DynamicClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags,
        Timespec, clock_gettime_dynamic, timerfd_create, timerfd_settime,
    },
};
use std::{marker::PhantomData, rc::Rc};

type Checked<T> = Result<T, InvalidNtsReport>;
const BAD: InvalidNtsReport = InvalidNtsReport;
const NANO: u64 = 1_000_000_000;
const PIDFS_MAGIC: u64 = 0x50494446;
const PIPEFS_MAGIC: u64 = 0x50495045;
const TERM_GRACE_NS: u64 = 250_000_000;
const KILL_GRACE_NS: u64 = 1_000_000_000;
const ZERO: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};
const CHANNELS: [NtsCaptureChannel; 3] = [
    NtsCaptureChannel::Stdout,
    NtsCaptureChannel::Stderr,
    NtsCaptureChannel::ExecStatus,
];

fn ns(t: Timespec) -> Checked<u64> {
    if !(0..NANO as i64).contains(&t.tv_nsec) {
        return Err(BAD);
    }
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(NANO))
        .and_then(|v| v.checked_add(t.tv_nsec as u64))
        .filter(|v| *v != 0)
        .ok_or(BAD)
}
fn boottime() -> Checked<u64> {
    ns(clock_gettime_dynamic(DynamicClockId::Known(ClockId::Boottime)).map_err(|_| BAD)?)
}
fn timespec(n: u64) -> Checked<Timespec> {
    Ok(Timespec {
        tv_sec: i64::try_from(n / NANO).map_err(|_| BAD)?,
        tv_nsec: (n % NANO) as i64,
    })
}
fn absolute_timer(deadline: u64) -> Checked<OwnedFd> {
    if deadline == 0 {
        return Err(BAD);
    }
    let fd = timerfd_create(
        TimerfdClockId::Boottime,
        TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
    )
    .map_err(|_| BAD)?;
    let old = timerfd_settime(
        &fd,
        TimerfdTimerFlags::ABSTIME,
        &Itimerspec {
            it_interval: ZERO,
            it_value: timespec(deadline)?,
        },
    )
    .map_err(|_| BAD)?;
    if old.it_interval.tv_sec != 0
        || old.it_interval.tv_nsec != 0
        || old.it_value.tv_sec != 0
        || old.it_value.tv_nsec != 0
    {
        return Err(BAD);
    }
    Ok(fd)
}
fn before(deadline: u64, previous: u64) -> Checked<u64> {
    let now = boottime()?;
    if now < previous || now >= deadline {
        return Err(BAD);
    }
    Ok(now)
}
fn timer_quiet(timer: &OwnedFd) -> Checked<()> {
    let mut p = [PollFd::new(timer, PollFlags::IN)];
    if poll(&mut p, Some(&ZERO)).map_err(|_| BAD)? != 0 || !p[0].revents().is_empty() {
        return Err(BAD);
    }
    Ok(())
}
fn wait_outcome(signo: i32, errno: i32, code: i32, status: i32) -> Checked<NtsMonitorOutcome> {
    if signo != libc::SIGCHLD || errno != 0 {
        return Err(BAD);
    }
    match code {
        libc::CLD_EXITED if (0..=255).contains(&status) => Ok(NtsMonitorOutcome::Exited(status)),
        libc::CLD_KILLED | libc::CLD_DUMPED if (1..=64).contains(&status) => {
            Ok(NtsMonitorOutcome::Signalled(status))
        }
        _ => Err(BAD),
    }
}
fn reap(pidfd: &OwnedFd) -> Checked<Option<NtsMonitorOutcome>> {
    let Some(s) = waitid(
        WaitId::PidFd(pidfd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
    )
    .map_err(|_| BAD)?
    else {
        return Ok(None);
    };
    let status = s
        .exit_status()
        .or_else(|| s.terminating_signal())
        .ok_or(BAD)?;
    Ok(Some(wait_outcome(
        s.raw_signo(),
        s.raw_errno(),
        s.raw_code(),
        status,
    )?))
}

fn pipe_identity(fd: &OwnedFd) -> Checked<(u64, u64)> {
    let flags = fcntl_getfl(fd).map_err(|_| BAD)?;
    let stat = fstat(fd).map_err(|_| BAD)?;
    if fcntl_getfd(fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || !flags.contains(OFlags::NONBLOCK)
        || flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::PATH)
        || fstatfs(fd).map_err(|_| BAD)?.f_type as u64 != PIPEFS_MAGIC
        || stat.st_mode & 0o170000 != 0o010000
        || stat.st_ino == 0
    {
        return Err(BAD);
    }
    Ok((stat.st_dev, stat.st_ino))
}

/// Original child and read ends of exactly three anonymous pipes created
/// by the future dedicated launcher, with every parent write end closed.
/// Pipe identities are pinned at creation, and only parent read ends are
/// nonblocking; the fixed child receives ordinary blocking stdout/stderr.
/// No public constructor. Retain the original handle on unresolved stop.
/// This is deliberately neither Send nor Sync: the dedicated monitor
/// must own the child, wait calls and descriptors on one thread.
#[must_use]
pub struct NtsOriginalMonitorChild {
    pidfd: OwnedFd,
    pidfd_identity: (u64, u64),
    readers: [Option<OwnedFd>; 3],
    reader_identities: [(u64, u64); 3],
    start_ns: u64,
    last_ns: u64,
    deadline_ns: u64,
    reaped: Option<NtsMonitorOutcome>,
    _single_thread: PhantomData<Rc<()>>,
}

/// Direct child termination only. Not a scope/cgroup/daemon-stop proof.
/// Retains the original pidfd and the exact waitid outcome.
#[must_use]
pub struct NtsReapedMonitorChild {
    pidfd: OwnedFd,
    outcome: NtsMonitorOutcome,
    _single_thread: PhantomData<Rc<()>>,
}
impl NtsReapedMonitorChild {
    pub fn outcome(&self) -> NtsMonitorOutcome {
        self.outcome
    }
    pub fn original_pidfd(&self) -> rustix::fd::BorrowedFd<'_> {
        self.pidfd.as_fd()
    }
}

/// Original handle retained after an incomplete or failed stop attempt.
/// No collection method: the same child's output can never be reconsidered.
/// A separate qualified scope watchdog must adopt the unresolved child.
#[must_use]
pub struct NtsUnresolvedMonitorChild {
    child: NtsOriginalMonitorChild,
}
impl NtsUnresolvedMonitorChild {
    pub fn original_pidfd(&self) -> rustix::fd::BorrowedFd<'_> {
        self.child.pidfd.as_fd()
    }
}

/// Only the first case exposes framed output, and even that is not yet
/// trusted UTC evidence. The caller must independently recheck the original
/// daemon/socket and full child scope after the collection. An unresolved
/// child blocks subsequent launch; no successful observation can be issued.
#[must_use]
pub enum NtsMonitorCollection {
    Framed {
        child: NtsReapedMonitorChild,
        batch: NtsOwnedBatch,
    },
    InvalidReaped(NtsReapedMonitorChild),
    Unresolved(NtsUnresolvedMonitorChild),
}

#[derive(Clone, Copy)]
enum Watch {
    Timer,
    Child,
    Pipe(usize),
}
fn ready_flags(flags: PollFlags, allowable: PollFlags) -> Checked<bool> {
    if !allowable.contains(flags) {
        return Err(BAD);
    }
    Ok(!flags.is_empty())
}

impl NtsOriginalMonitorChild {
    fn verify_pidfd(&self) -> Checked<()> {
        let stat = fstat(&self.pidfd).map_err(|_| BAD)?;
        if fcntl_getfd(&self.pidfd).map_err(|_| BAD)? != FdFlags::CLOEXEC
            || fstatfs(&self.pidfd).map_err(|_| BAD)?.f_type as u64 != PIDFS_MAGIC
            || stat.st_ino == 0
            || (stat.st_dev, stat.st_ino) != self.pidfd_identity
        {
            return Err(BAD);
        }
        Ok(())
    }

    fn verify_channels(&self) -> Checked<()> {
        self.verify_pidfd()?;
        if self.reaped.is_some() {
            return Err(BAD);
        }
        let mut ids = Vec::with_capacity(3);
        for (index, f) in self.readers.iter().enumerate() {
            let id = pipe_identity(f.as_ref().ok_or(BAD)?)?;
            if ids.contains(&id) || self.reader_identities[index] != id {
                return Err(BAD);
            }
            ids.push(id);
        }
        Ok(())
    }

    fn capture_batch(&mut self) -> Checked<NtsOwnedBatch> {
        self.verify_channels()?;
        let mut capture = NtsMonitorCapture::new(self.start_ns, self.deadline_ns)?;
        let timer = absolute_timer(self.deadline_ns)?;
        let mut last = before(self.deadline_ns, self.last_ns)?;
        // Before each wait, recompute the outer deadline. The kernel
        // timer is absolute BOOTTIME; poll's own timeout is never used.
        loop {
            timer_quiet(&timer)?;
            last = before(self.deadline_ns, last)?;
            if self.reaped.is_some() && self.readers.iter().all(Option::is_none) {
                let framed = capture.finish(last)?;
                timer_quiet(&timer)?;
                before(self.deadline_ns, last)?;
                return Ok(framed);
            }
            let mut watched = Vec::with_capacity(5);
            let mut fds = Vec::with_capacity(5);
            watched.push(Watch::Timer);
            fds.push(PollFd::new(&timer, PollFlags::IN));
            if self.reaped.is_none() {
                watched.push(Watch::Child);
                fds.push(PollFd::new(&self.pidfd, PollFlags::IN));
            }
            for (i, fd) in self.readers.iter().enumerate() {
                if let Some(fd) = fd {
                    watched.push(Watch::Pipe(i));
                    fds.push(PollFd::new(fd, PollFlags::IN));
                }
            }
            let count = match poll(&mut fds, None) {
                Ok(n) => n,
                Err(Errno::INTR) => continue,
                Err(_) => return Err(BAD),
            };
            let events: Vec<_> = watched
                .into_iter()
                .zip(fds.iter().map(PollFd::revents))
                .collect();
            drop(fds);
            if count == 0
                || count != events.iter().filter(|(_, x)| !x.is_empty()).count()
                || events
                    .iter()
                    .any(|(w, f)| matches!(w, Watch::Timer) && !f.is_empty())
            {
                return Err(BAD);
            }
            last = before(self.deadline_ns, last)?;
            for (watch, flags) in events {
                if flags.is_empty() {
                    continue;
                }
                last = before(self.deadline_ns, last)?;
                match watch {
                    Watch::Timer => return Err(BAD),
                    Watch::Child => {
                        // A legitimate initial child-exit notification is
                        // readable; HUP/ERR without an observed reap is not.
                        if !ready_flags(flags, PollFlags::IN)? {
                            return Err(BAD);
                        }
                        let outcome = reap(&self.pidfd)?.ok_or(BAD)?;
                        self.reaped = Some(outcome);
                        last = before(self.deadline_ns, last)?;
                        capture.reaped(last, outcome)?;
                    }
                    Watch::Pipe(i) => {
                        if !ready_flags(flags, PollFlags::IN | PollFlags::HUP)? {
                            return Err(BAD);
                        }
                        let mut buf = [0u8; 4096];
                        let result = read(self.readers[i].as_ref().ok_or(BAD)?, &mut buf[..]);
                        last = before(self.deadline_ns, last)?;
                        match result {
                            Ok(0) => {
                                capture.eof(last, CHANNELS[i])?;
                                self.readers[i] = None;
                            }
                            Ok(n) => capture.read(last, CHANNELS[i], buf.get(..n).ok_or(BAD)?)?,
                            Err(Errno::AGAIN | Errno::INTR) => {
                                // A short-lived readiness event is not EOF.
                            }
                            Err(_) => return Err(BAD),
                        }
                    }
                }
            }
        }
    }

    /// Never block in waitid. When the grace timer fires or the clock
    /// cannot be trusted, do not count it as a successful reap.
    fn wait_grace(&mut self, span: u64) -> Checked<bool> {
        let mut last = boottime()?;
        let end = last.checked_add(span).ok_or(BAD)?;
        let timer = absolute_timer(end)?;
        loop {
            if let Some(outcome) = reap(&self.pidfd)? {
                self.reaped = Some(outcome);
                return Ok(true);
            }
            last = match before(end, last) {
                Ok(n) => n,
                Err(_) => return Ok(false),
            };
            let mut p = [
                PollFd::new(&timer, PollFlags::IN),
                PollFd::new(&self.pidfd, PollFlags::IN),
            ];
            match poll(&mut p, None) {
                Ok(n) if n > 0 => {
                    if !p[0].revents().is_empty() {
                        return Ok(false);
                    }
                    if p[1].revents() != PollFlags::IN {
                        return Err(BAD);
                    }
                }
                Err(Errno::INTR) => continue,
                _ => return Err(BAD),
            }
            // The next waitid is always nonblocking. At a timer/child
            // race a real reap is valid *only as stop*, never as output.
        }
    }

    fn stop_after_failure(&mut self) {
        if self.reaped.is_some() || self.verify_pidfd().is_err() {
            return;
        }
        if let Ok(Some(outcome)) = reap(&self.pidfd) {
            self.reaped = Some(outcome);
            return;
        }
        // Dedicated original-child identity is mandatory; no numeric
        // fallback. A signal error alone is never a proof of stop.
        let _ = pidfd_send_signal(&self.pidfd, Signal::TERM);
        if self.wait_grace(TERM_GRACE_NS) == Ok(true) {
            return;
        }
        if self.verify_pidfd().is_err() {
            return;
        }
        let _ = pidfd_send_signal(&self.pidfd, Signal::KILL);
        let _ = self.wait_grace(KILL_GRACE_NS);
        // No blocking wait, no fabricated result, no scope cleanup.
    }

    /// Consume exactly one attempt. On a failure all accumulated output is
    /// dropped, even if a later SIGTERM handler exits successfully. The
    /// unresolved variant retains ownership for the separate watchdog.
    pub fn collect(mut self) -> NtsMonitorCollection {
        let captured = self.capture_batch();
        if captured.is_err() {
            self.stop_after_failure();
        }
        match self.reaped {
            Some(outcome) => {
                let child = NtsReapedMonitorChild {
                    pidfd: self.pidfd,
                    outcome,
                    _single_thread: PhantomData,
                };
                match captured {
                    Ok(batch) => NtsMonitorCollection::Framed { child, batch },
                    Err(_) => NtsMonitorCollection::InvalidReaped(child),
                }
            }
            None => NtsMonitorCollection::Unresolved(NtsUnresolvedMonitorChild { child: self }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_monitor_waitid_and_poll_evidence_is_exact() {
        assert_eq!(
            wait_outcome(libc::SIGCHLD, 0, libc::CLD_EXITED, 0),
            Ok(NtsMonitorOutcome::Exited(0))
        );
        assert_eq!(
            wait_outcome(libc::SIGCHLD, 0, libc::CLD_EXITED, 127),
            Ok(NtsMonitorOutcome::Exited(127))
        );
        assert_eq!(
            wait_outcome(libc::SIGCHLD, 0, libc::CLD_KILLED, 9),
            Ok(NtsMonitorOutcome::Signalled(9))
        );
        for (signo, errno, code, status) in [
            (0, 0, libc::CLD_EXITED, 0),
            (libc::SIGCHLD, 1, libc::CLD_EXITED, 0),
            (libc::SIGCHLD, 0, libc::CLD_EXITED, -1),
            (libc::SIGCHLD, 0, libc::CLD_EXITED, 256),
            (libc::SIGCHLD, 0, libc::CLD_KILLED, 0),
            (libc::SIGCHLD, 0, libc::CLD_DUMPED, 65),
            (libc::SIGCHLD, 0, libc::CLD_STOPPED, 19),
            (libc::SIGCHLD, 0, libc::CLD_CONTINUED, 18),
        ] {
            assert!(wait_outcome(signo, errno, code, status).is_err());
        }
        assert_eq!(
            ready_flags(
                PollFlags::IN | PollFlags::HUP,
                PollFlags::IN | PollFlags::HUP
            ),
            Ok(true)
        );
        assert_eq!(ready_flags(PollFlags::empty(), PollFlags::IN), Ok(false));
        for bad in [
            PollFlags::HUP,
            PollFlags::ERR,
            PollFlags::NVAL,
            PollFlags::OUT,
        ] {
            assert!(ready_flags(bad, PollFlags::IN).is_err());
        }
        assert_eq!(
            ns(Timespec {
                tv_sec: 1,
                tv_nsec: 2
            }),
            Ok(NANO + 2)
        );
        assert!(ns(ZERO).is_err());
        assert!(
            ns(Timespec {
                tv_sec: -1,
                tv_nsec: 0
            })
            .is_err()
        );
        assert!(
            ns(Timespec {
                tv_sec: 1,
                tv_nsec: NANO as i64
            })
            .is_err()
        );
        let t = timespec(u64::MAX).unwrap();
        assert_eq!(ns(t), Ok(u64::MAX));
    }
}
