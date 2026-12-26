//! Pre-connect pin for the exact expected native worker-wrapper process.
//!
//! SO_PEERCRED gives a numeric PID, not a pidfd. Opening a pidfd only after
//! receiving those credentials would allow a PID-reuse race. Capture the
//! single fixed direct child of the independently pinned tini task while
//! the guest gate is closed; hold its live pidfd across connection acceptance.
//! This does not by itself authorize a launch or data disclosure.

use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{Pid, PidfdFlags, pidfd_open},
};
use sha3::{Digest, Sha3_256};

use crate::{
    containerd_cgroup::{NativeResourceLimits, observe_native_limits},
    containerd_host_identity::{ObservedProcessLifetime, observe_process_lifetime},
    containerd_reconcile::NativeContainerId,
    containerd_worker_socket::NativePeerCredentials,
    supervisor_lock::SupervisorBinding,
};

const MAX_PROC_BYTES: u64 = 64 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePeerError {
    InvalidContext,
    IdentityMismatch,
    Unavailable,
}

/// Values must come from an independently held native task, not the peer or
/// candidate. The caller must also retain the original init/cgroup handles,
/// pinned daemon, durable lease and verified OCI start-gate state.
#[derive(Clone)]
pub struct NativePeerContext {
    pub init_pid: u32,
    pub pid_namespace: (u64, u64),
    pub host_uid: u32,
    pub host_gid: u32,
    pub binding: SupervisorBinding,
    pub limits: NativeResourceLimits,
    pub wrapper_executable_sha3: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExecutableIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl ExecutableIdentity {
    fn from_meta(meta: &Metadata) -> Result<Self, NativePeerError> {
        if !meta.is_file() || meta.ino() == 0 || !(1..=MAX_EXECUTABLE_BYTES).contains(&meta.len()) {
            return Err(NativePeerError::IdentityMismatch);
        }
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

/// Held handle to the exact wrapper, established before its connection is
/// allowed. No constructors accept a socket peer PID discovered after connect.
pub struct NativePreconnectPeerPin {
    pin_id: uuid::Uuid,
    context: NativePeerContext,
    pid: u32,
    pidfd: rustix::fd::OwnedFd,
    lifetime: ObservedProcessLifetime,
    executable: ExecutableIdentity,
}

impl NativePreconnectPeerPin {
    /// Discover the single direct child of the expected init while the
    /// verified guest gate is still closed. The pinned image must have a
    /// known wrapper executable and must not open the management connection
    /// before the trusted supervisor releases its gate.
    pub fn capture_before_gate(context: NativePeerContext) -> Result<Self, NativePeerError> {
        if context.init_pid == 0
            || context.pid_namespace.1 == 0
            || context.host_uid == 0
            || context.host_gid == 0
            || context.wrapper_executable_sha3 == [0; 32]
        {
            return Err(NativePeerError::InvalidContext);
        }
        let pid = read_single_child(context.init_pid)?;
        let lifetime = observe_process_lifetime(pid).map_err(|_| NativePeerError::Unavailable)?;
        let process =
            Pid::from_raw(i32::try_from(pid).map_err(|_| NativePeerError::InvalidContext)?)
                .ok_or(NativePeerError::InvalidContext)?;
        let pidfd =
            pidfd_open(process, PidfdFlags::empty()).map_err(|_| NativePeerError::Unavailable)?;
        require_live(&pidfd)?;
        check_live_membership(&context, pid)?;
        let executable = verify_executable(pid, context.wrapper_executable_sha3)?;
        let held = Self {
            pin_id: uuid::Uuid::new_v4(),
            context,
            pid,
            pidfd,
            lifetime,
            executable,
        };
        held.recheck()?;
        Ok(held)
    }

    /// Check the kernel socket credentials against the already-held process.
    /// Do not accept an arbitrary matching UID or same-cgroup PID.
    /// A positive observation is valid only while the pin remains live. The
    /// caller must independently recheck its native task/lease before sending.
    pub fn verify_peer(&self, credentials: NativePeerCredentials) -> Result<(), NativePeerError> {
        match_credentials(
            self.pid,
            self.context.host_uid,
            self.context.host_gid,
            credentials,
        )?;
        self.recheck()
    }

    pub(crate) fn pin_id(&self) -> uuid::Uuid {
        self.pin_id
    }

    pub(crate) fn verify_live_before_listen(&self) -> Result<(), NativePeerError> {
        self.recheck()
    }

    fn recheck(&self) -> Result<(), NativePeerError> {
        require_live(&self.pidfd)?;
        if observe_process_lifetime(self.pid).map_err(|_| NativePeerError::Unavailable)?
            != self.lifetime
        {
            return Err(NativePeerError::IdentityMismatch);
        }
        check_live_membership(&self.context, self.pid)?;
        let path = format!("/proc/{}/exe", self.pid);
        let meta = fs::metadata(path).map_err(|_| NativePeerError::Unavailable)?;
        if ExecutableIdentity::from_meta(&meta)? != self.executable
            || read_single_child(self.context.init_pid)? != self.pid
            || observe_process_lifetime(self.pid).map_err(|_| NativePeerError::Unavailable)?
                != self.lifetime
        {
            return Err(NativePeerError::IdentityMismatch);
        }
        require_live(&self.pidfd)
    }
}

fn match_credentials(
    pid: u32,
    uid: u32,
    gid: u32,
    actual: NativePeerCredentials,
) -> Result<(), NativePeerError> {
    if pid == actual.pid && uid == actual.uid && gid == actual.gid {
        Ok(())
    } else {
        Err(NativePeerError::IdentityMismatch)
    }
}

fn require_live(fd: &rustix::fd::OwnedFd) -> Result<(), NativePeerError> {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let n = poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| NativePeerError::Unavailable)?;
    if n == 0 && fds[0].revents().is_empty() {
        Ok(())
    } else {
        Err(NativePeerError::IdentityMismatch)
    }
}

fn read_single_child(init_pid: u32) -> Result<u32, NativePeerError> {
    let path = PathBuf::from(format!("/proc/{init_pid}/task/{init_pid}/children"));
    parse_single_child(&read_small(path)?)
}

fn parse_single_child(text: &str) -> Result<u32, NativePeerError> {
    let mut parts = text.split_ascii_whitespace();
    let pid = parts
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .ok_or(NativePeerError::IdentityMismatch)?;
    if parts.next().is_some() {
        return Err(NativePeerError::IdentityMismatch);
    }
    Ok(pid)
}

fn read_small(path: PathBuf) -> Result<String, NativePeerError> {
    let mut data = Vec::new();
    File::open(path)
        .map_err(|_| NativePeerError::Unavailable)?
        .take(MAX_PROC_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| NativePeerError::Unavailable)?;
    if data.len() as u64 > MAX_PROC_BYTES {
        return Err(NativePeerError::IdentityMismatch);
    }
    String::from_utf8(data).map_err(|_| NativePeerError::IdentityMismatch)
}

fn check_live_membership(context: &NativePeerContext, pid: u32) -> Result<(), NativePeerError> {
    if pid == context.init_pid {
        return Err(NativePeerError::IdentityMismatch);
    }
    let status = read_small(PathBuf::from(format!("/proc/{pid}/status")))?;
    check_status(
        &status,
        pid,
        context.init_pid,
        context.host_uid,
        context.host_gid,
    )?;
    let ns =
        fs::metadata(format!("/proc/{pid}/ns/pid")).map_err(|_| NativePeerError::Unavailable)?;
    if (ns.dev(), ns.ino()) != context.pid_namespace {
        return Err(NativePeerError::IdentityMismatch);
    }
    let container = NativeContainerId::from_cidfile_bytes(context.binding.container_id.as_bytes())
        .map_err(|_| NativePeerError::InvalidContext)?;
    let actual = observe_native_limits(
        context.host_uid,
        &container,
        pid,
        context.binding.intent,
        context.limits,
    )
    .map_err(|_| NativePeerError::IdentityMismatch)?;
    if actual != context.binding {
        return Err(NativePeerError::IdentityMismatch);
    }
    Ok(())
}

fn status_numbers(text: &str, prefix: &str) -> Result<Vec<u32>, NativePeerError> {
    let mut lines = text.lines().filter_map(|line| line.strip_prefix(prefix));
    let numbers = lines
        .next()
        .ok_or(NativePeerError::IdentityMismatch)?
        .split_ascii_whitespace()
        .map(|part| {
            part.parse::<u32>()
                .map_err(|_| NativePeerError::IdentityMismatch)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if lines.next().is_some() {
        return Err(NativePeerError::IdentityMismatch);
    }
    Ok(numbers)
}

fn check_status(
    text: &str,
    pid: u32,
    parent: u32,
    uid: u32,
    gid: u32,
) -> Result<(), NativePeerError> {
    let nspid = status_numbers(text, "NSpid:")?;
    if status_numbers(text, "PPid:")? != [parent]
        || status_numbers(text, "Uid:")? != [uid; 4]
        || status_numbers(text, "Gid:")? != [gid; 4]
        || nspid.len() != 2
        || nspid[0] != pid
        || nspid[1] <= 1
    {
        return Err(NativePeerError::IdentityMismatch);
    }
    Ok(())
}

fn verify_executable(pid: u32, expected: [u8; 32]) -> Result<ExecutableIdentity, NativePeerError> {
    let path = format!("/proc/{pid}/exe");
    let before = ExecutableIdentity::from_meta(
        &fs::metadata(&path).map_err(|_| NativePeerError::Unavailable)?,
    )?;
    let mut file = File::open(&path).map_err(|_| NativePeerError::Unavailable)?;
    if ExecutableIdentity::from_meta(&file.metadata().map_err(|_| NativePeerError::Unavailable)?)?
        != before
    {
        return Err(NativePeerError::IdentityMismatch);
    }
    let mut digest = Sha3_256::new();
    let mut remaining = before.size;
    let mut buf = [0_u8; 32 * 1024];
    while remaining > 0 {
        let size = remaining.min(buf.len() as u64) as usize;
        let read = file
            .read(&mut buf[..size])
            .map_err(|_| NativePeerError::Unavailable)?;
        if read == 0 {
            return Err(NativePeerError::IdentityMismatch);
        }
        digest.update(&buf[..read]);
        remaining -= read as u64;
    }
    if <[u8; 32]>::from(digest.finalize()) != expected
        || ExecutableIdentity::from_meta(
            &file.metadata().map_err(|_| NativePeerError::Unavailable)?,
        )? != before
        || ExecutableIdentity::from_meta(
            &fs::metadata(path).map_err(|_| NativePeerError::Unavailable)?,
        )? != before
    {
        return Err(NativePeerError::IdentityMismatch);
    }
    Ok(before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_peer_rejects_wrong_pid_even_same_uid_and_gid() {
        let actual = NativePeerCredentials {
            pid: 100,
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(match_credentials(100, 1000, 1000, actual), Ok(()));
        assert_eq!(
            match_credentials(101, 1000, 1000, actual),
            Err(NativePeerError::IdentityMismatch)
        );
        assert_eq!(
            match_credentials(100, 1001, 1000, actual),
            Err(NativePeerError::IdentityMismatch)
        );
        assert_eq!(
            match_credentials(100, 1000, 1001, actual),
            Err(NativePeerError::IdentityMismatch)
        );
    }

    #[test]
    fn native_peer_requires_one_child_and_exact_pid_namespace_and_ids() {
        assert_eq!(parse_single_child("100 "), Ok(100));
        for bad in ["", "0", "100 101", "no"] {
            assert!(parse_single_child(bad).is_err());
        }
        let status = "PPid:\t99\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nNSpid:\t100\t2\n";
        assert_eq!(check_status(status, 100, 99, 1000, 1000), Ok(()));
        for bad in [
            status.replace("100\t2", "100\t1"),
            status.replace("100\t2", "101\t2"),
            status.replace("99", "98"),
            status.replace("Uid:\t1000", "Uid:\t0"),
            format!("{status}PPid:99\n"),
        ] {
            assert!(check_status(&bad, 100, 99, 1000, 1000).is_err());
        }
    }
}
