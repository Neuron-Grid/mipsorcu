//! Read-only Linux kernel observations for rootless containerd qualification.
//! A matching process observation is not a trusted transport or stop receipt.
//! The runtime must also pin the RootlessKit state, daemon socket and peer,
//! and prevent a check/use race before allowing any operation.

use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

const MAX_PROC_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootlessIdentityError {
    InvalidIdentity,
    InvalidProcData,
    Unavailable,
    Changed,
    NamespaceMismatch,
}

/// Device and inode pair avoids comparing symlink display text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootlessProcessObservation {
    pid: u32,
    start_ticks: u64,
    parent_pid: u32,
    boot_id: uuid::Uuid,
    host_uid: u32,
    user_namespace: NamespaceIdentity,
    mount_namespace: NamespaceIdentity,
    pid_namespace: NamespaceIdentity,
}

impl RootlessProcessObservation {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:rootless-process:v1:");
        digest.update(self.pid.to_be_bytes());
        digest.update(self.start_ticks.to_be_bytes());
        digest.update(self.parent_pid.to_be_bytes());
        digest.update(self.boot_id.as_bytes());
        digest.update(self.host_uid.to_be_bytes());
        for namespace in [
            self.user_namespace,
            self.mount_namespace,
            self.pid_namespace,
        ] {
            digest.update(namespace.device.to_be_bytes());
            digest.update(namespace.inode.to_be_bytes());
        }
        digest.finalize().into()
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn parent_pid(&self) -> u32 {
        self.parent_pid
    }

    pub fn start_ticks(&self) -> u64 {
        self.start_ticks
    }

    pub fn pid_namespace_inode(&self) -> u64 {
        self.pid_namespace.inode
    }

    /// The daemon and RootlessKit child must share the expected namespaces.
    /// This does not prove either process is the expected executable or that
    /// a subsequent IPC operation connects to the observed process.
    pub fn shares_rootless_scope(&self, other: &Self) -> bool {
        self.boot_id == other.boot_id
            && self.host_uid == other.host_uid
            && self.user_namespace == other.user_namespace
            && self.mount_namespace == other.mount_namespace
            && self.pid_namespace == other.pid_namespace
    }
}

/// Observe a specified PID through the local trusted procfs. Reject an actual
/// root UID, a user namespace mapping host root, host user/mount namespaces,
/// or a different PID namespace (host cgroup lookup requires host PIDs).
/// The caller must pin/recheck this observation together with socket identity
/// and process lifecycle; this function does not eliminate TOCTOU.
pub fn observe_rootless_process(
    pid: u32,
    host_uid: u32,
) -> Result<RootlessProcessObservation, RootlessIdentityError> {
    if pid == 0 || host_uid == 0 || crate::supervisor_lock::current_uid().ok() != Some(host_uid) {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    let proc_dir = std::path::PathBuf::from(format!("/proc/{pid}"));
    let first = observe_process(&proc_dir, pid, host_uid, true)?;
    let second = observe_process(&proc_dir, pid, host_uid, true)?;
    if first != second {
        return Err(RootlessIdentityError::Changed);
    }
    let self_dir = Path::new("/proc/self/ns");
    if first.user_namespace == namespace_identity(&self_dir.join("user"))?
        || first.mount_namespace == namespace_identity(&self_dir.join("mnt"))?
        || first.pid_namespace != namespace_identity(&self_dir.join("pid"))?
    {
        return Err(RootlessIdentityError::NamespaceMismatch);
    }
    Ok(first)
}

/// Observe the RootlessKit parent in the caller's user/PID namespaces.
/// Its mount namespace may be service-specific; pin rather than assume it.
pub(crate) fn observe_rootlesskit_parent(
    pid: u32,
    host_uid: u32,
) -> Result<RootlessProcessObservation, RootlessIdentityError> {
    if pid == 0 || host_uid == 0 || crate::supervisor_lock::current_uid().ok() != Some(host_uid) {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    let proc_dir = std::path::PathBuf::from(format!("/proc/{pid}"));
    let first = observe_process(&proc_dir, pid, host_uid, false)?;
    let second = observe_process(&proc_dir, pid, host_uid, false)?;
    if first != second {
        return Err(RootlessIdentityError::Changed);
    }
    let self_dir = Path::new("/proc/self/ns");
    if first.user_namespace != namespace_identity(&self_dir.join("user"))?
        || first.pid_namespace != namespace_identity(&self_dir.join("pid"))?
    {
        return Err(RootlessIdentityError::NamespaceMismatch);
    }
    Ok(first)
}

fn observe_process(
    dir: &Path,
    pid: u32,
    host_uid: u32,
    rootless: bool,
) -> Result<RootlessProcessObservation, RootlessIdentityError> {
    let (parent_pid, start_ticks) = proc_lifetime(&read_proc(&dir.join("stat"))?, pid)?;
    let boot_id = read_boot_id()?;
    validate_proc_uids(&read_proc(&dir.join("status"))?, host_uid)?;
    if rootless {
        validate_uid_map(&read_proc(&dir.join("uid_map"))?, host_uid)?;
    }
    let observation = RootlessProcessObservation {
        pid,
        start_ticks,
        parent_pid,
        boot_id,
        host_uid,
        user_namespace: namespace_identity(&dir.join("ns/user"))?,
        mount_namespace: namespace_identity(&dir.join("ns/mnt"))?,
        pid_namespace: namespace_identity(&dir.join("ns/pid"))?,
    };
    if proc_lifetime(&read_proc(&dir.join("stat"))?, pid)? != (parent_pid, start_ticks)
        || read_boot_id()? != boot_id
    {
        return Err(RootlessIdentityError::Changed);
    }
    Ok(observation)
}

/// Stable kernel lifetime tuple for a PID already bound to a native task
/// by an independent runtime observation. This is not a pidfd.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct ObservedProcessLifetime {
    pid: u32,
    parent_pid: u32,
    start_ticks: u64,
    boot_id: uuid::Uuid,
}

#[cfg(test)]
impl ObservedProcessLifetime {
    pub(crate) fn fixture_start_ticks(self) -> u64 {
        self.start_ticks
    }

    pub(crate) fn fixture_parent_pid(self) -> u32 {
        self.parent_pid
    }
}

pub(crate) fn observe_process_lifetime(
    pid: u32,
) -> Result<ObservedProcessLifetime, RootlessIdentityError> {
    if pid == 0 {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    let stat = std::path::PathBuf::from(format!("/proc/{pid}/stat"));
    let (parent_pid, start_ticks) = proc_lifetime(&read_proc(&stat)?, pid)?;
    Ok(ObservedProcessLifetime {
        pid,
        parent_pid,
        start_ticks,
        boot_id: read_boot_id()?,
    })
}

fn read_proc(path: &Path) -> Result<Vec<u8>, RootlessIdentityError> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| RootlessIdentityError::Unavailable)?
        .take((MAX_PROC_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| RootlessIdentityError::Unavailable)?;
    if bytes.is_empty() || bytes.len() > MAX_PROC_BYTES {
        return Err(RootlessIdentityError::InvalidProcData);
    }
    Ok(bytes)
}

fn namespace_identity(path: &Path) -> Result<NamespaceIdentity, RootlessIdentityError> {
    // procfs namespace entries are intentional kernel-provided magic links.
    let meta = fs::metadata(path).map_err(|_| RootlessIdentityError::Unavailable)?;
    if meta.ino() == 0 {
        return Err(RootlessIdentityError::InvalidProcData);
    }
    Ok(NamespaceIdentity {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

/// proc_pid_stat(5) field 22. Command names can contain whitespace, ')' and
/// invalid UTF-8; only parse the numeric PID and fields after the final ')'.
fn proc_lifetime(bytes: &[u8], pid: u32) -> Result<(u32, u64), RootlessIdentityError> {
    let invalid = RootlessIdentityError::InvalidProcData;
    let open = bytes.iter().position(|&b| b == b'(').ok_or(invalid)?;
    let close = bytes.iter().rposition(|&b| b == b')').ok_or(invalid)?;
    if open >= close || bytes.get(close + 1) != Some(&b' ') {
        return Err(invalid);
    }
    let found = std::str::from_utf8(&bytes[..open])
        .map_err(|_| invalid)?
        .trim_end()
        .parse::<u32>()
        .map_err(|_| invalid)?;
    if found != pid {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    let tail = std::str::from_utf8(&bytes[close + 2..]).map_err(|_| invalid)?;
    let mut fields = tail.split_ascii_whitespace();
    let state = fields.next().ok_or(invalid)?;
    if !matches!(state, "R" | "S" | "D" | "T" | "t" | "I") {
        return Err(invalid);
    }
    let parent_pid = fields
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .ok_or(invalid)?;
    let start_ticks = fields
        .nth(17)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|ticks| *ticks != 0)
        .ok_or(invalid)?;
    Ok((parent_pid, start_ticks))
}

fn read_boot_id() -> Result<uuid::Uuid, RootlessIdentityError> {
    let bytes = read_proc(Path::new("/proc/sys/kernel/random/boot_id"))?;
    parse_boot_id(&bytes)
}

fn parse_boot_id(bytes: &[u8]) -> Result<uuid::Uuid, RootlessIdentityError> {
    let invalid = RootlessIdentityError::InvalidProcData;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid)?
        .trim_ascii();
    let id = uuid::Uuid::parse_str(text).map_err(|_| invalid)?;
    if id.is_nil() || text != id.hyphenated().to_string() {
        return Err(invalid);
    }
    Ok(id)
}

fn validate_proc_uids(bytes: &[u8], host_uid: u32) -> Result<(), RootlessIdentityError> {
    let invalid = RootlessIdentityError::InvalidProcData;
    let text = std::str::from_utf8(bytes).map_err(|_| invalid)?;
    let mut uid_lines = text.lines().filter_map(|line| line.strip_prefix("Uid:"));
    let line = uid_lines.next().ok_or(invalid)?;
    if uid_lines.next().is_some() {
        return Err(invalid);
    }
    let ids = line
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid)?;
    if host_uid == 0 || ids != [host_uid; 4] {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    Ok(())
}

fn validate_uid_map(bytes: &[u8], host_uid: u32) -> Result<(), RootlessIdentityError> {
    let invalid = RootlessIdentityError::InvalidProcData;
    let text = std::str::from_utf8(bytes).map_err(|_| invalid)?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let values = line
            .split_ascii_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid)?;
        let [inside, outside, count]: [u32; 3] = values.try_into().map_err(|_| invalid)?;
        if count == 0
            || outside == 0
            || u64::from(inside) + u64::from(count) > u64::from(u32::MAX) + 1
            || u64::from(outside) + u64::from(count) > u64::from(u32::MAX) + 1
        {
            return Err(invalid);
        }
        entries.push((u64::from(inside), u64::from(outside), u64::from(count)));
    }
    if host_uid == 0 || entries.is_empty() || !entries.contains(&(0, u64::from(host_uid), 1)) {
        return Err(RootlessIdentityError::InvalidIdentity);
    }
    for (index, &(inside, outside, count)) in entries.iter().enumerate() {
        if entries[..index]
            .iter()
            .any(|&(other_inside, other_outside, other_count)| {
                (inside < other_inside + other_count && other_inside < inside + count)
                    || (outside < other_outside + other_count && other_outside < outside + count)
            })
        {
            return Err(invalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_handles_parentheses_and_whitespace() {
        let mut bytes = b"42 (name ) with space\xff) S".to_vec();
        // Fields 4 through 21, then field 22.
        for _ in 4..=21 {
            bytes.extend_from_slice(b" 1");
        }
        bytes.extend_from_slice(b" 98765 0 0");
        assert_eq!(proc_lifetime(&bytes, 42), Ok((1, 98765)));
        assert!(proc_lifetime(&bytes, 43).is_err());
        assert!(proc_lifetime(b"42 (foo) S 1", 42).is_err());
        assert!(proc_lifetime(b"42 (foo) Z 1", 42).is_err());
    }

    #[test]
    fn boot_id_must_be_canonical_nonzero_uuid() {
        assert!(parse_boot_id(b"f36c876a-0778-4ca1-9d19-2bc8257f2d44\n").is_ok());
        assert!(parse_boot_id(b"00000000-0000-0000-0000-000000000000").is_err());
        assert!(parse_boot_id(b"not-boot-id").is_err());
    }

    #[test]
    fn uid_map_must_map_only_nonroot_host_ids() {
        assert_eq!(
            validate_uid_map(b"0 1000 1\n1 100000 65536\n", 1000),
            Ok(())
        );
        for map in [
            b"0 0 1000\n".as_slice(),
            b"0 1001 1\n",
            b"0 1000 2\n",
            b"0 1000 1\n0 100000 1\n",
            b"0 1000 1\n1 1000 1\n",
            b"0 1000 1\n1 4294967295 2\n",
            b"0 1000 1\n1 100000 0\n",
        ] {
            assert!(validate_uid_map(map, 1000).is_err());
        }
    }

    #[test]
    fn proc_uid_requires_all_four_host_ids() {
        assert_eq!(
            validate_proc_uids(b"Name:\tx\nUid:\t1000\t1000\t1000\t1000\n", 1000),
            Ok(())
        );
        assert!(validate_proc_uids(b"Uid: 1000 0 1000 1000\n", 1000).is_err());
        assert!(
            validate_proc_uids(b"Uid: 1000 1000 1000 1000\nUid: 1000 1000 1000 1000", 1000)
                .is_err()
        );
    }
}
