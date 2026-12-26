//! Read-only observations of the default rootless containerd state directory.
//! The paths are derived from the local uid, not from environment or a task.
//! No alternate daemon is selected and no files, services or namespaces are
//! created by this module.

use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use crate::containerd_host_identity::{RootlessProcessObservation, observe_rootless_process};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootlessStateError {
    InvalidUid,
    UnsafeState,
    InvalidChildPid,
    Unavailable,
    Changed,
    Identity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    owner: u32,
    mode: u32,
    ctime: i64,
    ctime_nsec: i64,
}

impl FileIdentity {
    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            owner: meta.uid(),
            mode: meta.mode(),
            // Directory timestamps change for unrelated entries in the same
            // directory. Stable directory identity is device/inode/owner/mode.
            ctime: if meta.is_dir() { 0 } else { meta.ctime() },
            ctime_nsec: if meta.is_dir() { 0 } else { meta.ctime_nsec() },
        }
    }
}

/// Metadata observation only: a subsequent IPC transport must use the pinned
/// socket and authenticate its peer; path equality is not a peer credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootlessStateObservation {
    child: RootlessProcessObservation,
    runtime_directory: FileIdentity,
    state_directory: FileIdentity,
    child_pid_file: FileIdentity,
    socket: FileIdentity,
    socket_path: PathBuf,
    api_socket: FileIdentity,
    api_socket_path: PathBuf,
}

impl RootlessStateObservation {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:rootless-state:v1:");
        digest.update(self.child.fingerprint());
        for file in [
            self.runtime_directory,
            self.state_directory,
            self.child_pid_file,
            self.socket,
            self.api_socket,
        ] {
            digest.update(file.device.to_be_bytes());
            digest.update(file.inode.to_be_bytes());
            digest.update(file.owner.to_be_bytes());
            digest.update(file.mode.to_be_bytes());
            digest.update(file.ctime.to_be_bytes());
            digest.update(file.ctime_nsec.to_be_bytes());
        }
        // The path is derived from the child PID; include it separately to
        // bind the selected endpoint even if two paths resolve to one inode.
        use std::os::unix::ffi::OsStrExt;
        digest.update(self.socket_path.as_os_str().as_bytes());
        digest.update(self.api_socket_path.as_os_str().as_bytes());
        digest.finalize().into()
    }

    pub fn child(&self) -> &RootlessProcessObservation {
        &self.child
    }

    pub(crate) fn api_socket_path(&self) -> &Path {
        &self.api_socket_path
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Reject a changed child/process/socket/directory observation. This is
    /// not proof that nothing changed in between the observations.
    pub fn recheck(&self, host_uid: u32) -> Result<(), RootlessStateError> {
        if observe_default_rootless_state(host_uid)? != *self {
            return Err(RootlessStateError::Changed);
        }
        Ok(())
    }
}

/// Inspect only the default /run/user/<uid>/containerd-rootless layout.
/// Refuse root, alternate environment-selected paths, unsafe directory/file
/// ownership or write permissions, and a non-rootless child. This is a
/// preflight observation, not launch authorization.
pub fn observe_default_rootless_state(
    host_uid: u32,
) -> Result<RootlessStateObservation, RootlessStateError> {
    if host_uid == 0 || crate::supervisor_lock::current_uid().ok() != Some(host_uid) {
        return Err(RootlessStateError::InvalidUid);
    }
    let runtime = PathBuf::from(format!("/run/user/{host_uid}"));
    let state = runtime.join("containerd-rootless");
    let first = observe_state(&runtime, &state, host_uid)?;
    let second = observe_state(&runtime, &state, host_uid)?;
    if first != second {
        return Err(RootlessStateError::Changed);
    }
    Ok(first)
}

fn observe_state(
    runtime: &Path,
    state: &Path,
    host_uid: u32,
) -> Result<RootlessStateObservation, RootlessStateError> {
    let runtime_directory = private_directory(runtime, host_uid)?;
    // RootlessKit's own state directory can be 0755 (and its API socket
    // group-writable) on the supported installation. The 0700 runtime ancestor
    // is the access barrier; still reject state directories writable by a
    // different uid/gid. Never chmod the existing service's files.
    let state_directory = protected_state_directory(state, host_uid)?;
    let child_path = state.join("child_pid");
    let (pid, child_pid_file) = read_child_pid(&child_path, host_uid)?;
    let child =
        observe_rootless_process(pid, host_uid).map_err(|_| RootlessStateError::Identity)?;
    // RootlessKit's child mount namespace contains the daemon's socket.
    // The /proc/<pid>/root magic link is intentional; final symlinks are not.
    let socket_path = PathBuf::from(format!("/proc/{pid}/root/run/containerd/containerd.sock"));
    let metadata =
        fs::symlink_metadata(&socket_path).map_err(|_| RootlessStateError::Unavailable)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != host_uid
        || metadata.mode() & 0o007 != 0
    {
        return Err(RootlessStateError::UnsafeState);
    }
    // The qualified rootless setup bind-mounts this host-side directory
    // onto /run/containerd inside its mount namespace. Reject a different endpoint.
    let host_socket = fs::symlink_metadata(runtime.join("containerd/containerd.sock"))
        .map_err(|_| RootlessStateError::Unavailable)?;
    if !host_socket.file_type().is_socket()
        || FileIdentity::from_metadata(&host_socket) != FileIdentity::from_metadata(&metadata)
    {
        return Err(RootlessStateError::Identity);
    }
    let api_socket_path = state.join("api.sock");
    let api_socket =
        fs::symlink_metadata(&api_socket_path).map_err(|_| RootlessStateError::Unavailable)?;
    if !api_socket.file_type().is_socket()
        || api_socket.uid() != host_uid
        || !api_socket_mode_is_safe(api_socket.mode())
    {
        return Err(RootlessStateError::UnsafeState);
    }
    Ok(RootlessStateObservation {
        child,
        runtime_directory,
        state_directory,
        child_pid_file,
        socket: FileIdentity::from_metadata(&metadata),
        socket_path,
        api_socket: FileIdentity::from_metadata(&api_socket),
        api_socket_path,
    })
}

fn private_directory(path: &Path, uid: u32) -> Result<FileIdentity, RootlessStateError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RootlessStateError::Unavailable)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(RootlessStateError::UnsafeState);
    }
    Ok(FileIdentity::from_metadata(&metadata))
}

fn protected_state_directory(path: &Path, uid: u32) -> Result<FileIdentity, RootlessStateError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RootlessStateError::Unavailable)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7022 != 0 {
        return Err(RootlessStateError::UnsafeState);
    }
    Ok(FileIdentity::from_metadata(&metadata))
}

// Only called after the private 0700 user-runtime ancestor and its
// owner-controlled state directory have been checked. Other uid/gid access
// cannot traverse that ancestor. The peer still has to be authenticated.
fn api_socket_mode_is_safe(mode: u32) -> bool {
    mode & 0o7002 == 0
}

fn read_child_pid(path: &Path, uid: u32) -> Result<(u32, FileIdentity), RootlessStateError> {
    let before = fs::symlink_metadata(path).map_err(|_| RootlessStateError::Unavailable)?;
    validate_pid_file(&before, uid)?;
    let mut file = File::open(path).map_err(|_| RootlessStateError::Unavailable)?;
    let opened = file
        .metadata()
        .map_err(|_| RootlessStateError::Unavailable)?;
    validate_pid_file(&opened, uid)?;
    let identity = FileIdentity::from_metadata(&before);
    if FileIdentity::from_metadata(&opened) != identity {
        return Err(RootlessStateError::Changed);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(65)
        .read_to_end(&mut bytes)
        .map_err(|_| RootlessStateError::Unavailable)?;
    let after = fs::symlink_metadata(path).map_err(|_| RootlessStateError::Unavailable)?;
    let opened_after = file
        .metadata()
        .map_err(|_| RootlessStateError::Unavailable)?;
    if FileIdentity::from_metadata(&after) != identity
        || FileIdentity::from_metadata(&opened_after) != identity
        || before.len() != bytes.len() as u64
        || modified_identity(&before) != modified_identity(&opened_after)
        || modified_identity(&before) != modified_identity(&after)
    {
        return Err(RootlessStateError::Changed);
    }
    Ok((parse_child_pid(&bytes)?, identity))
}

fn validate_pid_file(metadata: &Metadata, uid: u32) -> Result<(), RootlessStateError> {
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o7022 != 0
        || metadata.len() > 64
    {
        return Err(RootlessStateError::UnsafeState);
    }
    Ok(())
}

fn modified_identity(metadata: &Metadata) -> (i64, i64, i64, i64) {
    (
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn parse_child_pid(bytes: &[u8]) -> Result<u32, RootlessStateError> {
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(RootlessStateError::InvalidChildPid);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RootlessStateError::InvalidChildPid)?;
    let digits = text.trim_ascii();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RootlessStateError::InvalidChildPid);
    }
    digits
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
        .ok_or(RootlessStateError::InvalidChildPid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_rootless_modes_are_allowed_only_below_private_runtime_ancestor() {
        use std::os::unix::fs::PermissionsExt;
        let uid = crate::supervisor_lock::current_uid().unwrap();
        let runtime =
            std::env::temp_dir().join(format!("mipsorcu-runtime-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        let state = runtime.join("containerd-rootless");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&runtime, uid).is_ok());
        assert!(protected_state_directory(&state, uid).is_ok());
        assert!(api_socket_mode_is_safe(0o775));
        assert!(!api_socket_mode_is_safe(0o777));
        fs::set_permissions(&state, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(protected_state_directory(&state, uid).is_err());
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&runtime, uid).is_err());
        fs::remove_dir_all(runtime).unwrap();
    }

    #[test]
    fn child_pid_must_be_one_positive_numeric_pid() {
        assert_eq!(parse_child_pid(b"1234\n"), Ok(1234));
        for value in [
            b"".as_slice(),
            b"0",
            b"-1",
            b"1 2",
            b"../../1",
            b"2147483648",
            b"4294967296",
            b"1\0",
        ] {
            assert!(parse_child_pid(value).is_err());
        }
    }

    #[test]
    fn pid_file_must_be_private_owner_controlled_regular_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let uid = crate::supervisor_lock::current_uid().unwrap();
        let root = std::env::temp_dir().join(format!("mipsorcu-pid-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("child_pid");
        fs::write(&path, b"123\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_child_pid(&path, uid).unwrap().0, 123);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            read_child_pid(&path, uid),
            Err(RootlessStateError::UnsafeState)
        );
        let link = root.join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(
            read_child_pid(&link, uid),
            Err(RootlessStateError::UnsafeState)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
