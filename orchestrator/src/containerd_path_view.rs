//! Read-only comparison of operator path metadata in the host and
//! independently pinned RootlessKit child/daemon filesystem views. A child
//! mount namespace can otherwise hide a subtree alias from host statx and
//! mountinfo. This check does not enter any namespace or read path contents.
//! The result is not authorization and does not eliminate check/use races.

use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, fstatfs, makedev, open, openat2, statx,
};

use crate::native_runtime_pins::{
    BoundaryMount, absolute_clean, has_nested_mount, mount_alias_possible,
};

const MAX_MOUNTINFO_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PATHS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PathViewError {
    InvalidPath,
    Unavailable,
    IdentityMismatch,
    MountMismatch,
    Changed,
}

/// Metadata only. No file contents or credential attributes are opened for
/// reading. Directory timestamps can change with unrelated entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    identity: Identity,
    mount: BoundaryMount,
}

impl Entry {
    fn from_file(file: &File) -> Result<Self, PathViewError> {
        let metadata = file.metadata().map_err(|_| PathViewError::Unavailable)?;
        if !metadata.is_dir() && !metadata.is_file() {
            return Err(PathViewError::InvalidPath);
        }
        let observed = statx(
            file,
            "",
            AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
            StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
        )
        .map_err(|_| PathViewError::Unavailable)?;
        let mask = StatxFlags::from_bits_retain(observed.stx_mask);
        let device = makedev(observed.stx_dev_major, observed.stx_dev_minor);
        if !mask.contains(StatxFlags::INO | StatxFlags::MNT_ID)
            || observed.stx_mnt_id == 0
            || device != metadata.dev()
            || observed.stx_ino != metadata.ino()
        {
            return Err(PathViewError::IdentityMismatch);
        }
        let filesystem = u64::try_from(
            fstatfs(file)
                .map_err(|_| PathViewError::Unavailable)?
                .f_type,
        )
        .map_err(|_| PathViewError::Unavailable)?;
        Ok(Self {
            identity: Identity {
                device,
                inode: metadata.ino(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: metadata.mode(),
            },
            mount: BoundaryMount {
                device,
                mount_id: observed.stx_mnt_id,
                filesystem,
            },
        })
    }
}

fn compare_views(host: Entry, child: Entry, daemon: Entry) -> Result<(), PathViewError> {
    // Mount IDs are namespace-specific. Require exact underlying inode
    // identities across all three views, and the same mount in child/daemon
    // (their mount namespaces are already independently pinned equal).
    if host.identity != child.identity || child.identity != daemon.identity {
        return Err(PathViewError::IdentityMismatch);
    }
    if child.mount != daemon.mount || host.mount.filesystem != child.mount.filesystem {
        return Err(PathViewError::MountMismatch);
    }
    Ok(())
}

fn open_host(path: &Path) -> Result<File, PathViewError> {
    openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
    .map_err(|_| PathViewError::Unavailable)
}

fn open_proc_root(pid: u32) -> Result<File, PathViewError> {
    if pid == 0 {
        return Err(PathViewError::InvalidPath);
    }
    // This one intentional procfs magic link selects the pinned process's
    // filesystem root. All subsequent resolution is relative to that fd.
    open(
        format!("/proc/{pid}/root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| PathViewError::Unavailable)
}

fn open_inside(root: &File, path: &Path) -> Result<File, PathViewError> {
    if !absolute_clean(path) {
        return Err(PathViewError::InvalidPath);
    }
    openat2(
        root,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        // RootlessKit copy-up ancestors may use symlinks. Absolute symlink
        // targets must be resolved INSIDE the observed root, not the host.
        // Never follow a procfs magic link inside a selected path.
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
    )
    .map(File::from)
    .map_err(|_| PathViewError::Unavailable)
}

fn read_mountinfo(path: &Path) -> Result<Vec<u8>, PathViewError> {
    let mut data = Vec::new();
    File::open(path)
        .map_err(|_| PathViewError::Unavailable)?
        .take(MAX_MOUNTINFO_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| PathViewError::Unavailable)?;
    if data.len() as u64 > MAX_MOUNTINFO_BYTES
        || !data.ends_with(
            b"
",
        )
    {
        return Err(PathViewError::MountMismatch);
    }
    Ok(data)
}

fn require_single_mount_view(
    path: &Path,
    entry: Entry,
    mountinfo: &[u8],
) -> Result<(), PathViewError> {
    // Require the fd's mount to exist with a lexical ancestor mountpoint
    // and reject a nested mount below this directory. A copy-up or unusual
    // mount path that cannot be shown with these observations is refused.
    if has_nested_mount(mountinfo, path, entry.mount.mount_id) != Some(false) {
        return Err(PathViewError::MountMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Observation {
    path: PathBuf,
    host: Entry,
    child: Entry,
    daemon: Entry,
}

fn reject_alias_pairs(records: &[Observation]) -> Result<(), PathViewError> {
    for (i, a) in records.iter().enumerate() {
        for b in &records[..i] {
            if mount_alias_possible(a.host.mount, b.host.mount)
                || mount_alias_possible(a.child.mount, b.child.mount)
                || mount_alias_possible(a.daemon.mount, b.daemon.mount)
            {
                return Err(PathViewError::MountMismatch);
            }
        }
    }
    Ok(())
}

fn observe(
    child_pid: u32,
    daemon_pid: u32,
    paths: &BTreeSet<PathBuf>,
) -> Result<Vec<Observation>, PathViewError> {
    let child_root = open_proc_root(child_pid)?;
    let daemon_root = open_proc_root(daemon_pid)?;
    let host_mountinfo = read_mountinfo(Path::new("/proc/self/mountinfo"))?;
    let child_mountinfo = read_mountinfo(Path::new(&format!("/proc/{child_pid}/mountinfo")))?;
    let daemon_mountinfo = read_mountinfo(Path::new(&format!("/proc/{daemon_pid}/mountinfo")))?;
    let mut records = Vec::with_capacity(paths.len());
    for path in paths {
        let host = Entry::from_file(&open_host(path)?)?;
        let child = Entry::from_file(&open_inside(&child_root, path)?)?;
        let daemon = Entry::from_file(&open_inside(&daemon_root, path)?)?;
        compare_views(host, child, daemon)?;
        require_single_mount_view(path, host, &host_mountinfo)?;
        require_single_mount_view(path, child, &child_mountinfo)?;
        require_single_mount_view(path, daemon, &daemon_mountinfo)?;
        records.push(Observation {
            path: path.clone(),
            host,
            child,
            daemon,
        });
    }
    reject_alias_pairs(&records)?;
    Ok(records)
}

pub(crate) fn verify_path_views(
    child_pid: u32,
    daemon_pid: u32,
    paths: &[PathBuf],
) -> Result<(), PathViewError> {
    if paths.is_empty() || paths.len() > MAX_PATHS || paths.iter().any(|path| !absolute_clean(path))
    {
        return Err(PathViewError::InvalidPath);
    }
    let paths = paths.iter().cloned().collect::<BTreeSet<_>>();
    let before = observe(child_pid, daemon_pid, &paths)?;
    if observe(child_pid, daemon_pid, &paths)? != before {
        return Err(PathViewError::Changed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(inode: u64, mount: u64) -> Entry {
        Entry {
            identity: Identity {
                device: 1,
                inode,
                uid: 1000,
                gid: 1000,
                mode: 0o40700,
            },
            mount: BoundaryMount {
                device: 1,
                mount_id: mount,
                filesystem: 0xEF53,
            },
        }
    }

    #[test]
    fn path_view_records_reject_hidden_inode_and_mount_substitution() {
        let host = entry(10, 1);
        let child = entry(10, 2);
        assert_eq!(compare_views(host, child, child), Ok(()));
        assert_eq!(
            compare_views(host, entry(11, 2), child),
            Err(PathViewError::IdentityMismatch)
        );
        assert_eq!(
            compare_views(host, child, entry(10, 3)),
            Err(PathViewError::MountMismatch)
        );
        let mut different_filesystem = child;
        different_filesystem.mount.filesystem = 0x01021994;
        assert_eq!(
            compare_views(host, different_filesystem, different_filesystem),
            Err(PathViewError::MountMismatch)
        );
    }

    #[test]
    fn same_device_child_mount_alias_is_rejected() {
        let a = Observation {
            path: "/private/a".into(),
            host: entry(10, 1),
            child: entry(10, 2),
            daemon: entry(10, 2),
        };
        let b = Observation {
            path: "/private/b".into(),
            host: entry(11, 1),
            child: entry(11, 3),
            daemon: entry(11, 3),
        };
        assert_eq!(
            reject_alias_pairs(&[a.clone(), b]),
            Err(PathViewError::MountMismatch)
        );
        let b = Observation {
            path: "/private/b".into(),
            host: entry(11, 1),
            child: entry(11, 2),
            daemon: entry(11, 2),
        };
        assert_eq!(reject_alias_pairs(&[a, b]), Ok(()));
    }

    #[test]
    fn invalid_path_is_rejected_before_proc_access() {
        for invalid in [
            vec![],
            vec![PathBuf::from("/")],
            vec![PathBuf::from("relative")],
        ] {
            assert_eq!(
                verify_path_views(0, 0, &invalid),
                Err(PathViewError::InvalidPath)
            );
        }
    }

    #[test]
    #[ignore = "requires Linux openat2; temporary files only"]
    fn absolute_symlink_is_resolved_inside_the_selected_root() {
        use std::os::unix::fs::symlink;
        let path = std::env::temp_dir().join(format!("mipsorcu-in-root-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        std::fs::create_dir(path.join("actual")).unwrap();
        std::fs::write(path.join("actual/fixture"), b"synthetic").unwrap();
        symlink("/actual", path.join("alias")).unwrap();
        let result = (|| {
            let root = open(
                &path,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|_| PathViewError::Unavailable)?;
            let inside = Entry::from_file(&open_inside(&root, Path::new("/alias/fixture"))?)?;
            let expected = Entry::from_file(&open_host(&path.join("actual/fixture"))?)?;
            Ok::<_, PathViewError>(inside.identity == expected.identity)
        })();
        std::fs::remove_dir_all(&path).unwrap();
        assert_eq!(result, Ok(true));
    }

    #[test]
    #[ignore = "requires Linux openat2 and proc-root access; no containers or mount changes"]
    fn actual_own_mount_view_is_read_only() {
        let path =
            std::env::temp_dir().join(format!("mipsorcu-path-view-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        let pid = std::process::id();
        let outcome = verify_path_views(pid, pid, std::slice::from_ref(&path));
        std::fs::remove_dir(path).unwrap();
        assert_eq!(outcome, Ok(()));
    }
}
