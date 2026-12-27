//! Rootless OCI runtimes can implement the standard character devices and
//! masked proc files as bind mounts. A writable mount flag on such an inode
//! is not permission to write a host regular file. Prove the exact device
//! identity through the pinned guest and daemon filesystem roots before
//! excluding it from the ordinary writable-filesystem policy.
//!
//! Never open a device for I/O. A pathname, mount flag, or device number
//! alone is insufficient. Unknown paths and duplicate mounts fail closed.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

use rustix::{
    fs::{
        AtFlags, Dir, Mode, OFlags, ResolveFlags, StatxFlags, fstatfs, makedev, open, openat,
        openat2, statx,
    },
    io::Errno,
};

use crate::containerd_cgroup::NativeCgroupError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Special {
    Device {
        source: &'static str,
        major: u32,
        minor: u32,
    },
    NullMask,
}

// Independent fixed OCI paths shared by the qualified worker recipes.
const MASKED_PATHS: [&str; 11] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];
const READONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

fn special(target: &str) -> Option<Special> {
    // runc specconv AllowedDevices (the six named character devices).
    let (source, major, minor) = match target {
        "/dev/null" => ("/dev/null", 1, 3),
        "/dev/random" => ("/dev/random", 1, 8),
        "/dev/full" => ("/dev/full", 1, 7),
        "/dev/tty" => ("/dev/tty", 5, 0),
        "/dev/zero" => ("/dev/zero", 1, 5),
        "/dev/urandom" => ("/dev/urandom", 1, 9),
        // Fixed nerdctl OCI masked file paths. Directory masks remain
        // read-only in the ordinary mount policy. None of these paths is
        // admitted as a writable regular file or as an arbitrary mount.
        path if MASKED_PATHS.contains(&path) => return Some(Special::NullMask),
        _ => return None,
    };
    Some(Special::Device {
        source,
        major,
        minor,
    })
}

fn mount_device(text: &str) -> Result<u64, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let (major, minor) = text.split_once(':').ok_or(invalid)?;
    let parse = |part: &str| {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid);
        }
        part.parse::<u32>().map_err(|_| invalid)
    };
    Ok(makedev(parse(major)?, parse(minor)?))
}

/// Remove only independently proven character-device mount entries from
/// the ordinary mount input. Read-only directory masks stay visible; a
/// writable directory mask must fail the device proof.
fn partition(
    raw: &str,
    mut verify: impl FnMut(&str, u64, u64, Special) -> Result<(), NativeCgroupError>,
) -> Result<String, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut result = String::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        let fs = right.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fs.len() != 3 || !fields[4].starts_with('/') {
            return Err(invalid);
        }
        let target = fields[4];
        let options = fields[5].split(',').collect::<Vec<_>>();
        let ro = options.contains(&"ro");
        let rw = options.contains(&"rw");
        if ro == rw {
            return Err(invalid);
        }
        if let Some(kind) = special(target) {
            // A mount hidden behind another same-target mount cannot be
            // established from the currently visible path.
            if !seen.insert(target) {
                return Err(invalid);
            }
            if kind != Special::NullMask || rw {
                let mount_id = fields[0].parse::<u64>().map_err(|_| invalid)?;
                if mount_id == 0 {
                    return Err(invalid);
                }
                verify(target, mount_id, mount_device(fields[2])?, kind)?;
                continue;
            }
        }
        result.push_str(line);
        result.push('\n');
    }
    Ok(result)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DeviceIdentity {
    dev: u64,
    ino: u64,
    rdev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ObservedDevice {
    identity: DeviceIdentity,
    mount_id: u64,
}

fn process_root(pid: u32) -> Result<File, NativeCgroupError> {
    if pid == 0 {
        return Err(NativeCgroupError::InvalidIdentity);
    }
    // Only the pinned process's proc root magic link is intentional.
    open(
        format!("/proc/{pid}/root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| NativeCgroupError::Unavailable)
}

fn open_target(root: &File, path: &str) -> Result<Option<File>, NativeCgroupError> {
    if !Path::new(path).is_absolute() {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    match openat2(
        root,
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(Errno::NOENT) => Ok(None),
        Err(_) => Err(NativeCgroupError::Unavailable),
    }
}

fn mount_id(file: &File) -> Result<u64, NativeCgroupError> {
    let meta = file
        .metadata()
        .map_err(|_| NativeCgroupError::Unavailable)?;
    let observed = statx(
        file,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
        StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
    )
    .map_err(|_| NativeCgroupError::Unavailable)?;
    if !StatxFlags::from_bits_retain(observed.stx_mask)
        .contains(StatxFlags::INO | StatxFlags::MNT_ID)
        || observed.stx_mnt_id == 0
        || observed.stx_ino != meta.ino()
        || makedev(observed.stx_dev_major, observed.stx_dev_minor) != meta.dev()
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(observed.stx_mnt_id)
}

fn observe(
    root: &File,
    path: &str,
    major: u32,
    minor: u32,
) -> Result<ObservedDevice, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    let file = open_target(root, path)?.ok_or(invalid)?;
    let meta = file.metadata().map_err(|_| unavailable)?;
    if !meta.file_type().is_char_device() || meta.ino() == 0 || meta.rdev() != makedev(major, minor)
    {
        return Err(invalid);
    }
    let observed = statx(
        &file,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
        StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
    )
    .map_err(|_| unavailable)?;
    let mask = StatxFlags::from_bits_retain(observed.stx_mask);
    if !mask.contains(StatxFlags::INO | StatxFlags::MNT_ID)
        || observed.stx_mnt_id == 0
        || observed.stx_ino != meta.ino()
        || makedev(observed.stx_dev_major, observed.stx_dev_minor) != meta.dev()
        || observed.stx_rdev_major != major
        || observed.stx_rdev_minor != minor
    {
        return Err(invalid);
    }
    Ok(ObservedDevice {
        identity: DeviceIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            rdev: meta.rdev(),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
        },
        mount_id: observed.stx_mnt_id,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FixedMount<'a> {
    id: u64,
    device: u64,
    readonly: bool,
    filesystem: &'a str,
    filesystem_readonly: bool,
}

fn fixed_mounts(raw: &str) -> Result<BTreeMap<&str, FixedMount<'_>>, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut entries = BTreeMap::new();
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        let fs = right.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fs.len() != 3 {
            return Err(invalid);
        }
        let target = fields[4];
        if !MASKED_PATHS.contains(&target) && !READONLY_PATHS.contains(&target) {
            continue;
        }
        let id = fields[0].parse::<u64>().map_err(|_| invalid)?;
        let readonly = fields[5].split(',').any(|v| v == "ro");
        let writable = fields[5].split(',').any(|v| v == "rw");
        let filesystem_readonly = fs[2].split(',').any(|v| v == "ro");
        let filesystem_writable = fs[2].split(',').any(|v| v == "rw");
        if id == 0
            || readonly == writable
            || filesystem_readonly == filesystem_writable
            || entries
                .insert(
                    target,
                    FixedMount {
                        id,
                        device: mount_device(fields[2])?,
                        readonly,
                        filesystem: fs[0],
                        filesystem_readonly,
                    },
                )
                .is_some()
        {
            return Err(invalid);
        }
    }
    Ok(entries)
}

fn require_fixed_mount<'a>(
    entries: &BTreeMap<&str, FixedMount<'a>>,
    path: &str,
    observed_id: Option<u64>,
) -> Result<Option<FixedMount<'a>>, NativeCgroupError> {
    match (entries.get(path).copied(), observed_id) {
        (None, None) => Ok(None),
        (Some(entry), Some(id))
            if id == entry.id && (!READONLY_PATHS.contains(&path) || entry.readonly) =>
        {
            Ok(Some(entry))
        }
        _ => Err(NativeCgroupError::CgroupMismatch),
    }
}

/// A masked or readonly path that actually exists cannot be left unmasked.
/// For directory masks require a new, empty, read-only tmpfs. For file masks
/// the same exact /dev/null identity proof is required even if the bind is ro.
/// Optional kernel paths are allowed to be absent, not unreadable.
fn verify_fixed_paths(
    guest: &File,
    a: &File,
    b: &File,
    raw: &str,
) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    let entries = fixed_mounts(raw)?;
    for path in MASKED_PATHS.into_iter().chain(READONLY_PATHS) {
        let Some(file) = open_target(guest, path)? else {
            require_fixed_mount(&entries, path, None)?;
            continue;
        };
        let entry = require_fixed_mount(&entries, path, Some(mount_id(&file)?))?.ok_or(invalid)?;
        let meta = file.metadata().map_err(|_| unavailable)?;
        if meta.file_type().is_symlink() || meta.dev() != entry.device {
            return Err(invalid);
        }
        if READONLY_PATHS.contains(&path) {
            continue;
        }
        if meta.is_dir() {
            if !entry.readonly
                || !entry.filesystem_readonly
                || entry.filesystem != "tmpfs"
                || u64::try_from(fstatfs(&file).map_err(|_| unavailable)?.f_type).ok()
                    != Some(0x01021994)
            {
                return Err(invalid);
            }
            // This fd refers to the checked read-only tmpfs, never an
            // arbitrary host directory. Never read any entry contents.
            let directory = openat(
                &file,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable)?;
            for item in Dir::read_from(directory).map_err(|_| unavailable)? {
                let item = item.map_err(|_| unavailable)?;
                if !matches!(item.file_name().to_bytes(), b"." | b"..") {
                    return Err(invalid);
                }
            }
        } else {
            let node = observe(guest, path, 1, 3)?;
            check_identity(
                node,
                observe(a, "/dev/null", 1, 3)?,
                observe(b, "/dev/null", 1, 3)?,
                entry.id,
            )?;
            if observe(guest, "/dev/null", 1, 3)?.identity != node.identity {
                return Err(invalid);
            }
        }
    }
    Ok(())
}

fn check_identity(
    guest: ObservedDevice,
    reference_a: ObservedDevice,
    reference_b: ObservedDevice,
    mount_id: u64,
) -> Result<(), NativeCgroupError> {
    if guest.mount_id != mount_id
        || guest.identity != reference_a.identity
        || guest.identity != reference_b.identity
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

/// Metadata-only observations for known rootless runtime-generated device
/// binds. Caller independently holds and rechecks the guest and reference
/// process lifetimes around this function, including the mount namespace.
pub(crate) fn ordinary_mounts(
    guest_pid: u32,
    reference_pids: [u32; 2],
    raw: &str,
) -> Result<String, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    if reference_pids[0] == reference_pids[1]
        || reference_pids.contains(&guest_pid)
        || reference_pids.contains(&0)
        || guest_pid == 0
    {
        return Err(invalid);
    }
    let observe_lifetimes = || {
        [guest_pid, reference_pids[0], reference_pids[1]]
            .map(crate::containerd_host_identity::observe_process_lifetime)
    };
    let mount_namespaces = || -> Result<_, NativeCgroupError> {
        [guest_pid, reference_pids[0], reference_pids[1]]
            .into_iter()
            .map(|pid| {
                let metadata = fs::metadata(format!("/proc/{pid}/ns/mnt"))
                    .map_err(|_| NativeCgroupError::Unavailable)?;
                if metadata.ino() == 0 {
                    return Err(invalid);
                }
                Ok((metadata.dev(), metadata.ino()))
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let before = observe_lifetimes();
    if before.iter().any(Result::is_err) {
        return Err(NativeCgroupError::Unavailable);
    }
    let before_mounts = mount_namespaces()?;
    let guest = process_root(guest_pid)?;
    let a = process_root(reference_pids[0])?;
    let b = process_root(reference_pids[1])?;
    let ordinary = partition(raw, |target, mount_id, device, kind| {
        let (source, major, minor) = match kind {
            Special::Device {
                source,
                major,
                minor,
            } => (source, major, minor),
            Special::NullMask => ("/dev/null", 1, 3),
        };
        let sample = || -> Result<_, NativeCgroupError> {
            let node = observe(&guest, target, major, minor)?;
            let ref_a = observe(&a, source, major, minor)?;
            let ref_b = observe(&b, source, major, minor)?;
            if node.identity.dev != device {
                return Err(invalid);
            }
            check_identity(node, ref_a, ref_b, mount_id)?;
            if kind == Special::NullMask
                && observe(&guest, "/dev/null", 1, 3)?.identity != node.identity
            {
                return Err(invalid);
            }
            Ok((node, ref_a, ref_b))
        };
        let first = sample()?;
        if sample()? != first {
            return Err(invalid);
        }
        Ok(())
    })?;
    verify_fixed_paths(&guest, &a, &b, raw)?;
    if observe_lifetimes() != before || mount_namespaces()? != before_mounts {
        return Err(invalid);
    }
    Ok(ordinary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_standard_device_and_null_mask_require_positive_proof() {
        let raw = "1 0 0:1 / / ro - overlay overlay rw\n2 1 0:2 /null /dev/null rw - devtmpfs udev rw\n3 1 0:2 /null /proc/kcore rw - devtmpfs udev rw\n4 1 0:3 / /proc/acpi ro - tmpfs tmpfs ro\n5 1 0:4 / /dev/evil rw - ext4 /dev/x rw\n";
        let mut calls = Vec::new();
        let remaining = partition(raw, |path, id, device, kind| {
            calls.push((path.to_owned(), id, device, kind));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0],
            (
                "/dev/null".to_owned(),
                2,
                makedev(0, 2),
                Special::Device {
                    source: "/dev/null",
                    major: 1,
                    minor: 3
                }
            )
        );
        assert_eq!(
            calls[1],
            (
                "/proc/kcore".to_owned(),
                3,
                makedev(0, 2),
                Special::NullMask
            )
        );
        assert!(remaining.contains("/dev/evil rw"));
        assert!(remaining.contains("/proc/acpi ro"));
        assert!(!remaining.contains("/proc/kcore"));
        assert!(partition(raw, |_, _, _, _| Err(NativeCgroupError::CgroupMismatch)).is_err());
        assert!(
            partition(
                &format!("{raw}6 1 0:2 /null /dev/null rw - devtmpfs udev rw\n"),
                |_, _, _, _| Ok(())
            )
            .is_err()
        );
        assert!(partition(&raw.replace("2 1 0:2", "0 1 0:2"), |_, _, _, _| Ok(())).is_err());
        assert!(
            partition(&raw.replace("2 1 0:2", "2 1 0:9"), |_, _, device, _| {
                if device == makedev(0, 2) {
                    Ok(())
                } else {
                    Err(NativeCgroupError::CgroupMismatch)
                }
            })
            .is_err()
        );
    }

    #[test]
    fn device_identity_and_guest_mount_id_must_match() {
        let id = DeviceIdentity {
            dev: 1,
            ino: 2,
            rdev: makedev(1, 3),
            mode: 0o20666,
            uid: 0,
            gid: 0,
        };
        let g = ObservedDevice {
            identity: id,
            mount_id: 10,
        };
        let a = ObservedDevice {
            identity: id,
            mount_id: 20,
        };
        let b = ObservedDevice {
            identity: id,
            mount_id: 30,
        };
        assert!(check_identity(g, a, b, 10).is_ok());
        assert!(check_identity(g, a, b, 11).is_err());
        for bad in [
            DeviceIdentity { ino: 3, ..id },
            DeviceIdentity { dev: 2, ..id },
            DeviceIdentity {
                rdev: makedev(1, 5),
                ..id
            },
            DeviceIdentity {
                mode: 0o100666,
                ..id
            },
            DeviceIdentity { uid: 1000, ..id },
        ] {
            assert!(check_identity(g, a, ObservedDevice { identity: bad, ..b }, 10).is_err());
        }
    }

    #[test]
    fn fixed_paths_refuse_missing_masks_writable_readonly_or_shadowed_mounts() {
        let raw = "3 1 0:2 /null /proc/kcore rw - devtmpfs udev rw\n4 1 0:3 / /proc/acpi ro - tmpfs tmpfs ro\n5 1 0:4 /sys /proc/sys ro - proc proc rw\n";
        let rows = fixed_mounts(raw).unwrap();
        assert!(
            require_fixed_mount(&rows, "/proc/kcore", Some(3))
                .unwrap()
                .is_some()
        );
        assert_eq!(
            require_fixed_mount(&rows, "/proc/timer_list", None),
            Ok(None)
        );
        assert!(require_fixed_mount(&rows, "/proc/timer_list", Some(9)).is_err());
        assert!(require_fixed_mount(&rows, "/proc/kcore", None).is_err());
        assert!(require_fixed_mount(&rows, "/proc/kcore", Some(6)).is_err());
        assert!(
            require_fixed_mount(&rows, "/proc/sys", Some(5))
                .unwrap()
                .is_some()
        );
        let changed = raw.replace("/proc/sys ro", "/proc/sys rw");
        let writable = fixed_mounts(&changed).unwrap();
        assert!(require_fixed_mount(&writable, "/proc/sys", Some(5)).is_err());
        assert!(
            fixed_mounts(&format!(
                "{raw}6 1 0:2 /null /proc/kcore rw - devtmpfs udev rw\n"
            ))
            .is_err()
        );
    }

    #[test]
    #[ignore = "requires Linux proc-root, openat2 and statx; metadata only, no device I/O"]
    fn actual_null_device_metadata_is_exact() {
        let pid = std::process::id();
        let root = process_root(pid).unwrap();
        let node = observe(&root, "/dev/null", 1, 3).unwrap();
        assert_eq!(node.identity.rdev, makedev(1, 3));
        assert!(node.mount_id > 0);
        assert!(observe(&root, "/dev/null", 1, 5).is_err());
        let other = observe(&root, "/dev/urandom", 1, 9).unwrap();
        assert!(check_identity(node, other, node, node.mount_id).is_err());
        assert!(matches!(
            observe(&root, "/proc/version", 1, 3),
            Err(NativeCgroupError::CgroupMismatch)
        ));
    }
}
