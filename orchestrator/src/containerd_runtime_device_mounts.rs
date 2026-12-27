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
        openat2, readlinkat, statx,
    },
    io::Errno,
};

use crate::{containerd_cgroup::NativeCgroupError, containerd_cli_transport::VerifiedPinnedBinary};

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
pub(crate) const MASKED_PATHS: [&str; 11] = [
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
    "/proc/scsi",
];
pub(crate) const READONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];
const REQUIRED_READONLY_PATHS: [&str; 3] = ["/proc/bus", "/proc/fs", "/proc/sys"];
const BASE_MOUNTS: [&str; 2] = ["/proc", "/dev"];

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
    filesystem_root: &'a str,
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
        if !MASKED_PATHS.contains(&target)
            && !READONLY_PATHS.contains(&target)
            && !BASE_MOUNTS.contains(&target)
        {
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
                        filesystem_root: fields[3],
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
        (None, None)
            if !REQUIRED_READONLY_PATHS.contains(&path) && !BASE_MOUNTS.contains(&path) =>
        {
            Ok(None)
        }
        (Some(entry), Some(id))
            if id == entry.id && (!READONLY_PATHS.contains(&path) || entry.readonly) =>
        {
            Ok(Some(entry))
        }
        _ => Err(NativeCgroupError::CgroupMismatch),
    }
}

fn check_base_mount(entry: FixedMount<'_>, filesystem: &str) -> Result<(), NativeCgroupError> {
    if entry.filesystem != filesystem
        || entry.filesystem_root != "/"
        || entry.readonly
        || entry.filesystem_readonly
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

fn check_readonly_proc_mount(
    entry: FixedMount<'_>,
    proc_mount: FixedMount<'_>,
    path: &str,
) -> Result<(), NativeCgroupError> {
    if !entry.readonly
        || entry.filesystem != "proc"
        || entry.device != proc_mount.device
        || path.strip_prefix("/proc") != Some(entry.filesystem_root)
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

fn check_directory_mask(entry: FixedMount<'_>, magic: u64) -> Result<(), NativeCgroupError> {
    if !entry.readonly
        || !entry.filesystem_readonly
        || entry.filesystem != "tmpfs"
        || magic != 0x01021994
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

fn require_empty_directory(file: &File) -> Result<(), NativeCgroupError> {
    let unavailable = NativeCgroupError::Unavailable;
    let directory = openat(
        file,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| unavailable)?;
    for item in Dir::read_from(directory).map_err(|_| unavailable)? {
        let item = item.map_err(|_| unavailable)?;
        if !matches!(item.file_name().to_bytes(), b"." | b"..") {
            return Err(NativeCgroupError::CgroupMismatch);
        }
    }
    Ok(())
}

/// The procfs and dev tmpfs must be unique, live base mounts. Checking only
/// optional subpaths would allow a substitute empty parent to conceal them.
fn verify_base_mount<'a>(
    guest: &File,
    entries: &BTreeMap<&str, FixedMount<'a>>,
    path: &str,
    filesystem: &str,
    magic: u64,
) -> Result<FixedMount<'a>, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    let file = open_target(guest, path)?.ok_or(invalid)?;
    let entry = require_fixed_mount(entries, path, Some(mount_id(&file)?))?.ok_or(invalid)?;
    check_base_mount(entry, filesystem)?;
    let meta = file.metadata().map_err(|_| unavailable)?;
    if !meta.is_dir()
        || meta.dev() != entry.device
        || u64::try_from(fstatfs(&file).map_err(|_| unavailable)?.f_type).ok() != Some(magic)
    {
        return Err(invalid);
    }
    Ok(entry)
}

/// A masked or readonly path that actually exists cannot be left unmasked.
/// For directory masks require a new, empty, read-only tmpfs. For file masks
/// the same exact /dev/null identity proof is required even if the bind is ro.
/// Optional kernel paths are allowed to be absent, not unreadable.
fn verify_fixed_paths(
    guest: &File,
    a: &File,
    b: &File,
    host: &File,
    raw: &str,
) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    let entries = fixed_mounts(raw)?;
    let proc_mount = verify_base_mount(guest, &entries, "/proc", "proc", 0x9fa0)?;
    verify_base_mount(guest, &entries, "/dev", "tmpfs", 0x01021994)?;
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
            check_readonly_proc_mount(entry, proc_mount, path)?;
            continue;
        }
        if meta.is_dir() {
            let magic = u64::try_from(fstatfs(&file).map_err(|_| unavailable)?.f_type)
                .map_err(|_| invalid)?;
            check_directory_mask(entry, magic)?;
            // This fd refers to the checked read-only tmpfs, never an
            // arbitrary host directory. Never read any entry contents.
            require_empty_directory(&file)?;
        } else {
            let node = observe(guest, path, 1, 3)?;
            check_identity(
                node,
                observe(a, "/dev/null", 1, 3)?,
                observe(b, "/dev/null", 1, 3)?,
                observe(host, "/dev/null", 1, 3)?,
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
    reference_host: ObservedDevice,
    mount_id: u64,
) -> Result<(), NativeCgroupError> {
    if guest.mount_id != mount_id
        || guest.identity != reference_a.identity
        || guest.identity != reference_b.identity
        || guest.identity != reference_host.identity
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

// runc resolves the OCI destination through the image's usrmerge symlink.
// Normalize only this single fixed read-only mount after proving the actual
// mount, alias resolution and namespace-init executable identity. All OCI
// specifications and the raw kernel mount table remain independently exact.
fn normalize_tini_mount(
    raw: &str,
    mut verify: impl FnMut(&str, u64, u64) -> Result<(), NativeCgroupError>,
) -> Result<String, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut result = String::with_capacity(raw.len());
    let mut seen = false;
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let mut fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || right.split_ascii_whitespace().count() != 3 {
            return Err(invalid);
        }
        if matches!(fields[4], "/sbin/tini" | "/usr/sbin/tini") {
            let opts = fields[5].split(',').collect::<Vec<_>>();
            let id = fields[0].parse::<u64>().map_err(|_| invalid)?;
            if seen || id == 0 || !opts.contains(&"ro") || opts.contains(&"rw") {
                return Err(invalid);
            }
            seen = true;
            verify(fields[4], id, mount_device(fields[2])?)?;
            fields[4] = "/sbin/tini";
            result.push_str(&fields.join(" "));
            result.push_str(" - ");
            result.push_str(right);
        } else {
            result.push_str(line);
        }
        result.push('\n');
    }
    if !seen {
        return Err(invalid);
    }
    Ok(result)
}

fn check_tini_alias_link(guest: &File) -> Result<(), NativeCgroupError> {
    let link = readlinkat(guest, "sbin", Vec::new()).map_err(|_| NativeCgroupError::Unavailable)?;
    if !matches!(link.to_bytes(), b"usr/sbin" | b"/usr/sbin") {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(())
}

fn verify_tini_mount(
    guest: &File,
    init_pid: u32,
    target: &str,
    expected_id: u64,
    device: u64,
    pinned_init: &VerifiedPinnedBinary,
) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    if init_pid == 0 {
        return Err(invalid);
    }
    let sample = || -> Result<_, NativeCgroupError> {
        if target == "/usr/sbin/tini" {
            check_tini_alias_link(guest)?;
        }
        let canonical = open_target(guest, target)?.ok_or(invalid)?;
        // The only permitted intermediate alias was explicitly observed above;
        // openat2 still confines any resolution to the guest root and rejects
        // magic links. The canonical path itself accepts no symlinks.
        let logical = openat2(
            guest,
            "/sbin/tini",
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        )
        .map(File::from)
        .map_err(|_| unavailable)?;
        let meta = canonical.metadata().map_err(|_| unavailable)?;
        let other = logical.metadata().map_err(|_| unavailable)?;
        let exe = fs::metadata(format!("/proc/{init_pid}/exe")).map_err(|_| unavailable)?;
        let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.mode());
        if !meta.is_file()
            || meta.ino() == 0
            || meta.mode() & 0o111 == 0
            || meta.dev() != device
            || mount_id(&canonical)? != expected_id
            || mount_id(&logical)? != expected_id
            || identity(&meta) != identity(&other)
            || identity(&meta) != identity(&exe)
        {
            return Err(invalid);
        }
        pinned_init
            .verify_observed_metadata(&meta)
            .map_err(|_| invalid)?;
        pinned_init
            .verify_observed_metadata(&exe)
            .map_err(|_| invalid)?;
        Ok(identity(&meta))
    };
    if sample()? != sample()? {
        return Err(invalid);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum FixedDestinationKind {
    Directory,
    RegularFile,
    Socket,
}

fn exact_destination_mount(raw: &str, destination: &str) -> Result<(u64, u64), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut found = None;
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || right.split_ascii_whitespace().count() != 3 {
            return Err(invalid);
        }
        if fields[4] == destination {
            let id = fields[0].parse::<u64>().map_err(|_| invalid)?;
            if id == 0 || found.replace((id, mount_device(fields[2])?)).is_some() {
                return Err(invalid);
            }
        }
    }
    found.ok_or(invalid)
}

/// Every non-tini fixed OCI destination must be its own exact kernel mount,
/// with no path alias, hidden duplicate, or symlink (including the final
/// element). The ordinary role policy still checks ro/rw and forbidden
/// mounts independently. Only O_PATH metadata is read, never file contents.
pub(crate) fn verify_ordinary_destinations(
    guest_pid: u32,
    raw: &str,
    destinations: &[(&str, FixedDestinationKind)],
) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    if destinations.is_empty() || guest_pid == 0 || guest_pid == std::process::id() {
        return Err(invalid);
    }
    let lifetime = || {
        crate::containerd_host_identity::observe_process_lifetime(guest_pid)
            .map_err(|_| unavailable)
    };
    let namespace = || -> Result<_, NativeCgroupError> {
        let metadata =
            fs::metadata(format!("/proc/{guest_pid}/ns/mnt")).map_err(|_| unavailable)?;
        if metadata.ino() == 0 {
            return Err(invalid);
        }
        Ok((metadata.dev(), metadata.ino()))
    };
    let before = (lifetime()?, namespace()?);
    let guest = process_root(guest_pid)?;
    let mut seen = BTreeSet::new();
    for (path, kind) in destinations {
        if matches!(*path, "/sbin/tini" | "/usr/sbin/tini") || !seen.insert(*path) {
            return Err(invalid);
        }
        let (expected_id, expected_device) = exact_destination_mount(raw, path)?;
        let sample = || -> Result<_, NativeCgroupError> {
            let file = open_target(&guest, path)?.ok_or(invalid)?;
            let meta = file.metadata().map_err(|_| unavailable)?;
            let correct_kind = match kind {
                FixedDestinationKind::Directory => meta.is_dir(),
                FixedDestinationKind::RegularFile => meta.is_file(),
                FixedDestinationKind::Socket => meta.file_type().is_socket(),
            };
            if !correct_kind
                || meta.ino() == 0
                || meta.dev() != expected_device
                || mount_id(&file)? != expected_id
            {
                return Err(invalid);
            }
            Ok((meta.dev(), meta.ino(), meta.mode()))
        };
        if sample()? != sample()? {
            return Err(invalid);
        }
    }
    if (lifetime()?, namespace()?) != before {
        return Err(invalid);
    }
    Ok(())
}

/// Metadata-only observations for known rootless runtime-generated device
/// binds. Caller independently holds and rechecks the guest and reference
/// process lifetimes around this function, including the mount namespace.
pub(crate) fn ordinary_mounts(
    guest_pid: u32,
    init_pid: u32,
    reference_pids: [u32; 2],
    raw: &str,
    pinned_init: &VerifiedPinnedBinary,
) -> Result<String, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let host_pid = std::process::id();
    if reference_pids[0] == reference_pids[1]
        || reference_pids.contains(&guest_pid)
        || reference_pids.contains(&0)
        || reference_pids.contains(&host_pid)
        || reference_pids.contains(&init_pid)
        || guest_pid == host_pid
        || init_pid == host_pid
        || guest_pid == 0
        || init_pid == 0
    {
        return Err(invalid);
    }
    let observe_lifetimes = || {
        [
            guest_pid,
            init_pid,
            reference_pids[0],
            reference_pids[1],
            host_pid,
        ]
        .map(crate::containerd_host_identity::observe_process_lifetime)
    };
    let mount_namespaces = || -> Result<_, NativeCgroupError> {
        [
            guest_pid,
            init_pid,
            reference_pids[0],
            reference_pids[1],
            host_pid,
        ]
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
    let host = process_root(host_pid)?;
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
            let ref_host = observe(&host, source, major, minor)?;
            if node.identity.dev != device {
                return Err(invalid);
            }
            check_identity(node, ref_a, ref_b, ref_host, mount_id)?;
            if kind == Special::NullMask
                && observe(&guest, "/dev/null", 1, 3)?.identity != node.identity
            {
                return Err(invalid);
            }
            Ok((node, ref_a, ref_b, ref_host))
        };
        let first = sample()?;
        if sample()? != first {
            return Err(invalid);
        }
        Ok(())
    })?;
    verify_fixed_paths(&guest, &a, &b, &host, raw)?;
    let ordinary = normalize_tini_mount(&ordinary, |target, id, dev| {
        verify_tini_mount(&guest, init_pid, target, id, dev, pinned_init)
    })?;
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
        let host = ObservedDevice {
            identity: id,
            mount_id: 40,
        };
        assert!(check_identity(g, a, b, host, 10).is_ok());
        assert!(check_identity(g, a, b, host, 11).is_err());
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
            assert!(check_identity(g, a, ObservedDevice { identity: bad, ..b }, host, 10).is_err());
            assert!(check_identity(g, ObservedDevice { identity: bad, ..a }, b, host, 10).is_err());
            assert!(
                check_identity(
                    g,
                    a,
                    b,
                    ObservedDevice {
                        identity: bad,
                        ..host
                    },
                    10
                )
                .is_err()
            );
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
        assert!(require_fixed_mount(&rows, "/proc/bus", None).is_err());
        assert!(require_fixed_mount(&rows, "/proc/fs", None).is_err());
        assert!(require_fixed_mount(&BTreeMap::new(), "/proc/sys", None).is_err());
        assert!(require_fixed_mount(&BTreeMap::new(), "/proc", None).is_err());
        assert!(require_fixed_mount(&BTreeMap::new(), "/dev", None).is_err());
        assert_eq!(require_fixed_mount(&rows, "/proc/irq", None), Ok(None));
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
    fn base_proc_and_dev_mounts_and_readonly_source_must_be_exact() {
        let raw = "1 0 0:4 / /proc rw - proc proc rw\n2 0 0:5 / /dev rw - tmpfs tmpfs rw\n3 1 0:4 /sys /proc/sys ro - proc proc rw\n";
        let rows = fixed_mounts(raw).unwrap();
        let proc = rows["/proc"];
        assert!(check_base_mount(proc, "proc").is_ok());
        assert!(check_base_mount(rows["/dev"], "tmpfs").is_ok());
        assert!(check_readonly_proc_mount(rows["/proc/sys"], proc, "/proc/sys").is_ok());
        assert!(
            check_readonly_proc_mount(
                FixedMount {
                    device: 999,
                    ..rows["/proc/sys"]
                },
                proc,
                "/proc/sys"
            )
            .is_err()
        );
        assert!(
            check_readonly_proc_mount(
                FixedMount {
                    filesystem: "tmpfs",
                    ..rows["/proc/sys"]
                },
                proc,
                "/proc/sys"
            )
            .is_err()
        );
        assert!(
            check_readonly_proc_mount(
                FixedMount {
                    filesystem_root: "/version",
                    ..rows["/proc/sys"]
                },
                proc,
                "/proc/sys"
            )
            .is_err()
        );
        assert!(
            check_base_mount(
                FixedMount {
                    filesystem: "tmpfs",
                    ..proc
                },
                "proc"
            )
            .is_err()
        );
        assert!(
            check_base_mount(
                FixedMount {
                    filesystem_root: "/other",
                    ..proc
                },
                "proc"
            )
            .is_err()
        );
        assert!(fixed_mounts(&format!("{raw}4 0 0:8 / /dev rw - tmpfs tmpfs rw\n")).is_err());
        assert!(fixed_mounts(&format!("{raw}4 0 0:8 / /proc rw - proc proc rw\n")).is_err());
    }

    #[test]
    fn directory_mask_must_be_readonly_tmpfs_and_empty() {
        let rows = fixed_mounts("4 1 0:3 / /proc/acpi ro - tmpfs tmpfs ro\n").unwrap();
        let correct = rows["/proc/acpi"];
        assert!(check_directory_mask(correct, 0x01021994).is_ok());
        assert!(
            check_directory_mask(
                FixedMount {
                    filesystem_readonly: false,
                    ..correct
                },
                0x01021994
            )
            .is_err()
        );
        assert!(
            check_directory_mask(
                FixedMount {
                    readonly: false,
                    ..correct
                },
                0x01021994
            )
            .is_err()
        );
        assert!(
            check_directory_mask(
                FixedMount {
                    filesystem: "ext4",
                    ..correct
                },
                0x01021994
            )
            .is_err()
        );
        assert!(check_directory_mask(correct, 0xef53).is_err());

        // Only the helper's empty-directory predicate is tested here; this
        // temporary directory is not claimed to be a runtime tmpfs.
        let root =
            std::env::temp_dir().join(format!("mipsorcu-mask-empty-{}", uuid::Uuid::new_v4()));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let file = File::open(&root).unwrap();
        let empty = require_empty_directory(&file);
        fs::write(root.join("synthetic"), b"x").unwrap();
        let populated = require_empty_directory(&file);
        fs::remove_dir_all(&root).unwrap();
        assert!(empty.is_ok());
        assert!(populated.is_err());
    }

    #[test]
    fn tini_mount_normalizes_only_the_exact_readonly_usrmerge_alias() {
        let canonical = "5 1 179:2 /fixture/bin/tini /usr/sbin/tini ro,noatime master:1 - ext4 /dev/fixture rw\n";
        let check = |path: &str, id, device| {
            if path == "/usr/sbin/tini" && id == 5 && device == makedev(179, 2) {
                Ok(())
            } else {
                Err(NativeCgroupError::CgroupMismatch)
            }
        };
        assert_eq!(
            normalize_tini_mount(canonical, check).unwrap(),
            canonical.replace("/usr/sbin/tini", "/sbin/tini")
        );
        for wrong in [
            canonical.replace(" ro,", " rw,"),
            canonical.replace("/usr/sbin/tini", "/opt/tini"),
            canonical.replace("179:2", "179:3"),
            format!(
                "{canonical}{}",
                canonical.replace("/usr/sbin/tini", "/sbin/tini")
            ),
            format!("{canonical}{canonical}"),
        ] {
            assert!(normalize_tini_mount(&wrong, check).is_err());
        }
        assert!(
            normalize_tini_mount(canonical, |_, _, _| Err(NativeCgroupError::Unavailable)).is_err()
        );
    }

    #[test]
    fn tini_alias_link_is_exact_not_an_arbitrary_symlink() {
        use std::os::unix::fs::{DirBuilderExt, symlink};
        let root =
            std::env::temp_dir().join(format!("mipsorcu-tini-alias-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let file = File::open(&root).unwrap();
        let mut results = Vec::new();
        for link in [
            "usr/sbin",
            "/usr/sbin",
            "../../usr/sbin",
            "usr/bin",
            "/proc/self/fd/1",
        ] {
            symlink(link, root.join("sbin")).unwrap();
            results.push(check_tini_alias_link(&file).is_ok());
            fs::remove_file(root.join("sbin")).unwrap();
        }
        fs::remove_dir(&root).unwrap();
        assert_eq!(results, [true, true, false, false, false]);
    }

    #[test]
    fn fixed_destinations_reject_alias_missing_and_shadowed_mounts() {
        let row = "7 1 179:2 /fixture/resolv /etc/resolv.conf rw,noatime - ext4 /dev/fixture rw\n";
        assert_eq!(
            exact_destination_mount(row, "/etc/resolv.conf").unwrap(),
            (7, makedev(179, 2))
        );
        for wrong in [
            row.replace("/etc/resolv.conf", "/run/stub-resolv.conf"),
            row.replace("7 1", "0 1"),
            format!("{row}{row}"),
            String::new(),
        ] {
            assert!(exact_destination_mount(&wrong, "/etc/resolv.conf").is_err());
        }
    }

    #[test]
    fn fixed_destination_leaf_and_parent_symlink_are_not_regular_files() {
        use std::os::unix::fs::{DirBuilderExt, symlink};
        let root = std::env::temp_dir().join(format!(
            "mipsorcu-destination-alias-{}",
            uuid::Uuid::new_v4()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::create_dir(root.join("etc")).unwrap();
        fs::write(root.join("etc/real"), b"synthetic").unwrap();
        symlink("real", root.join("etc/resolv.conf")).unwrap();
        symlink("etc", root.join("alias")).unwrap();
        let guest = File::open(&root).unwrap();
        let regular = |p| {
            open_target(&guest, p)
                .ok()
                .flatten()
                .is_some_and(|f| f.metadata().is_ok_and(|m| m.is_file()))
        };
        let observations = [
            regular("/etc/real"),
            regular("/etc/resolv.conf"),
            regular("/alias/real"),
        ];
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(observations, [true, false, false]);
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
        assert!(check_identity(node, other, node, node, node.mount_id).is_err());
        assert!(matches!(
            observe(&root, "/proc/version", 1, 3),
            Err(NativeCgroupError::CgroupMismatch)
        ));
    }
}
