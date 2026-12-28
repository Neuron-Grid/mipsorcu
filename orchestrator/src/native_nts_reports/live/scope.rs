//! Read-only evidence of the original dedicated monitor leaf cgroup.
//! A snapshot does not authorize launch, migration, kill, removal or UTC.
//! The trusted scope creator must separately exclude external migration,
//! new child cgroups, shared FD tables and transfer of socket/pipe FDs.

use super::{BAD, Checked};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{
        AtFlags, Mode, OFlags, ResolveFlags, StatxAttributes, StatxFlags, fstat, fstatfs, makedev,
        openat2, statx,
    },
    io::{FdFlags, fcntl_getfd, pread},
};
use std::collections::BTreeSet;

const CGROUP2_MAGIC: u64 = 0x6367_7270;
const MNT_ID_UNIQUE: u32 = 0x4000;
const MAX_FILE: usize = 4096;
const FILES: [&str; 11] = [
    "cgroup.events",
    "cgroup.type",
    "cgroup.subtree_control",
    "cgroup.freeze",
    "cgroup.stat",
    "cgroup.procs",
    "cgroup.threads",
    "cgroup.max.descendants",
    "cgroup.max.depth",
    "pids.max",
    "pids.current",
];
const PIDS_EVENTS: [&str; 2] = ["pids.events", "pids.events.local"];

/// Independently fixed directory identity, not an authorization token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsCgroupIdentity {
    pub device: u64,
    pub inode: u64,
    pub mount_id: u64,
}

fn node(fd: impl AsFd, mode: u32, child: bool) -> Checked<NtsCgroupIdentity> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let fields = StatxFlags::TYPE
        | StatxFlags::INO
        | StatxFlags::NLINK
        | StatxFlags::from_bits_retain(MNT_ID_UNIQUE);
    let sx =
        statx(&fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, fields).map_err(|_| BAD)?;
    if fcntl_getfd(&fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || u64::try_from(fstatfs(&fd).map_err(|_| BAD)?.f_type).ok() != Some(CGROUP2_MAGIC)
        || !StatxFlags::from_bits_retain(sx.stx_mask).contains(fields)
        || !sx.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
        || (child && sx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
        || sx.stx_mnt_id == 0
        || sx.stx_ino == 0
        || sx.stx_nlink == 0
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
        || u64::from(sx.stx_mode & 0o170000) != u64::from(mode)
        || st.st_mode & 0o170000 != mode
        || u128::from(sx.stx_nlink) != u128::from(st.st_nlink)
    {
        return Err(BAD);
    }
    Ok(NtsCgroupIdentity {
        device: st.st_dev,
        inode: st.st_ino,
        mount_id: sx.stx_mnt_id,
    })
}
fn same_mount(a: NtsCgroupIdentity, b: NtsCgroupIdentity) -> bool {
    a.device == b.device && a.mount_id == b.mount_id
}
fn fixed_name(name: &str) -> bool {
    name.strip_prefix("mipsorcu-nts-monitor-").is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
fn open_relative(parent: &OwnedFd, name: &str, directory: bool) -> Checked<OwnedFd> {
    let flags = if directory {
        OFlags::PATH | OFlags::DIRECTORY
    } else {
        OFlags::RDONLY | OFlags::NONBLOCK
    };
    openat2(
        parent,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)
}

struct HeldFile {
    fd: OwnedFd,
    node: NtsCgroupIdentity,
    name: &'static str,
}
impl HeldFile {
    fn open(dir: &OwnedFd, expected_dir: NtsCgroupIdentity, name: &'static str) -> Checked<Self> {
        let fd = open_relative(dir, name, false)?;
        let id = node(&fd, 0o100000, true)?;
        if !same_mount(id, expected_dir) || id.inode == expected_dir.inode {
            return Err(BAD);
        }
        Ok(Self { fd, node: id, name })
    }
    fn recheck(&self, dir: &OwnedFd) -> Checked<()> {
        let fresh = open_relative(dir, self.name, false)?;
        if node(&self.fd, 0o100000, true)? != self.node
            || node(&fresh, 0o100000, true)? != self.node
        {
            return Err(BAD);
        }
        Ok(())
    }
    fn sample(&self, dir: &OwnedFd) -> Checked<Vec<u8>> {
        self.recheck(dir)?;
        let mut buf = [0u8; MAX_FILE];
        let n = pread(&self.fd, &mut buf[..], 0).map_err(|_| BAD)?;
        if n >= buf.len() || pread(&self.fd, &mut buf[n..n + 1], n as u64).map_err(|_| BAD)? != 0 {
            return Err(BAD);
        }
        self.recheck(dir)?;
        Ok(buf[..n].to_vec())
    }
}

/// Linux 6.18 cgroup_stat_show emits one live and one dying count for
/// each non-inhibited controller attached to v2; controller names/counts
/// vary with the fixed kernel configuration. A fresh leaf has no live or
/// dying descendants, and at most one CSS (itself) per controller.
fn check_stat(raw: &[u8]) -> Checked<()> {
    let raw = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let raw = raw.strip_suffix('\n').ok_or(BAD)?;
    let mut lines = raw.split('\n');
    if lines.next() != Some("nr_descendants 0") {
        return Err(BAD);
    }
    let mut live = BTreeSet::new();
    let mut dying = BTreeSet::new();
    let mut after_dying = false;
    for line in lines {
        if !after_dying && line == "nr_dying_descendants 0" {
            after_dying = true;
            continue;
        }
        let (key, value) = line.split_once(' ').ok_or(BAD)?;
        let name = key
            .strip_prefix(if after_dying {
                "nr_dying_subsys_"
            } else {
                "nr_subsys_"
            })
            .ok_or(BAD)?;
        if name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(BAD);
        }
        if after_dying {
            if value != "0" || !dying.insert(name) {
                return Err(BAD);
            }
        } else if !matches!(value, "0" | "1") || !live.insert(name) {
            return Err(BAD);
        }
    }
    if !after_dying || live != dying || !live.contains("pids") {
        return Err(BAD);
    }
    Ok(())
}

fn expected_population(pid: Option<u32>) -> &'static [u8] {
    if pid.is_some() {
        b"populated 1\nfrozen 0\n"
    } else {
        b"populated 0\nfrozen 0\n"
    }
}
fn check_scope_files(bytes: &[Vec<u8>], pid: Option<u32>) -> Checked<()> {
    if pid.is_some_and(|p| p == 0 || p > i32::MAX as u32) {
        return Err(BAD);
    }
    let pid_line = pid.map(|p| format!("{p}\n")).unwrap_or_default();
    let current = if pid.is_some() {
        b"1\n".as_slice()
    } else {
        b"0\n".as_slice()
    };
    // cgroup_print_ss_mask emits zero bytes, not a newline, for an empty
    // controller mask. Explicit freeze=0 guards the transition before the
    // kernel's frozen state has been updated. Empty procs/threads and
    // pids.current=0 deliberately fail closed on unresolved accounting.
    if bytes.len() != FILES.len() + PIDS_EVENTS.len()
        || bytes[0] != expected_population(pid)
        || bytes[1] != b"domain\n"
        || !bytes[2].is_empty()
        || bytes[3] != b"0\n"
        || bytes[5] != pid_line.as_bytes()
        || bytes[6] != pid_line.as_bytes()
        || bytes[7] != b"0\n"
        || bytes[8] != b"0\n"
        || bytes[9] != b"1\n"
        || bytes[10] != current
        || bytes[11] != b"max 0\n"
        || bytes[12] != b"max 0\n"
    {
        return Err(BAD);
    }
    check_stat(&bytes[4])
}

/// The original parent/leaf handles and fixed cgroup files, held through
/// launch and stop. The parent/leaf pins must be obtained by the separate
/// scope creator; this constructor from observed handles is explicitly
/// not a launch issuer. It performs no writes.
pub struct NtsHeldMonitorCgroup {
    parent: OwnedFd,
    dir: OwnedFd,
    parent_id: NtsCgroupIdentity,
    dir_id: NtsCgroupIdentity,
    name: String,
    files: Vec<HeldFile>,
}
impl NtsHeldMonitorCgroup {
    pub fn capture(
        parent: OwnedFd,
        dir: OwnedFd,
        expected_parent: NtsCgroupIdentity,
        expected_dir: NtsCgroupIdentity,
        name: String,
    ) -> Checked<Self> {
        if !fixed_name(&name)
            || !same_mount(expected_parent, expected_dir)
            || expected_parent.inode == expected_dir.inode
            || node(&parent, 0o040000, false)? != expected_parent
            || node(&dir, 0o040000, true)? != expected_dir
        {
            return Err(BAD);
        }
        let fresh = open_relative(&parent, &name, true)?;
        if node(&fresh, 0o040000, true)? != expected_dir {
            return Err(BAD);
        }
        let files = FILES
            .into_iter()
            .chain(PIDS_EVENTS)
            .map(|n| HeldFile::open(&dir, expected_dir, n))
            .collect::<Checked<Vec<_>>>()?;
        let ids: BTreeSet<_> = files.iter().map(|f| f.node.inode).collect();
        if ids.len() != files.len() {
            return Err(BAD);
        }
        let result = Self {
            parent,
            dir,
            parent_id: expected_parent,
            dir_id: expected_dir,
            name,
            files,
        };
        result.observe_empty()?;
        Ok(result)
    }
    fn recheck(&self) -> Checked<()> {
        let fresh = open_relative(&self.parent, &self.name, true)?;
        if node(&self.parent, 0o040000, false)? != self.parent_id
            || node(&self.dir, 0o040000, true)? != self.dir_id
            || node(&fresh, 0o040000, true)? != self.dir_id
        {
            return Err(BAD);
        }
        Ok(())
    }
    /// Two complete, original-handle snapshots of a still-present empty
    /// domain leaf. A removed/replaced directory, ENODEV and missing file
    /// are intentionally not admitted by this profile. No observation is
    /// a proof of child reap or of no future migration; the independent
    /// exclusively delegated scope is essential.
    pub fn observe_empty(&self) -> Checked<()> {
        self.observe(None)
    }
    #[cfg(all(
        target_env = "gnu",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn observe_single_child(&self, pid: u32) -> Checked<()> {
        self.observe(Some(pid))
    }
    fn observe(&self, pid: Option<u32>) -> Checked<()> {
        self.recheck()?;
        for _ in 0..2 {
            let bytes = self
                .files
                .iter()
                .map(|f| f.sample(&self.dir))
                .collect::<Checked<Vec<_>>>()?;
            check_scope_files(&bytes, pid)?;
            // The population file is re-read after every complete sample.
            if self.files[0].sample(&self.dir)? != expected_population(pid) {
                return Err(BAD);
            }
            self.recheck()?;
        }
        Ok(())
    }
    pub fn identity(&self) -> NtsCgroupIdentity {
        self.dir_id
    }
    /// Retained original directory for the future independently authorized
    /// clone3(CLONE_INTO_CGROUP); never use a numeric PID migration fallback.
    pub fn original_directory(&self) -> rustix::fd::BorrowedFd<'_> {
        self.dir.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn empty() -> Vec<Vec<u8>> {
        [b"populated 0\nfrozen 0\n".as_slice(), b"domain\n", b"", b"0\n",
        b"nr_descendants 0\nnr_subsys_cpu 1\nnr_subsys_pids 1\nnr_dying_descendants 0\nnr_dying_subsys_cpu 0\nnr_dying_subsys_pids 0\n",
        b"", b"", b"0\n", b"0\n", b"1\n", b"0\n", b"max 0\n", b"max 0\n"].map(<[u8]>::to_vec).to_vec()
    }
    #[test]
    fn exact_empty_monitor_scope_contract() {
        assert!(check_scope_files(&empty(), None).is_ok());
        for (index, value) in [
            (0, b"populated 1\nfrozen 0\n".as_slice()), (0,b"populated 0\nfrozen 1\n"),
            (1,b"domain threaded\n"),(1,b"threaded\n"),(2,b"\n"),(2,b"pids\n"),(3,b"1\n"),
            (4,b"nr_descendants 1\nnr_dying_descendants 0\n"),
            (4,b"nr_descendants 0\nnr_subsys_pids 1\nnr_dying_descendants 1\nnr_dying_subsys_pids 0\n"),
            (4,b"nr_descendants 0\nnr_subsys_pids 1\nnr_dying_descendants 0\n"),
            (4,b"nr_descendants 0\nnr_subsys_pids 1\nnr_subsys_pids 1\nnr_dying_descendants 0\nnr_dying_subsys_pids 0\n"),
            (5,b"33\n"),(6,b"33\n"),(7,b"max\n"),(8,b"1\n"),(9,b"max\n"),(9,b"2\n"),
            (10,b"1\n"),(11,b"max 1\n"),(12,b"max 1\n"),
        ] {
            let mut v=empty();v[index]=value.to_vec();assert!(check_scope_files(&v, None).is_err(),"{index}");
        }
        let mut v = empty();
        v.pop();
        assert!(check_scope_files(&v, None).is_err());
        let mut single = empty();
        single[0] = b"populated 1\nfrozen 0\n".to_vec();
        single[5] = b"42\n".to_vec();
        single[6] = b"42\n".to_vec();
        single[10] = b"1\n".to_vec();
        assert!(check_scope_files(&single, Some(42)).is_ok());
        assert!(check_scope_files(&single, Some(43)).is_err());
        assert!(check_scope_files(&single, None).is_err());
        assert!(check_scope_files(&single, Some(0)).is_err());
        single[6] = b"42\n43\n".to_vec();
        assert!(check_scope_files(&single, Some(42)).is_err());
        assert!(fixed_name(
            "mipsorcu-nts-monitor-0123456789abcdef0123456789abcdef"
        ));
        assert!(!fixed_name("mipsorcu-nts-monitor-../../foo"));
        assert!(!fixed_name(
            "mipsorcu-nts-monitor-0123456789abcdef0123456789abcdeF"
        ));
    }
}
