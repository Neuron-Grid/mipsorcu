//! Read-only, pre-overlay observation of the complete independently pinned
//! runtime. This is evidence, not immutability or execution authority. A
//! trusted creator must independently bind the backing image to its pin,
//! prevent backing-device/image writes and mount-namespace manipulation,
//! and verify the final effective mount layout before launch.

use super::{
    BAD, Checked, MAX_ENTRIES, NtsRuntimeEntryKind, PinnedNtsRuntimeManifest,
    elf::{NtsElfClosureInspection, NtsElfInput},
    mounts::unique,
    parent, path_valid,
};
use crate::native_nts_collector::{NTS_RUN_GID, NTS_RUN_UID};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{
        AtFlags, CWD, FileType, Mode, OFlags, RawDir, ResolveFlags, StatVfsMountFlags,
        StatxAttributes, StatxFlags, flistxattr_query, fstat, fstatfs, fstatvfs, makedev, openat2,
        statx,
    },
    io::{FdFlags, fcntl_getfd, pread},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    mem::MaybeUninit,
};

const MNT_ID_UNIQUE: u32 = 0x4000;
const MAX_READ: usize = 128 * 1024;
const DIRECTORY_BUFFER: usize = 32 * 1024;

/// Narrow initial kernel filesystem profile. Read-only filesystem type
/// alone does not authenticate or seal its backing storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsRuntimeFilesystem {
    /// Read-only bind of a separately governed host tree; no claim that
    /// the superblock or any alias is read-only.
    ExtFamily,
    Erofs,
    Squashfs,
}
impl NtsRuntimeFilesystem {
    fn from_magic(magic: u64) -> Checked<Self> {
        match magic {
            0xef53 => Ok(Self::ExtFamily),
            0xe0f5_e1e2 => Ok(Self::Erofs),
            0x7371_7368 => Ok(Self::Squashfs),
            _ => Err(BAD),
        }
    }
}

/// Mount-root identity fields. The expected value must be supplied by
/// the separately trusted creator, not learned from the tree being inspected.
/// A copy of an observed value alone is data, not observation provenance.
/// UID/GID are in the observing userns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsRuntimeRootIdentity {
    pub mount_id: u64,
    pub device: u64,
    pub inode: u64,
    pub filesystem: NtsRuntimeFilesystem,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Node {
    mount_id: u64,
    filesystem: NtsRuntimeFilesystem,
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    size: u64,
    mtime: (i64, u32),
    ctime: (i64, u32),
    attrs: u64,
    root: bool,
}

fn check_node(
    n: Node,
    root: NtsRuntimeRootIdentity,
    kind: &NtsRuntimeEntryKind,
    is_root: bool,
) -> Checked<()> {
    if !unique(root.mount_id)
        || root.inode == 0
        || matches!(root.uid, NTS_RUN_UID | 65534 | u32::MAX)
        || matches!(root.gid, NTS_RUN_GID | 65534 | u32::MAX)
        || n.mount_id != root.mount_id
        || n.filesystem != root.filesystem
        || n.device != root.device
        || n.inode == 0
        || n.uid != root.uid
        || n.gid != root.gid
        || n.root != is_root
        || (is_root && n.inode != root.inode)
        || n.links == 0
        || n.mtime.1 >= 1_000_000_000
        || n.ctime.1 >= 1_000_000_000
    {
        return Err(BAD);
    }
    match kind {
        NtsRuntimeEntryKind::Directory if n.mode == 0o040555 => Ok(()),
        NtsRuntimeEntryKind::File { mode, bytes, .. }
            if n.mode == (0o100000 | mode) && n.links == 1 && n.size == *bytes =>
        {
            Ok(())
        }
        _ => Err(BAD),
    }
}

fn node(fd: impl AsFd, filesystem: NtsRuntimeFilesystem) -> Checked<Node> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let fields = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::NLINK
        | StatxFlags::INO
        | StatxFlags::SIZE
        | StatxFlags::MTIME
        | StatxFlags::CTIME
        | StatxFlags::from_bits_retain(MNT_ID_UNIQUE);
    let sx =
        statx(&fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, fields).map_err(|_| BAD)?;
    let flags = fstatvfs(&fd).map_err(|_| BAD)?.f_flag;
    let observed_fs = NtsRuntimeFilesystem::from_magic(
        u64::try_from(fstatfs(&fd).map_err(|_| BAD)?.f_type).map_err(|_| BAD)?,
    )?;
    let needed = StatVfsMountFlags::RDONLY | StatVfsMountFlags::NODEV | StatVfsMountFlags::NOSUID;
    if !flags.contains(needed)
        || flags.contains(StatVfsMountFlags::NOEXEC)
        || observed_fs != filesystem
        || fcntl_getfd(&fd).map_err(|_| BAD)? != FdFlags::CLOEXEC
        || !StatxFlags::from_bits_retain(sx.stx_mask).contains(fields)
        || !sx.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT)
        || sx.stx_attributes.contains(StatxAttributes::AUTOMOUNT)
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
        || u32::from(sx.stx_mode) != st.st_mode
        || sx.stx_uid != st.st_uid
        || sx.stx_gid != st.st_gid
        || u128::from(sx.stx_nlink) != u128::from(st.st_nlink)
        || u64::try_from(st.st_size).ok() != Some(sx.stx_size)
        || sx.stx_mtime.tv_sec != st.st_mtime
        || u128::from(sx.stx_mtime.tv_nsec) != u128::from(st.st_mtime_nsec)
        || sx.stx_ctime.tv_sec != st.st_ctime
        || u128::from(sx.stx_ctime.tv_nsec) != u128::from(st.st_ctime_nsec)
    {
        return Err(BAD);
    }
    Ok(Node {
        mount_id: sx.stx_mnt_id,
        filesystem: observed_fs,
        device: st.st_dev,
        inode: sx.stx_ino,
        uid: sx.stx_uid,
        gid: sx.stx_gid,
        mode: u32::from(sx.stx_mode),
        links: u64::from(sx.stx_nlink),
        size: sx.stx_size,
        mtime: (sx.stx_mtime.tv_sec, sx.stx_mtime.tv_nsec),
        ctime: (sx.stx_ctime.tv_sec, sx.stx_ctime.tv_nsec),
        attrs: sx.stx_attributes.bits(),
        root: sx.stx_attributes.contains(StatxAttributes::MOUNT_ROOT),
    })
}

// A historical root identity is derived only from matching actual root
// samples, not echoed from the independently supplied expected identity.
fn checked_observed_root(
    initial: Node,
    held: Node,
    fresh: Node,
    expected: NtsRuntimeRootIdentity,
) -> Checked<NtsRuntimeRootIdentity> {
    if initial != held || held != fresh {
        return Err(BAD);
    }
    check_node(held, expected, &NtsRuntimeEntryKind::Directory, true)?;
    Ok(NtsRuntimeRootIdentity {
        mount_id: fresh.mount_id,
        device: fresh.device,
        inode: fresh.inode,
        filesystem: fresh.filesystem,
        uid: fresh.uid,
        gid: fresh.gid,
    })
}

fn open_root(path: &str) -> Checked<OwnedFd> {
    if !path_valid(path) || path == "/" {
        return Err(BAD);
    }
    openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| BAD)
}
fn relative(parent: &OwnedFd, name: &str, flags: OFlags) -> Checked<OwnedFd> {
    openat2(
        parent,
        name,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)
}

fn open_child(
    dir: &OwnedFd,
    name: &str,
    root: NtsRuntimeRootIdentity,
    kind: &NtsRuntimeEntryKind,
) -> Checked<(OwnedFd, Node)> {
    // Metadata-only first. No unknown directory entry is opened. NODEV,
    // an independently qualified immutable backing and the narrow kernel
    // FS profile are preconditions, not consequences, of this observation.
    let metadata = relative(dir, name, OFlags::PATH)?;
    let n = node(&metadata, root.filesystem)?;
    check_node(n, root, kind, false)?;
    let flags = if matches!(kind, NtsRuntimeEntryKind::Directory) {
        OFlags::RDONLY | OFlags::DIRECTORY
    } else {
        OFlags::RDONLY | OFlags::NONBLOCK
    };
    let fd = relative(dir, name, flags)?;
    if node(&fd, root.filesystem)? != n || node(&metadata, root.filesystem)? != n {
        return Err(BAD);
    }
    Ok((fd, n))
}

type Listing = BTreeMap<String, (u64, FileType)>;

fn add_entry(list: &mut Listing, name: &[u8], inode: u64, kind: FileType) -> Checked<()> {
    let name = std::str::from_utf8(name).map_err(|_| BAD)?;
    if inode == 0
        || name.is_empty()
        || list.len() >= MAX_ENTRIES + 2
        || (!matches!(name, "." | "..") && !path_valid(&format!("/{name}")))
        || name.contains('/')
        || !matches!(kind, FileType::Directory | FileType::RegularFile)
        || list.insert(name.to_owned(), (inode, kind)).is_some()
    {
        return Err(BAD);
    }
    Ok(())
}
fn listing(dir: &OwnedFd, expected: Node, filesystem: NtsRuntimeFilesystem) -> Checked<Listing> {
    let fresh = relative(dir, ".", OFlags::RDONLY | OFlags::DIRECTORY)?;
    if node(&fresh, filesystem)? != expected {
        return Err(BAD);
    }
    let mut storage = vec![MaybeUninit::uninit(); DIRECTORY_BUFFER];
    let mut raw = RawDir::new(&fresh, &mut storage);
    let mut list = Listing::new();
    // RawDir returns None only after getdents64 returns zero. Each error,
    // unexpected entry, duplicate and count overflow rejects the sample.
    while let Some(entry) = raw.next() {
        let entry = entry.map_err(|_| BAD)?;
        add_entry(
            &mut list,
            entry.file_name().to_bytes(),
            entry.ino(),
            entry.file_type(),
        )?;
    }
    if node(&fresh, filesystem)? != expected {
        return Err(BAD);
    }
    Ok(list)
}

fn check_listing(
    mut seen: Listing,
    directory: Node,
    parent: Option<Node>,
    expected: &Listing,
) -> Checked<()> {
    if seen.remove(".") != Some((directory.inode, FileType::Directory))
        || !seen.remove("..").is_some_and(|(ino, typ)| {
            ino != 0 && typ == FileType::Directory && parent.is_none_or(|p| ino == p.inode)
        })
        || &seen != expected
    {
        return Err(BAD);
    }
    Ok(())
}

fn read_file(fd: &OwnedFd, size: u64) -> Checked<Vec<u8>> {
    let n = usize::try_from(size).map_err(|_| BAD)?;
    let mut bytes = vec![0; n];
    let mut offset = 0usize;
    while offset < n {
        let end = n.min(offset.saturating_add(MAX_READ));
        let read = pread(fd, &mut bytes[offset..end], offset as u64).map_err(|_| BAD)?;
        if read == 0 || read > end - offset {
            return Err(BAD);
        }
        offset = offset.checked_add(read).ok_or(BAD)?;
    }
    if pread(fd, &mut [0u8; 1], size).map_err(|_| BAD)? != 0 {
        return Err(BAD);
    }
    Ok(bytes)
}

struct Held {
    fd: OwnedFd,
    node: Node,
}
/// Observed pinned tree and ELF declarations only. Deliberately no method
/// yielding executable FDs or UTC/launch authorization. The bound root
/// observation is historical, not a fresh namespace, path or immutability proof.
///
/// The report is not cloneable:
/// ```compile_fail,E0277
/// use mipsorcu_orchestrator::native_nts_collector::runtime::observer::NtsRuntimeTreeInspection;
/// fn require_clone<T: Clone>() {}
/// require_clone::<NtsRuntimeTreeInspection>();
/// ```
/// Its held-object association cannot be replaced by a supplied root claim:
/// ```compile_fail,E0616
/// use mipsorcu_orchestrator::native_nts_collector::runtime::observer::{
///     NtsRuntimeRootIdentity, NtsRuntimeTreeInspection,
/// };
/// fn replace(report: &mut NtsRuntimeTreeInspection, root: NtsRuntimeRootIdentity) {
///     report.observed_root = root;
/// }
/// ```
pub struct NtsRuntimeTreeInspection {
    observed_root: NtsRuntimeRootIdentity,
    manifest: [u8; 32],
    entries: usize,
    elf: NtsElfClosureInspection,
    _held: BTreeMap<String, Held>,
}
impl NtsRuntimeTreeInspection {
    /// Root identity derived from the final verified held and fresh path
    /// samples. The root FD remains held with this report. Copying these
    /// fields carries no inspection provenance, nor does it prove any
    /// future path, namespace membership, or mount layout.
    pub fn observed_root(&self) -> &NtsRuntimeRootIdentity {
        &self.observed_root
    }

    pub fn manifest_digest(&self) -> &[u8; 32] {
        &self.manifest
    }
    pub fn entries(&self) -> usize {
        self.entries
    }
    pub fn elf(&self) -> &NtsElfClosureInspection {
        &self.elf
    }
}

impl PinnedNtsRuntimeManifest {
    /// Before ANY proc/dev/cmd overlays. All files are held, sampled twice
    /// and matched to independently pinned content, with fresh pathname
    /// checks; no extra files, nested mounts, links, mutable directory modes
    /// or visible xattrs. This is NOT a proof of global backing immutability,
    /// privilege exclusion or absence of inaccessible xattrs. The trusted
    /// mount creator must prove those independently; no caller is wired.
    pub fn inspect_pre_overlay_tree(
        &self,
        path: &str,
        root: NtsRuntimeRootIdentity,
    ) -> Checked<NtsRuntimeTreeInspection> {
        let mut held = BTreeMap::<String, Held>::new();
        let mut inodes = BTreeSet::new();
        let mut expected = BTreeMap::<String, Listing>::new();
        let mut elf_files = BTreeMap::<String, Vec<u8>>::new();
        let daemon = format!("{}/chronyd", self.collector_root);
        let client = format!("{}/chronyc", self.collector_root);
        for e in &self.entries {
            let (fd, n) = if let Some(p) = parent(&e.path) {
                let parent_fd = &held.get(p).ok_or(BAD)?.fd;
                open_child(
                    parent_fd,
                    e.path.rsplit('/').next().ok_or(BAD)?,
                    root,
                    &e.kind,
                )?
            } else {
                let fd = open_root(path)?;
                let n = node(&fd, root.filesystem)?;
                check_node(n, root, &e.kind, true)?;
                (fd, n)
            };
            if !inodes.insert(n.inode) || flistxattr_query(&fd).map_err(|_| BAD)? != 0 {
                return Err(BAD);
            }
            let typ = match e.kind {
                NtsRuntimeEntryKind::Directory => {
                    expected.entry(e.path.clone()).or_default();
                    FileType::Directory
                }
                NtsRuntimeEntryKind::File { mode, bytes, .. } => {
                    let data = read_file(&fd, bytes)?;
                    self.check_file_bytes(&e.path, mode, &data)?;
                    if e.path == daemon
                        || e.path == client
                        || e.path == self.arch.interpreter()
                        || e.path.starts_with(self.arch.library_dir())
                    {
                        elf_files.insert(e.path.clone(), data);
                    }
                    FileType::RegularFile
                }
            };
            if let Some(p) = parent(&e.path) {
                add_entry(
                    expected.get_mut(p).ok_or(BAD)?,
                    e.path.rsplit('/').next().ok_or(BAD)?.as_bytes(),
                    n.inode,
                    typ,
                )?;
            }
            if node(&fd, root.filesystem)? != n {
                return Err(BAD);
            }
            held.insert(e.path.clone(), Held { fd, node: n });
        }
        let inputs: Vec<_> = elf_files
            .iter()
            .map(|(path, bytes)| NtsElfInput { path, bytes })
            .collect();
        let elf = self.inspect_elf_closure(&inputs)?;
        // Two complete directory traversals and another complete content
        // pass. Holding all original FDs excludes inode reuse during the
        // observation; each pathname is freshly resolved from its held
        // parent. No assertion of an atomic filesystem snapshot is made.
        for pass in 0..2 {
            for e in &self.entries {
                let h = held.get(&e.path).ok_or(BAD)?;
                let (fresh, n) = if let Some(p) = parent(&e.path) {
                    open_child(
                        &held.get(p).ok_or(BAD)?.fd,
                        e.path.rsplit('/').next().ok_or(BAD)?,
                        root,
                        &e.kind,
                    )?
                } else {
                    let fd = open_root(path)?;
                    let n = node(&fd, root.filesystem)?;
                    check_node(n, root, &e.kind, true)?;
                    (fd, n)
                };
                if n != h.node
                    || node(&h.fd, root.filesystem)? != h.node
                    || flistxattr_query(&fresh).map_err(|_| BAD)? != 0
                {
                    return Err(BAD);
                }
                match e.kind {
                    NtsRuntimeEntryKind::Directory => {
                        check_listing(
                            listing(&fresh, n, root.filesystem)?,
                            n,
                            parent(&e.path).and_then(|p| held.get(p)).map(|p| p.node),
                            expected.get(&e.path).ok_or(BAD)?,
                        )?;
                    }
                    NtsRuntimeEntryKind::File { mode, bytes, .. } if pass == 0 => {
                        self.check_file_bytes(&e.path, mode, &read_file(&fresh, bytes)?)?;
                    }
                    _ => (),
                }
                if node(&fresh, root.filesystem)? != n || node(&h.fd, root.filesystem)? != n {
                    return Err(BAD);
                }
            }
        }
        let held_root = held.get("/").ok_or(BAD)?;
        let observed_root = checked_observed_root(
            held_root.node,
            node(&held_root.fd, root.filesystem)?,
            node(open_root(path)?, root.filesystem)?,
            root,
        )?;
        Ok(NtsRuntimeTreeInspection {
            observed_root,
            manifest: self.digest,
            entries: held.len(),
            elf,
            _held: held,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> NtsRuntimeRootIdentity {
        NtsRuntimeRootIdentity {
            mount_id: (1 << 31) + 99,
            device: 42,
            inode: 2,
            filesystem: NtsRuntimeFilesystem::Erofs,
            uid: 0,
            gid: 0,
        }
    }
    fn directory() -> Node {
        Node {
            mount_id: (1 << 31) + 99,
            filesystem: NtsRuntimeFilesystem::Erofs,
            device: 42,
            inode: 2,
            mode: 0o040555,
            uid: 0,
            gid: 0,
            links: 2,
            size: 4096,
            mtime: (1, 0),
            ctime: (1, 0),
            attrs: 0,
            root: true,
        }
    }
    #[test]
    fn native_nts_runtime_root_and_file_metadata_are_exact() {
        let n = directory();
        let r = root();
        check_node(n, r, &NtsRuntimeEntryKind::Directory, true).unwrap();
        for unauthorized in [NTS_RUN_UID, 65534, u32::MAX] {
            let matched = Node {
                uid: unauthorized,
                ..n
            };
            assert!(
                check_node(
                    matched,
                    NtsRuntimeRootIdentity {
                        uid: unauthorized,
                        ..r
                    },
                    &NtsRuntimeEntryKind::Directory,
                    true
                )
                .is_err()
            );
        }
        for bad in [
            Node {
                mount_id: (1 << 31) + 98,
                ..n
            },
            Node { device: 41, ..n },
            Node { inode: 3, ..n },
            Node { root: false, ..n },
            Node {
                mode: 0o040755,
                ..n
            },
            Node { uid: 10001, ..n },
            Node { gid: 10001, ..n },
            Node { links: 0, ..n },
            Node {
                mtime: (1, 1_000_000_000),
                ..n
            },
        ] {
            assert!(check_node(bad, r, &NtsRuntimeEntryKind::Directory, true).is_err());
        }
        let k = NtsRuntimeEntryKind::File {
            mode: 0o444,
            bytes: 5,
            sha3: [1; 32],
        };
        let f = Node {
            inode: 3,
            mode: 0o100444,
            links: 1,
            size: 5,
            root: false,
            ..n
        };
        check_node(f, r, &k, false).unwrap();
        for bad in [
            Node { links: 2, ..f },
            Node { size: 6, ..f },
            Node {
                mode: 0o120777,
                ..f
            },
            Node {
                mode: 0o020444,
                ..f
            },
            Node {
                mode: 0o104444,
                ..f
            },
            Node { root: true, ..f },
            Node {
                mount_id: (1 << 31) + 100,
                ..f
            },
        ] {
            assert!(check_node(bad, r, &k, false).is_err());
        }
    }
    #[test]
    fn native_nts_runtime_report_root_matches_all_three_actual_samples() {
        let n = directory();
        let r = root();
        assert_eq!(checked_observed_root(n, n, n, r).unwrap(), r);
        for (magic, filesystem) in [
            (0xef53, NtsRuntimeFilesystem::ExtFamily),
            (0xe0f5_e1e2, NtsRuntimeFilesystem::Erofs),
            (0x7371_7368, NtsRuntimeFilesystem::Squashfs),
        ] {
            assert_eq!(NtsRuntimeFilesystem::from_magic(magic).unwrap(), filesystem);
            let changed = Node { filesystem, ..n };
            let expected = NtsRuntimeRootIdentity { filesystem, ..r };
            assert_eq!(
                checked_observed_root(changed, changed, changed, expected).unwrap(),
                expected
            );
        }
        assert!(NtsRuntimeFilesystem::from_magic(0).is_err());
        for bad_id in [0, 99, 1 << 31, u64::MAX] {
            let same_bad = Node {
                mount_id: bad_id,
                ..n
            };
            let same_claim = NtsRuntimeRootIdentity {
                mount_id: bad_id,
                ..r
            };
            assert!(checked_observed_root(same_bad, same_bad, same_bad, same_claim).is_err());
        }
        for bad in [
            Node {
                mount_id: n.mount_id + 1,
                ..n
            },
            Node {
                device: n.device + 1,
                ..n
            },
            Node {
                inode: n.inode + 1,
                ..n
            },
            Node {
                filesystem: NtsRuntimeFilesystem::Squashfs,
                ..n
            },
            Node {
                uid: n.uid + 1,
                ..n
            },
            Node {
                gid: n.gid + 1,
                ..n
            },
            Node { root: false, ..n },
            Node {
                mode: 0o040755,
                ..n
            },
            Node { links: 0, ..n },
            Node { ctime: (2, 0), ..n },
        ] {
            assert!(checked_observed_root(bad, n, n, r).is_err());
            assert!(checked_observed_root(n, bad, n, r).is_err());
            assert!(checked_observed_root(n, n, bad, r).is_err());
        }
        for wrong in [
            NtsRuntimeRootIdentity {
                mount_id: r.mount_id + 1,
                ..r
            },
            NtsRuntimeRootIdentity {
                device: r.device + 1,
                ..r
            },
            NtsRuntimeRootIdentity {
                inode: r.inode + 1,
                ..r
            },
            NtsRuntimeRootIdentity {
                filesystem: NtsRuntimeFilesystem::ExtFamily,
                ..r
            },
            NtsRuntimeRootIdentity {
                uid: r.uid + 1,
                ..r
            },
            NtsRuntimeRootIdentity {
                gid: r.gid + 1,
                ..r
            },
        ] {
            assert!(checked_observed_root(n, n, n, wrong).is_err());
        }
    }
    #[test]
    fn native_nts_runtime_listing_cannot_hide_unknown_entries() {
        let n = directory();
        let mut e = Listing::new();
        add_entry(&mut e, b"file", 4, FileType::RegularFile).unwrap();
        let mut seen = e.clone();
        add_entry(&mut seen, b".", 2, FileType::Directory).unwrap();
        add_entry(&mut seen, b"..", 2, FileType::Directory).unwrap();
        check_listing(seen.clone(), n, None, &e).unwrap();
        for (name, kind) in [
            (b"file".as_slice(), FileType::RegularFile),
            (b"bad/path", FileType::RegularFile),
            (b"", FileType::RegularFile),
            (b"\xff", FileType::RegularFile),
            (b"link", FileType::Symlink),
            (b"unknown", FileType::Unknown),
            (b"fifo", FileType::Fifo),
        ] {
            assert!(add_entry(&mut seen.clone(), name, 5, kind).is_err());
        }
        for bad in [
            Listing::from([(".".into(), (2, FileType::Directory))]),
            {
                let mut s = seen.clone();
                s.insert("extra".into(), (5, FileType::RegularFile));
                s
            },
            {
                let mut s = seen.clone();
                s.insert("file".into(), (6, FileType::RegularFile));
                s
            },
            {
                let mut s = seen.clone();
                s.remove("file");
                s
            },
            {
                let mut s = seen.clone();
                s.insert("..".into(), (3, FileType::Directory));
                s
            },
        ] {
            assert!(check_listing(bad, n, Some(n), &e).is_err());
        }
    }
}
