//! Held read-only observations of the guest command directory. This does
//! not mint a launch/stop/diagnostic authorization or contact a socket.
//! A trusted launcher must independently establish the original guest
//! mount/user namespace, root and cmd handles, exact mount layout and
//! exclusive process/FD ownership before using these observations.
//!
//! Retain pathname O_PATH FDs alongside fresh opens to detect replacement.
//! They hold VFS dentries/mounts, not a socket communication FD; never
//! connect, duplicate a daemon socket FD, unlink or clean an entry.

use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{
        AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, StatVfsMountFlags, StatxAttributes,
        StatxFlags, fstat, fstatfs, fstatvfs, makedev, openat2, statx,
    },
};

use super::{
    COMMAND_NAME, DIRECTORY, EmptyCommandDirectory, IdleCommandDirectory, NtsCommandEntry,
    NtsCommandNode, NtsCommandObservation, NtsCommandScopeError,
};
use crate::native_nts_collector::NtsCollectorPlan;

type Checked<T> = Result<T, NtsCommandScopeError>;
const BAD: NtsCommandScopeError = NtsCommandScopeError::IdentityChanged;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const GETDENTS_BUFFER: usize = 4096;
const TMPFS_END_OFFSET: i64 = 0x7fff_ffff;
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use rustix::fd::AsRawFd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldNode {
    node: NtsCommandNode,
    mount_root: bool,
}

fn node(fd: impl AsFd) -> Checked<HeldNode> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let fields = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::NLINK
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::INO
        | StatxFlags::from_bits_retain(STATX_MNT_ID_UNIQUE);
    let sx =
        statx(&fd, "", AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT, fields).map_err(|_| BAD)?;
    let mount_root = StatxAttributes::MOUNT_ROOT;
    if !StatxFlags::from_bits_retain(sx.stx_mask).contains(fields)
        || !sx.stx_attributes_mask.contains(mount_root)
        || sx.stx_ino == 0
        || sx.stx_mnt_id == 0
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
        || u64::from(sx.stx_mode) != u64::from(st.st_mode)
        || sx.stx_uid != st.st_uid
        || sx.stx_gid != st.st_gid
        || u128::from(sx.stx_nlink) != u128::from(st.st_nlink)
    {
        return Err(BAD);
    }
    Ok(HeldNode {
        node: NtsCommandNode {
            device: st.st_dev,
            inode: sx.stx_ino,
            mount_id: sx.stx_mnt_id,
            uid: sx.stx_uid,
            gid: sx.stx_gid,
            mode: u32::from(sx.stx_mode),
            links: u64::from(sx.stx_nlink),
        },
        mount_root: sx.stx_attributes.contains(mount_root),
    })
}

fn read_only(fd: impl AsFd) -> Checked<bool> {
    Ok(fstatvfs(fd)
        .map_err(|_| BAD)?
        .f_flag
        .contains(StatVfsMountFlags::RDONLY))
}

fn require_tmpfs(fd: impl AsFd) -> Checked<()> {
    if u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(TMPFS_MAGIC) {
        return Err(BAD);
    }
    Ok(())
}

fn open_root(path: &str) -> Checked<OwnedFd> {
    // The trusted plan is absolute and lexical. The fixed root may cross
    // mount boundaries; identity is compared with its original held handle.
    openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| BAD)
}

fn open_command(root: &OwnedFd) -> Checked<OwnedFd> {
    // cmd is the single intentional writable mount boundary. NO_XDEV here
    // would reject the qualified layout. Only this fixed child is allowed,
    // and the original separate mount ID/root and tmpfs are checked.
    openat2(
        root,
        "cmd",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|_| BAD)
}

fn open_socket(command: &OwnedFd) -> Checked<OwnedFd> {
    // O_PATH is metadata-only, unlike opening/duplicating a socket FD.
    // NO_XDEV excludes a bind mount over the expected pathname. Omitting
    // NOFOLLOW makes NO_SYMLINKS reject the final symlink too; exact
    // socket-mode checks still apply independently.
    openat2(
        command,
        COMMAND_NAME,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)
}

fn validate_layout(
    root: HeldNode,
    command: HeldNode,
    root_ro: bool,
    command_ro: bool,
) -> Checked<()> {
    if root.node.mode & 0o170000 != DIRECTORY
        || root.node.mode & 0o022 != 0
        || root.node.links == 0
        || root.node.mount_id == command.node.mount_id
        || (root.node.device == command.node.device && root.node.inode == command.node.inode)
        || command.node.links != 2
        || !command.mount_root
        || !root_ro
        || command_ro
    {
        return Err(BAD);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Listing {
    dot: bool,
    parent: bool,
    socket: Option<u64>,
}

impl Listing {
    fn accept(
        &mut self,
        name: &[u8],
        inode: u64,
        kind: FileType,
        directory_inode: u64,
    ) -> Checked<()> {
        if inode == 0 {
            return Err(BAD);
        }
        match name {
            b"." if !self.dot
                && !self.parent
                && self.socket.is_none()
                && kind == FileType::Directory
                && inode == directory_inode =>
            {
                self.dot = true
            }
            b".."
                if self.dot
                    && !self.parent
                    && self.socket.is_none()
                    && kind == FileType::Directory
                    && inode == directory_inode =>
            {
                self.parent = true
            }
            b"chronyd.sock"
                if self.dot && self.parent && self.socket.is_none() && kind == FileType::Socket =>
            {
                self.socket = Some(inode)
            }
            _ => return Err(NtsCommandScopeError::UnexpectedEntries),
        }
        Ok(())
    }

    fn finish(self) -> Checked<Option<u64>> {
        if !self.dot || !self.parent {
            return Err(BAD);
        }
        Ok(self.socket)
    }
}

// Linux 6.18 getdents64 fills native-endian linux_dirent64 records:
// u64 d_ino, i64 d_off, u16 d_reclen, u8 d_type, NUL-terminated d_name,
// and alignment padding. Only tmpfs's exact terminal offset S32_MAX is
// accepted for the last record; this proves that the data-bearing call
// reached tmpfs's end under its per-call iteration lock, not that another
// actor could not modify it afterwards.
fn parse_batch(batch: &[u8], directory_inode: u64) -> Checked<Option<u64>> {
    if batch.is_empty() || batch.len() > GETDENTS_BUFFER {
        return Err(BAD);
    }
    let mut list = Listing::default();
    let mut offset = 0usize;
    let mut last_cookie = None;
    while offset < batch.len() {
        let remaining = batch.get(offset..).ok_or(BAD)?;
        if remaining.len() < 24 {
            return Err(BAD);
        }
        let ino = u64::from_ne_bytes(remaining[0..8].try_into().map_err(|_| BAD)?);
        let cookie = i64::from_ne_bytes(remaining[8..16].try_into().map_err(|_| BAD)?);
        let length = usize::from(u16::from_ne_bytes(
            remaining[16..18].try_into().map_err(|_| BAD)?,
        ));
        if length < 24
            || !length.is_multiple_of(8)
            || length > remaining.len()
            || cookie <= 0
            || cookie > TMPFS_END_OFFSET
            || last_cookie == Some(TMPFS_END_OFFSET)
        {
            return Err(BAD);
        }
        let kind = match remaining[18] {
            libc::DT_DIR => FileType::Directory,
            libc::DT_SOCK => FileType::Socket,
            _ => return Err(BAD),
        };
        let name_field = remaining.get(19..length).ok_or(BAD)?;
        let name_end = name_field.iter().position(|byte| *byte == 0).ok_or(BAD)?;
        if name_end == 0 || name_end > 255 || length != (19 + name_end + 1).next_multiple_of(8) {
            return Err(BAD);
        }
        let name = &name_field[..name_end];
        // dir_emit_dots and tmpfs offset allocation fix these positions.
        // Require the exact next-position class for every expected entry.
        match name {
            b"." if cookie == 1 => {}
            b".." if (3..=TMPFS_END_OFFSET).contains(&cookie) => {}
            b"chronyd.sock" if cookie == TMPFS_END_OFFSET => {}
            _ => return Err(BAD),
        }
        // Kernel d_name padding is not promised to be initialized/zero;
        // the buffer starts initialized and only the first NUL bounds name.
        list.accept(name, ino, kind, directory_inode)?;
        offset = offset.checked_add(length).ok_or(BAD)?;
        last_cookie = Some(cookie);
    }
    if offset != batch.len() || last_cookie != Some(TMPFS_END_OFFSET) {
        return Err(BAD);
    }
    list.finish()
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn read_batch(fd: &OwnedFd, buffer: &mut [u8; GETDENTS_BUFFER]) -> Checked<usize> {
    // SAFETY: fixed Linux getdents64 syscall, held live directory FD;
    // initialized writable buffer valid for exactly its advertised size,
    // no retained pointer. Only this bounded read-only operation is
    // exposed; every negative return rejects and no syscall is retried.
    let count = unsafe {
        libc::syscall(
            libc::SYS_getdents64,
            fd.as_raw_fd(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    let count = usize::try_from(count).map_err(|_| BAD)?;
    if count > buffer.len() {
        return Err(BAD);
    }
    Ok(count)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn read_batch(_fd: &OwnedFd, _buffer: &mut [u8; GETDENTS_BUFFER]) -> Checked<usize> {
    Err(BAD)
}

fn list(command: &OwnedFd, expected: HeldNode) -> Checked<Option<u64>> {
    let scan = openat2(
        command,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)?;
    if node(&scan)? != expected {
        return Err(BAD);
    }
    // New independent file description, offset zero. The first and only
    // data-bearing call must contain the entire expected list and the
    // qualified tmpfs terminal offset; a second call must return true EOF.
    // RawDir hides batch boundaries, and Dir also masks getdents ENOENT.
    let mut buffer = [0xff; GETDENTS_BUFFER];
    let n = read_batch(&scan, &mut buffer)?;
    let result = parse_batch(&buffer[..n], expected.node.inode)?;
    if read_batch(&scan, &mut buffer)? != 0 || node(&scan)? != expected {
        return Err(BAD);
    }
    Ok(result)
}

struct HeldLayout {
    root_path: String,
    authority_digest: [u8; 32],
    root: OwnedFd,
    command: OwnedFd,
    root_node: HeldNode,
    command_node: HeldNode,
}
impl HeldLayout {
    fn recheck(&self) -> Checked<OwnedFd> {
        if node(&self.root)? != self.root_node || node(&self.command)? != self.command_node {
            return Err(BAD);
        }
        validate_layout(
            self.root_node,
            self.command_node,
            read_only(&self.root)?,
            read_only(&self.command)?,
        )?;
        require_tmpfs(&self.command)?;
        let fresh_root = open_root(&self.root_path)?;
        let fresh_command = open_command(&fresh_root)?;
        if node(&fresh_root)? != self.root_node || node(&fresh_command)? != self.command_node {
            return Err(BAD);
        }
        validate_layout(
            self.root_node,
            self.command_node,
            read_only(&fresh_root)?,
            read_only(&fresh_command)?,
        )?;
        require_tmpfs(&fresh_command)?;
        Ok(fresh_command)
    }
    fn prove_empty(&self) -> Checked<EmptyCommandDirectory> {
        for _ in 0..2 {
            let fresh = self.recheck()?;
            if list(&fresh, self.command_node)?.is_some() {
                return Err(NtsCommandScopeError::UnexpectedEntries);
            }
        }
        self.recheck()?;
        // Construct the pure empty token only after both complete observed
        // listings reached real EOF and the underlying identity was stable.
        EmptyCommandDirectory::check(NtsCommandObservation {
            directory: self.command_node.node,
            entries: &[],
        })
    }
}

/// Holds the original launch handles. Neither an observation nor successful
/// metadata comparison establishes that no other actor can change the
/// directory; only the separate exclusive-scope checks establish that.
/// The initial profile explicitly requires a separate writable tmpfs cmd.
pub struct NtsHeldCommandDirectory {
    layout: HeldLayout,
    empty: EmptyCommandDirectory,
}

impl NtsHeldCommandDirectory {
    /// Original guest handles and metadata pins must be independently
    /// acquired by the launcher, not derived from caller-supplied names or
    /// from the same fresh sample. This constructor only checks metadata.
    pub fn capture(
        plan: &NtsCollectorPlan,
        root: OwnedFd,
        command: OwnedFd,
        expected_root: NtsCommandNode,
        expected_command: NtsCommandNode,
    ) -> Checked<Self> {
        let root_path = plan
            .command_dir()
            .strip_suffix("/cmd")
            .ok_or(BAD)?
            .to_owned();
        let root_node = node(&root)?;
        let command_node = node(&command)?;
        if root_node.node != expected_root || command_node.node != expected_command {
            return Err(BAD);
        }
        let layout = HeldLayout {
            root_path,
            authority_digest: *plan.authority_digest(),
            root,
            command,
            root_node,
            command_node,
        };
        let empty = layout.prove_empty()?;
        Ok(Self { layout, empty })
    }

    fn sample_idle(&self) -> Checked<(IdleCommandDirectory, OwnedFd)> {
        let fresh = self.layout.recheck()?;
        let listed = list(&fresh, self.layout.command_node)?
            .ok_or(NtsCommandScopeError::UnexpectedEntries)?;
        let socket = open_socket(&fresh)?;
        let socket_node = node(&socket)?;
        if socket_node.mount_root || socket_node.node.inode != listed {
            return Err(BAD);
        }
        let entries = [NtsCommandEntry {
            name: COMMAND_NAME,
            node: socket_node.node,
        }];
        let idle = self.empty.check_idle(NtsCommandObservation {
            directory: self.layout.command_node.node,
            entries: &entries,
        })?;
        let after = self.layout.recheck()?;
        if list(&after, self.layout.command_node)? != Some(listed)
            || node(open_socket(&after)?)? != socket_node
            || node(&socket)? != socket_node
        {
            return Err(BAD);
        }
        self.layout.recheck()?;
        Ok((idle, socket))
    }

    pub fn observe_idle(&self) -> Checked<NtsHeldIdleSocket<'_>> {
        let (idle, socket) = self.sample_idle()?;
        Ok(NtsHeldIdleSocket {
            directory: self,
            idle,
            socket,
        })
    }

    /// Supplementary empty metadata only. The actual process/cgroup stop
    /// needs a separate proof; this function never removes residual paths.
    pub fn check_empty_after_stop(&self) -> Checked<()> {
        if self.layout.prove_empty()? != self.empty {
            return Err(BAD);
        }
        Ok(())
    }
}

/// Holds the pathname object, not the daemon's sockfs descriptor. The
/// returned pure idle observation must still be bound to UNIX_DIAG and the
/// original live daemon. No method opens a connected socket.
pub struct NtsHeldIdleSocket<'a> {
    directory: &'a NtsHeldCommandDirectory,
    idle: IdleCommandDirectory,
    socket: OwnedFd,
}

impl NtsHeldIdleSocket<'_> {
    pub(crate) fn recheck_for_plan(
        &self,
        plan: &NtsCollectorPlan,
    ) -> Checked<IdleCommandDirectory> {
        if plan.authority_digest() != &self.directory.layout.authority_digest
            || plan.command_dir().strip_suffix("/cmd")
                != Some(self.directory.layout.root_path.as_str())
        {
            return Err(BAD);
        }
        self.recheck()
    }
    pub fn recheck(&self) -> Checked<IdleCommandDirectory> {
        let (later, fresh) = self.directory.sample_idle()?;
        if later != self.idle
            || node(&fresh)? != node(&self.socket)?
            || node(&self.socket)?.node != self.idle.pathname_node()
        {
            return Err(BAD);
        }
        Ok(later)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_requires_exact_dots_and_at_most_one_socket() {
        let mut l = Listing::default();
        assert!(l.finish().is_err());
        assert!(l.accept(b".", 9, FileType::Directory, 8).is_err());
        l.accept(b".", 8, FileType::Directory, 8).unwrap();
        assert!(l.accept(b".", 8, FileType::Directory, 8).is_err());
        assert!(l.accept(b"..", 1, FileType::Directory, 8).is_err());
        l.accept(b"..", 8, FileType::Directory, 8).unwrap();
        assert_eq!(l.finish(), Ok(None));
        for (name, ino, kind) in [
            (b"chronyd.sock".as_slice(), 0, FileType::Socket),
            (b"chronyd.sock".as_slice(), 9, FileType::Symlink),
            (b"chronyc.123".as_slice(), 9, FileType::Directory),
            (b"\xff".as_slice(), 9, FileType::Socket),
        ] {
            assert!(l.accept(name, ino, kind, 8).is_err());
        }
        l.accept(b"chronyd.sock", 9, FileType::Socket, 8).unwrap();
        assert_eq!(l.finish(), Ok(Some(9)));
        assert!(l.accept(b"chronyd.sock", 10, FileType::Socket, 8).is_err());
    }
    #[test]
    fn layout_requires_separate_writable_mount_and_readonly_parent() {
        let root = HeldNode {
            node: NtsCommandNode {
                device: 31,
                inode: 1,
                mount_id: 11,
                uid: 0,
                gid: 0,
                mode: DIRECTORY | 0o755,
                links: 2,
            },
            mount_root: true,
        };
        let cmd = HeldNode {
            node: NtsCommandNode {
                device: 32,
                inode: 1,
                mount_id: 12,
                uid: 10001,
                gid: 10001,
                mode: DIRECTORY | 0o700,
                links: 2,
            },
            mount_root: true,
        };
        assert!(validate_layout(root, cmd, true, false).is_ok());
        assert!(validate_layout(root, cmd, false, false).is_err());
        assert!(validate_layout(root, cmd, true, true).is_err());
        assert!(
            validate_layout(
                root,
                HeldNode {
                    mount_root: false,
                    ..cmd
                },
                true,
                false
            )
            .is_err()
        );
        let alias = HeldNode {
            node: NtsCommandNode {
                mount_id: 11,
                ..cmd.node
            },
            ..cmd
        };
        assert!(validate_layout(root, alias, true, false).is_err());
        let writable = HeldNode {
            node: NtsCommandNode {
                mode: DIRECTORY | 0o777,
                ..root.node
            },
            ..root
        };
        assert!(validate_layout(writable, cmd, true, false).is_err());
    }
    fn record(ino: u64, cookie: i64, kind: u8, name: &[u8]) -> Vec<u8> {
        let length = (19 + name.len() + 1 + 7) & !7;
        let mut result = vec![0xa5; length];
        result[0..8].copy_from_slice(&ino.to_ne_bytes());
        result[8..16].copy_from_slice(&cookie.to_ne_bytes());
        result[16..18].copy_from_slice(&(length as u16).to_ne_bytes());
        result[18] = kind;
        result[19..19 + name.len()].copy_from_slice(name);
        result[19 + name.len()] = 0;
        result
    }

    #[test]
    fn batch_parser_requires_single_complete_tmpfs_terminal_batch() {
        let mut empty = record(8, 1, libc::DT_DIR, b".");
        empty.extend(record(8, TMPFS_END_OFFSET, libc::DT_DIR, b".."));
        assert_eq!(parse_batch(&empty, 8), Ok(None));
        let mut idle = record(8, 1, libc::DT_DIR, b".");
        idle.extend(record(8, 3, libc::DT_DIR, b".."));
        idle.extend(record(9, TMPFS_END_OFFSET, libc::DT_SOCK, b"chronyd.sock"));
        assert_eq!(parse_batch(&idle, 8), Ok(Some(9)));
        let mut partial = idle.clone();
        partial.truncate(partial.len() - 32);
        assert!(parse_batch(&partial, 8).is_err());
        let mut bad = idle.clone();
        bad[16..18].copy_from_slice(&0u16.to_ne_bytes());
        assert!(parse_batch(&bad, 8).is_err());
        let mut bad = idle.clone();
        bad[16..18].copy_from_slice(&25u16.to_ne_bytes());
        assert!(parse_batch(&bad, 8).is_err());
        let mut bad = empty.clone();
        bad[8..16].copy_from_slice(&TMPFS_END_OFFSET.to_ne_bytes());
        assert!(parse_batch(&bad, 8).is_err());
        // Use structurally correct record with symlink instead to avoid
        // relying on a particular padding offset in this negative.
        let mut link = record(8, 1, libc::DT_DIR, b".");
        link.extend(record(8, 3, libc::DT_DIR, b".."));
        link.extend(record(9, TMPFS_END_OFFSET, libc::DT_LNK, b"chronyd.sock"));
        assert!(parse_batch(&link, 8).is_err());
        let mut no_end = record(8, 1, libc::DT_DIR, b".");
        no_end.extend(record(8, 2, libc::DT_DIR, b".."));
        assert!(parse_batch(&no_end, 8).is_err());
        let mut wrong_parent = record(8, 1, libc::DT_DIR, b".");
        wrong_parent.extend(record(7, TMPFS_END_OFFSET, libc::DT_DIR, b".."));
        assert!(parse_batch(&wrong_parent, 8).is_err());
    }
    #[test]
    fn batch_parser_rejects_wrong_record_geometry_names_and_offsets() {
        let first = record(8, 1, libc::DT_DIR, b".");
        let parent = record(8, TMPFS_END_OFFSET, libc::DT_DIR, b"..");
        let mut good = first.clone();
        good.extend(parent.clone());
        let mut variants = Vec::new();

        let mut long = good.clone();
        long[16..18].copy_from_slice(&32u16.to_ne_bytes());
        variants.push(long);
        let mut oversized = good.clone();
        oversized[16..18].copy_from_slice(&u16::MAX.to_ne_bytes());
        variants.push(oversized);
        let mut no_nul = good.clone();
        no_nul[19..24].fill(b'x');
        variants.push(no_nul);
        let mut wrong_inode = good.clone();
        wrong_inode[0..8].copy_from_slice(&9u64.to_ne_bytes());
        variants.push(wrong_inode);
        let mut wrong_offset = good.clone();
        wrong_offset[8..16].copy_from_slice(&2i64.to_ne_bytes());
        variants.push(wrong_offset);
        let mut wrong_type = good.clone();
        wrong_type[18] = libc::DT_UNKNOWN;
        variants.push(wrong_type);
        let mut trailing = good.clone();
        trailing.push(0);
        variants.push(trailing);
        let mut extra = first.clone();
        extra.extend(record(8, 3, libc::DT_DIR, b".."));
        extra.extend(record(9, 4, libc::DT_SOCK, b"chronyd.sock"));
        extra.extend(record(10, TMPFS_END_OFFSET, libc::DT_SOCK, b"unexpected"));
        variants.push(extra);
        let mut empty_name = first.clone();
        empty_name.extend(record(8, TMPFS_END_OFFSET, libc::DT_DIR, b""));
        variants.push(empty_name);
        let mut negative_offset = good.clone();
        negative_offset[8..16].copy_from_slice(&(-1i64).to_ne_bytes());
        variants.push(negative_offset);
        let mut bad_inode = first.clone();
        bad_inode.extend(record(8, 3, libc::DT_DIR, b".."));
        bad_inode.extend(record(0, TMPFS_END_OFFSET, libc::DT_SOCK, b"chronyd.sock"));
        variants.push(bad_inode);
        for variant in variants {
            assert!(parse_batch(&variant, 8).is_err());
        }
    }
}
