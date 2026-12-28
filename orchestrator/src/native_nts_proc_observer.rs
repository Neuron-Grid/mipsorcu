//! Bounded read-only procfs observations from a held, launcher-supplied pidfd.
//! No launch, namespace entry, socket duplication, netlink request, or stop
//! authority. Only use inside the independently qualified private scope.
//! A trusted launcher must retain the original clone-time pidfd, pinned
//! executable and exclusive process scope. Numeric PID discovery is not a
//! substitute. FD scans are not atomic; the socket cookie remains essential.

use std::{collections::BTreeSet, fs::File, io::Read, os::fd::AsRawFd};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::{AsFd, OwnedFd},
    fs::{
        AtFlags, CWD, Dir, Mode, OFlags, ResolveFlags, StatxFlags, fstat, fstatfs, makedev, openat,
        openat2, readlinkat, statx,
    },
    process::getpid,
};

use crate::{
    native_nts_collector::{NTS_RUN_GID, NTS_RUN_UID, NtsCollectorPlan},
    native_nts_command_scope::IdleCommandDirectory,
    native_nts_socket_identity::{
        InvalidNtsSocketIdentity, NtsDaemonIdentity, NtsDaemonSocketObservation,
        NtsNamespaceIdentity, NtsSocketCandidate, NtsSocketFdObservation,
    },
};

const PROC_MAGIC: u64 = 0x9fa0;
const PIDFS_MAGIC: u64 = 0x50494446;
const NSFS_MAGIC: u64 = 0x6e736673;
const MAX_BYTES: usize = 64 * 1024;
const MAX_FDS: usize = 256;
const NS_NAMES: [&str; 4] = ["pid", "net", "mnt", "user"];

type Checked<T> = Result<T, InvalidNtsSocketIdentity>;
const BAD: InvalidNtsSocketIdentity = InvalidNtsSocketIdentity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    mount_id: u64,
}

fn identity(fd: impl AsFd) -> Checked<FileIdentity> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let sx = statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )
    .map_err(|_| BAD)?;
    let mask = StatxFlags::from_bits_retain(sx.stx_mask);
    if !mask.contains(StatxFlags::INO | StatxFlags::MNT_ID)
        || sx.stx_ino == 0
        || sx.stx_mnt_id == 0
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
    {
        return Err(BAD);
    }
    Ok(FileIdentity {
        device: st.st_dev,
        inode: st.st_ino,
        mount_id: sx.stx_mnt_id,
    })
}

fn fs_kind(fd: impl AsFd, expected: u64) -> Checked<()> {
    if u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(expected) {
        return Err(BAD);
    }
    Ok(())
}

fn open_child(dir: impl AsFd, name: &str, flags: OFlags) -> Checked<OwnedFd> {
    openat2(
        dir,
        name,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)
}

fn dir_child(dir: impl AsFd, name: &str) -> Checked<OwnedFd> {
    let child = open_child(dir, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
    fs_kind(&child, PROC_MAGIC)?;
    Ok(child)
}

fn read_proc(dir: impl AsFd, name: &str) -> Checked<Vec<u8>> {
    let fd = open_child(dir, name, OFlags::RDONLY | OFlags::NONBLOCK)?;
    fs_kind(&fd, PROC_MAGIC)?;
    let mut bytes = Vec::new();
    File::from(fd)
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD)?;
    if bytes.is_empty() || bytes.len() > MAX_BYTES || bytes.last() != Some(&b'\n') {
        return Err(BAD);
    }
    Ok(bytes)
}

fn require_live(fd: &OwnedFd) -> Checked<()> {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let n = poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| BAD)?;
    if n != 0 || !fds[0].revents().is_empty() {
        return Err(BAD);
    }
    Ok(())
}

fn decimal(s: &str) -> Checked<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}

fn text(raw: &[u8]) -> Checked<&str> {
    if raw.is_empty() || raw.len() > MAX_BYTES || raw.last() != Some(&b'\n') || raw.contains(&0) {
        return Err(BAD);
    }
    std::str::from_utf8(raw).map_err(|_| BAD)
}

fn numbers(raw: &str, label: &str) -> Checked<Vec<u64>> {
    let mut lines = raw.lines().filter_map(|line| line.strip_prefix(label));
    let values = lines
        .next()
        .ok_or(BAD)?
        .split_ascii_whitespace()
        .map(decimal)
        .collect::<Checked<Vec<_>>>()?;
    if lines.next().is_some() || values.is_empty() {
        return Err(BAD);
    }
    Ok(values)
}

fn check_status(raw: &[u8], pid: u32, credentials: Option<(u32, u32)>) -> Checked<()> {
    let raw = text(raw)?;
    let pid = u64::from(pid);
    // One level: the procfs instance must belong to the observer's active PID
    // namespace. A coincidentally equal numeric /proc/self is not enough.
    for label in ["Pid:", "Tgid:", "NSpid:", "NStgid:"] {
        if numbers(raw, label)? != [pid] {
            return Err(BAD);
        }
    }
    if numbers(raw, "Threads:")? != [1] {
        return Err(BAD);
    }
    if let Some((uid, gid)) = credentials
        && (numbers(raw, "Uid:")? != [u64::from(uid); 4]
            || numbers(raw, "Gid:")? != [u64::from(gid); 4])
    {
        return Err(BAD);
    }
    Ok(())
}

fn check_stat(raw: &[u8], expected: NtsDaemonIdentity) -> Checked<()> {
    let open = raw.iter().position(|&b| b == b'(').ok_or(BAD)?;
    let close = raw.iter().rposition(|&b| b == b')').ok_or(BAD)?;
    if open >= close || raw.get(close + 1) != Some(&b' ') || raw.last() != Some(&b'\n') {
        return Err(BAD);
    }
    let prefix = std::str::from_utf8(&raw[..open])
        .map_err(|_| BAD)?
        .strip_suffix(' ')
        .ok_or(BAD)?;
    if decimal(prefix)? != u64::from(expected.pid) {
        return Err(BAD);
    }
    let tail = std::str::from_utf8(&raw[close + 2..]).map_err(|_| BAD)?;
    let fields: Vec<_> = tail.split_ascii_whitespace().collect();
    // Field 3 is index 0; field 22 is index 19. No zombie or dead state.
    if !matches!(
        fields.first().copied(),
        Some("R" | "S" | "D" | "T" | "t" | "I")
    ) || fields.get(19).and_then(|s| decimal(s).ok()) != Some(expected.start_ticks)
        || expected.start_ticks == 0
    {
        return Err(BAD);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FdInfo {
    inode: u64,
    mount_id: u64,
    flags: u64,
}

fn field<'a>(line: Option<&'a str>, label: &str) -> Checked<&'a str> {
    line.and_then(|line| line.strip_prefix(label)).ok_or(BAD)
}

fn parse_fdinfo(raw: &[u8], pid: Option<u32>) -> Checked<FdInfo> {
    let mut lines = text(raw)?.strip_suffix('\n').ok_or(BAD)?.split('\n');
    if field(lines.next(), "pos:\t")? != "0" {
        return Err(BAD);
    }
    let flags = field(lines.next(), "flags:\t")?;
    if !flags.starts_with('0')
        || flags.is_empty()
        || !flags.bytes().all(|b| matches!(b, b'0'..=b'7'))
    {
        return Err(BAD);
    }
    let flags = u64::from_str_radix(flags, 8).map_err(|_| BAD)?;
    let mount_id = decimal(field(lines.next(), "mnt_id:\t")?)?;
    let inode = decimal(field(lines.next(), "ino:\t")?)?;
    if inode == 0 || mount_id == 0 {
        return Err(BAD);
    }
    if let Some(pid) = pid {
        // pidfs reports -1 for a reaped PID and 0 if invisible in this procfs.
        if pid == 0
            || decimal(field(lines.next(), "Pid:\t")?)? != u64::from(pid)
            || decimal(field(lines.next(), "NSpid:\t")?)? != u64::from(pid)
        {
            return Err(BAD);
        }
    }
    if lines.next().is_some() {
        return Err(BAD);
    }
    Ok(FdInfo {
        inode,
        mount_id,
        flags,
    })
}

fn check_pidfd_info(
    observer_proc: &OwnedFd,
    pidfd: &OwnedFd,
    pinned: FileIdentity,
    pid: u32,
) -> Checked<()> {
    let info = dir_child(observer_proc, "fdinfo")?;
    let record = parse_fdinfo(
        &read_proc(&info, &pidfd.as_raw_fd().to_string())?,
        Some(pid),
    )?;
    if record.inode != pinned.inode || record.mount_id != pinned.mount_id {
        return Err(BAD);
    }
    Ok(())
}

fn socket_inode(raw: &[u8]) -> Checked<Option<u64>> {
    if !raw.starts_with(b"socket:") {
        return Ok(None);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| BAD)?;
    let inode = decimal(
        raw.strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
            .ok_or(BAD)?,
    )?;
    if inode == 0 || inode > u64::from(u32::MAX) {
        return Err(BAD);
    }
    Ok(Some(inode))
}

fn fd_numbers(dir: &OwnedFd) -> Checked<BTreeSet<u32>> {
    let mut out = BTreeSet::new();
    let iter = Dir::read_from(dir).map_err(|_| BAD)?;
    for entry in iter {
        let entry = entry.map_err(|_| BAD)?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        let number = u32::try_from(decimal(std::str::from_utf8(name).map_err(|_| BAD)?)?)
            .map_err(|_| BAD)?;
        if !out.insert(number) || out.len() > MAX_FDS {
            return Err(BAD);
        }
    }
    if out.is_empty() {
        return Err(BAD);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketFd {
    number: u32,
    link: String,
    info: FdInfo,
}

#[derive(Debug, PartialEq, Eq)]
struct FdScan {
    descriptors: Vec<(u32, Vec<u8>)>,
    sockets: Vec<SocketFd>,
}

fn read_fds(proc: &OwnedFd) -> Checked<FdScan> {
    let fd = dir_child(proc, "fd")?;
    let info = dir_child(proc, "fdinfo")?;
    let before = fd_numbers(&fd)?;
    let mut sockets = Vec::new();
    let mut descriptors = Vec::with_capacity(before.len());
    for &number in &before {
        let name = number.to_string();
        let first = readlinkat(&fd, name.as_str(), Vec::new()).map_err(|_| BAD)?;
        let inode = socket_inode(first.as_bytes())?;
        let record = if let Some(inode) = inode {
            let parsed = parse_fdinfo(&read_proc(&info, &name)?, None)?;
            if parsed.inode != inode || number <= 2 {
                return Err(BAD);
            }
            Some(SocketFd {
                number,
                link: first.to_str().map_err(|_| BAD)?.to_owned(),
                info: parsed,
            })
        } else {
            None
        };
        let second = readlinkat(&fd, name.as_str(), Vec::new()).map_err(|_| BAD)?;
        if first != second {
            return Err(BAD);
        }
        descriptors.push((number, first.into_bytes()));
        if let Some(record) = record {
            sockets.push(record);
        }
    }
    if fd_numbers(&fd)? != before || sockets.is_empty() {
        return Err(BAD);
    }
    Ok(FdScan {
        descriptors,
        sockets,
    })
}

fn namespaces(proc: &OwnedFd) -> Checked<Vec<OwnedFd>> {
    let ns = dir_child(proc, "ns")?;
    NS_NAMES
        .iter()
        .map(|name| {
            // Only these fixed procfs magic links are intentionally followed.
            let fd = openat(&ns, *name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                .map_err(|_| BAD)?;
            fs_kind(&fd, NSFS_MAGIC)?;
            Ok(fd)
        })
        .collect()
}

fn ns_ids(fds: &[OwnedFd]) -> Checked<Vec<NtsNamespaceIdentity>> {
    fds.iter()
        .map(|fd| {
            fs_kind(fd, NSFS_MAGIC)?;
            let id = identity(fd)?;
            Ok(NtsNamespaceIdentity {
                device: id.device,
                inode: id.inode,
            })
        })
        .collect()
}

fn expected_ns(p: NtsDaemonIdentity) -> [NtsNamespaceIdentity; 4] {
    [
        p.pid_namespace,
        p.network_namespace,
        p.mount_namespace,
        p.user_namespace,
    ]
}

fn exe_id(proc: &OwnedFd) -> Checked<FileIdentity> {
    // Kernel-provided /proc/PID/exe, metadata only; never execute or read bytes.
    let fd = openat(proc, "exe", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(|_| BAD)?;
    if fstat(&fd).map_err(|_| BAD)?.st_mode & 0o170000 != 0o100000 {
        return Err(BAD);
    }
    identity(&fd)
}

/// Retains original process, namespace, and procfs handles. The caller must
/// supply the pidfd obtained at launch, not open a pidfd from an untrusted PID.
/// Executable must be an independently verified/pinned regular file in the
/// visible filesystem; this does not take responsibility for hashing it.
pub struct NtsHeldDaemonProc {
    expected: NtsDaemonIdentity,
    pidfd: OwnedFd,
    pidfd_id: FileIdentity,
    proc: OwnedFd,
    observer_proc: OwnedFd,
    daemon_proc: OwnedFd,
    daemon_proc_id: FileIdentity,
    held_ns: Vec<OwnedFd>,
    observer_ns: Vec<OwnedFd>,
    executable: File,
    executable_id: FileIdentity,
}

impl NtsHeldDaemonProc {
    pub fn capture(expected: NtsDaemonIdentity, pidfd: OwnedFd, executable: File) -> Checked<Self> {
        if expected.pid == 0
            || expected.uid != NTS_RUN_UID
            || expected.gid != NTS_RUN_GID
            || expected.start_ticks == 0
        {
            return Err(BAD);
        }
        fs_kind(&pidfd, PIDFS_MAGIC)?;
        require_live(&pidfd)?;
        let pidfd_id = identity(&pidfd)?;
        if !executable.metadata().map_err(|_| BAD)?.is_file() {
            return Err(BAD);
        }
        let executable_id = identity(&executable)?;
        let proc = openat(
            CWD,
            "/proc",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| BAD)?;
        fs_kind(&proc, PROC_MAGIC)?;
        let own = getpid().as_raw_nonzero().get() as u32;
        if own == expected.pid
            || readlinkat(&proc, "self", Vec::new())
                .map_err(|_| BAD)?
                .as_bytes()
                != own.to_string().as_bytes()
        {
            return Err(BAD);
        }
        if readlinkat(&proc, "thread-self", Vec::new())
            .map_err(|_| BAD)?
            .as_bytes()
            != format!("{own}/task/{own}").as_bytes()
        {
            return Err(BAD);
        }
        let observer_proc = dir_child(&proc, &own.to_string())?;
        check_status(&read_proc(&observer_proc, "status")?, own, None)?;
        // Bind the supplied pidfd to the numeric PID before opening the
        // target proc entry at all. Poll again closes the lookup race.
        check_pidfd_info(&observer_proc, &pidfd, pidfd_id, expected.pid)?;
        require_live(&pidfd)?;
        let daemon_proc = dir_child(&proc, &expected.pid.to_string())?;
        require_live(&pidfd)?;
        let daemon_proc_id = identity(&daemon_proc)?;
        let held_ns = namespaces(&daemon_proc)?;
        let observer_ns = namespaces(&observer_proc)?;
        let pin = Self {
            expected,
            pidfd,
            pidfd_id,
            proc,
            observer_proc,
            daemon_proc,
            daemon_proc_id,
            held_ns,
            observer_ns,
            executable,
            executable_id,
        };
        pin.recheck_origin()?;
        Ok(pin)
    }

    fn recheck_origin(&self) -> Checked<()> {
        require_live(&self.pidfd)?;
        fs_kind(&self.pidfd, PIDFS_MAGIC)?;
        if identity(&self.pidfd)? != self.pidfd_id
            || identity(&self.daemon_proc)? != self.daemon_proc_id
            || identity(&dir_child(&self.proc, &self.expected.pid.to_string())?)?
                != self.daemon_proc_id
            || identity(&self.executable)? != self.executable_id
            || exe_id(&self.daemon_proc)? != self.executable_id
        {
            return Err(BAD);
        }
        let own = getpid().as_raw_nonzero().get() as u32;
        check_status(&read_proc(&self.observer_proc, "status")?, own, None)?;
        if readlinkat(&self.proc, "thread-self", Vec::new())
            .map_err(|_| BAD)?
            .as_bytes()
            != format!("{own}/task/{own}").as_bytes()
        {
            return Err(BAD);
        }
        check_pidfd_info(
            &self.observer_proc,
            &self.pidfd,
            self.pidfd_id,
            self.expected.pid,
        )?;
        let expected = expected_ns(self.expected);
        let held = ns_ids(&self.held_ns)?;
        let observer = ns_ids(&self.observer_ns)?;
        if held != expected
            || ns_ids(&namespaces(&self.daemon_proc)?)? != held
            || ns_ids(&namespaces(&self.observer_proc)?)? != observer
            || [observer[0], observer[1], observer[3]] != [held[0], held[1], held[3]]
        {
            return Err(BAD);
        }
        check_stat(&read_proc(&self.daemon_proc, "stat")?, self.expected)?;
        check_status(
            &read_proc(&self.daemon_proc, "status")?,
            self.expected.pid,
            Some((self.expected.uid, self.expected.gid)),
        )?;
        require_live(&self.pidfd)
    }

    /// Strict before/after sampling. FD list is supplementary, not an atomic
    /// snapshot: exclusive scope, trusted daemon without exec/CLONE_FILES,
    /// independently held diagnostic socket and cookie are still required.
    pub fn sample(&self) -> Checked<NtsProcSocketSample> {
        self.recheck_origin()?;
        let first = read_fds(&self.daemon_proc)?;
        let net = dir_child(&self.daemon_proc, "net")?;
        let proc_unix = read_proc(&net, "unix")?;
        let second = read_fds(&self.daemon_proc)?;
        if first != second {
            return Err(BAD);
        }
        self.recheck_origin()?;
        Ok(NtsProcSocketSample {
            process: self.expected,
            descriptors: first,
            proc_unix,
            pidfd_id: self.pidfd_id,
        })
    }
}

/// A sampled source, not a socket binding or authority. The diagnostic
/// namespace must be observed independently from the actual diagnostic socket.
#[derive(Debug, PartialEq, Eq)]
pub struct NtsProcSocketSample {
    process: NtsDaemonIdentity,
    descriptors: FdScan,
    proc_unix: Vec<u8>,
    pidfd_id: FileIdentity,
}

impl NtsProcSocketSample {
    /// Compare complete observed descriptor set and original held pidfd across
    /// a command; cookie recheck and independent stop proof remain necessary.
    pub fn recheck_descriptors(&self, later: &Self) -> Checked<()> {
        if self.pidfd_id != later.pidfd_id
            || self.process != later.process
            || self.descriptors != later.descriptors
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub fn candidate(
        &self,
        plan: &NtsCollectorPlan,
        directory: IdleCommandDirectory,
        diagnostic_net: NtsNamespaceIdentity,
        diagnostic_user: NtsNamespaceIdentity,
    ) -> Checked<NtsSocketCandidate> {
        let fds: Vec<_> = self
            .descriptors
            .sockets
            .iter()
            .map(|fd| NtsSocketFdObservation {
                number: fd.number,
                link: &fd.link,
                fdinfo_inode: fd.info.inode,
                fdinfo_mount_id: fd.info.mount_id,
            })
            .collect();
        NtsSocketCandidate::check(
            plan,
            directory,
            NtsDaemonSocketObservation {
                process: self.process,
                diagnostic_network_namespace: diagnostic_net,
                diagnostic_user_namespace: diagnostic_user,
                socket_fds: &fds,
                proc_net_unix: &self.proc_unix,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SOCKET: &str = "pos:\t0\nflags:\t02004002\nmnt_id:\t91\nino:\t1818\n";
    const PIDFD: &str =
        "pos:\t0\nflags:\t02000002\nmnt_id:\t17\nino:\t4294967399\nPid:\t42\nNSpid:\t42\n";
    const STATUS: &str = "Name:\tchronyd\nTgid:\t42\nPid:\t42\nUid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nNStgid:\t42\nNSpid:\t42\nThreads:\t1\n";

    #[test]
    fn fdinfo_preserves_mount_and_pidfs_64bit_identity() {
        assert_eq!(
            parse_fdinfo(SOCKET.as_bytes(), None),
            Ok(FdInfo {
                inode: 1818,
                mount_id: 91,
                flags: 0o2004002
            })
        );
        let p = parse_fdinfo(PIDFD.as_bytes(), Some(42)).unwrap();
        assert_eq!(p.inode, 4294967399);
        assert_eq!(p.mount_id, 17);
    }

    #[test]
    fn fdinfo_rejects_partial_duplicate_noncanonical_and_reaped() {
        for bad in [
            SOCKET.trim_end().to_owned(),
            SOCKET.replace("ino:\t1818", "ino:\t0"),
            SOCKET.replace("ino:\t1818", "ino:\t01818"),
            SOCKET.replace("mnt_id:\t91", "mnt_id:\t0"),
            SOCKET.replace("02004002", "02004009"),
            SOCKET.replace("pos:\t0", "pos:\t1"),
            format!("{SOCKET}ino:\t1818\n"),
            SOCKET.replace("mnt_id:\t91\n", ""),
        ] {
            assert!(parse_fdinfo(bad.as_bytes(), None).is_err(), "{bad:?}");
        }
        for bad in [
            PIDFD.replace("Pid:\t42", "Pid:\t-1"),
            PIDFD.replace("Pid:\t42", "Pid:\t0"),
            PIDFD.replace("NSpid:\t42", "NSpid:\t42\t1"),
            PIDFD.replace("Pid:\t42", "Pid:\t43"),
        ] {
            assert!(parse_fdinfo(bad.as_bytes(), Some(42)).is_err());
        }
    }

    #[test]
    fn status_must_be_single_namespace_and_single_thread() {
        assert!(check_status(STATUS.as_bytes(), 42, Some((10001, 10001))).is_ok());
        for bad in [
            STATUS.replace("NSpid:\t42", "NSpid:\t42\t1"),
            STATUS.replace("Tgid:\t42", "Tgid:\t41"),
            STATUS.replace("Threads:\t1", "Threads:\t2"),
            STATUS.replace("Gid:\t10001", "Gid:\t0"),
            format!("{STATUS}Pid:\t42\n"),
        ] {
            assert!(check_status(bad.as_bytes(), 42, Some((10001, 10001))).is_err());
        }
    }

    #[test]
    fn socket_link_requires_exact_u32_nonzero() {
        assert_eq!(socket_inode(b"socket:[1818]"), Ok(Some(1818)));
        assert_eq!(socket_inode(b"/fixed/file"), Ok(None));
        for bad in [
            b"socket:[0]".as_slice(),
            b"socket:[01818]",
            b"socket:[4294967296]",
            b"socket:[1818] extra",
            b"socket:garbage",
        ] {
            assert!(socket_inode(bad).is_err());
        }
    }

    fn identity_fixture() -> NtsDaemonIdentity {
        let ns = |inode| NtsNamespaceIdentity { device: 4, inode };
        NtsDaemonIdentity {
            pid: 42,
            start_ticks: 921,
            pid_namespace: ns(11),
            network_namespace: ns(22),
            mount_namespace: ns(33),
            user_namespace: ns(44),
            uid: NTS_RUN_UID,
            gid: NTS_RUN_GID,
        }
    }

    #[test]
    fn stat_rejects_zombie_wrong_pid_or_lifetime() {
        let mut fields = vec!["0"; 22];
        fields[0] = "S";
        fields[19] = "921";
        let record = format!("42 (command ) with spaces) {}\n", fields.join(" "));
        assert!(check_stat(record.as_bytes(), identity_fixture()).is_ok());
        for bad in [
            record.replace("42 (", "43 ("),
            record.replace(") S ", ") Z "),
            record.replace("921", "922"),
            record.trim_end().to_owned(),
        ] {
            assert!(check_stat(bad.as_bytes(), identity_fixture()).is_err());
        }
    }

    fn sample_fixture() -> NtsProcSocketSample {
        NtsProcSocketSample {
            process: identity_fixture(),
            pidfd_id: FileIdentity {
                device: 2,
                inode: 1u64 << 40,
                mount_id: 8,
            },
            descriptors: FdScan {
                descriptors: vec![(0, b"/dev/null".to_vec()), (6, b"socket:[1818]".to_vec())],
                sockets: vec![SocketFd {
                    number: 6,
                    link: "socket:[1818]".to_owned(),
                    info: parse_fdinfo(SOCKET.as_bytes(), None).unwrap(),
                }],
            },
            proc_unix: vec![1, 2, 3],
        }
    }

    #[test]
    fn repeated_samples_bind_full_pidfs_and_descriptor_identity() {
        let before = sample_fixture();
        assert!(before.recheck_descriptors(&sample_fixture()).is_ok());
        let mut changed = sample_fixture();
        changed.pidfd_id.inode += 1u64 << 32;
        assert!(before.recheck_descriptors(&changed).is_err());
        let mut changed = sample_fixture();
        changed.process.network_namespace.inode += 1;
        assert!(before.recheck_descriptors(&changed).is_err());
        let mut changed = sample_fixture();
        changed.descriptors.sockets[0].info.mount_id += 1;
        assert!(before.recheck_descriptors(&changed).is_err());
        let mut changed = sample_fixture();
        changed.descriptors.sockets[0].info.flags ^= 1;
        assert!(before.recheck_descriptors(&changed).is_err());
        let mut changed = sample_fixture();
        changed
            .descriptors
            .descriptors
            .push((7, b"pipe:[2]".to_vec()));
        assert!(before.recheck_descriptors(&changed).is_err());
        let mut changed = sample_fixture();
        changed.descriptors.descriptors[0].1 = b"/other".to_vec();
        assert!(before.recheck_descriptors(&changed).is_err());
    }
}
