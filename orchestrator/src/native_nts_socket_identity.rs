//! Pure Linux UNIX_DIAG and procfs correlation for a private chronyd socket.
//! This module never opens procfs, a netlink socket, or a daemon socket.
//! The trusted live observer must pin process and namespace identities,
//! enumerate all FDs, hold the pathname, and authenticate the kernel
//! transport independently. Synthetic observations are not runtime authority.

use crate::{
    native_nts_collector::{NTS_RUN_GID, NTS_RUN_UID, NtsCollectorPlan},
    native_nts_command_scope::{IdleCommandDirectory, NtsCommandNode},
};

pub mod kernel_observer;
pub mod qualification;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const AF_NETLINK: u16 = 16;
const AF_UNIX: u8 = 1;
const SOCK_DGRAM: u8 = 2;
const TCP_CLOSE: u8 = 7;
const NLM_F_REQUEST: u16 = 1;
const UDIAG_SHOW_NAME_VFS_UID: u32 = 0x43;
const NOCOOKIE: [u32; 2] = [u32::MAX; 2];
const MAX_PROC_BYTES: usize = 64 * 1024;
const MAX_FDS: usize = 256;
const MAX_REPLY: usize = 256;
const PROC_HEADER: &str = "Num       RefCount Protocol Flags    Type St Inode Path";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidNtsSocketIdentity;

impl std::fmt::Display for InvalidNtsSocketIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid NTS daemon socket identity observation")
    }
}
impl std::error::Error for InvalidNtsSocketIdentity {}

type Checked<T> = Result<T, InvalidNtsSocketIdentity>;

/// Namespace identity from a held nsfs descriptor, not just a PID or name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsNamespaceIdentity {
    pub device: u64,
    pub inode: u64,
}

/// Caller-observed process identity. A live observer must separately pin
/// the PID with a pidfd, revalidate start time/executable and credentials,
/// and establish the exact process, cgroup, mount and namespace scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsDaemonIdentity {
    pub pid: u32,
    pub start_ticks: u64,
    pub pid_namespace: NtsNamespaceIdentity,
    pub network_namespace: NtsNamespaceIdentity,
    pub mount_namespace: NtsNamespaceIdentity,
    pub user_namespace: NtsNamespaceIdentity,
    pub time_namespace: NtsNamespaceIdentity,
    pub uid: u32,
    pub gid: u32,
}

/// A socket FD from the daemon's complete FD enumeration. The socket
/// link and fdinfo inode must come from the same revalidated descriptor;
/// opening or duplicating the daemon FD would extend its lifetime.
#[derive(Debug, Clone, Copy)]
pub struct NtsSocketFdObservation<'a> {
    pub number: u32,
    pub link: &'a str,
    pub fdinfo_inode: u64,
    pub fdinfo_mount_id: u64,
}

/// Raw procfs observation from the exact pinned process and network
/// namespace. The observer must fail on incomplete listings/reads
/// before using the API, and repeat observations around every command.
#[derive(Debug, Clone, Copy)]
pub struct NtsDaemonSocketObservation<'a> {
    pub process: NtsDaemonIdentity,
    pub diagnostic_network_namespace: NtsNamespaceIdentity,
    pub diagnostic_user_namespace: NtsNamespaceIdentity,
    pub socket_fds: &'a [NtsSocketFdObservation<'a>],
    pub proc_net_unix: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtsSocketCandidate {
    process: NtsDaemonIdentity,
    directory: IdleCommandDirectory,
    pathname: String,
    fd: u32,
    fd_mount_id: u64,
    socket_inode: u32,
}

fn checked_inode(inode: u64) -> Checked<u32> {
    u32::try_from(inode)
        .ok()
        .filter(|value| *value != 0)
        .ok_or(InvalidNtsSocketIdentity)
}
fn canonical_decimal(s: &str) -> Checked<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(InvalidNtsSocketIdentity);
    }
    s.parse().map_err(|_| InvalidNtsSocketIdentity)
}
fn socket_link_inode(link: &str) -> Checked<u32> {
    checked_inode(canonical_decimal(
        link.strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
            .ok_or(InvalidNtsSocketIdentity)?,
    )?)
}
fn hex_field(s: &str, width: usize) -> Checked<u64> {
    if s.len() != width || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InvalidNtsSocketIdentity);
    }
    u64::from_str_radix(s, 16).map_err(|_| InvalidNtsSocketIdentity)
}
fn fixed_path(path: &str) -> bool {
    path.starts_with('/')
        && path.ends_with("/cmd/chronyd.sock")
        && path.len() <= 100
        && path[1..].split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

/// Check the complete namespace-wide proc listing. The matching row
/// establishes only the remembered bind name and sockfs inode. A later
/// UNIX_DIAG VFS observation is essential to establish the pathname node.
fn proc_socket_inode(raw: &[u8], path: &str) -> Checked<u32> {
    if raw.is_empty() || raw.len() > MAX_PROC_BYTES || raw.last() != Some(&b'\n') {
        return Err(InvalidNtsSocketIdentity);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| InvalidNtsSocketIdentity)?;
    let mut rows = raw
        .strip_suffix('\n')
        .ok_or(InvalidNtsSocketIdentity)?
        .split('\n');
    if rows.next() != Some(PROC_HEADER) {
        return Err(InvalidNtsSocketIdentity);
    }
    let mut target = None;
    let mut inodes = Vec::new();
    for row in rows {
        if row.is_empty() || !row.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
            return Err(InvalidNtsSocketIdentity);
        }
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        if !(7..=8).contains(&fields.len()) {
            return Err(InvalidNtsSocketIdentity);
        }
        let pointer = fields[0]
            .strip_suffix(':')
            .ok_or(InvalidNtsSocketIdentity)?;
        if !matches!(pointer.len(), 8 | 16) {
            return Err(InvalidNtsSocketIdentity);
        }
        hex_field(pointer, pointer.len())?;
        let references = hex_field(fields[1], 8)?;
        if hex_field(fields[2], 8)? != 0 {
            return Err(InvalidNtsSocketIdentity);
        }
        let flags = hex_field(fields[3], 8)?;
        let kind = hex_field(fields[4], 4)?;
        let state = hex_field(fields[5], 2)?;
        let inode = canonical_decimal(fields[6])?;
        inodes.push(inode);
        if fields.get(7) == Some(&path) {
            if references == 0 || flags != 0 || kind != u64::from(SOCK_DGRAM) || state != 1 {
                return Err(InvalidNtsSocketIdentity);
            }
            if target.replace(checked_inode(inode)?).is_some() {
                return Err(InvalidNtsSocketIdentity);
            }
        }
    }
    let inode = target.ok_or(InvalidNtsSocketIdentity)?;
    if inodes.iter().filter(|&&v| v == u64::from(inode)).count() != 1 {
        return Err(InvalidNtsSocketIdentity);
    }
    Ok(inode)
}

impl NtsSocketCandidate {
    /// Derive a candidate from independently observed idle directory,
    /// daemon FD ownership and its network namespace listing.
    pub fn check(
        plan: &NtsCollectorPlan,
        directory: IdleCommandDirectory,
        observed: NtsDaemonSocketObservation<'_>,
    ) -> Checked<Self> {
        Self::check_path(plan.command_socket(), directory, observed)
    }

    fn check_path(
        path: &str,
        directory: IdleCommandDirectory,
        observed: NtsDaemonSocketObservation<'_>,
    ) -> Checked<Self> {
        let p = observed.process;
        if !fixed_path(path)
            || p.pid == 0
            || p.start_ticks == 0
            || p.uid != NTS_RUN_UID
            || p.gid != NTS_RUN_GID
            || [
                p.pid_namespace,
                p.network_namespace,
                p.mount_namespace,
                p.user_namespace,
                p.time_namespace,
            ]
            .iter()
            .any(|identity| identity.inode == 0)
            || observed.diagnostic_network_namespace != p.network_namespace
            || observed.diagnostic_user_namespace != p.user_namespace
            || observed.socket_fds.is_empty()
            || observed.socket_fds.len() > MAX_FDS
        {
            return Err(InvalidNtsSocketIdentity);
        }
        // UNIX_DIAG_VFS has only u32 inode and device fields. A truncated
        // comparison could accept a different filesystem object.
        checked_inode(directory.pathname_node().inode)?;
        u32::try_from(directory.pathname_node().device).map_err(|_| InvalidNtsSocketIdentity)?;
        let socket_inode = proc_socket_inode(observed.proc_net_unix, path)?;
        let mut fd_numbers = Vec::with_capacity(observed.socket_fds.len());
        let mut fd = None;
        for item in observed.socket_fds {
            let inode = socket_link_inode(item.link)?;
            if item.fdinfo_inode != u64::from(inode)
                || item.fdinfo_mount_id == 0
                || item.number <= 2
                || fd_numbers.contains(&item.number)
            {
                return Err(InvalidNtsSocketIdentity);
            }
            fd_numbers.push(item.number);
            if inode == socket_inode && fd.replace((item.number, item.fdinfo_mount_id)).is_some() {
                return Err(InvalidNtsSocketIdentity);
            }
        }
        let (fd, fd_mount_id) = fd.ok_or(InvalidNtsSocketIdentity)?;
        Ok(Self {
            process: p,
            directory,
            pathname: path.to_owned(),
            fd,
            fd_mount_id,
            socket_inode,
        })
    }

    pub fn first_request(&self, port_id: u32, sequence: u32) -> Checked<NtsUnixDiagRequest> {
        NtsUnixDiagRequest::new(port_id, sequence, self.socket_inode, None)
    }

    pub fn confirm(
        self,
        request: &NtsUnixDiagRequest,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<NtsBoundSocket> {
        if request.socket_inode != self.socket_inode || request.cookie.is_some() {
            return Err(InvalidNtsSocketIdentity);
        }
        let cookie = request.match_socket(&self, observed)?;
        Ok(NtsBoundSocket {
            candidate: self,
            cookie,
            diagnostic_port: request.port_id,
            last_sequence: request.sequence,
            retired: false,
        })
    }
}

/// Request for one exact socket, no dump, no generic diagnostic API.
/// The request bytes MUST NOT be sent if the fixed UNIX_DIAG handler
/// has not independently been qualified as already available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsUnixDiagRequest {
    port_id: u32,
    sequence: u32,
    socket_inode: u32,
    cookie: Option<[u32; 2]>,
}

fn valid_cookie(cookie: [u32; 2]) -> bool {
    cookie != [0, 0] && cookie != NOCOOKIE
}

impl NtsUnixDiagRequest {
    fn new(port_id: u32, sequence: u32, inode: u32, cookie: Option<[u32; 2]>) -> Checked<Self> {
        if port_id == 0 || sequence == 0 || inode == 0 || cookie.is_some_and(|c| !valid_cookie(c)) {
            return Err(InvalidNtsSocketIdentity);
        }
        Ok(Self {
            port_id,
            sequence,
            socket_inode: inode,
            cookie,
        })
    }

    /// Native-endian Linux UAPI: 16-byte nlmsghdr + 24-byte unix_diag_req.
    pub fn bytes(&self) -> [u8; 40] {
        let mut b = [0; 40];
        b[0..4].copy_from_slice(&40u32.to_ne_bytes());
        b[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        b[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        b[8..12].copy_from_slice(&self.sequence.to_ne_bytes());
        b[12..16].copy_from_slice(&self.port_id.to_ne_bytes());
        b[16] = AF_UNIX;
        b[20..24].copy_from_slice(&(1u32 << TCP_CLOSE).to_ne_bytes());
        b[24..28].copy_from_slice(&self.socket_inode.to_ne_bytes());
        b[28..32].copy_from_slice(&UDIAG_SHOW_NAME_VFS_UID.to_ne_bytes());
        let cookie = self.cookie.unwrap_or(NOCOOKIE);
        b[32..36].copy_from_slice(&cookie[0].to_ne_bytes());
        b[36..40].copy_from_slice(&cookie[1].to_ne_bytes());
        b
    }

    fn header<'a>(&self, input: NtsDiagDatagram<'a>, kind: u16) -> Checked<&'a [u8]> {
        let b = input.bytes;
        // sockaddr_nl returned by recvmsg is the sender identity; the
        // nlmsg_pid field is the requester's port ID, NOT the sender.
        if input.sender_address_length != 12
            || input.sender_family != AF_NETLINK
            || input.sender_pad != 0
            || input.sender_port_id != 0
            || input.sender_groups != 0
            || input.message_flags != 0
            || input.ancillary_present
            || !(16..=MAX_REPLY).contains(&b.len())
            || read_u32(b, 0)? as usize != b.len()
            || read_u16(b, 4)? != kind
            || read_u16(b, 6)? != 0
            || read_u32(b, 8)? != self.sequence
            || read_u32(b, 12)? != self.port_id
        {
            return Err(InvalidNtsSocketIdentity);
        }
        Ok(&b[16..])
    }

    fn match_socket(
        &self,
        candidate: &NtsSocketCandidate,
        input: NtsDiagDatagram<'_>,
    ) -> Checked<[u32; 2]> {
        let b = self.header(input, SOCK_DIAG_BY_FAMILY)?;
        if b.get(..4) != Some(&[AF_UNIX, SOCK_DGRAM, TCP_CLOSE, 0])
            || read_u32(b, 4)? != self.socket_inode
        {
            return Err(InvalidNtsSocketIdentity);
        }
        let cookie = [read_u32(b, 8)?, read_u32(b, 12)?];
        if !valid_cookie(cookie) || self.cookie.is_some_and(|c| c != cookie) {
            return Err(InvalidNtsSocketIdentity);
        }
        let mut attrs = b.get(16..).ok_or(InvalidNtsSocketIdentity)?;
        let name = attribute(&mut attrs, 0)?;
        if name.strip_suffix(&[0]) != Some(candidate.pathname.as_bytes()) {
            return Err(InvalidNtsSocketIdentity);
        }
        let vfs = attribute(&mut attrs, 1)?;
        if vfs.len() != 8
            || !match_vfs(
                candidate.directory.pathname_node(),
                read_u32(vfs, 0)?,
                read_u32(vfs, 4)?,
            )
        {
            return Err(InvalidNtsSocketIdentity);
        }
        if attribute(&mut attrs, 6)? != [0] {
            return Err(InvalidNtsSocketIdentity);
        }
        let uid = attribute(&mut attrs, 7)?;
        if uid.len() != 4 || read_u32(uid, 0)? != NTS_RUN_UID || !attrs.is_empty() {
            return Err(InvalidNtsSocketIdentity);
        }
        Ok(cookie)
    }
}

fn read_u16(b: &[u8], offset: usize) -> Checked<u16> {
    Ok(u16::from_ne_bytes(
        b.get(offset..offset + 2)
            .ok_or(InvalidNtsSocketIdentity)?
            .try_into()
            .map_err(|_| InvalidNtsSocketIdentity)?,
    ))
}
fn read_u32(b: &[u8], offset: usize) -> Checked<u32> {
    Ok(u32::from_ne_bytes(
        b.get(offset..offset + 4)
            .ok_or(InvalidNtsSocketIdentity)?
            .try_into()
            .map_err(|_| InvalidNtsSocketIdentity)?,
    ))
}
fn attribute<'a>(remaining: &mut &'a [u8], kind: u16) -> Checked<&'a [u8]> {
    let b = *remaining;
    let len = usize::from(read_u16(b, 0)?);
    let aligned = (len + 3) & !3;
    if len < 4
        || aligned > b.len()
        || read_u16(b, 2)? != kind
        || b[len..aligned].iter().any(|&v| v != 0)
    {
        return Err(InvalidNtsSocketIdentity);
    }
    *remaining = &b[aligned..];
    Ok(&b[4..len])
}

fn match_vfs(path: NtsCommandNode, inode: u32, kernel_device: u32) -> bool {
    // Linux internal dev_t is major:12/minor:20, whereas stat st_dev
    // uses new_encode_dev. Never compare raw numbers or truncate st_ino.
    let major = kernel_device >> 20;
    let minor = kernel_device & ((1 << 20) - 1);
    let encoded = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    inode != 0 && path.inode == u64::from(inode) && path.device == u64::from(encoded)
}

/// Transport observations from a trusted, bounded recvmsg on the pinned
/// namespace's NETLINK_SOCK_DIAG socket. No raw input alone authenticates
/// sender or guarantees that the datagram was received in that namespace.
#[derive(Debug, Clone, Copy)]
pub struct NtsDiagDatagram<'a> {
    pub sender_address_length: usize,
    pub sender_family: u16,
    pub sender_pad: u16,
    pub sender_port_id: u32,
    pub sender_groups: u32,
    pub message_flags: i32,
    pub ancillary_present: bool,
    pub bytes: &'a [u8],
}

/// An observed correspondence, not a live or stopped process proof.
/// Must be checked again before/after every trusted query, with held
/// process/path/namespace identity and no duplicated daemon socket FD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtsBoundSocket {
    candidate: NtsSocketCandidate,
    cookie: [u32; 2],
    diagnostic_port: u32,
    last_sequence: u32,
    retired: bool,
}

impl NtsBoundSocket {
    /// Use the same independently held netlink socket, one request at a
    /// time, with a fresh strictly increasing sequence. No wrap or reuse.
    pub fn recheck_request(&self, sequence: u32) -> Checked<NtsUnixDiagRequest> {
        if self.retired || sequence <= self.last_sequence {
            return Err(InvalidNtsSocketIdentity);
        }
        NtsUnixDiagRequest::new(
            self.diagnostic_port,
            sequence,
            self.candidate.socket_inode,
            Some(self.cookie),
        )
    }

    pub fn recheck(
        &mut self,
        candidate: &NtsSocketCandidate,
        request: &NtsUnixDiagRequest,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        if &self.candidate != candidate
            || self.recheck_request(request.sequence)? != *request
            || request.match_socket(candidate, observed)? != self.cookie
        {
            return Err(InvalidNtsSocketIdentity);
        }
        self.last_sequence = request.sequence;
        Ok(())
    }

    /// Only recognizes a full exact ENOENT error reply with the echoed
    /// request, with CAP_ACK/EXT_ACK disabled. ENOENT also means missing
    /// handler; this is NOT a stop proof. Only after independent proof of
    /// the entire scope's stop, unchanged network namespace, already
    /// available diagnostic handler and empty directory may the live
    /// observer use it as supporting evidence. ESTALE is not ENOENT.
    pub fn check_no_entry_reply(
        &mut self,
        request: &NtsUnixDiagRequest,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        if self.recheck_request(request.sequence)? != *request {
            return Err(InvalidNtsSocketIdentity);
        }
        let b = request.header(observed, NLMSG_ERROR)?;
        if b.len() != 44 || read_u32(b, 0)? != (-2i32) as u32 || b[4..] != request.bytes() {
            return Err(InvalidNtsSocketIdentity);
        }
        self.last_sequence = request.sequence;
        self.retired = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_nts_command_scope::{
        EmptyCommandDirectory, NtsCommandEntry, NtsCommandObservation,
    };

    const PATH: &str = "/private/nts/cmd/chronyd.sock";
    const FILE_INO: u32 = 0x1234_5678;
    const SOCK_INO: u32 = 0x8765_4321;
    const KERNEL_DEV: u32 = (0xabc << 20) | 0x54321;
    const STAT_DEV: u64 = 0x543a_bc21;
    const COOKIE: [u32; 2] = [0x1839_1234, 0x5678_9abc];
    const PORT: u32 = 34902;
    const SEQ: u32 = 17;

    fn directory_with_inode(file_inode: u64, dev: u64) -> IdleCommandDirectory {
        let dir = NtsCommandNode {
            device: dev,
            inode: 44,
            mount_id: 88,
            uid: NTS_RUN_UID,
            gid: NTS_RUN_GID,
            mode: 0o040700,
            links: 2,
        };
        let empty = EmptyCommandDirectory::check(NtsCommandObservation {
            directory: dir,
            entries: &[],
        })
        .unwrap();
        empty
            .check_idle(NtsCommandObservation {
                directory: dir,
                entries: &[NtsCommandEntry {
                    name: "chronyd.sock",
                    node: NtsCommandNode {
                        inode: file_inode,
                        mode: 0o140700,
                        links: 1,
                        ..dir
                    },
                }],
            })
            .unwrap()
    }

    fn directory() -> IdleCommandDirectory {
        directory_with_inode(u64::from(FILE_INO), STAT_DEV)
    }

    fn daemon() -> NtsDaemonIdentity {
        let namespace = |inode| NtsNamespaceIdentity { device: 4, inode };
        NtsDaemonIdentity {
            pid: 42,
            start_ticks: 9,
            pid_namespace: namespace(100),
            network_namespace: namespace(200),
            mount_namespace: namespace(300),
            user_namespace: namespace(400),
            time_namespace: namespace(500),
            uid: NTS_RUN_UID,
            gid: NTS_RUN_GID,
        }
    }

    fn proc_text() -> String {
        format!(
            "{PROC_HEADER}\n0000000000000000: 00000002 00000000 00000000 0001 01     6\n0000000000000000: 00000002 00000000 00000000 0002 01 {SOCK_INO} {PATH}\n"
        )
    }

    fn fd_text() -> String {
        format!("socket:[{SOCK_INO}]")
    }

    fn obs<'a>(
        p: NtsDaemonIdentity,
        proc: &'a str,
        fds: &'a [NtsSocketFdObservation<'a>],
    ) -> NtsDaemonSocketObservation<'a> {
        NtsDaemonSocketObservation {
            process: p,
            diagnostic_network_namespace: p.network_namespace,
            diagnostic_user_namespace: p.user_namespace,
            socket_fds: fds,
            proc_net_unix: proc.as_bytes(),
        }
    }

    pub(super) fn candidate() -> NtsSocketCandidate {
        NtsSocketCandidate::check_path(
            PATH,
            directory(),
            obs(
                daemon(),
                &proc_text(),
                &[NtsSocketFdObservation {
                    number: 6,
                    link: &fd_text(),
                    fdinfo_inode: u64::from(SOCK_INO),
                    fdinfo_mount_id: 77,
                }],
            ),
        )
        .unwrap()
    }

    fn attr(raw: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let size = value.len() + 4;
        raw.extend_from_slice(&(size as u16).to_ne_bytes());
        raw.extend_from_slice(&kind.to_ne_bytes());
        raw.extend_from_slice(value);
        raw.resize(raw.len() + ((4 - size % 4) % 4), 0);
    }
    fn header(kind: u16, seq: u32, port: u32) -> Vec<u8> {
        let mut b = vec![0; 16];
        b[4..6].copy_from_slice(&kind.to_ne_bytes());
        b[8..12].copy_from_slice(&seq.to_ne_bytes());
        b[12..16].copy_from_slice(&port.to_ne_bytes());
        b
    }
    fn finish(mut b: Vec<u8>) -> Vec<u8> {
        let len = b.len() as u32;
        b[..4].copy_from_slice(&len.to_ne_bytes());
        b
    }
    pub(super) fn reply(seq: u32, port: u32, cookie: [u32; 2]) -> Vec<u8> {
        let mut b = header(20, seq, port);
        b.extend_from_slice(&[1, 2, 7, 0]);
        b.extend_from_slice(&SOCK_INO.to_ne_bytes());
        b.extend_from_slice(&cookie[0].to_ne_bytes());
        b.extend_from_slice(&cookie[1].to_ne_bytes());
        let mut name = PATH.as_bytes().to_vec();
        name.push(0);
        attr(&mut b, 0, &name);
        let mut vfs = FILE_INO.to_ne_bytes().to_vec();
        vfs.extend_from_slice(&KERNEL_DEV.to_ne_bytes());
        attr(&mut b, 1, &vfs);
        attr(&mut b, 6, &[0]);
        attr(&mut b, 7, &NTS_RUN_UID.to_ne_bytes());
        finish(b)
    }
    fn data(b: &[u8]) -> NtsDiagDatagram<'_> {
        NtsDiagDatagram {
            sender_address_length: 12,
            sender_family: 16,
            sender_pad: 0,
            sender_port_id: 0,
            sender_groups: 0,
            message_flags: 0,
            ancillary_present: false,
            bytes: b,
        }
    }
    fn error_reply(req: &NtsUnixDiagRequest, code: i32) -> Vec<u8> {
        let mut b = header(2, req.sequence, req.port_id);
        b.extend_from_slice(&code.to_ne_bytes());
        b.extend_from_slice(&req.bytes());
        finish(b)
    }
    fn bound() -> NtsBoundSocket {
        let c = candidate();
        let q = c.first_request(PORT, SEQ).unwrap();
        c.confirm(&q, data(&reply(SEQ, PORT, COOKIE))).unwrap()
    }

    #[test]
    fn exact_request_binds_distinct_sockfs_and_vfs_inodes_and_cookie() {
        // Independent constants from the Linux UAPI and device encoding.
        let c = candidate();
        let q = c.first_request(PORT, SEQ).unwrap();
        let b = q.bytes();
        assert_eq!(read_u32(&b, 0).unwrap(), 40);
        assert_eq!(read_u16(&b, 4).unwrap(), 20);
        assert_eq!(read_u16(&b, 6).unwrap(), 1);
        assert_eq!(read_u32(&b, 8).unwrap(), SEQ);
        assert_eq!(read_u32(&b, 12).unwrap(), PORT);
        assert_eq!(&b[16..20], &[1, 0, 0, 0]);
        assert_eq!(read_u32(&b, 20).unwrap(), 128);
        assert_eq!(read_u32(&b, 24).unwrap(), SOCK_INO);
        assert_eq!(read_u32(&b, 28).unwrap(), 0x43);
        assert_eq!(&b[32..], &[255; 8]);
        assert_ne!(u64::from(SOCK_INO), c.directory.pathname_node().inode);
        assert!(match_vfs(c.directory.pathname_node(), FILE_INO, KERNEL_DEV));
        let mut bound = c.confirm(&q, data(&reply(SEQ, PORT, COOKIE))).unwrap();
        let q2 = bound.recheck_request(SEQ + 1).unwrap();
        assert_eq!(read_u32(&q2.bytes(), 32).unwrap(), COOKIE[0]);
        assert_eq!(read_u32(&q2.bytes(), 36).unwrap(), COOKIE[1]);
        assert!(
            bound
                .recheck(&candidate(), &q2, data(&reply(SEQ + 1, PORT, [5, 6])))
                .is_err()
        );
        bound
            .recheck(&candidate(), &q2, data(&reply(SEQ + 1, PORT, COOKIE)))
            .unwrap();
        assert!(bound.recheck_request(SEQ + 1).is_err());
        assert!(
            bound
                .recheck(&candidate(), &q2, data(&reply(SEQ + 1, PORT, COOKIE)))
                .is_err()
        );
        let wrong_port =
            NtsUnixDiagRequest::new(PORT + 1, SEQ + 2, SOCK_INO, Some(COOKIE)).unwrap();
        assert!(
            bound
                .recheck(
                    &candidate(),
                    &wrong_port,
                    data(&reply(SEQ + 2, PORT + 1, COOKIE))
                )
                .is_err()
        );
    }

    #[test]
    fn refuses_unrepresentable_path_and_incomplete_or_ambiguous_proc_identity() {
        let proc = proc_text();
        let link = fd_text();
        let fd = NtsSocketFdObservation {
            number: 6,
            link: &link,
            fdinfo_inode: u64::from(SOCK_INO),
            fdinfo_mount_id: 77,
        };
        let fds = [fd];
        let good = obs(daemon(), &proc, &fds);
        for (ino, dev) in [
            (u64::from(FILE_INO) + (1 << 32), STAT_DEV),
            (u64::from(FILE_INO), STAT_DEV + (1 << 32)),
        ] {
            assert!(
                NtsSocketCandidate::check_path(PATH, directory_with_inode(ino, dev), good).is_err()
            );
        }
        for p in [
            NtsDaemonIdentity { pid: 0, ..daemon() },
            NtsDaemonIdentity {
                start_ticks: 0,
                ..daemon()
            },
            NtsDaemonIdentity { uid: 0, ..daemon() },
            NtsDaemonIdentity {
                gid: 65534,
                ..daemon()
            },
            NtsDaemonIdentity {
                mount_namespace: NtsNamespaceIdentity {
                    device: 4,
                    inode: 0,
                },
                ..daemon()
            },
        ] {
            assert!(
                NtsSocketCandidate::check_path(PATH, directory(), obs(p, &proc, &fds)).is_err()
            );
        }
        for mutation in [
            NtsDaemonSocketObservation {
                diagnostic_network_namespace: daemon().pid_namespace,
                ..good
            },
            NtsDaemonSocketObservation {
                diagnostic_user_namespace: daemon().mount_namespace,
                ..good
            },
            NtsDaemonSocketObservation {
                socket_fds: &[],
                ..good
            },
        ] {
            assert!(NtsSocketCandidate::check_path(PATH, directory(), mutation).is_err());
        }
        for bad in [
            NtsSocketFdObservation {
                fdinfo_inode: u64::from(SOCK_INO) + 1,
                ..fd
            },
            NtsSocketFdObservation {
                link: "socket:[1]",
                ..fd
            },
            NtsSocketFdObservation {
                link: "socket:[0001]",
                ..fd
            },
            NtsSocketFdObservation {
                link: "socket:[4294967296]",
                ..fd
            },
            NtsSocketFdObservation {
                link: "socket:[0]",
                ..fd
            },
            NtsSocketFdObservation { number: 2, ..fd },
        ] {
            assert!(
                NtsSocketCandidate::check_path(PATH, directory(), obs(daemon(), &proc, &[bad]))
                    .is_err()
            );
        }
        for duplicate in [[fd, fd], [fd, NtsSocketFdObservation { number: 9, ..fd }]] {
            assert!(
                NtsSocketCandidate::check_path(PATH, directory(), obs(daemon(), &proc, &duplicate))
                    .is_err()
            );
        }
        let target_line = proc.lines().last().unwrap();
        for bad in [
            proc.replace(PROC_HEADER, "bad header"),
            proc.replace(PATH, "/private/nts/cmd/other.sock"),
            proc.replace("0002 01", "0001 01"),
            proc.replace("0002 01", "0002 03"),
            proc.replace("00000000 0002", "00000001 0002"),
            format!("{proc}{target_line}\n"),
            format!("{proc}{}\n", target_line.replace(PATH, "/other")),
            proc.trim_end().to_owned(),
            format!("{proc}unexpected\n"),
        ] {
            assert!(
                NtsSocketCandidate::check_path(PATH, directory(), obs(daemon(), &bad, &fds))
                    .is_err()
            );
        }
    }

    #[test]
    fn refuses_forged_header_sender_and_attribute_changes() {
        let c = candidate();
        let q = c.first_request(PORT, SEQ).unwrap();
        let raw = reply(SEQ, PORT, COOKIE);
        assert!(c.clone().confirm(&q, data(&raw)).is_ok());
        for bad in [
            NtsDiagDatagram {
                sender_address_length: 10,
                ..data(&raw)
            },
            NtsDiagDatagram {
                sender_family: 1,
                ..data(&raw)
            },
            NtsDiagDatagram {
                sender_pad: 1,
                ..data(&raw)
            },
            NtsDiagDatagram {
                sender_port_id: PORT,
                ..data(&raw)
            },
            NtsDiagDatagram {
                sender_groups: 1,
                ..data(&raw)
            },
            NtsDiagDatagram {
                message_flags: 32,
                ..data(&raw)
            },
            NtsDiagDatagram {
                message_flags: 8,
                ..data(&raw)
            },
            NtsDiagDatagram {
                ancillary_present: true,
                ..data(&raw)
            },
        ] {
            assert!(c.clone().confirm(&q, bad).is_err());
        }
        // Header, family/type/state, inode, name, VFS inode and device,
        // shutdown, UID and their alignment. A single-byte change to a
        // cookie is valid for first observation, but never on recheck.
        let name_size = (PATH.len() + 1 + 4 + 3) & !3;
        let vfs = 32 + name_size;
        let shutdown = vfs + 12;
        let uid = shutdown + 8;
        for offset in [
            0,
            4,
            6,
            8,
            12,
            16,
            17,
            18,
            19,
            20,
            32,
            34,
            36,
            vfs,
            vfs + 2,
            vfs + 4,
            vfs + 8,
            shutdown,
            shutdown + 2,
            shutdown + 4,
            shutdown + 5,
            uid,
            uid + 2,
            uid + 4,
        ] {
            let mut bad = raw.clone();
            bad[offset] ^= 1;
            assert!(
                c.clone().confirm(&q, data(&bad)).is_err(),
                "offset {offset}"
            );
        }
        for cookie in [[0, 0], NOCOOKIE] {
            assert!(
                c.clone()
                    .confirm(&q, data(&reply(SEQ, PORT, cookie)))
                    .is_err()
            );
        }
        for len in 0..raw.len() {
            assert!(
                c.clone().confirm(&q, data(&raw[..len])).is_err(),
                "length {len}"
            );
        }
        let mut extra = raw.clone();
        attr(&mut extra, 7, &NTS_RUN_UID.to_ne_bytes());
        assert!(c.clone().confirm(&q, data(&finish(extra))).is_err());
        assert!(
            c.clone()
                .confirm(&q, data(&reply(SEQ + 1, PORT, COOKIE)))
                .is_err()
        );
        assert!(
            c.clone()
                .confirm(&q, data(&reply(SEQ, PORT + 1, COOKIE)))
                .is_err()
        );
        assert!(c.first_request(0, SEQ).is_err());
        assert!(c.first_request(PORT, 0).is_err());
    }

    #[test]
    fn refuses_rebound_process_fd_directory_or_cookie_and_requires_full_enoent_echo() {
        let mut b = bound();
        let req = b.recheck_request(SEQ + 1).unwrap();
        let reply = reply(SEQ + 1, PORT, COOKIE);
        for changed in [
            NtsSocketCandidate {
                process: NtsDaemonIdentity {
                    start_ticks: 10,
                    ..daemon()
                },
                ..candidate()
            },
            NtsSocketCandidate {
                fd_mount_id: 78,
                ..candidate()
            },
            NtsSocketCandidate {
                fd: 7,
                ..candidate()
            },
            NtsSocketCandidate {
                directory: directory_with_inode(u64::from(FILE_INO) + 1, STAT_DEV),
                ..candidate()
            },
            NtsSocketCandidate {
                pathname: "/other/cmd/chronyd.sock".to_owned(),
                ..candidate()
            },
        ] {
            assert!(b.recheck(&changed, &req, data(&reply)).is_err());
        }
        let first = candidate().first_request(PORT, SEQ + 1).unwrap();
        assert!(b.recheck(&candidate(), &first, data(&reply)).is_err());
        assert!(b.recheck(&candidate(), &req, data(&reply)).is_ok());
        assert!(
            b.check_no_entry_reply(&req, data(&error_reply(&req, -2)))
                .is_err()
        );
        let req = b.recheck_request(SEQ + 2).unwrap();
        let missing = error_reply(&req, -2);
        for errno in [-116, -1, -22, 0] {
            assert!(
                b.check_no_entry_reply(&req, data(&error_reply(&req, errno)))
                    .is_err()
            );
        }
        for offset in [0, 4, 6, 8, 12, 16, 20, 24, 28, 32, 40, 48, 56] {
            let mut bad = missing.clone();
            bad[offset] ^= 1;
            assert!(
                b.check_no_entry_reply(&req, data(&bad)).is_err(),
                "{offset}"
            );
        }
        assert!(
            b.check_no_entry_reply(&first, data(&error_reply(&first, -2)))
                .is_err()
        );
        assert!(b.check_no_entry_reply(&req, data(&missing)).is_ok());
        assert!(b.recheck_request(SEQ + 3).is_err());
    }
}
