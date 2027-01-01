//! Dedicated exact diagnostic wire implementation, not connected to launch.
//! The execution scope deliberately has no public or crate constructor: a
//! future trusted launcher must bind it to the qualified helper and original
//! held kernel/namespace/clock authority before any live invocation is possible.
//! Dedicated read-only option getters independently check the held sockets
//! against the held NS_GET_ID scope, not the fresh default assumptions.
//! No live socket or timer is created by these tests.
//!
//! Use fresh, exclusive FDs created inside the confirmed single-threaded
//! observer. A narrow Linux UAPI adapter supplies the missing read-only
//! getters for rustix 1.1.6; no option is enabled or changed.
//! The exact full-error echo and flags are revalidated by the pure parser;
//! creation-time namespace identity is anchored before/after creation, not
//! inferred from the namespace of a received FD. No descriptor is passed in.
//! Kernel netlink unicast delivery can execute the handler synchronously in
//! sendto; the BOOTTIME timer bounds poll/adoption, not an already blocked
//! kernel syscall. A separately supervised helper/stop boundary remains mandatory.

pub(crate) mod options;

use std::io::IoSliceMut;

use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, openat, readlinkat},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvFlags, SendFlags, SocketAddrAny, SocketAddrUnix,
        SocketFlags, SocketType, bind, getpeername, getsockname,
        netlink::{self, SocketAddrNetlink},
        recvmsg, sendto, socket_with,
    },
    process::getpid,
    time::{
        ClockId, DynamicClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags,
        Timespec, clock_gettime, clock_gettime_dynamic, timerfd_create, timerfd_settime,
    },
};

use super::{
    BAD, Checked, HeldNode, NtsHeldKernelHandler, PROC_MAGIC, child, fs_kind, held_node, read_fixed,
};
use crate::native_clock_anchor::MonotonicSample;
use crate::native_nts_collector::{NTS_RUN_GID, NTS_RUN_UID, NtsCollectorPlan};
use crate::native_nts_command_scope::observer::NtsHeldIdleSocket;
use crate::native_nts_proc_observer::{NtsHeldDaemonProc, NtsProcSocketSample};
use crate::native_nts_reports::NtsClockObservation;
use crate::native_nts_socket_identity::{
    NtsBoundSocket, NtsDiagDatagram, NtsNamespaceIdentity, NtsSocketCandidate, NtsUnixDiagRequest,
    qualification::{
        NtsBracketEvidence, NtsDiagBracket, NtsDiagControlSession, NtsDiagTransportObservation,
        NtsInitialControlEvidence, NtsUnboundControl, NtsUnboundControlObservation,
    },
};

const NSFS_MAGIC: u64 = 0x6e736673;
const SOCKFS_MAGIC: u64 = 0x534f434b;
const MAX_STATUS: usize = 64 * 1024;
const MAX_REPLY: usize = 256;
const MAX_REQUEST_NS: u64 = 2_000_000_000;
const NANO: u64 = 1_000_000_000;
const NS_NAMES: [&str; 5] = ["pid", "net", "user", "time", "mnt"];

/// Future launch-only scope. No public constructor, no Deserialize, no
/// conversion from synthetic or caller-observed data. Actual independent
/// launch, cgroup/FD-sharing and boot-time qualification is still required.
#[derive(Debug)]
pub struct NtsDiagExecutionScope {
    observer_pid: u32,
    namespaces: [NtsNamespaceIdentity; 5],
    namespace_ids: [u64; 5],
    boottime_deadline_ns: u64,
}

fn decimal(s: &str) -> Checked<u64> {
    if s.is_empty() || !s.bytes().all(|x| x.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}
fn status_field(raw: &str, label: &str) -> Checked<Vec<u64>> {
    let mut lines = raw.lines().filter_map(|line| line.strip_prefix(label));
    let result = lines
        .next()
        .ok_or(BAD)?
        .split_ascii_whitespace()
        .map(decimal)
        .collect::<Checked<Vec<_>>>()?;
    if lines.next().is_some() || result.is_empty() {
        return Err(BAD);
    }
    Ok(result)
}
fn check_status(raw: &[u8], pid: u32) -> Checked<()> {
    if raw.is_empty() || raw.len() > MAX_STATUS || raw.last() != Some(&b'\n') || raw.contains(&0) {
        return Err(BAD);
    }
    let raw = std::str::from_utf8(raw).map_err(|_| BAD)?;
    for field in ["Pid:", "Tgid:", "NSpid:", "NStgid:"] {
        if status_field(raw, field)? != [u64::from(pid)] {
            return Err(BAD);
        }
    }
    if status_field(raw, "Uid:")? != [u64::from(NTS_RUN_UID); 4]
        || status_field(raw, "Gid:")? != [u64::from(NTS_RUN_GID); 4]
        || status_field(raw, "Threads:")? != [1]
    {
        return Err(BAD);
    }
    Ok(())
}

fn check_self(proc: &OwnedFd, pid: u32) -> Checked<()> {
    if pid == 0
        || getpid().as_raw_nonzero().get() as u32 != pid
        || readlinkat(proc, "self", Vec::new())
            .map_err(|_| BAD)?
            .as_bytes()
            != pid.to_string().as_bytes()
        || readlinkat(proc, "thread-self", Vec::new())
            .map_err(|_| BAD)?
            .as_bytes()
            != format!("{pid}/task/{pid}").as_bytes()
    {
        return Err(BAD);
    }
    Ok(())
}
fn namespace_fds(observer: &OwnedFd) -> Checked<Vec<OwnedFd>> {
    let ns = child(
        observer,
        "ns",
        OFlags::RDONLY | OFlags::DIRECTORY,
        PROC_MAGIC,
    )?;
    NS_NAMES
        .iter()
        .map(|name| {
            // Only fixed procfs magic links are deliberately followed.
            let fd = openat(&ns, *name, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
                .map_err(|_| BAD)?;
            fs_kind(&fd, NSFS_MAGIC)?;
            Ok(fd)
        })
        .collect()
}
fn namespace_nodes(fds: &[OwnedFd]) -> Checked<Vec<NtsNamespaceIdentity>> {
    fds.iter()
        .map(|fd| {
            fs_kind(fd, NSFS_MAGIC)?;
            let n = held_node(fd)?;
            Ok(NtsNamespaceIdentity {
                device: n.device,
                inode: n.inode,
            })
        })
        .collect()
}
fn namespace_ids(fds: &[OwnedFd]) -> Checked<Vec<u64>> {
    let kinds = [
        options::NamespaceKind::Pid,
        options::NamespaceKind::Net,
        options::NamespaceKind::User,
        options::NamespaceKind::Time,
        options::NamespaceKind::Mount,
    ];
    if fds.len() != kinds.len() {
        return Err(BAD);
    }
    fds.iter()
        .zip(kinds)
        .map(|(fd, kind)| {
            fs_kind(fd, NSFS_MAGIC)?;
            options::namespace_id(fd, kind)
        })
        .collect()
}

struct HeldObserver {
    scope: NtsDiagExecutionScope,
    proc_dir: OwnedFd,
    proc_node: HeldNode,
    namespaces: Vec<OwnedFd>,
}
impl HeldObserver {
    fn capture(handler: &NtsHeldKernelHandler, scope: NtsDiagExecutionScope) -> Checked<Self> {
        handler.recheck()?;
        check_self(&handler.proc_root, scope.observer_pid)?;
        let proc_dir = child(
            &handler.proc_root,
            &scope.observer_pid.to_string(),
            OFlags::RDONLY | OFlags::DIRECTORY,
            PROC_MAGIC,
        )?;
        let proc_node = held_node(&proc_dir)?;
        let namespaces = namespace_fds(&proc_dir)?;
        let result = Self {
            scope,
            proc_dir,
            proc_node,
            namespaces,
        };
        result.recheck(handler)?;
        Ok(result)
    }
    fn recheck(&self, handler: &NtsHeldKernelHandler) -> Checked<()> {
        check_self(&handler.proc_root, self.scope.observer_pid)?;
        if held_node(&self.proc_dir)? != self.proc_node
            || held_node(child(
                &handler.proc_root,
                &self.scope.observer_pid.to_string(),
                OFlags::RDONLY | OFlags::DIRECTORY,
                PROC_MAGIC,
            )?)? != self.proc_node
            || namespace_nodes(&self.namespaces)? != self.scope.namespaces
            || namespace_ids(&self.namespaces)? != self.scope.namespace_ids
        {
            return Err(BAD);
        }
        let fresh = namespace_fds(&self.proc_dir)?;
        if namespace_nodes(&fresh)? != self.scope.namespaces
            || namespace_ids(&fresh)? != self.scope.namespace_ids
        {
            return Err(BAD);
        }
        check_status(
            &read_fixed(&self.proc_dir, "status", PROC_MAGIC, MAX_STATUS)?,
            self.scope.observer_pid,
        )?;
        if boottime_ns()? >= self.scope.boottime_deadline_ns {
            return Err(BAD);
        }
        check_self(&handler.proc_root, self.scope.observer_pid)
    }
}

fn boottime_ns() -> Checked<u64> {
    let t = clock_gettime(ClockId::Boottime);
    if !(0..NANO as i64).contains(&t.tv_nsec) {
        return Err(BAD);
    }
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(NANO))
        .and_then(|v| v.checked_add(t.tv_nsec as u64))
        .ok_or(BAD)
}
fn request_deadline(now: u64, outer: u64) -> Checked<u64> {
    if now >= outer {
        return Err(BAD);
    }
    Ok(now.checked_add(MAX_REQUEST_NS).ok_or(BAD)?.min(outer))
}
fn timespec(ns: u64) -> Checked<Timespec> {
    Ok(Timespec {
        tv_sec: i64::try_from(ns / NANO).map_err(|_| BAD)?,
        tv_nsec: (ns % NANO) as i64,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketIdentity {
    node: HeldNode,
    cookie: u64,
    netns_cookie: u64,
}
fn socket_identity(fd: &OwnedFd, is_netlink: bool, expected_netns: u64) -> Checked<SocketIdentity> {
    fs_kind(fd, SOCKFS_MAGIC)?;
    if fstat(fd).map_err(|_| BAD)?.st_mode & 0o170000 != 0o140000 {
        return Err(BAD);
    }
    let node = held_node(fd)?;
    if u32::try_from(node.inode).ok().filter(|x| *x != 0).is_none() {
        return Err(BAD);
    }
    let (cookie, netns_cookie) = options::check_socket(fd, is_netlink)?;
    if netns_cookie != expected_netns {
        return Err(BAD);
    }
    Ok(SocketIdentity {
        node,
        cookie,
        netns_cookie,
    })
}
fn canonical_netlink(addr: SocketAddrAny, expected_port: Option<u32>) -> Checked<u32> {
    // Rustix's conversion asserts if the kernel address is too short; test
    // length first. Exact raw canonical comparison also retains nl_pad.
    if addr.addr_len() != 12 || addr.address_family() != AddressFamily::NETLINK {
        return Err(BAD);
    }
    let decoded = SocketAddrNetlink::try_from(addr.clone()).map_err(|_| BAD)?;
    if decoded.groups() != 0
        || expected_port.is_some_and(|p| p != decoded.pid())
        || addr != SocketAddrAny::from(SocketAddrNetlink::new(decoded.pid(), 0))
    {
        return Err(BAD);
    }
    Ok(decoded.pid())
}
fn check_diag(fd: &OwnedFd, expected_netns: u64) -> Checked<(SocketIdentity, u32)> {
    let identity = socket_identity(fd, true, expected_netns)?;
    // Netlink reports zero dst port/groups on an unconnected socket.
    // This is not proof of never-connected; exclusive creation prohibits
    // connect and FD sharing independently.
    canonical_netlink(getpeername(fd).map_err(|_| BAD)?.ok_or(BAD)?, Some(0))?;
    let port = canonical_netlink(getsockname(fd).map_err(|_| BAD)?, None)?;
    if port == 0 {
        return Err(BAD);
    }
    Ok((identity, port))
}
fn check_control(fd: &OwnedFd, expected_netns: u64) -> Checked<SocketIdentity> {
    let identity = socket_identity(fd, false, expected_netns)?;
    let address = getsockname(fd).map_err(|_| BAD)?;
    if address.addr_len() != 2
        || address.address_family() != AddressFamily::UNIX
        || !SocketAddrUnix::try_from(address)
            .map_err(|_| BAD)?
            .is_unnamed()
    {
        return Err(BAD);
    }
    Ok(identity)
}

/// Owns both sockets. The only supported operation is an exact diagnostic
/// request, not dump, generic sendmsg or a public raw FD. The helper never
/// touches the control socket except metadata/getsockopt; no autobind.
pub struct NtsDiagnosticWire<'a> {
    handler: &'a NtsHeldKernelHandler,
    observer: HeldObserver,
    diag: OwnedFd,
    diag_identity: SocketIdentity,
    control: OwnedFd,
    control_identity: SocketIdentity,
    port: u32,
    last_sequence: u32,
    invalid: bool,
}
impl<'a> NtsDiagnosticWire<'a> {
    /// Unreachable from current production CLI: no execution scope issuer.
    /// No host settings changed. No socket creation until held handler and
    /// independently qualified per-thread scope are checked.
    pub fn open(handler: &'a NtsHeldKernelHandler, scope: NtsDiagExecutionScope) -> Checked<Self> {
        let observer = HeldObserver::capture(handler, scope)?;
        handler.recheck()?;
        observer.recheck(handler)?;
        let diag = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(netlink::SOCK_DIAG),
        )
        .map_err(|_| BAD)?;
        bind(&diag, &SocketAddrNetlink::new(0, 0)).map_err(|_| BAD)?;
        observer.recheck(handler)?;
        let control = socket_with(
            AddressFamily::UNIX,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| BAD)?;
        let (diag_identity, port) = check_diag(&diag, observer.scope.namespace_ids[1])?;
        let control_identity = check_control(&control, observer.scope.namespace_ids[1])?;
        if diag_identity.node.inode == control_identity.node.inode
            || diag_identity.cookie == control_identity.cookie
        {
            return Err(BAD);
        }
        let wire = Self {
            handler,
            observer,
            diag,
            diag_identity,
            control,
            control_identity,
            port,
            last_sequence: 0,
            invalid: false,
        };
        wire.recheck()?;
        Ok(wire)
    }
    fn recheck(&self) -> Checked<()> {
        self.handler.recheck()?;
        self.observer.recheck(self.handler)?;
        if check_diag(&self.diag, self.observer.scope.namespace_ids[1])?
            != (self.diag_identity, self.port)
            || check_control(&self.control, self.observer.scope.namespace_ids[1])?
                != self.control_identity
        {
            return Err(BAD);
        }
        self.observer.recheck(self.handler)
    }
    /// Qualify this exact held transport with positive, wrong-cookie and
    /// positive controls. Every response is checked before the next send;
    /// consuming self drops both sockets on any failure. No raw generic
    /// exchange API is exported.
    pub fn qualify(mut self) -> Checked<NtsQualifiedDiagnosticWire<'a>> {
        let handler_before = self.handler.recheck()?;
        let (transport, source) = self.observations()?;
        let control = NtsUnboundControl::check(transport, source)?;
        let first = control.first_request(1)?;
        let first_reply = self.exchange(&first)?;
        control.check_positive(&first, first_reply.datagram())?;
        let stale = control.stale_request(2)?;
        let stale_reply = self.exchange(&stale)?;
        control.check_stale(&stale, stale_reply.datagram())?;
        let exact = control.exact_request(3)?;
        let exact_reply = self.exchange(&exact)?;
        control.check_positive(&exact, exact_reply.datagram())?;
        let handler_after = self.handler.recheck()?;
        let (transport_after, control_after) = self.observations()?;
        let session = NtsDiagControlSession::qualify(
            *self.handler.qualification(),
            control,
            NtsInitialControlEvidence {
                handler_before,
                first_request: &first,
                first_reply: first_reply.datagram(),
                stale_request: &stale,
                stale_reply: stale_reply.datagram(),
                exact_request: &exact,
                exact_reply: exact_reply.datagram(),
                handler_after,
                transport_after,
                control_after,
            },
        )?;
        Ok(NtsQualifiedDiagnosticWire {
            wire: self,
            control,
            session,
            invalid: false,
        })
    }

    /// Metadata from exactly these held FDs. Sample before and after each
    /// wire group; the pure qualification requires both to match.
    fn observations(&self) -> Checked<(NtsDiagTransportObservation, NtsUnboundControlObservation)> {
        if self.invalid {
            return Err(BAD);
        }
        self.recheck()?;
        let network_namespace = self.observer.scope.namespaces[1];
        let user_namespace = self.observer.scope.namespaces[2];
        Ok((
            NtsDiagTransportObservation {
                port_id: self.port,
                socket_inode: self.diag_identity.node.inode,
                network_namespace,
                user_namespace,
                observer_fsuid: NTS_RUN_UID,
            },
            NtsUnboundControlObservation {
                socket_inode: self.control_identity.node.inode,
                socket_cookie: self.control_identity.cookie,
                network_namespace,
                user_namespace,
                uid: NTS_RUN_UID,
            },
        ))
    }
    /// Exactly one sequential request. Once any wire step fails, this
    /// socket pair is permanently unusable. The caller must additionally
    /// consume the pure control/target contract and discard on rejection.
    fn exchange(&mut self, request: &NtsUnixDiagRequest) -> Checked<NtsWireReply> {
        if self.invalid {
            return Err(BAD);
        }
        self.invalid = true;
        if request.port_id != self.port
            || self.last_sequence.checked_add(1) != Some(request.sequence)
        {
            return Err(BAD);
        }
        self.recheck()?;
        let deadline = request_deadline(boottime_ns()?, self.observer.scope.boottime_deadline_ns)?;
        let timer = timerfd_create(
            TimerfdClockId::Boottime,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
        )
        .map_err(|_| BAD)?;
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        timerfd_settime(
            &timer,
            TimerfdTimerFlags::ABSTIME,
            &Itimerspec {
                it_interval: zero,
                it_value: timespec(deadline)?,
            },
        )
        .map_err(|_| BAD)?;
        if boottime_ns()? >= deadline {
            return Err(BAD);
        }
        let bytes = request.bytes();
        if sendto(
            &self.diag,
            &bytes,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            &SocketAddrNetlink::new(0, 0),
        )
        .map_err(|_| BAD)?
            != bytes.len()
        {
            return Err(BAD);
        }
        let mut watched = [
            PollFd::new(&self.diag, PollFlags::IN),
            PollFd::new(&timer, PollFlags::IN),
        ];
        if poll(&mut watched, None).map_err(|_| BAD)? != 1
            || watched[0].revents() != PollFlags::IN
            || !watched[1].revents().is_empty()
            || boottime_ns()? >= deadline
        {
            return Err(BAD);
        }
        let mut bytes = [0u8; MAX_REPLY];
        let mut iov = [IoSliceMut::new(&mut bytes)];
        // Zero ancillary capacity: any ancillary data becomes MSG_CTRUNC;
        // all returned flags (including truncation) are forbidden.
        let mut ancillary = RecvAncillaryBuffer::default();
        let response = recvmsg(
            &self.diag,
            &mut iov,
            &mut ancillary,
            RecvFlags::DONTWAIT | RecvFlags::TRUNC,
        )
        .map_err(|_| BAD)?;
        if !response.flags.is_empty()
            || !(16..=MAX_REPLY).contains(&response.bytes)
            || canonical_netlink(response.address.ok_or(BAD)?, Some(0))? != 0
            || boottime_ns()? >= deadline
        {
            return Err(BAD);
        }
        self.recheck()?;
        if boottime_ns()? >= deadline {
            return Err(BAD);
        }
        self.last_sequence = request.sequence;
        self.invalid = false;
        Ok(NtsWireReply {
            bytes: bytes[..response.bytes].to_vec(),
        })
    }
}

/// Only the qualified initial and live exact-target routes. An actual
/// stopped-target route remains unavailable until independent full-scope
/// stop and pathname-absence authority is integrated. Live admission is
/// exclusively through held daemon and directory observations; no raw
/// candidate or pure metadata binding can be supplied to these methods.
pub struct NtsQualifiedDiagnosticWire<'a> {
    wire: NtsDiagnosticWire<'a>,
    control: NtsUnboundControl,
    session: NtsDiagControlSession,
    invalid: bool,
}
/// Opaque live binding. Original held input handles and baseline sampled
/// descriptors survive every recheck; a pure NtsBoundSocket cannot be
/// substituted, nor can the token be moved to a different wire.
pub struct NtsLiveSocketBinding<'target, 'directory> {
    plan: &'target NtsCollectorPlan,
    directory: &'target NtsHeldIdleSocket<'directory>,
    daemon: &'target NtsHeldDaemonProc,
    baseline: NtsProcSocketSample,
    bound: NtsBoundSocket,
    diagnostic: SocketIdentity,
    control: SocketIdentity,
    port: u32,
}

/// A local clock sample obtained within the same retained live wire,
/// daemon and time namespace. This is still a measurement, not UTC or
/// execution authority. Later batch collection must keep the same binding.
pub struct NtsLiveClockSample {
    observation: NtsClockObservation,
    time_namespace_id: u64,
    target: NtsSocketCandidate,
    target_cookie: [u32; 2],
    plan_digest: [u8; 32],
    diagnostic: SocketIdentity,
    control: SocketIdentity,
    port: u32,
}
impl NtsLiveClockSample {
    pub fn observation(&self) -> NtsClockObservation {
        self.observation
    }

    pub fn same_scope(&self, other: &Self) -> bool {
        self.time_namespace_id == other.time_namespace_id
            && self.target == other.target
            && self.target_cookie == other.target_cookie
            && self.plan_digest == other.plan_digest
            && self.diagnostic == other.diagnostic
            && self.control == other.control
            && self.port == other.port
            && self.observation.monotonic.boot_id == other.observation.monotonic.boot_id
            && self.observation.monotonic.time_namespace_device
                == other.observation.monotonic.time_namespace_device
            && self.observation.monotonic.time_namespace_inode
                == other.observation.monotonic.time_namespace_inode
    }
}

fn sample_ns(value: Timespec) -> Checked<u64> {
    if !(0..NANO as i64).contains(&value.tv_nsec) {
        return Err(BAD);
    }
    let ns = u64::try_from(value.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(NANO))
        .and_then(|s| s.checked_add(value.tv_nsec as u64))
        .ok_or(BAD)?;
    if ns == 0 {
        return Err(BAD);
    }
    Ok(ns)
}

fn checked_clock_observation(
    boot_id: [u8; 16],
    time: NtsNamespaceIdentity,
    time_id: u64,
    readings: [u64; 4],
    deadline: u64,
) -> Checked<NtsClockObservation> {
    let [before, raw, realtime, after] = readings;
    let monotonic = MonotonicSample {
        boot_id: uuid::Uuid::from_bytes(boot_id),
        time_namespace_device: time.device,
        time_namespace_inode: time.inode,
        boottime_before_ns: before,
        monotonic_raw_ns: raw,
        boottime_after_ns: after,
    };
    if !monotonic.valid()
        || matches!(time_id, 0 | u64::MAX)
        || before == 0
        || raw == 0
        || realtime == 0
        || after >= deadline
    {
        return Err(BAD);
    }
    Ok(NtsClockObservation {
        monotonic,
        realtime_unix_ns: realtime,
    })
}

fn check_namespace_binding(
    expected_nodes: [NtsNamespaceIdentity; 5],
    expected_ids: [u64; 5],
    observed_nodes: [NtsNamespaceIdentity; 5],
    observed_ids: [u64; 5],
) -> Checked<()> {
    if expected_nodes != observed_nodes
        || expected_ids != observed_ids
        || expected_nodes.iter().any(|node| node.inode == 0)
        || expected_ids.iter().any(|id| matches!(*id, 0 | u64::MAX))
        || expected_ids
            .iter()
            .enumerate()
            .any(|(index, id)| expected_ids[..index].contains(id))
    {
        return Err(BAD);
    }
    Ok(())
}

impl NtsQualifiedDiagnosticWire<'_> {
    fn target_sequence(&self) -> Checked<u32> {
        self.wire.last_sequence.checked_add(2).ok_or(BAD)
    }
    fn run_bracket(
        &mut self,
        candidate: &NtsSocketCandidate,
        target: NtsUnixDiagRequest,
    ) -> Checked<(NtsDiagBracket<'_>, NtsWireReply)> {
        let handler_before = self.wire.handler.recheck()?;
        let (transport_before, control_before) = self.wire.observations()?;
        self.control.recheck(transport_before, control_before)?;
        if candidate.process.network_namespace != transport_before.network_namespace
            || candidate.process.user_namespace != transport_before.user_namespace
            || candidate.process.pid_namespace != self.wire.observer.scope.namespaces[0]
            || candidate.process.time_namespace != self.wire.observer.scope.namespaces[3]
            || candidate.process.mount_namespace != self.wire.observer.scope.namespaces[4]
            || target.port_id != transport_before.port_id
            || target.socket_inode != candidate.socket_inode
            || u64::from(target.socket_inode) == transport_before.socket_inode
            || u64::from(target.socket_inode) == control_before.socket_inode
            || target.sequence != self.target_sequence()?
        {
            return Err(BAD);
        }
        let before = self
            .control
            .exact_request(self.wire.last_sequence.checked_add(1).ok_or(BAD)?)?;
        let before_reply = self.wire.exchange(&before)?;
        self.control
            .check_positive(&before, before_reply.datagram())?;
        let target_reply = self.wire.exchange(&target)?;
        // Payload verification prior to any further send, then bracketed
        // final adoption only after the following positive control succeeds.
        target.match_socket(candidate, target_reply.datagram())?;
        let after = self
            .control
            .exact_request(target.sequence.checked_add(1).ok_or(BAD)?)?;
        let after_reply = self.wire.exchange(&after)?;
        self.control
            .check_positive(&after, after_reply.datagram())?;
        let handler_after = self.wire.handler.recheck()?;
        let (transport_after, control_after) = self.wire.observations()?;
        let bracket = self.session.check_bracket(NtsBracketEvidence {
            handler_before,
            before_request: &before,
            before_reply: before_reply.datagram(),
            target: &target,
            after_request: &after,
            after_reply: after_reply.datagram(),
            handler_after,
            transport_after,
            control_after,
        })?;
        Ok((bracket, target_reply))
    }
    fn sample_held_target(
        &self,
        plan: &NtsCollectorPlan,
        directory: &NtsHeldIdleSocket<'_>,
        daemon: &NtsHeldDaemonProc,
    ) -> Checked<(NtsProcSocketSample, NtsSocketCandidate)> {
        self.wire.recheck()?;
        let idle = directory.recheck_for_plan(plan).map_err(|_| BAD)?;
        directory
            .check_daemon_binary(plan, daemon.executable())
            .map_err(|_| BAD)?;
        let sample = daemon.sample()?;
        let (nodes, ids) = sample.scope_namespaces();
        let scope = &self.wire.observer.scope;
        check_namespace_binding(scope.namespaces, scope.namespace_ids, nodes, ids)?;
        if directory.recheck_for_plan(plan).map_err(|_| BAD)? != idle {
            return Err(BAD);
        }
        let candidate = sample.candidate(plan, idle, scope.namespaces[1], scope.namespaces[2])?;
        self.wire.recheck()?;
        Ok((sample, candidate))
    }

    /// Read the actual local clocks between retained target metadata
    /// observations. No network/NTP query, clock set or scope issuance.
    /// The caller must still recheck the exact cookie around every chronyc
    /// invocation and keep the original binding through the entire batch.
    pub fn sample_clock(
        &mut self,
        binding: &NtsLiveSocketBinding<'_, '_>,
    ) -> Checked<NtsLiveClockSample> {
        if self.invalid {
            return Err(BAD);
        }
        self.invalid = true;
        if binding.diagnostic != self.wire.diag_identity
            || binding.control != self.wire.control_identity
            || binding.port != self.wire.port
        {
            return Err(BAD);
        }
        let (before_sample, before_candidate) =
            self.sample_held_target(binding.plan, binding.directory, binding.daemon)?;
        binding.baseline.recheck_descriptors(&before_sample)?;
        if binding.bound.candidate != before_candidate {
            return Err(BAD);
        }

        let before = sample_ns(
            clock_gettime_dynamic(DynamicClockId::Known(ClockId::Boottime)).map_err(|_| BAD)?,
        )?;
        let raw = sample_ns(
            clock_gettime_dynamic(DynamicClockId::Known(ClockId::MonotonicRaw)).map_err(|_| BAD)?,
        )?;
        let realtime = sample_ns(
            clock_gettime_dynamic(DynamicClockId::Known(ClockId::Realtime)).map_err(|_| BAD)?,
        )?;
        let after = sample_ns(
            clock_gettime_dynamic(DynamicClockId::Known(ClockId::Boottime)).map_err(|_| BAD)?,
        )?;
        let scope = &self.wire.observer.scope;
        let observation = checked_clock_observation(
            self.wire.handler.expected.boot_id,
            scope.namespaces[3],
            scope.namespace_ids[3],
            [before, raw, realtime, after],
            scope.boottime_deadline_ns,
        )?;
        let time_namespace_id = scope.namespace_ids[3];
        let (after_sample, after_candidate) =
            self.sample_held_target(binding.plan, binding.directory, binding.daemon)?;
        binding.baseline.recheck_descriptors(&after_sample)?;
        if before_candidate != after_candidate {
            return Err(BAD);
        }
        let result = NtsLiveClockSample {
            observation,
            time_namespace_id,
            target: binding.bound.candidate.clone(),
            target_cookie: binding.bound.cookie,
            plan_digest: *binding.plan.authority_digest(),
            diagnostic: self.wire.diag_identity,
            control: self.wire.control_identity,
            port: self.wire.port,
        };
        self.invalid = false;
        Ok(result)
    }

    pub fn confirm_target<'target, 'directory>(
        &mut self,
        plan: &'target NtsCollectorPlan,
        directory: &'target NtsHeldIdleSocket<'directory>,
        daemon: &'target NtsHeldDaemonProc,
    ) -> Checked<NtsLiveSocketBinding<'target, 'directory>> {
        if self.invalid {
            return Err(BAD);
        }
        self.invalid = true;
        let (before, candidate) = self.sample_held_target(plan, directory, daemon)?;
        let request = candidate.first_request(self.wire.port, self.target_sequence()?)?;
        let (bracket, reply) = self.run_bracket(&candidate, request)?;
        let bound = bracket.confirm_target(candidate, reply.datagram())?;
        let (after, after_candidate) = self.sample_held_target(plan, directory, daemon)?;
        before.recheck_descriptors(&after)?;
        if bound.candidate != after_candidate {
            return Err(BAD);
        }
        let binding = NtsLiveSocketBinding {
            plan,
            directory,
            daemon,
            baseline: before,
            bound,
            diagnostic: self.wire.diag_identity,
            control: self.wire.control_identity,
            port: self.wire.port,
        };
        self.invalid = false;
        Ok(binding)
    }

    pub fn recheck_target(&mut self, binding: &mut NtsLiveSocketBinding<'_, '_>) -> Checked<()> {
        if self.invalid {
            return Err(BAD);
        }
        self.invalid = true;
        if binding.diagnostic != self.wire.diag_identity
            || binding.control != self.wire.control_identity
            || binding.port != self.wire.port
        {
            return Err(BAD);
        }
        let (before, candidate) =
            self.sample_held_target(binding.plan, binding.directory, binding.daemon)?;
        binding.baseline.recheck_descriptors(&before)?;
        if binding.bound.candidate != candidate {
            return Err(BAD);
        }
        let request = binding.bound.recheck_request(self.target_sequence()?)?;
        let (bracket, reply) = self.run_bracket(&candidate, request)?;
        bracket.recheck_target(&mut binding.bound, &candidate, reply.datagram())?;
        let (after, after_candidate) =
            self.sample_held_target(binding.plan, binding.directory, binding.daemon)?;
        binding.baseline.recheck_descriptors(&after)?;
        if candidate != after_candidate {
            return Err(BAD);
        }
        self.invalid = false;
        Ok(())
    }
}

/// Owned bounded datagram, constructed only after complete kernel-address,
/// bounds, flag, deadline and source-handle checks; payload still untrusted
/// until consumed by the exact protocol parser.
struct NtsWireReply {
    bytes: Vec<u8>,
}
impl NtsWireReply {
    fn datagram(&self) -> NtsDiagDatagram<'_> {
        NtsDiagDatagram {
            sender_address_length: 12,
            sender_family: 16,
            sender_pad: 0,
            sender_port_id: 0,
            sender_groups: 0,
            message_flags: 0,
            ancillary_present: false,
            bytes: &self.bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_clock_sample_shapes_reject_invalid_times_ids_and_deadlines() {
        let time = NtsNamespaceIdentity {
            device: 4,
            inode: 15,
        };
        let result = checked_clock_observation([1; 16], time, 99, [10, 20, 30, 11], 12).unwrap();
        assert_eq!(result.realtime_unix_ns, 30);
        assert_eq!(result.monotonic.monotonic_raw_ns, 20);
        assert!(checked_clock_observation([0; 16], time, 99, [10, 20, 30, 11], 12).is_err());
        assert!(checked_clock_observation([1; 16], time, 0, [10, 20, 30, 11], 12).is_err());
        assert!(checked_clock_observation([1; 16], time, 99, [12, 20, 30, 11], 13).is_err());
        assert!(checked_clock_observation([1; 16], time, 99, [10, 20, 30, 12], 12).is_err());
        assert!(
            checked_clock_observation([1; 16], time, 99, [10, 20, 30, 250_000_011], 250_000_012)
                .is_err()
        );
        assert!(checked_clock_observation([1; 16], time, 99, [10, 0, 30, 11], 12).is_err());
        assert!(
            sample_ns(Timespec {
                tv_sec: -1,
                tv_nsec: 0
            })
            .is_err()
        );
        assert!(
            sample_ns(Timespec {
                tv_sec: 1,
                tv_nsec: 1_000_000_000
            })
            .is_err()
        );
        assert!(
            sample_ns(Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0
            })
            .is_err()
        );
        assert_eq!(
            sample_ns(Timespec {
                tv_sec: 1,
                tv_nsec: 2
            })
            .unwrap(),
            NANO + 2
        );
    }
    #[test]
    fn scope_binding_requires_all_five_distinct_64bit_ids_and_nodes() {
        let nodes = std::array::from_fn(|i| NtsNamespaceIdentity {
            device: 4,
            inode: i as u64 + 10,
        });
        let ids = [101, 102, 103, 104, 105];
        assert!(check_namespace_binding(nodes, ids, nodes, ids).is_ok());
        for index in 0..5 {
            let mut wrong = nodes;
            wrong[index].inode += 100;
            assert!(check_namespace_binding(nodes, ids, wrong, ids).is_err());
            let mut wrong = ids;
            wrong[index] += 100;
            assert!(check_namespace_binding(nodes, ids, nodes, wrong).is_err());
        }
        assert!(
            check_namespace_binding(
                nodes,
                [101, 102, 103, 104, 104],
                nodes,
                [101, 102, 103, 104, 104]
            )
            .is_err()
        );
        assert!(
            check_namespace_binding(
                nodes,
                [0, 102, 103, 104, 105],
                nodes,
                [0, 102, 103, 104, 105]
            )
            .is_err()
        );
    }
    #[test]
    fn canonical_sender_rejects_userspace_multicast_or_wrong_family() {
        assert_eq!(
            canonical_netlink(SocketAddrNetlink::new(0, 0).into(), Some(0)),
            Ok(0)
        );
        assert!(canonical_netlink(SocketAddrNetlink::new(12, 0).into(), Some(0)).is_err());
        assert!(canonical_netlink(SocketAddrNetlink::new(0, 1).into(), Some(0)).is_err());
        let addr: SocketAddrAny =
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1).into();
        assert!(canonical_netlink(addr, Some(0)).is_err());
        assert_eq!(
            canonical_netlink(SocketAddrNetlink::new(12, 0).into(), None),
            Ok(12)
        );
    }
    #[test]
    fn deadline_is_bounded_by_operation_and_local_budget() {
        assert_eq!(request_deadline(10, 11), Ok(11));
        assert_eq!(
            request_deadline(10, 10 + MAX_REQUEST_NS * 2),
            Ok(10 + MAX_REQUEST_NS)
        );
        assert!(request_deadline(10, 10).is_err());
        assert!(request_deadline(10, 9).is_err());
        assert!(request_deadline(u64::MAX - 1, u64::MAX).is_err());
        assert_eq!(
            timespec(NANO + 1).unwrap(),
            Timespec {
                tv_sec: 1,
                tv_nsec: 1
            }
        );
    }
    #[test]
    fn observer_requires_one_thread_same_active_pid_and_fixed_ids() {
        let good=b"Tgid:\t42\nPid:\t42\nNStgid:\t42\nNSpid:\t42\nUid:\t10001\t10001\t10001\t10001\nGid:\t10001\t10001\t10001\t10001\nThreads:\t1\n";
        assert!(check_status(good, 42).is_ok());
        assert!(check_status(good, 41).is_err());
        let good = std::str::from_utf8(good).unwrap();
        for bad in [
            good.replace("Threads:\t1", "Threads:\t2"),
            good.replace("NSpid:\t42", "NSpid:\t42\t1"),
            good.replace("Uid:\t10001", "Uid:\t0"),
            format!("{good}Pid:\t42\n"),
        ] {
            assert!(check_status(bad.as_bytes(), 42).is_err());
        }
    }
}
