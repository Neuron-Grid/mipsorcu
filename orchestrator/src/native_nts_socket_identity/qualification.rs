//! Pure evidence checks for stable UNIX_DIAG availability and the independent
//! unbound positive control. This code does not open sockets, load modules,
//! change kernel settings, or provide a permission to send a query.
//!
//! The caller must verify the exact running kernel/build/config independently,
//! retain the observed boot/namespace/module/socket handles, and guarantee no
//! concurrent privileged host mutation. Reading `Live` is not preventing an
//! unload; even `modules_disabled=1` alone does not stop modprobe execution.

use super::{
    AF_UNIX, Checked, InvalidNtsSocketIdentity, NLMSG_ERROR, NtsBoundSocket, NtsDaemonIdentity,
    NtsDiagDatagram, NtsNamespaceIdentity, NtsSocketCandidate, NtsUnixDiagRequest, SOCK_DGRAM,
    SOCK_DIAG_BY_FAMILY, TCP_CLOSE, attribute, checked_inode, read_u32, valid_cookie,
};

const BAD: InvalidNtsSocketIdentity = InvalidNtsSocketIdentity;
const CONTROL_REPLY_BYTES: usize = 48;

/// Configuration must come from a separately pinned *running* kernel build,
/// never inferred from a release string, observed module absence, or a caller
/// supplied configuration file with no independent provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtsUnixDiagKernelConfig {
    BuiltIn,
    Loadable { module_unload_enabled: bool },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsDiagKernelPin {
    pub boot_id: [u8; 16],
    pub kernel_build_sha3: [u8; 32],
    pub config_sha3: [u8; 32],
    pub unix_diag: NtsUnixDiagKernelConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtsModuleInitState {
    Live,
    Coming,
    Going,
}

/// Metadata from the held kernfs module directory and its exact `initstate`
/// read, checked against the independently re-opened path. Holding the dirfd
/// detects replacement; it does not hold a module reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsLoadedModuleObservation {
    pub device: u64,
    pub inode: u64,
    pub mount_id: u64,
    pub initstate: NtsModuleInitState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsDiagHandlerObservation {
    pub kernel: NtsDiagKernelPin,
    pub loadable_module: Option<NtsLoadedModuleObservation>,
    /// Already observed at the trusted host, not a setting to change.
    pub modules_disabled: bool,
}

/// A checked metadata contract, NOT proof of the live registered handler or
/// authority to query. No use without the separate trusted live observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsDiagHandlerQualification {
    expected: NtsDiagKernelPin,
    initial: NtsDiagHandlerObservation,
}

impl NtsDiagHandlerQualification {
    pub fn check(expected: NtsDiagKernelPin, observed: NtsDiagHandlerObservation) -> Checked<Self> {
        if expected.boot_id == [0; 16]
            || expected.kernel_build_sha3 == [0; 32]
            || expected.config_sha3 == [0; 32]
            || observed.kernel != expected
        {
            return Err(BAD);
        }
        match expected.unix_diag {
            NtsUnixDiagKernelConfig::BuiltIn if observed.loadable_module.is_none() => {}
            NtsUnixDiagKernelConfig::Loadable {
                module_unload_enabled,
            } => {
                let module = observed.loadable_module.ok_or(BAD)?;
                if module.inode == 0
                    || module.mount_id == 0
                    || module.initstate != NtsModuleInitState::Live
                    || (module_unload_enabled && !observed.modules_disabled)
                {
                    return Err(BAD);
                }
            }
            _ => return Err(BAD),
        }
        Ok(Self {
            expected,
            initial: observed,
        })
    }

    pub fn recheck(&self, observed: NtsDiagHandlerObservation) -> Checked<()> {
        if Self::check(self.expected, observed)? != *self {
            return Err(BAD);
        }
        Ok(())
    }
}

/// Independently observed identity from the single held diagnostic socket.
/// Port ID is not a PID, and namespace equality alone does not establish
/// socket provenance. No socket operation is performed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsDiagTransportObservation {
    pub port_id: u32,
    pub socket_inode: u64,
    pub network_namespace: NtsNamespaceIdentity,
    pub user_namespace: NtsNamespaceIdentity,
    pub observer_fsuid: u32,
}

/// Read from the trusted observer's own held unbound AF_UNIX datagram FD:
/// fstat inode + SO_COOKIE, in the diagnostic socket's creation namespaces.
/// Never bind/connect/send/set PASSCRED or PASSPIDFD on this control. The
/// live observer must independently prove actual socket type/namespace and
/// ownership, even if the following pure response checks pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsUnboundControlObservation {
    pub socket_inode: u64,
    pub socket_cookie: u64,
    pub network_namespace: NtsNamespaceIdentity,
    pub user_namespace: NtsNamespaceIdentity,
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtsUnboundControl {
    transport: NtsDiagTransportObservation,
    source: NtsUnboundControlObservation,
    cookie: [u32; 2],
    inode: u32,
}

impl NtsUnboundControl {
    pub fn check(
        transport: NtsDiagTransportObservation,
        source: NtsUnboundControlObservation,
    ) -> Checked<Self> {
        let inode = checked_inode(source.socket_inode)?;
        let diagnostic_inode = checked_inode(transport.socket_inode)?;
        let cookie = [
            source.socket_cookie as u32,
            (source.socket_cookie >> 32) as u32,
        ];
        if transport.port_id == 0
            || inode == diagnostic_inode
            || !valid_cookie(cookie)
            || source.network_namespace.inode == 0
            || source.user_namespace.inode == 0
            || transport.network_namespace != source.network_namespace
            || transport.user_namespace != source.user_namespace
            || transport.observer_fsuid != source.uid
            || source.uid != super::NTS_RUN_UID
        {
            return Err(BAD);
        }
        Ok(Self {
            transport,
            source,
            cookie,
            inode,
        })
    }

    pub fn first_request(&self, sequence: u32) -> Checked<NtsUnixDiagRequest> {
        NtsUnixDiagRequest::new(self.transport.port_id, sequence, self.inode, None)
    }

    pub fn exact_request(&self, sequence: u32) -> Checked<NtsUnixDiagRequest> {
        NtsUnixDiagRequest::new(
            self.transport.port_id,
            sequence,
            self.inode,
            Some(self.cookie),
        )
    }

    /// Deliberately incorrect but nonzero/non-sentinel cookie for the
    /// one independently authorized negative control, never a target query.
    pub fn stale_request(&self, sequence: u32) -> Checked<NtsUnixDiagRequest> {
        let mut wrong = self.cookie;
        wrong[0] = wrong[0].wrapping_add(1);
        if !valid_cookie(wrong) {
            wrong[0] = wrong[0].wrapping_add(1);
        }
        if wrong == self.cookie || !valid_cookie(wrong) {
            return Err(BAD);
        }
        NtsUnixDiagRequest::new(self.transport.port_id, sequence, self.inode, Some(wrong))
    }

    pub fn check_positive(
        &self,
        request: &NtsUnixDiagRequest,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        if *request != self.first_request(request.sequence)?
            && *request != self.exact_request(request.sequence)?
        {
            return Err(BAD);
        }
        if observed.bytes.len() != CONTROL_REPLY_BYTES {
            return Err(BAD);
        }
        let b = request.header(observed, SOCK_DIAG_BY_FAMILY)?;
        if b.get(..4) != Some(&[AF_UNIX, SOCK_DGRAM, TCP_CLOSE, 0])
            || read_u32(b, 4)? != self.inode
            || [read_u32(b, 8)?, read_u32(b, 12)?] != self.cookie
        {
            return Err(BAD);
        }
        let mut attrs = b.get(16..).ok_or(BAD)?;
        // An unbound Unix socket has no NAME or VFS attributes.
        if attribute(&mut attrs, 6)? != [0] {
            return Err(BAD);
        }
        let uid = attribute(&mut attrs, 7)?;
        if uid.len() != 4 || read_u32(uid, 0)? != self.source.uid || !attrs.is_empty() {
            return Err(BAD);
        }
        Ok(())
    }

    pub fn check_stale(
        &self,
        request: &NtsUnixDiagRequest,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        if *request != self.stale_request(request.sequence)? {
            return Err(BAD);
        }
        let b = request.header(observed, NLMSG_ERROR)?;
        // ESTALE=116, full errno + exact 40-byte original request; never
        // confuse ENOENT or a missing handler with this negative control.
        if b.len() != 44 || read_u32(b, 0)? != (-116i32) as u32 || b[4..] != request.bytes() {
            return Err(BAD);
        }
        Ok(())
    }

    pub fn recheck(
        &self,
        transport: NtsDiagTransportObservation,
        source: NtsUnboundControlObservation,
    ) -> Checked<()> {
        if Self::check(transport, source)? != *self {
            return Err(BAD);
        }
        Ok(())
    }
}

/// Observations for the initial control validation. All three must come
/// from a trusted sequential exchange on the same held diagnostic socket.
pub struct NtsInitialControlEvidence<'a> {
    pub handler_before: NtsDiagHandlerObservation,
    pub first_request: &'a NtsUnixDiagRequest,
    pub first_reply: NtsDiagDatagram<'a>,
    pub stale_request: &'a NtsUnixDiagRequest,
    pub stale_reply: NtsDiagDatagram<'a>,
    pub exact_request: &'a NtsUnixDiagRequest,
    pub exact_reply: NtsDiagDatagram<'a>,
    pub handler_after: NtsDiagHandlerObservation,
    pub transport_after: NtsDiagTransportObservation,
    pub control_after: NtsUnboundControlObservation,
}

/// All evidence around one target exchange, not raw authorization.
pub struct NtsBracketEvidence<'a> {
    pub handler_before: NtsDiagHandlerObservation,
    pub before_request: &'a NtsUnixDiagRequest,
    pub before_reply: NtsDiagDatagram<'a>,
    pub target: &'a NtsUnixDiagRequest,
    pub after_request: &'a NtsUnixDiagRequest,
    pub after_reply: NtsDiagDatagram<'a>,
    pub handler_after: NtsDiagHandlerObservation,
    pub transport_after: NtsDiagTransportObservation,
    pub control_after: NtsUnboundControlObservation,
}

/// Stateful pure control sequence. The caller must first independently
/// establish physical transport/handler/namespace authority; this cannot
/// create a live qualified session from synthetic observations alone.
#[derive(Debug)]
pub struct NtsDiagControlSession {
    handler: NtsDiagHandlerQualification,
    control: NtsUnboundControl,
    last_sequence: u32,
    invalid: bool,
}

impl NtsDiagControlSession {
    pub fn qualify(
        handler: NtsDiagHandlerQualification,
        control: NtsUnboundControl,
        evidence: NtsInitialControlEvidence<'_>,
    ) -> Checked<Self> {
        handler.recheck(evidence.handler_before)?;
        handler.recheck(evidence.handler_after)?;
        control.recheck(evidence.transport_after, evidence.control_after)?;
        let first = evidence.first_request;
        let stale = evidence.stale_request;
        let exact = evidence.exact_request;
        if *first != control.first_request(first.sequence)?
            || *stale != control.stale_request(stale.sequence)?
            || *exact != control.exact_request(exact.sequence)?
            || first.sequence.checked_add(1) != Some(stale.sequence)
            || stale.sequence.checked_add(1) != Some(exact.sequence)
        {
            return Err(BAD);
        }
        control.check_positive(first, evidence.first_reply)?;
        control.check_stale(stale, evidence.stale_reply)?;
        control.check_positive(exact, evidence.exact_reply)?;
        Ok(Self {
            handler,
            control,
            last_sequence: exact.sequence,
            invalid: false,
        })
    }

    /// Only one outstanding group of three sequential exchanges. Overflow,
    /// reuse, wrong port/identity, or any failed proof invalidates the session.
    pub fn check_bracket(
        &mut self,
        evidence: NtsBracketEvidence<'_>,
    ) -> Checked<NtsDiagBracket<'_>> {
        if self.invalid {
            return Err(BAD);
        }
        self.invalid = true;
        self.handler.recheck(evidence.handler_before)?;
        self.handler.recheck(evidence.handler_after)?;
        self.control
            .recheck(evidence.transport_after, evidence.control_after)?;
        let pre = evidence.before_request;
        let target = evidence.target;
        let post = evidence.after_request;
        if *pre != self.control.exact_request(pre.sequence)?
            || *post != self.control.exact_request(post.sequence)?
            || target.port_id != self.control.transport.port_id
            || target.socket_inode == self.control.inode
            || target.socket_inode == checked_inode(self.control.transport.socket_inode)?
            || self.last_sequence.checked_add(1) != Some(pre.sequence)
            || pre.sequence.checked_add(1) != Some(target.sequence)
            || target.sequence.checked_add(1) != Some(post.sequence)
        {
            return Err(BAD);
        }
        self.control.check_positive(pre, evidence.before_reply)?;
        self.control.check_positive(post, evidence.after_reply)?;
        self.last_sequence = post.sequence;
        // Keep invalid until the consumed bracket successfully validates the
        // target. A dropped or rejected target cannot unlock this session.
        Ok(NtsDiagBracket {
            target: *target,
            session: self,
        })
    }
}

/// A bracket is consumed when checking its exact target response. It holds
/// the session's exclusive borrow and leaves it invalid even if simply
/// dropped. No success except a fully matched target can allow another
/// bracket. This pure type cannot authorize sending or prove stop.
#[derive(Debug)]
pub struct NtsDiagBracket<'a> {
    target: NtsUnixDiagRequest,
    session: &'a mut NtsDiagControlSession,
}

impl NtsDiagBracket<'_> {
    fn check_scope(&self, process: NtsDaemonIdentity) -> Checked<()> {
        if process.network_namespace != self.session.control.transport.network_namespace
            || process.user_namespace != self.session.control.transport.user_namespace
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub fn confirm_target(
        self,
        candidate: NtsSocketCandidate,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<NtsBoundSocket> {
        self.check_scope(candidate.process)?;
        let bound = candidate.confirm(&self.target, observed)?;
        self.session.invalid = false;
        Ok(bound)
    }

    pub fn recheck_target(
        self,
        bound: &mut NtsBoundSocket,
        candidate: &NtsSocketCandidate,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        self.check_scope(candidate.process)?;
        bound.recheck(candidate, &self.target, observed)?;
        self.session.invalid = false;
        Ok(())
    }

    /// ENOENT is supporting evidence only; caller must independently prove
    /// the complete scope stopped, no remaining socket, and held identity.
    pub fn check_target_no_entry(
        self,
        bound: &mut NtsBoundSocket,
        observed: NtsDiagDatagram<'_>,
    ) -> Checked<()> {
        self.check_scope(bound.candidate.process)?;
        bound.check_no_entry_reply(&self.target, observed)?;
        self.session.invalid = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const COOKIE: u64 = 0xabcd_1234_9876_4321;
    fn kernel(config: NtsUnixDiagKernelConfig) -> NtsDiagKernelPin {
        NtsDiagKernelPin {
            boot_id: [1; 16],
            kernel_build_sha3: [2; 32],
            config_sha3: [3; 32],
            unix_diag: config,
        }
    }
    fn loaded() -> NtsLoadedModuleObservation {
        NtsLoadedModuleObservation {
            device: 5,
            inode: 1u64 << 40,
            mount_id: 11,
            initstate: NtsModuleInitState::Live,
        }
    }
    fn built_in() -> NtsDiagHandlerObservation {
        NtsDiagHandlerObservation {
            kernel: kernel(NtsUnixDiagKernelConfig::BuiltIn),
            loadable_module: None,
            modules_disabled: false,
        }
    }
    fn transport() -> NtsDiagTransportObservation {
        NtsDiagTransportObservation {
            port_id: 1717,
            socket_inode: 47,
            network_namespace: NtsNamespaceIdentity {
                device: 10,
                inode: 11,
            },
            user_namespace: NtsNamespaceIdentity {
                device: 10,
                inode: 12,
            },
            observer_fsuid: super::super::NTS_RUN_UID,
        }
    }
    fn source() -> NtsUnboundControlObservation {
        NtsUnboundControlObservation {
            socket_inode: 48,
            socket_cookie: COOKIE,
            network_namespace: transport().network_namespace,
            user_namespace: transport().user_namespace,
            uid: transport().observer_fsuid,
        }
    }
    fn control() -> NtsUnboundControl {
        NtsUnboundControl::check(transport(), source()).unwrap()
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
    fn header(r: &NtsUnixDiagRequest, kind: u16, len: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&len.to_ne_bytes());
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(&0u16.to_ne_bytes());
        b.extend_from_slice(&r.sequence.to_ne_bytes());
        b.extend_from_slice(&r.port_id.to_ne_bytes());
        b
    }
    fn positive(r: &NtsUnixDiagRequest) -> Vec<u8> {
        let mut b = header(r, 20, 48);
        b.extend_from_slice(&[1, 2, 7, 0]);
        b.extend_from_slice(&(source().socket_inode as u32).to_ne_bytes());
        b.extend_from_slice(&(COOKIE as u32).to_ne_bytes());
        b.extend_from_slice(&((COOKIE >> 32) as u32).to_ne_bytes());
        b.extend_from_slice(&5u16.to_ne_bytes());
        b.extend_from_slice(&6u16.to_ne_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&8u16.to_ne_bytes());
        b.extend_from_slice(&7u16.to_ne_bytes());
        b.extend_from_slice(&source().uid.to_ne_bytes());
        assert_eq!(b.len(), 48);
        b
    }
    fn error(r: &NtsUnixDiagRequest, errno: i32) -> Vec<u8> {
        let mut b = header(r, 2, 60);
        b.extend_from_slice(&errno.to_ne_bytes());
        b.extend_from_slice(&r.bytes());
        b
    }
    fn session() -> NtsDiagControlSession {
        let c = control();
        let a = c.first_request(1).unwrap();
        let b = c.stale_request(2).unwrap();
        let d = c.exact_request(3).unwrap();
        let gate = NtsDiagHandlerQualification::check(built_in().kernel, built_in()).unwrap();
        NtsDiagControlSession::qualify(
            gate,
            c,
            NtsInitialControlEvidence {
                handler_before: built_in(),
                first_request: &a,
                first_reply: data(&positive(&a)),
                stale_request: &b,
                stale_reply: data(&error(&b, -116)),
                exact_request: &d,
                exact_reply: data(&positive(&d)),
                handler_after: built_in(),
                transport_after: transport(),
                control_after: source(),
            },
        )
        .unwrap()
    }

    #[test]
    fn handler_requires_independent_exact_kernel_and_stable_policy() {
        assert!(NtsDiagHandlerQualification::check(built_in().kernel, built_in()).is_ok());
        let k = kernel(NtsUnixDiagKernelConfig::Loadable {
            module_unload_enabled: true,
        });
        let live = NtsDiagHandlerObservation {
            kernel: k,
            loadable_module: Some(loaded()),
            modules_disabled: false,
        };
        assert!(NtsDiagHandlerQualification::check(k, live).is_err());
        let disabled = NtsDiagHandlerObservation {
            modules_disabled: true,
            ..live
        };
        let gate = NtsDiagHandlerQualification::check(k, disabled).unwrap();
        assert!(gate.recheck(disabled).is_ok());
        for bad in [
            NtsDiagHandlerObservation {
                loadable_module: None,
                ..disabled
            },
            NtsDiagHandlerObservation {
                loadable_module: Some(NtsLoadedModuleObservation {
                    initstate: NtsModuleInitState::Going,
                    ..loaded()
                }),
                ..disabled
            },
            NtsDiagHandlerObservation {
                loadable_module: Some(NtsLoadedModuleObservation {
                    inode: loaded().inode + 1,
                    ..loaded()
                }),
                ..disabled
            },
            NtsDiagHandlerObservation {
                kernel: built_in().kernel,
                ..disabled
            },
            live,
        ] {
            assert!(gate.recheck(bad).is_err());
        }
        let k = kernel(NtsUnixDiagKernelConfig::Loadable {
            module_unload_enabled: false,
        });
        assert!(
            NtsDiagHandlerQualification::check(k, NtsDiagHandlerObservation { kernel: k, ..live })
                .is_ok()
        );
        assert!(
            NtsDiagHandlerQualification::check(
                built_in().kernel,
                NtsDiagHandlerObservation {
                    loadable_module: Some(loaded()),
                    ..built_in()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn control_observation_rejects_scope_inode_cookie_and_uid_mismatch() {
        let c = control();
        assert!(c.recheck(transport(), source()).is_ok());
        for bad in [
            NtsUnboundControlObservation {
                socket_inode: 0,
                ..source()
            },
            NtsUnboundControlObservation {
                socket_inode: 1u64 << 32,
                ..source()
            },
            NtsUnboundControlObservation {
                socket_inode: transport().socket_inode,
                ..source()
            },
            NtsUnboundControlObservation {
                socket_cookie: 0,
                ..source()
            },
            NtsUnboundControlObservation {
                socket_cookie: u64::MAX,
                ..source()
            },
            NtsUnboundControlObservation {
                uid: 65534,
                ..source()
            },
            NtsUnboundControlObservation {
                network_namespace: source().user_namespace,
                ..source()
            },
        ] {
            assert!(NtsUnboundControl::check(transport(), bad).is_err());
        }
        assert!(
            c.recheck(
                transport(),
                NtsUnboundControlObservation {
                    socket_cookie: COOKIE + 1,
                    ..source()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn exact_unbound_positive_no_name_or_vfs() {
        let c = control();
        let r = c.first_request(1).unwrap();
        let good = positive(&r);
        assert!(c.check_positive(&r, data(&good)).is_ok());
        for (offset, value) in [
            (4, 19),
            (6, 1),
            (16, 2),
            (17, 1),
            (18, 1),
            (19, 1),
            (20, 49),
            (24, 0),
            (32, 8),
            (34, 0),
            (36, 1),
            (37, 1),
            (42, 0),
            (44, 0),
        ] {
            let mut bad = good.clone();
            bad[offset] = value;
            assert_ne!(bad, good);
            assert!(c.check_positive(&r, data(&bad)).is_err(), "offset {offset}");
        }
        let mut extended = good.clone();
        extended.extend_from_slice(&[0; 8]);
        extended[..4].copy_from_slice(&56u32.to_ne_bytes());
        assert!(c.check_positive(&r, data(&extended)).is_err());
        assert!(c.check_positive(&r, data(&good[..47])).is_err());
        assert!(
            c.check_positive(
                &r,
                NtsDiagDatagram {
                    sender_port_id: 1717,
                    ..data(&good)
                }
            )
            .is_err()
        );
    }

    #[test]
    fn stale_control_requires_full_esta_le_echo() {
        let c = control();
        let r = c.stale_request(2).unwrap();
        let good = error(&r, -116);
        assert!(c.check_stale(&r, data(&good)).is_ok());
        assert!(c.check_stale(&r, data(&error(&r, -2))).is_err());
        let mut bad = good.clone();
        bad[59] ^= 1;
        assert!(c.check_stale(&r, data(&bad)).is_err());
        assert!(c.check_stale(&r, data(&good[..59])).is_err());
        assert!(
            c.check_stale(&c.exact_request(2).unwrap(), data(&good))
                .is_err()
        );
    }

    fn bracket(
        session: &mut NtsDiagControlSession,
        seq: u32,
        target_inode: u32,
        after_valid: bool,
    ) -> Checked<NtsDiagBracket<'_>> {
        let target =
            NtsUnixDiagRequest::new(transport().port_id, seq + 1, target_inode, None).unwrap();
        bracket_request(session, seq, target, after_valid)
    }

    fn bracket_request(
        session: &mut NtsDiagControlSession,
        seq: u32,
        target: NtsUnixDiagRequest,
        after_valid: bool,
    ) -> Checked<NtsDiagBracket<'_>> {
        let c = control();
        let pre = c.exact_request(seq).unwrap();
        let post = c.exact_request(seq + 2).unwrap();
        let a = positive(&pre);
        let mut b = positive(&post);
        if !after_valid {
            b[37] = 1;
        }
        session.check_bracket(NtsBracketEvidence {
            handler_before: built_in(),
            before_request: &pre,
            before_reply: data(&a),
            target: &target,
            after_request: &post,
            after_reply: data(&b),
            handler_after: built_in(),
            transport_after: transport(),
            control_after: source(),
        })
    }
    fn target_candidate() -> NtsSocketCandidate {
        let mut candidate = super::super::tests::candidate();
        candidate.process.network_namespace = transport().network_namespace;
        candidate.process.user_namespace = transport().user_namespace;
        candidate
    }

    fn confirm(s: &mut NtsDiagControlSession, seq: u32) -> Checked<NtsBoundSocket> {
        let candidate = target_candidate();
        let msg = super::super::tests::reply(seq + 1, transport().port_id, [42, 43]);
        bracket(s, seq, candidate.socket_inode, true)?.confirm_target(candidate, data(&msg))
    }

    #[test]
    fn bracket_sequence_exact_nonreusable_and_distinct_target() {
        let mut s = session();
        assert!(confirm(&mut s, 4).is_ok());
        assert!(confirm(&mut s, 7).is_ok());
        assert!(confirm(&mut s, 7).is_err());
        assert!(confirm(&mut s, 10).is_err());
        let mut s = session();
        assert!(bracket(&mut s, 4, source().socket_inode as u32, true).is_err());
        let mut s = session();
        assert!(bracket(&mut s, 4, transport().socket_inode as u32, true).is_err());
        let mut s = session();
        assert!(bracket(&mut s, 4, 99, false).is_err());
        assert!(confirm(&mut s, 4).is_err());
    }

    #[test]
    fn dropped_or_rejected_target_permanently_invalidates_session() {
        let mut s = session();
        {
            let _unused = bracket(&mut s, 4, target_candidate().socket_inode, true).unwrap();
        }
        assert!(confirm(&mut s, 7).is_err());
        let mut s = session();
        let candidate = target_candidate();
        let bad = super::super::tests::reply(99, transport().port_id, [42, 43]);
        assert!(
            bracket(&mut s, 4, candidate.socket_inode, true)
                .unwrap()
                .confirm_target(candidate, data(&bad))
                .is_err()
        );
        assert!(confirm(&mut s, 7).is_err());
    }

    #[test]
    fn qualified_target_recheck_and_retirement_require_exact_cookie_and_enoent() {
        let mut s = session();
        let mut bound = confirm(&mut s, 4).unwrap();
        let candidate = target_candidate();
        let r = bound.recheck_request(8).unwrap();
        let good = super::super::tests::reply(8, transport().port_id, [42, 43]);
        assert!(
            bracket_request(&mut s, 7, r, true)
                .unwrap()
                .recheck_target(&mut bound, &candidate, data(&good))
                .is_ok()
        );
        let r = bound.recheck_request(11).unwrap();
        let missing = error(&r, -2);
        assert!(
            bracket_request(&mut s, 10, r, true)
                .unwrap()
                .check_target_no_entry(&mut bound, data(&missing))
                .is_ok()
        );
        assert!(bound.recheck_request(14).is_err());

        let mut s = session();
        let mut bound = confirm(&mut s, 4).unwrap();
        let r = bound.recheck_request(8).unwrap();
        assert!(
            bracket_request(&mut s, 7, r, true)
                .unwrap()
                .check_target_no_entry(&mut bound, data(&error(&r, -116)))
                .is_err()
        );
        assert!(confirm(&mut s, 10).is_err());
    }
}
