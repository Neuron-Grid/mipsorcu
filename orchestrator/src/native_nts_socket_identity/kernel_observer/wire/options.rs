//! Narrow read-only Linux 6.18 UAPI adapter for options absent from rustix.
//! The fixed numeric ABI is supported only on x86_64 and aarch64. Other Linux
//! architectures reject without a syscall. No raw option or IOCTL is exposed.
//! The kernel version/config/boot and namespace FDs are independently qualified
//! by the caller. No setter, descriptor duplication or namespace change.

use rustix::fd::OwnedFd;

use super::{BAD, Checked};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use rustix::fd::{AsRawFd, FromRawFd};

// include/uapi/asm-generic/socket.h and linux/uapi/linux/netlink.h, v6.18.
// All netlink option responses below are native int (4 bytes). The socket
// netns cookie is native u64; neither accepts a truncated result.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SO_NETNS_COOKIE: libc::c_int = 71;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SO_COOKIE: libc::c_int = 57;
const SO_PASSPIDFD: libc::c_int = 76;
const SOL_NETLINK: libc::c_int = 270;
const NETLINK_FLAGS: [libc::c_int; 7] = [3, 4, 5, 8, 10, 11, 12];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const NETLINK_LIST_MEMBERSHIPS: libc::c_int = 9;
#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
const MEMBERSHIP_WORDS: usize = 32;

fn exact_int(
    result: libc::c_int,
    len: libc::socklen_t,
    value: libc::c_int,
    expected: libc::c_int,
) -> Checked<()> {
    if result != 0 || len != 4 || value != expected {
        return Err(BAD);
    }
    Ok(())
}

#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn exact_identity(result: libc::c_int, len: libc::socklen_t, value: u64) -> Checked<u64> {
    if result != 0 || len != 8 || matches!(value, 0 | u64::MAX) {
        return Err(BAD);
    }
    Ok(value)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn int_observation(
    fd: &OwnedFd,
    level: libc::c_int,
    option: libc::c_int,
) -> Checked<(libc::c_int, libc::socklen_t, libc::c_int, Option<i32>)> {
    // Only fixed SOL_SOCKET integer getters or the seven netlink flags.
    if !(level == libc::SOL_SOCKET
        && [
            libc::SO_DOMAIN,
            libc::SO_TYPE,
            libc::SO_PROTOCOL,
            libc::SO_PASSCRED,
            SO_PASSPIDFD,
        ]
        .contains(&option)
        || level == SOL_NETLINK && NETLINK_FLAGS.contains(&option))
    {
        return Err(BAD);
    }
    let mut value: libc::c_int = -1;
    let mut len: libc::socklen_t = 4;
    // SAFETY: borrowed live FD and two initialized, aligned, nonoverlapping
    // writable objects with exactly the advertised sizes. Fixed read-only
    // integer socket options, no retained user pointers.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    let errno = if result == -1 {
        std::io::Error::last_os_error().raw_os_error()
    } else {
        None
    };
    Ok((result, len, value, errno))
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn int_observation(
    _fd: &OwnedFd,
    _level: libc::c_int,
    _option: libc::c_int,
) -> Checked<(libc::c_int, libc::socklen_t, libc::c_int, Option<i32>)> {
    Err(BAD)
}

fn require_int(
    fd: &OwnedFd,
    level: libc::c_int,
    option: libc::c_int,
    expected: libc::c_int,
) -> Checked<()> {
    let (result, len, value, _) = int_observation(fd, level, option)?;
    exact_int(result, len, value, expected)
}

fn exact_unsupported(
    result: libc::c_int,
    len: libc::socklen_t,
    value: libc::c_int,
    errno: Option<i32>,
) -> Checked<()> {
    if result != -1 || len != 4 || value != -1 || errno != Some(libc::EOPNOTSUPP) {
        return Err(BAD);
    }
    Ok(())
}

pub(super) fn check_socket(fd: &OwnedFd, is_netlink: bool) -> Checked<(u64, u64)> {
    // All integer getters must return exact 4-byte results. The rustix
    // linux_raw getter asserts length instead of returning a checked error.
    let (domain, kind, protocol) = if is_netlink {
        (libc::AF_NETLINK, libc::SOCK_RAW, 4)
    } else {
        (libc::AF_UNIX, libc::SOCK_DGRAM, 0)
    };
    for (option, expected) in [
        (libc::SO_DOMAIN, domain),
        (libc::SO_TYPE, kind),
        (libc::SO_PROTOCOL, protocol),
        (libc::SO_PASSCRED, 0),
    ] {
        require_int(fd, libc::SOL_SOCKET, option, expected)?;
    }
    if is_netlink {
        for option in NETLINK_FLAGS {
            require_int(fd, SOL_NETLINK, option, 0)?;
        }
        no_memberships(fd)?;
        // This family cannot enable PASSPIDFD on the qualified kernel.
        // Only the documented exact unsupported result is acceptable.
        let (result, len, value, errno) = int_observation(fd, libc::SOL_SOCKET, SO_PASSPIDFD)?;
        exact_unsupported(result, len, value, errno)?;
    } else {
        require_int(fd, libc::SOL_SOCKET, SO_PASSPIDFD, 0)?;
    }
    socket_cookies(fd)
}

#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn exact_empty_memberships(
    result: libc::c_int,
    len: libc::socklen_t,
    words: &[u32; MEMBERSHIP_WORDS],
) -> Checked<()> {
    // Fresh never-subscribed SOCK_DIAG has ngroups == 0. A zero
    // populated bitmap is not sufficient: even after unsubscribe the
    // capacity remains nonzero and past subscription could load a module.
    if result != 0 || len != 0 || words.iter().any(|v| *v != u32::MAX) {
        return Err(BAD);
    }
    Ok(())
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn no_memberships(fd: &OwnedFd) -> Checked<()> {
    let mut words = [u32::MAX; MEMBERSHIP_WORDS];
    let mut len = std::mem::size_of_val(&words) as libc::socklen_t;
    // SAFETY: the borrowed FD stays owned throughout; the initialized array
    // is aligned for u32 and writable for exactly the supplied buffer size.
    // The length object is separate, aligned and initialized. This fixed
    // getter writes within the passed length and reports total bitmap size.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SOL_NETLINK,
            NETLINK_LIST_MEMBERSHIPS,
            words.as_mut_ptr().cast(),
            &mut len,
        )
    };
    exact_empty_memberships(result, len, &words)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn no_memberships(_fd: &OwnedFd) -> Checked<()> {
    Err(BAD)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn read_cookie(fd: &OwnedFd, option: libc::c_int) -> Checked<u64> {
    if ![SO_COOKIE, SO_NETNS_COOKIE].contains(&option) {
        return Err(BAD);
    }
    let mut value = u64::MAX;
    let mut len: libc::socklen_t = 8;
    // SAFETY: borrowed live FD; the two initialized writable objects are
    // correctly aligned, nonoverlapping and valid for the exact advertised
    // length. SO_NETNS_COOKIE returns a u64 under this Linux UAPI.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut u64).cast(),
            &mut len,
        )
    };
    exact_identity(result, len, value)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn socket_cookies(_fd: &OwnedFd) -> Checked<(u64, u64)> {
    Err(BAD)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn socket_cookies(fd: &OwnedFd) -> Checked<(u64, u64)> {
    Ok((
        read_cookie(fd, SO_COOKIE)?,
        read_cookie(fd, SO_NETNS_COOKIE)?,
    ))
}

#[derive(Clone, Copy)]
pub(crate) enum NamespaceKind {
    Pid,
    Net,
    User,
    Time,
    Mount,
    PidForChildren,
    TimeForChildren,
}
#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn exact_namespace_type(result: libc::c_int, expected: NamespaceKind) -> Checked<()> {
    let expected = match expected {
        NamespaceKind::Pid | NamespaceKind::PidForChildren => 0x2000_0000,
        NamespaceKind::Net => 0x4000_0000,
        NamespaceKind::User => 0x1000_0000,
        NamespaceKind::Time | NamespaceKind::TimeForChildren => 0x80,
        NamespaceKind::Mount => 0x0002_0000,
    };
    if result != expected {
        return Err(BAD);
    }
    Ok(())
}

// Linux 6.18 include/uapi/linux/pidfd.h, _IO(0xff, nr).
// Exact active namespaces and PID/TIME_FOR_CHILDREN equality checks,
// never pidfd_getfd.
#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn namespace_pidfd_request(kind: NamespaceKind) -> u32 {
    match kind {
        NamespaceKind::Mount => 0xff03,
        NamespaceKind::Net => 0xff04,
        NamespaceKind::Pid => 0xff05,
        NamespaceKind::PidForChildren => 0xff06,
        NamespaceKind::Time => 0xff07,
        NamespaceKind::TimeForChildren => 0xff08,
        NamespaceKind::User => 0xff09,
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn pidfd_namespace(fd: &OwnedFd, kind: NamespaceKind) -> Checked<OwnedFd> {
    // SAFETY: caller independently checked the original descriptor is a
    // pidfs FD. These seven fixed read-only PIDFD_GET_*_NAMESPACE ioctls
    // take a zero argument and return a new owned nsfs FD (not the
    // daemon's socket or other file). No namespace is entered.
    let result = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            namespace_pidfd_request(kind) as _,
            0 as libc::c_ulong,
        )
    };
    if result < 0 {
        return Err(BAD);
    }
    // SAFETY: on the independently pinned Linux ABI, success transfers
    // ownership of the newly installed O_CLOEXEC nsfs descriptor.
    // The caller immediately verifies its actual nsfs/type and ID.
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn pidfd_namespace(_fd: &OwnedFd, _kind: NamespaceKind) -> Checked<OwnedFd> {
    Err(BAD)
}

// PIDFD_INFO_SIZE_VER0=64 (include/uapi/linux/pidfd.h).
// No optional EXIT/COREDUMP request: the pinned kernel provides PID,
// credentials and cgroup ID for a visible live task. The result is still
// an observation, and never substitutes for poll(pidfd) or stop proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PidfdSnapshot {
    pub(crate) pid: u32,
    pub(crate) tgid: u32,
    pub(crate) ppid: u32,
    pub(crate) cgroup_id: u64,
    pub(crate) uids: [u32; 4],
    pub(crate) gids: [u32; 4],
}

#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn parse_pidfd_info(result: libc::c_int, bytes: &[u8; 64]) -> Checked<PidfdSnapshot> {
    let read32 = |offset: usize| -> Checked<u32> {
        Ok(u32::from_ne_bytes(
            bytes
                .get(offset..offset + 4)
                .ok_or(BAD)?
                .try_into()
                .map_err(|_| BAD)?,
        ))
    };
    let read64 = |offset: usize| -> Checked<u64> {
        Ok(u64::from_ne_bytes(
            bytes
                .get(offset..offset + 8)
                .ok_or(BAD)?
                .try_into()
                .map_err(|_| BAD)?,
        ))
    };
    // Linux 6.18 always fills PID/CREDS/CGROUPID when configured; this
    // first cgroup-v2 profile rejects missing/extra bits and exit claims.
    if result != 0 || read64(0)? != 7 || read32(60)? != 0 {
        return Err(BAD);
    }
    let snapshot = PidfdSnapshot {
        cgroup_id: read64(8)?,
        pid: read32(16)?,
        tgid: read32(20)?,
        ppid: read32(24)?,
        uids: [read32(28)?, read32(36)?, read32(44)?, read32(52)?],
        gids: [read32(32)?, read32(40)?, read32(48)?, read32(56)?],
    };
    if snapshot.pid == 0
        || snapshot.pid != snapshot.tgid
        || snapshot.ppid == 0
        || snapshot.cgroup_id == 0
    {
        return Err(BAD);
    }
    Ok(snapshot)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn pidfd_snapshot(fd: &OwnedFd) -> Checked<PidfdSnapshot> {
    #[repr(align(8))]
    struct Bytes([u8; 64]);
    // Fully initialized mask=0, no optional exit/coredump extension,
    // exact _IOWR(0xff,11,64) = 0xc040ff0b.
    let mut bytes = Bytes([0; 64]);
    // SAFETY: the caller holds the independently identified pidfs FD.
    // This exact fixed-version read-only ioctl uses one aligned writable
    // 64-byte initialized buffer whose lifetime covers the synchronous call.
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), 0xc040_ff0b_u32 as _, bytes.0.as_mut_ptr()) };
    parse_pidfd_info(result, &bytes.0)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn pidfd_snapshot(_fd: &OwnedFd) -> Checked<PidfdSnapshot> {
    Err(BAD)
}

// include/uapi/linux/nsfs.h: _IOR(0xb7, 13, __u64); asm-generic/ioctl.h.
// nsfs returns exactly 0 or an error and writes a native u64 via put_user.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn namespace_id(fd: &OwnedFd, expected_type: NamespaceKind) -> Checked<u64> {
    // SAFETY: held nsfs FD, fixed no-pointer read-only NS_GET_NSTYPE ioctl.
    // Kernel returns exactly the CLONE_NEW* type, not an output buffer.
    let kind = unsafe { libc::ioctl(fd.as_raw_fd(), 0xb703_u32 as _, 0 as libc::c_ulong) };
    exact_namespace_type(kind, expected_type)?;
    let mut value = u64::MAX;
    // SAFETY: caller has independently verified the held descriptor is nsfs.
    // This fixed read-only ioctl writes exactly one aligned initialized u64
    // through its pointer. The borrowed FD and output remain live throughout.
    let result =
        unsafe { libc::ioctl(fd.as_raw_fd(), 0x8008_b70d_u32 as _, &mut value as *mut u64) };
    exact_identity(result, 8, value)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn namespace_id(_fd: &OwnedFd, _expected_type: NamespaceKind) -> Checked<u64> {
    Err(BAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_require_exact_success_int_length_and_zero() {
        assert_eq!(exact_int(0, 4, 0, 0), Ok(()));
        for (result, len, value) in [
            (-1, 4, 0),
            (1, 4, 0),
            (0, 0, 0),
            (0, 3, 0),
            (0, 8, 0),
            (0, 4, -1),
            (0, 4, 1),
        ] {
            assert!(exact_int(result, len, value, 0).is_err());
        }
    }

    #[test]
    fn identifiers_require_exact_success_64_bit_length_and_non_sentinel() {
        assert_eq!(exact_identity(0, 8, 1_u64 << 40), Ok(1_u64 << 40));
        for (result, len, value) in [
            (-1, 8, 1),
            (1, 8, 1),
            (0, 0, 1),
            (0, 4, 1),
            (0, 9, 1),
            (0, 8, 0),
            (0, 8, u64::MAX),
        ] {
            assert!(exact_identity(result, len, value).is_err());
        }
    }
    #[test]
    fn memberships_reject_even_zero_capacity_from_prior_subscription() {
        let mut words = [u32::MAX; MEMBERSHIP_WORDS];
        assert!(exact_empty_memberships(0, 0, &words).is_ok());
        assert!(exact_empty_memberships(0, 4, &words).is_err());
        words[0] = 0;
        words[1] = 0;
        assert!(exact_empty_memberships(0, 8, &words).is_err());
        assert!(exact_empty_memberships(0, 4, &words).is_err());
        words[1] = 2;
        assert!(exact_empty_memberships(0, 8, &words).is_err());
        words[1] = 0;
        for (status, len) in [(-1, 8), (1, 8), (0, 7), (0, 132)] {
            assert!(exact_empty_memberships(status, len, &words).is_err());
        }
    }
    #[test]
    fn unsupported_pidfd_is_exact_errno_and_untouched_output() {
        assert!(exact_unsupported(-1, 4, -1, Some(libc::EOPNOTSUPP)).is_ok());
        for (r, l, v, e) in [
            (0, 4, 0, None),
            (-1, 4, -1, Some(libc::EINVAL)),
            (-1, 4, -1, Some(libc::ENOPROTOOPT)),
            (-1, 0, -1, Some(libc::EOPNOTSUPP)),
            (-1, 4, 0, Some(libc::EOPNOTSUPP)),
        ] {
            assert!(exact_unsupported(r, l, v, e).is_err());
        }
        assert!(exact_int(0, 4, 16, 16).is_ok());
        assert!(exact_int(0, 4, 1, 16).is_err());
        assert!(exact_int(0, 1, 16, 16).is_err());
    }
    #[test]
    fn namespace_kind_is_not_inferred_from_nonzero_id() {
        for (kind, raw) in [
            (NamespaceKind::Pid, 0x2000_0000),
            (NamespaceKind::Net, 0x4000_0000),
            (NamespaceKind::User, 0x1000_0000),
            (NamespaceKind::Time, 0x80),
            (NamespaceKind::Mount, 0x0002_0000),
        ] {
            assert!(exact_namespace_type(raw, kind).is_ok());
            assert!(exact_namespace_type(-1, kind).is_err());
            assert!(exact_namespace_type(0, kind).is_err());
        }
        assert!(exact_namespace_type(0x1000_0000, NamespaceKind::Net).is_err());
    }
    #[test]
    fn pidfd_namespace_requests_are_fixed_active_namespaces() {
        assert_eq!(namespace_pidfd_request(NamespaceKind::Mount), 0xff03);
        assert_eq!(namespace_pidfd_request(NamespaceKind::Net), 0xff04);
        assert_eq!(namespace_pidfd_request(NamespaceKind::Pid), 0xff05);
        assert_eq!(
            namespace_pidfd_request(NamespaceKind::PidForChildren),
            0xff06
        );
        assert_eq!(namespace_pidfd_request(NamespaceKind::Time), 0xff07);
        assert_eq!(
            namespace_pidfd_request(NamespaceKind::TimeForChildren),
            0xff08
        );
        assert_eq!(namespace_pidfd_request(NamespaceKind::User), 0xff09);
    }
    #[test]
    fn pidfd_info_v0_uses_exact_masks_pid_and_credential_offsets() {
        let mut bytes = [0u8; 64];
        bytes[0..8].copy_from_slice(&7u64.to_ne_bytes());
        bytes[8..16].copy_from_slice(&0x1_0000_0001u64.to_ne_bytes());
        for (offset, value) in [
            (16, 42u32),
            (20, 42),
            (24, 1),
            (28, 10001),
            (32, 10002),
            (36, 10001),
            (40, 10002),
            (44, 10001),
            (48, 10002),
            (52, 10001),
            (56, 10002),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        }
        let snapshot = parse_pidfd_info(0, &bytes).unwrap();
        assert_eq!(snapshot.uids, [10001; 4]);
        assert_eq!(snapshot.gids, [10002; 4]);
        assert_eq!(snapshot.cgroup_id, 0x1_0000_0001);
        assert!(parse_pidfd_info(-1, &bytes).is_err());
        for mask in [0u64, 1, 3, 15, 23, 0x8000_0000] {
            let mut bad = bytes;
            bad[0..8].copy_from_slice(&mask.to_ne_bytes());
            assert!(parse_pidfd_info(0, &bad).is_err());
        }
        for (offset, value) in [(16, 0u32), (20, 43), (24, 0), (60, 1)] {
            let mut bad = bytes;
            bad[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
            assert!(parse_pidfd_info(0, &bad).is_err());
        }
        let mut bad = bytes;
        bad[8..16].fill(0);
        assert!(parse_pidfd_info(0, &bad).is_err());
    }
}
