# Native NTS daemon command socket identity (Linux 6.18 contract)

The command socket grants full chronyd command access. A matching
pathname and permissions alone do not prove that a trusted daemon owns
that socket. This is an observation contract, not an executable launcher,
a privilege grant, a proof of isolation or a stop proof. Production
qualification must first fix the actual kernel, module, filesystem,
process, executable, namespace, mount, access and cgroup identities.

## Three distinct observations

1. The supervisor holds the exact private directory and socket pathname
   from the guest root, rejects aliases, symlinks, nested mounts, incorrect
   ownership, modes and extra entries, and rechecks the held identity.
   The pathname file inode (from stat) is NOT the sockfs inode. A private,
   independently qualified filesystem (e.g. tmpfs) is required; do not
   assume an overlay or backing inode is equivalent to the visible inode.
2. Pin the daemon via pidfd without obtaining a duplicate daemon socket
   descriptor. The daemon starts directly with the fixed mapped UID/GID,
   not via a root-to-user credential change. Independently verify PID,
   start ticks, pinned executable, user/PID/network/mount namespace and
   cgroup, and prove the complete process set and caller access boundary.
   Read the daemon FD links and fdinfo, not merely a namespace-wide
   /proc/PID/net/unix match. The exact AF_UNIX datagram row must have the
   fixed bind name, unconnected proc state 01, no accept flag and one
   matching non-stdio FD. The listing is namespace-wide, and the bind name
   can survive unlink; these checks alone do not bind the VFS object.
   Refuse truncated, ambiguous or unreadable procfs. Hold the process
   identity before/after the enumeration; no pidfd_getfd or other FD
   duplication that could prolong the daemon socket lifetime.
3. The trusted observer must use a separately held NETLINK_SOCK_DIAG
   socket in the pinned daemon network namespace, with the expected
   user namespace for UID conversion. Query the exact kernel socket
   inode, never dump all sockets or accept unverified text from ss.
   Qualify availability of the exact UNIX_DIAG handler *before* any
   request: sock_diag can automatically load a missing module. A
   production read-only preflight must not trigger such autoload.
   Fixed request UDIAG_SHOW_NAME|VFS|UID (0x43) asks for the original
   bind name, pathname inode and device, and owner. Check the VFS inode
   without truncation, the device converted from kernel major:12/minor:20
   to stat's new_encode_dev representation, fixed owner, unconnected
   SOCK_DGRAM and shutdown=0. Reject all missing, duplicate, unknown,
   malformed or trailing attributes. Use only a full, bounded recvmsg
   datagram with kernel sockaddr_nl sender port 0/groups 0, no
   truncation or ancillary data; the nlmsghdr pid field is instead the
   requester's bound netlink port, and sequence must match.

The first exact query uses NOCOOKIE, then records the kernel's nonzero,
non-sentinel 64-bit socket cookie. The later exact queries must carry
that cookie and match it, as well as the same held directory, vnode,
process identity, namespace and FD; this detects socket inode recycling.
Keep the same independently held netlink socket and port ID, allow
only one outstanding request, and strictly increase the sequence without
reuse or wrap. A corroborating ENOENT observation retires the binding
and cannot be used for later query checks.
Do not use the proc "Num" pointer as an identifier. The pure module
checks the fixed observation format and all relevant bindings but does
not establish trusted observations or enforce their real-time ordering.
The live controller must repeat independently qualified observations
before and after each chronyc invocation and reject any disagreement.
No caller-supplied synthetic observation is an execution grant.

An exact ENOENT error also occurs when the handler is unavailable: it
is not a stopped-process proof. If used at all it is supporting evidence
only after the entire cgroup/process set is independently proved stopped,
the retained network namespace and module are confirmed unchanged, and
the directory is independently empty. Refuse ESTALE (changed cookie),
other errors, capped/truncated/extended error or mismatched echoed
request. The fixed observer must use CAP_ACK and EXT_ACK disabled.
Never use failure or missing handler as authority, perform a generic
module load, hold a duplicate socket FD or clean residue to make this
contract pass.

## Source-derived ABI

- [Linux v6.18 unix_diag.h](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/unix_diag.h):
  native-endian 24-byte request and 16-byte message, 32-bit kernel
  socket and VFS inodes, NAME=0, VFS=1, SHUTDOWN=6, UID=7.
- [diag.c](https://github.com/torvalds/linux/blob/v6.18/net/unix/diag.c)
  15–43 (original name and backing inode), 105–170 (reply and UID),
  220–285 (exact lookup and cookie), not dump mode.
  The [Raspberry Pi rpi-6.18.y variant](https://github.com/raspberrypi/linux/blob/rpi-6.18.y/net/unix/diag.c)
  uses a locked VFS snapshot. Qualify the actual installed kernel,
  not just the upstream tag or a moving branch.
- [af_unix.c](https://github.com/torvalds/linux/blob/v6.18/net/unix/af_unix.c)
  unix_seq_show (3570): proc state 01 is SS_UNCONNECTED; the diagnostic
  state is TCP_CLOSE=7. Pathname connection lookup is inode-based,
  and pathname visibility can cross network namespaces.
- [sock_diag.c](https://github.com/torvalds/linux/blob/v6.18/net/core/sock_diag.c):
  cookie check, NOCOOKIE sentinel, potentially autoloaded handler.
- [af_netlink.c](https://github.com/torvalds/linux/blob/v6.18/net/netlink/af_netlink.c)
  recvmsg (1949–1959), netlink_ack (2465–2520):
  kernel sender address, request port ID and sequence; without CAP_ACK
  and EXT_ACK the negative exact reply includes the complete request.
- [kdev_t.h](https://github.com/torvalds/linux/blob/v6.18/include/linux/kdev_t.h)
  new_encode_dev, [nlattr.c](https://github.com/torvalds/linux/blob/v6.18/lib/nlattr.c)
  __nla_reserve zero alignment padding, and
  [sock.c](https://github.com/torvalds/linux/blob/v6.18/net/core/sock.c)
  3646 for initial TCP_CLOSE.

The [Pi 6.18.y public config](https://github.com/raspberrypi/linux/blob/rpi-6.18.y/arch/arm64/configs/bcm2711_defconfig)
contains CONFIG_UNIX_DIAG=m, not proof that the installed Pi has or
has already loaded this module. These source-derived byte fixtures
are intentionally strict and fail closed on format differences.
No actual netlink query, socket traffic, Pi operation, clock
mutation or NTP request is performed by the pure module.
