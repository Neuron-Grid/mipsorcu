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

## Held procfs observation source (Linux 6.18)

The observer must run as a dedicated, single-threaded helper in the same
active PID, user, and network namespaces as the collector. A qualified
launcher must pass the original clone-time pidfd, the independently pinned
executable in its qualified mount view, and the independently determined
process identity. Numeric PID discovery is not an accepted substitute.
The implementation does not launch anything or use `pidfd_getfd`.

`native_nts_proc_observer` pins pidfs identity and polls for any readiness,
opens the actual procfs with an anchored directory, checks self and
thread-self and singleton NSpid/NStgid, then retains the daemon proc dirfd.
Normal descendants use openat2 without symlinks, magic links or mount
crossings. Only fixed `ns/{pid,net,mnt,user}` and `exe` kernel links are
intentionally resolved. The namespace FDs are held throughout; identity
uses dev/ino while held rather than a reusable namespace number. The
parent-supplied executable and `/proc/PID/exe` must agree in dev, inode and
mount ID (a qualified same-view pin is required). The executable byte and
immutable mount qualification is still the launcher's responsibility.
The pidfd's own peer metadata is read via the observer's held procfs;
Pid/NSpid must match, and inode/mount ID match statx. Before and after every
sample, compare lifetime, credentials, namespace identities, executable
and original pidfd liveness. Dead/zombie/unavailable observations fail.

Each FD enumeration is bounded to 256 entries, rejects any unreadable
entry, compares the full number set twice and the link before/after its
fdinfo read. Socket fdinfo requires four complete, canonical lines, a
nonzero inode and mount ID, and exact link inode. Repeated samples compare
all numbers/links and socket fdinfo including flags and mount ID. Even two
matching scans cannot make the FD table atomic; `NtsProcSocketSample` is
only a source sample. The private network namespace must exclude other
untrusted processes and ambiguous socket names. The authenticated
UNIX_DIAG cookie remains required, including around any chronyc command;
no module autoload or diagnostic request is issued by the observer.

Source references: Linux v6.18 `fs/pidfs.c` (`pidfd_show_fdinfo`,
`pidfd_poll`), `fs/proc/fd.c` (`seq_show`, `proc_fdinfo_permission`,
`proc_lookupfd_common`, `proc_fdinfo_iterate`), `fs/proc/array.c`
(`do_task_stat`, `task_state`), `fs/proc/base.c`, `fs/nsfs.c`, and
`include/uapi/linux/magic.h`. The independent Raspberry Pi source review
of rpi-6.18.y ba32401d corroborates these rules. A pidfd continues to refer
to the original PID object; poll, not PIDFD_GET_INFO alone, rules out a
zombie. The anchored proc dirfd is not rebound to a reused PID. fdinfo is
looked up at read time, not pinned at open time. Held namespace FDs prevent
identity reuse while pinned; they do not prove there was no temporary
namespace or executable change. The single-thread, trusted fixed binary
and no shared FD table assumptions must independently be established.
Actual launcher, cgroup/FD-sharing qualification, diagnostic socket
creation namespace, positive handler controls, gate and live stop proof
are not connected by this change. No scope or command authority is minted.

## Stable diagnostic-handler qualification and independent controls

The exact Linux 6.18 implementation has a race between a read of module
`initstate` and an exact diagnostic request: `__sock_diag_cmd` tests the
handler pointer and calls `sock_load_diag_module` if it is NULL. The module
reference acquired by `sock_diag_lock_handler` exists only during the
request. A held kernfs directory detects an unload/reload (dev/ino/mount ID
and live state), but is not a held module reference. An open dump could
hold a module reference, but it enumerates namespace sockets and violates
this exact-query protocol. No dump is allowed.

`qualification` supplies PURE checks only. An independently verified exact
running kernel build, config and boot identity must be pinned, with either
UNIX_DIAG built in, or a separately observed live loadable handler and no
module-unload support (or module disabling already in force). A modular
handler with unload enabled and modules not disabled is rejected by this
strict profile, even if Live. `modules_disabled=1` alone is insufficient:
`__request_module` does not consult it before starting the modprobe helper.
The module must already be live, and the trusted host must independently
exclude concurrent privileged kernel/module mutation (including outstanding
unload operations). These observations do not change kernel settings and
must not be used to infer consent to change them. A missing or unknown
handler/config must not be probed. Real handler/transport provenance and
module availability must be established separately before *any* send.

The positive control is an independently held own unbound AF_UNIX
SOCK_DGRAM in the exact diagnostic transport's creation network/user
namespaces. Before any target operation, require its fstat inode and
SO_COOKIE, exact unbound response, an exact wrong-cookie request yielding
full echoed ESTALE, then another correct-cookie response. The 48-byte
positive has state TCP_CLOSE=7, SHUTDOWN(6)=0 and UID(7) only, in that
order and with zero padding. Neither NAME nor VFS is allowed. No bind,
connect, send or options causing autobind on the control. The expected
UID is the fixed observer UID, not root or overflow UID. Socket and
transport identity and the handler metadata must remain unchanged.

Every actual target request requires the same held control and valid
correct-cookie responses on the immediately preceding and following
sequence. The pure session enforces adjacent increasing sequence numbers
without wrap, distinct target inode, same diagnostic port, source identity
and exact positively matched replies. A failed bracket invalidates the
pure session. The bracket holds the session's exclusive borrow and only
a fully matched target releases its invalid state; dropping the bracket
or rejecting its target permanently invalidates the session. An
independently authenticated transport must discard the entire scope on
any rejected target or control. No positive control can
make an exact target ENOENT a stop proof: independent process/cgroup stop,
path absence and held identity checks are still required. Pure fixture
success never mints socket access, live-handler or stop authority.

Sources: Linux v6.18 `net/core/sock_diag.c`, `net/core/sock.c`,
`net/unix/diag.c`, `net/unix/af_unix.c`, `kernel/module/{main,kmod}.c`,
`net/netlink/af_netlink.c`, and `fs/kernfs/dir.c`; independent rpi-6.18.y
ba32401d review of the exact reply, cookie generation and unload policy.

### Host-side held kernel observation

The read-only `kernel_observer` captures `/proc` and `/sys` on their exact
filesystem types and retains their directory descriptors/mount identities.
Normal descendants are opened with no symlinks, no magic links, no mount
crossings. A boot ID must match the independently enrolled boot, SHA3 of
raw `/sys/kernel/notes` must match the independently enrolled build
artifact, and raw `/proc/config.gz` (bounded, gzip header checked) must
match the independently enrolled exact configuration artifact. The kernel
configuration semantics (`CONFIG_UNIX_DIAG`, `CONFIG_MODULE_UNLOAD`) must
have been derived from that exact artifact independently, not guessed
from module presence; this reader does not decompress or parse Kconfig.
Missing notes, IKCONFIG_PROC or trusted exact artifacts fail closed.
Do not fall back to a potentially stale `/boot/config-*` or uname string.

For a loadable handler, hold `/sys/module/unix_diag`, compare its kernfs
inode/device/mount against the independently re-opened directory and
read `initstate` only through the held descriptor. Require Live, exact
`/proc/sys/kernel/modules_disabled` before/after, and the existing pure
stable-policy contract. Revalidate raw kernel pins, root identities,
module identities and boot ID around each observation. Built-in does
not require module sysfs or a modules_disabled observation. These reads
must run inside the separately approved trusted host qualification; this
module never changes settings or performs any diagnostic request. The
operator-pinned kernel/config semantics and absence of concurrent or
already-started privileged unload are still prerequisites. The held
source detects reload but is not a module reference or a permission to
send. Any eventual live socket implementation must use this source and
independently prove the actual socket creation namespaces and lifecycle.

### Dedicated exact wire (not connected to launch)

`kernel_observer::wire` has no live execution-scope issuer in this
revision. The future launcher must independently bind the original kernel
pin/boot, private PID/net/user/mount namespaces and the independently
anchored host initial time namespace, exact observer PID, exclusive
single-thread/FD-table scope, and absolute BOOTTIME deadline.
The private scope type cannot be constructed by deserialization or a
public or crate-accessible constructor. No CLI or test calls its live
socket operations.

The wire creates both descriptors itself after retained kernel source and
observer checks, instead of accepting a passed-in network socket. It
checks the observer's own procfs PID and thread-self, singleton
NSpid/NStgid, UID/GID and all held namespace identities before and after
creation and each exchange. Exact-length integer `SO_DOMAIN`, `SO_TYPE`,
`SO_PROTOCOL`, SO_COOKIE, sockfs inode/device/mount IDs and local port ID are checked;
control is unbound. No user FD sharing or other actor able to mutate
the sockets may be permitted. Rustix 1.1.6 does not expose the necessary
independent option getters. A narrow read-only Linux UAPI adapter reuses
the already locked libc 0.2.191 as a direct dependency, without introducing
a new resolved version or changing an option. Its fixed read-only FFI call
sites check initialized writable buffers, exact return status and lengths,
and reject unsupported architectures; only x86_64 and aarch64 are enabled.
This follows Linux 6.18 include/uapi/asm-generic/{ioctl,socket}.h,
include/uapi/linux/{netlink,nsfs}.h, fs/nsfs.c,
net/core/{sock,net_namespace}.c and net/netlink/af_netlink.c.

For both newly-created sockets, compare the actual SO_NETNS_COOKIE
(native u64, exact 8 bytes) with the independently held network namespace
NS_GET_ID (_IOR(0xb7, 13, __u64), 0x8008b70d). Every held and freshly
opened PID/net/user/time/mount namespace also has an exact non-sentinel 64-bit
ID and exact NS_GET_NSTYPE (0xb703) rechecked alongside its existing dev/inode identity. The user namespace
of the file credential still depends on the same single-threaded observer
and creation-time scope; there is no independent socket getter for it.
Both sockets have exact integer SO_PASSCRED=0; only AF_UNIX has
SO_PASSPIDFD=0; AF_NETLINK must return precisely EOPNOTSUPP without
modifying the initialized output or length. Other errors reject.
The netlink socket has all seven independent option checks PKTINFO,
BROADCAST_ERROR, NO_ENOBUFS, LISTEN_ALL_NSID, CAP_ACK, EXT_ACK and
GET_STRICT_CHK. LIST_MEMBERSHIPS additionally must return length zero
and leave the entire bounded initialized buffer unchanged. A previously
subscribed then unsubscribed socket retains a nonzero bitmap capacity;
such a socket is rejected even if all bits are zero. The peer name must
also have canonical zero destination port and groups. This alone cannot
prove never-connected; exclusive creation/no connect remains mandatory.
None of these checks assumes the fresh defaults. LSM denial and privileged
cgroup BPF may alter results; independently trust the qualified host.
The fixed getters check returned lengths rather than rustix linux_raw
length assertions. Tests exercise only pure result/length/bitmap/type
acceptance predicates, not live syscalls.
The scope issuer remains closed: actual kernel/boot, original launch,
exclusive FD-table and target namespace binding, and watchdog authority
are separately required.

Only an exact 40-byte request to the canonical kernel netlink address is
sent; no dump, multicast, arbitrary packet or raw-FD API. Exact
sockaddr length/family and byte equality to canonical pid/groups catch
nonzero padding, short/oversized or userspace sender. Use recvmsg with
bounded 256-byte buffer and zero ancillary capacity; reject all flags,
including MSG_TRUNC/CTRUNC, and any nonexact address. One absolute
BOOTTIME timerfd per exchange and the existing operation deadline bound
waiting and adoption; no retry/sequencing reuse. Synchronous kernel
netlink send can block within the handler regardless of NONBLOCK, so a
separate supervised-helper stop boundary is still mandatory; the timer
cannot preempt an already blocked kernel syscall. This code does not
satisfy that separate process-stop proof.

Wire exchange is private. Initial qualification checks each positive /
wrong-cookie / positive reply before the next send. Subsequent APIs
accept only the live exact-target flow, check the pre-positive and target
payload before sending the post-positive, and finally consume the pure
bracket. Any wire or parse failure invalidates the entire session. No
actual stopped-target/ENOENT route is exposed until independently proved
scope stop and pathname absence are available. Nothing here by itself
issues launch authority or adopts a report.


### Held-target admission (not connected to launch)

The live wire no longer accepts a caller-synthesized candidate or a pure
`NtsBoundSocket` as its target. The first concrete profile requires daemon
and observer to share the exact five PID, network, user, time and mount
namespaces. The original pidfd-bound daemon and the observer hold these
namespace handles and compare namespace type and 64-bit NS_GET_ID on
held and fresh observations as well as dev/inode. The daemon additionally
obtains the exact active five namespaces directly from the original
pidfd via fixed PIDFD_GET_*_NAMESPACE ioctls, checks nsfs, O_RDONLY and
CLOEXEC,
then compares these independent held/fresh descriptors against procfs.
Complete proc FD enumeration uses bounded RawDir from a fresh held
scan handle; an ENOENT/read error cannot silently become EOF.
The pinned kernel checks visible PID and PTRACE_MODE_READ_FSCREDS with
exec_update_lock; errors, replacement or exit reject. Unlike pidfd_getfd,
these ioctls return namespace handles, not daemon socket files. PIDFD_GET_INFO uses exact fixed 64-byte VER0 ABI, request mask0,
requires the PID/CREDS/CGROUPID bits and exact pid/tgid, real/effective/
saved/filesystem UID/GID; cgroup ID and parent remain stable in held
before/after samples. The future launcher must bind the cgroup ID to the
independently qualified private scope. This metadata is not liveness by
itself; poll and namespace access still gate all observations. PID and
time for-children ioctls and fixed procfs links must equal the active
namespace identities; no pending unshare is allowed. ESRCH during exit
rejects even if pidfd poll has not yet become readable. Both the daemon
and observer start directly at UID/GID 10001; no root-to-user downgrade
or CAP_SYS_PTRACE workaround. The first time namespace must be anchored
to the trusted host initial time namespace before private launch, not
merely the same namespace as a potentially offset daemon. This requires
independent launcher authority. Same-binary re-exec and absence of
third-party CLONE_FILES sharing cannot be proved by these observations;
the trusted launch must independently forbid them. The wire independently
checks all five scope identities and IDs against the sampled daemon.
Different mount or time namespaces would need a separately qualified
cross-namespace proof; do not silently weaken this first profile.
The fixed chrony 4.9 launch profile still needs independent qualification:
foreground mode avoids daemonization; asynchronous hostname resolution
can temporarily create a thread and pipe even with hosts-only lookup;
seccomp privops helpers can temporarily fork and create sockets. The
default acquisitionport -1 also opens and closes per-transmit NTP sockets.
An exact full-FD baseline can therefore reject a legitimate live daemon.
Do not weaken the descriptor proof or change acquisitionport merely to
make a test pass; qualify the real launch and explicit lifecycle first.

A live target binding retains references to the original held daemon
process, held idle pathname object and exact collector plan. The command
directory checks the plan's root path and authority digest. Before and
after each positive/target/positive diagnostic bracket, re-observe the
path and the full daemon descriptor set and independently compare all
scope identities, the derived candidate and the original pidfd identity.
The resulting opaque live binding records the original diagnostic and
control socket identities and port; subsequent checks must use the same
binding with the same wire. Any mismatch or failure invalidates the wire,
without adopting a partial bracket. No raw metadata binding, sequence
replay or arbitrary caller-provided socket target is admitted.
This is not a launch issuer or stop proof. Actual exclusive-process,
mount, FD-table, kernel, time and watchdog qualification remain required.
The pure parser still has synthetic tests and cannot mint a live binding.


### Live local clock sample (no UTC authority)

The retained wire can obtain a local BOOTTIME / MONOTONIC_RAW / REALTIME /
BOOTTIME bracket from the same qualified observer and time namespace.
It uses fallible fixed clock reads with checked nanosecond conversion
and the existing MonotonicSample span contract, nonzero boot and namespace
identity, exact 64-bit time namespace ID and outer BOOTTIME deadline.
A retained daemon/directory sample and complete FD comparison occurs
before and after the clock reads. The opaque live sample records the
original two diagnostic/control socket identities, port, target cookie,
exact target and plan digest, and time namespace ID to compare with later samples in the same batch. Any failure poisons the
wire and produces no sample. This does not attest to absolute UTC or
clock rate and does not replace the pinned target cookie check around
each actual monitor command. No command, network request or clock change
is performed by the sampler; tests only use synthetic clock values.

### Held executable artifacts (source boundary; no launcher)

The independently selected collector descriptor carries distinct SHA3-256
pins for chronyd and chronyc. The plan now retains those pins. In the
initial guest layout the fixed files are `chronyd` and `chronyc` directly
under the same readonly collector root (the `cmd` tmpfs is the only
writable child). The launcher must arrange ordinary single-link 0555
regular files owned by the same guest UID/GID as that root, and must
independently qualify the backing storage, actual mount and the absence
of other writable aliases or open writers. A readonly view alone is
not proof that another namespace cannot write the underlying file.

A held binary comes only from the original qualified command directory
and pinned plan; fixed openat2 NO_SYMLINKS/NO_MAGICLINKS/NO_XDEV and
BENEATH, unique mount ID, same device/owner/mode, bounded exact-length
SHA3 and EOF, and before/after pathname and held file metadata are
checked. The SHA3 and role are tied to the plan authority digest. The
daemon observer accepts the retained chronyd object rather than an
arbitrary File. It compares the executable identity against
/proc/<pid>/exe and the original retained file, rechecks the pinned
path and metadata with each process observation, and the wire also
requires the same root as the independently held idle socket.
This is still a source-only observation, not authorization to execute.
The future child launcher must execute the original retained FD
without a new path search, independently pin dynamic loader and
libraries or qualify a static executable, prove the process/FD
scope, and ensure monitor exit and exact cookie/idle checks before
and after each fixed command. No live artifact/chrony execution or
actual host operation is performed by synthetic tests.

### Fixed multi-command report batch (no live runner)

chrony 4.9 client.c process_args executes each argv item as a command in
-m mode using the same connected Unix datagram socket. The fixed path
is the only -h destination. Output in -c mode has no command separators.
A successful command followed by quit may leave process_args with ret=1
and main exit 0 even though subsequent commands were skipped. Therefore
the pure batch parser requires clean exit0 with complete streams and no
stderr, a bounded entire stdout, and precisely 20 nonempty ASCII
newline-terminated rows: 1 tracking, 3 ntpdata, 3 authdata -a, 3 sources -a,
3 ntpdata, 3 authdata -a, 3 sources -a, 1 tracking. Each group is separately
validated using the original strict schema and peer/coherence/time checks.
No partial results are adopted. The actual runner must independently
prove exact argv, held executable, child, cookie, scope and stop; timeout
remains Aborted even if chronyc subsequently returns 0.

The temporary client socket is chronyc.PID/16-alnum/sock under cmd; clean
exit removes the pathname before the child is reaped. The initial profile
can avoid an idle-directory observation while the child runs and require
complete idle checks and nlink2 before and after. A bounded stop may need
SIGKILL after SIGTERM; leftover names or incomplete stop invalidate the
batch, never authorize automatic removal. Never infer elapsed time from
chronyc retry counts: one 1s retry can still complete before a 2s
deadline; independent bounded local monotonic observations control.
The daemon's single command socket persists across commands, unlike
ordinary NTP/NTS/resolver FD churn. Do not interpret differing unrelated
FDs between independent stable samples as proof of replacement; any future
relaxation must preserve unique target association and cookie, original
scope and complete before/after idle observations.

### Bounded report capture state (before live pipe driver)

The pure capture state uses a nonzero BOOTTIME start and absolute
deadline no more than 2 seconds later. Every observation must be
monotonic and strictly before the deadline. It requires actual zero
byte reads (not HUP, fd closure or child exit) on all three distinct
pipes: stdout, stderr and the child CLOEXEC exec-status pipe.
Positive stdout reads are bounded to the entire fixed report size
(16 KiB); any stderr or exec-status data, duplicate EOF, read after
EOF, overflow, malformed event, clock reversal, timeout/cancellation
or nonzero/signalled child outcome invalidates the state permanently.
Child reaping can precede the final pipe drain, but reaping alone
never completes capture. Exactly one exit0 reaping observation and
all three EOFs, still within the deadline, are required. Framing is
checked before exposing even the owned capture; report semantics and
interval checks remain separate. The future trusted driver must
independently observe and bind the original pidfd, exact pipe
endpoints, executable and clock scope, stop of all processes and
idle socket/cookie before adoption. Public pure observations are
not live authority. No process was started by these tests.

### Original child capture driver (not a launch issuer)

The Linux monitor retains only the original clone-time pidfd and three
distinct CLOEXEC nonblocking anonymous pipe read ends, with all parent
write ends closed. The fixed program has not been launched by this
module; there is no public original-child constructor. Future trusted
launch must pin the single-thread monitor, its signal dispositions,
original pidfd, child descriptors, ELF/loader/libraries, scope and
namespace before construction. Linux rpi-6.18.y ba32401d1a42
`begin_new_exec` sets point_of_no_return before do_close_on_exec;
zero-byte exec pipe EOF alone therefore proves neither exec nor success.

Absolute CLOCK_BOOTTIME timerfd and nonblocking waitid(P_PIDFD, WEXITED
| WNOHANG) drive the three actual pipe reads concurrently. Only read(0)
is EOF. Any stderr/exec-status bytes, excess stdout, invalid status,
read/poll error, timer readiness or deadline failure discard the batch.
Reap is recorded before processing its status, and successful framing
requires all three EOFs plus original CLD_EXITED(0), followed by a final
timer and BOOTTIME check. The child is not accepted as evidence of the
whole process scope stopping. Failure sends TERM and then KILL only by
the original pidfd, with separate bounded BOOTTIME reap grace periods;
if no valid waitid result exists, the unresolved outcome retains the
original handle. Never substitute a numeric PID, block indefinitely in
waitid, infer stop from ESRCH, or use exit 0 after abort as output.
Independent descendant/scope stop, daemon/socket revalidation and the
strict report parser are still required before any evidence can be used.
No runtime authority is emitted.

### Dedicated monitor leaf (read-only observations)

Linux rpi-6.18.y ba32401d1a42 requires a v2 directory FD and clone_args
size 88 for CLONE_INTO_CGROUP; caller credentials must be allowed to
write the destination and common ancestor cgroup.procs. No post-fork
numeric PID migration fallback is permitted. The original parent and
child directory identities (dev/ino/unique mount ID) are held and the
leaf re-opened only relative to that original parent. Fixed files are
individually held, re-opened, and checked before/after every bounded
read. The initial profile requires domain, no subtree controllers
(empty bytes), freeze 0 and frozen 0, no live or dying child cgroups,
max.descendants/depth 0, pids.max=1, no processes/threads, current 0,
and both pids.events counters zero. The exact kernel cgroup.stat
format includes controller-specific live/dying pairs. Two complete
samples and repeated populated=0 are required, not name absence.

This is read-only evidence, not a permission to clone, signal, migrate,
kill, remove or use reports. Exclusively managed migration, scope
ownership, independently pinned immutable ELF/interpreter/libraries,
original child pidfd and direct waitid are separate requirements.
Linux do_exit drops the task's FD table before cgroup_exit; populated=0
excludes live tasks, not unreaped zombies or escaped/shared descriptors.
An externally transferred FD or task migrated out of the scope would
invalidate the inference. No rmdir or cgroup.kill is performed here.

### Closed launch gate (source adapter, still no authority issuer)

The GNU/Linux x86_64/aarch64 adapter constructs the exact 88-byte
clone_args with CLONE_PIDFD | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP
and SIGCHLD, using only the held leaf directory. The future independent
issuer must qualify the monitor's single thread and waiter, fixed
ELF/loader/libraries, sandbox/namespace, command peer and original
BOOTTIME bracket. No public constructor of that authority is provided.
The parent must have SIGCHLD default (no SA_NOCLDWAIT) and SIGPIPE
ignored, with all stdio slots occupied. Private pipes use CLOEXEC,
only the three capture read ends nonblocking. Sources are distinct
and >=3, so dup3 to 0/1/2 cannot collide. The child closes all other
ranges (except held exec, status and gate) and marks retained fds
CLOEXEC, resets accessible signal dispositions/mask in its dedicated
glibc profile, and receives exactly one private gate byte followed by
EOF. The actual release also requires an exact single PID in held
cgroup.procs/threads, pids.current=1 and pre-deadline clocks; child
checks BOOTTIME itself immediately before execveat on the original fd,
using fixed argv and empty env. No child-side Rust allocation or
fallback execution. Every pre-exec failure exits 127; any status bytes reject, and
only exact successful wait/output checks permit framing.

The original scope and pidfd remain owned on ambiguous termination.
Direct reap is not a scope stop: even a framed batch is discarded
unless the same leaf is observed empty and the held binary is checked
within the original bracket. The subsequent daemon/socket and report
semantic checks remain required. No cgroup kill/removal, model, actual
collector execution or UTC/production authority is performed here.

### Independently pinned dynamic runtime manifest (proposed tree only)

Static linking alone does not exclude hidden NSS/iconv or GnuTLS runtime
loads. The initial dynamic GNU/Linux profile therefore independently
pins a complete proposed tree, bound to the selected collector descriptor
and exact plan root. It requires exact chronyd/chronyc hashes, generated
configuration, fixed PEM sets, generated hosts/passwd/group, files-only
NSS, empty fixed resolver and GnuTLS config, and an architecture-specific
direct interpreter and ordinary versioned shared-object filenames in
one fixed multiarch directory. The tree contains only its required
directories and the designated empty proc/dev/cmd mountpoints. No
symlinks, linker cache/preload, hwcaps alternatives, arbitrary configs
or other paths are accepted. File modes/sizes/digests are fixed and
bounded; regular-file link count, complete directory enumeration,
actual loader/ELF dependency verification, immutable original backing
storage with no writable aliases/open writers in any relevant namespace,
and independent effective mount and scope proofs remain mandatory.
Reject an installation that cannot satisfy this profile; do not infer
trust from absence of imported dlopen symbols or accept a host-specific
mutable cache. The manifest does not execute a loader, scan the live
tree, or issue launch/UTC authority.

### Offline ELF dependency declaration inspection

Before qualifying the immutable dynamic tree, the narrow ELF64 LE
GNU/Linux profile checks the architecture, bounded program headers,
loadable segments, non-executable stack, exact PT_INTERP, one mapped
PT_DYNAMIC, bounded mapped string table, SONAME and DT_NEEDED records.
The profile uses 4 KiB pages: all PT_LOAD alignments are at least this
size and congruent; memory extents rounded to these pages must not
overlap (including BSS). The complete program table is uniquely
file-backed; PT_PHDR, if present, must match its actual mapping and
precede PT_INTERP, PT_DYNAMIC and PT_LOAD. Dynamic ET_DYN executable roots require
PT_PHDR. PT_DYNAMIC has equal file and memory sizes. Duplicate or
unmapped GNU_PROPERTY segments are refused; a single late GNU_PROPERTY
is ordinary and no property hardening semantics are certified here.
For pinned mode-0444 non-loader libraries, an exact mapped PT_INTERP
is allowed (e.g. libc.so.6); ld.so ignores it for shared-library
loading. The loader itself must have no PT_INTERP. This inspection
does not permit execution of any shared library. Qualification must
separately establish the required page size (4 KiB; not inferred from
architecture), the fixed loader build's actual SYSTEM_DIRS/SYSCONFDIR,
the kernel's binfmt_misc state, and runtime hardening, IFUNC, NSS and
GnuTLS configuration/indirect-load behavior. Link-time declarations
depend on actual build flags (including --as-needed), not configure
source alone.
RPATH/RUNPATH, AUDIT/DEPAUDIT, FILTER/AUXILIARY, text relocations,
path/tokens in dependency names, unknown dynamic extensions and loader
search-altering flags are refused. All declared dependencies of every
pinned object must resolve to the single fixed interpreter or multiarch
library filename in the manifest. The inspection distinguishes libraries
reachable from the two executable roots and interpreter from additional
pinned objects (e.g. a possible dynamic thread unwinder); those extra
objects need independent justification. It does not run ld.so, emulate
all symbol/relocation behavior, prove absence of dlopen or actual
resolved/mapped files, or establish filesystem immutability. The original
held files, complete tree and qualified mounts remain required. The
synthetic ELF tests are never executed.

### Pre-overlay runtime tree observation (not an authority)

The independently pinned runtime manifest is checked against one separately
identified source mount before installing the guest proc/dev/cmd overlays.
The initial kernel filesystem magic profile permits ext-family, EROFS and
SquashFS, requires the mount to be read-only, nodev, nosuid and executable,
requires directory mode 0555 and independently specified owner IDs distinct
from the collector IDs in the qualified observing user namespace, and rejects
visible extended attributes, nested/bind mounts, symlinks, special files and
regular hard links. The ext-family magic does not distinguish ext2/3/4.
No filesystem is automatically accepted from a live observation. The root
mount ID, device, inode, filesystem profile and owner must come from the
separate trusted creator. Filesystem type and readonly flags are not proof of
the origin, global backing immutability or writable aliases.

The observer holds every expected directory and regular-file FD, checks
statx unique mount ID (not legacy ID), attributes, owner, type/mode, nlink,
device/inode, size and change/modification timestamps against fstat, and
opens each child with NO_XDEV/NO_SYMLINKS/NO_MAGICLINKS/BENEATH. Its first
regular-file open is metadata-only; the prequalified nodev immutable source
is a precondition of a subsequent read-only open. It independently scans
each directory via fresh getdents64 to actual EOF, compares the entire
unordered name/type/inode inventory twice (including dot and dotdot),
and verifies content and exact EOF twice, with the pinned ELF closure
inspected from the first observed contents. Reopening the root and each
child and comparing with held FDs detects replacement, not every possible
concurrent mutation. The observation retains the original FDs but exposes
no execution FD or launch/UTC authority. Synchronous file operations still
require an outer independently bounded monitor before any live use.

A read-only bind does not imply SB_RDONLY, nor does it exclude different
mount namespaces or already-open writers. EROFS and SquashFS have no VFS
write path but do not authenticate their image/device; fs-verity authenticates
file contents, not names, modes or the directory tree; dm-verity authenticates
the complete block backing with a separately trusted root hash. The pinned
rpi-6.18.y bcm2711/2712 defconfigs select EROFS, SquashFS and dm-verity as
modules but do not select FS_VERITY; actual installed kernel unqualified.
EROFS/SquashFS lack FS_USERNS_MOUNT and a rootless process cannot create
these mounts by itself. No privileged preparation or mount is authorized
by this observer. A trusted host must exclude mutable backing, open writers,
writable aliases and mount propagation changes. Rootless cannot prove
global absence of aliases via listmount/statmount when it lacks authority
over other mount namespaces. A later separately qualified guest mount
observation must connect the source root using the filesystem device,
root inode and mount root, not the newly allocated bind mount ID, and
verify only the exact intended guest overlays. No actual rootfs or guest
mount has been observed by this change.

### Effective guest mount observation (not a launch grant)

Pinned rpi-6.18.y ba32401d1a42 `include/uapi/linux/mount.h`,
`fs/namespace.c` (statmount/listmount), `include/uapi/linux/nsfs.h` and
`fs/nsfs.c`: require the exact fixed little-endian ABI, request 32 bytes,
statmount structure 512 bytes plus exactly the selected NUL-terminated
strings, mask 0x107f and supported mask 0x7fff. Unknown/missing flags,
fields, string offset aliases, truncated data, unsupported/idmapped or
non-private mounts, duplicate or stacked visible mountpoints, unexpected
parentage, or a disagreement with independently supplied expected
identities are refusal. Legacy IDs (including zero) are not unique
identity evidence; use statx unique mount IDs (>2^31). Compare the exact
mount flags separately from superblock flags. A read-only bind may use a
writable superblock. The qualified root itself must be readonly, nosuid,
nodev and executable.

The adapter requests only the caller's own mount namespace (no ns ID,
foreign namespace fd or setns), with an independently held original nsfs
FD for NS_MNT_GET_INFO v0 (0x8010b70a, size 16). Its namespace ID and count
must match all statmount records and a bounded strictly increasing
listmount enumeration through explicit zero result. The count excludes
the kernel namespace root mount; reject disagreement, not infer a
normative count from an actual host observation. Compare two full samples
and bracket all mount roots with held O_PATH and fresh root-relative
openat2 NO_SYMLINKS/NO_MAGICLINKS/BENEATH observations (intended mount
crossings only), statx unique ID, fstat concordance, device and inode,
owner/type/mode and device-node rdev. The independent expected targets
must identify each visible mount root; the source root must match the
pre-overlay qualified source device/inode, not its old mount ID.

The caller's fs root may hide other mounts; count equality helps detect
hidden namespace members but is not global enumeration and cannot see
detached mounts held through FDs. Neither two samples nor namespace
semaphore read-locking proves an atomic snapshot or rules out an
intervening change. Need private propagation, no competing privileged
mount mutator, no reachable outside-root/foreign FD or proc magic-link
route, and independent host-owner/backing trust. No MNT_LOCK flags are
visible. No actual syscall, mount or launch was performed in the tests.

The final normative bubblewrap v0.13.1 mount list still needs separate
qualification: `--ro-bind` is recursive; `--dev` creates tmpfs, six device
binds and devpts (plus console if stdout is a tty); `--proc` must unshare
PID and may add conditional read-only covers. The second pivot_root moves
the actual top new mount, then old base is detached; do not assume its
covered tmpfs persists (kernel fs/namespace.c 4681–4770, bwrap.c 3357–3371).
Reject extra/stacked visible mounts and any count mismatch. Pin the
precise launch argv, source mounts/identity, non-terminal stdout and
cover behavior separately. Do not auto-qualify a topology from the first
observation. Synchronous observation needs the external bounded monitor
before any actual run. No current caller or execution authority is added.

### Proposed closed-gate consistency checklist (no authority)

The pure `gate_audit` module compares an independently chosen set of
correlation labels, expected opaque policy length and digest, bounded
claimed BOOTTIME bracket, two pre-transmission state claims, and two
complete supplied mount inventory values. Any inconsistent identity,
nonempty queue, missing endpoint, claimed EOF or transmission, stale /
reversed / overlong bracket, changed mount inventory or mismatched policy
bytes is rejected. The result is only unit; there is no release method,
policy construction, pipe operation, seccomp syscall, or authority token.

Bubblewrap v0.13.1 `bubblewrap.c:3431–3442` reads the block FD but ignores
its read result and then reads the seccomp descriptor. EOF on the block
FD is therefore not a security boundary. The seccomp loader consumes all
data, closes the descriptor, and checks a multiple of eight bytes
(`bubblewrap.c:246–265`); Linux rpi-6.18.y ba32401d1a42
`kernel/seccomp.c:669–705` rejects zero / excessive instructions and
requires no_new_privs or namespace capability before independently
checking and installing a filter. Byte equality and bounds alone do
not establish filter safety, prefix safety, absence of trailing bytes,
or the actual policy installed.

All correlation labels, times, descriptor state and mount observations
are caller-provided claims. Even matching claims do not prove the
process is blocked, data was never written, FD aliases do not exist,
that the observed mount view is immutable, or that a gate can safely
open. Future independent qualification must bind original pidfd and
held pipe endpoints, exclusive writer and no transfer, the actual
observer/process/namespace/root, authoritative clock samples and
deadline, exact qualified filter semantics and complete transmission,
and persistence/stop evidence. No caller is connected and no actual
filter or runtime is exercised by these tests.

The pre-transmission checklist also requires the supplied policy-loading
route to be deferred `--seccomp` in both claimed samples. Bubblewrap
v0.13.1 parses and loads `--add-seccomp-fd` eagerly during argument
parsing (`bubblewrap.c:2407–2423`), so that route is rejected. The route
is only a claim; it does not prove the actual argv, held descriptor,
freshness, or that no policy was transmitted. No authority is added.

For the claimed before and after observations, the caller must now
separately supply ordered, distinct nonzero sample labels. Each gate
claim and its associated inventory must agree on the planned label and
claimed BOOTTIME sample. Direct reuse of a single inventory reference is
rejected. Two separate values with identical contents, invented labels
or timestamps still do not establish provenance, freshness or atomicity;
this checker cannot authorize release. The future issuer must bind the
real observer, original held objects and authoritative clock observations.

The checklist now refuses an unbound profile. It checks the exact
canonical launch descriptor and opaque runtime bytes against independently
supplied SHA3 labels, then compares an independently pinned static-profile digest (v4) covering
the descriptor pins, policy pin/length, deferred route, normative
mount rules and independently pinned target metadata digest. This digest is computable before run identities exist; it
uses canonical destination ordering, length-prefixed strings and the
decoder's supported mount flags. Computing it from the submitted claims
is not an independent pin. A separate domain-separated run binding (v1)
covers the static digest, subject, namespace/root identity labels,
clock bracket and ordered sample labels. Both inventory claims must
carry the run binding and match all static rule fields. Dynamic
mount/parent IDs and device numbers are not normative rule fields and
must be independently correlated later. The existing decoder still
requires PRIVATE. All inputs remain claims: byte and digest equality
does not authenticate actual argv, the runtime, creator, or observation.
No authority or live operation is added.

The proposed launch descriptor is a fixed 239-byte v3 binary record, not
an argv vector: domain/version bytes `mipsorcu/nts/gate-launch/v3\0`,
one architecture byte (1 x86_64, 2 aarch64), the single route field
`--seccomp\0`, 32-byte runtime-manifest pin, 32-byte policy pin,
8-byte little-endian policy length, 32-byte canonical mount-rules
digest, 32-byte canonical target-metadata digest, and two separate 32-byte
chrony argv declaration pins (daemon then monitor). The rules digest uses a separate domain
`mipsorcu/nts/launch-mount-rules/v1\0` and the static profile's
canonical rule encoding (count and length-prefixed strings, exact
filesystem magic, superblock flags and attributes). It excludes the
descriptor digest itself; there is no circular digest. Exact equality
to a record constructed from separately fixed expected fields rejects
unknown/duplicate/eager route fields, trailing bytes, changed references
and noncanonical encoding even when the submitted bytes are re-pinned.
The static pin must still be independently fixed. Architecture is only
an independently supplied claim, not proof of the machine or of the
opaque runtime manifest's contents. This record is not actual argv,
process identity, trusted observation, policy installation or launch
authority. No execution path is connected.

The separate target-claims consistency check requires a complete normative
destination/metadata map (mode, uid, gid, rdev), separately supplied creator
identity claims and separately supplied observer identity claims. All
three sets must match the decoded statmount inventory, including root,
namespace and mount-ID/device associations; creator and observer must
match all fields, including inode. Unsupported mode/type and non-device
rdev combinations are rejected. Statmount does not report the target's
inode, owner, mode or rdev; these are distinct VFS-stat claims.
Equal fabricated nonzero inode claims can still pass. This pure check
does not verify that the claims came from statx or held creator FDs,
does not connect to the gate audit or change its static digest, and
does not return launch authority. Live target evidence acquisition,
the separate normative digest and trusted creator/observer association
remain to be connected and qualified.

The target-claims check now compares an independently supplied canonical
static metadata SHA3 pin (domain `mipsorcu/nts/target-metadata/v1\0`,
LE64 rule count, sorted path length/bytes and LE32 mode/uid/gid/rdev
major/minor). Dynamic identities are not included. Set-ID mode bits
are rejected; sticky remains separate. UID/GID values require one
independently expected common userns coordinate claim and matching
creator/observer coordinate claims, including overflowuid/overflowgid.
Any value equal to the expected overflow value, even if legitimately
mapped, is ambiguous and rejected, as is all-ones UID/GID. A matching
claim cannot establish the actual user namespace, mapping, or sysctl
values. No actual statx evidence issuance, gate integration or authority
is added.

Gate static configuration now requires the same complete canonical
destination set in mount rules and normative target metadata. The
target metadata digest must match a separately fixed pin; descriptor
v3 includes that digest and static profile v4 includes it directly.
Prior descriptor/static versions are not accepted. None of these
static digests include dynamic namespace, mount or inode identities,
or claimed UID/GID observation coordinates. The independent static
target metadata pin and the separate run-time common coordinate
check have different purposes. This binding still compares only
static claims; it does not consume/verify observed VFS target evidence,
join a creator-held FD, or authorize a real gate operation.

The common credential coordinate's user_namespace label specifically
denotes the 64-bit namespace ID returned by NS_GET_ID on the active user
namespace, not the reusable nsfs inode. It is still only a claim.
A host-root-owned bind may appear unmapped under RootlessKit (for
example as UID/GID 65534 when that is the overflow value). The existing
fail-closed overflow rule must reject it even when numeric values
otherwise agree. Mapped binds are not categorically excluded, and
sandbox-created mounts are not assumed safe merely by creation method.
Actual common userns mappings, unambiguous mapped owners and overflow
settings require separate qualification.

A separate declaration check compares a parsed runtime manifest and its
parser-issued ELF closure report to independent expected manifest
digest and architecture. The closure report records its inspection
architecture; a matching manifest digest alone is insufficient.
This is only cross-checking parsed declarations, not proof of the host
machine, page size, ld.so search/runtime resolution, actual file state
or launch authority. It is not wired to the gate; future integration
must obtain the expected pins independently from the qualified static
configuration, never from the inspected result itself.

The gate profile binding now requires the exact manifest bytes, their
parsed pinned manifest and the parser-issued ELF closure report. The
raw bytes must match the independently expected manifest SHA3; the
parsed manifest and closure must both match that digest and the
independently selected descriptor architecture. No byte-only fallback
remains. A separately valid manifest/closure with different exact
bytes cannot be substituted. The static descriptor and digest layout
remain unchanged. This is a static declaration check only: it is not
a host machine or page-size observation, actual loader resolution,
proof of live executable or VFS identity, or permission to release
the gate.

The standalone static chrony argv claim comparison requires independently
selected daemon or complete batch-monitor role and canonical independent
SHA3 pin. The digest domain is `mipsorcu/nts/chrony-argv/v1\0`, followed
by the role byte (daemon 1, monitor 2), manifest and executable SHA3,
length-prefixed absolute executable path, and count and length-prefixed
argv items including exact argv[0] (LE64 lengths). The manifest and
collector plan must agree on root and authority, and the declared
role-specific file entry must be 0555 with the plan's executable pin.
Arguments are compared individually, in order, to the fixed plan
daemon or monitor batch vector. No PATH search, shell splitting, single
monitor query or fallback socket is permitted by this pure contract.
This is static declaration consistency, not actual process argv or a
qualified held executable path/FD. No launch or gate release authority
is added; future integration must separately bind the independent pin
and qualify actual execution identity.


The static gate binding requires both role-specific chrony declarations
and separately fixed daemon/monitor pins. It checks each claim against the
same parsed manifest and collector plan as the ELF declaration, including
the exact executable references and complete ordered argv. The v3
descriptor appends the daemon and monitor pins, in that order; the v4
static digest also includes them directly. Zero or equal pins, old v2
descriptors, prior static identifiers, swapped claims and changed vectors
are rejected. A coherently re-pinned wrong vector still fails the
role-specific contract. The collector root and manifest path grammar
excludes commas; the monitor socket cannot specify a comma-delimited
fallback host list. Neither the descriptor nor these checks establish
the actual executed argument vector, held executable, process identity,
or trusted observation. No launching, policy transmission or authority.


The own-namespace effective mount adapter returns a distinct
`NtsEffectiveMountInspection`, not the public decoded inventory. Its
private fields are constructed only after the existing two-sample checks;
it retains the checked root and target FDs and borrows the namespace FD.
The report exposes the matching namespace/root labels, decoded data and
checked target identity fields. It is not cloneable and has no public
constructor or conversion from a synthetic decoded inventory. A copied
inventory remains ordinary claims-only data. Holding FDs preserves their
object references, not their future mount topology, path identity,
metadata or freshness. The separate trusted creator, common credential
coordinate, watchdog and later qualification remain required. Neither the
gate audit nor production execution consumes the held inspection yet.
This change does not add a new syscall or grant authorization.


The pre-overlay inspection now returns historical observed root identity
fields with the existing privately held tree FDs. A final sample from the
held root and another from a fresh root pathname must match the initial
root sample; all must match the separately supplied expected mount root.
The filesystem is derived from the actual fstatfs magic, not copied from
the expected enum. Zero, legacy-range and reserved all-ones mount IDs are
rejected even when expected and observed values agree. The private report
cannot be cloned or have its observed root overwritten by a public claim.
A copied identity is ordinary data. The report does not establish the
actual namespace or global immutability, creator trust, freshness after
return, or authorization. A later effective bind has a new mount ID;
only independently qualified device/inode correlation is appropriate,
not equality of pre-overlay and effective mount IDs.


A separate held-mount consistency path accepts two borrowed
`NtsEffectiveMountInspection` values rather than arbitrary decoded
inventories. It reuses the existing ordered, bounded claim checks and
compares each inspection's complete historical target identity map to the
same independently supplied creator target claims and to the independently
pinned normative metadata retained in the bound static gate profile. The
static descriptor and digest formats are unchanged. A matching claimed
coordinate is required and ambiguous overflow IDs are rejected; the actual
coordinate/mappings, creator provenance, sample labels and times, and
gate state are not authenticated by this check. The reports retain FDs,
but cannot establish freshness or absence of changes that were reversed.
The pre-overlay/effective root association, actual gate-event timing
and credential coordinate remain separate. The result is unit, not
release authorization, and no live caller is wired or tested.


Each successful effective mount inspection now retains a private measured
`CLOCK_BOOTTIME` bracket. The fallible clock read immediately precedes
the first root open, and the final read follows the complete held/fresh
target and inventory checks. Nanoseconds are checked for sign, range,
overflow and nonzero value. The interval must increase strictly and be
at most five seconds, because a longer acquisition cannot fit inside
the separate gate audit's existing five-second bracket. This is a
post-read rejection, not a syscall timeout or watchdog. The getter
exposes historical local clock values only. The outer clock-coordinate
checks described below associate both endpoints with the matching observed
boot/time namespace. Copied values cannot establish cross-namespace
comparability, current freshness or gate state. The gate sample label and
time claims are still separate; there is no release authorization or
production invocation. Tests use synthetic clock values only.

The independent clock-coordinate adapter accepts a separately trusted held
procfs root (which need not be mounted inside the sandbox), expected held
time-namespace FD, canonical expected boot UUID and 64-bit NS_GET_ID.
It confirms the current thread through the procfs self/thread-self links
and fixed numeric PID/task/TID/ns walk, permitting traversal of the final
active `time` basename only, never `time_for_children`. Before and after
the open, the link spelling must be exactly `time:[<observed inode>]`
with a canonical decimal inode. This rejects a static non-link alias
but does not prove uninterrupted lookup history or detect privileged
mount changes that were reversed. The actual nsfs type, NS_GET_ID and
device/inode match the expected held namespace
on two lookups; the exact boot ID is read from the held procfs root.
The private report keeps the actual time FD and borrows the proc/expected
FDs. A different proc PID coordinate fails closed. The proc root is for
the trusted observer only, not the collector. This is historical
coordinate data, not a qualified clock sample or proof of later
namespace membership, freshness or gate state. Its association with the
mount bracket and typed gate audit is described below; no authorization
or live invocation is added. Tests are pure.

The effective mount adapter now requires the independently supplied clock
expectation (held trusted proc root/time namespace FDs and expected boot
UUID/NS_GET_ID). It acquires a held clock-coordinate report before the
first BOOTTIME read, and independently acquires another after the final
BOOTTIME read. Both reports must match the independent expectation and
each other, including actual current PID/TID, boot UUID, time namespace
ID/device/inode and proc root device/inode/unique mount ID. The private
mount inspection retains both reports and the two time FDs. The measured
interval covers mount operations, not the outer coordinate acquisitions.
These are historical endpoint checks under the trusted-host premise,
not proof of uninterrupted namespace membership or qualified freshness.
The synchronous coordinate reads also require the independent watchdog.
Caller-supplied gate samples remain claims; no live caller, gate
authorization or actual model/collector invocation is added. Tests use
synthetic data, never the live adapter.

The typed gate audit now additionally requires a separately acquired, held
clock-coordinate report as the caller-declared coordinate for its numeric
time claims. It compares the actual measured effective mount brackets with
that anchor, requiring the same observed boot UUID and active time namespace
ID/device/inode at both ends of both inspections. Different observers need
not share PID/TID; each individual inspection already checks its own thread.
The measured intervals must be strictly ordered and non-overlapping, fit
inside the claimed open/deadline bounds (start may equal open, end must
precede deadline), and each supplied sample BOOTTIME must equal its measured
interval end. The existing sample/claim equality and independent creator/
credential claims still apply. The decoded-only claim API and static/run
digests are unchanged. The clock anchor is historical coordinate evidence,
not an observed gate timestamp. Neither the claimed bounds nor the gate
state or times of any gate events are authenticated; equality is numeric
consistency only. No live call, freshness proof, watchdog or authorization
is added. Synthetic tests check the private numeric comparison only.

The standalone held-pipe metadata inspection compares two separately
borrowed original endpoints against an independently supplied pipe
device/inode pin. Two matching read-only fstat/fstatfs/fcntl samples
require pipefs FIFO, distinct descriptor numbers, CLOEXEC, read-only
and write-only access respectively, no O_PATH, and matching owner,
group and mode. Status flags are retained as historical data; they
do not imply a reader is blocked. The private report borrows both
original handles without creating or transferring descriptors. It
does not inspect or consume any bytes, prove queue emptiness, EOF,
absence of aliases, creator provenance, peer identity, prior activity,
or actual gate association. Host trust and independent creator/FD
hygiene remain necessary. No gate operation, live call or authorization
is introduced. Synthetic tests exercise only private metadata checks.
