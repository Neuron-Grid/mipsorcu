# NTS collection command scope (pure contract, not an execution grant)

The fixed chrony 4.9 source is the UTC trust boundary. The command socket
is **not** a read-only endpoint: `cmdmon.c` treats requests arriving by
Unix datagram socket as full access (including changing sources). Keeping
the clock unsteered with `-x` does not protect the trustworthiness of
a measurement from those commands. Only the pinned trusted supervisor's
sequential chronyc requests may reach this scope. The selected daemon and
monitor are trusted code; do not share this socket, a directory exposing
it, their FDs or their mount/PID namespace with a provider or candidate.

## Fixed footprint

- Parent containing `chrony.conf` and `cert1.pem` through `cert3.pem`
  is held read-only. The command directory is the **separate child**
  `cmd`, not the parent of writable configuration/certificates.
  Use a fresh scope-private mount, not an accessible existing host
  directory. The directory is created empty under controlled ownership,
  mode 0700; UNIX pathname sockets are not an IP firewall boundary.
  Do not assume same-UID unrelated host code is isolated by the mode:
  actual mount/PID visibility and access via procfs or inherited FDs
  require separate qualification. The supervising host account is trusted.
- Guest UID/GID 10001 (not the usual Linux overflow identity), explicit account `ntscollector` in the fixed
  minimal passwd/group files; no host NSS. Launch the pinned chronyd
  and chronyc with the independently verified mapped, non-root effective
  IDs, zero supplementary privileges, verified uid_map/gid_map and distinct
  configured overflow IDs, child-only umask 077 and sanitized
  FDs. Use explicit `-4 -U -x -d -f <fixed config> -t 90`; `-d`
  disables fork and syslog. No privileged helper, host syslog, RTC or
  mutable clock access. Do not set global process umask from another
  task; use the trusted launch boundary. Do not infer effective IDs from
  the bwrap options alone.
- `pidfile /` disables PID file check, creation and removal; process
  uniqueness instead comes from the separate held-scope supervisor.
  `port 0` and `cmdport 0` disable server and UDP command listeners.
  Omit driftfile, dumpdir, ntsdumpdir, logdir/log, RTC/rtcsync, keys,
  server cert/key, -s/-r/-R and service startup notifications. No
  persisted NTS cookies, drift, or sample history. Pin the daemon
  and client artifacts, their libraries, file identity, generated
  configuration and empty/private rootfs. Clear every inherited variable
  (including NOTIFY_SOCKET and LISTEN_FDS) except the fixed C locale
  and expected PWD; verify no unrelated inherited file descriptor.
- chronyc uses an explicit single absolute Unix pathname and a closed
  enum of four read-only requests (`tracking`, `sources -a`, `ntpdata`,
  `authdata -a`). No command shell, arbitrary argument, host, fallback or
  parallel command. The fixed command-level `-a` prevents chronyc's default
  suppression of unresolved source IDs: a fourth unresolved source must
  not disappear from the exact three-operator verification. `ntpdata`
  itself suppresses non-IP sources; the full `sources -a` list is
  independently required. Its temporary pathname is
  `cmd/chronyc.<PID>/<16 alphanumerics>/sock`. Bound the root length
  for this longest path, not just the shorter chronyd.sock pathname.
  chronyc creates 0711 directories, then explicitly sets the reply
  socket 0666; the outer 0700 boundary must remain exclusive.
  chronyd receives datagrams from the trusted client and returns to
  that path; there is no safe generic assumption that all socket
  names or metadata authenticate the actual process.

## Observations, stop and failure

Initial metadata must identify an empty 0700 command directory with the
mapped owner and mount. chronyd unlinks the requested pathname before
binding, and may continue without a socket if directory constraints fail.
Reject preexisting entries, symlinks, unexpected mounts, IDs, ACLs,
file/owner/mode/links; do not make the daemon clean an existing path.
A real independent observation must bind a held dirfd and each direct
entry to the exact namespace and independently verify the actual socket
is the expected listening AF_UNIX datagram FD of the pinned daemon.
With umask 077 on Linux the daemon socket is mode 0700. The pure
`native_nts_command_scope` contract compares complete observations; it
does not open a file, authenticate a peer, hold a descriptor, or prove
absence of other hooks/processes.

Verify idle state before and after every sequential chronyc operation:
only `chronyd.sock` and its same inode/device/mount ID. A monitor failure,
timeout, residual reply subtree or changed daemon identity means refuse
the reports. Do not retry or unlink to make the check pass. During an
invocation, a separately qualified observer must account for the trusted
client's temporary directory and FD lifecycle. Ensure the client is
independently stopped before returning to idle. Verify both daemon and
monitor remain pinned and no candidate can access their namespace,
command socket or FD. Check all report and elapsed-time constraints
independently. The report parser requires each invocation's expected
query, observed normal exit 0, complete bounded stdout and stderr
capture, and empty stderr. A failure, signal, timeout, cancellation,
incomplete stream, or other unknown outcome refuses even byte-perfect
stdout; do not reconstruct or reuse a partial batch. An abort remains
an abort even if chronyc catches a signal and returns zero.
Chronyc 4.9 `process_args` joins command arguments; its top-level
`getopt` uses a leading `+`, so the command options above follow the
command name. `parse_sources_options`, `process_cmd_sources` and
`process_cmd_authdata` include unresolved IDs only with `-a`.
The fixed `-n -c -h <absolute-path>` avoids reverse DNS and the local
UDP fallback. Each invocation may involve multiple non-atomic requests;
the existing exact row-set and before/after checks still apply. It uses
connected Unix datagrams, per-attempt random sequence, and minimum
rather than exact response length. The kernel peer must be
independently bound to the pathname before/after, not inferred from
the printed path. The default 1+2+4 second retry timers use REALTIME;
the trusted supervisor must enforce its own BOOTTIME deadline and
reject all failed reads or residual state. Do not rely on the client's
timeout or return code as a stop proof.

The normal daemon exit path removes its socket; chronyc normal exit
removes its temporary directories. SIGKILL or other abnormal exit may
leave residue. After independently proving the **entire** scope stopped,
require the same command directory to be empty. Empty metadata is not a
stop proof; any residue is unresolved and requires a separately reviewed
scope-specific cleanup, never a blind recursive deletion, rerun or
result adoption. No runtime launcher, actual socket traffic, namespace
or clock operation is implemented here. The sole output is a bounded
configuration/observation contract.

Source: official [chrony 4.9 release](https://chrony-project.org/releases/chrony-4.9.tar.gz)
(SHA256 4924c6f530105bcd5b9e9e33c48a2ae1bfd889222c8480bc41601110efc864d0).
`main.c` 505–600, 650–730, 99–195; `conf.c` 1693–1701,
1985–1999; `cmdmon.c` 98–130, 189–219, 1632–1635; `client.c`
247–330, 365–377, 2095–2112, 2135–2185, 2366–2433,
3525–3572, 3656; `socket.c` 611–640, 1300–1328;
`util.c` 1287–1317; `nts_ke_server.c` 757–775. Fixed
[bubblewrap 0.13.1 options](https://github.com/containers/bubblewrap/blob/v0.13.1/bwrap.xml)
explicitly leave PWD under --clearenv; verify it rather than assuming an
empty environment. Source review is not a live qualification.


### Held guest command directory observer (no execution authority)

The first concrete observer profile requires the command child to be the
root of an independently qualified, separate writable tmpfs mount. The
original root and cmd directory handles and their independent metadata
pins must be supplied by the trusted launcher in the intended guest
mount/user namespace. Capture verifies the original metadata and freshly
resolves the exact absolute planned root without symlinks or magic links.
The read-only root and writable cmd mount are different held unique mount IDs;
statx requires STATX_MNT_ID_UNIQUE (0x4000 in returned mask), MOUNT_ROOT
and exactly two links on cmd. Opening the fixed cmd child deliberately
allows this single expected mount crossing. The actual socket pathname
open uses O_PATH, NO_SYMLINKS, NO_MAGICLINKS and NO_XDEV without
O_NOFOLLOW (so final symlinks are rejected), and checks socket mode/identity. Holding the pathname object is not a socket communication
FD and does not connect or duplicate the daemon's socket.

The observer independently compares fstat and statx dev/ino/type/mode,
uid/gid/nlink and required unique mount ID, checks the mount read-only
flags and cmd tmpfs type, and retains original handles. Tmpfs inode
numbers can wrap in the 32-bit configuration and are not generation
identifiers; the retained object, fresh path, nlink, exact mount and
independent exclusive scope are all required. The future launcher must
qualify an explicit inode64 tmpfs from the actual mount record and bound
its lifetime/allocations; the VFS inode in UNIX_DIAG still must fit u32.
This observer does not independently inspect the inode64 super option
and cannot issue a runtime scope. Each idle observation checks two fresh complete
directory scans with exact ordered dot entries (both inode numbers must
match the actual tmpfs filesystem root) and one expected socket name, type
and inode, against the held and freshly opened pathname nodes.
A narrow read-only Linux getdents64 adapter on x86_64/aarch64 reads one
bounded 4096-byte data-bearing batch, parses every complete native record (exact aligned record size, expected
next-offset class and name/type), and requires the final d_off to be tmpfs DIR_OFFSET_EOD (S32_MAX). A
second call must return real zero-byte EOF. No second data-bearing batch,
retries or masked ENOENT are allowed. One data-bearing call reaches end
under its iteration lock; this is not a continuing idle guarantee. Empty
observations require two such complete scans and no extra entries.
Unexpected entries, invalid names, duplicates, subordinate mounts and
any metadata or iterator error reject; no cleanup or unlink is issued.

Directory enumeration and surrounding metadata checks are not atomic.
The launcher must separately prove exclusive process/FD ownership,
private mount/user namespace, absence or stop of every other client,
unchanged kernel/host authority and stable scope. An idle pathname
observation is not socket ownership; it still needs the held daemon
proc/FD/UNIX_DIAG cookie chain. Empty after stop is supporting metadata
only, never a stop proof or permission to remove residual files.
The observer does not issue runtime authority, and its pure tests use
synthetic listing/layout inputs without touching a real filesystem.
