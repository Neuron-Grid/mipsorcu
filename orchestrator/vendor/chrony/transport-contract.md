# Native NTS transport contract (configuration-only)

The fixed chrony build is not a sandbox by itself. This document describes
what must be qualified separately before running it. No live network or
namespace launcher is provided by `native_nts_transport`.

## Scope and fixed inputs

- RootlessKit 3.1.0 with slirp4netns 1.3.5; explicit sandbox, seccomp, no
  host loopback, no port forwarding, no detached network namespace, and
  no IPv6 option. Fix the base CIDR, tap name and child IPv4 address.
  RootlessKit sets up the tap and route before invoking the first child
  command. That command must be the trusted gate, not chronyd or a shell
  that reads user startup files. The parent and child paths, identities,
  environment, file descriptors and execution deadline must be qualified.
- The first transport profile accepts only three independently selected
  IPv4 KE peers (TCP 4460) and their three exact IPv4 NTP peers (UDP 123 or
  4123). Conservative special-address exclusions follow the IANA list
  as checked 2026-12-28, including special globally reachable anycast
  exceptions. IPv6, mapped addresses, private-use and CGNAT are refused.
  The observed local address inventory must also be checked independently:
  a non-special IPv4 is not proof of external routing. Verify the host's
  actual routes and address ownership; do not permit a service coinciding
  with the host's addresses or local redirects.
- The slirp internal DNS address 10.0.2.3 may still resolve through a host
  loopback DNS service even with `--disable-host-loopback`. Explicitly
  deny 10.0.2.2/3 and fd00::2/3. Allow only the enumerated peers and ports
  on tap0, with fixed local address and conntrack direction/state.
  Reverse traffic must be established and from the exact same peer and
  port. Do not accept arbitrary established/related traffic, IP loopback,
  DHCP, DNS or forwarding. The command socket is AF_UNIX, not IP.

## Gate and ruleset

1. Create only a new, isolated scope, with the independently verified
   network and user namespace distinct from every existing namespace.
   RootlessKit may configure the tap before the gate starts. No untrusted
   collector process or inherited network FD may exist at this point.
2. Trusted gate immediately holds tap down and verifies the complete
   empty nftables ruleset, no legacy rules or other packet hooks, the
   expected route/interface address identities, and no untrusted process
   or connection state. If unavailable, refuse. These checks are live
   qualifications, not implemented by a pure JSON comparator.
3. The generated transaction creates one table and its three filter base
   chains, all priority 0/policy drop, and explicitly enumerated peer
   rules. It has no flush, delete, replace, broad state accept, NAT or
   flowtable. Use the entire transaction only inside the verified new
   namespace; no fallback to a different firewall or existing scope.
4. Independently observe the **entire** resulting ruleset using the pinned
   nftables 1.1.3 JSON schema, reject any unknown object/field, duplicate
   key, additional or reordered rule, changed chain priority/policy,
   or other table. Only numeric object handles are variable, and are
   preserved in the observation digest for rechecking. Reading or
   comparing supplied JSON alone does not prove namespace provenance,
   effective kernel enforcement, no legacy hooks, or packet transit.
   A mismatching canonical representation on a real host is refusal,
   not permission to weaken the check from that observation.
5. Maintain a separate closed start gate while verifying the sandbox.
   Use a fresh read-only isolated rootfs with only fixed binaries, libs,
   configuration, pinned CA bundles and the private command socket path.
   Override RootlessKit's generated hosts and resolv.conf and expose
   only fixed `passwd: files`, `group: files`, and `hosts: files` NSS
   sources with the generated account files. Bubblewrap must reuse the
   qualified network namespace, unshare user/PID/IPC/UTS, disable nested
   userns, select guest UID/GID 10001 and drop all capabilities with
   NoNewPrivs. Verify the actual mapping and effective IDs independently;
   these option strings do not prove the mapping. Clear inherited
   environment, including NOTIFY_SOCKET and LISTEN_FDS; only fixed C
   locale and the expected PWD may remain. See [command scope](command-scope.md). Close unexpected FDs, isolate /proc,
   never expose host/RootlessKit/slirp/containerd/D-Bus sockets, and use
   an independently validated seccomp policy (deny namespace switching,
   raw/packet/netlink sockets and other escape paths). No elevated
   helper other than the trusted supervisor outside the collector.
   If checks succeed, enable only the verified tap and release the
   collector under an independently enforced bounded deadline. Stop
   and prove the entire scope, then compare the same ruleset identities.
   If any capability, namespace, route, rule, file or peer differs,
   do not trust the reports or adopt a result.

## Offline checks and limitations

The Rust policy constructor only accepts endpoints from a pinned collector
plan; the rule renderer and full JSON comparer are pure. Tests use synthetic
numeric address fixtures (never contacted), manually check the expected
rule shapes, and reject rule insertion, deletion, reorder, wrong peer,
ports, protocols, interface, state/direction, priorities, duplicates,
nonzero table flags and oversized or malformed inputs. A host-address
inventory collision is checked as a separate negative condition. The
nftables JSON object form and canonical value conventions are derived from
1.1.3 `src/json.c` and upstream `tests/py/{any,inet}` fixtures; no actual
kernel rules are installed or checked by these tests.

Fixed-version source corroboration: nftables 1.1.3 `src/rule.c`
`stmt_reduce`/`payload_do_merge` sorts candidate payload fields by
header offset before merging; `src/payload.c` `payload_can_merge`
does not merge two 32-bit network-header matches into an 8-byte match
(the fast-path restriction), and `payload_expr_expand` reconstructs
fields in ascending offsets if a merge occurs. Emit and expect IPv4
source then destination in both directions, without changing their
values or the reply-only state constraint. The upstream
`tests/py/ip/ip.t.json` two-address fixture and
`tests/py/inet/ip_tcp.t.json.output` protocol-plus-address-plus-port
fixture corroborate these forms; `tests/py/any/ct.t.json{,.output}`
corroborate direction equality and single-state `in`.
`src/json.c` `table_print_json_full` emits table, all chains, then
rules grouped by chain; `src/cache.c` appends chain and rule dumps
in their returned order. This does not establish kernel dump order on
the actual host or the full combined rule's live representation.
Qualification still requires an actual independent closed-gate readback;
a different representation is rejected, never accepted by normalization.

Sources: [RootlessKit 3.1.0 slirp driver](https://github.com/rootless-containers/rootlesskit/blob/v3.1.0/pkg/network/slirp4netns/slirp4netns.go),
[child setup](https://github.com/rootless-containers/rootlesskit/blob/v3.1.0/pkg/child/child.go),
[slirp4netns 1.3.5](https://github.com/rootless-containers/slirp4netns/tree/v1.3.5),
[bubblewrap 0.13.1](https://github.com/containers/bubblewrap/blob/v0.13.1/bwrap.xml),
[nftables JSON schema](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html),
[nftables 1.1.3 release](https://www.netfilter.org/projects/nftables/files/nftables-1.1.3.tar.xz),
[IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/).
