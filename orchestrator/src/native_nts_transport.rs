//! Pure IPv4-only, fixed-destination NTS transport contract. No process,
//! namespace, network, packet-filter, file or clock operation occurs here.
//! A matching JSON observation is configuration evidence, not runtime
//! authorization. A future independently qualified launcher must create a
//! fresh exclusive namespace, keep the collector absent and tap down, check
//! empty ruleset, apply the single create-only transaction, compare the
//! full ruleset, and verify isolation before any collector traffic.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
};

use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

use crate::{native_nts_collector::NtsCollectorPlan, strict_json::parse_strict_json};

const TABLE: &str = "mipsorcu_nts";
const IFACE: &str = "tap0";
const CHILD_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 100);
const GATEWAY_DNS_V4: [&str; 2] = ["10.0.2.2", "10.0.2.3"];
const GATEWAY_DNS_V6: [&str; 2] = ["fd00::2", "fd00::3"];
const VERSION: &str = "1.1.3";
const RELEASE: &str = "Commodore Bullmoose #4";
const MAX_RULESET_BYTES: usize = 64 * 1024;
const MAX_HOST_ADDRESSES: usize = 256;

/// Fixed options only, missing paths and command by design. Never execute
/// these on a production or existing runtime scope. A launcher must supply
/// a freshly pinned private state directory, fixed binary and gate first,
/// sanitize inherited environment/FDs, and verify identities independently.
pub const ROOTLESSKIT_OPTIONS: [&str; 8] = [
    "--net=slirp4netns",
    "--port-driver=none",
    "--disable-host-loopback",
    "--slirp4netns-sandbox=true",
    "--slirp4netns-seccomp=true",
    "--ifname=tap0",
    "--cidr=10.0.2.0/24",
    "--copy-up=/etc",
];
/// These are necessary but not sufficient: full rootfs, mount, process, fd,
/// capabilities and seccomp qualification remains mandatory. In particular
/// use the already qualified network namespace, never an empty replacement.
pub const BWRAP_ISOLATION_OPTIONS: [&str; 17] = [
    "--unshare-user",
    "--disable-userns",
    "--uid",
    "10001",
    "--gid",
    "10001",
    "--clearenv",
    "--setenv",
    "LC_ALL",
    "C",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--cap-drop",
    "ALL",
    "--new-session",
    "--die-with-parent",
];
pub const FILES_ONLY_NSSWITCH: &str = "passwd: files\ngroup: files\nhosts: files\n";
pub const EMPTY_RESOLV_CONF: &str = "# DNS disabled in fixed NTS collector\n";
pub const NFT_OBSERVE_ARGS: [&str; 5] = [
    "--json",
    "--handle",
    "--numeric-protocol",
    "list",
    "ruleset",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtsTransportError {
    UnsupportedPeer,
    HostAddressConflict,
    InvalidObservation,
    RulesetMismatch,
}

impl std::fmt::Display for NtsTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedPeer => "NTS transport peer is outside the fixed IPv4 profile",
            Self::HostAddressConflict => {
                "NTS transport peer conflicts with the host address inventory"
            }
            Self::InvalidObservation => "NTS nftables observation has an invalid shape",
            Self::RulesetMismatch => {
                "NTS nftables observation is not the expected complete ruleset"
            }
        })
    }
}
impl std::error::Error for NtsTransportError {}

/// Conservative non-special IPv4 profile. Reject every listed IANA
/// special-purpose allocation, including entire enclosing prefixes instead
/// of admitting globally reachable exceptions. This is not a routing or
/// provenance check; a public-looking address could be local on this host.
fn supported_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192
            && (b == 168
                || (b == 0 && (c == 0 || c == 2))
                || matches!((b, c), (31, 196) | (52, 193) | (88, 99) | (175, 48))))
        || (a == 198 && ((18..=19).contains(&b) || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}

fn fixed_peer(addr: SocketAddr, tcp: bool) -> Result<SocketAddrV4, NtsTransportError> {
    let SocketAddr::V4(v4) = addr else {
        return Err(NtsTransportError::UnsupportedPeer);
    };
    if !supported_v4(*v4.ip())
        || if tcp {
            v4.port() != 4460
        } else {
            !matches!(v4.port(), 123 | 4123)
        }
    {
        return Err(NtsTransportError::UnsupportedPeer);
    }
    Ok(v4)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Protocol {
    Tcp,
    Udp,
}
impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
    fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Direction {
    Input,
    Output,
}
impl Direction {
    fn chain(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Output => "output",
        }
    }
    fn interface(self) -> &'static str {
        match self {
            Self::Input => "iifname",
            Self::Output => "oifname",
        }
    }
    fn remote_addr(self) -> &'static str {
        match self {
            Self::Input => "saddr",
            Self::Output => "daddr",
        }
    }
    // Keep source then destination in wire-header order in both directions.
    // nftables 1.1.3 payload reduction/expansion operates by header offset.
    fn addresses(self, peer: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr) {
        match self {
            Self::Input => (peer, CHILD_V4),
            Self::Output => (CHILD_V4, peer),
        }
    }
    fn remote_port(self) -> &'static str {
        match self {
            Self::Input => "sport",
            Self::Output => "dport",
        }
    }
    fn ct_direction(self) -> &'static str {
        match self {
            Self::Input => "reply",
            Self::Output => "original",
        }
    }
}

/// Immutable policy derived only from the current collector plan's pinned
/// endpoints. There is no constructor from a task, observed nft JSON, or
/// chosen DNS reply. The first runtime profile permits no IPv6 or DNS.
pub struct NtsTransportPolicy {
    authority: [u8; 32],
    tcp: [SocketAddrV4; 3],
    udp: [SocketAddrV4; 3],
}

/// Untrusted observation equality result, deliberately not an authorization.
/// Includes the exact normalized JSON (handles retained) digest so that a
/// later independent observation can detect replacement of a rule/chain.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NtsRulesetSnapshot {
    digest: [u8; 32],
}
impl NtsRulesetSnapshot {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

impl NtsTransportPolicy {
    pub fn from_plan(plan: &NtsCollectorPlan) -> Result<Self, NtsTransportError> {
        Self::from_peers(
            *plan.authority_digest(),
            *plan.tcp_peers(),
            *plan.udp_peers(),
        )
    }
    fn from_peers(
        authority: [u8; 32],
        tcp: [SocketAddr; 3],
        udp: [SocketAddr; 3],
    ) -> Result<Self, NtsTransportError> {
        if authority == [0; 32] {
            return Err(NtsTransportError::UnsupportedPeer);
        }
        let tcp = [
            fixed_peer(tcp[0], true)?,
            fixed_peer(tcp[1], true)?,
            fixed_peer(tcp[2], true)?,
        ];
        let udp = [
            fixed_peer(udp[0], false)?,
            fixed_peer(udp[1], false)?,
            fixed_peer(udp[2], false)?,
        ];
        // No two independent operators may use the same IPv4 address;
        // a single operator may legitimately share its own KE/NTP address.
        let mut seen = BTreeSet::new();
        for i in 0..3 {
            if !seen.insert(*tcp[i].ip())
                || (udp[i].ip() != tcp[i].ip() && !seen.insert(*udp[i].ip()))
            {
                return Err(NtsTransportError::UnsupportedPeer);
            }
        }
        Ok(Self {
            authority,
            tcp,
            udp,
        })
    }
    pub fn authority_digest(&self) -> &[u8; 32] {
        &self.authority
    }

    /// Check presented inventory only, not its completeness or freshness.
    /// Future live qualification must sample the actual host interfaces,
    /// routes and address identity independently before opening the gate.
    pub fn check_host_addresses(&self, addresses: &[IpAddr]) -> Result<(), NtsTransportError> {
        if addresses.is_empty() || addresses.len()>MAX_HOST_ADDRESSES || addresses.iter().any(|a| {
            self.tcp.iter().chain(self.udp.iter()).any(|p| *a==IpAddr::V4(*p.ip()))
            || matches!(a, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| self.tcp.iter().chain(self.udp.iter()).any(|p|*p.ip()==v4)))
        }) { return Err(NtsTransportError::HostAddressConflict); }
        Ok(())
    }
    fn peers(&self) -> impl Iterator<Item = (Protocol, SocketAddrV4)> + '_ {
        self.tcp
            .iter()
            .copied()
            .map(|a| (Protocol::Tcp, a))
            .chain(self.udp.iter().copied().map(|a| (Protocol::Udp, a)))
    }

    /// Text for a create-only batch in a *fresh, verified empty* netns
    /// with tap down and no collector. No flush/delete/replace or host
    /// policy change, no loopback IP exception, no ALLOW for generic
    /// established/related traffic. Installation itself is not implemented.
    pub fn nft_batch(&self) -> String {
        let mut out = format!("create table inet {TABLE}\n");
        for chain in ["input", "forward", "output"] {
            writeln!(out,"create chain inet {TABLE} {chain} {{ type filter hook {chain} priority 0; policy drop; }}").expect("String write");
        }
        for d in [Direction::Input, Direction::Output] {
            for (proto, ips) in [("ip", GATEWAY_DNS_V4), ("ip6", GATEWAY_DNS_V6)] {
                for ip in ips {
                    writeln!(
                        out,
                        "add rule inet {TABLE} {} {proto} {} {ip} drop",
                        d.chain(),
                        d.remote_addr()
                    )
                    .expect("String write");
                }
            }
            for (proto, addr) in self.peers() {
                let (src, dst) = d.addresses(*addr.ip());
                for state in states(d) {
                    writeln!(out,"add rule inet {TABLE} {} {} \"{IFACE}\" ip protocol {} ip saddr {src} ip daddr {dst} {} {} {} ct direction {} ct state {} accept", d.chain(),d.interface(),proto.number(),proto.name(),d.remote_port(),addr.port(),d.ct_direction(),state).expect("String write");
                }
            }
        }
        out
    }

    /// Full schema-v1 observation serialized by pinned nftables 1.1.3.
    /// Only a single metainfo object is permitted before installation.
    pub fn check_empty_ruleset(&self, bytes: &[u8]) -> Result<(), NtsTransportError> {
        let observed = observations(bytes)?;
        if !observed.is_empty() {
            return Err(NtsTransportError::RulesetMismatch);
        }
        Ok(())
    }

    /// Compare every table, chain, handle shape, and rule expression in
    /// exact order; no extra tables/chains/rules, counters/maps/NAT/flowtables,
    /// or unknown keys. The source of this JSON must be qualified separately.
    /// There is no fallback for format/version mismatch.
    pub fn check_ruleset(&self, bytes: &[u8]) -> Result<NtsRulesetSnapshot, NtsTransportError> {
        let mut observed = observations(bytes)?;
        let snapshot_digest = Sha3_256::digest(
            serde_json::to_vec(&observed).map_err(|_| NtsTransportError::InvalidObservation)?,
        )
        .into();
        let mut table_handles = BTreeSet::new();
        for item in &mut observed {
            let object = item
                .as_object_mut()
                .filter(|o| o.len() == 1)
                .ok_or(NtsTransportError::InvalidObservation)?;
            let (kind, body) = object
                .iter_mut()
                .next()
                .ok_or(NtsTransportError::InvalidObservation)?;
            if !matches!(kind.as_str(), "table" | "rule" | "chain") {
                return Err(NtsTransportError::RulesetMismatch);
            }
            let body = body
                .as_object_mut()
                .ok_or(NtsTransportError::InvalidObservation)?;
            let handle = body
                .remove("handle")
                .and_then(|v| v.as_u64())
                .filter(|h| *h > 0)
                .ok_or(NtsTransportError::InvalidObservation)?;
            // Object handles are allocated within the table; the table's
            // own handle belongs to the enclosing ruleset, not this set.
            if kind != "table" && !table_handles.insert(handle) {
                return Err(NtsTransportError::InvalidObservation);
            }
        }
        if observed != self.expected_objects() {
            return Err(NtsTransportError::RulesetMismatch);
        }
        Ok(NtsRulesetSnapshot {
            digest: snapshot_digest,
        })
    }

    fn expected_objects(&self) -> Vec<Value> {
        let mut expected = vec![json!({"table":{"family":"inet","name":TABLE}})];
        for name in ["input", "forward", "output"] {
            expected.push(json!({"chain":{"family":"inet","table":TABLE,"name":name,"type":"filter","hook":name,"prio":0,"policy":"drop"}}));
        }
        for d in [Direction::Input, Direction::Output] {
            for (proto, ips) in [("ip", GATEWAY_DNS_V4), ("ip6", GATEWAY_DNS_V6)] {
                for ip in ips {
                    expected.push(rule(
                        d,
                        vec![
                            eq(payload(proto, d.remote_addr()), json!(ip)),
                            json!({"drop":null}),
                        ],
                    ));
                }
            }
            for (proto, addr) in self.peers() {
                let (src, dst) = d.addresses(*addr.ip());
                for state in states(d) {
                    expected.push(rule(d,vec![
                        eq(json!({"meta":{"key":d.interface()}}),json!(IFACE)),
                        eq(payload("ip","protocol"),json!(proto.number())),
                        eq(payload("ip","saddr"),json!(src.to_string())),
                        eq(payload("ip","daddr"),json!(dst.to_string())),
                        eq(payload(proto.name(),d.remote_port()),json!(addr.port())),
                        eq(json!({"ct":{"key":"direction"}}),json!(d.ct_direction())),
                        json!({"match":{"left":{"ct":{"key":"state"}},"op":"in","right":state}}),
                        json!({"accept":null}),
                    ]));
                }
            }
        }
        expected
    }
}

fn states(d: Direction) -> &'static [&'static str] {
    match d {
        Direction::Input => &["established"],
        Direction::Output => &["new", "established"],
    }
}
fn eq(left: Value, right: Value) -> Value {
    json!({"match":{"left":left,"op":"==","right":right}})
}
fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}
fn rule(d: Direction, expr: Vec<Value>) -> Value {
    json!({"rule":{"family":"inet","table":TABLE,"chain":d.chain(),"expr":expr}})
}
fn observations(bytes: &[u8]) -> Result<Vec<Value>, NtsTransportError> {
    if bytes.is_empty() || bytes.len() > MAX_RULESET_BYTES {
        return Err(NtsTransportError::InvalidObservation);
    }
    let value = parse_strict_json(bytes).map_err(|_| NtsTransportError::InvalidObservation)?;
    let map = value
        .as_object()
        .filter(|v| v.len() == 1)
        .ok_or(NtsTransportError::InvalidObservation)?;
    let list = map
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or(NtsTransportError::InvalidObservation)?;
    let (meta, body) = list
        .split_first()
        .ok_or(NtsTransportError::InvalidObservation)?;
    if *meta
        != json!({"metainfo":{"version":VERSION,"release_name":RELEASE,"json_schema_version":1}})
    {
        return Err(NtsTransportError::InvalidObservation);
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_nts_collector::{
        CHRONY_RELEASE_SHA256, PinnedNtsCollector, PinnedNtsPeerEnrollment,
        chrony_vendor_patch_digest,
    };
    use std::path::Path;

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn digest(b: &[u8]) -> [u8; 32] {
        Sha3_256::digest(b).into()
    }
    fn plan() -> NtsCollectorPlan {
        // Numeric address fixtures are never contacted. Non-special IPv4
        // is required by the transport profile, not proof of public routing.
        let enrollment = json!({"version":1,"purpose":"native_nts_peer_enrollment","operators":[
          {"operator_id":"a","ke_hostname":"a.example","ke_endpoint":"1.2.3.4:4460","ntp_hostname":"ntp.a.example","ntp_endpoint":"1.2.3.5:4123","certificate_set_sha3":hex(digest(b"cert-a")),"leaf_spki_sha3":hex(digest(b"key-a"))},
          {"operator_id":"b","ke_hostname":"b.example","ke_endpoint":"2.3.4.5:4460","ntp_hostname":"b.example","ntp_endpoint":"2.3.4.5:123","certificate_set_sha3":hex(digest(b"cert-b")),"leaf_spki_sha3":hex(digest(b"key-b"))},
          {"operator_id":"c","ke_hostname":"c.example","ke_endpoint":"3.4.5.6:4460","ntp_hostname":"c.example","ntp_endpoint":"3.4.5.6:123","certificate_set_sha3":hex(digest(b"cert-c")),"leaf_spki_sha3":hex(digest(b"key-c"))}
        ]});
        let raw = serde_json::to_vec(&enrollment).unwrap();
        let e = PinnedNtsPeerEnrollment::parse(&raw, digest(&raw)).unwrap();
        let descriptor = json!({"version":2,"purpose":"native_nts_collector","chrony_version":"4.9","chrony_release_sha256":CHRONY_RELEASE_SHA256,"chrony_patch_sha3":hex(chrony_vendor_patch_digest()),"enrollment_sha3":hex(*e.digest()),"spki_table_sha3":hex(e.spki_table_digest()),"chronyd_sha3":hex(digest(b"daemon")),"chronyc_sha3":hex(digest(b"client"))});
        let raw = serde_json::to_vec(&descriptor).unwrap();
        PinnedNtsCollector::parse(&raw, digest(&raw), e)
            .unwrap()
            .plan(Path::new("/private/nts"))
            .unwrap()
    }
    fn policy() -> NtsTransportPolicy {
        NtsTransportPolicy::from_plan(&plan()).unwrap()
    }
    fn metainfo() -> Value {
        json!({"metainfo":{"version":"1.1.3","release_name":"Commodore Bullmoose #4","json_schema_version":1}})
    }
    fn observed(p: &NtsTransportPolicy) -> Value {
        let mut items = vec![metainfo()];
        for (i, mut v) in p.expected_objects().into_iter().enumerate() {
            let body = v.as_object_mut().unwrap().values_mut().next().unwrap();
            body["handle"] = json!(i + 1);
            items.push(v);
        }
        json!({"nftables":items})
    }
    fn bytes(v: &Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    #[test]
    fn exact_pinned_transport_profile_no_flush_dns_loopback_or_generic_accept() {
        let p = policy();
        assert_eq!(p.authority_digest(), plan().authority_digest());
        let batch = p.nft_batch();
        assert!(batch.starts_with(concat!("create table inet mipsorcu_nts\n","create chain inet mipsorcu_nts input { type filter hook input priority 0; policy drop; }\n","create chain inet mipsorcu_nts forward { type filter hook forward priority 0; policy drop; }\n","create chain inet mipsorcu_nts output { type filter hook output priority 0; policy drop; }\n")));
        assert_eq!(batch.lines().count(), 30);
        assert_eq!(batch.lines().filter(|l| l.ends_with(" accept")).count(), 18);
        assert_eq!(batch.lines().filter(|l| l.ends_with(" drop")).count(), 8);
        assert!(batch.contains("add rule inet mipsorcu_nts output oifname \"tap0\" ip protocol 6 ip saddr 10.0.2.100 ip daddr 1.2.3.4 tcp dport 4460 ct direction original ct state new accept\n"));
        assert!(batch.contains("add rule inet mipsorcu_nts input iifname \"tap0\" ip protocol 17 ip saddr 1.2.3.5 ip daddr 10.0.2.100 udp sport 4123 ct direction reply ct state established accept\n"));
        for addr in ["10.0.2.2", "10.0.2.3", "fd00::2", "fd00::3"] {
            assert_eq!(
                batch
                    .lines()
                    .filter(|l| l.contains(addr) && l.ends_with(" drop"))
                    .count(),
                2
            );
        }
        for forbidden in [
            "flush",
            "delete",
            "redirect",
            "dnat",
            "masquerade",
            "related",
            "\"lo\"",
            "dport 53",
            "sport 53",
        ] {
            assert!(!batch.contains(forbidden), "{forbidden}");
        }
        assert!(ROOTLESSKIT_OPTIONS.contains(&"--disable-host-loopback"));
        assert!(ROOTLESSKIT_OPTIONS.contains(&"--port-driver=none"));
        assert!(ROOTLESSKIT_OPTIONS.contains(&"--slirp4netns-sandbox=true"));
        assert!(ROOTLESSKIT_OPTIONS.contains(&"--slirp4netns-seccomp=true"));
        for forbidden in ["ipv6", "detach-netns", "publish"] {
            assert!(!ROOTLESSKIT_OPTIONS.iter().any(|a| a.contains(forbidden)));
        }
        assert!(!BWRAP_ISOLATION_OPTIONS.contains(&"--unshare-net"));
        assert!(BWRAP_ISOLATION_OPTIONS.contains(&"--disable-userns"));
        assert!(BWRAP_ISOLATION_OPTIONS.contains(&"ALL"));
        assert_eq!(
            FILES_ONLY_NSSWITCH,
            "passwd: files\ngroup: files\nhosts: files\n"
        );
        assert!(BWRAP_ISOLATION_OPTIONS.contains(&"--clearenv"));
        assert!(
            BWRAP_ISOLATION_OPTIONS
                .windows(2)
                .any(|p| p == ["--uid", "10001"])
        );
        assert!(
            BWRAP_ISOLATION_OPTIONS
                .windows(2)
                .any(|p| p == ["--gid", "10001"])
        );
    }
    #[test]
    fn special_purpose_and_ipv6_peers_and_unexpected_ports_refused() {
        for a in [
            "0.1.2.3",
            "10.0.2.2",
            "10.0.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.9",
            "192.0.2.1",
            "192.31.196.5",
            "192.52.193.9",
            "192.88.99.2",
            "192.168.50.1",
            "192.175.48.1",
            "198.18.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert_eq!(
                fixed_peer(format!("{a}:4460").parse().unwrap(), true),
                Err(NtsTransportError::UnsupportedPeer),
                "{a}"
            );
        }
        for a in [
            "[fd00::3]:4460",
            "[2001:db8::1]:4460",
            "[::ffff:1.2.3.4]:4460",
            "1.2.3.4:53",
            "1.2.3.4:123",
        ] {
            assert!(fixed_peer(a.parse().unwrap(), true).is_err(), "{a}");
        }
        assert!(fixed_peer("1.2.3.4:4460".parse().unwrap(), false).is_err());
        assert!(fixed_peer("1.2.3.4:53".parse().unwrap(), false).is_err());
        let source = plan();
        let mut tcp = *source.tcp_peers();
        let mut udp = *source.udp_peers();
        tcp[1] = tcp[0];
        assert!(NtsTransportPolicy::from_peers(*source.authority_digest(), tcp, udp).is_err());
        tcp = *source.tcp_peers();
        udp[2] = SocketAddr::new(tcp[0].ip(), 123);
        assert!(NtsTransportPolicy::from_peers(*source.authority_digest(), tcp, udp).is_err());
        assert!(
            NtsTransportPolicy::from_peers([0; 32], *source.tcp_peers(), *source.udp_peers())
                .is_err()
        );
    }
    #[test]
    fn host_inventory_requires_nonempty_and_refuses_public_or_mapped_overlap() {
        let p = policy();
        assert!(p.check_host_addresses(&[]).is_err());
        assert!(
            p.check_host_addresses(&[
                "192.168.50.1".parse().unwrap(),
                "100.64.1.1".parse().unwrap()
            ])
            .is_ok()
        );
        for a in ["1.2.3.4", "1.2.3.5", "::ffff:2.3.4.5"] {
            assert!(p.check_host_addresses(&[a.parse().unwrap()]).is_err());
        }
    }
    #[test]
    fn nft_complete_observation_and_handles_only_not_runtime_authority() {
        let p = policy();
        let empty = json!({"nftables":[metainfo()]});
        assert!(p.check_empty_ruleset(&bytes(&empty)).is_ok());
        let v = observed(&p);
        assert!(p.check_empty_ruleset(&bytes(&v)).is_err());
        let s = p.check_ruleset(&bytes(&v)).unwrap();
        assert_eq!(
            p.check_ruleset(&serde_json::to_vec_pretty(&v).unwrap()),
            Ok(s.clone())
        );
        let mut changed = v.clone();
        changed["nftables"][5]["rule"]["handle"] = json!(900);
        assert_ne!(p.check_ruleset(&bytes(&changed)).unwrap(), s);
        let first_rule = &v["nftables"][5]["rule"]["expr"];
        assert_eq!(
            *first_rule,
            json!([{"match":{"left":{"payload":{"protocol":"ip","field":"saddr"}},"op":"==","right":"10.0.2.2"}},{"drop":null}])
        );
        let first_accept = &v["nftables"][9]["rule"]["expr"];
        assert_eq!(
            *first_accept,
            json!([
               {"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"tap0"}},
               {"match":{"left":{"payload":{"protocol":"ip","field":"protocol"}},"op":"==","right":6}},
               {"match":{"left":{"payload":{"protocol":"ip","field":"saddr"}},"op":"==","right":"1.2.3.4"}},
               {"match":{"left":{"payload":{"protocol":"ip","field":"daddr"}},"op":"==","right":"10.0.2.100"}},
               {"match":{"left":{"payload":{"protocol":"tcp","field":"sport"}},"op":"==","right":4460}},
               {"match":{"left":{"ct":{"key":"direction"}},"op":"==","right":"reply"}},
               {"match":{"left":{"ct":{"key":"state"}},"op":"in","right":"established"}},
               {"accept":null}
            ])
        );
    }
    #[test]
    fn nft_rejects_policy_order_family_priority_extra_table_nat_and_unscoped_state() {
        let p = policy();
        let v = observed(&p);
        for (path, value) in [
            ("/nftables/0/metainfo/version", json!("1.1.4")),
            ("/nftables/0/metainfo/json_schema_version", json!(2)),
            ("/nftables/1/table/family", json!("ip")),
            ("/nftables/2/chain/policy", json!("accept")),
            ("/nftables/3/chain/hook", json!("output")),
            ("/nftables/4/chain/prio", json!(-100)),
            ("/nftables/5/rule/expr/0/match/right", json!("10.0.2.99")),
            ("/nftables/9/rule/expr/0/match/right", json!("lo")),
            ("/nftables/9/rule/expr/1/match/right", json!(17)),
            ("/nftables/9/rule/expr/3/match/right", json!("10.0.2.3")),
            ("/nftables/9/rule/expr/4/match/right", json!(53)),
            ("/nftables/9/rule/expr/5/match/right", json!("original")),
            ("/nftables/9/rule/expr/6/match/right", json!("related")),
            ("/nftables/9/rule/expr/7", json!({"redirect":{"port":53}})),
            ("/nftables/9/rule/handle", json!(0)),
            ("/nftables/9/rule/handle", json!(3)),
        ] {
            let mut b = v.clone();
            *b.pointer_mut(path).unwrap() = value;
            assert!(p.check_ruleset(&bytes(&b)).is_err(), "{path}");
        }
        let mut b = v.clone();
        b["nftables"][1]["table"]["flags"] = json!("dormant");
        assert!(p.check_ruleset(&bytes(&b)).is_err());
        let mut b = v.clone();
        b["nftables"].as_array_mut().unwrap().swap(5, 6);
        assert!(p.check_ruleset(&bytes(&b)).is_err());
        let mut b = v.clone();
        b["nftables"][9]["rule"]["expr"]
            .as_array_mut()
            .unwrap()
            .swap(2, 3);
        assert!(p.check_ruleset(&bytes(&b)).is_err());
        for object in [
            json!({"table":{"family":"inet","name":"rogue","handle":42}}),
            json!({"set":{"family":"inet","name":"all"}}),
            json!({"flowtable":{"name":"fast"}}),
            json!({"rule":{"family":"inet","table":TABLE,"chain":"output","handle":88,"expr":[{"accept":null}]}}),
        ] {
            let mut b = v.clone();
            b["nftables"].as_array_mut().unwrap().push(object);
            assert!(p.check_ruleset(&bytes(&b)).is_err());
        }
        let mut b = v;
        b["nftables"].as_array_mut().unwrap().pop();
        assert!(p.check_ruleset(&bytes(&b)).is_err());
    }
    #[test]
    fn nft_duplicate_members_trailing_bytes_and_oversize_never_normalize_to_accept() {
        let p = policy();
        let s = String::from_utf8(bytes(&observed(&p))).unwrap();
        for s in [
            s.replacen(
                "\"policy\":\"drop\"",
                "\"policy\":\"accept\",\"policy\":\"drop\"",
                1,
            ),
            s.replacen(
                "\"right\":\"tap0\"",
                "\"right\":\"lo\",\"right\":\"tap0\"",
                1,
            ),
            format!("{s} false"),
        ] {
            assert!(p.check_ruleset(s.as_bytes()).is_err());
        }
        assert!(p.check_ruleset(&vec![b' '; MAX_RULESET_BYTES + 1]).is_err());
        assert!(
            p.check_empty_ruleset(b"{\"nftables\":[],\"nftables\":[]}")
                .is_err()
        );
    }
}
