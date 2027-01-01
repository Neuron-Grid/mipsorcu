//! Exact Linux 6.18 statmount/listmount observation contract.
//! These records are read-only observations, not launch or clock authority.
//! LSMT_ROOT only enumerates mounts reachable from the calling fs root.
//! The trusted launcher must separately establish the private mount
//! namespace, original root identity, no competing mount mutators, and
//! backing immutability. Never infer a normative plan from the readback.

use super::{BAD, Checked};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod live;

const FIXED: usize = 512;
const MAX_RESPONSE: usize = 16 * 1024;
const MASK: u64 = 0x107f; // exact fields plus SUPPORTED_MASK
const SUPPORTED: u64 = 0x7fff;
const UNIQUE_OFFSET: u64 = 1 << 31;
const MAX_MOUNTS: usize = 128;
const PAGE: usize = 32;
const PRIVATE: u64 = 1 << 18;
const SB_FLAGS: u32 = (1 << 0) | (1 << 4) | (1 << 7) | (1 << 25);
const ATTR_FLAGS: u64 = 0x0f | 0x10 | 0x20 | 0x80 | 0x20_0000;
const ATIME: u64 = 0x70;
const MAX_PATH: usize = 4096;

pub(super) fn valid_mount_flags(superblock_flags: u32, attributes: u64) -> bool {
    superblock_flags & !SB_FLAGS == 0
        && attributes & !ATTR_FLAGS == 0
        && matches!(attributes & ATIME, 0 | 0x10 | 0x20)
}

pub(super) fn unique(id: u64) -> bool {
    id > UNIQUE_OFFSET && id != u64::MAX
}
fn u32_at(raw: &[u8], i: usize) -> Checked<u32> {
    Ok(u32::from_le_bytes(
        raw.get(i..i + 4).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
    ))
}
fn u64_at(raw: &[u8], i: usize) -> Checked<u64> {
    Ok(u64::from_le_bytes(
        raw.get(i..i + 8).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
    ))
}
fn zeros(raw: &[u8]) -> bool {
    raw.iter().all(|b| *b == 0)
}
pub(super) fn valid_path(s: &str) -> bool {
    s == "/"
        || (s.starts_with('/')
            && s.len() < MAX_PATH
            && s[1..].split('/').all(|p| {
                !matches!(p, "" | "." | "..")
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            }))
}
fn string_at<'a>(strings: &'a [u8], offset: u32, cursor: &mut usize) -> Checked<&'a str> {
    let offset = usize::try_from(offset).map_err(|_| BAD)?;
    if offset != *cursor || offset == 0 {
        return Err(BAD);
    }
    let tail = strings.get(offset..).ok_or(BAD)?;
    let n = tail.iter().position(|b| *b == 0).ok_or(BAD)?;
    if n == 0 || n >= MAX_PATH {
        return Err(BAD);
    }
    *cursor = offset.checked_add(n + 1).ok_or(BAD)?;
    std::str::from_utf8(&tail[..n]).map_err(|_| BAD)
}

/// Exact selected fields of a single statmount response, not an identity
/// or permission to mount or execute. Legacy IDs are only consistency
/// indicators; the 64-bit unique IDs are the identity within this bracket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsMountRecord {
    pub id: u64,
    pub parent_id: u64,
    pub legacy_id: u32,
    pub legacy_parent_id: u32,
    pub namespace: u64,
    pub device_major: u32,
    pub device_minor: u32,
    pub filesystem_magic: u64,
    pub superblock_flags: u32,
    pub attributes: u64,
    pub filesystem: String,
    pub root: String,
    pub point: String,
}

/// The pinned little-endian ABI: statmount mask 0x107f, fixed 512-byte
/// struct, then reserved NUL, FS_TYPE, MNT_ROOT and MNT_POINT in that
/// kernel emission order. Unrequested fields must be zero. The narrow
/// initial profile rejects idmapped, shared, slave and unbindable mounts;
/// it also rejects unknown flags, path aliases and incomplete strings.
pub fn decode_statmount(raw: &[u8], expected_id: u64, namespace: u64) -> Checked<NtsMountRecord> {
    if !unique(expected_id)
        || namespace == 0
        || raw.len() <= FIXED
        || raw.len() > MAX_RESPONSE
        || usize::try_from(u32_at(raw, 0)?).ok() != Some(raw.len())
        || u32_at(raw, 4)? != 0
        || u64_at(raw, 8)? != MASK
        || !zeros(&raw[120..144])
        || u64_at(raw, 144)? != SUPPORTED
        || !zeros(&raw[152..FIXED])
    {
        return Err(BAD);
    }
    let id = u64_at(raw, 40)?;
    let parent_id = u64_at(raw, 48)?;
    let legacy_id = u32_at(raw, 56)?;
    let legacy_parent_id = u32_at(raw, 60)?;
    let attributes = u64_at(raw, 64)?;
    let superblock_flags = u32_at(raw, 32)?;
    let device_major = u32_at(raw, 16)?;
    let device_minor = u32_at(raw, 20)?;
    let filesystem_magic = u64_at(raw, 24)?;
    if id != expected_id
        || !unique(parent_id)
        || legacy_id > i32::MAX as u32
        || legacy_parent_id > i32::MAX as u32
        || (id == parent_id && legacy_id != legacy_parent_id)
        || u64_at(raw, 112)? != namespace
        || device_major > 0xfff
        || device_minor > 0xfffff
        || filesystem_magic == 0
        || !valid_mount_flags(superblock_flags, attributes)
        || u64_at(raw, 72)? != PRIVATE
        || u64_at(raw, 80)? != 0
        || u64_at(raw, 88)? != 0
        || u64_at(raw, 96)? != 0
    {
        return Err(BAD);
    }
    let strings = &raw[FIXED..];
    if strings.first() != Some(&0) {
        return Err(BAD);
    }
    let mut cursor = 1;
    let filesystem = string_at(strings, u32_at(raw, 36)?, &mut cursor)?;
    let root = string_at(strings, u32_at(raw, 104)?, &mut cursor)?;
    let point = string_at(strings, u32_at(raw, 108)?, &mut cursor)?;
    if cursor != strings.len()
        || filesystem.len() > 64
        || !filesystem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || !valid_path(root)
        || !valid_path(point)
    {
        return Err(BAD);
    }
    Ok(NtsMountRecord {
        id,
        parent_id,
        legacy_id,
        legacy_parent_id,
        namespace,
        device_major,
        device_minor,
        filesystem_magic,
        superblock_flags,
        attributes,
        filesystem: filesystem.to_owned(),
        root: root.to_owned(),
        point: point.to_owned(),
    })
}

/// Forward-only listmount page accumulator. Only the explicit zero-result
/// page completes a listing, not a short nonempty page. No reuse after EOF.
#[derive(Default)]
pub struct NtsMountPages {
    ids: Vec<u64>,
    complete: bool,
    invalid: bool,
}
impl NtsMountPages {
    pub fn cursor(&self) -> Checked<u64> {
        if self.complete || self.invalid {
            return Err(BAD);
        }
        Ok(self.ids.last().copied().unwrap_or(0))
    }
    pub fn push_page(&mut self, cursor: u64, ids: &[u64]) -> Checked<()> {
        if self.cursor() != Ok(cursor)
            || ids.len() > PAGE
            || self.ids.len() + ids.len() > MAX_MOUNTS
            || ids.iter().any(|id| !unique(*id))
            || ids.first().is_some_and(|id| *id <= cursor)
            || ids.windows(2).any(|w| w[0] >= w[1])
        {
            self.invalid = true;
            return Err(BAD);
        }
        if ids.is_empty() {
            self.complete = true;
        } else {
            self.ids.extend_from_slice(ids);
        }
        Ok(())
    }
    pub fn finish(self) -> Checked<NtsMountList> {
        if !self.complete || self.invalid || self.ids.is_empty() {
            return Err(BAD);
        }
        Ok(NtsMountList(self.ids))
    }
}

/// Completed, bounded reachable-mount enumeration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsMountList(Vec<u64>);
impl NtsMountList {
    pub fn ids(&self) -> &[u64] {
        &self.0
    }
}

/// Fixed NS_MNT_GET_INFO v0 sample (excludes the kernel namespace root
/// mount). Separately held nsfs FD provenance is required before use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsMountNamespaceInfo {
    id: u64,
    mounts: u32,
}
pub fn decode_namespace_info(raw: &[u8], expected_id: u64) -> Checked<NtsMountNamespaceInfo> {
    if raw.len() != 16
        || u32_at(raw, 0)? != 16
        || expected_id == 0
        || u64_at(raw, 8)? != expected_id
    {
        return Err(BAD);
    }
    let mounts = u32_at(raw, 4)?;
    if mounts == 0 || mounts as usize > MAX_MOUNTS {
        return Err(BAD);
    }
    Ok(NtsMountNamespaceInfo {
        id: expected_id,
        mounts,
    })
}

/// One independently specified expected effective mount. The unique ID
/// and source details must come from held objects/qualified creator, and
/// the flags and destinations from a separately fixed normative profile.
/// Do not populate these from the statmount result being validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsExpectedMount {
    pub id: u64,
    pub parent_id: u64,
    pub device_major: u32,
    pub device_minor: u32,
    pub filesystem_magic: u64,
    pub superblock_flags: u32,
    pub attributes: u64,
    pub filesystem: String,
    pub root: String,
    pub point: String,
}

impl NtsExpectedMount {
    fn matches(&self, r: &NtsMountRecord) -> bool {
        self.id == r.id
            && self.parent_id == r.parent_id
            && self.device_major == r.device_major
            && self.device_minor == r.device_minor
            && self.filesystem_magic == r.filesystem_magic
            && self.superblock_flags == r.superblock_flags
            && self.attributes == r.attributes
            && self.filesystem == r.filesystem
            && self.root == r.root
            && self.point == r.point
    }
}

/// Supplied VFS identity fields for one visible mount root. A qualified
/// creator and independent observer must establish provenance separately.
/// A guest bind receives a new mount ID; source device/inode are matching
/// facts only once independently qualified. These fields are not authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsEffectiveMountTarget {
    pub point: String,
    pub id: u64,
    pub device_major: u32,
    pub device_minor: u32,
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev_major: u32,
    pub rdev_minor: u32,
}
/// Normative target metadata, independent of creation and observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsMountTargetRule {
    pub point: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev_major: u32,
    pub rdev_minor: u32,
}

impl NtsMountTargetRule {
    fn valid(&self) -> bool {
        valid_path(&self.point)
            && self.mode & !0o177777 == 0
            && self.mode & 0o6000 == 0
            && self.uid != u32::MAX
            && self.gid != u32::MAX
            && matches!(self.mode & 0o170000, 0o040000 | 0o100000 | 0o020000)
            && (self.point != "/" || self.mode == 0o040555)
            && self.rdev_major <= 0xfff
            && self.rdev_minor <= 0xfffff
            && (self.mode & 0o170000 == 0o020000 || (self.rdev_major == 0 && self.rdev_minor == 0))
    }

    fn matches(&self, t: &NtsEffectiveMountTarget) -> bool {
        self.point == t.point
            && self.mode == t.mode
            && self.uid == t.uid
            && self.gid == t.gid
            && self.rdev_major == t.rdev_major
            && self.rdev_minor == t.rdev_minor
    }
}

/// Canonical static normative target-metadata identifier. No mount IDs,
/// inode, device identity, or dynamic user namespace is part of this pin.
/// An independent trusted configuration must supply the expected digest;
/// recomputing it from submitted claims is not authentication.
pub fn target_metadata_digest(normative: &[NtsMountTargetRule]) -> Checked<[u8; 32]> {
    if normative.is_empty() || normative.len() > MAX_MOUNTS {
        return Err(BAD);
    }
    let rules: BTreeMap<_, _> = normative.iter().map(|r| (r.point.as_str(), r)).collect();
    if rules.len() != normative.len()
        || !rules.contains_key("/")
        || rules.values().any(|rule| !rule.valid())
    {
        return Err(BAD);
    }
    let mut h = Sha3_256::new();
    h.update(b"mipsorcu/nts/target-metadata/v1\0");
    h.update((rules.len() as u64).to_le_bytes());
    for rule in rules.values() {
        h.update((rule.point.len() as u64).to_le_bytes());
        h.update(rule.point.as_bytes());
        for value in [
            rule.mode,
            rule.uid,
            rule.gid,
            rule.rdev_major,
            rule.rdev_minor,
        ] {
            h.update(value.to_le_bytes());
        }
    }
    Ok(h.finalize().into())
}

/// Common UID/GID observation coordinate, independently selected at run
/// time. These are supplied labels, not evidence of the actual userns,
/// its mappings or the live overflowuid/overflowgid kernel settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtsMountCredentialCoordinate {
    /// Claimed 64-bit ns_id returned by NS_GET_ID for the active user
    /// namespace, not a reusable nsfs inode or an authenticated FD.
    pub user_namespace: u64,
    pub overflow_uid: u32,
    pub overflow_gid: u32,
}

impl NtsMountCredentialCoordinate {
    fn valid(self) -> bool {
        self.user_namespace != 0
            && self.user_namespace != u64::MAX
            && self.overflow_uid != u32::MAX
            && self.overflow_gid != u32::MAX
    }

    // Host-root bind owners may appear unmapped inside a rootless userns.
    // Never accept overflow as evidence of a legitimate owner or infer
    // that a sandbox-created mount is mapped without qualification.
    fn unambiguous(self, uid: u32, gid: u32) -> bool {
        uid != u32::MAX && gid != u32::MAX && uid != self.overflow_uid && gid != self.overflow_gid
    }
}

/// Labels of supplied target claims; not evidence of a held namespace FD.
#[derive(Clone, Copy)]
pub struct NtsMountTargetClaims<'a> {
    pub namespace: u64,
    pub root_id: u64,
    pub coordinate: NtsMountCredentialCoordinate,
    pub targets: &'a [NtsEffectiveMountTarget],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsMountInventory {
    namespace: u64,
    root_id: u64,
    records: BTreeMap<u64, NtsMountRecord>,
}
impl NtsMountInventory {
    /// Pairs a fully terminated listmount sequence with exactly one
    /// independently decoded statmount response per listed ID. Requiring
    /// the root mount itself and exact visible parent/legacy-parent
    /// topology guards against substitution and stacked mountpoints.
    /// The root parent may be outside the visible root; the qualified
    /// creator must independently declare its exact ID in the plan.
    pub fn check(
        ns: NtsMountNamespaceInfo,
        root_id: u64,
        list: &NtsMountList,
        responses: &[Vec<u8>],
        expected: &[NtsExpectedMount],
    ) -> Checked<Self> {
        let namespace = ns.id;
        let ids = list.ids();
        if namespace == 0
            || ns.mounts as usize != ids.len()
            || !unique(root_id)
            || ids.is_empty()
            || ids.len() > MAX_MOUNTS
            || ids.len() != responses.len()
            || ids.len() != expected.len()
            || ids.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(BAD);
        }
        let expected: BTreeMap<_, _> = expected.iter().map(|e| (e.id, e)).collect();
        if expected.len() != ids.len() {
            return Err(BAD);
        }
        let mut records = BTreeMap::new();
        let mut by_point = BTreeMap::new();
        let mut legacy = BTreeSet::new();
        for (&id, raw) in ids.iter().zip(responses) {
            let r = decode_statmount(raw, id, namespace)?;
            if !expected.get(&id).is_some_and(|e| e.matches(&r))
                || !legacy.insert(r.legacy_id)
                || by_point.insert(r.point.clone(), id).is_some()
            {
                return Err(BAD);
            }
            records.insert(id, r);
        }
        let root = records.get(&root_id).ok_or(BAD)?;
        if root.point != "/"
            || root.attributes & 0xf != 7
            || (root.parent_id != root_id
                && (records.contains_key(&root.parent_id)
                    || legacy.contains(&root.legacy_parent_id)))
        {
            return Err(BAD);
        }
        for (&id, r) in &records {
            if id == root_id {
                continue;
            }
            // An ordinary visible mount is under the nearest visible
            // ancestor mount point. Stacked mounts and hidden ancestor
            // substitutions are forbidden by this narrow profile.
            let mut p = r.point.as_str();
            let found = loop {
                let (prefix, _) = p.rsplit_once('/').ok_or(BAD)?;
                p = if prefix.is_empty() { "/" } else { prefix };
                if let Some(parent) = by_point.get(p) {
                    break *parent;
                }
                if p == "/" {
                    return Err(BAD);
                }
            };
            if found != r.parent_id
                || records.get(&found).ok_or(BAD)?.legacy_id != r.legacy_parent_id
            {
                return Err(BAD);
            }
        }
        Ok(Self {
            namespace,
            root_id,
            records,
        })
    }
    /// Check separately supplied normative metadata, creator target
    /// identity claims and observer target claims against this decoded
    /// statmount inventory. Statmount does not supply inode, mode, uid,
    /// gid or rdev; the independent target channel must supply them.
    /// Exact agreement of public claims is not proof of VFS observation,
    /// freshness, held FDs or creation provenance; returns no authority.
    pub fn check_target_claims(
        &self,
        normative: &[NtsMountTargetRule],
        expected_metadata_digest: [u8; 32],
        coordinate: NtsMountCredentialCoordinate,
        creator: NtsMountTargetClaims<'_>,
        observed: NtsMountTargetClaims<'_>,
    ) -> Checked<()> {
        let count = self.records.len();
        if normative.len() != count
            || expected_metadata_digest == [0; 32]
            || target_metadata_digest(normative)? != expected_metadata_digest
            || !coordinate.valid()
            || creator.coordinate != coordinate
            || observed.coordinate != coordinate
            || creator.targets.len() != count
            || observed.targets.len() != count
            || (creator.namespace, creator.root_id) != self.identity_labels()
            || (observed.namespace, observed.root_id) != self.identity_labels()
        {
            return Err(BAD);
        }
        let rules: BTreeMap<_, _> = normative.iter().map(|r| (r.point.as_str(), r)).collect();
        let expected: BTreeMap<_, _> = creator.targets.iter().map(|t| (t.id, t)).collect();
        let actual: BTreeMap<_, _> = observed.targets.iter().map(|t| (t.id, t)).collect();
        if rules.len() != count || expected.len() != count || actual.len() != count {
            return Err(BAD);
        }
        for (&id, record) in &self.records {
            let target = *expected.get(&id).ok_or(BAD)?;
            let rule = rules.get(record.point.as_str()).ok_or(BAD)?;
            if !rule.valid()
                || !coordinate.unambiguous(rule.uid, rule.gid)
                || !rule.matches(target)
                || target.point != record.point
                || target.device_major != record.device_major
                || target.device_minor != record.device_minor
                || target.inode == 0
                || actual.get(&id) != Some(&target)
            {
                return Err(BAD);
            }
        }
        Ok(())
    }

    /// Identity labels from the supplied observation; not held namespace authority.
    pub(super) fn identity_labels(&self) -> (u64, u64) {
        (self.namespace, self.root_id)
    }
    pub fn records(&self) -> &BTreeMap<u64, NtsMountRecord> {
        &self.records
    }
    /// Equality of two complete samples, not an atomic snapshot or proof
    /// of absence of a mount change that was reverted in between.
    pub fn recheck(&self, after: &Self) -> Checked<()> {
        if self != after {
            return Err(BAD);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put32(v: &mut [u8], i: usize, value: u32) {
        v[i..i + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(v: &mut [u8], i: usize, value: u64) {
        v[i..i + 8].copy_from_slice(&value.to_le_bytes());
    }
    const ROOT: u64 = UNIQUE_OFFSET + 1;
    const CHILD: u64 = UNIQUE_OFFSET + 2;
    fn fixture(id: u64, prev: u64, legacy: u32, prev_legacy: u32, point: &str) -> Vec<u8> {
        let mut v = vec![0; FIXED];
        v.extend_from_slice(b"\0ext4\0/\0");
        let point_off = v.len() - FIXED;
        v.extend_from_slice(point.as_bytes());
        v.push(0);
        let len = v.len() as u32;
        put32(&mut v, 0, len);
        put64(&mut v, 8, MASK);
        put32(&mut v, 16, 8);
        put32(&mut v, 20, 1);
        put64(&mut v, 24, 0xef53);
        put32(&mut v, 32, 0); // readonly bind on writable superblock
        put32(&mut v, 36, 1);
        put64(&mut v, 40, id);
        put64(&mut v, 48, prev);
        put32(&mut v, 56, legacy);
        put32(&mut v, 60, prev_legacy);
        put64(&mut v, 64, 7);
        put64(&mut v, 72, PRIVATE);
        put32(&mut v, 104, 6);
        put32(&mut v, 108, point_off as u32);
        put64(&mut v, 112, 77);
        put64(&mut v, 144, SUPPORTED);
        v
    }
    fn spec(id: u64, parent_id: u64, point: &str) -> NtsExpectedMount {
        NtsExpectedMount {
            id,
            parent_id,
            device_major: 8,
            device_minor: 1,
            filesystem_magic: 0xef53,
            superblock_flags: 0,
            attributes: 7,
            filesystem: "ext4".into(),
            root: "/".into(),
            point: point.into(),
        }
    }
    #[test]
    fn native_nts_statmount_exact_abi_and_private_profile() {
        let v = fixture(ROOT, ROOT, 0, 0, "/"); // xa_limit_31b includes 0
        let r = decode_statmount(&v, ROOT, 77).unwrap();
        assert_eq!(r.superblock_flags, 0);
        assert_eq!(r.attributes, 7);
        assert_eq!(r.legacy_id, 0);
        for (off, val) in [
            (4, 1),
            (8, 0x3f),
            (16, 4096),
            (32, 2),
            (36, 0),
            (56, 0x8000_0000),
            (64, 7 | 0x10_0000),
            (72, 1 << 19),
            (80, 1),
            (88, 1),
            (96, 1),
            (104, 1),
            (108, 6),
            (112, 78),
            (120, 1),
            (144, 0),
            (152, 1),
        ] {
            let mut bad = v.clone();
            put32(&mut bad, off, val);
            assert!(decode_statmount(&bad, ROOT, 77).is_err(), "off={off}");
        }
        let mut bad = v.clone();
        bad.push(0);
        let len = bad.len() as u32;
        put32(&mut bad, 0, len);
        assert!(decode_statmount(&bad, ROOT, 77).is_err());
        assert!(decode_statmount(&fixture(ROOT, ROOT, 0, 0, "/a/../b"), ROOT, 77).is_err());
        assert!(decode_statmount(&v[..v.len() - 1], ROOT, 77).is_err());
        assert!(decode_statmount(&v, CHILD, 77).is_err());
    }
    #[test]
    fn native_nts_listmount_requires_complete_strict_pages() {
        let mut p = NtsMountPages::default();
        p.push_page(0, &[ROOT]).unwrap();
        p.push_page(ROOT, &[CHILD]).unwrap();
        assert_eq!(p.cursor().unwrap(), CHILD);
        p.push_page(CHILD, &[]).unwrap();
        assert_eq!(p.finish().unwrap().ids(), &[ROOT, CHILD]);
        let mut p = NtsMountPages::default();
        p.push_page(0, &[ROOT]).unwrap();
        assert!(p.finish().is_err());
        for bad in [vec![ROOT, ROOT], vec![CHILD, ROOT], vec![1], vec![u64::MAX]] {
            let mut p = NtsMountPages::default();
            assert!(p.push_page(0, &bad).is_err());
            assert!(p.finish().is_err());
        }
        let mut p = NtsMountPages::default();
        p.push_page(0, &[ROOT]).unwrap();
        assert!(p.push_page(0, &[CHILD]).is_err());
        let mut p = NtsMountPages::default();
        p.push_page(0, &[ROOT]).unwrap();
        p.push_page(ROOT, &[]).unwrap();
        assert!(p.push_page(ROOT, &[CHILD]).is_err());
        assert!(p.finish().is_err());
        let mut bounded = NtsMountPages::default();
        for page in 0..4 {
            let start = ROOT + (page * PAGE) as u64;
            let values: Vec<_> = (start..start + PAGE as u64).collect();
            bounded
                .push_page(bounded.cursor().unwrap(), &values)
                .unwrap();
        }
        assert!(
            bounded
                .push_page(bounded.cursor().unwrap(), &[ROOT + MAX_MOUNTS as u64])
                .is_err()
        );
        assert!(bounded.finish().is_err());
    }

    fn complete(ids: &[u64]) -> NtsMountList {
        let mut p = NtsMountPages::default();
        p.push_page(0, ids).unwrap();
        p.push_page(*ids.last().unwrap(), &[]).unwrap();
        p.finish().unwrap()
    }
    fn ns_info_for(n: u32, namespace: u64) -> NtsMountNamespaceInfo {
        let mut raw = [0; 16];
        put32(&mut raw, 0, 16);
        put32(&mut raw, 4, n);
        put64(&mut raw, 8, namespace);
        decode_namespace_info(&raw, namespace).unwrap()
    }

    fn ns_info(n: u32) -> NtsMountNamespaceInfo {
        ns_info_for(n, 77)
    }

    #[test]
    fn native_nts_gate_audit_checks_distinct_ordered_sample_claims() {
        use crate::native_nts_collector::runtime::NtsRuntimeArch;
        use crate::native_nts_collector::runtime::gate_audit::{
            NtsGateArgvPins, NtsGateAuditPlan, NtsGateClaim, NtsGateCorrelation,
            NtsGateMountProfile, NtsGateMountRule, NtsGateMountSample, NtsGatePolicyRoute,
            NtsGateSampleOrder, canonical_launch_descriptor, static_profile_digest,
        };
        use sha3::{Digest, Sha3_256};
        // Explicitly synthetic test-only adapter for static comparison only.
        // Production requires parsed manifest, ELF and both argv claims.
        const ARGV_PINS: NtsGateArgvPins = NtsGateArgvPins {
            daemon: [21; 32],
            monitor: [22; 32],
        };
        trait BindFixture: Sized {
            fn bind_fixture(
                self,
                launch: &[u8],
                runtime: &[u8],
                arch: NtsRuntimeArch,
                expected: &NtsGateMountProfile,
                order: NtsGateSampleOrder,
                pin: [u8; 32],
            ) -> Checked<Self>;
        }
        impl BindFixture for NtsGateAuditPlan {
            fn bind_fixture(
                self,
                launch: &[u8],
                bytes: &[u8],
                expected_arch: NtsRuntimeArch,
                expected: &NtsGateMountProfile,
                order: NtsGateSampleOrder,
                pin: [u8; 32],
            ) -> Checked<Self> {
                self.bind_mount_fixture(
                    launch,
                    (bytes, expected_arch),
                    expected,
                    order,
                    pin,
                    ARGV_PINS,
                )
            }
        }

        let policy = [123; 8];
        let policy_pin = Sha3_256::digest(policy).into();
        let arch = NtsRuntimeArch::Aarch64;
        let runtime = b"synthetic manifest";
        let rule = |point: &str| NtsGateMountRule {
            point: point.into(),
            root: "/".into(),
            filesystem: "ext4".into(),
            filesystem_magic: 0xef53,
            superblock_flags: 0,
            attributes: 7,
        };
        // This normative profile is supplied separately from the fixtures.
        let rules = [rule("/"), rule("/dev")];
        // Synthetic normative metadata is explicitly separate from all
        // inventory observations. Alternate test profiles generate
        // coherent fixture pins; the normal fixture also checks a frozen
        // independent Python-derived expected pin.
        fn profile_for(rules: &[NtsGateMountRule]) -> NtsGateMountProfile {
            let target_metadata: Vec<_> = rules
                .iter()
                .map(|r| NtsMountTargetRule {
                    point: r.point.clone(),
                    mode: if r.point == "/" { 0o040555 } else { 0o040755 },
                    uid: 10001,
                    gid: 10001,
                    rdev_major: 0,
                    rdev_minor: 0,
                })
                .collect();
            NtsGateMountProfile {
                mount_rules: rules.to_vec(),
                expected_target_metadata_digest: target_metadata_digest(&target_metadata)
                    .unwrap_or([0; 32]),
                target_metadata,
            }
        }
        let target_pin = [
            166, 70, 16, 39, 236, 117, 230, 85, 233, 109, 35, 127, 48, 105, 249, 200, 227, 45, 54,
            86, 206, 50, 31, 19, 139, 54, 5, 49, 28, 125, 245, 251,
        ];
        assert_eq!(
            profile_for(&rules).expected_target_metadata_digest,
            target_pin
        );

        let launch_bytes = canonical_launch_descriptor(
            arch,
            Sha3_256::digest(runtime).into(),
            policy_pin,
            8,
            &profile_for(&rules),
            ARGV_PINS,
        )
        .unwrap();
        let launch = launch_bytes.as_slice();
        assert_eq!(launch.len(), 239);
        assert_eq!(&launch[175..207], &ARGV_PINS.daemon);
        assert_eq!(&launch[207..239], &ARGV_PINS.monitor);
        assert_eq!(&launch[143..175], &target_pin);
        for (rpin, ppin, len) in [
            ([0; 32], policy_pin, 8),
            (Sha3_256::digest(runtime).into(), [0; 32], 8),
            (Sha3_256::digest(runtime).into(), policy_pin, 0),
            (Sha3_256::digest(runtime).into(), policy_pin, 9),
            (Sha3_256::digest(runtime).into(), policy_pin, 32_776),
        ] {
            assert!(
                canonical_launch_descriptor(arch, rpin, ppin, len, &profile_for(&rules), ARGV_PINS)
                    .is_err()
            );
        }

        // Independent Python hashlib/struct fixed descriptor digest.
        assert_eq!(
            <[u8; 32]>::from(Sha3_256::digest(launch)),
            [
                93, 15, 35, 244, 72, 11, 46, 230, 209, 14, 54, 230, 207, 6, 146, 13, 151, 224, 194,
                190, 47, 145, 179, 153, 2, 151, 160, 112, 120, 106, 235, 45
            ]
        );
        let correlation = NtsGateCorrelation {
            subject: [1; 32],
            runtime_manifest: Sha3_256::digest(runtime).into(),
            launch_plan: Sha3_256::digest(launch).into(),
            mount_namespace: 77,
            root_mount: ROOT,
        };
        let build = || {
            NtsGateAuditPlan::new(
                correlation,
                Sha3_256::digest(policy).into(),
                policy.len(),
                1,
                10,
            )
            .unwrap()
        };
        let order = NtsGateSampleOrder {
            before: [11; 32],
            after: [12; 32],
        };
        let pin_for = |c: NtsGateCorrelation, policy_pin, len, rules: &[NtsGateMountRule]| {
            static_profile_digest(
                c.launch_plan,
                c.runtime_manifest,
                policy_pin,
                len,
                &profile_for(rules),
                ARGV_PINS,
            )
        };
        // Independent Python hashlib/struct fixed synthetic vectors.
        let static_pin = [
            127, 53, 97, 190, 174, 226, 244, 183, 251, 191, 250, 147, 92, 194, 211, 73, 110, 169,
            119, 233, 248, 236, 243, 77, 52, 155, 225, 208, 137, 196, 240, 105,
        ];
        let expected_run = [
            45, 132, 134, 24, 41, 20, 57, 51, 242, 155, 215, 108, 102, 182, 53, 156, 133, 20, 199,
            27, 16, 255, 152, 203, 71, 40, 175, 237, 74, 1, 99, 165,
        ];
        assert_eq!(
            pin_for(correlation, policy_pin, 8, &rules).unwrap(),
            static_pin
        );
        let plan = build()
            .bind_fixture(
                launch,
                runtime,
                arch,
                &profile_for(&rules),
                order,
                static_pin,
            )
            .unwrap();
        assert_eq!(plan.static_profile_binding().unwrap(), static_pin);
        let binding = plan.profile_binding().unwrap();
        assert_eq!(binding, expected_run);
        // Old static identifier is not interchangeable with v4.
        let old_static = [
            138, 35, 99, 201, 135, 132, 7, 215, 106, 13, 24, 249, 249, 177, 166, 15, 251, 8, 201,
            96, 250, 105, 236, 250, 47, 228, 10, 55, 66, 24, 80, 22,
        ];
        assert!(
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&rules),
                    order,
                    old_static
                )
                .is_err()
        );
        for wrong_pin in [[0; 32], [5; 32]] {
            let mut wrong = profile_for(&rules);
            wrong.expected_target_metadata_digest = wrong_pin;
            assert!(
                canonical_launch_descriptor(
                    arch,
                    correlation.runtime_manifest,
                    policy_pin,
                    8,
                    &wrong,
                    ARGV_PINS
                )
                .is_err()
            );
        }
        for mutation in 0..3 {
            let mut wrong = profile_for(&rules);
            match mutation {
                0 => {
                    wrong.target_metadata.pop();
                }
                1 => {
                    wrong.target_metadata[1].point = "/other".into();
                }
                _ => {
                    let mut extra = wrong.target_metadata[1].clone();
                    extra.point = "/extra".into();
                    wrong.target_metadata.push(extra);
                }
            }
            wrong.expected_target_metadata_digest =
                target_metadata_digest(&wrong.target_metadata).unwrap();
            assert!(
                canonical_launch_descriptor(
                    arch,
                    correlation.runtime_manifest,
                    policy_pin,
                    8,
                    &wrong,
                    ARGV_PINS
                )
                .is_err()
            );
            assert!(
                static_profile_digest(
                    correlation.launch_plan,
                    correlation.runtime_manifest,
                    policy_pin,
                    8,
                    &wrong,
                    ARGV_PINS
                )
                .is_err()
            );
        }
        let mut changed_metadata = profile_for(&rules);
        changed_metadata.target_metadata[1].uid += 1;
        assert!(
            canonical_launch_descriptor(
                arch,
                correlation.runtime_manifest,
                policy_pin,
                8,
                &changed_metadata,
                ARGV_PINS
            )
            .is_err()
        );
        changed_metadata.expected_target_metadata_digest =
            target_metadata_digest(&changed_metadata.target_metadata).unwrap();
        let alternate = canonical_launch_descriptor(
            arch,
            correlation.runtime_manifest,
            policy_pin,
            8,
            &changed_metadata,
            ARGV_PINS,
        )
        .unwrap();
        assert_ne!(alternate, launch);
        let alternate_static = static_profile_digest(
            correlation.launch_plan,
            correlation.runtime_manifest,
            policy_pin,
            8,
            &changed_metadata,
            ARGV_PINS,
        )
        .unwrap();
        // Re-pinning only static claims cannot excuse an inconsistent descriptor.
        assert!(
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &changed_metadata,
                    order,
                    alternate_static
                )
                .is_err()
        );
        let alternate_c = NtsGateCorrelation {
            launch_plan: Sha3_256::digest(&alternate).into(),
            ..correlation
        };
        let alternate_pin = static_profile_digest(
            alternate_c.launch_plan,
            alternate_c.runtime_manifest,
            policy_pin,
            8,
            &changed_metadata,
            ARGV_PINS,
        )
        .unwrap();
        assert_ne!(alternate_pin, static_pin);
        assert!(
            NtsGateAuditPlan::new(alternate_c, policy_pin, 8, 1, 10)
                .unwrap()
                .bind_fixture(
                    &alternate,
                    runtime,
                    arch,
                    &changed_metadata,
                    order,
                    static_pin
                )
                .is_err()
        );
        NtsGateAuditPlan::new(alternate_c, policy_pin, 8, 1, 10)
            .unwrap()
            .bind_fixture(
                &alternate,
                runtime,
                arch,
                &changed_metadata,
                order,
                alternate_pin,
            )
            .unwrap();

        let before = NtsGateClaim {
            correlation,
            policy_route: NtsGatePolicyRoute::DeferredSeccomp,
            sample_label: order.before,
            boottime_ns: 2,
            queued_policy_bytes: 0,
            reader_held: true,
            writer_held: true,
            eof_observed: false,
            transmission_attempted: false,
        };
        let after = NtsGateClaim {
            sample_label: order.after,
            boottime_ns: 3,
            ..before
        };
        let f = vec![
            fixture(ROOT, ROOT, 0, 0, "/"),
            fixture(CHILD, ROOT, 1, 0, "/dev"),
        ];
        let expected = [spec(ROOT, ROOT, "/"), spec(CHILD, ROOT, "/dev")];
        let ids = complete(&[ROOT, CHILD]);
        let first = NtsMountInventory::check(ns_info(2), ROOT, &ids, &f, &expected).unwrap();
        let second = NtsMountInventory::check(ns_info(2), ROOT, &ids, &f, &expected).unwrap();
        // Synthetic data exercises the same pure target comparison used
        // by the held-inspection path. This does not construct an inspection.
        let coordinate = NtsMountCredentialCoordinate {
            user_namespace: 5,
            overflow_uid: 65534,
            overflow_gid: 65534,
        };
        let targets = [
            NtsEffectiveMountTarget {
                point: "/".into(),
                id: ROOT,
                device_major: 8,
                device_minor: 1,
                inode: 20,
                mode: 0o040555,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
            NtsEffectiveMountTarget {
                point: "/dev".into(),
                id: CHILD,
                device_major: 8,
                device_minor: 1,
                inode: 21,
                mode: 0o040755,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
        ];
        let creator = NtsMountTargetClaims {
            namespace: 77,
            root_id: ROOT,
            coordinate,
            targets: &targets,
        };
        let actual: BTreeMap<_, _> = targets.iter().map(|t| (t.id, t.clone())).collect();
        for inventory in [&first, &second] {
            plan.check_historical_target_fixture(
                inventory, &actual, coordinate, creator, coordinate,
            )
            .unwrap();
        }
        for id in [ROOT, CHILD] {
            for field in 0..8 {
                let mut changed = actual.clone();
                let target = changed.get_mut(&id).unwrap();
                match field {
                    0 => target.inode += 1,
                    1 => target.mode ^= 0o200,
                    2 => target.uid += 1,
                    3 => target.gid += 1,
                    4 => target.rdev_minor += 1,
                    5 => target.device_minor += 1,
                    6 => target.point.push_str("extra"),
                    _ => target.id += 1,
                }
                assert!(
                    plan.check_historical_target_fixture(
                        &second, &changed, coordinate, creator, coordinate
                    )
                    .is_err()
                );
            }
        }
        let mut missing = actual.clone();
        missing.remove(&CHILD);
        assert!(
            plan.check_historical_target_fixture(&first, &missing, coordinate, creator, coordinate)
                .is_err()
        );
        assert!(
            plan.check_historical_target_fixture(
                &first,
                &actual,
                coordinate,
                creator,
                NtsMountCredentialCoordinate {
                    user_namespace: 6,
                    ..coordinate
                }
            )
            .is_err()
        );
        assert!(
            plan.check_historical_target_fixture(
                &first,
                &actual,
                coordinate,
                NtsMountTargetClaims {
                    namespace: 78,
                    ..creator
                },
                coordinate
            )
            .is_err()
        );
        let overflow = NtsMountCredentialCoordinate {
            overflow_uid: 10001,
            ..coordinate
        };
        assert!(
            plan.check_historical_target_fixture(
                &first,
                &actual,
                overflow,
                NtsMountTargetClaims {
                    coordinate: overflow,
                    ..creator
                },
                overflow
            )
            .is_err()
        );
        // A creator and observer agreeing on a changed owner still
        // cannot override the independently bound normative target rule.
        let mut changed_targets = targets.clone();
        changed_targets[1].uid += 1;
        let changed_map = changed_targets.iter().map(|t| (t.id, t.clone())).collect();
        assert!(
            plan.check_historical_target_fixture(
                &first,
                &changed_map,
                coordinate,
                NtsMountTargetClaims {
                    targets: &changed_targets,
                    ..creator
                },
                coordinate
            )
            .is_err()
        );

        let a = NtsGateMountSample {
            label: order.before,
            boottime_ns: before.boottime_ns,
            profile_binding: binding,
            inventory: &first,
        };
        let b = NtsGateMountSample {
            label: order.after,
            boottime_ns: after.boottime_ns,
            profile_binding: binding,
            inventory: &second,
        };
        assert!(build().profile_binding().is_err());
        assert!(build().static_profile_binding().is_err());
        for wrong_pin in [[0; 32], [9; 32]] {
            assert!(
                build()
                    .bind_fixture(
                        launch,
                        runtime,
                        arch,
                        &profile_for(&rules),
                        order,
                        wrong_pin
                    )
                    .is_err()
            );
        }
        assert!(
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&rules),
                    order,
                    static_pin
                )
                .unwrap()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&rules),
                    order,
                    static_pin
                )
                .is_err()
        );
        // Run-only fields leave the static pin unchanged.
        for (c, start, deadline, sample_order) in [
            (
                NtsGateCorrelation {
                    subject: [2; 32],
                    ..correlation
                },
                1,
                10,
                order,
            ),
            (
                NtsGateCorrelation {
                    mount_namespace: 78,
                    ..correlation
                },
                1,
                10,
                order,
            ),
            (
                NtsGateCorrelation {
                    root_mount: ROOT + 10,
                    ..correlation
                },
                1,
                10,
                order,
            ),
            (correlation, 2, 10, order),
            (correlation, 1, 11, order),
            (
                correlation,
                1,
                10,
                NtsGateSampleOrder {
                    before: [13; 32],
                    ..order
                },
            ),
            (
                correlation,
                1,
                10,
                NtsGateSampleOrder {
                    after: [14; 32],
                    ..order
                },
            ),
        ] {
            let other = NtsGateAuditPlan::new(c, policy_pin, 8, start, deadline)
                .unwrap()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&rules),
                    sample_order,
                    static_pin,
                )
                .unwrap();
            assert_eq!(other.static_profile_binding().unwrap(), static_pin);
            assert_ne!(other.profile_binding().unwrap(), binding);
        }
        assert_ne!(
            pin_for(correlation, policy_pin, 16, &rules).unwrap(),
            static_pin
        );
        // Reject unsupported flag bits and invalid combinations up front,
        // not only after a contradictory decoder response.
        for (flags, attributes) in [(2, 7), (0, 7 | 0x10_0000), (0, 7 | 0x40), (0, 7 | 0x30)] {
            let mut bad = rules.clone();
            bad[1].superblock_flags = flags;
            bad[1].attributes = attributes;
            assert!(pin_for(correlation, policy_pin, 8, &bad).is_err());
            assert!(
                build()
                    .bind_fixture(launch, runtime, arch, &profile_for(&bad), order, static_pin)
                    .is_err()
            );
        }
        assert!(
            build()
                .check_consistency(&policy, order, before, a, after, b)
                .is_err()
        );
        assert!(
            build()
                .bind_fixture(
                    b"wrong launch",
                    runtime,
                    arch,
                    &profile_for(&rules),
                    order,
                    static_pin
                )
                .is_err()
        );
        assert!(
            build()
                .bind_fixture(
                    launch,
                    b"wrong runtime",
                    arch,
                    &profile_for(&rules),
                    order,
                    static_pin
                )
                .is_err()
        );
        assert!(
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&[rule("/"), rule("/")]),
                    order,
                    static_pin
                )
                .is_err()
        );
        let reversed = [rules[1].clone(), rules[0].clone()];
        assert_eq!(
            binding,
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    arch,
                    &profile_for(&reversed),
                    order,
                    static_pin
                )
                .unwrap()
                .profile_binding()
                .unwrap()
        );
        let make_profile =
            |new_arch, runtime_bytes: &[u8], ppin, len, rules: &[NtsGateMountRule]| {
                let runtime_pin = Sha3_256::digest(runtime_bytes).into();
                let descriptor = canonical_launch_descriptor(
                    new_arch,
                    runtime_pin,
                    ppin,
                    len,
                    &profile_for(rules),
                    ARGV_PINS,
                )
                .unwrap();
                let c = NtsGateCorrelation {
                    launch_plan: Sha3_256::digest(&descriptor).into(),
                    runtime_manifest: runtime_pin,
                    ..correlation
                };
                let static_pin = pin_for(c, ppin, len, rules).unwrap();
                (c, descriptor, static_pin)
            };
        let mut different = rules.clone();
        different[1].attributes = 6;
        let (other_c, other_launch, other_pin) =
            make_profile(arch, runtime, policy_pin, 8, &different);
        let other = NtsGateAuditPlan::new(other_c, policy_pin, 8, 1, 10)
            .unwrap()
            .bind_fixture(
                &other_launch,
                runtime,
                arch,
                &profile_for(&different),
                order,
                other_pin,
            )
            .unwrap();
        let other_digest = other.profile_binding().unwrap();
        assert_ne!(binding, other_digest);
        assert!(
            other
                .check_consistency(
                    &policy,
                    order,
                    NtsGateClaim {
                        correlation: other_c,
                        ..before
                    },
                    NtsGateMountSample {
                        profile_binding: other_digest,
                        ..a
                    },
                    NtsGateClaim {
                        correlation: other_c,
                        ..after
                    },
                    NtsGateMountSample {
                        profile_binding: other_digest,
                        ..b
                    },
                )
                .is_err()
        );
        assert!(
            plan.check_consistency(
                &policy,
                order,
                before,
                a,
                after,
                NtsGateMountSample {
                    profile_binding: [99; 32],
                    ..b
                },
            )
            .is_err()
        );
        // Correctly repinned descriptors for different static claims
        // create different bindings; the original pin cannot authorize them.
        let new_runtime = b"changed synthetic runtime";
        for (other_arch, runtime_bytes, ppin, len) in [
            (NtsRuntimeArch::X86_64, runtime.as_slice(), policy_pin, 8),
            (arch, new_runtime.as_slice(), policy_pin, 8),
            (arch, runtime.as_slice(), [9; 32], 8),
            (arch, runtime.as_slice(), policy_pin, 16),
        ] {
            let (c, descriptor, alternate_pin) =
                make_profile(other_arch, runtime_bytes, ppin, len, &rules);
            let other = NtsGateAuditPlan::new(c, ppin, len, 1, 10)
                .unwrap()
                .bind_fixture(
                    &descriptor,
                    runtime_bytes,
                    other_arch,
                    &profile_for(&rules),
                    order,
                    alternate_pin,
                )
                .unwrap();
            assert_ne!(binding, other.profile_binding().unwrap());
            assert_ne!(static_pin, alternate_pin);
            assert!(
                NtsGateAuditPlan::new(c, ppin, len, 1, 10)
                    .unwrap()
                    .bind_fixture(
                        &descriptor,
                        runtime_bytes,
                        other_arch,
                        &profile_for(&rules),
                        order,
                        static_pin
                    )
                    .is_err()
            );
        }

        // Content negatives deliberately re-pin the bad submitted bytes
        // and the corresponding static digest, isolating canonical content
        // rejection from the ordinary SHA3 mismatch path.
        let mut previous = launch[..175].to_vec();
        previous[26] = b'2';
        let mut old_version = launch[..143].to_vec();
        old_version[26] = b'1';
        let mut bad_descriptors = vec![launch[..launch.len() - 1].to_vec(), old_version, previous];
        for suffix in [b"--seccomp\0".as_slice(), b"--add-seccomp-fd\0", b"unknown"] {
            let mut bad = launch.to_vec();
            bad.extend_from_slice(suffix);
            bad_descriptors.push(bad);
        }
        // Fixed v3 byte ranges: preserve the architecture and every
        // reference when substituting only the deferred route field.
        assert_eq!(launch[28], 2);
        assert_eq!(&launch[29..39], b"--seccomp\0");
        assert_eq!(&launch[103..111], &8_u64.to_le_bytes());
        let mut eager = launch.to_vec();
        let eager_route = b"--add-seccomp-fd\0";
        eager.splice(29..39, eager_route.iter().copied());
        assert_eq!(&eager[..29], &launch[..29]);
        assert_eq!(&eager[29..29 + eager_route.len()], eager_route);
        assert_eq!(&eager[29 + eager_route.len()..], &launch[39..]);
        bad_descriptors.push(eager);
        // Preserve the previous bit controls and cover the version,
        // actual route, runtime/policy pins, length and rule digest.
        for offset in [
            25, 26, 27, 28, 29, 38, 39, 70, 71, 102, 103, 111, 143, 174, 175, 206, 207, 238,
        ] {
            let mut bad = launch.to_vec();
            bad[offset] ^= 1;
            bad_descriptors.push(bad);
        }
        for bad in bad_descriptors {
            let c = NtsGateCorrelation {
                launch_plan: Sha3_256::digest(&bad).into(),
                ..correlation
            };
            let pin = pin_for(c, policy_pin, 8, &rules).unwrap();
            assert!(
                NtsGateAuditPlan::new(c, policy_pin, 8, 1, 10)
                    .unwrap()
                    .bind_fixture(&bad, runtime, arch, &profile_for(&rules), order, pin)
                    .is_err()
            );
        }
        assert!(
            build()
                .bind_fixture(
                    launch,
                    runtime,
                    NtsRuntimeArch::X86_64,
                    &profile_for(&rules),
                    order,
                    static_pin
                )
                .is_err()
        );
        // Valid alternative static profiles cannot be substituted under
        // the original independent pin, nor accept the original inventory
        // after receiving their own correct run binding.
        let mut changed_root = rules.to_vec();
        changed_root[1].root = "/alternate".into();
        let mut extra = rules.to_vec();
        extra.push(rule("/tmp"));
        let mut changed_sb = rules.to_vec();
        changed_sb[1].superblock_flags = 1;
        for alternative in [changed_root, extra, changed_sb] {
            let (c, descriptor, alternate_pin) =
                make_profile(arch, runtime, policy_pin, 8, &alternative);
            assert_ne!(alternate_pin, static_pin);
            assert!(
                build()
                    .bind_fixture(
                        launch,
                        runtime,
                        arch,
                        &profile_for(&alternative),
                        order,
                        static_pin
                    )
                    .is_err()
            );
            assert!(
                NtsGateAuditPlan::new(c, policy_pin, 8, 1, 10)
                    .unwrap()
                    .bind_fixture(
                        &descriptor,
                        runtime,
                        arch,
                        &profile_for(&alternative),
                        order,
                        static_pin
                    )
                    .is_err()
            );
            let other = NtsGateAuditPlan::new(c, policy_pin, 8, 1, 10)
                .unwrap()
                .bind_fixture(
                    &descriptor,
                    runtime,
                    arch,
                    &profile_for(&alternative),
                    order,
                    alternate_pin,
                )
                .unwrap();
            let other_binding = other.profile_binding().unwrap();
            assert!(
                other
                    .check_consistency(
                        &policy,
                        order,
                        NtsGateClaim {
                            correlation: c,
                            ..before
                        },
                        NtsGateMountSample {
                            profile_binding: other_binding,
                            ..a
                        },
                        NtsGateClaim {
                            correlation: c,
                            ..after
                        },
                        NtsGateMountSample {
                            profile_binding: other_binding,
                            ..b
                        },
                    )
                    .is_err()
            );
        }

        // This success is synthetic consistency only, never fresh evidence.
        assert!(
            plan.check_consistency(&policy, order, before, a, after, b)
                .is_ok()
        );
        // A distinct allocation containing cloned records can pass with
        // distinct claimed labels/times. This is deliberately not proof of
        // freshness or an independently acquired kernel observation.
        let copied = first.clone();
        assert_eq!(first, copied);
        assert!(
            plan.check_consistency(
                &policy,
                order,
                before,
                a,
                after,
                NtsGateMountSample {
                    inventory: &copied,
                    ..b
                },
            )
            .is_ok()
        );

        // Fully valid inventories with the same static mount profile,
        // but the wrong namespace or root identity. Decode and check both
        // against their own supplied expectations before testing the gate.
        let mut foreign_namespace_records = f.clone();
        for record in &mut foreign_namespace_records {
            put64(record, 112, 78);
        }
        let foreign_namespace = NtsMountInventory::check(
            ns_info_for(2, 78),
            ROOT,
            &ids,
            &foreign_namespace_records,
            &expected,
        )
        .unwrap();
        assert_eq!(foreign_namespace.identity_labels(), (78, ROOT));
        let alternative_root = ROOT + 10;
        let alternative_child = CHILD + 10;
        let foreign_root = NtsMountInventory::check(
            ns_info(2),
            alternative_root,
            &complete(&[alternative_root, alternative_child]),
            &[
                fixture(alternative_root, alternative_root, 0, 0, "/"),
                fixture(alternative_child, alternative_root, 1, 0, "/dev"),
            ],
            &[
                spec(alternative_root, alternative_root, "/"),
                spec(alternative_child, alternative_root, "/dev"),
            ],
        )
        .unwrap();
        assert_eq!(foreign_root.identity_labels(), (77, alternative_root));
        for foreign in [&foreign_namespace, &foreign_root] {
            let foreign_copy = foreign.clone();
            // A matching pair of foreign inventories is still rejected.
            // The equality recheck itself would pass.
            foreign.recheck(&foreign_copy).unwrap();
            let wrong_a = NtsGateMountSample {
                inventory: foreign,
                ..a
            };
            let wrong_b = NtsGateMountSample {
                inventory: &foreign_copy,
                ..b
            };
            assert!(
                plan.check_consistency(&policy, order, before, wrong_a, after, b)
                    .is_err()
            );
            assert!(
                plan.check_consistency(&policy, order, before, a, after, wrong_b)
                    .is_err()
            );
            assert!(
                plan.check_consistency(&policy, order, before, wrong_a, after, wrong_b)
                    .is_err()
            );
        }

        // A structurally valid sample with the expected identities and
        // static profile but changed legacy ID fails full record recheck.
        let changed_legacy = NtsMountInventory::check(
            ns_info(2),
            ROOT,
            &ids,
            &[f[0].clone(), fixture(CHILD, ROOT, 2, 0, "/dev")],
            &expected,
        )
        .unwrap();
        assert_eq!(changed_legacy.identity_labels(), first.identity_labels());
        assert!(first.recheck(&changed_legacy).is_err());
        assert!(
            plan.check_consistency(
                &policy,
                order,
                before,
                a,
                after,
                NtsGateMountSample {
                    inventory: &changed_legacy,
                    ..b
                },
            )
            .is_err()
        );
        // A one-tick mismatch is rejected even within the claimed bracket.
        for tick in [a.boottime_ns - 1, a.boottime_ns + 1] {
            let wrong = NtsGateMountSample {
                boottime_ns: tick,
                ..a
            };
            assert!(
                plan.check_consistency(&policy, order, before, wrong, after, b)
                    .is_err()
            );
        }
        for tick in [b.boottime_ns - 1, b.boottime_ns + 1] {
            let wrong = NtsGateMountSample {
                boottime_ns: tick,
                ..b
            };
            assert!(
                plan.check_consistency(&policy, order, before, a, after, wrong)
                    .is_err()
            );
        }
        for bad in [
            NtsGateMountSample {
                inventory: &first,
                ..b
            },
            NtsGateMountSample {
                label: order.before,
                ..b
            },
            NtsGateMountSample {
                boottime_ns: before.boottime_ns,
                ..b
            },
        ] {
            assert!(
                plan.check_consistency(&policy, order, before, a, after, bad)
                    .is_err()
            );
        }
        for bad in [
            NtsGateSampleOrder {
                before: order.after,
                after: order.before,
            },
            NtsGateSampleOrder {
                before: [0; 32],
                ..order
            },
            NtsGateSampleOrder {
                after: order.before,
                ..order
            },
        ] {
            assert!(
                plan.check_consistency(&policy, bad, before, a, after, b)
                    .is_err()
            );
        }
        assert!(
            plan.check_consistency(&policy, order, before, b, after, a)
                .is_err()
        );
        assert!(
            plan.check_consistency(&[124; 8], order, before, a, after, b)
                .is_err()
        );
        let changed = NtsMountInventory::check(
            ns_info(1),
            ROOT,
            &complete(&[ROOT]),
            &f[..1],
            &expected[..1],
        )
        .unwrap();
        assert!(
            plan.check_consistency(
                &policy,
                order,
                before,
                a,
                after,
                NtsGateMountSample {
                    inventory: &changed,
                    ..b
                },
            )
            .is_err()
        );
    }

    #[test]
    fn native_nts_mount_target_claims_require_independent_complete_metadata() {
        let f = [
            fixture(ROOT, ROOT, 0, 0, "/"),
            fixture(CHILD, ROOT, 1, 0, "/dev"),
        ];
        let expected = [spec(ROOT, ROOT, "/"), spec(CHILD, ROOT, "/dev")];
        let inventory =
            NtsMountInventory::check(ns_info(2), ROOT, &complete(&[ROOT, CHILD]), &f, &expected)
                .unwrap();
        // Normative metadata and dynamic identity fixtures are specified
        // separately from the statmount record bytes.
        let rules = [
            NtsMountTargetRule {
                point: "/".into(),
                mode: 0o040555,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
            NtsMountTargetRule {
                point: "/dev".into(),
                mode: 0o040755,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
        ];
        let targets = [
            NtsEffectiveMountTarget {
                point: "/".into(),
                id: ROOT,
                device_major: 8,
                device_minor: 1,
                inode: 20,
                mode: 0o040555,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
            NtsEffectiveMountTarget {
                point: "/dev".into(),
                id: CHILD,
                device_major: 8,
                device_minor: 1,
                inode: 21,
                mode: 0o040755,
                uid: 10001,
                gid: 10001,
                rdev_major: 0,
                rdev_minor: 0,
            },
        ];
        const COORDINATE: NtsMountCredentialCoordinate = NtsMountCredentialCoordinate {
            user_namespace: 101,
            overflow_uid: 65534,
            overflow_gid: 65534,
        };
        fn claims(targets: &[NtsEffectiveMountTarget]) -> NtsMountTargetClaims<'_> {
            NtsMountTargetClaims {
                namespace: 77,
                root_id: ROOT,
                coordinate: COORDINATE,
                targets,
            }
        }
        // A fixed independent Python hashlib/struct synthetic vector.
        let pin = [
            166, 70, 16, 39, 236, 117, 230, 85, 233, 109, 35, 127, 48, 105, 249, 200, 227, 45, 54,
            86, 206, 50, 31, 19, 139, 54, 5, 49, 28, 125, 245, 251,
        ];
        assert_eq!(target_metadata_digest(&rules).unwrap(), pin);
        assert_eq!(
            target_metadata_digest(&[rules[1].clone(), rules[0].clone()]).unwrap(),
            pin
        );
        inventory
            .check_target_claims(&rules, pin, COORDINATE, claims(&targets), claims(&targets))
            .unwrap();
        // The old structural negative fixtures use coherent synthetic
        // metadata pins so the intended record mismatch remains exercised.
        fn check(
            inventory: &NtsMountInventory,
            normative: &[NtsMountTargetRule],
            creator: NtsMountTargetClaims<'_>,
            observed: NtsMountTargetClaims<'_>,
        ) -> Checked<()> {
            inventory.check_target_claims(
                normative,
                target_metadata_digest(normative)?,
                COORDINATE,
                creator,
                observed,
            )
        }
        for bad_pin in [[0; 32], [1; 32]] {
            assert!(
                inventory
                    .check_target_claims(
                        &rules,
                        bad_pin,
                        COORDINATE,
                        claims(&targets),
                        claims(&targets)
                    )
                    .is_err()
            );
        }
        for bit in [0o4000, 0o2000, 0o6000] {
            let mut bad = rules.clone();
            bad[1].mode |= bit;
            let mut same = targets.clone();
            same[1].mode = bad[1].mode;
            assert!(target_metadata_digest(&bad).is_err());
            assert!(
                inventory
                    .check_target_claims(&bad, pin, COORDINATE, claims(&same), claims(&same))
                    .is_err()
            );
        }
        // Sticky is separately permitted; stale original pin still rejects.
        let mut sticky = rules.clone();
        sticky[1].mode |= 0o1000;
        let mut same = targets.clone();
        same[1].mode = sticky[1].mode;
        let sticky_pin = target_metadata_digest(&sticky).unwrap();
        assert_ne!(sticky_pin, pin);
        assert!(
            inventory
                .check_target_claims(&sticky, pin, COORDINATE, claims(&same), claims(&same))
                .is_err()
        );
        check(&inventory, &sticky, claims(&same), claims(&same)).unwrap();
        for coordinate in [
            NtsMountCredentialCoordinate {
                user_namespace: 102,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_uid: 65533,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_gid: 65533,
                ..COORDINATE
            },
        ] {
            let wrong = NtsMountTargetClaims {
                coordinate,
                ..claims(&targets)
            };
            assert!(
                inventory
                    .check_target_claims(&rules, pin, COORDINATE, wrong, claims(&targets))
                    .is_err()
            );
            assert!(
                inventory
                    .check_target_claims(&rules, pin, COORDINATE, claims(&targets), wrong)
                    .is_err()
            );
            assert!(
                inventory
                    .check_target_claims(&rules, pin, COORDINATE, wrong, wrong)
                    .is_err()
            );
            // Matching independently expected coordinate is consistent,
            // but still does not prove the actual user namespace or map.
            inventory
                .check_target_claims(&rules, pin, coordinate, wrong, wrong)
                .unwrap();
        }
        for coordinate in [
            NtsMountCredentialCoordinate {
                user_namespace: 0,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                user_namespace: u64::MAX,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_uid: u32::MAX,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_gid: u32::MAX,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_uid: rules[0].uid,
                ..COORDINATE
            },
            NtsMountCredentialCoordinate {
                overflow_gid: rules[0].gid,
                ..COORDINATE
            },
        ] {
            let bad = NtsMountTargetClaims {
                coordinate,
                ..claims(&targets)
            };
            assert!(
                inventory
                    .check_target_claims(&rules, pin, coordinate, bad, bad)
                    .is_err()
            );
        }
        for (uid, gid) in [
            (65534, 10001),
            (10001, 65534),
            (u32::MAX, 10001),
            (10001, u32::MAX),
        ] {
            let mut bad = rules.clone();
            let mut same = targets.clone();
            bad[1].uid = uid;
            bad[1].gid = gid;
            same[1].uid = uid;
            same[1].gid = gid;
            assert!(check(&inventory, &bad, claims(&same), claims(&same)).is_err());
        }
        let actual = targets.clone();
        check(&inventory, &rules, claims(&targets), claims(&actual)).unwrap();
        // Reordering is not a mismatch; complete keys are what matter.
        let reversed = [actual[1].clone(), actual[0].clone()];
        check(&inventory, &rules, claims(&targets), claims(&reversed)).unwrap();
        for index in 0..2 {
            for mutation in 0..10 {
                let mut bad = targets.clone();
                let t = &mut bad[index];
                match mutation {
                    0 => t.inode += 1,
                    1 => t.mode ^= 1,
                    2 => t.uid += 1,
                    3 => t.gid += 1,
                    4 => t.rdev_major = 1,
                    5 => t.rdev_minor = 1,
                    6 => t.device_major += 1,
                    7 => t.device_minor += 1,
                    8 => t.id += 10,
                    _ => t.point = "/other".into(),
                }
                assert!(check(&inventory, &rules, claims(&targets), claims(&bad)).is_err());
                assert!(check(&inventory, &rules, claims(&bad), claims(&targets)).is_err());
                if mutation != 0 {
                    assert!(check(&inventory, &rules, claims(&bad), claims(&bad)).is_err());
                }
            }
        }
        // Equal nonzero fabricated dynamic inode claims are not provenance.
        let mut relabeled = targets.clone();
        relabeled[1].inode += 1;
        check(&inventory, &rules, claims(&relabeled), claims(&relabeled)).unwrap();
        let mut zero = targets.clone();
        zero[1].inode = 0;
        assert!(check(&inventory, &rules, claims(&zero), claims(&zero)).is_err());
        for index in 0..2 {
            let mut bad = rules.clone();
            bad[index].mode = 0o140755; // socket disallowed by the live profile
            let mut same = targets.clone();
            same[index].mode = bad[index].mode;
            assert!(check(&inventory, &bad, claims(&same), claims(&same)).is_err());
        }
        let mut bad = rules.clone();
        bad[0].mode = 0o040755;
        let mut same = targets.clone();
        same[0].mode = bad[0].mode;
        assert!(check(&inventory, &bad, claims(&same), claims(&same)).is_err());
        let mut bad = rules.clone();
        bad[1].rdev_minor = 1;
        let mut same = targets.clone();
        same[1].rdev_minor = 1;
        assert!(check(&inventory, &bad, claims(&same), claims(&same)).is_err());
        // Character-device metadata is permitted in the existing narrow
        // live profile, with independently specified rdev and target mode.
        bad[1].mode = 0o020444;
        same[1].mode = bad[1].mode;
        check(&inventory, &bad, claims(&same), claims(&same)).unwrap();
        let duplicate = [targets[0].clone(), targets[0].clone()];
        let duplicate_rules = [rules[0].clone(), rules[0].clone()];
        let extra = [targets[0].clone(), targets[1].clone(), targets[1].clone()];
        assert!(
            check(
                &inventory,
                &duplicate_rules,
                claims(&targets),
                claims(&targets)
            )
            .is_err()
        );
        assert!(check(&inventory, &rules[..1], claims(&targets), claims(&targets)).is_err());
        for bad in [&duplicate[..], &extra[..], &targets[..1]] {
            assert!(check(&inventory, &rules, claims(bad), claims(&targets)).is_err());
            assert!(check(&inventory, &rules, claims(&targets), claims(bad)).is_err());
        }
        for bad in [
            NtsMountTargetClaims {
                namespace: 78,
                ..claims(&targets)
            },
            NtsMountTargetClaims {
                root_id: CHILD,
                ..claims(&targets)
            },
        ] {
            assert!(check(&inventory, &rules, bad, claims(&targets)).is_err());
            assert!(check(&inventory, &rules, claims(&targets), bad).is_err());
        }
    }

    #[test]
    fn native_nts_mount_inventory_rejects_extra_missing_alias_and_changed_flags() {
        let f = vec![
            fixture(ROOT, ROOT, 0, 0, "/"),
            fixture(CHILD, ROOT, 1, 0, "/dev"),
        ];
        let expected = [spec(ROOT, ROOT, "/"), spec(CHILD, ROOT, "/dev")];
        let ids = complete(&[ROOT, CHILD]);
        let ns = ns_info(2);
        let first = NtsMountInventory::check(ns, ROOT, &ids, &f, &expected).unwrap();
        first.recheck(&first).unwrap();
        assert!(NtsMountInventory::check(ns_info(3), ROOT, &ids, &f, &expected).is_err());
        assert!(decode_namespace_info(&[0; 16], 77).is_err());
        // Even an erroneous supplied plan for a writable root is refused.
        let mut writable = f.clone();
        put64(&mut writable[0], 64, 6);
        let mut wrong_plan = expected.clone();
        wrong_plan[0].attributes = 6;
        assert!(NtsMountInventory::check(ns, ROOT, &ids, &writable, &wrong_plan).is_err());
        // A hidden parent cannot claim a legacy ID already used by a visible mount.
        let external = UNIQUE_OFFSET + 10;
        let invalid = vec![fixture(ROOT, external, 0, 1, "/"), f[1].clone()];
        let mut wrong_plan = expected.clone();
        wrong_plan[0].parent_id = external;
        assert!(NtsMountInventory::check(ns, ROOT, &ids, &invalid, &wrong_plan).is_err());
        assert!(
            NtsMountInventory::check(ns, ROOT, &complete(&[ROOT]), &f[..1], &expected).is_err()
        );
        assert!(NtsMountInventory::check(ns, ROOT, &ids, &f, &expected[..1]).is_err());
        assert!(
            NtsMountInventory::check(
                ns,
                ROOT,
                &ids,
                &f,
                &[expected[0].clone(), spec(CHILD, ROOT, "/proc")]
            )
            .is_err()
        );
        let other_f = vec![f[0].clone(), fixture(CHILD, ROOT, 2, 0, "/dev")];
        let second = NtsMountInventory::check(ns, ROOT, &ids, &other_f, &expected).unwrap();
        assert!(first.recheck(&second).is_err());
        let bad = vec![f[0].clone(), fixture(CHILD, ROOT, 1, 1, "/dev")];
        assert!(NtsMountInventory::check(ns, ROOT, &ids, &bad, &expected).is_err());
        let stacked = vec![f[0].clone(), fixture(CHILD, ROOT, 1, 0, "/")];
        assert!(
            NtsMountInventory::check(
                ns,
                ROOT,
                &ids,
                &stacked,
                &[expected[0].clone(), spec(CHILD, ROOT, "/")]
            )
            .is_err()
        );
        let mut changed = f.clone();
        put64(&mut changed[1], 64, 6);
        assert!(NtsMountInventory::check(ns, ROOT, &ids, &changed, &expected).is_err());
    }
}
