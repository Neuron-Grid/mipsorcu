//! Independently pinned, complete *proposed* immutable GNU/Linux runtime
//! tree for the NTS collector. This is a strict manifest, not a loader,
//! filesystem observation, or execution/UTC authority. A separate held
//! rootfs observer must check the entire tree and all mount boundaries,
//! and a trusted creator must exclude writable aliases in other namespaces
//! and open writers. ELF dependency/loader qualification is separate.

pub mod argv;
pub mod elf;
pub mod gate_audit;
pub mod mounts;
pub mod observer;
#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod pipe_metadata;

use super::{NTS_GROUP, NTS_PASSWD, NtsCollectorError, NtsCollectorPlan, PinnedNtsCollector, pin};
use crate::native_nts_transport::{EMPTY_RESOLV_CONF, FILES_ONLY_NSSWITCH};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

type Checked<T> = Result<T, NtsCollectorError>;
const BAD: NtsCollectorError = NtsCollectorError::InvalidPin;
const MAX_MANIFEST_BYTES: usize = 128 * 1024;
const MAX_ENTRIES: usize = 512;
const MAX_PATH: usize = 160;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
pub enum NtsRuntimeArch {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
}
impl NtsRuntimeArch {
    pub fn interpreter(self) -> &'static str {
        match self {
            Self::X86_64 => "/lib64/ld-linux-x86-64.so.2",
            Self::Aarch64 => "/lib/ld-linux-aarch64.so.1",
        }
    }
    pub fn library_dir(self) -> &'static str {
        match self {
            Self::X86_64 => "/lib/x86_64-linux-gnu/",
            Self::Aarch64 => "/lib/aarch64-linux-gnu/",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    version: u32,
    purpose: String,
    collector_sha3: String,
    architecture: NtsRuntimeArch,
    collector_root: String,
    entries: Vec<EntryWire>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EntryWire {
    Directory {
        path: String,
    },
    File {
        path: String,
        mode: u32,
        bytes: u64,
        sha3: String,
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NtsRuntimeEntryKind {
    Directory,
    File {
        mode: u32,
        bytes: u64,
        sha3: [u8; 32],
    },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtsRuntimeEntry {
    path: String,
    kind: NtsRuntimeEntryKind,
}
impl NtsRuntimeEntry {
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn kind(&self) -> &NtsRuntimeEntryKind {
        &self.kind
    }
}
pub struct PinnedNtsRuntimeManifest {
    digest: [u8; 32],
    collector_digest: [u8; 32],
    arch: NtsRuntimeArch,
    collector_root: String,
    entries: Vec<NtsRuntimeEntry>,
}

fn path_valid(path: &str) -> bool {
    path == "/"
        || (path.len() <= MAX_PATH
            && path.starts_with('/')
            && path[1..].split('/').all(|p| {
                !p.is_empty()
                    && p != "."
                    && p != ".."
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            }))
}
fn parent(path: &str) -> Option<&str> {
    if path == "/" {
        return None;
    }
    let (p, _) = path.rsplit_once('/')?;
    Some(if p.is_empty() { "/" } else { p })
}
fn add_ancestors(dirs: &mut BTreeSet<String>, path: &str) {
    let mut next = parent(path);
    while let Some(p) = next {
        dirs.insert(p.to_owned());
        next = parent(p);
    }
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha3_256::digest(bytes).into()
}
fn canonical_hash(text: &str) -> Checked<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BAD);
    }
    pin(text)
}
fn soname(name: &str) -> bool {
    // A single ordinary filename, not a path, dynamic substitution,
    // hwcaps directory, RPATH or RUNPATH. ELF tags still need validation.
    name.starts_with("lib")
        && name.contains(".so.")
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !name.contains("..")
        && !name.ends_with('.')
}

#[derive(Clone)]
struct FixedFile {
    mode: u32,
    digest: [u8; 32],
    exact_size: Option<u64>,
    max: u64,
}
impl FixedFile {
    fn known(bytes: &[u8]) -> Self {
        Self {
            mode: 0o444,
            digest: hash(bytes),
            exact_size: Some(bytes.len() as u64),
            max: MAX_FILE,
        }
    }
    fn pinned(mode: u32, digest: [u8; 32], max: u64) -> Self {
        Self {
            mode,
            digest,
            exact_size: None,
            max,
        }
    }
    fn matches(&self, mode: u32, bytes: u64, digest: [u8; 32]) -> bool {
        mode == self.mode
            && digest == self.digest
            && bytes <= self.max
            && self.exact_size.map_or(bytes > 0, |n| n == bytes)
    }
}
fn fixed_files(
    collector: &PinnedNtsCollector,
    plan: &NtsCollectorPlan,
    root: &str,
) -> Checked<BTreeMap<String, FixedFile>> {
    // Reject a root that could overlap the fixed lib/etc/virtual mounts,
    // or place a writable cmd alias within a dynamic search directory.
    if !path_valid(root)
        || root == "/"
        || [
            "/etc", "/lib", "/lib64", "/usr", "/proc", "/dev", "/sys", "/run", "/tmp",
        ]
        .iter()
        .any(|p| root == *p || root.starts_with(&format!("{p}/")))
    {
        return Err(BAD);
    }
    let mut files = BTreeMap::new();
    let mut add = |path: String, file: FixedFile| -> Checked<()> {
        if !path_valid(&path) || files.insert(path, file).is_some() {
            return Err(BAD);
        }
        Ok(())
    };
    add(
        format!("{root}/chronyd"),
        FixedFile::pinned(0o555, plan.chronyd_sha3, MAX_FILE),
    )?;
    add(
        format!("{root}/chronyc"),
        FixedFile::pinned(0o555, plan.chronyc_sha3, MAX_FILE),
    )?;
    add(
        format!("{root}/chrony.conf"),
        FixedFile::known(plan.config().as_bytes()),
    )?;
    for (i, op) in collector.operators().iter().enumerate() {
        add(
            plan.certificate_paths()[i].clone(),
            FixedFile::pinned(
                0o444,
                op.certificate_set_sha3,
                super::MAX_CERTIFICATE_BYTES as u64,
            ),
        )?;
    }
    for (name, contents) in [
        ("/etc/hosts", plan.hosts()),
        ("/etc/passwd", NTS_PASSWD),
        ("/etc/group", NTS_GROUP),
        ("/etc/nsswitch.conf", FILES_ONLY_NSSWITCH),
        ("/etc/resolv.conf", EMPTY_RESOLV_CONF),
        ("/etc/gnutls/config", ""),
    ] {
        add(name.to_owned(), FixedFile::known(contents.as_bytes()))?;
    }
    Ok(files)
}

impl PinnedNtsRuntimeManifest {
    /// A separately supplied pin selects exact manifest bytes. This
    /// dynamic baseline deliberately disallows symlinks, linker cache,
    /// preload, arbitrary config, hwcaps alternatives, and arbitrary
    /// library paths. It may conservatively reject some distro layouts;
    /// qualification must build a fixed isolated root, never copy a
    /// host's mutable library/search path or auto-accept observations.
    pub fn parse(
        bytes: &[u8],
        expected: [u8; 32],
        collector: &PinnedNtsCollector,
        plan: &NtsCollectorPlan,
    ) -> Checked<Self> {
        if bytes.is_empty()
            || bytes.len() > MAX_MANIFEST_BYTES
            || expected == [0; 32]
            || expected == *collector.digest()
            || hash(bytes) != expected
            || collector.digest() != plan.authority_digest()
        {
            return Err(BAD);
        }
        let raw: Descriptor =
            serde_json::from_value(crate::strict_json::parse_strict_json(bytes).map_err(|_| BAD)?)
                .map_err(|_| BAD)?;
        let root = plan.command_dir().strip_suffix("/cmd").ok_or(BAD)?;
        if raw.version != 1
            || raw.purpose != "native_nts_immutable_runtime"
            || canonical_hash(&raw.collector_sha3)? != *collector.digest()
            || raw.collector_root != root
            || raw.entries.is_empty()
            || raw.entries.len() > MAX_ENTRIES
        {
            return Err(BAD);
        }
        let required = fixed_files(collector, plan, root)?;
        let mut seen_fixed = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        let mut expected_dirs = BTreeSet::from([
            "/".to_owned(),
            "/dev".to_owned(),
            "/proc".to_owned(),
            plan.command_dir().to_owned(),
        ]);
        add_ancestors(&mut expected_dirs, plan.command_dir());
        let mut interpreter = false;
        let mut libraries = BTreeSet::new();
        let mut entries: Vec<NtsRuntimeEntry> = Vec::with_capacity(raw.entries.len());
        let mut total = 0u64;
        for entry in raw.entries {
            let (path, kind) = match entry {
                EntryWire::Directory { path } => {
                    dirs.insert(path.clone());
                    (path, NtsRuntimeEntryKind::Directory)
                }
                EntryWire::File {
                    path,
                    mode,
                    bytes,
                    sha3,
                } => {
                    let sha3 = canonical_hash(&sha3)?;
                    total = total
                        .checked_add(bytes)
                        .filter(|n| *n <= MAX_TOTAL)
                        .ok_or(BAD)?;
                    if let Some(file) = required.get(&path) {
                        if !file.matches(mode, bytes, sha3) || !seen_fixed.insert(path.clone()) {
                            return Err(BAD);
                        }
                    } else if path == raw.architecture.interpreter() {
                        if interpreter || mode != 0o555 || !(1..=MAX_FILE).contains(&bytes) {
                            return Err(BAD);
                        }
                        interpreter = true;
                    } else if let Some(name) = path.strip_prefix(raw.architecture.library_dir()) {
                        if !soname(name)
                            || mode != 0o444
                            || !(1..=MAX_FILE).contains(&bytes)
                            || !libraries.insert(name.to_owned())
                        {
                            return Err(BAD);
                        }
                    } else {
                        return Err(BAD);
                    }
                    add_ancestors(&mut expected_dirs, &path);
                    (path, NtsRuntimeEntryKind::File { mode, bytes, sha3 })
                }
            };
            if !path_valid(&path)
                || entries
                    .last()
                    .is_some_and(|e| e.path.as_str() >= path.as_str())
            {
                return Err(BAD);
            }
            entries.push(NtsRuntimeEntry { path, kind });
        }
        if dirs != expected_dirs
            || seen_fixed.len() != required.len()
            || !interpreter
            || !libraries.contains("libc.so.6")
            || !libraries.contains("libgnutls.so.30")
        {
            return Err(BAD);
        }
        Ok(Self {
            digest: expected,
            collector_digest: *collector.digest(),
            arch: raw.architecture,
            collector_root: raw.collector_root,
            entries,
        })
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn collector_digest(&self) -> &[u8; 32] {
        &self.collector_digest
    }
    pub fn architecture(&self) -> NtsRuntimeArch {
        self.arch
    }
    pub fn collector_root(&self) -> &str {
        &self.collector_root
    }
    pub fn entries(&self) -> &[NtsRuntimeEntry] {
        &self.entries
    }
    /// Presented bytes only. A live observer must establish that these
    /// exact bytes came from the original opened file and that the entire
    /// tree is present and immutable. A successful check does not emit
    /// a trusted runtime object or grant any permission to execute.
    pub fn check_file_bytes(&self, path: &str, mode: u32, bytes: &[u8]) -> Checked<()> {
        let index = self
            .entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .map_err(|_| BAD)?;
        match &self.entries[index].kind {
            NtsRuntimeEntryKind::File {
                mode: expected,
                bytes: len,
                sha3,
            } if mode == *expected
                && u64::try_from(bytes.len()).ok() == Some(*len)
                && hash(bytes) == *sha3 =>
            {
                Ok(())
            }
            _ => Err(BAD),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_nts_collector::{NtsOperator, PinnedNtsPeerEnrollment};
    use serde_json::{Value, json};
    use std::path::Path;
    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub(super) fn fixture() -> (PinnedNtsCollector, NtsCollectorPlan) {
        let collector = PinnedNtsCollector {
            digest: [1; 32],
            chronyd_sha3: hash(b"daemon"),
            chronyc_sha3: hash(b"client"),
            enrollment: PinnedNtsPeerEnrollment {
                digest: [2; 32],
                operators: std::array::from_fn(|i| NtsOperator {
                    operator_id: format!("o{i}"),
                    ke_hostname: format!("a{i}.example"),
                    ntp_hostname: format!("a{i}.example"),
                    ke_endpoint: format!("192.0.2.{}:4460", i + 1).parse().unwrap(),
                    ntp_endpoint: format!("192.0.2.{}:123", i + 1).parse().unwrap(),
                    certificate_set_sha3: hash(&[i as u8]),
                    leaf_spki_sha3: [i as u8 + 8; 32],
                }),
            },
        };
        let plan = collector.plan(Path::new("/private/nts")).unwrap();
        (collector, plan)
    }
    pub(super) fn good(c: &PinnedNtsCollector, p: &NtsCollectorPlan) -> Value {
        let root = "/private/nts";
        let arch = NtsRuntimeArch::Aarch64;
        let mut entries = BTreeMap::new();
        let mut dirs = BTreeSet::from([
            "/".to_owned(),
            "/dev".to_owned(),
            "/proc".to_owned(),
            p.command_dir().to_owned(),
        ]);
        add_ancestors(&mut dirs, p.command_dir());
        for (path, f) in fixed_files(c, p, root).unwrap() {
            add_ancestors(&mut dirs, &path);
            let size =
                f.exact_size
                    .unwrap_or(if path.ends_with("chronyd") || path.ends_with("chronyc") {
                        6
                    } else {
                        1
                    });
            entries.insert(
                path.clone(),
                json!({"kind":"file","path":path,"mode":f.mode,"bytes":size,"sha3":hex(f.digest)}),
            );
        }
        for (path, mode) in [
            (arch.interpreter().to_owned(), 0o555),
            (format!("{}libc.so.6", arch.library_dir()), 0o444),
            (format!("{}libgnutls.so.30", arch.library_dir()), 0o444),
        ] {
            add_ancestors(&mut dirs, &path);
            entries.insert(
                path.clone(),
                json!({"kind":"file","path":path,"mode":mode,"bytes":1,"sha3":hex(hash(b"x"))}),
            );
        }
        for path in dirs {
            entries.insert(path.clone(), json!({"kind":"directory","path":path}));
        }
        json!({"version":1,"purpose":"native_nts_immutable_runtime","collector_sha3":hex(*c.digest()),"architecture":"aarch64","collector_root":root,"entries":entries.into_values().collect::<Vec<_>>()})
    }
    fn parse(
        v: &Value,
        c: &PinnedNtsCollector,
        p: &NtsCollectorPlan,
    ) -> Checked<PinnedNtsRuntimeManifest> {
        let b = serde_json::to_vec(v).unwrap();
        PinnedNtsRuntimeManifest::parse(&b, hash(&b), c, p)
    }
    fn index(v: &Value, path: &str) -> usize {
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .position(|e| e["path"] == path)
            .unwrap()
    }
    #[test]
    fn strict_runtime_manifest_requires_entire_fixed_tree() {
        let (c, p) = fixture();
        let good = good(&c, &p);
        let m = parse(&good, &c, &p).unwrap();
        assert_eq!(m.architecture(), NtsRuntimeArch::Aarch64);
        assert_eq!(m.collector_digest(), c.digest());
        assert!(
            m.check_file_bytes("/private/nts/chronyd", 0o555, b"daemon")
                .is_ok()
        );
        assert!(
            m.check_file_bytes("/private/nts/chronyd", 0o555, b"client")
                .is_err()
        );
        assert!(m.check_file_bytes("/etc/gnutls/config", 0o444, b"").is_ok());
        let mut bad = good.clone();
        bad["collector_sha3"] = json!("a1".repeat(32));
        assert!(parse(&bad, &c, &p).is_err());
        let mut bad = good.clone();
        bad["collector_root"] = json!("/etc/nts");
        assert!(parse(&bad, &c, &p).is_err());
        let mut bad = good.clone();
        bad["architecture"] = json!("x86_64");
        assert!(parse(&bad, &c, &p).is_err());
        for path in [
            "/",
            "/proc",
            "/private/nts/cmd",
            "/etc/nsswitch.conf",
            "/etc/gnutls/config",
            "/lib/ld-linux-aarch64.so.1",
            "/lib/aarch64-linux-gnu/libc.so.6",
        ] {
            let mut bad = good.clone();
            let i = index(&bad, path);
            bad["entries"].as_array_mut().unwrap().remove(i);
            assert!(parse(&bad, &c, &p).is_err(), "{path}");
        }
        for path in [
            "/etc/ld.so.preload",
            "/etc/ld.so.cache",
            "/private/nts/cmd/libevil.so.1",
            "/lib/aarch64-linux-gnu/glibc-hwcaps/foo/libc.so.6",
            "/lib/aarch64-linux-gnu/../libevil.so.1",
        ] {
            let mut bad = good.clone();
            let e = bad["entries"].as_array_mut().unwrap();
            e.push(json!({"kind":"file","path":path,"mode":292,"bytes":1,"sha3":hex(hash(b"x"))}));
            e.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
            assert!(parse(&bad, &c, &p).is_err(), "{path}");
        }
        let mut bad = good.clone();
        let i = index(&bad, "/private/nts/chronyd");
        bad["entries"][i]["mode"] = json!(0o755);
        assert!(parse(&bad, &c, &p).is_err());
        let mut bad = good.clone();
        let i = index(&bad, "/etc/hosts");
        bad["entries"][i]["sha3"] = json!("a1".repeat(32));
        assert!(parse(&bad, &c, &p).is_err());
        let mut bad = good.clone();
        let i = index(&bad, "/lib/ld-linux-aarch64.so.1");
        bad["entries"][i] =
            json!({"kind":"symlink","path":"/lib/ld-linux-aarch64.so.1","target":"elsewhere"});
        assert!(parse(&bad, &c, &p).is_err());
        let mut bad = good.clone();
        bad["entries"].as_array_mut().unwrap().swap(0, 1);
        assert!(parse(&bad, &c, &p).is_err());
        let encoded = serde_json::to_string(&good).unwrap();
        let duplicate = encoded.replacen(
            "\"kind\":\"directory\"",
            "\"kind\":\"file\",\"kind\":\"directory\"",
            1,
        );
        assert_ne!(duplicate, encoded);
        assert!(
            PinnedNtsRuntimeManifest::parse(
                duplicate.as_bytes(),
                hash(duplicate.as_bytes()),
                &c,
                &p
            )
            .is_err()
        );
        let trailing = format!("{encoded}{{}}");
        assert!(
            PinnedNtsRuntimeManifest::parse(trailing.as_bytes(), hash(trailing.as_bytes()), &c, &p)
                .is_err()
        );
    }
}
