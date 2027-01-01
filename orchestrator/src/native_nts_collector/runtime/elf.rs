//! Narrow ELF64 little-endian GNU/Linux dependency inspection.
//! No dynamic linker or binary is executed. Program headers and dynamic
//! entries are parsed from presented, separately pinned bytes. This does
//! not emulate ld.so resolution, validate all relocations/symbols, or
//! exclude indirect runtime loads. No launch/UTC authority is emitted.

use super::{
    BAD, Checked, MAX_FILE, NtsRuntimeArch, NtsRuntimeEntryKind, PinnedNtsRuntimeManifest, soname,
};
use std::collections::{BTreeMap, BTreeSet};

const ELF_HEADER: usize = 64;
const PROGRAM_HEADER: usize = 56;
const MAX_PH: usize = 128;
const MAX_DYN: usize = 256;
const MAX_STRINGS: u64 = 1024 * 1024;
const MAX_NEEDED: usize = 128;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;
// This narrow profile is for a separately qualified 4 KiB host page size.
// Do not infer the actual page size from the ELF or architecture alone.
const DECLARATION_PAGE_SIZE: u64 = 4096;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

fn region(bytes: &[u8], offset: u64, len: u64) -> Checked<&[u8]> {
    let end = offset.checked_add(len).ok_or(BAD)?;
    let a = usize::try_from(offset).map_err(|_| BAD)?;
    let b = usize::try_from(end).map_err(|_| BAD)?;
    bytes.get(a..b).ok_or(BAD)
}
fn u16_at(bytes: &[u8], off: usize) -> Checked<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(off..off.checked_add(2).ok_or(BAD)?)
            .ok_or(BAD)?
            .try_into()
            .map_err(|_| BAD)?,
    ))
}
fn u32_at(bytes: &[u8], off: usize) -> Checked<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(off..off.checked_add(4).ok_or(BAD)?)
            .ok_or(BAD)?
            .try_into()
            .map_err(|_| BAD)?,
    ))
}
fn u64_at(bytes: &[u8], off: usize) -> Checked<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(off..off.checked_add(8).ok_or(BAD)?)
            .ok_or(BAD)?
            .try_into()
            .map_err(|_| BAD)?,
    ))
}

#[derive(Clone, Copy)]
struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}
impl Segment {
    fn read(raw: &[u8]) -> Checked<Self> {
        Ok(Self {
            kind: u32_at(raw, 0)?,
            flags: u32_at(raw, 4)?,
            offset: u64_at(raw, 8)?,
            vaddr: u64_at(raw, 16)?,
            filesz: u64_at(raw, 32)?,
            memsz: u64_at(raw, 40)?,
            align: u64_at(raw, 48)?,
        })
    }
    fn contains_file(self, va: u64, len: u64) -> Option<u64> {
        let delta = va.checked_sub(self.vaddr)?;
        if delta.checked_add(len)? > self.filesz {
            return None;
        }
        self.offset.checked_add(delta)
    }
}
fn page_start(value: u64) -> u64 {
    value & !(DECLARATION_PAGE_SIZE - 1)
}
fn page_end(value: u64) -> Checked<u64> {
    Ok(page_start(
        value.checked_add(DECLARATION_PAGE_SIZE - 1).ok_or(BAD)?,
    ))
}
fn phdr_virtual_address(loads: &[Segment], offset: u64, len: u64) -> Checked<u64> {
    // Linux derives AT_PHDR from any PT_LOAD containing e_phoff, even
    // when the rest of the table is not in that load. Require exactly
    // one such load, containing the COMPLETE file-backed table.
    let mut candidates = loads.iter().filter_map(|s| {
        let delta = offset.checked_sub(s.offset)?;
        (delta < s.filesz).then_some((*s, delta))
    });
    let (s, delta) = candidates.next().ok_or(BAD)?;
    if candidates.next().is_some() || delta.checked_add(len).ok_or(BAD)? > s.filesz {
        return Err(BAD);
    }
    s.vaddr.checked_add(delta).ok_or(BAD)
}
fn mapped_file(loads: &[Segment], va: u64, len: u64) -> Checked<u64> {
    let mut matches = loads.iter().filter_map(|s| s.contains_file(va, len));
    let first = matches.next().ok_or(BAD)?;
    if matches.next().is_some() {
        return Err(BAD);
    }
    Ok(first)
}
fn set_once<T>(slot: &mut Option<T>, val: T) -> Checked<()> {
    if slot.replace(val).is_some() {
        return Err(BAD);
    }
    Ok(())
}
fn loader_basename(arch: NtsRuntimeArch) -> &'static str {
    match arch {
        NtsRuntimeArch::X86_64 => "ld-linux-x86-64.so.2",
        NtsRuntimeArch::Aarch64 => "ld-linux-aarch64.so.1",
    }
}
fn dependency_name(arch: NtsRuntimeArch, s: &str) -> bool {
    soname(s) || s == loader_basename(arch)
}
fn cstr_at(strings: &[u8], offset: u64) -> Checked<&str> {
    let tail = strings
        .get(usize::try_from(offset).map_err(|_| BAD)?..)
        .ok_or(BAD)?;
    let end = tail.iter().take(129).position(|&b| b == 0).ok_or(BAD)?;
    if end == 0 {
        return Err(BAD);
    }
    std::str::from_utf8(&tail[..end]).map_err(|_| BAD)
}
#[derive(Debug, Clone, Eq, PartialEq)]
struct ElfInfo {
    elf_type: u16,
    phdr_present: bool,
    interpreter: Option<String>,
    soname: Option<String>,
    needed: Vec<String>,
}
fn inspect(arch: NtsRuntimeArch, bytes: &[u8]) -> Checked<ElfInfo> {
    if bytes.len() < ELF_HEADER
        || bytes.len() as u64 > MAX_FILE
        || bytes.get(..7) != Some(b"\x7fELF\x02\x01\x01")
        || !matches!(bytes[7], 0 | 3)
        || bytes[8..16].iter().any(|b| *b != 0)
        || u32_at(bytes, 20)? != 1
        || u32_at(bytes, 48)? != 0
        || usize::from(u16_at(bytes, 52)?) != ELF_HEADER
        || usize::from(u16_at(bytes, 54)?) != PROGRAM_HEADER
    {
        return Err(BAD);
    }
    let elf_type = u16_at(bytes, 16)?;
    let machine = u16_at(bytes, 18)?;
    if !matches!(elf_type, 2 | 3)
        || machine
            != match arch {
                NtsRuntimeArch::X86_64 => 62,
                NtsRuntimeArch::Aarch64 => 183,
            }
    {
        return Err(BAD);
    }
    let entry = u64_at(bytes, 24)?;
    let phoff = u64_at(bytes, 32)?;
    let phnum = usize::from(u16_at(bytes, 56)?);
    if phoff < ELF_HEADER as u64 || phoff % 8 != 0 || !(1..=MAX_PH).contains(&phnum) {
        return Err(BAD);
    }
    let phlen = (phnum * PROGRAM_HEADER) as u64;
    let ph = region(bytes, phoff, phlen)?;
    let mut loads = Vec::new();
    let mut interp = None;
    let mut dynamic = None;
    let mut stack = false;
    let mut phdr = None;
    let mut property = None;
    let mut previous_page_end = None;
    for raw in ph.chunks_exact(PROGRAM_HEADER) {
        let s = Segment::read(raw)?;
        if s.kind == 0 {
            continue;
        }
        // Restrict to known generic/GNU segments in this initial profile.
        if !matches!(s.kind, 1 | 2 | 3 | 4 | 6 | 7 | 0x6474_e550..=0x6474_e554)
            || s.flags & !7 != 0
            || s.filesz > s.memsz
            || s.vaddr.checked_add(s.memsz).is_none()
            || (s.align > 1 && (!s.align.is_power_of_two() || s.align > 2 * 1024 * 1024))
        {
            return Err(BAD);
        }
        region(bytes, s.offset, s.filesz)?;
        match s.kind {
            PT_LOAD => {
                // Both kernel and ld.so round mappings to pages. Byte
                // disjoint segments can still replace the same page,
                // including BSS and metadata the inspector will parse.
                if s.memsz == 0
                    || s.flags & (PF_X | PF_W) == PF_X | PF_W
                    || s.align < DECLARATION_PAGE_SIZE
                    || s.offset % s.align != s.vaddr % s.align
                    || previous_page_end.is_some_and(|end| end > page_start(s.vaddr))
                {
                    return Err(BAD);
                }
                previous_page_end = Some(page_end(s.vaddr.checked_add(s.memsz).ok_or(BAD)?)?);
                loads.push(s);
            }
            PT_INTERP => {
                if !loads.is_empty() {
                    return Err(BAD);
                }
                set_once(&mut interp, s)?;
            }
            // glibc uses PT_PHDR for l_addr while scanning the main
            // object's program headers; it must precede PT_INTERP,
            // PT_DYNAMIC and PT_LOAD, and describe the actual mapping.
            PT_PHDR => {
                if interp.is_some() || dynamic.is_some() || !loads.is_empty() {
                    return Err(BAD);
                }
                set_once(&mut phdr, s)?;
            }
            PT_DYNAMIC => set_once(&mut dynamic, s)?,
            // A single property segment may follow PT_INTERP (ordinary
            // linkers do this). Linux uses the interpreter's property
            // segment for dynamic executables; glibc scans notes in
            // reverse order. Neither hardening behavior is certified.
            PT_GNU_PROPERTY => set_once(&mut property, s)?,
            PT_GNU_STACK => {
                if stack || s.flags & PF_X != 0 || s.filesz != 0 {
                    return Err(BAD);
                }
                stack = true;
            }
            _ => {}
        }
    }
    if loads.is_empty()
        || !stack
        || !loads.iter().any(|s| s.flags & PF_X != 0)
        || (entry != 0
            && !loads
                .iter()
                .any(|s| s.flags & PF_X != 0 && entry >= s.vaddr && entry - s.vaddr < s.filesz))
    {
        return Err(BAD);
    }
    let table_va = phdr_virtual_address(&loads, phoff, phlen)?;
    if let Some(s) = phdr
        && (s.offset != phoff
            || s.vaddr != table_va
            || s.filesz != phlen
            || s.memsz != phlen
            || mapped_file(&loads, s.vaddr, phlen)? != phoff)
    {
        return Err(BAD);
    }
    if let Some(s) = property
        && (s.filesz < 16
            || s.filesz != s.memsz
            || mapped_file(&loads, s.vaddr, s.filesz)? != s.offset)
    {
        return Err(BAD);
    }
    let interpreter = if let Some(s) = interp {
        if !(2..=160).contains(&s.filesz) || mapped_file(&loads, s.vaddr, s.filesz)? != s.offset {
            return Err(BAD);
        }
        let raw = region(bytes, s.offset, s.filesz)?;
        let value = raw.strip_suffix(&[0]).ok_or(BAD)?;
        if value.contains(&0) || value != arch.interpreter().as_bytes() || entry == 0 {
            return Err(BAD);
        }
        Some(arch.interpreter().to_owned())
    } else {
        None
    };
    let Some(dynseg) = dynamic else {
        if interpreter.is_some() {
            return Err(BAD);
        }
        return Ok(ElfInfo {
            elf_type,
            phdr_present: phdr.is_some(),
            interpreter,
            soname: None,
            needed: Vec::new(),
        });
    };
    if dynseg.filesz == 0
        || dynseg.filesz != dynseg.memsz
        || dynseg.filesz % 16 != 0
        || dynseg.filesz / 16 > MAX_DYN as u64
        || mapped_file(&loads, dynseg.vaddr, dynseg.filesz)? != dynseg.offset
    {
        return Err(BAD);
    }
    let data = region(bytes, dynseg.offset, dynseg.filesz)?;
    let mut seen = BTreeSet::new();
    let mut terminated = false;
    let mut needed_offsets = Vec::new();
    let mut name_offset = None;
    let mut strtab = None;
    let mut strsz = None;
    for d in data.chunks_exact(16) {
        let tag = u64_at(d, 0)?;
        let val = u64_at(d, 8)?;
        if tag == 0 {
            if val != 0 {
                return Err(BAD);
            }
            terminated = true;
            continue;
        }
        if terminated {
            return Err(BAD);
        }
        if tag != 1 && !seen.insert(tag) {
            return Err(BAD);
        }
        match tag {
            1 => {
                if needed_offsets.len() >= MAX_NEEDED {
                    return Err(BAD);
                }
                needed_offsets.push(val);
            }
            5 => set_once(&mut strtab, val)?,
            10 => set_once(&mut strsz, val)?,
            14 => set_once(&mut name_offset, val)?,
            // DT_FLAGS: only BIND_NOW and STATIC_TLS; no ORIGIN/TEXTREL.
            30 if val & !0x18 == 0 => {}
            // DT_FLAGS_1: NOW, NODELETE, INITFIRST, NOOPEN, PIE only.
            0x6fff_fffb if val & !(0x0800_0000 | 0x01 | 0x08 | 0x20 | 0x40) == 0 => {}
            // Generic relocation/symbol/init/fini metadata, no path tags.
            2..=4
            | 6..=9
            | 11..=13
            | 17..=21
            | 23..=28
            | 32..=37
            | 0x6fff_fef5..=0x6fff_fef7
            | 0x6fff_fff0
            | 0x6fff_fff9
            | 0x6fff_fffa
            | 0x6fff_fffc..=0x6fff_ffff => {}
            // AArch64 ABI non-path binding/hardening tags.
            0x7000_0001 | 0x7000_0003 | 0x7000_0005 if arch == NtsRuntimeArch::Aarch64 => {}
            // RPATH/RUNPATH, AUDIT/DEPAUDIT, CONFIG, FILTER/AUXILIARY,
            // TEXTREL, unknown extensions and disallowed flags fail closed.
            _ => return Err(BAD),
        }
    }
    if !terminated {
        return Err(BAD);
    }
    let va = strtab.ok_or(BAD)?;
    let len = strsz.ok_or(BAD)?;
    if !(1..=MAX_STRINGS).contains(&len) {
        return Err(BAD);
    }
    let strings = region(bytes, mapped_file(&loads, va, len)?, len)?;
    if strings.first() != Some(&0) || strings.last() != Some(&0) {
        return Err(BAD);
    }
    let soname = name_offset
        .map(|n| {
            let s = cstr_at(strings, n)?;
            if !dependency_name(arch, s) {
                return Err(BAD);
            }
            Ok(s.to_owned())
        })
        .transpose()?;
    let mut names = BTreeSet::new();
    let mut needed = Vec::new();
    for off in needed_offsets {
        let name = cstr_at(strings, off)?;
        if !dependency_name(arch, name) || !names.insert(name) {
            return Err(BAD);
        }
        needed.push(name.to_owned());
    }
    Ok(ElfInfo {
        elf_type,
        phdr_present: phdr.is_some(),
        interpreter,
        soname,
        needed,
    })
}

/// Caller presents all pinned ELF bytes, not arbitrary paths. The
/// immutable manifest's byte checks are repeated here. This remains
/// offline inspection; the actual files are not opened.
pub struct NtsElfInput<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}
/// Parsed dependency declarations and graph reachability, not an ld.so
/// resolution or an indirect-load exclusion proof. Any extra pinned
/// libraries must be independently justified before actual launch.
pub struct NtsElfClosureInspection {
    manifest_digest: [u8; 32],
    architecture: NtsRuntimeArch,
    referenced_libraries: Vec<String>,
    additional_pinned_libraries: Vec<String>,
}
impl NtsElfClosureInspection {
    /// Launch qualification must separately observe exactly this host
    /// page size. Inspection of the ELF cannot establish that fact.
    pub const fn required_page_size(&self) -> u64 {
        DECLARATION_PAGE_SIZE
    }
    pub fn manifest_digest(&self) -> &[u8; 32] {
        &self.manifest_digest
    }
    /// Architecture of the parsed ELF declarations, not the host machine.
    pub fn architecture(&self) -> NtsRuntimeArch {
        self.architecture
    }
    pub fn referenced_libraries(&self) -> &[String] {
        &self.referenced_libraries
    }
    pub fn additional_pinned_libraries(&self) -> &[String] {
        &self.additional_pinned_libraries
    }
}

impl PinnedNtsRuntimeManifest {
    /// Correlate a parsed manifest and its parser-issued ELF declaration
    /// report against separately fixed manifest and architecture pins.
    /// This does not establish the actual machine, page size, dynamic
    /// loader resolution, mutable filesystem state or launch authority.
    /// No gate or execution path is connected to this check.
    pub fn check_elf_declaration(
        &self,
        expected_manifest: [u8; 32],
        expected_architecture: NtsRuntimeArch,
        closure: &NtsElfClosureInspection,
    ) -> Checked<()> {
        if expected_manifest == [0; 32]
            || self.digest != expected_manifest
            || self.arch != expected_architecture
            || closure.manifest_digest != expected_manifest
            || closure.architecture != expected_architecture
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub fn inspect_elf_closure(
        &self,
        inputs: &[NtsElfInput<'_>],
    ) -> Checked<NtsElfClosureInspection> {
        let daemon = format!("{}/chronyd", self.collector_root);
        let monitor = format!("{}/chronyc", self.collector_root);
        let loader = self.arch.interpreter();
        let libdir = self.arch.library_dir();
        let expected: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                e.path == daemon
                    || e.path == monitor
                    || e.path == loader
                    || (e.path.starts_with(libdir)
                        && matches!(e.kind, NtsRuntimeEntryKind::File { .. }))
            })
            .collect();
        if inputs.len() != expected.len() {
            return Err(BAD);
        }
        let mut graph = BTreeMap::<String, ElfInfo>::new();
        for (input, entry) in inputs.iter().zip(expected) {
            if input.path != entry.path {
                return Err(BAD);
            }
            let NtsRuntimeEntryKind::File { mode, .. } = entry.kind else {
                return Err(BAD);
            };
            self.check_file_bytes(input.path, mode, input.bytes)?;
            let info = inspect(self.arch, input.bytes)?;
            if input.path == daemon || input.path == monitor {
                if mode != 0o555
                    || info.interpreter.as_deref() != Some(loader)
                    || (info.elf_type == 3 && !info.phdr_present)
                    || info.soname.is_some()
                    || info.needed.is_empty()
                {
                    return Err(BAD);
                }
            } else {
                let name = input.path.rsplit('/').next().ok_or(BAD)?;
                // ld.so ignores PT_INTERP when loading a DSO; libc.so.6
                // can itself have one. Only the same exact mapped path
                // (validated above) is accepted on a pinned mode-0444
                // non-loader DSO. No permission to execute it follows.
                let is_loader = input.path == loader;
                if info.elf_type != 3
                    || (is_loader && (mode != 0o555 || info.interpreter.is_some()))
                    || (!is_loader && mode != 0o444)
                    || info.soname.as_deref() != Some(name)
                {
                    return Err(BAD);
                }
            }
            if graph.insert(input.path.to_owned(), info).is_some() {
                return Err(BAD);
            }
        }
        resolve_graph(
            self.arch,
            &graph,
            &[daemon.as_str(), monitor.as_str(), loader],
        )
        .map(|(referenced, additional)| NtsElfClosureInspection {
            manifest_digest: self.digest,
            architecture: self.arch,
            referenced_libraries: referenced,
            additional_pinned_libraries: additional,
        })
    }
}
fn resolve_graph(
    arch: NtsRuntimeArch,
    graph: &BTreeMap<String, ElfInfo>,
    roots: &[&str],
) -> Checked<(Vec<String>, Vec<String>)> {
    let resolve = |name: &str| {
        if name == loader_basename(arch) {
            arch.interpreter().to_owned()
        } else {
            format!("{}{name}", arch.library_dir())
        }
    };
    // Every declared edge, including an additional runtime module, must
    // resolve within the same exact pinned manifest. No path substitutes.
    for info in graph.values() {
        for name in &info.needed {
            if !graph.contains_key(&resolve(name)) {
                return Err(BAD);
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut todo: Vec<String> = roots.iter().map(|s| (*s).to_owned()).collect();
    while let Some(path) = todo.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let entry = graph.get(&path).ok_or(BAD)?;
        todo.extend(entry.needed.iter().map(|s| resolve(s)));
    }
    let mut referenced = Vec::new();
    let mut additional = Vec::new();
    for path in graph.keys().filter(|s| s.starts_with(arch.library_dir())) {
        if seen.contains(path) {
            referenced.push(path.clone());
        } else {
            additional.push(path.clone());
        }
    }
    Ok((referenced, additional))
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::{NtsRuntimeEntry, NtsRuntimeEntryKind, hash};
    use super::*;
    fn put16(b: &mut [u8], off: usize, n: u16) {
        b[off..off + 2].copy_from_slice(&n.to_le_bytes());
    }
    fn put32(b: &mut [u8], off: usize, n: u32) {
        b[off..off + 4].copy_from_slice(&n.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, n: u64) {
        b[off..off + 8].copy_from_slice(&n.to_le_bytes());
    }
    fn segment(b: &mut [u8], index: usize, kind: u32, flags: u32, off: u64, size: u64) {
        let n = 64 + index * 56;
        put32(b, n, kind);
        put32(b, n + 4, flags);
        put64(b, n + 8, off);
        put64(b, n + 16, 0x400000 + off);
        put64(b, n + 32, size);
        put64(b, n + 40, size);
        put64(b, n + 48, if kind == PT_LOAD { 4096 } else { 1 });
    }
    // Minimal synthetic metadata only, never executed.
    fn fixture(
        arch: NtsRuntimeArch,
        interp: bool,
        soname: Option<&str>,
        needed: &[&str],
    ) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, 3);
        put16(
            &mut b,
            18,
            if arch == NtsRuntimeArch::Aarch64 {
                183
            } else {
                62
            },
        );
        put32(&mut b, 20, 1);
        put64(&mut b, 24, if interp { 0x400040 } else { 0 });
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        let phnum = if interp { 5 } else { 3 };
        put16(&mut b, 56, phnum);
        let base = if interp { 2 } else { 0 };
        segment(&mut b, base, PT_LOAD, 5, 0, 4096);
        let mut names = vec![0u8];
        let mut dyns = Vec::new();
        for name in needed {
            let off = names.len() as u64;
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            dyns.push((1u64, off));
        }
        if let Some(name) = soname {
            let off = names.len() as u64;
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            dyns.push((14, off));
        }
        dyns.extend([(5, 0x400000 + 1024), (10, names.len() as u64), (0, 0)]);
        segment(
            &mut b,
            base + 1,
            PT_DYNAMIC,
            4,
            512,
            (dyns.len() * 16) as u64,
        );
        for (i, (tag, val)) in dyns.into_iter().enumerate() {
            put64(&mut b, 512 + 16 * i, tag);
            put64(&mut b, 520 + 16 * i, val);
        }
        b[1024..1024 + names.len()].copy_from_slice(&names);
        segment(&mut b, base + 2, PT_GNU_STACK, 6, 0, 0);
        if interp {
            let path = arch.interpreter().as_bytes();
            segment(&mut b, 0, PT_PHDR, 4, 64, u64::from(phnum) * 56);
            b[416..416 + path.len()].copy_from_slice(path);
            segment(&mut b, 1, PT_INTERP, 4, 416, (path.len() + 1) as u64);
        }
        b
    }
    #[test]
    fn elf_program_headers_and_dynamic_loader_declarations_are_strict() {
        let arch = NtsRuntimeArch::Aarch64;
        let good = fixture(arch, true, None, &["libc.so.6", "libgnutls.so.30"]);
        let info = inspect(arch, &good).unwrap();
        assert_eq!(info.interpreter.as_deref(), Some(arch.interpreter()));
        assert_eq!(info.needed, ["libc.so.6", "libgnutls.so.30"]);
        assert!(inspect(NtsRuntimeArch::X86_64, &good).is_err());
        for tag in [
            15,
            29,
            22,
            0x6fff_fefa,
            0x6fff_fefb,
            0x6fff_fefc,
            0x7fff_fffd,
            0x7fff_ffff,
            0x1234_5678,
        ] {
            let mut bad = good.clone();
            put64(&mut bad, 512, tag);
            assert!(inspect(arch, &bad).is_err(), "{tag:x}");
        }
        let mut bad = good.clone();
        put32(&mut bad, 64 + 4 * 56 + 4, 7);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        put32(&mut bad, 64 + 2 * 56 + 4, 7);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        put64(&mut bad, 32, u64::MAX - 8);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        put64(&mut bad, 520, u64::MAX);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        bad[416] = b'x';
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        for n in 0..56 {
            bad.swap(64 + n, 64 + 56 + n);
        }
        assert!(inspect(arch, &bad).is_err());

        let bad = fixture(arch, true, None, &["/lib/libc.so.6"]);
        assert!(inspect(arch, &bad).is_err());
        let bad = fixture(arch, true, None, &["libc.so.6", "libc.so.6"]);
        assert!(inspect(arch, &bad).is_err());
        // The source inspection also handles a loadable no-interpreter
        // object with DT_DYNAMIC and no NEEDED, without calling it safe static.
        let static_pie = fixture(arch, false, None, &[]);
        assert!(inspect(arch, &static_pie).unwrap().needed.is_empty());
    }
    #[test]
    fn program_header_table_requires_unique_complete_file_mapping_and_matching_phdr() {
        let arch = NtsRuntimeArch::Aarch64;
        let good = fixture(arch, true, None, &["libc.so.6"]);
        assert!(inspect(arch, &good).is_ok());
        for (field, value) in [(8, 72), (16, 0x400048), (32, 56), (40, 336)] {
            let mut bad = good.clone();
            put64(&mut bad, 64 + field, value);
            assert!(inspect(arch, &bad).is_err(), "PHDR field {field}");
        }
        // A PHDR that occurs after the INTERP would compute the load
        // bias too late when glibc interprets the main object.
        let mut bad = good.clone();
        for n in 0..56 {
            bad.swap(64 + n, 120 + n);
        }
        assert!(inspect(arch, &bad).is_err());

        // A DYNAMIC header before PHDR also uses l_addr too early.
        let mut bad = good.clone();
        let dynamic = bad[232..288].to_vec();
        bad.copy_within(64..232, 120);
        bad[64..120].copy_from_slice(&dynamic);
        assert!(inspect(arch, &bad).is_err());

        // Two disjoint virtual loads both contain e_phoff in the file.
        // The Linux AT_PHDR selection would otherwise choose the last.
        let mut bad = fixture(arch, false, Some("libc.so.6"), &[]);
        put16(&mut bad, 56, 4);
        // Insert second load immediately after first, shifting DYNAMIC/STACK.
        bad.copy_within(120..232, 176);
        segment(&mut bad, 1, PT_LOAD, 4, 0, 4096);
        put64(&mut bad, 120 + 16, 0x401000);
        assert!(inspect(arch, &bad).is_err());
        // Table starts just before the end of a file-backed load but
        // extends beyond it. Keep other metadata within file length;
        // the incomplete table itself must be rejected.
        let seg = Segment {
            kind: PT_LOAD,
            flags: 4,
            offset: 0,
            vaddr: 0x400000,
            filesz: 128,
            memsz: 4096,
            align: 4096,
        };
        assert!(phdr_virtual_address(&[seg], 64, 168).is_err());
    }

    #[test]
    fn load_pages_and_dynamic_file_extent_are_unambiguous() {
        let arch = NtsRuntimeArch::X86_64;
        let good = fixture(arch, true, None, &["libc.so.6"]);
        for alignment in [0, 1, 2048] {
            let mut bad = good.clone();
            put64(&mut bad, 64 + 2 * 56 + 48, alignment);
            assert!(inspect(arch, &bad).is_err());
        }
        let mut bad = good.clone();
        let dynamic = Segment::read(&bad[64 + 3 * 56..64 + 4 * 56]).unwrap();
        put64(&mut bad, 64 + 3 * 56 + 40, dynamic.memsz + 16);
        assert!(inspect(arch, &bad).is_err());

        // Add a byte-disjoint second segment on the same rounded page.
        // The first load maps enough bytes to include the metadata.
        let mut overlap = good.clone();
        put16(&mut overlap, 56, 6);
        put64(&mut overlap, 64 + 32, 6 * 56);
        put64(&mut overlap, 64 + 40, 6 * 56);
        put64(&mut overlap, 64 + 2 * 56 + 32, 2048);
        put64(&mut overlap, 64 + 2 * 56 + 40, 2048);
        segment(&mut overlap, 5, PT_LOAD, 6, 2048, 2048);
        assert!(inspect(arch, &overlap).is_err());
        // Correct disjoint page mapping is accepted; same declaration
        // but second segment uses a whole separate page and file extent.
        overlap.resize(8192, 0);
        segment(&mut overlap, 5, PT_LOAD, 6, 4096, 4096);
        assert!(inspect(arch, &overlap).is_ok());
        // BSS reaching into the next load's page is also ambiguous.
        put64(&mut overlap, 64 + 2 * 56 + 40, 4097);
        assert!(inspect(arch, &overlap).is_err());
    }

    #[test]
    fn gnu_property_segment_has_one_mapped_extent_without_claiming_hardening() {
        let arch = NtsRuntimeArch::Aarch64;
        let mut good = fixture(arch, true, None, &["libc.so.6"]);
        put16(&mut good, 56, 6);
        put64(&mut good, 64 + 32, 6 * 56);
        put64(&mut good, 64 + 40, 6 * 56);
        // Ordinary late property segment; no parsing of the note or
        // assertion of hardening is made by declaration inspection.
        segment(&mut good, 5, PT_GNU_PROPERTY, 4, 1536, 32);
        // Canonical GNU property note, without relying on its semantics.
        put32(&mut good, 1536, 4);
        put32(&mut good, 1540, 16);
        put32(&mut good, 1544, 5);
        good[1548..1552].copy_from_slice(b"GNU\0");
        put32(&mut good, 1552, 0xc000_0000);
        put32(&mut good, 1556, 4);
        put32(&mut good, 1560, 1);
        assert!(inspect(arch, &good).is_ok());
        let mut bad = good.clone();
        put64(&mut bad, 64 + 5 * 56 + 16, 0x400000 + 1552);
        assert!(inspect(arch, &bad).is_err());
        // DSO without an interpreter leaves room for duplicate property.
        let mut bad = fixture(arch, false, Some("libc.so.6"), &[]);
        put16(&mut bad, 56, 5);
        segment(&mut bad, 3, PT_GNU_PROPERTY, 4, 1536, 32);
        segment(&mut bad, 4, PT_GNU_PROPERTY, 4, 1600, 32);
        assert!(inspect(arch, &bad).is_err());
    }

    #[test]
    fn duplicate_interpreter_dynamic_and_string_tags_are_rejected() {
        let arch = NtsRuntimeArch::Aarch64;
        let good = fixture(arch, true, None, &["libc.so.6"]);
        let mut bad = good.clone();
        put16(&mut bad, 56, 6);
        put64(&mut bad, 64 + 32, 6 * 56);
        put64(&mut bad, 64 + 40, 6 * 56);
        // Duplicate INTERP before both loads, not merely wrongly ordered.
        bad.copy_within(176..344, 232);
        bad.copy_within(120..176, 176);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        put64(&mut bad, 120 + 16, 0x400000 + 417);
        assert!(inspect(arch, &bad).is_err());

        let mut bad = good.clone();
        put16(&mut bad, 56, 6);
        put64(&mut bad, 64 + 32, 6 * 56);
        put64(&mut bad, 64 + 40, 6 * 56);
        bad.copy_within(232..288, 344);
        assert!(inspect(arch, &bad).is_err());

        let mut bad = good.clone();
        put64(&mut bad, 512, 5);
        put64(&mut bad, 520, 0x400000 + 1024);
        assert!(inspect(arch, &bad).is_err());
        let mut bad = good.clone();
        let dynamic = Segment::read(&bad[232..288]).unwrap();
        put64(&mut bad, 232 + 32, dynamic.filesz + 16);
        put64(&mut bad, 232 + 40, dynamic.memsz + 16);
        let tail = 512 + dynamic.filesz as usize;
        put64(&mut bad, tail, 1);
        put64(&mut bad, tail + 8, 1);
        assert!(inspect(arch, &bad).is_err());
    }

    fn fixture_manifest(
        arch: NtsRuntimeArch,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> PinnedNtsRuntimeManifest {
        PinnedNtsRuntimeManifest {
            digest: [5; 32],
            collector_digest: [6; 32],
            arch,
            collector_root: "/private/nts".to_owned(),
            entries: files
                .iter()
                .map(|(path, bytes)| NtsRuntimeEntry {
                    path: path.clone(),
                    kind: NtsRuntimeEntryKind::File {
                        mode: if path.starts_with(arch.library_dir()) {
                            0o444
                        } else {
                            0o555
                        },
                        bytes: bytes.len() as u64,
                        sha3: hash(bytes),
                    },
                })
                .collect(),
        }
    }

    // Synthetic ELF bytes only; parser runs, binaries never execute.
    fn declaration_files(arch: NtsRuntimeArch) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            (
                "/private/nts/chronyd".into(),
                fixture(arch, true, None, &["libgnutls.so.30"]),
            ),
            (
                "/private/nts/chronyc".into(),
                fixture(arch, true, None, &["libc.so.6"]),
            ),
            (
                arch.interpreter().into(),
                fixture(arch, false, Some(loader_basename(arch)), &[]),
            ),
            (
                format!("{}libc.so.6", arch.library_dir()),
                fixture(arch, true, Some("libc.so.6"), &[loader_basename(arch)]),
            ),
            (
                format!("{}libgnutls.so.30", arch.library_dir()),
                fixture(arch, false, Some("libgnutls.so.30"), &["libc.so.6"]),
            ),
        ])
    }

    #[test]
    fn native_nts_gate_requires_parsed_manifest_and_matching_elf_declaration() {
        use super::super::{
            gate_audit::{
                NtsGateArgvPins, NtsGateAuditPlan, NtsGateCorrelation, NtsGateMountProfile,
                NtsGateMountRule, NtsGateRuntimeDeclaration, NtsGateSampleOrder,
                canonical_launch_descriptor, static_profile_digest,
            },
            mounts::{NtsMountTargetRule, target_metadata_digest},
            tests as runtime_tests,
        };
        use std::path::Path;

        let arch = NtsRuntimeArch::Aarch64;
        let files = declaration_files(arch);
        let (mut collector, _) = runtime_tests::fixture();
        collector.chronyd_sha3 = hash(&files["/private/nts/chronyd"]);
        collector.chronyc_sha3 = hash(&files["/private/nts/chronyc"]);
        let collector_plan = collector.plan(Path::new("/private/nts")).unwrap();
        let mut wire = runtime_tests::good(&collector, &collector_plan);
        // Replace synthetic executable/library entries with exact bytes
        // of the existing ELF metadata fixtures; all fixed tree checks
        // still run through the production manifest parser.
        for entry in wire["entries"].as_array_mut().unwrap() {
            if let Some(bytes) = files.get(entry["path"].as_str().unwrap()) {
                entry["bytes"] = serde_json::json!(bytes.len());
                let digest: String = hash(bytes).iter().map(|b| format!("{b:02x}")).collect();
                entry["sha3"] = serde_json::json!(digest);
            }
        }
        let bytes = serde_json::to_vec(&wire).unwrap();
        let manifest_pin = hash(&bytes);
        let manifest =
            PinnedNtsRuntimeManifest::parse(&bytes, manifest_pin, &collector, &collector_plan)
                .unwrap();
        let inputs: Vec<_> = files
            .iter()
            .map(|(path, bytes)| NtsElfInput { path, bytes })
            .collect();
        let closure = manifest.inspect_elf_closure(&inputs).unwrap();

        // A second valid parsed manifest with different exact bytes/pin,
        // even when the decoded fields and ELF files are the same.
        let alternate_bytes = serde_json::to_vec_pretty(&wire).unwrap();
        let alternate_pin = hash(&alternate_bytes);
        assert_ne!(alternate_pin, manifest_pin);
        let alternate = PinnedNtsRuntimeManifest::parse(
            &alternate_bytes,
            alternate_pin,
            &collector,
            &collector_plan,
        )
        .unwrap();
        let alternate_closure = alternate.inspect_elf_closure(&inputs).unwrap();

        let metadata = vec![NtsMountTargetRule {
            point: "/".into(),
            mode: 0o040555,
            uid: 10001,
            gid: 10001,
            rdev_major: 0,
            rdev_minor: 0,
        }];
        let profile = NtsGateMountProfile {
            mount_rules: vec![NtsGateMountRule {
                point: "/".into(),
                root: "/".into(),
                filesystem: "ext4".into(),
                filesystem_magic: 0xef53,
                superblock_flags: 0,
                attributes: 7,
            }],
            expected_target_metadata_digest: target_metadata_digest(&metadata).unwrap(),
            target_metadata: metadata,
        };
        use crate::native_nts_collector::{NtsChronyExecutable, runtime::argv::NtsChronyArgvClaim};
        let daemon_path = "/private/nts/chronyd";
        let monitor_path = "/private/nts/chronyc";
        // Independent literal argument expectations, not plan-generated vectors.
        assert!(collector.plan(Path::new("/private/nts,127.0.0.1")).is_err());
        let daemon_args = [
            daemon_path,
            "-4",
            "-U",
            "-x",
            "-d",
            "-f",
            "/private/nts/chrony.conf",
            "-t",
            "90",
        ]
        .map(str::to_owned);
        let monitor_args = [
            monitor_path,
            "-n",
            "-c",
            "-h",
            "/private/nts/cmd/chronyd.sock",
            "-m",
            "tracking",
            "ntpdata",
            "authdata -a",
            "sources -a",
            "ntpdata",
            "authdata -a",
            "sources -a",
            "tracking",
        ]
        .map(str::to_owned);
        let daemon = NtsChronyArgvClaim {
            role: NtsChronyExecutable::Daemon,
            executable_path: daemon_path,
            executable_sha3: collector.chronyd_sha3,
            manifest_sha3: manifest_pin,
            argv: &daemon_args,
        };
        let monitor = NtsChronyArgvClaim {
            role: NtsChronyExecutable::Monitor,
            executable_path: monitor_path,
            executable_sha3: collector.chronyc_sha3,
            manifest_sha3: manifest_pin,
            argv: &monitor_args,
        };
        // Pins fixed from the independently specified fixture, before testing mutations.
        let pins = NtsGateArgvPins {
            daemon: daemon.digest().unwrap(),
            monitor: monitor.digest().unwrap(),
        };
        let policy_pin = hash(&[123; 8]);
        let launch =
            canonical_launch_descriptor(arch, manifest_pin, policy_pin, 8, &profile, pins).unwrap();
        let correlation = NtsGateCorrelation {
            subject: [1; 32],
            runtime_manifest: manifest_pin,
            launch_plan: hash(&launch),
            mount_namespace: 77,
            root_mount: (1 << 31) + 1,
        };
        let static_pin = static_profile_digest(
            correlation.launch_plan,
            manifest_pin,
            policy_pin,
            8,
            &profile,
            pins,
        )
        .unwrap();
        let order = NtsGateSampleOrder {
            before: [11; 32],
            after: [12; 32],
        };
        let bind = |declaration: NtsGateRuntimeDeclaration<'_>| {
            NtsGateAuditPlan::new(correlation, policy_pin, 8, 1, 10)
                .unwrap()
                .bind_profile(&launch, declaration, &profile, order, static_pin, pins)
        };
        let good = NtsGateRuntimeDeclaration {
            bytes: &bytes,
            manifest: &manifest,
            closure: &closure,
            expected_arch: arch,
            collector_plan: &collector_plan,
            daemon,
            monitor,
        };
        bind(good).unwrap();
        assert!(
            bind(NtsGateRuntimeDeclaration {
                daemon: monitor,
                monitor: daemon,
                ..good
            })
            .is_err()
        );
        // Repin the entire descriptor and static profile, not merely the
        // changed argv. The role-specific policy must still reject each.
        let mut altered = monitor_args.clone();
        altered.swap(6, 7);
        let mut fallback = monitor_args.clone();
        fallback[4].push_str(",127.0.0.1");
        let mut changed_daemon = daemon_args.clone();
        changed_daemon[8] = "91".into();
        for (d, m) in [
            (
                daemon,
                NtsChronyArgvClaim {
                    argv: &altered,
                    ..monitor
                },
            ),
            (
                daemon,
                NtsChronyArgvClaim {
                    argv: &fallback,
                    ..monitor
                },
            ),
            (
                NtsChronyArgvClaim {
                    argv: &changed_daemon,
                    ..daemon
                },
                monitor,
            ),
        ] {
            assert!(
                bind(NtsGateRuntimeDeclaration {
                    daemon: d,
                    monitor: m,
                    ..good
                })
                .is_err()
            );
            let bad_pins = NtsGateArgvPins {
                daemon: d.digest().unwrap(),
                monitor: m.digest().unwrap(),
            };
            let bad_launch =
                canonical_launch_descriptor(arch, manifest_pin, policy_pin, 8, &profile, bad_pins)
                    .unwrap();
            let bad_c = NtsGateCorrelation {
                launch_plan: hash(&bad_launch),
                ..correlation
            };
            let bad_static = static_profile_digest(
                bad_c.launch_plan,
                manifest_pin,
                policy_pin,
                8,
                &profile,
                bad_pins,
            )
            .unwrap();
            assert!(
                NtsGateAuditPlan::new(bad_c, policy_pin, 8, 1, 10)
                    .unwrap()
                    .bind_profile(
                        &bad_launch,
                        NtsGateRuntimeDeclaration {
                            daemon: d,
                            monitor: m,
                            ..good
                        },
                        &profile,
                        order,
                        bad_static,
                        bad_pins
                    )
                    .is_err()
            );
        }
        for wrong_pins in [
            NtsGateArgvPins {
                daemon: [0; 32],
                ..pins
            },
            NtsGateArgvPins {
                monitor: pins.daemon,
                ..pins
            },
            NtsGateArgvPins {
                daemon: pins.monitor,
                monitor: pins.daemon,
            },
        ] {
            assert!(
                NtsGateAuditPlan::new(correlation, policy_pin, 8, 1, 10)
                    .unwrap()
                    .bind_profile(&launch, good, &profile, order, static_pin, wrong_pins)
                    .is_err()
            );
        }
        let mut old = launch[..175].to_vec();
        old[26] = b'2';
        let old_c = NtsGateCorrelation {
            launch_plan: hash(&old),
            ..correlation
        };
        let old_static = static_profile_digest(
            old_c.launch_plan,
            manifest_pin,
            policy_pin,
            8,
            &profile,
            pins,
        )
        .unwrap();
        assert!(
            NtsGateAuditPlan::new(old_c, policy_pin, 8, 1, 10)
                .unwrap()
                .bind_profile(&old, good, &profile, order, old_static, pins)
                .is_err()
        );

        for wrong in [
            NtsGateRuntimeDeclaration {
                bytes: &alternate_bytes,
                ..good
            },
            NtsGateRuntimeDeclaration {
                manifest: &alternate,
                ..good
            },
            NtsGateRuntimeDeclaration {
                closure: &alternate_closure,
                ..good
            },
            NtsGateRuntimeDeclaration {
                manifest: &alternate,
                closure: &alternate_closure,
                ..good
            },
            NtsGateRuntimeDeclaration {
                expected_arch: NtsRuntimeArch::X86_64,
                ..good
            },
        ] {
            assert!(bind(wrong).is_err());
        }
        // A descriptor independently re-pinned to the wrong architecture
        // still cannot bind an AArch64 parsed manifest and ELF report.
        let bad_arch = NtsRuntimeArch::X86_64;
        let wrong_launch =
            canonical_launch_descriptor(bad_arch, manifest_pin, policy_pin, 8, &profile, pins)
                .unwrap();
        let wrong_c = NtsGateCorrelation {
            launch_plan: hash(&wrong_launch),
            ..correlation
        };
        let wrong_static = static_profile_digest(
            wrong_c.launch_plan,
            manifest_pin,
            policy_pin,
            8,
            &profile,
            pins,
        )
        .unwrap();
        assert!(
            NtsGateAuditPlan::new(wrong_c, policy_pin, 8, 1, 10)
                .unwrap()
                .bind_profile(
                    &wrong_launch,
                    NtsGateRuntimeDeclaration {
                        expected_arch: bad_arch,
                        ..good
                    },
                    &profile,
                    order,
                    wrong_static,
                    pins,
                )
                .is_err()
        );
    }

    #[test]
    fn pinned_elf_closure_rejects_substitution_and_reports_additional_libs() {
        let arch = NtsRuntimeArch::Aarch64;
        let mut files = BTreeMap::new();
        files.insert(
            "/private/nts/chronyd".to_owned(),
            fixture(arch, true, None, &["libgnutls.so.30"]),
        );
        files.insert(
            "/private/nts/chronyc".to_owned(),
            fixture(arch, true, None, &["libc.so.6"]),
        );
        files.insert(
            arch.interpreter().to_owned(),
            fixture(arch, false, Some(loader_basename(arch)), &[]),
        );
        files.insert(
            format!("{}libc.so.6", arch.library_dir()),
            fixture(arch, true, Some("libc.so.6"), &[loader_basename(arch)]),
        );
        files.insert(
            format!("{}libgnutls.so.30", arch.library_dir()),
            fixture(arch, false, Some("libgnutls.so.30"), &["libc.so.6"]),
        );
        files.insert(
            format!("{}libgcc_s.so.1", arch.library_dir()),
            fixture(arch, false, Some("libgcc_s.so.1"), &["libc.so.6"]),
        );
        let m = fixture_manifest(arch, &files);
        let mut inputs: Vec<_> = files
            .iter()
            .map(|(p, b)| NtsElfInput { path: p, bytes: b })
            .collect();
        let result = m.inspect_elf_closure(&inputs).unwrap();
        assert_eq!(result.manifest_digest(), &[5; 32]);
        assert_eq!(result.architecture(), arch);
        m.check_elf_declaration([5; 32], arch, &result).unwrap();
        for wrong in [[0; 32], [7; 32]] {
            assert!(m.check_elf_declaration(wrong, arch, &result).is_err());
        }
        assert!(
            m.check_elf_declaration([5; 32], NtsRuntimeArch::X86_64, &result)
                .is_err()
        );

        // Different pinned manifest identity with identical synthetic ELF
        // bytes yields a parser-issued but unrelated closure report.
        let mut other = fixture_manifest(arch, &files);
        other.digest = [7; 32];
        let other_result = other.inspect_elf_closure(&inputs).unwrap();
        other
            .check_elf_declaration([7; 32], arch, &other_result)
            .unwrap();
        assert!(
            m.check_elf_declaration([5; 32], arch, &other_result)
                .is_err()
        );
        assert!(other.check_elf_declaration([7; 32], arch, &result).is_err());

        // Test-only construction: detect a contradictory architecture label
        // in a closure even if manifest identity and expected arch agree.
        let contradictory = NtsElfClosureInspection {
            manifest_digest: [5; 32],
            architecture: NtsRuntimeArch::X86_64,
            referenced_libraries: result.referenced_libraries.clone(),
            additional_pinned_libraries: result.additional_pinned_libraries.clone(),
        };
        assert!(
            m.check_elf_declaration([5; 32], arch, &contradictory)
                .is_err()
        );
        assert_eq!(result.required_page_size(), 4096);
        assert_eq!(result.referenced_libraries().len(), 2);
        assert_eq!(
            result.additional_pinned_libraries(),
            [format!("{}libgcc_s.so.1", arch.library_dir())]
        );
        inputs.swap(0, 1);
        assert!(m.inspect_elf_closure(&inputs).is_err());
        inputs.swap(0, 1);
        inputs.pop();
        assert!(m.inspect_elf_closure(&inputs).is_err());
        let mut graph: BTreeMap<_, _> = files
            .iter()
            .map(|(p, b)| (p.clone(), inspect(arch, b).unwrap()))
            .collect();
        // These negatives change the fixture bytes AND construct a
        // fresh independent fixture pin, rather than failing on a byte
        // digest mismatch before reaching role-specific inspection.
        let check = |files: &BTreeMap<String, Vec<u8>>| {
            let pins = fixture_manifest(arch, files);
            let inputs: Vec<_> = files
                .iter()
                .map(|(path, bytes)| NtsElfInput { path, bytes })
                .collect();
            pins.inspect_elf_closure(&inputs).is_err()
        };
        let mut bad = files.clone();
        let main = bad.get_mut("/private/nts/chronyd").unwrap();
        put32(main, 64, 0); // remove PHDR from ET_DYN executable root
        assert!(inspect(arch, main).is_ok());
        assert!(check(&bad));
        let mut bad = files.clone();
        bad.insert(
            arch.interpreter().to_owned(),
            fixture(arch, true, Some(loader_basename(arch)), &[]),
        );
        assert!(inspect(arch, &bad[arch.interpreter()]).is_ok());
        assert!(check(&bad));
        let mut bad = files.clone();
        let libc = bad
            .get_mut(&format!("{}libc.so.6", arch.library_dir()))
            .unwrap();
        libc[416] = b'x'; // shared object must use only fixed interpreter
        assert!(check(&bad));

        graph.remove(&format!("{}libc.so.6", arch.library_dir()));
        assert!(
            resolve_graph(
                arch,
                &graph,
                &[
                    "/private/nts/chronyd",
                    "/private/nts/chronyc",
                    arch.interpreter()
                ]
            )
            .is_err()
        );
    }
}
