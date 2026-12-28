//! Read-only host-side source for UNIX_DIAG handler metadata.
//! No module request, socket creation, sysctl write or execution authority.
//!
//! The expected kernel pin must come from independently inspected exact
//! running-kernel artifacts: SHA3 of `/sys/kernel/notes` and raw
//! `/proc/config.gz`, plus the configuration semantics derived from that
//! exact compressed artifact outside this reader. The runtime must bind
//! these values to the trusted operator's pins, not accept arbitrary input.
//! Missing IKCONFIG_PROC, virtualized/substituted proc/sysfs or uncertain
//! kernel provenance is a rejection; do not substitute /boot/config-* or
//! a uname string. Privileged host mutation and outstanding unload jobs
//! must independently be excluded; a sysfs directory is not a module ref.

use std::{fs::File, io::Read};

use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{
        AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, fstat, fstatfs, makedev, openat,
        openat2, statx,
    },
};
use sha3::{Digest, Sha3_256};

use super::{
    Checked, InvalidNtsSocketIdentity,
    qualification::{
        NtsDiagHandlerObservation, NtsDiagHandlerQualification, NtsDiagKernelPin,
        NtsLoadedModuleObservation, NtsModuleInitState, NtsUnixDiagKernelConfig,
    },
};

pub mod wire;

const BAD: InvalidNtsSocketIdentity = InvalidNtsSocketIdentity;
const PROC_MAGIC: u64 = 0x9fa0;
const SYS_MAGIC: u64 = 0x62656572;
const MAX_ARTIFACT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldNode {
    device: u64,
    inode: u64,
    mount_id: u64,
}

fn fs_kind(fd: impl AsFd, expected: u64) -> Checked<()> {
    if u64::try_from(fstatfs(fd).map_err(|_| BAD)?.f_type).ok() != Some(expected) {
        return Err(BAD);
    }
    Ok(())
}

fn held_node(fd: impl AsFd) -> Checked<HeldNode> {
    let st = fstat(&fd).map_err(|_| BAD)?;
    let sx = statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT,
        StatxFlags::INO | StatxFlags::MNT_ID,
    )
    .map_err(|_| BAD)?;
    if !StatxFlags::from_bits_retain(sx.stx_mask).contains(StatxFlags::INO | StatxFlags::MNT_ID)
        || sx.stx_ino == 0
        || sx.stx_mnt_id == 0
        || sx.stx_ino != st.st_ino
        || makedev(sx.stx_dev_major, sx.stx_dev_minor) != st.st_dev
    {
        return Err(BAD);
    }
    Ok(HeldNode {
        device: st.st_dev,
        inode: st.st_ino,
        mount_id: sx.stx_mnt_id,
    })
}

fn root(path: &str, magic: u64) -> Checked<OwnedFd> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| BAD)?;
    fs_kind(&fd, magic)?;
    Ok(fd)
}

fn child(root: impl AsFd, path: &str, flags: OFlags, magic: u64) -> Checked<OwnedFd> {
    let fd = openat2(
        root,
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| BAD)?;
    fs_kind(&fd, magic)?;
    Ok(fd)
}

fn read_fixed(dir: impl AsFd, path: &str, magic: u64, max_bytes: usize) -> Checked<Vec<u8>> {
    let fd = child(dir, path, OFlags::RDONLY | OFlags::NONBLOCK, magic)?;
    if fstat(&fd).map_err(|_| BAD)?.st_mode & 0o170000 != 0o100000 {
        return Err(BAD);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BAD)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(BAD);
    }
    Ok(bytes)
}

fn boot_id(bytes: &[u8]) -> Checked<[u8; 16]> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| BAD)?
        .strip_suffix('\n')
        .ok_or(BAD)?;
    let uuid = uuid::Uuid::parse_str(text).map_err(|_| BAD)?;
    if uuid.is_nil() || text != uuid.hyphenated().to_string() {
        return Err(BAD);
    }
    Ok(*uuid.as_bytes())
}

fn exact_digest(bytes: &[u8], expected: [u8; 32]) -> Checked<()> {
    if bytes.is_empty()
        || bytes.len() > MAX_ARTIFACT_BYTES
        || expected == [0; 32]
        || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected
    {
        return Err(BAD);
    }
    Ok(())
}
fn modules_disabled(bytes: &[u8]) -> Checked<bool> {
    match bytes {
        b"0\n" => Ok(false),
        b"1\n" => Ok(true),
        _ => Err(BAD),
    }
}
fn module_state(bytes: &[u8]) -> Checked<NtsModuleInitState> {
    match bytes {
        b"live\n" => Ok(NtsModuleInitState::Live),
        b"coming\n" => Ok(NtsModuleInitState::Coming),
        b"going\n" => Ok(NtsModuleInitState::Going),
        _ => Err(BAD),
    }
}

/// A trusted read-only source, not a send permission. A live launcher must
/// additionally bind the independently installed kernel pins, prove the
/// private namespaces and control socket creation, and guarantee no host
/// privileged mutation. Keep the handles throughout any eventual exchange.
/// This type itself does not call or authorize any UNIX_DIAG request.
pub struct NtsHeldKernelHandler {
    expected: NtsDiagKernelPin,
    proc_root: OwnedFd,
    proc_node: HeldNode,
    sys_root: OwnedFd,
    sys_node: HeldNode,
    module_dir: Option<OwnedFd>,
    module_node: Option<HeldNode>,
    qualification: NtsDiagHandlerQualification,
}

impl NtsHeldKernelHandler {
    /// Exact artifacts already pinned independently. The caller must not
    /// synthesize the expected config semantics from observed module state.
    pub fn capture(expected: NtsDiagKernelPin) -> Checked<Self> {
        if expected.unix_diag == NtsUnixDiagKernelConfig::Unavailable {
            return Err(BAD);
        }
        let proc_root = root("/proc", PROC_MAGIC)?;
        let proc_node = held_node(&proc_root)?;
        let sys_root = root("/sys", SYS_MAGIC)?;
        let sys_node = held_node(&sys_root)?;
        verify_kernel(&proc_root, &sys_root, expected)?;
        let module_dir = match expected.unix_diag {
            NtsUnixDiagKernelConfig::BuiltIn => None,
            NtsUnixDiagKernelConfig::Loadable { .. } => Some(child(
                &sys_root,
                "module/unix_diag",
                OFlags::RDONLY | OFlags::DIRECTORY,
                SYS_MAGIC,
            )?),
            NtsUnixDiagKernelConfig::Unavailable => return Err(BAD),
        };
        let module_node = module_dir.as_ref().map(held_node).transpose()?;
        let initial = handler_observation(
            &proc_root,
            &sys_root,
            expected,
            module_dir.as_ref(),
            module_node,
        )?;
        let qualification = NtsDiagHandlerQualification::check(expected, initial)?;
        let held = Self {
            expected,
            proc_root,
            proc_node,
            sys_root,
            sys_node,
            module_dir,
            module_node,
            qualification,
        };
        held.recheck()?;
        Ok(held)
    }

    /// Reopen the fixed roots to detect replacement; read from retained
    /// roots and module dirfd rather than from a newly resolved name. Module
    /// identity is detection, not an unload prevention mechanism.
    pub fn recheck(&self) -> Checked<NtsDiagHandlerObservation> {
        if held_node(&self.proc_root)? != self.proc_node
            || held_node(root("/proc", PROC_MAGIC)?)? != self.proc_node
            || held_node(&self.sys_root)? != self.sys_node
            || held_node(root("/sys", SYS_MAGIC)?)? != self.sys_node
        {
            return Err(BAD);
        }
        verify_kernel(&self.proc_root, &self.sys_root, self.expected)?;
        let observation = handler_observation(
            &self.proc_root,
            &self.sys_root,
            self.expected,
            self.module_dir.as_ref(),
            self.module_node,
        )?;
        self.qualification.recheck(observation)?;
        // Repeat kernel boot identity after the final module observation.
        if boot_id(&read_fixed(
            &self.proc_root,
            "sys/kernel/random/boot_id",
            PROC_MAGIC,
            MAX_TEXT_BYTES,
        )?)? != self.expected.boot_id
            || held_node(root("/proc", PROC_MAGIC)?)? != self.proc_node
            || held_node(root("/sys", SYS_MAGIC)?)? != self.sys_node
        {
            return Err(BAD);
        }
        Ok(observation)
    }

    /// Provides the checked metadata contract for the pure control parser;
    /// not permission to open a diagnostic socket or send anything.
    pub fn qualification(&self) -> &NtsDiagHandlerQualification {
        &self.qualification
    }
}

fn verify_kernel(
    proc_root: &OwnedFd,
    sys_root: &OwnedFd,
    expected: NtsDiagKernelPin,
) -> Checked<()> {
    if boot_id(&read_fixed(
        proc_root,
        "sys/kernel/random/boot_id",
        PROC_MAGIC,
        MAX_TEXT_BYTES,
    )?)? != expected.boot_id
    {
        return Err(BAD);
    }
    exact_digest(
        &read_fixed(sys_root, "kernel/notes", SYS_MAGIC, MAX_ARTIFACT_BYTES)?,
        expected.kernel_build_sha3,
    )?;
    let config = read_fixed(proc_root, "config.gz", PROC_MAGIC, MAX_ARTIFACT_BYTES)?;
    if !config.starts_with(&[0x1f, 0x8b, 8]) {
        return Err(BAD);
    }
    exact_digest(&config, expected.config_sha3)?;
    Ok(())
}

fn handler_observation(
    proc_root: &OwnedFd,
    sys_root: &OwnedFd,
    kernel: NtsDiagKernelPin,
    module: Option<&OwnedFd>,
    node: Option<HeldNode>,
) -> Checked<NtsDiagHandlerObservation> {
    match (kernel.unix_diag, module, node) {
        (NtsUnixDiagKernelConfig::BuiltIn, None, None) => Ok(NtsDiagHandlerObservation {
            kernel,
            loadable_module: None,
            modules_disabled: false,
        }), // irrelevant for a builtin handler, not a host-state claim.
        (NtsUnixDiagKernelConfig::Loadable { .. }, Some(module), Some(node)) => {
            let disabled = modules_disabled(&read_fixed(
                proc_root,
                "sys/kernel/modules_disabled",
                PROC_MAGIC,
                MAX_TEXT_BYTES,
            )?)?;
            if held_node(module)? != node
                || held_node(child(
                    sys_root,
                    "module/unix_diag",
                    OFlags::RDONLY | OFlags::DIRECTORY,
                    SYS_MAGIC,
                )?)? != node
            {
                return Err(BAD);
            }
            let initstate =
                module_state(&read_fixed(module, "initstate", SYS_MAGIC, MAX_TEXT_BYTES)?)?;
            if initstate != NtsModuleInitState::Live {
                return Err(BAD);
            }
            if held_node(module)? != node
                || held_node(child(
                    sys_root,
                    "module/unix_diag",
                    OFlags::RDONLY | OFlags::DIRECTORY,
                    SYS_MAGIC,
                )?)? != node
                || modules_disabled(&read_fixed(
                    proc_root,
                    "sys/kernel/modules_disabled",
                    PROC_MAGIC,
                    MAX_TEXT_BYTES,
                )?)? != disabled
            {
                return Err(BAD);
            }
            Ok(NtsDiagHandlerObservation {
                kernel,
                loadable_module: Some(NtsLoadedModuleObservation {
                    device: node.device,
                    inode: node.inode,
                    mount_id: node.mount_id,
                    initstate,
                }),
                modules_disabled: disabled,
            })
        }
        _ => Err(BAD),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boot_id_is_exact_and_nonzero() {
        assert_eq!(
            boot_id(b"12345678-1234-5678-90ab-cdef12345678\n"),
            Ok([
                0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34,
                0x56, 0x78
            ])
        );
        for bad in [
            b"12345678-1234-5678-90AB-CDEF12345678\n".as_slice(),
            b"00000000-0000-0000-0000-000000000000\n",
            b"12345678-1234-5678-90ab-cdef12345678",
            b"12345678-1234-5678-90ab-cdef12345678\n\n",
        ] {
            assert!(boot_id(bad).is_err());
        }
    }
    #[test]
    fn fixed_artifact_pins_are_exact_and_bounded() {
        let bytes = b"pinned synthetic bytes";
        let digest: [u8; 32] = Sha3_256::digest(bytes).into();
        assert!(exact_digest(bytes, digest).is_ok());
        assert!(exact_digest(bytes, [0; 32]).is_err());
        assert!(exact_digest(b"changed", digest).is_err());
        assert!(exact_digest(b"", Sha3_256::digest(b"").into()).is_err());
        let too_large = vec![0; MAX_ARTIFACT_BYTES + 1];
        assert!(exact_digest(&too_large, Sha3_256::digest(&too_large).into()).is_err());
    }
    #[test]
    fn module_observations_do_not_accept_ambiguous_text() {
        assert_eq!(modules_disabled(b"0\n"), Ok(false));
        assert_eq!(modules_disabled(b"1\n"), Ok(true));
        assert_eq!(module_state(b"live\n"), Ok(NtsModuleInitState::Live));
        assert_eq!(module_state(b"coming\n"), Ok(NtsModuleInitState::Coming));
        assert_eq!(module_state(b"going\n"), Ok(NtsModuleInitState::Going));
        for bad in [b"1".as_slice(), b"01\n", b"1\n\n", b"2\n", b"live \n"] {
            assert!(modules_disabled(bad).is_err());
        }
        for bad in [b"Live\n".as_slice(), b"live", b"live\n\n", b"live\0\n"] {
            assert!(module_state(bad).is_err());
        }
    }
}
