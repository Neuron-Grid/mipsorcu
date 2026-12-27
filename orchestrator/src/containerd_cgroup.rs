//! Native containerd cgroup-v2 observations. Only the kernel's actual
//! cgroup files are used here; an OCI limit or nerdctl info value is not proof
//! of effective limits. The caller must additionally bind the observed task
//! PID to its daemon, lease, native start marker and process lifetime.

use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use crate::{
    containerd_cli_transport::VerifiedPinnedBinary,
    containerd_host_identity::observe_process_lifetime,
    containerd_reconcile::NativeContainerId,
    containerd_runtime_device_mounts::FixedDestinationKind,
    supervisor_lock::{SupervisorBinding, SupervisorIntent},
};

#[cfg(test)]
pub(crate) mod validation_fixture_model;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MAX_CGROUP_FILE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeCgroupError {
    InvalidIdentity,
    InvalidLimits,
    MissingController,
    CgroupMismatch,
    Unavailable,
}

#[derive(Clone, Copy)]
enum NativeKernelProfile {
    Validation,
    Read(crate::native_claude_channel_worker::NativeReadRole),
    PatchApply,
}

impl NativeKernelProfile {
    fn ordinary_destinations(self) -> Vec<(&'static str, FixedDestinationKind)> {
        use FixedDestinationKind::{Directory, RegularFile, Socket};
        let mut destinations = vec![
            ("/", Directory),
            ("/proc", Directory),
            ("/dev", Directory),
            ("/sys", Directory),
            ("/sys/fs/cgroup", Directory),
            ("/dev/pts", Directory),
            ("/dev/shm", Directory),
            ("/dev/mqueue", Directory),
            ("/etc/resolv.conf", RegularFile),
            ("/etc/hosts", RegularFile),
            ("/etc/hostname", RegularFile),
            ("/run/mipsorcu/start-gate", RegularFile),
        ];
        match self {
            Self::Validation => destinations.extend([("/source", Directory), ("/tmp", Directory)]),
            Self::PatchApply => destinations.extend([
                ("/workspace", Directory),
                (
                    crate::containerd_patch_apply_recipe::PATCH_RUNTIME,
                    Directory,
                ),
                (crate::patch_apply_worker::NATIVE_PATCH_INPUT, RegularFile),
            ]),
            Self::Read(role) => destinations.extend([
                (role.run_directory(), Directory),
                (
                    crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
                    Directory,
                ),
                (crate::inference_egress::WORKER_GATEWAY_SOCKET, Socket),
                (
                    crate::native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
                    Socket,
                ),
            ]),
        }
        destinations
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct ClosedGateFixtureKernelProfile<'a> {
    pub(crate) reference_pids: [u32; 2],
    pub(crate) role: Option<crate::native_claude_channel_worker::NativeReadRole>,
    pub(crate) pinned_init: &'a VerifiedPinnedBinary,
}

/// Test-only diagnostic for the fixed observer; the production error contract
/// stays unchanged and no observed paths, metadata or process contents are
/// printed. All caller-supplied stage names are static program labels.
fn kernel_check<T>(
    stage: &'static str,
    result: Result<T, NativeCgroupError>,
) -> Result<T, NativeCgroupError> {
    #[cfg(test)]
    if let Err(error) = &result {
        eprintln!("native-kernel-check: {stage}: {error:?}");
    }
    #[cfg(not(test))]
    let _ = stage;
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeResourceLimits {
    pub memory_bytes: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub pids_limit: u64,
}

impl NativeResourceLimits {
    fn validate(&self) -> Result<(), NativeCgroupError> {
        if self.memory_bytes == 0
            || self.cpu_quota_micros == 0
            || !(1_000..=1_000_000).contains(&self.cpu_period_micros)
            || self.pids_limit == 0
        {
            return Err(NativeCgroupError::InvalidLimits);
        }
        Ok(())
    }
}

/// The qualified nerdctl systemd driver uses user.slice:nerdctl:<ID>
/// in the OCI spec. Require the exact rootless user manager subtree and
/// exact terminal scope component rather than an arbitrary ID substring.
/// Different layouts fail closed until independently qualified.
pub fn parse_native_cgroup_path(
    proc_cgroup: &str,
    host_uid: u32,
    id: &NativeContainerId,
) -> Result<PathBuf, NativeCgroupError> {
    if host_uid == 0 {
        return Err(NativeCgroupError::InvalidIdentity);
    }
    let mut lines = proc_cgroup.lines();
    let path = lines
        .next()
        .and_then(|line| line.strip_prefix("0::"))
        .ok_or(NativeCgroupError::CgroupMismatch)?;
    if lines.next().is_some()
        || !path.starts_with('/')
        || path.contains(['\0', '\r'])
        || path
            .split('/')
            .skip(1)
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    let path = PathBuf::from(path);
    let expected = PathBuf::from(format!(
        "/user.slice/user-{host_uid}.slice/user@{host_uid}.service/user.slice"
    ));
    let final_scope = format!("nerdctl-{}.scope", id.as_str());
    if path.parent() != Some(expected.as_path())
        || path.file_name().and_then(|name| name.to_str()) != Some(final_scope.as_str())
        || !path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(path)
}

/// Observe and pin effective controls before opening a synthetic or real
/// guest gate. A successful read is not authorization to open that gate.
pub fn observe_native_limits(
    host_uid: u32,
    id: &NativeContainerId,
    pid: u32,
    intent: SupervisorIntent,
    limits: NativeResourceLimits,
) -> Result<SupervisorBinding, NativeCgroupError> {
    limits.validate()?;
    if pid == 0
        || intent.task_id.is_nil()
        || intent.operation_id.is_nil()
        || intent.fencing_token == 0
        || intent.attempt > 3
        || crate::supervisor_lock::current_uid().ok() != Some(host_uid)
    {
        return Err(NativeCgroupError::InvalidIdentity);
    }
    let lifetime = observe_process_lifetime(pid).map_err(|_| NativeCgroupError::Unavailable)?;
    let proc_path = PathBuf::from(format!("/proc/{pid}/cgroup"));
    let proc_before = read_small(&proc_path)?;
    let relative = parse_native_cgroup_path(&proc_before, host_uid, id)?;
    let root = Path::new(CGROUP_ROOT);
    let user_manager = root.join(format!(
        "user.slice/user-{host_uid}.slice/user@{host_uid}.service"
    ));
    check_controllers(&read_small(&user_manager.join("cgroup.controllers"))?)?;
    let dir = root.join(
        relative
            .strip_prefix("/")
            .map_err(|_| NativeCgroupError::CgroupMismatch)?,
    );
    let before = fs::symlink_metadata(&dir).map_err(|_| NativeCgroupError::Unavailable)?;
    if !before.is_dir() || dir.canonicalize().ok().as_ref() != Some(&dir) {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    let memory = read_small(&dir.join("memory.max"))?;
    let cpu = read_small(&dir.join("cpu.max"))?;
    let pids = read_small(&dir.join("pids.max"))?;
    // The synthetic recipe requires no additional swap reservation.
    let swap = read_small(&dir.join("memory.swap.max"))?;
    check_effective_limits(&memory, &cpu, &pids, &swap, limits)?;
    let members = read_small(&dir.join("cgroup.procs"))?;
    if !members
        .lines()
        .any(|member| member.parse::<u32>().ok() == Some(pid))
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    let after = fs::symlink_metadata(&dir).map_err(|_| NativeCgroupError::Unavailable)?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || !after.is_dir()
        || read_small(&proc_path)? != proc_before
        || observe_process_lifetime(pid).map_err(|_| NativeCgroupError::Unavailable)? != lifetime
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(SupervisorBinding {
        intent,
        container_id: id.as_str().to_owned(),
        cgroup_path: relative
            .to_str()
            .ok_or(NativeCgroupError::CgroupMismatch)?
            .to_owned(),
        cgroup_device: before.dev(),
        cgroup_inode: before.ino(),
        memory_bytes: limits.memory_bytes,
        cpu_quota_micros: limits.cpu_quota_micros,
        cpu_period_micros: limits.cpu_period_micros,
        pids_limit: limits.pids_limit,
    })
}

/// Process-local evidence held across gate release and task exit. Unlike
/// a pathname, these kernel handles cannot silently bind to a replacement
/// process or cgroup. A restart that loses the handles cannot fabricate
/// this proof from an absent path.
pub(crate) struct NativeHeldCgroup {
    binding: SupervisorBinding,
    pid: u32,
    lifetime: crate::containerd_host_identity::ObservedProcessLifetime,
    pid_namespace: (u64, u64),
    pidfd: rustix::fd::OwnedFd,
    directory: File,
    events: File,
    events_identity: (u64, u64),
    validation_memory: Option<NativeValidationOomGuard>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HeldCgroupEmpty {
    PresentEmpty,
    RemovedEmpty,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeldPopulation {
    Populated,
    Empty,
    Deactivated,
}

#[derive(serde::Serialize)]
pub(crate) struct NativeHeldStopEvidence {
    pub(crate) outcome: HeldCgroupEmpty,
    lifetime: crate::containerd_host_identity::ObservedProcessLifetime,
    pid_namespace: (u64, u64),
    cgroup_identity: (u64, u64),
    events_identity: (u64, u64),
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) validation_memory: Option<NativeMemoryEvidence>,
}

const CGROUP2_MAGIC: u64 = 0x6367_7270;

impl NativeHeldCgroup {
    /// Observe effective limits and hold the exact process and cgroup
    /// handles while the synthetic gate is still closed.
    pub(crate) fn acquire(
        host_uid: u32,
        id: &NativeContainerId,
        pid: u32,
        intent: SupervisorIntent,
        limits: NativeResourceLimits,
    ) -> Result<Self, NativeCgroupError> {
        use rustix::{
            fs::{Mode, OFlags, open, openat},
            process::{Pid, PidfdFlags, pidfd_open},
        };
        let unavailable = NativeCgroupError::Unavailable;
        let mismatch = NativeCgroupError::CgroupMismatch;
        let lifetime = observe_process_lifetime(pid).map_err(|_| unavailable)?;
        let pid_namespace = observe_pid_namespace_init(pid)?;
        let process = Pid::from_raw(i32::try_from(pid).map_err(|_| mismatch)?).ok_or(mismatch)?;
        let pidfd = pidfd_open(process, PidfdFlags::empty()).map_err(|_| unavailable)?;
        if pidfd_flags(&pidfd)? != rustix::event::PollFlags::empty() {
            return Err(mismatch);
        }
        let binding = observe_native_limits(host_uid, id, pid, intent, limits)?;
        let path = binding_path(&binding)?;
        let dirfd = open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| unavailable)?;
        let eventfd = openat(
            &dirfd,
            "cgroup.events",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| unavailable)?;
        let directory = File::from(dirfd);
        let events = File::from(eventfd);
        let metadata = events.metadata().map_err(|_| unavailable)?;
        let events_identity = (metadata.dev(), metadata.ino());
        let held = Self {
            binding,
            pid,
            lifetime,
            pid_namespace,
            pidfd,
            directory,
            events,
            events_identity,
            validation_memory: None,
        };
        held.recheck_running(host_uid, id, intent, limits)?;
        Ok(held)
    }

    pub(crate) fn binding(&self) -> &SupervisorBinding {
        &self.binding
    }

    pub(crate) fn pid_namespace_identity(&self) -> (u64, u64) {
        self.pid_namespace
    }

    /// Reverify the independent kernel state directly before releasing
    /// the gate, using the same process and the same held directory.
    pub(crate) fn recheck_running(
        &self,
        host_uid: u32,
        id: &NativeContainerId,
        intent: SupervisorIntent,
        limits: NativeResourceLimits,
    ) -> Result<(), NativeCgroupError> {
        let mismatch = NativeCgroupError::CgroupMismatch;
        self.check_held_identity()?;
        let path = binding_path(&self.binding)?;
        if current_path_identity(&path)?
            != Some((self.binding.cgroup_device, self.binding.cgroup_inode))
            || current_path_identity(&path.join("cgroup.events"))? != Some(self.events_identity)
            || pidfd_flags(&self.pidfd)? != rustix::event::PollFlags::empty()
            || observe_process_lifetime(self.pid).map_err(|_| mismatch)? != self.lifetime
            || observe_pid_namespace_init(self.pid)? != self.pid_namespace
            || observe_native_limits(host_uid, id, self.pid, intent, limits)? != self.binding
            || read_held_population(&self.events)? != HeldPopulation::Populated
            || pidfd_flags(&self.pidfd)? != rustix::event::PollFlags::empty()
        {
            return Err(mismatch);
        }
        Ok(())
    }

    /// The candidate gate is still closed. Independently observe effective
    /// kernel security settings rather than taking the OCI metadata as proof.
    /// Any unavailable or unfamiliar layout is an unqualified runtime.
    pub(crate) fn verify_validation_security(
        &self,
        host_uid: u32,
        host_gid: u32,
        reference_pids: [u32; 2],
        pinned_init: &VerifiedPinnedBinary,
    ) -> Result<(), NativeCgroupError> {
        self.verify_worker_security(
            host_uid,
            host_gid,
            reference_pids,
            NativeKernelProfile::Validation,
            pinned_init,
        )
    }

    pub(crate) fn verify_review_security(
        &self,
        host_uid: u32,
        host_gid: u32,
        reference_pids: [u32; 2],
        role: crate::native_claude_channel_worker::NativeReadRole,
        pinned_init: &VerifiedPinnedBinary,
    ) -> Result<(), NativeCgroupError> {
        self.verify_worker_security(
            host_uid,
            host_gid,
            reference_pids,
            NativeKernelProfile::Read(role),
            pinned_init,
        )
    }

    pub(crate) fn verify_patch_apply_security(
        &self,
        host_uid: u32,
        host_gid: u32,
        reference_pids: [u32; 2],
        pinned_init: &VerifiedPinnedBinary,
    ) -> Result<(), NativeCgroupError> {
        self.verify_worker_security(
            host_uid,
            host_gid,
            reference_pids,
            NativeKernelProfile::PatchApply,
            pinned_init,
        )
    }

    fn verify_worker_security(
        &self,
        host_uid: u32,
        host_gid: u32,
        reference_pids: [u32; 2],
        profile: NativeKernelProfile,
        pinned_init: &VerifiedPinnedBinary,
    ) -> Result<(), NativeCgroupError> {
        let mismatch = NativeCgroupError::CgroupMismatch;
        let unavailable = NativeCgroupError::Unavailable;
        let live = || -> Result<(), NativeCgroupError> {
            if pidfd_flags(&self.pidfd)? != rustix::event::PollFlags::empty()
                || observe_process_lifetime(self.pid).map_err(|_| mismatch)? != self.lifetime
                || observe_pid_namespace_init(self.pid)? != self.pid_namespace
            {
                return Err(mismatch);
            }
            Ok(())
        };
        kernel_check("init-liveness-before", live())?;
        if host_uid == 0
            || host_gid == 0
            || reference_pids
                .iter()
                .any(|pid| *pid == 0 || *pid == self.pid)
            || reference_pids[0] == reference_pids[1]
        {
            return kernel_check("reference-identities", Err(mismatch));
        }
        let proc = PathBuf::from(format!("/proc/{}", self.pid));
        kernel_check(
            "status",
            read_small(&proc.join("status"))
                .and_then(|status| check_validation_status(&status, host_uid, host_gid)),
        )?;
        kernel_check(
            "network",
            read_small(&proc.join("net/dev"))
                .and_then(|devices| check_validation_network(&devices)),
        )?;
        let raw_mounts = kernel_check("mountinfo-read", read_small(&proc.join("mountinfo")))?;
        kernel_check(
            "destination-alias",
            crate::containerd_runtime_device_mounts::verify_ordinary_destinations(
                self.pid,
                &raw_mounts,
                &profile.ordinary_destinations(),
            ),
        )?;
        let mounts = kernel_check(
            "runtime-device-mount-identity",
            crate::containerd_runtime_device_mounts::ordinary_mounts(
                self.pid,
                self.pid,
                reference_pids,
                &raw_mounts,
                pinned_init,
            ),
        )?;
        match profile {
            NativeKernelProfile::Validation => kernel_check(
                "validation-mount-policy",
                check_validation_mountinfo(&mounts),
            ),
            NativeKernelProfile::Read(role) => {
                kernel_check("review-mount-policy", check_review_mountinfo(role, &mounts))
            }
            NativeKernelProfile::PatchApply => {
                kernel_check("apply-mount-policy", check_patch_apply_mountinfo(&mounts))
            }
        }?;
        // Reject a changed mount table, not merely a snapshot of a device
        // inode from an earlier mount namespace state.
        if kernel_check("mountinfo-recheck", read_small(&proc.join("mountinfo")))? != raw_mounts {
            return kernel_check("mountinfo-changed", Err(mismatch));
        }
        kernel_check(
            "rlimits",
            read_small(&proc.join("limits")).and_then(|limits| check_validation_rlimits(&limits)),
        )?;
        let identity = |path: &Path| -> Result<(u64, u64), NativeCgroupError> {
            let meta = fs::metadata(path).map_err(|_| unavailable)?;
            if meta.ino() == 0 {
                return Err(mismatch);
            }
            Ok((meta.dev(), meta.ino()))
        };
        for kind in ["pid", "mnt", "ipc", "uts", "net", "cgroup", "user"] {
            let guest = kernel_check(kind, identity(&proc.join("ns").join(kind)))?;
            let host = kernel_check(kind, identity(&Path::new("/proc/self/ns").join(kind)))?;
            if guest == host {
                return kernel_check(kind, Err(mismatch));
            }
            for pid in reference_pids {
                let reference =
                    kernel_check(kind, identity(Path::new(&format!("/proc/{pid}/ns/{kind}"))))?;
                if (guest == reference) != (kind == "user") {
                    return kernel_check(kind, Err(mismatch));
                }
            }
        }
        let scope = binding_path(&self.binding)?;
        let parent = scope.parent().ok_or(mismatch)?;
        kernel_check(
            "parent-controllers",
            read_small(&parent.join("cgroup.subtree_control"))
                .and_then(|controllers| check_controllers(&controllers)),
        )?;
        kernel_check("init-liveness-after", live())
    }

    /// Test-only independent check of the actual wrapper child while the
    /// guest gate stays closed. The production receipt is still based on
    /// the exact namespace-init pidfd and the held cgroup.
    #[cfg(test)]
    pub(crate) fn verify_closed_gate_fixture_child(
        &self,
        host_uid: u32,
        host_gid: u32,
        id: &NativeContainerId,
        intent: SupervisorIntent,
        limits: NativeResourceLimits,
        profile: ClosedGateFixtureKernelProfile<'_>,
    ) -> Result<u32, NativeCgroupError> {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let invalid = NativeCgroupError::CgroupMismatch;
        let unavailable = NativeCgroupError::Unavailable;
        self.recheck_running(host_uid, id, intent, limits)?;
        let cgroup = binding_path(&self.binding)?;
        let procs_path = cgroup.join("cgroup.procs");
        let procs = read_small(&procs_path)?;
        let child = closed_gate_child_pid(&procs, self.pid)?;
        let lifetime = observe_process_lifetime(child).map_err(|_| unavailable)?;
        let process = Pid::from_raw(i32::try_from(child).map_err(|_| invalid)?).ok_or(invalid)?;
        let child_fd = pidfd_open(process, PidfdFlags::empty()).map_err(|_| unavailable)?;
        if pidfd_flags(&child_fd)? != rustix::event::PollFlags::empty() {
            return Err(invalid);
        }
        let child_proc = PathBuf::from(format!("/proc/{child}"));
        let init_proc = PathBuf::from(format!("/proc/{}", self.pid));
        let status = read_small(&child_proc.join("status"))?;
        check_validation_status(&status, host_uid, host_gid)?;
        let parent = status_field(&status, "PPid")?
            .parse::<u32>()
            .map_err(|_| invalid)?;
        let nspid = status_field(&status, "NSpid")?
            .split_ascii_whitespace()
            .map(|v| v.parse::<u32>().map_err(|_| invalid))
            .collect::<Result<Vec<_>, _>>()?;
        if parent != self.pid
            || nspid.len() != 2
            || nspid[0] != child
            || nspid[1] <= 1
            || fs::read_link(child_proc.join("exe")).map_err(|_| unavailable)?
                != Path::new("/usr/local/bin/mipsorcu-orchestrator")
        {
            return Err(invalid);
        }
        check_validation_network(&read_small(&child_proc.join("net/dev"))?)?;
        let raw_mounts = read_small(&child_proc.join("mountinfo"))?;
        let kernel_profile = profile
            .role
            .map_or(NativeKernelProfile::PatchApply, NativeKernelProfile::Read);
        kernel_check(
            "child-destination-alias",
            crate::containerd_runtime_device_mounts::verify_ordinary_destinations(
                child,
                &raw_mounts,
                &kernel_profile.ordinary_destinations(),
            ),
        )?;
        let mounts = kernel_check(
            "child-runtime-device-mount-identity",
            crate::containerd_runtime_device_mounts::ordinary_mounts(
                child,
                self.pid,
                profile.reference_pids,
                &raw_mounts,
                profile.pinned_init,
            ),
        )?;
        match profile.role {
            Some(role) => check_review_mountinfo(role, &mounts)?,
            None => check_patch_apply_mountinfo(&mounts)?,
        }
        if read_small(&child_proc.join("mountinfo"))? != raw_mounts {
            return Err(invalid);
        }
        check_validation_rlimits(&read_small(&child_proc.join("limits"))?)?;
        for ns in ["pid", "mnt", "ipc", "uts", "net", "cgroup", "user"] {
            let a = fs::metadata(init_proc.join("ns").join(ns)).map_err(|_| unavailable)?;
            let b = fs::metadata(child_proc.join("ns").join(ns)).map_err(|_| unavailable)?;
            if (a.dev(), a.ino()) != (b.dev(), b.ino()) || a.ino() == 0 {
                return Err(invalid);
            }
        }
        for map in ["uid_map", "gid_map"] {
            if read_small(&init_proc.join(map))? != read_small(&child_proc.join(map))? {
                return Err(invalid);
            }
        }
        if pidfd_flags(&child_fd)? != rustix::event::PollFlags::empty()
            || observe_process_lifetime(child).map_err(|_| unavailable)? != lifetime
            || closed_gate_child_pid(&read_small(&procs_path)?, self.pid)? != child
        {
            return Err(invalid);
        }
        self.recheck_running(host_uid, id, intent, limits)?;
        if pidfd_flags(&child_fd)? != rustix::event::PollFlags::empty() {
            return Err(invalid);
        }
        Ok(child)
    }

    /// Exact original namespace-init handle only. No numeric PID or group
    /// fallback; an exited/reaped pidfd is left for independent stop proof.
    pub(crate) fn request_validation_stop(
        &self,
        host_uid: u32,
        id: &NativeContainerId,
        intent: SupervisorIntent,
    ) -> Result<(), NativeCgroupError> {
        if self.validation_memory.is_none() {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        let limits = NativeResourceLimits {
            memory_bytes: self.binding.memory_bytes,
            cpu_quota_micros: self.binding.cpu_quota_micros,
            cpu_period_micros: self.binding.cpu_period_micros,
            pids_limit: self.binding.pids_limit,
        };
        self.recheck_running(host_uid, id, intent, limits)?;
        rustix::process::pidfd_send_signal(&self.pidfd, rustix::process::Signal::KILL)
            .map_err(|_| NativeCgroupError::Unavailable)
    }

    pub(crate) fn validation_memory_before_release(&self) -> bool {
        self.validation_memory
            .as_ref()
            .is_some_and(|guard| guard.outcome() == NativeMemoryOutcome::Clean)
    }

    /// Bind a pre-start memory event observation only while the initial
    /// worker gate is closed. The stable ancestor includes the exact worker
    /// subtree even when systemd removes the leaf scope on exit.
    pub(crate) fn bind_validation_memory(
        &mut self,
        guard: NativeValidationOomGuard,
    ) -> Result<(), NativeCgroupError> {
        if self.validation_memory.is_some() {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        self.check_held_identity()?;
        let path = binding_path(&self.binding)?;
        if path.parent().and_then(Path::parent) != Some(guard.path.as_path())
            || guard.identity.0 != self.binding.cgroup_device
            || guard.outcome() != NativeMemoryOutcome::Clean
        {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        let leaf = rustix::fs::openat(
            &self.directory,
            "memory.events",
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| NativeCgroupError::Unavailable)?;
        let leaf = File::from(leaf);
        let meta = leaf
            .metadata()
            .map_err(|_| NativeCgroupError::Unavailable)?;
        if !meta.is_file()
            || meta.dev() != self.binding.cgroup_device
            || current_path_identity(&path.join("memory.events"))? != Some((meta.dev(), meta.ino()))
            || read_memory_counters(&leaf)? != MemoryCounters::default()
            || guard.outcome() != NativeMemoryOutcome::Clean
        {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        self.validation_memory = Some(guard);
        Ok(())
    }

    /// A positive exited/reaped pidfd plus the original held cgroup
    /// population file. On Linux 6.18, kernfs seq_start returns ENODEV
    /// after this node is deactivated; cgroup_destroy_locked forbids
    /// destruction while populated or while an online child exists.
    /// A missing or replacement pathname alone is never evidence.
    pub(crate) fn verify_empty_after_reap(&self) -> Result<HeldCgroupEmpty, NativeCgroupError> {
        self.check_held_identity()?;
        let flags = pidfd_flags(&self.pidfd)?;
        if !is_reaped_pidfd(flags) {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        let path = binding_path(&self.binding)?;
        let population = read_held_population(&self.events)?;
        let current = current_path_identity(&path)?;
        let identity = (self.binding.cgroup_device, self.binding.cgroup_inode);
        // If the directory disappears between these reads, insist on the
        // positive deactivated-file result, not on the missing name.
        let population = if population == HeldPopulation::Empty && current.is_none() {
            read_held_population(&self.events)?
        } else {
            population
        };
        let outcome = classify_held_empty(population, current, identity)?;
        self.check_held_identity()?;
        if !is_reaped_pidfd(pidfd_flags(&self.pidfd)?) {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        let final_population = read_held_population(&self.events)?;
        let final_identity = current_path_identity(&path)?;
        let final_outcome = classify_held_empty(final_population, final_identity, identity)?;
        if outcome == HeldCgroupEmpty::RemovedEmpty && final_outcome != outcome {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        Ok(final_outcome)
    }

    /// Diagnostic record of the exact handles used to prove stop. It is
    /// never read back as a substitute for the live handles.
    pub(crate) fn verified_stop_evidence(
        &self,
    ) -> Result<NativeHeldStopEvidence, NativeCgroupError> {
        let outcome = self.verify_empty_after_reap()?;
        Ok(NativeHeldStopEvidence {
            outcome,
            lifetime: self.lifetime,
            pid_namespace: self.pid_namespace,
            cgroup_identity: (self.binding.cgroup_device, self.binding.cgroup_inode),
            events_identity: self.events_identity,
            validation_memory: self
                .validation_memory
                .as_ref()
                .map(|guard| guard.evidence()),
        })
    }

    fn check_held_identity(&self) -> Result<(), NativeCgroupError> {
        let mismatch = NativeCgroupError::CgroupMismatch;
        let unavailable = NativeCgroupError::Unavailable;
        let dir = self.directory.metadata().map_err(|_| unavailable)?;
        let events = self.events.metadata().map_err(|_| unavailable)?;
        if !dir.is_dir()
            || !events.is_file()
            || (dir.dev(), dir.ino()) != (self.binding.cgroup_device, self.binding.cgroup_inode)
            || (events.dev(), events.ino()) != self.events_identity
            || events.dev() != dir.dev()
            || u64::try_from(
                rustix::fs::fstatfs(&self.directory)
                    .map_err(|_| unavailable)?
                    .f_type,
            )
            .ok()
                != Some(CGROUP2_MAGIC)
            || u64::try_from(
                rustix::fs::fstatfs(&self.events)
                    .map_err(|_| unavailable)?
                    .f_type,
            )
            .ok()
                != Some(CGROUP2_MAGIC)
        {
            return Err(mismatch);
        }
        Ok(())
    }
}

/// An OOM event may kill rustc rather than init, producing Cargo's ordinary
/// 101 exit. The leaf memory.events file can disappear during systemd teardown.
/// Linux counts memory.events hierarchically unless memory_localevents is set;
/// use the stable rootless user manager ancestor, pinned before task start.
/// Other activity under that ancestor can only cause conservative rejection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
struct MemoryCounters {
    oom: u64,
    kills: u64,
    groups: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NativeMemoryOutcome {
    Clean,
    EventObserved,
    Unknown,
}

/// Persist the counters and exact held ancestor identity alongside stop
/// evidence; an unknown or increased counter does not invalidate stop.
#[derive(serde::Serialize)]
pub(crate) struct NativeMemoryEvidence {
    pub(crate) outcome: NativeMemoryOutcome,
    mount_id: u64,
    ancestor_identity: (u64, u64),
    events_identity: (u64, u64),
    baseline: MemoryCounters,
    final_counters: Option<MemoryCounters>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MemoryHierarchy {
    mount_id: u64,
}

pub(crate) struct NativeValidationOomGuard {
    path: PathBuf,
    directory: File,
    events: File,
    identity: (u64, u64),
    events_identity: (u64, u64),
    hierarchy: MemoryHierarchy,
    baseline: MemoryCounters,
}

impl NativeValidationOomGuard {
    /// Called only before sending a native Validate start. The operator must
    /// qualify the trusted host's stable cgroup2 mount and dedicated UID.
    pub(crate) fn acquire(host_uid: u32) -> Result<Self, NativeCgroupError> {
        use rustix::fs::{Mode, OFlags, open, openat};
        let unavailable = NativeCgroupError::Unavailable;
        if host_uid == 0 || crate::supervisor_lock::current_uid().ok() != Some(host_uid) {
            return Err(NativeCgroupError::InvalidIdentity);
        }
        let hierarchy = memory_hierarchy()?;
        let path = Path::new(CGROUP_ROOT).join(format!(
            "user.slice/user-{host_uid}.slice/user@{host_uid}.service"
        ));
        let directory = File::from(
            open(
                &path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable)?,
        );
        let events = File::from(
            openat(
                &directory,
                "memory.events",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| unavailable)?,
        );
        let dm = directory.metadata().map_err(|_| unavailable)?;
        let em = events.metadata().map_err(|_| unavailable)?;
        let baseline = read_memory_counters(&events)?;
        let guard = Self {
            path,
            directory,
            events,
            identity: (dm.dev(), dm.ino()),
            events_identity: (em.dev(), em.ino()),
            hierarchy,
            baseline,
        };
        guard.check_identity()?;
        if guard.outcome() != NativeMemoryOutcome::Clean {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        Ok(guard)
    }

    fn check_identity(&self) -> Result<(), NativeCgroupError> {
        let unavailable = NativeCgroupError::Unavailable;
        let dm = self.directory.metadata().map_err(|_| unavailable)?;
        let em = self.events.metadata().map_err(|_| unavailable)?;
        let fs = |file: &File| {
            rustix::fs::fstatfs(file)
                .ok()
                .and_then(|v| u64::try_from(v.f_type).ok())
        };
        if !dm.is_dir()
            || !em.is_file()
            || (dm.dev(), dm.ino()) != self.identity
            || (em.dev(), em.ino()) != self.events_identity
            || dm.dev() != em.dev()
            || fs(&self.directory) != Some(CGROUP2_MAGIC)
            || fs(&self.events) != Some(CGROUP2_MAGIC)
            || self.path.canonicalize().ok().as_ref() != Some(&self.path)
            || current_path_identity(&self.path)? != Some(self.identity)
            || current_path_identity(&self.path.join("memory.events"))?
                != Some(self.events_identity)
            || memory_hierarchy()? != self.hierarchy
        {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        Ok(())
    }

    fn outcome(&self) -> NativeMemoryOutcome {
        self.evidence().outcome
    }

    fn evidence(&self) -> NativeMemoryEvidence {
        let read = (|| {
            self.check_identity()?;
            let now = read_memory_counters(&self.events)?;
            self.check_identity()?;
            Ok::<_, NativeCgroupError>(now)
        })();
        let final_counters = read.ok();
        NativeMemoryEvidence {
            outcome: classify_memory_outcome(self.baseline, final_counters),
            mount_id: self.hierarchy.mount_id,
            ancestor_identity: self.identity,
            events_identity: self.events_identity,
            baseline: self.baseline,
            final_counters,
        }
    }
}

fn memory_hierarchy() -> Result<MemoryHierarchy, NativeCgroupError> {
    parse_memory_hierarchy(&read_small(Path::new("/proc/self/mountinfo"))?)
}

/// Require a unique, full-root cgroup2 mount and no nested mount hiding a
/// descendant. Treat the legacy local-only accounting option as unsupported.
fn parse_memory_hierarchy(text: &str) -> Result<MemoryHierarchy, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut found = None;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let mut fields = left.split_ascii_whitespace();
        let mount_id = fields.next().ok_or(invalid)?;
        let _parent_id = fields.next().ok_or(invalid)?;
        let _device = fields.next().ok_or(invalid)?;
        let root = fields.next().ok_or(invalid)?;
        let mount = fields.next().ok_or(invalid)?;
        if mount.starts_with("/sys/fs/cgroup/") {
            return Err(invalid);
        }
        if mount != CGROUP_ROOT {
            continue;
        }
        let mut right = right.split_ascii_whitespace();
        if root != "/" || right.next() != Some("cgroup2") {
            return Err(invalid);
        }
        let _source = right.next().ok_or(invalid)?;
        let options = right.next().ok_or(invalid)?;
        if right.next().is_some()
            || options.split(',').any(|v| v == "memory_localevents")
            || found.is_some()
        {
            return Err(invalid);
        }
        found = Some(MemoryHierarchy {
            mount_id: mount_id.parse().map_err(|_| invalid)?,
        });
    }
    found.ok_or(invalid)
}

fn read_memory_counters(file: &File) -> Result<MemoryCounters, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut bytes = [0u8; MAX_CGROUP_FILE];
    let n =
        rustix::io::pread(file, &mut bytes[..], 0).map_err(|_| NativeCgroupError::Unavailable)?;
    if n == bytes.len() {
        return Err(invalid);
    }
    parse_memory_counters(std::str::from_utf8(&bytes[..n]).map_err(|_| invalid)?)
}

fn parse_memory_counters(text: &str) -> Result<MemoryCounters, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    if !text.ends_with('\n') {
        return Err(invalid);
    }
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_ascii_whitespace();
        let key = parts.next().ok_or(invalid)?;
        let value = parts.next().ok_or(invalid)?;
        if parts.next().is_some()
            || value.is_empty()
            || !value.bytes().all(|v| v.is_ascii_digit())
            || fields
                .insert(key, value.parse::<u64>().map_err(|_| invalid)?)
                .is_some()
        {
            return Err(invalid);
        }
    }
    Ok(MemoryCounters {
        oom: *fields.get("oom").ok_or(invalid)?,
        kills: *fields.get("oom_kill").ok_or(invalid)?,
        groups: *fields.get("oom_group_kill").ok_or(invalid)?,
    })
}

fn classify_memory_outcome(
    baseline: MemoryCounters,
    now: Option<MemoryCounters>,
) -> NativeMemoryOutcome {
    let Some(now) = now else {
        return NativeMemoryOutcome::Unknown;
    };
    if now.oom < baseline.oom || now.kills < baseline.kills || now.groups < baseline.groups {
        NativeMemoryOutcome::Unknown
    } else if now == baseline {
        NativeMemoryOutcome::Clean
    } else {
        NativeMemoryOutcome::EventObserved
    }
}

fn binding_path(binding: &SupervisorBinding) -> Result<PathBuf, NativeCgroupError> {
    let path = Path::new(&binding.cgroup_path);
    let relative = path
        .strip_prefix("/")
        .map_err(|_| NativeCgroupError::CgroupMismatch)?;
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(NativeCgroupError::CgroupMismatch);
    }
    Ok(Path::new(CGROUP_ROOT).join(relative))
}

fn current_path_identity(path: &Path) -> Result<Option<(u64, u64)>, NativeCgroupError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() => Ok(Some((meta.dev(), meta.ino()))),
        Ok(_) => Err(NativeCgroupError::CgroupMismatch),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(NativeCgroupError::Unavailable),
    }
}

fn observe_pid_namespace_init(pid: u32) -> Result<(u64, u64), NativeCgroupError> {
    let mismatch = NativeCgroupError::CgroupMismatch;
    let unavailable = NativeCgroupError::Unavailable;
    let status = read_small(Path::new(&format!("/proc/{pid}/status")))?;
    let mut nspid = status
        .lines()
        .filter_map(|line| line.strip_prefix("NSpid:"));
    let ids: Vec<u32> = nspid
        .next()
        .ok_or(mismatch)?
        .split_ascii_whitespace()
        .map(|v| v.parse::<u32>().map_err(|_| mismatch))
        .collect::<Result<_, _>>()?;
    if nspid.next().is_some() || ids != [pid, 1] {
        return Err(mismatch);
    }
    let ns = fs::metadata(format!("/proc/{pid}/ns/pid")).map_err(|_| unavailable)?;
    let host = fs::metadata("/proc/self/ns/pid").map_err(|_| unavailable)?;
    let identity = (ns.dev(), ns.ino());
    if identity == (host.dev(), host.ino()) || ns.ino() == 0 {
        return Err(mismatch);
    }
    Ok(identity)
}

fn pidfd_flags(fd: &rustix::fd::OwnedFd) -> Result<rustix::event::PollFlags, NativeCgroupError> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let count = poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| NativeCgroupError::Unavailable)?;
    let flags = fds[0].revents();
    if (count == 0 && flags.is_empty()) || (count == 1 && !flags.is_empty()) {
        Ok(flags)
    } else {
        Err(NativeCgroupError::CgroupMismatch)
    }
}

fn is_reaped_pidfd(flags: rustix::event::PollFlags) -> bool {
    use rustix::event::PollFlags;
    // Linux v6.18 fs/pidfs.c: IN/RDNORM for exited, with HUP only
    // after pid_task no longer exists (reaped). Error flags never pass.
    flags.contains(PollFlags::IN | PollFlags::HUP)
        && (flags - (PollFlags::IN | PollFlags::HUP | PollFlags::RDNORM)).is_empty()
}

fn read_held_population(events: &File) -> Result<HeldPopulation, NativeCgroupError> {
    let mut buf = [0_u8; MAX_CGROUP_FILE];
    match rustix::io::pread(events, &mut buf[..], 0) {
        Ok(n) if n < buf.len() => parse_population(&buf[..n]),
        Ok(_) => Err(NativeCgroupError::CgroupMismatch),
        Err(rustix::io::Errno::NODEV) => Ok(HeldPopulation::Deactivated),
        Err(_) => Err(NativeCgroupError::Unavailable),
    }
}

fn parse_population(bytes: &[u8]) -> Result<HeldPopulation, NativeCgroupError> {
    match bytes {
        b"populated 0\nfrozen 0\n" | b"populated 0\nfrozen 1\n" => Ok(HeldPopulation::Empty),
        b"populated 1\nfrozen 0\n" | b"populated 1\nfrozen 1\n" => Ok(HeldPopulation::Populated),
        _ => Err(NativeCgroupError::CgroupMismatch),
    }
}

fn classify_held_empty(
    population: HeldPopulation,
    current: Option<(u64, u64)>,
    identity: (u64, u64),
) -> Result<HeldCgroupEmpty, NativeCgroupError> {
    match (population, current) {
        (HeldPopulation::Empty, Some(actual)) if actual == identity => {
            Ok(HeldCgroupEmpty::PresentEmpty)
        }
        (HeldPopulation::Deactivated, None) => Ok(HeldCgroupEmpty::RemovedEmpty),
        _ => Err(NativeCgroupError::CgroupMismatch),
    }
}

fn check_controllers(controllers: &str) -> Result<(), NativeCgroupError> {
    for required in ["cpu", "memory", "pids"] {
        if !controllers
            .split_ascii_whitespace()
            .any(|actual| actual == required)
        {
            return Err(NativeCgroupError::MissingController);
        }
    }
    Ok(())
}

fn check_effective_limits(
    memory: &str,
    cpu: &str,
    pids: &str,
    swap: &str,
    limits: NativeResourceLimits,
) -> Result<(), NativeCgroupError> {
    limits.validate()?;
    let invalid = NativeCgroupError::InvalidLimits;
    let memory = memory.trim_ascii().parse::<u64>().map_err(|_| invalid)?;
    let pids = pids.trim_ascii().parse::<u64>().map_err(|_| invalid)?;
    let swap = swap.trim_ascii().parse::<u64>().map_err(|_| invalid)?;
    let mut cpu = cpu.split_ascii_whitespace();
    let quota = cpu
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(invalid)?;
    let period = cpu
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(invalid)?;
    if cpu.next().is_some()
        || memory == 0
        || quota == 0
        || pids == 0
        || period == 0
        || swap != 0
        || memory > limits.memory_bytes
        || pids > limits.pids_limit
        || u128::from(quota) * u128::from(limits.cpu_period_micros)
            > u128::from(limits.cpu_quota_micros) * u128::from(period)
    {
        return Err(invalid);
    }
    Ok(())
}

fn status_field<'a>(status: &'a str, name: &str) -> Result<&'a str, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut values = status.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key == name).then_some(value.trim())
    });
    let value = values.next().ok_or(invalid)?;
    if values.next().is_some() {
        return Err(invalid);
    }
    Ok(value)
}

#[cfg(test)]
fn closed_gate_child_pid(procs: &str, init: u32) -> Result<u32, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let pids = procs
        .lines()
        .map(|value| value.parse::<u32>().map_err(|_| invalid))
        .collect::<Result<Vec<_>, _>>()?;
    if init == 0
        || pids.len() != 2
        || pids[0] == pids[1]
        || pids.contains(&0)
        || !pids.contains(&init)
    {
        return Err(invalid);
    }
    pids.into_iter().find(|pid| *pid != init).ok_or(invalid)
}

#[cfg(test)]
#[test]
fn closed_gate_fixture_requires_exact_init_and_one_child() {
    assert_eq!(closed_gate_child_pid("100\n101\n", 100).unwrap(), 101);
    assert_eq!(closed_gate_child_pid("101\n100\n", 100).unwrap(), 101);
    for procs in [
        "100\n",
        "100\n101\n102\n",
        "100\n100\n",
        "101\n102\n",
        "0\n100\n",
        "100\n-1\n",
    ] {
        assert!(closed_gate_child_pid(procs, 100).is_err());
    }
}

fn check_validation_status(status: &str, uid: u32, gid: u32) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    for (field, id) in [("Uid", uid), ("Gid", gid)] {
        let values = status_field(status, field)?
            .split_ascii_whitespace()
            .map(|v| v.parse::<u32>().map_err(|_| invalid))
            .collect::<Result<Vec<_>, _>>()?;
        if values != [id; 4] {
            return Err(invalid);
        }
    }
    if status_field(status, "Groups")?
        .split_ascii_whitespace()
        .any(|v| v.parse::<u32>().ok() != Some(gid))
        || status_field(status, "NoNewPrivs")? != "1"
        || status_field(status, "Seccomp")? != "2"
        || status_field(status, "Seccomp_filters")?
            .parse::<u32>()
            .ok()
            .is_none_or(|n| n == 0)
    {
        return Err(invalid);
    }
    for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let value = status_field(status, field)?;
        if value.len() != 16 || !value.bytes().all(|b| b == b'0') {
            return Err(invalid);
        }
    }
    Ok(())
}

fn check_validation_network(devices: &str) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut lines = devices.lines();
    if !lines.next().is_some_and(|v| v.starts_with("Inter-|"))
        || !lines
            .next()
            .is_some_and(|v| v.trim_start().starts_with("face |"))
    {
        return Err(invalid);
    }
    let line = lines.next().ok_or(invalid)?;
    let (name, counters) = line.split_once(':').ok_or(invalid)?;
    let counters = counters.split_ascii_whitespace().collect::<Vec<_>>();
    if name.trim() != "lo"
        || lines.next().is_some()
        || counters.len() != 16
        || counters.iter().any(|v| v.parse::<u64>().is_err())
    {
        return Err(invalid);
    }
    Ok(())
}

fn check_validation_mountinfo(mountinfo: &str) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    const REQUIRED_RO: [&str; 6] = [
        "/",
        "/source",
        "/run/mipsorcu/start-gate",
        "/sbin/tini",
        "/sys",
        "/sys/fs/cgroup",
    ];
    const ALLOWED_RW: [&str; 9] = [
        "/proc",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/tmp",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/hostname",
    ];
    let mut required = std::collections::BTreeSet::new();
    let mut tmp = false;
    for line in mountinfo.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        let fs = right.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fs.len() != 3 || !fields[4].starts_with('/') {
            return Err(invalid);
        }
        let (target, options) = (fields[4], fields[5].split(',').collect::<Vec<_>>());
        let ro = options.contains(&"ro");
        let rw = options.contains(&"rw");
        if ro == rw || (rw && !ALLOWED_RW.contains(&target)) {
            return Err(invalid);
        }
        if REQUIRED_RO.contains(&target) && (!ro || !required.insert(target)) {
            return Err(invalid);
        }
        if target == "/tmp" {
            if tmp
                || !rw
                || fs[0] != "tmpfs"
                || !options.contains(&"nosuid")
                || !options.contains(&"nodev")
                || options.contains(&"noexec")
            {
                return Err(invalid);
            }
            tmp = true;
        }
    }
    if required.len() != REQUIRED_RO.len() || !tmp {
        return Err(invalid);
    }
    Ok(())
}

fn check_review_mountinfo(
    role: crate::native_claude_channel_worker::NativeReadRole,
    mountinfo: &str,
) -> Result<(), NativeCgroupError> {
    use crate::{
        claude_review_worker::REVIEW_RUN_DIRECTORY, codex_adapter::CODEX_RUN_DIRECTORY,
        codex_plan_worker::INFERENCE_PROFILE_DIRECTORY, inference_egress::WORKER_GATEWAY_SOCKET,
        native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
    };
    let invalid = NativeCgroupError::CgroupMismatch;
    let required_ro = [
        "/",
        "/sbin/tini",
        "/sys",
        "/sys/fs/cgroup",
        "/run/mipsorcu/start-gate",
        WORKER_GATEWAY_SOCKET,
        WORKER_CHANNEL_SOCKET,
    ];
    let allowed_rw = [
        "/proc",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/hostname",
        INFERENCE_PROFILE_DIRECTORY,
        role.run_directory(),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for line in mountinfo.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        let fs = right.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fs.len() != 3 || !fields[4].starts_with('/') {
            return Err(invalid);
        }
        let target = fields[4];
        let options = fields[5].split(',').collect::<Vec<_>>();
        let ro = options.contains(&"ro");
        let rw = options.contains(&"rw");
        if (matches!(target, REVIEW_RUN_DIRECTORY | CODEX_RUN_DIRECTORY)
            && target != role.run_directory())
            || ro == rw
            || (rw && !allowed_rw.contains(&target))
            || target == "/source"
            || target.starts_with("/source/")
            || target == "/workspace"
            || target.starts_with("/workspace/")
        {
            return Err(invalid);
        }
        if required_ro.contains(&target) && (!ro || !seen.insert(target)) {
            return Err(invalid);
        }
        if target == role.run_directory() || target == INFERENCE_PROFILE_DIRECTORY {
            if !rw || !seen.insert(target) {
                return Err(invalid);
            }
            if target == role.run_directory()
                && (fs[0] != "tmpfs"
                    || !["nosuid", "nodev", "noexec"]
                        .iter()
                        .all(|v| options.contains(v)))
            {
                return Err(invalid);
            }
        }
    }
    if seen.len() != required_ro.len() + 2 {
        return Err(invalid);
    }
    Ok(())
}

fn check_patch_apply_mountinfo(raw: &str) -> Result<(), NativeCgroupError> {
    use crate::{
        codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
        containerd_patch_apply_recipe::PATCH_RUNTIME, inference_egress::WORKER_GATEWAY_SOCKET,
        native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
        patch_apply_worker::NATIVE_PATCH_INPUT,
    };
    let invalid = NativeCgroupError::CgroupMismatch;
    let required_ro = [
        "/",
        "/sbin/tini",
        "/sys",
        "/sys/fs/cgroup",
        "/run/mipsorcu/start-gate",
        NATIVE_PATCH_INPUT,
    ];
    let allowed_rw = [
        "/proc",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/hostname",
        "/workspace",
        PATCH_RUNTIME,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let fields = left.split_ascii_whitespace().collect::<Vec<_>>();
        let fs = right.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 || fs.len() != 3 || !fields[4].starts_with('/') {
            return Err(invalid);
        }
        let target = fields[4];
        let opts = fields[5].split(',').collect::<Vec<_>>();
        let ro = opts.contains(&"ro");
        let rw = opts.contains(&"rw");
        if ro == rw
            || (rw && !allowed_rw.contains(&target))
            || target == "/source"
            || target.starts_with("/source/")
            || target.starts_with("/workspace/")
            || target == INFERENCE_PROFILE_DIRECTORY
            || target.starts_with(&format!("{INFERENCE_PROFILE_DIRECTORY}/"))
            || target == WORKER_GATEWAY_SOCKET
            || target == WORKER_CHANNEL_SOCKET
        {
            return Err(invalid);
        }
        if required_ro.contains(&target) && (!ro || !seen.insert(target)) {
            return Err(invalid);
        }
        if target == PATCH_RUNTIME || target == "/workspace" {
            if !rw || !seen.insert(target) {
                return Err(invalid);
            }
            if target == PATCH_RUNTIME
                && (fs[0] != "tmpfs"
                    || !["nosuid", "nodev", "noexec"]
                        .iter()
                        .all(|v| opts.contains(v)))
            {
                return Err(invalid);
            }
        }
    }
    if seen.len() != required_ro.len() + 2 {
        return Err(invalid);
    }
    Ok(())
}

fn check_validation_rlimits(limits: &str) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::InvalidLimits;
    for (name, soft_hard, unit) in [
        ("Max core file size", ["0", "0"], "bytes"),
        ("Max open files", ["4096", "4096"], "files"),
    ] {
        let mut entries = limits.lines().filter_map(|line| line.strip_prefix(name));
        let vals = entries
            .next()
            .ok_or(invalid)?
            .split_ascii_whitespace()
            .collect::<Vec<_>>();
        if entries.next().is_some() || vals != [soft_hard[0], soft_hard[1], unit] {
            return Err(invalid);
        }
    }
    Ok(())
}

fn read_small(path: &Path) -> Result<String, NativeCgroupError> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| NativeCgroupError::Unavailable)?
        .take((MAX_CGROUP_FILE + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| NativeCgroupError::Unavailable)?;
    if bytes.len() > MAX_CGROUP_FILE {
        return Err(NativeCgroupError::Unavailable);
    }
    String::from_utf8(bytes).map_err(|_| NativeCgroupError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_status_requires_exact_mapped_ids_caps_and_seccomp() {
        let status = concat!(
            "Uid:\t1000 1000 1000 1000\n",
            "Gid:\t1000 1000 1000 1000\n",
            "Groups:\t1000\n",
            "NoNewPrivs:\t1\n",
            "Seccomp:\t2\n",
            "Seccomp_filters:\t1\n",
            "CapInh:\t0000000000000000\n",
            "CapPrm:\t0000000000000000\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t0000000000000000\n",
            "CapAmb:\t0000000000000000\n"
        );
        assert!(check_validation_status(status, 1000, 1000).is_ok());
        for (from, to) in [
            ("Uid:\t1000 1000 1000 1000", "Uid:\t1000 1000 1000 0"),
            ("Groups:\t1000", "Groups:\t1000 1001"),
            ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("Seccomp:\t2", "Seccomp:\t0"),
            ("Seccomp_filters:\t1", "Seccomp_filters:\t0"),
            ("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000001"),
            ("CapAmb:", "Wrong:"),
        ] {
            assert!(check_validation_status(&status.replace(from, to), 1000, 1000).is_err());
        }
        assert!(
            check_validation_status(&format!("{status}Uid: 1000 1000 1000 1000\n"), 1000, 1000)
                .is_err()
        );
    }

    #[test]
    fn validation_network_rejects_any_other_interface() {
        let header = "Inter-| Receive | Transmit\n face | bytes packets errs drop fifo frame compressed multicast | bytes packets errs drop fifo colls carrier compressed\n";
        let counters = "0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        let good = format!("{header} lo: {counters}\n");
        assert!(check_validation_network(&good).is_ok());
        assert!(check_validation_network(&format!("{good}eth0: {counters}\n")).is_err());
        assert!(check_validation_network(header).is_err());
        assert!(check_validation_network(&good.replace("lo:", "eth0:")).is_err());
    }

    #[test]
    fn validation_mounts_prohibit_writeable_source_and_unknown_writes() {
        let mut good = String::new();
        for target in [
            "/",
            "/source",
            "/run/mipsorcu/start-gate",
            "/sbin/tini",
            "/sys",
            "/sys/fs/cgroup",
        ] {
            good.push_str(&format!("1 0 0:1 / {target} ro - overlay overlay rw\n"));
        }
        good.push_str("2 1 0:2 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n");
        good.push_str("3 1 0:3 / /proc rw,nosuid,nodev,noexec - proc proc rw\n");
        assert!(check_validation_mountinfo(&good).is_ok());
        for (from, to) in [
            ("/source ro", "/source rw"),
            ("/sys/fs/cgroup ro", "/sys/fs/cgroup rw"),
            ("/run/mipsorcu/start-gate ro", "/wrong ro"),
            ("/tmp rw,nosuid,nodev", "/tmp rw,nosuid,nodev,noexec"),
            ("- tmpfs tmpfs rw", "- overlay overlay rw"),
            ("/proc rw", "/unexpected rw"),
        ] {
            assert!(check_validation_mountinfo(&good.replace(from, to)).is_err());
        }
        assert!(
            check_validation_mountinfo(&format!(
                "{good}4 1 0:4 / /source ro - overlay overlay rw\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn native_review_mount_contract_excludes_source_workspace_and_writable_channels() {
        use crate::{
            claude_review_worker::REVIEW_RUN_DIRECTORY,
            codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
            inference_egress::WORKER_GATEWAY_SOCKET,
            native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
        };
        let mut good = String::new();
        for target in [
            "/",
            "/sbin/tini",
            "/sys",
            "/sys/fs/cgroup",
            "/run/mipsorcu/start-gate",
            WORKER_GATEWAY_SOCKET,
            WORKER_CHANNEL_SOCKET,
        ] {
            good.push_str(&format!("1 0 0:1 / {target} ro - overlay overlay rw\n"));
        }
        good.push_str(&format!(
            "2 1 0:2 / {REVIEW_RUN_DIRECTORY} rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        ));
        good.push_str(&format!(
            "3 1 0:3 / {INFERENCE_PROFILE_DIRECTORY} rw - ext4 /dev/none rw\n"
        ));
        assert!(
            check_review_mountinfo(
                crate::native_claude_channel_worker::NativeReadRole::ClaudeReview,
                &good
            )
            .is_ok()
        );
        let plan_mounts = good.replace(
            REVIEW_RUN_DIRECTORY,
            crate::codex_adapter::CODEX_RUN_DIRECTORY,
        );
        use crate::native_claude_channel_worker::NativeReadRole;
        assert!(check_review_mountinfo(NativeReadRole::CodexPlan, &plan_mounts).is_ok());
        assert!(check_review_mountinfo(NativeReadRole::CodexPlan, &good).is_err());
        assert!(check_review_mountinfo(NativeReadRole::ClaudeReview, &plan_mounts).is_err());
        assert!(
            check_review_mountinfo(
                NativeReadRole::CodexPlan,
                &format!("{plan_mounts}4 1 0:4 / {REVIEW_RUN_DIRECTORY} ro - tmpfs tmpfs rw\n")
            )
            .is_err()
        );
        for path in [WORKER_CHANNEL_SOCKET, WORKER_GATEWAY_SOCKET] {
            assert!(
                check_review_mountinfo(
                    crate::native_claude_channel_worker::NativeReadRole::ClaudeReview,
                    &good.replace(&format!("{path} ro"), &format!("{path} rw"))
                )
                .is_err()
            );
        }
        assert!(
            check_review_mountinfo(
                crate::native_claude_channel_worker::NativeReadRole::ClaudeReview,
                &good.replace("rw,nosuid,nodev,noexec", "rw,nosuid,nodev")
            )
            .is_err()
        );
        assert!(
            check_review_mountinfo(
                crate::native_claude_channel_worker::NativeReadRole::ClaudeReview,
                &format!("{good}4 1 0:4 / /workspace ro - ext4 /dev/none rw\n")
            )
            .is_err()
        );
    }

    #[test]
    fn native_apply_ordinary_mounts_reject_unverified_devices_and_masks() {
        let mut good = String::new();
        for target in [
            "/",
            "/sbin/tini",
            "/sys",
            "/sys/fs/cgroup",
            "/run/mipsorcu/start-gate",
            crate::patch_apply_worker::NATIVE_PATCH_INPUT,
        ] {
            good.push_str(&format!("1 0 0:1 / {target} ro - overlay overlay rw\n"));
        }
        good.push_str("/invalid"); // a malformed line must not be ignored
        assert!(check_patch_apply_mountinfo(&good).is_err());
        good.truncate(good.len() - "/invalid".len());
        good.push_str("2 1 0:2 / /workspace rw - ext4 /dev/none rw\n");
        good.push_str(&format!(
            "3 1 0:3 / {} rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n",
            crate::containerd_patch_apply_recipe::PATCH_RUNTIME
        ));
        assert!(check_patch_apply_mountinfo(&good).is_ok());
        for target in [
            "/dev/null",
            "/dev/sda",
            "/proc/kcore",
            "/proc/sys",
            "/workspace/extra",
        ] {
            assert!(
                check_patch_apply_mountinfo(&format!(
                    "{good}4 1 0:4 / {target} rw - ext4 /dev/none rw\n"
                ))
                .is_err(),
                "{target} must have independent proof or be refused"
            );
        }
    }

    #[test]
    fn validation_process_limits_cannot_be_inherited_or_relaxed() {
        let good = "Limit Soft Limit Hard Limit Units\nMax core file size        0                    0                    bytes\nMax open files            4096                 4096                 files\n";
        assert!(check_validation_rlimits(good).is_ok());
        assert!(check_validation_rlimits(&good.replace("4096", "8192")).is_err());
        assert!(
            check_validation_rlimits(
                &good.replace("0                    0", "0                    unlimited")
            )
            .is_err()
        );
        assert!(check_validation_rlimits(&good.replace("Max open files", "Other")).is_err());
    }

    #[test]
    fn validation_memory_counters_are_strict_and_monotonic() {
        let plain = "low 0\nhigh 0\nmax 1\noom 0\noom_kill 0\noom_group_kill 0\n";
        let baseline = parse_memory_counters(plain).unwrap();
        assert_eq!(baseline, MemoryCounters::default());
        assert_eq!(
            classify_memory_outcome(baseline, Some(baseline)),
            NativeMemoryOutcome::Clean
        );
        let partial = parse_memory_counters(&plain.replace("oom_kill 0", "oom_kill 1")).unwrap();
        assert_eq!(
            classify_memory_outcome(baseline, Some(partial)),
            NativeMemoryOutcome::EventObserved
        );
        assert_eq!(
            classify_memory_outcome(partial, Some(baseline)),
            NativeMemoryOutcome::Unknown
        );
        assert_eq!(
            classify_memory_outcome(baseline, None),
            NativeMemoryOutcome::Unknown
        );
        for malformed in [
            "",
            "oom 0\noom_kill 0\n",
            "oom 0\noom_kill 0\noom_kill 1\noom_group_kill 0\n",
            "oom 0\noom_kill +0\noom_group_kill 0\n",
            "oom 0\noom_kill 0\noom_group_kill 0",
            "oom 0\noom_kill 18446744073709551616\noom_group_kill 0\n",
        ] {
            assert!(parse_memory_counters(malformed).is_err());
        }
    }

    #[test]
    fn validation_memory_requires_full_hierarchical_cgroup_mount() {
        let correct =
            "27 21 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup rw,nsdelegate\n";
        assert_eq!(parse_memory_hierarchy(correct).unwrap().mount_id, 27);
        for bad in [
            correct.replace("rw,nsdelegate", "rw,nsdelegate,memory_localevents"),
            correct.replace(" / /sys", " /restricted /sys"),
            correct.replace("cgroup2", "cgroup"),
            format!("{correct}{correct}"),
            format!("{correct}28 27 0:30 / /sys/fs/cgroup/sub rw - tmpfs tmpfs rw\n"),
        ] {
            assert!(parse_memory_hierarchy(&bad).is_err());
        }
    }

    #[test]
    fn held_population_rejects_absence_alone_replacement_and_malformed_output() {
        let id = (42, 1234);
        assert_eq!(
            parse_population(b"populated 0\nfrozen 0\n"),
            Ok(HeldPopulation::Empty)
        );
        assert_eq!(
            parse_population(b"populated 1\nfrozen 0\n"),
            Ok(HeldPopulation::Populated)
        );
        for malformed in [
            b"".as_slice(),
            b"populated 0",
            b"populated 0\nfrozen 0\npopulated 1\n",
            b"populated 2\nfrozen 0\n",
        ] {
            assert!(parse_population(malformed).is_err());
        }
        assert_eq!(
            classify_held_empty(HeldPopulation::Empty, Some(id), id),
            Ok(HeldCgroupEmpty::PresentEmpty)
        );
        assert_eq!(
            classify_held_empty(HeldPopulation::Deactivated, None, id),
            Ok(HeldCgroupEmpty::RemovedEmpty)
        );
        for bad in [
            (HeldPopulation::Empty, None),
            (HeldPopulation::Populated, None),
            (HeldPopulation::Populated, Some(id)),
            (HeldPopulation::Empty, Some((42, 1235))),
            (HeldPopulation::Deactivated, Some(id)),
            (HeldPopulation::Deactivated, Some((42, 1235))),
        ] {
            assert!(classify_held_empty(bad.0, bad.1, id).is_err());
        }
    }

    #[test]
    fn pidfd_requires_reaped_task_not_just_ready_or_an_error() {
        use rustix::event::PollFlags as P;
        assert!(is_reaped_pidfd(P::IN | P::HUP));
        assert!(is_reaped_pidfd(P::IN | P::HUP | P::RDNORM));
        for bad in [
            P::empty(),
            P::IN,
            P::HUP,
            P::ERR,
            P::IN | P::HUP | P::ERR,
            P::IN | P::HUP | P::NVAL,
        ] {
            assert!(!is_reaped_pidfd(bad));
        }
    }

    #[test]
    fn containerd_pidfd_tracks_own_live_child_until_reaped() {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        use std::process::{Command, Stdio};
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let process = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        let fd = pidfd_open(process, PidfdFlags::empty());
        // Always close the child pipe and reap even on a failed pidfd call.
        let initial = fd.as_ref().ok().map(pidfd_flags);
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        let fd = fd.expect("valid Linux pidfd");
        assert_eq!(initial.unwrap(), Ok(rustix::event::PollFlags::empty()));
        assert!(is_reaped_pidfd(pidfd_flags(&fd).unwrap()));
    }

    #[test]
    fn exact_scope_is_required_not_an_id_substring() {
        let id = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
        let path = format!(
            "/user.slice/user-1000.slice/user@1000.service/user.slice/nerdctl-{}.scope",
            id.as_str()
        );
        assert_eq!(
            parse_native_cgroup_path(&format!("0::{path}\n"), 1000, &id),
            Ok(PathBuf::from(&path))
        );
        assert!(parse_native_cgroup_path(&format!("0::{path}.fake\n"), 1000, &id).is_err());
        assert!(parse_native_cgroup_path(&format!("0::/other/{path}\n"), 1000, &id).is_err());
        assert!(parse_native_cgroup_path(&format!("0::{path}\n0::{path}\n"), 1000, &id).is_err());
        assert!(parse_native_cgroup_path(&format!("0::{path}\n"), 1001, &id).is_err());
    }

    #[test]
    fn unbounded_limits_and_missing_controllers_fail_closed() {
        let limits = NativeResourceLimits {
            memory_bytes: 128 * 1024 * 1024,
            cpu_quota_micros: 50000,
            cpu_period_micros: 100000,
            pids_limit: 32,
        };
        assert_eq!(check_controllers("cpu memory pids io"), Ok(()));
        assert!(check_controllers("cpu io pids").is_err());
        assert_eq!(
            check_effective_limits("134217728\n", "50000 100000\n", "32\n", "0\n", limits),
            Ok(())
        );
        for (mem, cpu, pids, swap) in [
            ("max", "50000 100000", "32", "0"),
            ("134217728", "max 100000", "32", "0"),
            ("134217728", "50000 100000", "max", "0"),
            ("134217728", "50000 100000", "32", "max"),
            ("134217728", "50000 100000", "32", "1"),
            ("134217728", "50000 0", "32", "0"),
            ("134217728", "50000 100000 trailing", "32", "0"),
        ] {
            assert!(check_effective_limits(mem, cpu, pids, swap, limits).is_err());
        }
    }
}
