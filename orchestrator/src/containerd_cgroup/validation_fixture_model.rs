//! Qualification-only process-tree predicate for the digest-pinned ARM64
//! RustChecks closed-gate fixture. This is a pure negative-control model;
//! it does not obtain a kernel observation, allow a start, or prove a stop.
use super::NativeCgroupError;
use crate::{
    containerd_validation_recipe::NATIVE_VALIDATION_GUARD, supervisor::CandidateCheckProfile,
};
use std::collections::BTreeSet;

const GATE_TIMEOUT: &str = "120";
const GATE_SLEEP: &str = "0.02";
const GATE_WAIT: &str = "while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ImageExecutable {
    PinnedInit,
    Dash,
    Timeout,
    Sleep,
}

// These three byte digests are independently derived from the eight
// verified layers of the fixed ARM64 Validation image (manifest a123b9f3).
// A real observation must additionally compare the held guest-root inode
// with /proc/<pid>/exe and the process lifetime, not just name or digest.
fn classify_image_executable(
    path: &str,
    bytes: u64,
    sha3: &str,
) -> Result<ImageExecutable, NativeCgroupError> {
    match (path, bytes, sha3) {
        (
            "/usr/bin/dash",
            199256,
            "fe330223c961815525e700d29d791c7b86de5bfe78429eb21c88d14d4352d244",
        ) => Ok(ImageExecutable::Dash),
        (
            "/usr/bin/timeout",
            68472,
            "63410b094025808db81a0920064c2feed61e1b9b1ec17dd67c8c83ca37cbd826",
        ) => Ok(ImageExecutable::Timeout),
        (
            "/usr/bin/sleep",
            68048,
            "af6c27865b0a2ba44caab4fdc371cc8be9ebdaae748d91860d1afd468a85146a",
        ) => Ok(ImageExecutable::Sleep),
        _ => Err(NativeCgroupError::CgroupMismatch),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Member {
    pid: u32,
    parent: u32,
    namespace_pid: u32,
    start_ticks: u64,
    executable: ImageExecutable,
    argv: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StableTree {
    // Externally held process-lifetime handles are required in the real
    // observer; these values are only the pure snapshot matching contract.
    persistent: [(u32, u64); 4],
}

fn guard_argv() -> [&'static str; 5] {
    [
        "/bin/sh",
        "-ec",
        NATIVE_VALIDATION_GUARD,
        "mipsorcu-validate",
        CandidateCheckProfile::RustChecks.bootstrap(),
    ]
}
fn matches_argv(member: &Member, expected: &[&str]) -> bool {
    member
        .argv
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
}

fn descendants(
    init: u32,
    reported_pids: &[u32],
    members: &[Member],
) -> Result<StableTree, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let reported: BTreeSet<_> = reported_pids.iter().copied().collect();
    let actual: BTreeSet<_> = members.iter().map(|m| m.pid).collect();
    let namespace: BTreeSet<_> = members.iter().map(|m| m.namespace_pid).collect();
    if init == 0
        || !(4..=5).contains(&reported_pids.len())
        || reported.len() != reported_pids.len()
        || actual.len() != members.len()
        || reported != actual
        || namespace.len() != members.len()
        || actual.contains(&0)
        || namespace.contains(&0)
        || members
            .iter()
            .any(|m| m.start_ticks == 0 || m.parent == m.pid)
    {
        return Err(invalid);
    }
    let root = members.iter().find(|m| m.pid == init).ok_or(invalid)?;
    let mut tini_argv = vec!["/sbin/tini", "--"];
    tini_argv.extend(guard_argv());
    if root.namespace_pid != 1
        || root.parent == 0
        || actual.contains(&root.parent)
        || root.executable != ImageExecutable::PinnedInit
        || !matches_argv(root, &tini_argv)
    {
        return Err(invalid);
    }
    let child = |parent: &Member, executable, argv: &[&str]| {
        let mut children = members.iter().filter(|m| m.parent == parent.pid);
        let member = children.next().ok_or(invalid)?;
        if children.next().is_some()
            || member.executable != executable
            || !matches_argv(member, argv)
            || member.start_ticks < parent.start_ticks
        {
            return Err(invalid);
        }
        Ok(member)
    };
    let outer = child(root, ImageExecutable::Dash, &guard_argv())?;
    let timeout = child(
        outer,
        ImageExecutable::Timeout,
        &[
            "/usr/bin/timeout",
            "--signal=KILL",
            GATE_TIMEOUT,
            "/bin/sh",
            "-ec",
            GATE_WAIT,
        ],
    )?;
    let inner = child(
        timeout,
        ImageExecutable::Dash,
        &["/bin/sh", "-ec", GATE_WAIT],
    )?;
    // sleep exists only briefly. A complete, coherent snapshot may contain
    // zero or one sleep, but may never drop a PID that was reported.
    if members.len() == 5 {
        child(inner, ImageExecutable::Sleep, &["sleep", GATE_SLEEP])?;
    } else if members.iter().any(|m| m.parent == inner.pid) {
        return Err(invalid);
    }
    Ok(StableTree {
        persistent: [root, outer, timeout, inner].map(|m| (m.pid, m.start_ticks)),
    })
}

use super::{
    NativeHeldCgroup, NativeResourceLimits, binding_path, check_validation_network,
    check_validation_rlimits, check_validation_status, pidfd_flags, read_small, status_field,
};
use crate::{
    containerd_host_identity::{ObservedProcessLifetime, observe_process_lifetime},
    containerd_reconcile::NativeContainerId,
    supervisor_lock::SupervisorIntent,
};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, ResolveFlags, open, openat2},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn file_snapshot(m: &Metadata) -> (u64, u64, u32, u32, u32, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

fn root_for(pid: u32) -> Result<File, NativeCgroupError> {
    open(
        format!("/proc/{pid}/root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| NativeCgroupError::Unavailable)
}

fn identity(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

struct GuestImageExecutable {
    path: &'static str,
    file: File,
    metadata: Metadata,
    kind: ImageExecutable,
}

/// A test-only set of three exact regular image executables, held by FD.
/// It cannot authorize a process or create a production receipt.
pub(crate) struct ValidationFixtureImagePins {
    root: File,
    programs: Vec<GuestImageExecutable>,
}

impl ValidationFixtureImagePins {
    fn acquire(pid: u32, uid: u32, gid: u32) -> Result<Self, NativeCgroupError> {
        let unavailable = NativeCgroupError::Unavailable;
        let invalid = NativeCgroupError::CgroupMismatch;
        let root = root_for(pid)?;
        let mut programs = Vec::new();
        for path in ["/usr/bin/dash", "/usr/bin/timeout", "/usr/bin/sleep"] {
            let mut file = File::from(
                openat2(
                    &root,
                    path,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                    Mode::empty(),
                    ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
                )
                .map_err(|_| unavailable)?,
            );
            let metadata = file.metadata().map_err(|_| unavailable)?;
            if !metadata.is_file()
                || metadata.ino() == 0
                || metadata.uid() != uid
                || metadata.gid() != gid
                || metadata.mode() & 0o7777 != 0o755
                || !(1..=199256).contains(&metadata.len())
            {
                return Err(invalid);
            }
            let mut bytes = Vec::new();
            (&mut file)
                .take(metadata.len() + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| unavailable)?;
            if bytes.len() as u64 != metadata.len()
                || file_snapshot(&metadata)
                    != file_snapshot(&file.metadata().map_err(|_| unavailable)?)
            {
                return Err(invalid);
            }
            let hash = crate::artifact_receiver::hash_hex(&bytes);
            let kind = classify_image_executable(path, metadata.len(), &hash)?;
            programs.push(GuestImageExecutable {
                path,
                file,
                metadata,
                kind,
            });
        }
        Ok(Self { root, programs })
    }

    fn observe_executable(&self, proc: &Path) -> Result<ImageExecutable, NativeCgroupError> {
        let unavailable = NativeCgroupError::Unavailable;
        let invalid = NativeCgroupError::CgroupMismatch;
        let exe = proc.join("exe");
        let link = fs::read_link(&exe).map_err(|_| unavailable)?;
        let program = self
            .programs
            .iter()
            .find(|p| link == Path::new(p.path))
            .ok_or(invalid)?;
        let original = file_snapshot(&program.metadata);
        let current = File::from(
            openat2(
                &self.root,
                program.path,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|_| unavailable)?,
        );
        if original != file_snapshot(&program.file.metadata().map_err(|_| unavailable)?)
            || original != file_snapshot(&current.metadata().map_err(|_| unavailable)?)
            || original != file_snapshot(&fs::metadata(&exe).map_err(|_| unavailable)?)
            || fs::read_link(&exe).map_err(|_| unavailable)? != link
        {
            return Err(invalid);
        }
        Ok(program.kind)
    }
}

/// Static stage and elapsed time only; never retain raw /proc data, paths,
/// argv, environment or PIDs in diagnostics. The sample result remains the
/// sole authority for accepting any fixture observation.
#[derive(Clone, Copy)]
pub(crate) struct ValidationFixtureAttemptReport {
    pub(crate) stage: &'static str,
    pub(crate) error: Option<NativeCgroupError>,
    pub(crate) elapsed: Duration,
    /// On failure this is time until rejection, not a complete sample.
    pub(crate) coherent_elapsed: Option<Duration>,
}

pub(crate) struct ValidationFixtureTreeObservation {
    tree: StableTree,
    handles: Vec<(u32, ObservedProcessLifetime, OwnedFd)>,
}

impl ValidationFixtureTreeObservation {
    pub(crate) fn persistent_pids(&self) -> [u32; 4] {
        self.tree.persistent.map(|(pid, _)| pid)
    }

    fn still_live(&self) -> Result<(), NativeCgroupError> {
        for (pid, lifetime, fd) in &self.handles {
            if pidfd_flags(fd)? != rustix::event::PollFlags::empty()
                || observe_process_lifetime(*pid).map_err(|_| NativeCgroupError::Unavailable)?
                    != *lifetime
            {
                return Err(NativeCgroupError::CgroupMismatch);
            }
        }
        Ok(())
    }

    pub(crate) fn same_stable_tree(&self, other: &Self) -> Result<(), NativeCgroupError> {
        self.still_live()?;
        other.still_live()?;
        if self.tree != other.tree {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        Ok(())
    }
}

fn exact_members(path: &Path) -> Result<Vec<u32>, NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let mut result = read_small(path)?
        .lines()
        .map(|line| line.parse::<u32>().map_err(|_| invalid))
        .collect::<Result<Vec<_>, _>>()?;
    result.sort_unstable();
    if !(4..=5).contains(&result.len())
        || result.contains(&0)
        || result.windows(2).any(|w| w[0] == w[1])
    {
        return Err(invalid);
    }
    Ok(result)
}

fn direct_cgroup_only(path: &Path) -> Result<(), NativeCgroupError> {
    let invalid = NativeCgroupError::CgroupMismatch;
    let stat = read_small(&path.join("cgroup.stat"))?;
    let mut n = stat.lines().filter_map(|line| {
        let (key, value) = line.split_once(' ')?;
        (key == "nr_descendants").then_some(value)
    });
    if n.next() != Some("0") || n.next().is_some() {
        return Err(invalid);
    }
    Ok(())
}

impl NativeHeldCgroup {
    pub(crate) fn pin_validation_fixture_executables(
        &self,
        host_uid: u32,
        host_gid: u32,
    ) -> Result<ValidationFixtureImagePins, NativeCgroupError> {
        let pins = ValidationFixtureImagePins::acquire(self.pid, host_uid, host_gid)?;
        if pidfd_flags(&self.pidfd)? != rustix::event::PollFlags::empty()
            || observe_process_lifetime(self.pid).map_err(|_| NativeCgroupError::Unavailable)?
                != self.lifetime
        {
            return Err(NativeCgroupError::CgroupMismatch);
        }
        Ok(pins)
    }

    /// All PIDs in a single coherent sample must be observed. Transient
    /// churn may cause a rejected sample; only a wholly fresh sample may
    /// subsequently pass. The independent init/cgroup stop handle is outside
    /// this fixture-specific predicate and remains held.
    pub(crate) fn verify_closed_gate_validation_tree(
        &self,
        host_uid: u32,
        host_gid: u32,
        id: &NativeContainerId,
        intent: SupervisorIntent,
        limits: NativeResourceLimits,
        pins: &ValidationFixtureImagePins,
    ) -> (
        Result<ValidationFixtureTreeObservation, NativeCgroupError>,
        ValidationFixtureAttemptReport,
    ) {
        let attempt_started = Instant::now();
        let mut stage = "held-before";
        let mut coherent_started = None;
        let mut coherent_elapsed = None;
        let result = (|| {
            let invalid = NativeCgroupError::CgroupMismatch;
            let unavailable = NativeCgroupError::Unavailable;
            self.recheck_running(host_uid, id, intent, limits)?;
            let cgroup = binding_path(&self.binding)?;
            direct_cgroup_only(&cgroup)?;
            let procs = cgroup.join("cgroup.procs");
            stage = "members-before";
            coherent_started = Some(Instant::now());
            let reported = exact_members(&procs)?;
            stage = "init-root";
            let init_proc = PathBuf::from(format!("/proc/{}", self.pid));
            let root_meta = pins.root.metadata().map_err(|_| unavailable)?;
            let init_root = root_for(self.pid)?;
            if identity(&root_meta) != identity(&init_root.metadata().map_err(|_| unavailable)?) {
                return Err(invalid);
            }
            let mountinfo = read_small(&init_proc.join("mountinfo"))?;
            let cgroup_identity = read_small(&init_proc.join("cgroup"))?;
            let uid_map = read_small(&init_proc.join("uid_map"))?;
            let gid_map = read_small(&init_proc.join("gid_map"))?;
            let mut observations = Vec::new();
            let mut handles = Vec::new();
            for pid in &reported {
                stage = "member-lifetime";
                let lifetime = observe_process_lifetime(*pid).map_err(|_| unavailable)?;
                let handle = pidfd_open(
                    Pid::from_raw(i32::try_from(*pid).map_err(|_| invalid)?).ok_or(invalid)?,
                    PidfdFlags::empty(),
                )
                .map_err(|_| unavailable)?;
                if pidfd_flags(&handle)? != rustix::event::PollFlags::empty() {
                    return Err(invalid);
                }
                let proc = PathBuf::from(format!("/proc/{pid}"));
                stage = "member-status";
                let status = read_small(&proc.join("status"))?;
                check_validation_status(&status, host_uid, host_gid)?;
                let parent = status_field(&status, "PPid")?
                    .parse::<u32>()
                    .map_err(|_| invalid)?;
                let namespace = status_field(&status, "NSpid")?
                    .split_ascii_whitespace()
                    .map(|s| s.parse::<u32>().map_err(|_| invalid))
                    .collect::<Result<Vec<_>, _>>()?;
                if parent != lifetime.fixture_parent_pid()
                    || namespace.len() != 2
                    || namespace[0] != *pid
                {
                    return Err(invalid);
                }
                stage = "member-root-mount-cgroup-maps";
                let root = root_for(*pid)?;
                if identity(&root.metadata().map_err(|_| unavailable)?) != identity(&root_meta)
                    || read_small(&proc.join("mountinfo"))? != mountinfo
                    || read_small(&proc.join("cgroup"))? != cgroup_identity
                    || read_small(&proc.join("uid_map"))? != uid_map
                    || read_small(&proc.join("gid_map"))? != gid_map
                {
                    return Err(invalid);
                }
                stage = "member-namespaces";
                for ns in ["pid", "mnt", "ipc", "uts", "net", "cgroup", "user"] {
                    let a = fs::metadata(init_proc.join("ns").join(ns)).map_err(|_| unavailable)?;
                    let b = fs::metadata(proc.join("ns").join(ns)).map_err(|_| unavailable)?;
                    if a.ino() == 0 || identity(&a) != identity(&b) {
                        return Err(invalid);
                    }
                }
                stage = "member-network-rlimits";
                check_validation_network(&read_small(&proc.join("net/dev"))?)?;
                check_validation_rlimits(&read_small(&proc.join("limits"))?)?;
                stage = "member-executable";
                let executable = if *pid == self.pid {
                    // The caller has already independently proved fixed init
                    // executable against its host pin and the real mount.
                    ImageExecutable::PinnedInit
                } else {
                    pins.observe_executable(&proc)?
                };
                stage = "member-argv-lifetime";
                let cmdline = read_small(&proc.join("cmdline"))?;
                let argv = cmdline
                    .strip_suffix('\0')
                    .ok_or(invalid)?
                    .split('\0')
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if argv.iter().any(String::is_empty)
                    || pidfd_flags(&handle)? != rustix::event::PollFlags::empty()
                    || observe_process_lifetime(*pid).map_err(|_| unavailable)? != lifetime
                {
                    return Err(invalid);
                }
                observations.push(Member {
                    pid: *pid,
                    parent,
                    namespace_pid: namespace[1],
                    start_ticks: lifetime.fixture_start_ticks(),
                    executable,
                    argv,
                });
                handles.push((*pid, lifetime, handle));
            }
            stage = "topology";
            let tree = descendants(self.pid, &reported, &observations)?;
            stage = "members-after";
            if exact_members(&procs)? != reported
                || read_small(&init_proc.join("mountinfo"))? != mountinfo
            {
                return Err(invalid);
            }
            stage = "members-lifetime-after";
            for (pid, lifetime, handle) in &handles {
                if pidfd_flags(handle)? != rustix::event::PollFlags::empty()
                    || observe_process_lifetime(*pid).map_err(|_| unavailable)? != *lifetime
                {
                    return Err(invalid);
                }
            }
            coherent_elapsed = coherent_started.map(|started| started.elapsed());
            stage = "held-after";
            direct_cgroup_only(&cgroup)?;
            self.recheck_running(host_uid, id, intent, limits)?;
            // Only the persistent identities are held between complete samples.
            // The short-lived leaf was checked as part of the entire snapshot.
            handles.retain(|(pid, _, _)| tree.persistent.iter().any(|(p, _)| p == pid));
            let result = ValidationFixtureTreeObservation { tree, handles };
            stage = "persistent-lifetime";
            result.still_live()?;
            stage = "complete";
            Ok(result)
        })();
        let report = ValidationFixtureAttemptReport {
            stage,
            error: result.as_ref().err().copied(),
            elapsed: attempt_started.elapsed(),
            coherent_elapsed: coherent_elapsed
                .or_else(|| coherent_started.map(|started| started.elapsed())),
        };
        (result, report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(pid: u32, parent: u32, ns: u32, exe: ImageExecutable, argv: &[&str]) -> Member {
        Member {
            pid,
            parent,
            namespace_pid: ns,
            start_ticks: u64::from(pid) + 1000,
            executable: exe,
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn fixture() -> Vec<Member> {
        let mut root = vec!["/sbin/tini", "--"];
        root.extend(guard_argv());
        vec![
            member(100, 99, 1, ImageExecutable::PinnedInit, &root),
            member(101, 100, 2, ImageExecutable::Dash, &guard_argv()),
            member(
                102,
                101,
                3,
                ImageExecutable::Timeout,
                &[
                    "/usr/bin/timeout",
                    "--signal=KILL",
                    GATE_TIMEOUT,
                    "/bin/sh",
                    "-ec",
                    GATE_WAIT,
                ],
            ),
            member(
                103,
                102,
                4,
                ImageExecutable::Dash,
                &["/bin/sh", "-ec", GATE_WAIT],
            ),
            member(104, 103, 5, ImageExecutable::Sleep, &["sleep", GATE_SLEEP]),
        ]
    }

    fn snapshot(members: &[Member]) -> Result<StableTree, NativeCgroupError> {
        descendants(
            100,
            &members.iter().map(|m| m.pid).collect::<Vec<_>>(),
            members,
        )
    }

    #[test]
    fn validation_fixture_expected_argv_matches_fixed_gate_guard() {
        let expected = format!(
            "if ! /usr/bin/timeout --signal=KILL {GATE_TIMEOUT} /bin/sh -ec '{GATE_WAIT}'; then"
        );
        assert_eq!(
            NATIVE_VALIDATION_GUARD.lines().next(),
            Some(expected.as_str())
        );
        assert_eq!(
            GATE_WAIT,
            format!("while [ ! -s /run/mipsorcu/start-gate ]; do sleep {GATE_SLEEP}; done")
        );
        assert_eq!(NATIVE_VALIDATION_GUARD.lines().nth(1), Some("    exit 125"));
        assert_eq!(NATIVE_VALIDATION_GUARD.lines().nth(2), Some("fi"));
    }

    #[test]
    fn validation_fixture_complete_samples_allow_only_transient_sleep() {
        let mut members = fixture();
        let first = snapshot(&members).unwrap();
        members.pop();
        assert_eq!(snapshot(&members).unwrap(), first);
        members.push(member(
            106,
            103,
            6,
            ImageExecutable::Sleep,
            &["sleep", GATE_SLEEP],
        ));
        members.reverse();
        assert_eq!(snapshot(&members).unwrap(), first);
        // Persistent PID reuse/change is observable even without process churn.
        members
            .iter_mut()
            .find(|m| m.pid == 102)
            .unwrap()
            .start_ticks += 1;
        assert_ne!(snapshot(&members).unwrap(), first);
    }

    #[test]
    fn validation_fixture_rejects_unobserved_reported_pid_and_wrong_topology() {
        let good = fixture();
        assert!(descendants(100, &[100, 101, 102, 103, 104], &good[..4]).is_err());
        assert!(descendants(100, &[100, 101, 102, 103, 103], &good).is_err());
        let mut extra = good.clone();
        extra.push(member(
            105,
            103,
            6,
            ImageExecutable::Sleep,
            &["sleep", GATE_SLEEP],
        ));
        assert!(snapshot(&extra).is_err());
        for (index, parent) in [(0, 100), (1, 103), (2, 100), (3, 101), (4, 102)] {
            let mut bad = good.clone();
            bad[index].parent = parent;
            assert!(snapshot(&bad).is_err());
        }
        let mut wrong_ns = good.clone();
        wrong_ns[2].namespace_pid = 2;
        assert!(snapshot(&wrong_ns).is_err());
        let mut wrong_lifetime = good.clone();
        wrong_lifetime[2].start_ticks = 1;
        assert!(snapshot(&wrong_lifetime).is_err());
    }

    #[test]
    fn validation_fixture_pins_image_executable_bytes_and_canonical_path() {
        for (path, bytes, hash, kind) in [
            (
                "/usr/bin/dash",
                199256,
                "fe330223c961815525e700d29d791c7b86de5bfe78429eb21c88d14d4352d244",
                ImageExecutable::Dash,
            ),
            (
                "/usr/bin/timeout",
                68472,
                "63410b094025808db81a0920064c2feed61e1b9b1ec17dd67c8c83ca37cbd826",
                ImageExecutable::Timeout,
            ),
            (
                "/usr/bin/sleep",
                68048,
                "af6c27865b0a2ba44caab4fdc371cc8be9ebdaae748d91860d1afd468a85146a",
                ImageExecutable::Sleep,
            ),
        ] {
            assert_eq!(classify_image_executable(path, bytes, hash).unwrap(), kind);
            assert!(classify_image_executable(path, bytes + 1, hash).is_err());
            assert!(classify_image_executable(path, bytes, &"0".repeat(64)).is_err());
            assert!(classify_image_executable("/tmp/copy", bytes, hash).is_err());
        }
        // The actual exec link resolves /bin/sh through usrmerge to dash.
        assert!(
            classify_image_executable(
                "/bin/sh",
                199256,
                "fe330223c961815525e700d29d791c7b86de5bfe78429eb21c88d14d4352d244"
            )
            .is_err()
        );
    }

    #[test]
    fn validation_fixture_rejects_other_executables_or_arguments() {
        let good = fixture();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i].argv.push("unexpected".into());
            assert!(snapshot(&bad).is_err());
            let mut bad = good.clone();
            bad[i].executable = if i == 4 {
                ImageExecutable::Dash
            } else {
                ImageExecutable::Sleep
            };
            assert!(snapshot(&bad).is_err());
        }
        let mut deadline = good.clone();
        deadline[2].argv[2] = "2700".into();
        assert!(snapshot(&deadline).is_err());
        let mut bootstrap = good.clone();
        bootstrap[1].argv[4] = CandidateCheckProfile::Compile.bootstrap().into();
        assert!(snapshot(&bootstrap).is_err());
    }
}
