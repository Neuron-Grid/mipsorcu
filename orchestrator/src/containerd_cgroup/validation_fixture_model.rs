//! Qualification-only process-tree predicate for the digest-pinned ARM64
//! RustChecks closed-gate fixture. This is a pure negative-control model;
//! it does not obtain a kernel observation, allow a start, or prove a stop.
use super::NativeCgroupError;
use crate::{
    containerd_validation_recipe::NATIVE_VALIDATION_GUARD, supervisor::CandidateCheckProfile,
};
use std::collections::BTreeSet;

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
            "120",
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
        child(inner, ImageExecutable::Sleep, &["sleep", "0.02"])?;
    } else if members.iter().any(|m| m.parent == inner.pid) {
        return Err(invalid);
    }
    Ok(StableTree {
        persistent: [root, outer, timeout, inner].map(|m| (m.pid, m.start_ticks)),
    })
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
                    "120",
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
            member(104, 103, 5, ImageExecutable::Sleep, &["sleep", "0.02"]),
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
            &["sleep", "0.02"],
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
            &["sleep", "0.02"],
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
