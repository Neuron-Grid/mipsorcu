//! Test-only read/hold probe. The separately authorized fixture controller
//! creates and starts exactly one credential-free container with its gate
//! closed. This module has no create, start, gate release, kill, remove,
//! database, credential, or Engine receipt path.
use super::*;
use crate::{
    containerd_cgroup::{
        ClosedGateFixtureKernelProfile, NativeCgroupError, NativeHeldCgroup, NativeMemoryOutcome,
        NativeResourceLimits, NativeValidationOomGuard,
        validation_fixture_model::ValidationFixtureAttemptReport,
    },
    containerd_preflight::{ContainerdDaemonIdentity, ContainerdScope},
    native_claude_channel_worker::NativeReadRole,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ProbeRole {
    Apply,
    Inference,
    Plan,
    Review,
    Validation,
}
impl ProbeRole {
    fn name(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Inference => "inference",
            Self::Plan => "plan",
            Self::Review => "review",
            Self::Validation => "validation",
        }
    }
    fn read_role(self) -> Option<NativeReadRole> {
        match self {
            Self::Apply | Self::Validation => None,
            Self::Inference => Some(NativeReadRole::CodexPatchInference),
            Self::Plan => Some(NativeReadRole::CodexPlan),
            Self::Review => Some(NativeReadRole::ClaudeReview),
        }
    }
    fn image(self) -> &'static str {
        match self {
            Self::Apply => {
                "docker.io/library/mipsorcu-native-apply@sha256:1f8ad801e8203e1fc5d194aeb5b360e7bb037be1fc4d3e27eb0eacc1f1d4e093"
            }
            Self::Validation => {
                "docker.io/library/mipsorcu-validation@sha256:a123b9f3a4f58600ae1c6bd9abc39453e488ffd46c925be4532ba34b05b15c2d"
            }
            _ => {
                "docker.io/library/mipsorcu-native-inference@sha256:da68c829d5ad7a5466c951d39b72c506c6eeb23a2ee09ad75c9a57bd25b1b829"
            }
        }
    }
    fn chain(self) -> (&'static str, &'static str) {
        match self {
            Self::Apply => (
                "sha256:6c9027518f3657cb3a3c4fcafb574276a5def1b55742029c921bd865f113830d",
                "sha256:b7665d8335af6915a96155181fae3793d18eafdadfc584d10c0739f8cf4ff12f",
            ),
            Self::Validation => (
                "sha256:b0ffc1aa9689aa01dadcb3077d81693a3e68a49f156067e5321be2541a18ed37",
                "sha256:516ba2143a6b5439331c4f3bfaae9f4093a54632f4dfdc79aa560152ec7b064f",
            ),
            _ => (
                "sha256:f3ce84d49639401fda380a32e2de3de47fea0695eb102a42d5440f6cbd48cc32",
                "sha256:fab1275350eab7a45da6409ebea4b69306ca7a4e8451b90ea90e6dada4a83835",
            ),
        }
    }
    fn limits(self) -> NativeResourceLimits {
        match self {
            Self::Apply => NativeResourceLimits {
                memory_bytes: 134217728,
                cpu_quota_micros: 50000,
                cpu_period_micros: 100000,
                pids_limit: 32,
            },
            Self::Validation => NativeResourceLimits {
                memory_bytes: 4294967296,
                cpu_quota_micros: 100000,
                cpu_period_micros: 100000,
                pids_limit: 128,
            },
            _ => NativeResourceLimits {
                memory_bytes: 1073741824,
                cpu_quota_micros: 100000,
                cpu_period_micros: 100000,
                pids_limit: 128,
            },
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeManifest {
    version: u32,
    trial_root: PathBuf,
    deployment: Uuid,
    role: ProbeRole,
    task_id: Uuid,
    operation_id: Uuid,
    invocation_id: Option<Uuid>,
    patch_sha3: Option<String>,
    cid: String,
    host_uid: u32,
    host_gid: u32,
    daemon_uuid: Uuid,
    daemon_pid: u32,
    daemon_pid_namespace_inode: u64,
    nerdctl: PathBuf,
    nerdctl_sha3: String,
    ctr: PathBuf,
    ctr_sha3: String,
    tini: PathBuf,
    tini_sha3: String,
    rendered_oci_sha3: String,
}

fn checked_policy(
    role: ProbeRole,
    invocation: Option<Uuid>,
    patch: Option<&str>,
    intent: SupervisorIntent,
) -> Option<NativeOciIsolationPolicy> {
    if role == ProbeRole::Validation {
        if invocation.is_some() || patch.is_some() {
            return None;
        }
        let limits = role.limits();
        return Some(NativeOciIsolationPolicy {
            args: [
                "/sbin/tini",
                "--",
                "/bin/sh",
                "-ec",
                crate::containerd_validation_recipe::NATIVE_VALIDATION_GUARD,
                "mipsorcu-validate",
                crate::supervisor::CandidateCheckProfile::RustChecks.bootstrap(),
            ].map(str::to_owned).to_vec(),
            env: [
                "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "RUST_VERSION=1.95.0",
                "RUSTUP_HOME=/usr/local/rustup",
                "CARGO_HOME=/tmp/cargo",
                "HOME=/tmp",
                "CARGO_TARGET_DIR=/tmp/target",
                "CARGO_NET_OFFLINE=true",
                "HOSTNAME=mipsorcu-validate",
            ].map(str::to_owned).to_vec(),
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: limits.memory_bytes,
            cpu_quota_micros: limits.cpu_quota_micros,
            cpu_period_micros: limits.cpu_period_micros,
            pids_limit: limits.pids_limit,
        });
    }
    let mut args = vec![
        "/sbin/tini".to_owned(),
        "--".to_owned(),
        "/usr/local/bin/mipsorcu-orchestrator".to_owned(),
    ];
    let hostname = match role.read_role() {
        Some(kind) => {
            let id = invocation.filter(|id| !id.is_nil())?;
            if patch.is_some() {
                return None;
            }
            args.extend([kind.wrapper_mode().to_owned(), id.to_string()]);
            kind.hostname()
        }
        None => {
            if invocation.is_some() {
                return None;
            }
            let patch = patch?;
            decode_disclosure_hash(patch).ok()?;
            args.extend([
                "native-offline-apply-patch-file-worker".to_owned(),
                intent.task_id.to_string(),
                intent.operation_id.to_string(),
                patch.to_owned(),
            ]);
            "mipsorcu-apply"
        }
    };
    let limits = role.limits();
    Some(NativeOciIsolationPolicy {
        args,
        env: vec![
            "PATH=/usr/local/bin:/usr/bin:/bin".to_owned(),
            format!("HOSTNAME={hostname}"),
        ],
        cwd: "/".into(),
        uid: 0,
        gid: 0,
        additional_gids: vec![0],
        memory_bytes: limits.memory_bytes,
        cpu_quota_micros: limits.cpu_quota_micros,
        cpu_period_micros: limits.cpu_period_micros,
        pids_limit: limits.pids_limit,
    })
}

fn gate_identity(path: &Path, uid: u32) -> (u64, u64, i64, i64, i64, i64) {
    assert_eq!(path.canonicalize().expect("canonical gate"), path);
    let m = fs::symlink_metadata(path).expect("gate");
    assert!(
        m.is_file()
            && m.uid() == uid
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() == 0,
        "gate closed"
    );
    (
        m.dev(),
        m.ino(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn verify_fixture_inputs(
    manifest: &ProbeManifest,
    role_root: &Path,
    expected: &serde_json::Value,
    intent: SupervisorIntent,
) {
    use crate::containerd_oci_contract::{
        PATCH_APPLY_MOUNT_ORDER, VALIDATION_MOUNT_ORDER, exact_native_mount_order,
        native_read_mount_order,
    };
    let mounts = expected["mounts"].as_array().expect("mounts");
    let check_mount = |destination: &str, source: &Path, readonly: bool| {
        let found: Vec<_> = mounts
            .iter()
            .filter(|mount| mount["destination"] == destination)
            .collect();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["source"].as_str(), source.to_str());
        let options = found[0]["options"].as_array().expect("mount options");
        assert_eq!(options.iter().any(|x| x == "ro"), readonly);
        assert!(options.iter().any(|x| x == "bind"));
    };
    if manifest.role == ProbeRole::Validation {
        exact_native_mount_order(expected, &VALIDATION_MOUNT_ORDER)
            .expect("fixed Validation mount order");
        let source = role_root.join("source");
        crate::inference_egress::private_parent(&source).expect("private synthetic source");
        assert_eq!(fs::read_dir(&source).unwrap().count(), 1);
        assert_eq!(
            read_private_operator_file(&source.join("fixture.txt")).unwrap(),
            b"synthetic, never executed\n"
        );
        check_mount("/source", &source, true);
    } else if let Some(role) = manifest.role.read_role() {
        exact_native_mount_order(expected, &native_read_mount_order(role.run_directory()))
            .expect("fixed read mount order");
        let profile = role_root.join("empty-profile");
        crate::inference_egress::private_parent(&profile).expect("empty private profile");
        assert!(
            fs::read_dir(&profile).unwrap().next().is_none(),
            "profile must stay empty"
        );
        let prefix = manifest.role.name().chars().next().unwrap();
        let gateway = manifest.trial_root.join(format!("{prefix}g.sock"));
        let channel = manifest.trial_root.join(format!("{prefix}c.sock"));
        let mut identities = Vec::new();
        let unix = fs::read_to_string("/proc/net/unix").expect("socket table");
        for socket in [&gateway, &channel] {
            let m = fs::symlink_metadata(socket).expect("isolated dummy listener node");
            assert!(
                m.file_type().is_socket()
                    && m.uid() == manifest.host_uid
                    && m.gid() == manifest.host_gid
                    && m.mode() & 0o7777 == 0o600
            );
            let name = socket.to_str().unwrap();
            // The separate fixture controller creates these two listeners
            // exclusively for counting accepts and closes any connection
            // without reading, writing or forwarding. Never accept a
            // production socket or an ambiguously bound pathname here.
            let rows: Vec<Vec<&str>> = unix
                .lines()
                .map(|line| line.split_ascii_whitespace().collect::<Vec<_>>())
                .filter(|row| row.last() == Some(&name))
                .collect();
            assert_eq!(rows.len(), 1, "unique dummy listener");
            assert!(
                rows[0].len() == 8
                    && rows[0][3] == "00010000"
                    && rows[0][4] == "0001"
                    && rows[0][5] == "01",
                "dummy stream listener expected"
            );
            identities.push((m.dev(), m.ino()));
        }
        assert_ne!(identities[0], identities[1]);
        check_mount("/run/mipsorcu/inference-profile", &profile, false);
        check_mount("/run/mipsorcu/provider-egress.sock", &gateway, true);
        check_mount("/run/mipsorcu/worker-channel.sock", &channel, true);
    } else {
        exact_native_mount_order(expected, &PATCH_APPLY_MOUNT_ORDER)
            .expect("fixed apply mount order");
        let workspace = role_root.join("workspace");
        crate::inference_egress::private_parent(&workspace).expect("private synthetic workspace");
        assert_eq!(fs::read_dir(&workspace).unwrap().count(), 1);
        let fixture = read_private_operator_file(&workspace.join("fixture.txt"))
            .expect("exact synthetic fixture");
        assert_eq!(fixture, b"before\n");
        let patch = role_root
            .join("runtime")
            .join(format!("patch-{}.input", intent.operation_id));
        let bytes = read_private_operator_file(&patch).expect("synthetic patch");
        assert_eq!(bytes,b"diff --git a/fixture.txt b/fixture.txt\n--- a/fixture.txt\n+++ b/fixture.txt\n@@ -1 +1 @@\n-before\n+after\n");
        assert_eq!(
            <[u8; 32]>::from(Sha3_256::digest(&bytes)),
            decode_disclosure_hash(manifest.patch_sha3.as_deref().unwrap()).unwrap()
        );
        check_mount("/workspace", &workspace, false);
        check_mount("/run/mipsorcu/patch-input", &patch, true);
    }
}

// Qualification-only predicate: native inspect may omit Process for a
// metadata-only container. This does NOT turn StateUnknown into Created,
// prove it never ran, or issue start/stop authority. Require exact bound
// reconciliation plus an independent *unfiltered* namespace view.
fn fixture_metadata_without_task(
    cid: &NativeContainerId,
    observation: &NativeCreateObservation,
    inspect: &[u8],
    all_metadata: &[u8],
    all_tasks: &[u8],
) -> bool {
    if inspect.len() > MAX_OUTPUT_BYTES
        || observation
            != &(NativeCreateObservation::BoundCandidateReported {
                id: cid.clone(),
                task_reported: false,
            })
    {
        return false;
    }
    let Ok([record]) = serde_json::from_slice::<[serde_json::Value; 1]>(inspect) else {
        return false;
    };
    let Some(object) = record.as_object() else {
        return false;
    };
    let Some(labels) = record["Labels"].as_object() else {
        return false;
    };
    // A closed-gate qualification expects a fresh, never-restarted
    // metadata record. An implicit restart could defeat the natural-stop
    // fixture even when the original CID has no current task.
    if labels
        .keys()
        .any(|key| key.starts_with("containerd.io/restart.") || key == "nerdctl/error")
    {
        return false;
    }
    if object.contains_key("Process")
        || record["ID"].as_str() != Some(cid.as_str())
        || record["SnapshotKey"].as_str() != Some(cid.as_str())
    {
        return false;
    }
    match (
        parse_ctr_quiet_ids(all_metadata),
        parse_ctr_quiet_ids(all_tasks),
    ) {
        (Ok(metadata), Ok(tasks)) => {
            metadata.len() == 1 && metadata.contains(cid) && tasks.is_empty()
        }
        _ => false,
    }
}

fn require_no_start_marker(role_root: &Path) {
    assert!(
        matches!(
            fs::symlink_metadata(role_root.join("closed-gate-start-sent.json")),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound
        ),
        "test controller has not recorded start dispatch"
    );
}

#[test]
fn closed_gate_metadata_only_requires_independent_no_task_observations() {
    let cid = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
    let other = "b".repeat(64);
    let matching = NativeCreateObservation::BoundCandidateReported {
        id: cid.clone(),
        task_reported: false,
    };
    let native =
        serde_json::json!([{"ID": cid.as_str(), "SnapshotKey": cid.as_str(), "Labels":{}}]);
    let bytes = serde_json::to_vec(&native).unwrap();
    let metadata = format!("{}\n", cid.as_str());
    let check = |observation: &NativeCreateObservation, inspect: &[u8], md: &[u8], tasks: &[u8]| {
        fixture_metadata_without_task(&cid, observation, inspect, md, tasks)
    };
    assert!(check(&matching, &bytes, metadata.as_bytes(), b""));
    let duplicate = serde_json::json!([native[0].clone(), native[0].clone()]);
    assert!(!check(
        &matching,
        &serde_json::to_vec(&duplicate).unwrap(),
        metadata.as_bytes(),
        b""
    ));
    for label in [
        "containerd.io/restart.policy",
        "containerd.io/restart.explicitly-stopped",
        "nerdctl/error",
    ] {
        let mut unexpected = native.clone();
        unexpected[0]["Labels"][label] = serde_json::json!("test");
        assert!(!check(
            &matching,
            &serde_json::to_vec(&unexpected).unwrap(),
            metadata.as_bytes(),
            b""
        ));
    }
    assert!(!check(
        &matching,
        &bytes,
        format!("{metadata}\n").as_bytes(),
        b""
    ));
    // StateUnknown from the ordinary inspect parser is not a substitute
    // for this predicate: any present Process, even null, is rejected.
    for process in [
        serde_json::Value::Null,
        serde_json::json!({}),
        serde_json::json!({"Pid": 42, "Status": {"Status": "created"}}),
        serde_json::json!({"Pid": 42, "Status": {"Status": "running"}}),
        serde_json::json!({"Status": {"Status": "stopped", "ExitStatus": 0}}),
    ] {
        let mut record = native.clone();
        record[0]["Process"] = process;
        assert!(!check(
            &matching,
            &serde_json::to_vec(&record).unwrap(),
            metadata.as_bytes(),
            b""
        ));
    }
    assert!(!check(
        &NativeCreateObservation::BoundCandidateReported {
            id: cid.clone(),
            task_reported: true,
        },
        &bytes,
        metadata.as_bytes(),
        b""
    ));
    assert!(!check(
        &NativeCreateObservation::NoMatchingMetadataReported,
        &bytes,
        metadata.as_bytes(),
        b""
    ));
    assert!(!check(
        &matching,
        &bytes,
        metadata.as_bytes(),
        metadata.as_bytes()
    ));
    let unrelated = format!("{other}\n");
    assert!(!check(
        &matching,
        &bytes,
        metadata.as_bytes(),
        unrelated.as_bytes()
    ));
    let extras = format!("{metadata}{unrelated}");
    assert!(!check(&matching, &bytes, extras.as_bytes(), b""));
    assert!(!check(&matching, &bytes, b"", b""));
    assert!(!check(&matching, &bytes, cid.as_str().as_bytes(), b""));
    let mut wrong = native;
    wrong[0]["SnapshotKey"] = serde_json::json!(other);
    assert!(!check(
        &matching,
        &serde_json::to_vec(&wrong).unwrap(),
        metadata.as_bytes(),
        b""
    ));
}

fn write_new(path: &Path, data: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("new test evidence");
    file.write_all(data).expect("write evidence");
    file.sync_all().expect("sync evidence");
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

#[test]
fn closed_gate_role_policy_rejects_cross_role_payloads() {
    let intent = SupervisorIntent {
        task_id: Uuid::from_u128(1),
        operation_id: Uuid::from_u128(2),
        attempt: 0,
        fencing_token: 1,
    };
    let invocation = Some(Uuid::from_u128(3));
    let digest = "ab".repeat(32);
    for role in [ProbeRole::Inference, ProbeRole::Plan, ProbeRole::Review] {
        assert!(checked_policy(role, invocation, None, intent).is_some());
        assert!(checked_policy(role, invocation, Some(&digest), intent).is_none());
        assert!(checked_policy(role, None, None, intent).is_none());
    }
    assert!(checked_policy(ProbeRole::Apply, None, Some(&digest), intent).is_some());
    assert!(checked_policy(ProbeRole::Apply, invocation, Some(&digest), intent).is_none());
    assert!(checked_policy(ProbeRole::Apply, None, Some("invalid"), intent).is_none());
    let validation = checked_policy(ProbeRole::Validation, None, None, intent).unwrap();
    assert_eq!(validation.memory_bytes, 4294967296);
    assert_eq!(validation.args[2], "/bin/sh");
    assert!(checked_policy(ProbeRole::Validation, invocation, None, intent).is_none());
    assert!(checked_policy(ProbeRole::Validation, None, Some(&digest), intent).is_none());
}

/// Retry only complete samples within the existing bound. Static diagnostic
/// fields never authorize a sample or convert an error into success.
struct ValidationTreeAttempts<T> {
    value: Result<T, tokio::time::error::Elapsed>,
    count: u32,
    last: Option<ValidationFixtureAttemptReport>,
}

impl<T> ValidationTreeAttempts<T> {
    fn require_complete(self, phase: &'static str) -> T {
        if let Some(report) = self.last {
            eprintln!(
                "closed-gate-probe: Validation {phase} attempts={} stage={} error={:?} elapsed={:?} coherent_elapsed={:?}",
                self.count, report.stage, report.error, report.elapsed, report.coherent_elapsed,
            );
        }
        self.value.expect(phase)
    }
}

async fn sample_validation_tree<T>(
    budget: Duration,
    mut sample: impl FnMut() -> (Result<T, NativeCgroupError>, ValidationFixtureAttemptReport),
) -> ValidationTreeAttempts<T> {
    let mut count = 0u32;
    let mut last = None;
    let value = tokio::time::timeout(budget, async {
        loop {
            count = count.saturating_add(1);
            let (result, report) = sample();
            last = Some(report);
            if let Ok(value) = result {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    ValidationTreeAttempts { value, count, last }
}

#[tokio::test]
async fn validation_fixture_retry_preserves_final_stage_and_failure() {
    let sample = |error| ValidationFixtureAttemptReport {
        stage: "member-argv-lifetime",
        error,
        elapsed: Duration::from_millis(21),
        coherent_elapsed: Some(Duration::from_millis(19)),
    };
    let failed = sample_validation_tree(Duration::from_millis(25), || {
        (
            Err::<(), _>(NativeCgroupError::Unavailable),
            sample(Some(NativeCgroupError::Unavailable)),
        )
    })
    .await;
    assert!(failed.value.is_err());
    assert!(failed.count >= 1);
    let last = failed.last.unwrap();
    assert_eq!(last.stage, "member-argv-lifetime");
    assert_eq!(last.error, Some(NativeCgroupError::Unavailable));
    assert_eq!(last.coherent_elapsed, Some(Duration::from_millis(19)));
    let mut count = 0;
    let recovered = sample_validation_tree(Duration::from_secs(5), || {
        count += 1;
        if count == 1 {
            (
                Err(NativeCgroupError::CgroupMismatch),
                sample(Some(NativeCgroupError::CgroupMismatch)),
            )
        } else {
            (
                Ok(42),
                ValidationFixtureAttemptReport {
                    stage: "complete",
                    ..sample(None)
                },
            )
        }
    })
    .await;
    assert_eq!(recovered.value.unwrap(), 42);
    assert_eq!(recovered.count, 2);
    assert_eq!(recovered.last.unwrap().stage, "complete");
}

#[tokio::test]
#[ignore = "requires explicit operator approval for a new isolated ARM64 closed-gate trial; read-only observer, never launches"]
async fn native_closed_gate_isolation_and_held_stop_observer() {
    assert_eq!(std::env::consts::ARCH, "aarch64");
    let path = PathBuf::from(
        std::env::var_os("MIPSORCU_CLOSED_GATE_PROBE_MANIFEST").expect("explicit probe manifest"),
    );
    let expected = decode_disclosure_hash(
        &std::env::var("MIPSORCU_CLOSED_GATE_PROBE_SHA3")
            .expect("independent probe manifest digest"),
    )
    .expect("canonical digest");
    let bytes = read_private_operator_file(&path).expect("private manifest");
    assert!(bytes.len() <= 16384);
    assert_eq!(<[u8; 32]>::from(Sha3_256::digest(&bytes)), expected);
    let manifest: ProbeManifest = serde_json::from_slice(&bytes).expect("probe manifest schema");
    assert_eq!(manifest.version, 2);
    assert_ne!(manifest.host_uid, 0);
    assert_eq!(manifest.host_uid, manifest.host_gid);
    assert_eq!(rustix::process::geteuid().as_raw(), manifest.host_uid);
    assert_eq!(rustix::process::getegid().as_raw(), manifest.host_gid);
    assert!(!manifest.deployment.is_nil());
    let root = &manifest.trial_root;
    assert!(root.is_absolute());
    assert_eq!(
        root.file_name().and_then(|value| value.to_str()),
        Some(format!(".mipsorcu-native-meta-{}", manifest.deployment).as_str())
    );
    crate::inference_egress::private_parent(root).expect("private trial root");
    let role_root = root.join(format!("{}-metadata", manifest.role.name()));
    crate::inference_egress::private_parent(&role_root).expect("private role root");
    assert_eq!(path, role_root.join("closed-gate-probe.json"));
    let namespace = read_private_operator_file(&root.join("qualification-namespace"))
        .expect("namespace marker");
    assert_eq!(
        namespace,
        format!("mipsorcu-{}\n", manifest.deployment).as_bytes()
    );
    let work = role_root.join("runtime");
    let state = role_root.join("state");
    let intent = SupervisorIntent {
        task_id: manifest.task_id,
        operation_id: manifest.operation_id,
        attempt: 0,
        fencing_token: 1,
    };
    assert!(!intent.task_id.is_nil() && !intent.operation_id.is_nil());
    let cid =
        NativeContainerId::from_cidfile_bytes(manifest.cid.as_bytes()).expect("canonical cid");
    let cid_path = work.join(format!("cid-{}", intent.operation_id));
    assert_eq!(
        read_native_cidfile(&cid_path, manifest.host_uid).unwrap(),
        cid
    );
    let gate = state.join(format!(".mipsorcu-gate-{}", intent.operation_id));
    let gate_before = gate_identity(&gate, manifest.host_uid);
    let spec_bytes = read_private_operator_file(&role_root.join("expected-rendered.json"))
        .expect("expected OCI");
    let spec_sha =
        decode_disclosure_hash(&manifest.rendered_oci_sha3).expect("expected OCI digest");
    let spec = PinnedNativeOciSpec::parse(&spec_bytes, spec_sha).expect("pinned rendered spec");
    let policy = checked_policy(
        manifest.role,
        manifest.invocation_id,
        manifest.patch_sha3.as_deref(),
        intent,
    )
    .expect("fixed role policy");
    let spec_value: serde_json::Value =
        serde_json::from_slice(&spec_bytes).expect("expected value");
    assert!(policy.matches_expected_value(&spec_value));
    let init_mounts = spec_value["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|mount| mount["destination"] == "/sbin/tini")
        .collect::<Vec<_>>();
    assert_eq!(init_mounts.len(), 1);
    assert!(manifest.tini.is_absolute());
    assert_eq!(
        manifest.tini.file_name().and_then(|value| value.to_str()),
        Some("tini")
    );
    assert_eq!(init_mounts[0]["source"].as_str(), manifest.tini.to_str());
    let tini_sha = decode_disclosure_hash(&manifest.tini_sha3).expect("pinned init digest");
    let pinned_init = verify_binary_hold(&manifest.tini, manifest.host_uid, tini_sha)
        .expect("pinned host init identity");
    let gate_mounts = spec_value["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|mount| mount["destination"] == "/run/mipsorcu/start-gate")
        .collect::<Vec<_>>();
    assert_eq!(gate_mounts.len(), 1);
    assert_eq!(gate_mounts[0]["source"].as_str(), gate.to_str());
    assert!(
        gate_mounts[0]["options"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "ro")
    );
    verify_fixture_inputs(&manifest, &role_root, &spec_value, intent);
    eprintln!("closed-gate-probe: fixture verified");
    let scope = ContainerdScope::new(
        manifest.deployment,
        ContainerdDaemonIdentity {
            uuid: manifest.daemon_uuid,
            pid: manifest.daemon_pid,
            pid_namespace_inode: manifest.daemon_pid_namespace_inode,
        },
        "overlayfs",
    )
    .unwrap();
    eprintln!("closed-gate-probe: observing target");
    let target = ObservedLocalContainerdTarget::observe(scope.clone(), manifest.host_uid)
        .await
        .expect("exact rootless target");
    eprintln!("closed-gate-probe: target verified");
    let nerdctl = manifest.nerdctl.clone();
    let ctr = manifest.ctr.clone();
    assert!(nerdctl.is_absolute() && ctr.is_absolute());
    assert_eq!(
        nerdctl.file_name().and_then(|value| value.to_str()),
        Some("nerdctl")
    );
    assert_eq!(
        ctr.file_name().and_then(|value| value.to_str()),
        Some("ctr")
    );
    let ctr_sha = decode_disclosure_hash(&manifest.ctr_sha3).unwrap();
    let nerdctl_sha = decode_disclosure_hash(&manifest.nerdctl_sha3).unwrap();
    let recipe = NerdctlReadRecipe::new(nerdctl, work, manifest.host_uid, scope).unwrap();
    let read = NerdctlReadTransport::new(recipe, nerdctl_sha);
    let image = manifest.role.image();
    eprintln!("closed-gate-probe: checking native info");
    read.check_native_info(&target).await.unwrap();
    eprintln!("closed-gate-probe: checking image");
    let chain = read
        .check_native_image(&target, image, "arm64")
        .await
        .unwrap();
    let (leaf, parent) = manifest.role.chain();
    assert_eq!(chain.leaf, leaf);
    assert_eq!(chain.parent.as_deref(), Some(parent));
    eprintln!("closed-gate-probe: checking snapshot");
    let active = read
        .read_ctr(
            &target,
            &ctr,
            ctr_sha,
            &[
                "snapshots",
                "--snapshotter",
                "overlayfs",
                "info",
                cid.as_str(),
            ],
        )
        .await
        .expect("exact active snapshot metadata");
    verify_created_snapshot(&chain, cid.as_str(), &active).expect("pinned image chain parent");
    eprintln!("closed-gate-probe: reconciling undispatched task");
    let observation = read
        .reconcile_uncertain_create(&target, &ctr, ctr_sha, &intent, Some(&cid))
        .await
        .unwrap();
    assert_eq!(
        observation,
        NativeCreateObservation::BoundCandidateReported {
            id: cid.clone(),
            task_reported: false
        }
    );
    eprintln!("closed-gate-probe: checking full OCI");
    read.check_full_oci_contract(&target, cid.as_str(), &intent, image, &policy, &spec)
        .await
        .unwrap();
    eprintln!("closed-gate-probe: checking metadata-only state");
    require_no_start_marker(&role_root);
    // Actual nerdctl/containerd create stores container metadata with no
    // Process. The normal observer intentionally reports StateUnknown.
    // For this separate fixture only, use the correct independent evidence
    // instead of requiring a nonexistent containerd task in Created state.
    let inspect = read
        .invoke_fixed_nerdctl(&target, read.recipe.inspect_args(cid.as_str()).unwrap())
        .await
        .unwrap();
    read.recipe
        .scope()
        .check_native_oci_isolation(cid.as_str(), &intent, image, &policy, &inspect)
        .unwrap();
    spec.check_native_inspect(&inspect).unwrap();
    let all_metadata = read
        .read_ctr(&target, &ctr, ctr_sha, &["containers", "list", "--quiet"])
        .await
        .unwrap();
    let all_tasks = read
        .read_ctr(&target, &ctr, ctr_sha, &["tasks", "list", "--quiet"])
        .await
        .unwrap();
    assert!(fixture_metadata_without_task(
        &cid,
        &observation,
        &inspect,
        &all_metadata,
        &all_tasks
    ));
    let after = read
        .reconcile_uncertain_create(&target, &ctr, ctr_sha, &intent, Some(&cid))
        .await
        .unwrap();
    assert_eq!(after, observation);
    assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
    require_no_start_marker(&role_root);
    eprintln!("closed-gate-probe: acquiring OOM guard");
    let oom = NativeValidationOomGuard::acquire(manifest.host_uid).expect("pre-start OOM guard");
    // Bind the exact original observed target to this independently pinned
    // probe, before any start. This test-only record is not a qualifying
    // production target, authority statement, or a substitute for held stop.
    let target_record = || {
        let hex = |value: &[u8; 32]| value.iter().map(|b| format!("{b:02x}")).collect::<String>();
        serde_json::to_vec(&serde_json::json!({
            "version":1,
            "test_only":true,
            "execution_authorized":false,
            "role":manifest.role.name(),
            "cid":manifest.cid,
            "namespace":format!("mipsorcu-{}", manifest.deployment),
            "image":image,
            "chain_id":leaf,
            "parent_chain_id":parent,
            "probe_manifest_sha3":hex(&expected),
            "rendered_oci_sha3":hex(&spec_sha),
            "target_fingerprint":hex(target.fingerprint().bytes()),
            "rootless_platform_observation_sha3":hex(&target.rootless_platform_observation_digest()),
        }))
        .unwrap()
    };
    target.recheck().await.expect("target before ready");
    let initial_target_record = target_record();
    write_new(
        &role_root.join("closed-gate-target-observed.json"),
        &initial_target_record,
    );
    // This file means OBSERVER READY only. It is not a start permit; the
    // separate operator-approved fixture controller owns any start action.
    write_new(
        &role_root.join("closed-gate-observer-ready"),
        manifest.cid.as_bytes(),
    );
    eprintln!("closed-gate-probe: ready; no start permission issued");
    let pid =
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
                match read
                    .observe_container(&target, cid.as_str(), &intent, image)
                    .await
                {
                    Ok(ContainerdTaskObservation::Running { pid }) => break pid,
                    Ok(ContainerdTaskObservation::Created)
                    | Err(ReadTransportError::Observation(
                        ContainerdObservationError::StateUnknown,
                    )) => {}
                    _ => panic!("unexpected pre-hold observation"),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("bounded externally started fixture");
    eprintln!("closed-gate-probe: acquiring held cgroup");
    let limits = manifest.role.limits();
    let mut held = NativeHeldCgroup::acquire(manifest.host_uid, &cid, pid, intent, limits)
        .expect("held init+cgroup");
    held.bind_validation_memory(oom).unwrap();
    let mut validation_observation = None;
    let mut ordinary_observation = None;
    if manifest.role == ProbeRole::Validation {
        held.verify_validation_security(
            manifest.host_uid,
            manifest.host_gid,
            target.validation_reference_pids(),
            &pinned_init,
        )
        .unwrap();
        let pins = held
            .pin_validation_fixture_executables(manifest.host_uid, manifest.host_gid)
            .unwrap();
        let first = sample_validation_tree(Duration::from_secs(5), || {
            assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
            held.verify_closed_gate_validation_tree(
                manifest.host_uid,
                manifest.host_gid,
                &cid,
                intent,
                limits,
                &pins,
            )
        })
        .await
        .require_complete("first complete Validation tree observation");
        validation_observation = Some((pins, first));
    } else {
        match manifest.role.read_role() {
            Some(role) => held
                .verify_review_security(
                    manifest.host_uid,
                    manifest.host_gid,
                    target.validation_reference_pids(),
                    role,
                    &pinned_init,
                )
                .unwrap(),
            None => held
                .verify_patch_apply_security(
                    manifest.host_uid,
                    manifest.host_gid,
                    target.validation_reference_pids(),
                    &pinned_init,
                )
                .unwrap(),
        }
        eprintln!("closed-gate-probe: verifying child isolation");
        let child_profile = ClosedGateFixtureKernelProfile {
            reference_pids: target.validation_reference_pids(),
            role: manifest.role.read_role(),
            pinned_init: &pinned_init,
        };
        let child = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
                if let Ok(child) = held.verify_closed_gate_fixture_child(
                    manifest.host_uid,
                    manifest.host_gid,
                    &cid,
                    intent,
                    limits,
                    child_profile,
                ) {
                    break child;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("actual wrapper child isolation");
        ordinary_observation = Some((child_profile, child));
    }
    read.check_full_oci_contract(&target, cid.as_str(), &intent, image, &policy, &spec)
        .await
        .unwrap();
    held.recheck_running(manifest.host_uid, &cid, intent, limits)
        .unwrap();
    assert!(held.validation_memory_before_release());
    assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let isolation = if let Some((pins, first)) = &validation_observation {
        held.verify_validation_security(
            manifest.host_uid,
            manifest.host_gid,
            target.validation_reference_pids(),
            &pinned_init,
        )
        .unwrap();
        let second = sample_validation_tree(Duration::from_secs(5), || {
            assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
            held.verify_closed_gate_validation_tree(
                manifest.host_uid,
                manifest.host_gid,
                &cid,
                intent,
                limits,
                pins,
            )
        })
        .await
        .require_complete("second complete Validation tree observation");
        first.same_stable_tree(&second).unwrap();
        serde_json::json!({"cid":manifest.cid,"init_pid":pid,"persistent_pids":first.persistent_pids(),"checks":2,"gate_released":false})
    } else {
        let (child_profile, child) = ordinary_observation.expect("ordinary wrapper observation");
        assert_eq!(
            held.verify_closed_gate_fixture_child(
                manifest.host_uid,
                manifest.host_gid,
                &cid,
                intent,
                limits,
                child_profile
            )
            .unwrap(),
            child
        );
        serde_json::json!({"cid":manifest.cid,"init_pid":pid,"child_pid":child,"checks":2,"gate_released":false})
    };
    held.recheck_running(manifest.host_uid, &cid, intent, limits)
        .unwrap();
    assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
    write_new(
        &role_root.join("closed-gate-isolation-observed"),
        &serde_json::to_vec(&isolation).unwrap(),
    );
    eprintln!("closed-gate-probe: isolation observed; waiting for natural stop");
    // No gate release and no signal: wait for bounded natural non-zero
    // gate timeout and retain the live pidfd/cgroup FD through reaping.
    let stop = tokio::time::timeout(Duration::from_secs(145), async {
        loop {
            assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
            match read
                .observe_container(&target, cid.as_str(), &intent, image)
                .await
            {
                Ok(ContainerdTaskObservation::Running { pid: observed }) if observed == pid => {}
                Ok(ContainerdTaskObservation::StoppedReported { .. }) => break,
                _ => panic!("unexpected post-hold observation"),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    stop.expect("closed-gate fixture must stop");
    eprintln!("closed-gate-probe: verifying stopped metadata and held evidence");
    let stopped = read
        .observe_stopped_task(&target, &ctr, ctr_sha, &intent, &cid, image)
        .await
        .expect("matching stopped task observations");
    assert_ne!(stopped.exit_status(), 0, "closed gate cannot succeed");
    if manifest.role == ProbeRole::Validation {
        assert_eq!(
            stopped.exit_status(),
            125,
            "Validation closed gate must time out"
        );
    }

    let proof = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
            if let Ok(proof) = held.verified_stop_evidence() {
                break proof;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("exact held stop evidence");
    assert!(
        proof
            .validation_memory
            .as_ref()
            .is_some_and(|value| value.outcome == NativeMemoryOutcome::Clean)
    );
    // Read the actual stopped metadata against the original pinned OCI
    // after acquiring held-stop/OOM evidence, not instead of that evidence.
    read.check_full_oci_contract(&target, cid.as_str(), &intent, image, &policy, &spec)
        .await
        .unwrap();
    assert_eq!(gate_identity(&gate, manifest.host_uid), gate_before);
    verify_fixture_inputs(&manifest, &role_root, &spec_value, intent);
    target.recheck().await.expect("same target after held stop");
    let final_target_record = target_record();
    assert_eq!(
        final_target_record, initial_target_record,
        "test target changed"
    );
    write_new(
        &role_root.join("closed-gate-target-rechecked.json"),
        &final_target_record,
    );
    write_new(
        &role_root.join("closed-gate-stop-observed.json"),
        &serde_json::to_vec(&serde_json::json!({
            "test_only":true,"role":manifest.role.name(),"cid":manifest.cid,
            "exit_status":stopped.exit_status(),"gate_released":false,"proof":proof,
            "execution_authorized":false,"worker_receipt":false
        }))
        .unwrap(),
    );
}
