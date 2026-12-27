//! Pure native recipe for the existing credential-free Validate stage.
//!
//! This is not an executable runtime or an approval to start a candidate.
//! The actual worker must independently prove the pinned image, full OCI
//! contract, lease, snapshot identity, effective limits and native stop.
//! A validation plan cannot select a provider, credential or workspace.

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use sha3::{Digest, Sha3_256};

use crate::{
    containerd_cgroup::NativeResourceLimits,
    containerd_cli::NerdctlReadRecipe,
    containerd_preflight::{ContainerdScope, is_digest_image},
    docker_preflight::docker_intent_labels,
    source_snapshot::SourceSnapshot,
    supervisor::{
        COMPILE_ENV, CandidateCheckProfile, VALIDATION_CPU_NANOS, VALIDATION_CPU_PERIOD_MICROS,
        VALIDATION_PIDS_LIMIT,
    },
    supervisor_lock::SupervisorIntent,
};

// Native start can outlive the nerdctl client if the supervisor dies.
// Bound the initial gate and the fixed validation command independently
// inside the digest-pinned image. Host lease/cancellation must still impose
// any shorter deadline and independently prove the namespace stopped.
pub(crate) const VALIDATION_ULIMIT_FLAGS: [&str; 2] =
    ["--ulimit=core=0:0", "--ulimit=nofile=4096:4096"];

pub(crate) const NATIVE_VALIDATION_GUARD: &str = r#"if ! /usr/bin/timeout --signal=KILL 120 /bin/sh -ec 'while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done'; then
    exit 125
fi
exec /usr/bin/timeout --signal=KILL 2700 /bin/sh -ec "$1"
"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeValidationRecipeError {
    InvalidIntent,
    InvalidImage,
    InvalidPath,
    InvalidArchitecture,
    SnapshotMismatch,
}

/// Independently pinned OCI seccomp profile. Never a candidate path.
#[derive(Clone)]
pub struct NativeValidationSeccomp {
    pub(crate) path: PathBuf,
    pub(crate) digest: [u8; 32],
}

/// Operator-selected immutable validation image and the exact approved
/// source snapshot. There is no generic command/flags or mutable workspace.
pub struct NativeValidationRecipe<'a> {
    scope: ContainerdScope,
    intent: SupervisorIntent,
    image: String,
    architecture: &'static str,
    init: PathBuf,
    seccomp: NativeValidationSeccomp,
    source: &'a SourceSnapshot,
    gate: PathBuf,
    cidfile: PathBuf,
    profile: CandidateCheckProfile,
}

impl<'a> NativeValidationRecipe<'a> {
    /// The expected image digest is supplied by the independent operator
    /// policy. This only checks shape; the runtime must verify actual image
    /// bytes and metadata against a separately pinned full OCI contract.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        image: &str,
        architecture: &str,
        init: PathBuf,
        seccomp: NativeValidationSeccomp,
        source: &'a SourceSnapshot,
        state_directory: &Path,
        profile: CandidateCheckProfile,
    ) -> Result<Self, NativeValidationRecipeError> {
        use NativeValidationRecipeError::*;
        docker_intent_labels(&intent).map_err(|_| InvalidIntent)?;
        if source.task_id() != intent.task_id || source.verify_identity().is_err() {
            return Err(SnapshotMismatch);
        }
        if !is_digest_image(image) || image.starts_with('-') {
            return Err(InvalidImage);
        }
        let architecture = match architecture {
            "aarch64" => "linux/arm64",
            "x86_64" => "linux/amd64",
            _ => return Err(InvalidArchitecture),
        };
        let gate = state_directory.join(format!(".mipsorcu-gate-{}", intent.operation_id));
        let cidfile = runtime
            .directory()
            .join(format!("cid-{}", intent.operation_id));
        if !safe_mount(source.path())
            || !safe_mount(&gate)
            || !safe_mount(&cidfile)
            || !safe_mount(&init)
            || !safe_mount(&seccomp.path)
            || seccomp.path.extension().and_then(|e| e.to_str()) != Some("json")
            || overlap(&seccomp.path, source.path())
            || overlap(&seccomp.path, state_directory)
            || overlap(&seccomp.path, runtime.directory())
            || overlap(&seccomp.path, &init)
            || init.file_name().and_then(|name| name.to_str()) != Some("tini")
            || overlap(source.path(), state_directory)
            || overlap(source.path(), runtime.directory())
            || overlap(state_directory, runtime.directory())
            || overlap(&init, source.path())
            || overlap(&init, state_directory)
            || overlap(&init, runtime.directory())
        {
            return Err(InvalidPath);
        }
        Ok(Self {
            scope: runtime.scope().clone(),
            intent,
            image: image.to_owned(),
            architecture,
            init,
            seccomp,
            source,
            gate,
            cidfile,
            profile,
        })
    }

    pub(crate) fn intent(&self) -> SupervisorIntent {
        self.intent
    }

    pub(crate) fn architecture(&self) -> &str {
        match self.architecture {
            "linux/arm64" => "arm64",
            _ => "amd64", // constructor admits exactly these two
        }
    }

    /// nerdctl v2.3.5 parses tmpfs before --mount, and serializes every
    /// processed mount, including tmpfs, into a separate indexed label.
    /// The explicit tmpfs options supersede its defaults in order.
    pub(crate) fn mount_annotations(&self) -> Result<[String; 3], NativeValidationRecipeError> {
        let bind = |source: &Path, destination: &str| {
            let source = source
                .to_str()
                .ok_or(NativeValidationRecipeError::InvalidPath)?;
            let src = serde_json::to_string(source)
                .map_err(|_| NativeValidationRecipeError::InvalidPath)?;
            let dst = serde_json::to_string(destination)
                .map_err(|_| NativeValidationRecipeError::InvalidPath)?;
            Ok(format!(
                r#"{{"Type":"bind","Source":{src},"Destination":{dst},"Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}}"#
            ))
        };
        Ok([
            format!(
                r#"{{"Type":"tmpfs","Source":"tmpfs","Destination":"/tmp","Mode":"{}","RW":true,"Propagation":""}}"#,
                self.profile.tmpfs()
            ),
            bind(self.source.path(), "/source")?,
            bind(&self.gate, "/run/mipsorcu/start-gate")?,
        ])
    }

    pub(crate) fn source_path(&self) -> &Path {
        self.source.path()
    }
    pub(crate) fn init_binary(&self) -> &Path {
        &self.init
    }
    pub(crate) fn seccomp(&self) -> &NativeValidationSeccomp {
        &self.seccomp
    }
    pub(crate) fn name(&self) -> String {
        format!(
            "mipsorcu-{}-{}",
            self.intent.operation_id, self.intent.attempt
        )
    }
    pub(crate) fn image(&self) -> &str {
        &self.image
    }
    pub(crate) fn profile(&self) -> CandidateCheckProfile {
        self.profile
    }

    /// The inner script is an argv value, not interpolated into shell text.
    /// No model-controlled arguments enter this command.
    pub(crate) fn command_argv(&self) -> [&'static str; 4] {
        [
            "-ec",
            NATIVE_VALIDATION_GUARD,
            "mipsorcu-validate",
            self.profile.bootstrap(),
        ]
    }

    pub fn source_commit(&self) -> &str {
        self.source.commit_sha()
    }

    pub fn gate(&self) -> &Path {
        &self.gate
    }

    pub fn cidfile(&self) -> &Path {
        &self.cidfile
    }

    pub fn resource_limits(&self) -> NativeResourceLimits {
        NativeResourceLimits {
            memory_bytes: self.profile.memory_bytes(),
            cpu_quota_micros: VALIDATION_CPU_NANOS * VALIDATION_CPU_PERIOD_MICROS / 1_000_000_000,
            cpu_period_micros: VALIDATION_CPU_PERIOD_MICROS,
            pids_limit: VALIDATION_PIDS_LIMIT,
        }
    }

    /// Only the fixed offline Compile/RustChecks stage. The native adapter
    /// must compare the actual complete OCI to an independent profile pin,
    /// not use these arguments or observed metadata as its own attestation.
    pub fn create_args(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<OsString>, NativeValidationRecipeError> {
        use NativeValidationRecipeError::*;
        if runtime.scope() != &self.scope || self.cidfile.parent() != Some(runtime.directory()) {
            return Err(InvalidPath);
        }
        if self.source.verify_identity().is_err() || self.source.task_id() != self.intent.task_id {
            return Err(SnapshotMismatch);
        }
        let limits = self.resource_limits();
        let mut args = runtime.common_args();
        args.extend(
            [
                "create",
                "--pull=never",
                "--network=none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges=true",
                "--ipc=private",
                "--cgroupns=private",
                "--user=0:0",
                "--hostname=mipsorcu-validate",
                "--workdir=/",
                "--restart=no",
                "--no-healthcheck",
                "--log-driver=none",
                "--init=true",
                "--entrypoint=/bin/sh",
            ]
            .map(OsString::from),
        );
        args.extend(VALIDATION_ULIMIT_FLAGS.map(OsString::from));
        args.push(format!("--security-opt=seccomp={}", self.seccomp.path.display()).into());
        args.extend([
            format!("--memory={}", limits.memory_bytes).into(),
            format!("--memory-swap={}", limits.memory_bytes).into(),
            format!("--cpu-period={}", limits.cpu_period_micros).into(),
            format!("--cpu-quota={}", limits.cpu_quota_micros).into(),
            format!("--pids-limit={}", limits.pids_limit).into(),
            "--init-binary".into(),
            self.init.as_os_str().to_owned(),
            "--platform".into(),
            self.architecture.into(),
            "--name".into(),
            format!(
                "mipsorcu-{}-{}",
                self.intent.operation_id, self.intent.attempt
            )
            .into(),
            "--cidfile".into(),
            self.cidfile.as_os_str().to_owned(),
        ]);
        for (source, destination) in [
            (self.source.path(), "/source"),
            (&self.gate, "/run/mipsorcu/start-gate"),
        ] {
            let source = source.to_str().ok_or(InvalidPath)?;
            args.extend(["--mount".into(), format!("type=bind,source={source},target={destination},readonly,bind-propagation=rprivate,bind-nonrecursive=true").into()]);
        }
        args.push(format!("--tmpfs=/tmp:{}", self.profile.tmpfs()).into());
        for env in COMPILE_ENV {
            args.push(format!("--env={env}").into());
        }
        for (key, value) in docker_intent_labels(&self.intent).map_err(|_| InvalidIntent)? {
            args.extend(["--label".into(), format!("{key}={value}").into()]);
        }
        args.extend(["--".into(), self.image.clone().into()]);
        args.extend(self.command_argv().map(OsString::from));
        Ok(args)
    }

    /// Source commit, typed fixed create argv and clean runtime environment,
    /// domain-separated from qualifications and other worker recipes.
    pub fn fingerprint(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<[u8; 32], NativeValidationRecipeError> {
        use std::os::unix::ffi::OsStrExt;
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:containerd-validate-recipe:v1:");
        let mut add = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        add(self.source_commit().as_bytes());
        add(&self.seccomp.digest);
        for arg in self.create_args(runtime)? {
            add(arg.as_os_str().as_bytes());
        }
        for (key, value) in runtime.environment() {
            add(key.as_os_str().as_bytes());
            add(value.as_os_str().as_bytes());
        }
        Ok(hash.finalize().into())
    }
}

fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn safe_mount(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path.to_str().is_some_and(|text| {
            text.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{containerd_preflight::ContainerdDaemonIdentity, source_snapshot::create_snapshot};
    use std::{fs, os::unix::fs::DirBuilderExt};
    use uuid::Uuid;

    struct TempRoot(PathBuf);
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[ignore = "offline qualification of the independently pinned ARM64 template; no external runtime"]
    fn native_validation_arm64_template_preflight() {
        use crate::{
            containerd_oci_contract::PinnedValidationOciTemplate,
            containerd_reconcile::NativeContainerId, source_snapshot::synthetic_snapshot,
        };
        const IMAGE: &str = "docker.io/library/mipsorcu-validation@sha256:a123b9f3a4f58600ae1c6bd9abc39453e488ffd46c925be4532ba34b05b15c2d";
        let bytes =
            fs::read(std::env::var_os("MIPSORCU_NATIVE_VALIDATION_TEMPLATE_PREFLIGHT").unwrap())
                .unwrap();
        assert!(bytes.len() <= 131072);
        let digest: [u8; 32] = Sha3_256::digest(&bytes).into();
        assert_eq!(
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "ea87edd069aea0706cf189f497e89b00950a8643e061587925c558504fb77861"
        );
        let template = PinnedValidationOciTemplate::parse(
            &bytes,
            digest,
            IMAGE,
            CandidateCheckProfile::RustChecks,
        )
        .unwrap();
        let seccomp = template.seccomp_digest("arm64").unwrap();
        assert_eq!(
            seccomp
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "75e1c9fe6036a92a6307f0549da6e0fb41a85595b1389fbd6707a483293dd257"
        );
        let root = TempRoot(PathBuf::from(format!(
            "/tmp/mips-validation-preflight-{}",
            Uuid::new_v4().simple()
        )));
        fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
        let src = root.0.join("fixed-source");
        let state = root.0.join("state");
        let work = root.0.join("work");
        for path in [&src, &state, &work] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let source = synthetic_snapshot(src, intent.task_id, &"a".repeat(40)).unwrap();
        let scope = ContainerdScope::new(
            Uuid::new_v4(),
            ContainerdDaemonIdentity {
                uuid: Uuid::new_v4(),
                pid: 10,
                pid_namespace_inode: 11,
            },
            "overlayfs",
        )
        .unwrap();
        let runtime = NerdctlReadRecipe::new("/usr/bin/nerdctl".into(), work, 1000, scope).unwrap();
        let recipe = NativeValidationRecipe::new(
            &runtime,
            intent,
            IMAGE,
            "aarch64",
            "/usr/bin/tini".into(),
            NativeValidationSeccomp {
                path: root.0.join("seccomp.json"),
                digest: seccomp,
            },
            &source,
            &state,
            CandidateCheckProfile::RustChecks,
        )
        .unwrap();
        let id = NativeContainerId::from_cidfile_bytes(&[b'a'; 64]).unwrap();
        template
            .render(&runtime, &recipe, &id, 1000, "192.0.2.1".parse().unwrap())
            .expect("independent static template renders");
    }

    #[test]
    fn native_validation_is_fixed_offline_checks_without_credentials_or_workspace() {
        let root = TempRoot(PathBuf::from(format!(
            "/tmp/mips-validate-{}",
            Uuid::new_v4().simple()
        )));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700).create(&root.0).unwrap();
        let repo = root.0.join("repo");
        let parent = root.0.join("snapshots");
        let state = root.0.join("state");
        let runtime_root = root.0.join("runtime");
        for path in [&repo, &parent, &state, &runtime_root] {
            builder.create(path).unwrap();
        }
        let (base, _, _) = crate::git_test_support::create_synthetic_repository(&repo);
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let source = create_snapshot(&repo, &parent, intent.task_id, base).unwrap();
        let scope = ContainerdScope::new(
            Uuid::new_v4(),
            ContainerdDaemonIdentity {
                uuid: Uuid::new_v4(),
                pid: 10,
                pid_namespace_inode: 11,
            },
            "overlayfs",
        )
        .unwrap();
        let runtime =
            NerdctlReadRecipe::new("/usr/bin/nerdctl".into(), runtime_root, 1000, scope).unwrap();
        let image = format!("example.invalid/validator@sha256:{}", "a".repeat(64));
        let seccomp_json = serde_json::json!({
            "defaultAction":"SCMP_ACT_ERRNO",
            "architectures":["SCMP_ARCH_AARCH64"],
            "syscalls":[
                {"names":["read","write","execve"],"action":"SCMP_ACT_ALLOW"},
                {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0x7e020000u64,"valueTwo":0,"op":"SCMP_CMP_MASKED_EQ"}]},
                {"names":["socket","socketpair"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"}]},
                {"names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38}
            ]
        });
        let seccomp = NativeValidationSeccomp {
            path: root.0.join("validation-seccomp.json"),
            digest: Sha3_256::digest(serde_json::to_vec(&seccomp_json).unwrap()).into(),
        };
        let build = |profile| {
            NativeValidationRecipe::new(
                &runtime,
                intent,
                &image,
                "aarch64",
                "/usr/bin/tini".into(),
                seccomp.clone(),
                &source,
                &state,
                profile,
            )
            .unwrap()
        };
        let plan = build(CandidateCheckProfile::RustChecks);
        let args = plan.create_args(&runtime).unwrap();
        assert_eq!(plan.source_commit(), base);
        for flag in [
            "--network=none",
            "--pull=never",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges=true",
            "--memory=4294967296",
            "--memory-swap=4294967296",
            "--cpu-quota=100000",
            "--pids-limit=128",
            "--workdir=/",
            "--user=0:0",
            "--ulimit=core=0:0",
            "--ulimit=nofile=4096:4096",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag}");
        }
        let mounts = args
            .windows(2)
            .filter(|pair| pair[0] == "--mount")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            mounts,
            [
                format!(
                    "type=bind,source={},target=/source,readonly,bind-propagation=rprivate,bind-nonrecursive=true",
                    source.path().display()
                ),
                format!(
                    "type=bind,source={},target=/run/mipsorcu/start-gate,readonly,bind-propagation=rprivate,bind-nonrecursive=true",
                    plan.gate().display()
                ),
            ]
        );
        assert!(
            args.iter()
                .any(|a| a == "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=3g,mode=0700")
        );
        let annotations = plan.mount_annotations().unwrap();
        assert_eq!(
            annotations[0],
            r#"{"Type":"tmpfs","Source":"tmpfs","Destination":"/tmp","Mode":"rw,exec,nosuid,nodev,size=3g,mode=0700","RW":true,"Propagation":""}"#
        );
        assert!(annotations[1].contains(r#""Destination":"/source""#));
        assert!(annotations[2].contains(r#""Destination":"/run/mipsorcu/start-gate""#));
        let separator = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            &args[separator + 1..],
            [
                OsString::from(&image),
                OsString::from("-ec"),
                OsString::from(NATIVE_VALIDATION_GUARD),
                OsString::from("mipsorcu-validate"),
                OsString::from(CandidateCheckProfile::RustChecks.bootstrap())
            ]
        );
        assert_ne!(
            plan.fingerprint(&runtime).unwrap(),
            build(CandidateCheckProfile::Compile)
                .fingerprint(&runtime)
                .unwrap()
        );
        for forbidden in ["--privileged", "--interactive", "--tty", "--network=host"] {
            assert!(!args.iter().any(|a| a == forbidden));
        }
        assert!(
            NativeValidationRecipe::new(
                &runtime,
                intent,
                "example.invalid/validator:latest",
                "aarch64",
                "/usr/bin/tini".into(),
                seccomp.clone(),
                &source,
                &state,
                CandidateCheckProfile::RustChecks
            )
            .is_err()
        );
        assert!(
            NativeValidationRecipe::new(
                &runtime,
                intent,
                &image,
                "aarch64",
                "/usr/bin/tini".into(),
                seccomp.clone(),
                &source,
                source.path(),
                CandidateCheckProfile::RustChecks
            )
            .is_err()
        );
        assert!(
            NativeValidationRecipe::new(
                &runtime,
                SupervisorIntent {
                    task_id: Uuid::new_v4(),
                    ..intent
                },
                &image,
                "aarch64",
                "/usr/bin/tini".into(),
                seccomp.clone(),
                &source,
                &state,
                CandidateCheckProfile::RustChecks
            )
            .is_err()
        );
        // A synthetic operator template exercises the renderer only. The
        // real validation image and OCI must be independently qualified; no
        // observation of a live container contributes to this fixture.
        use crate::{
            containerd_oci_contract::PinnedValidationOciTemplate,
            containerd_reconcile::NativeContainerId,
        };
        use serde_json::json;
        let marker = "@MIPSORCU_QUALIFIED_DYNAMIC@";
        let mounts = [
            "/proc","/dev","/sys","/tmp","/source","/sbin/tini","/dev/pts","/dev/shm",
            "/dev/mqueue","/sys/fs/cgroup","/run/mipsorcu/start-gate",
            "/etc/resolv.conf","/etc/hosts","/etc/hostname",
        ].map(|destination| match destination {
            "/source" | "/run/mipsorcu/start-gate" => json!({"destination":destination,"source":marker,"type":"bind","options":["bind","ro","rprivate","noatime"]}),
            "/tmp" => json!({"destination":destination,"source":"tmpfs","type":"tmpfs","options":["rw","exec","nosuid","nodev","size=3g","mode=0700"]}),
            "/sbin/tini" | "/etc/resolv.conf" | "/etc/hosts" | "/etc/hostname" => json!({"destination":destination,"source":marker}),
            _ => json!({"destination":destination,"source":"static"}),
        });
        let mut env = COMPILE_ENV.to_vec();
        env.push("HOSTNAME=mipsorcu-validate");
        let mut expected_args = vec!["/sbin/tini", "--", "/bin/sh"];
        expected_args.extend(plan.command_argv());
        let template = json!({
            "process":{"args":expected_args,
                "env":env,"cwd":"/","user":{"uid":0,"gid":0,"additionalGids":[0]},
                "noNewPrivileges":true,"capabilities":{},
                "rlimits":[{"type":"RLIMIT_CORE","hard":0,"soft":0},{"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}]},
            "root":{"readonly":true},
            "linux":{"cgroupsPath":marker,
                "seccomp":seccomp_json,
                "namespaces":(["mount","pid","network","ipc","uts","cgroup"].map(|kind|json!({"type":kind}))),
                "maskedPaths":crate::containerd_runtime_device_mounts::MASKED_PATHS,
                "readonlyPaths":crate::containerd_runtime_device_mounts::READONLY_PATHS,
                "resources":{"memory":{"limit":4294967296u64,"swap":4294967296u64},"cpu":{"quota":100000,"period":100000},"pids":{"limit":128}}},
            "mounts":mounts,
            "hooks":{"createRuntime":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}],
                "poststop":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}]},
            "annotations":{"nerdctl/host-config":marker,"nerdctl/mounts.0":marker,"nerdctl/mounts.1":marker,"nerdctl/mounts.2":marker,
                "nerdctl/name":marker,"nerdctl/namespace":marker,"nerdctl/state-dir":marker}
        });
        let id = NativeContainerId::from_cidfile_bytes("b".repeat(64).as_bytes()).unwrap();
        let pinned = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            PinnedValidationOciTemplate::parse(
                &bytes,
                Sha3_256::digest(&bytes).into(),
                &image,
                CandidateCheckProfile::RustChecks,
            )
            .unwrap()
        };
        let render = |value: &serde_json::Value| {
            pinned(value).render(&runtime, &plan, &id, 1000, "192.0.2.1".parse().unwrap())
        };
        let (spec, policy) = render(&template).unwrap();
        assert_ne!(spec.expected_digest(), pinned(&template).digest());
        assert_eq!(policy.memory_bytes, 4294967296);
        assert_eq!(policy.env.len(), 8);
        for (ptr, replacement) in [
            ("/process/env/7", json!("NOT_AUTHORIZED=1")),
            ("/process/rlimits/0/hard", json!(1)),
            ("/process/rlimits/1/soft", json!(8192)),
            ("/linux/namespaces/5/type", json!("user")),
            ("/linux/resources/memory/swap", json!(0)),
            ("/mounts/4/options", json!(["bind", "rw", "rprivate"])),
            (
                "/mounts/3/options",
                json!(["nosuid", "nodev", "mode=0777", "size=3221225472"]),
            ),
            (
                "/mounts/3/options",
                json!(["nosuid", "nodev", "mode=0700", "size=1g"]),
            ),
            ("/mounts/10/source", json!("/unapproved")),
            ("/mounts/4/destination", json!("/workspace")),
        ] {
            let mut changed = template.clone();
            *changed.pointer_mut(ptr).unwrap() = replacement;
            assert!(render(&changed).is_err(), "{ptr}");
        }
        let mut reordered = template.clone();
        reordered["mounts"].as_array_mut().unwrap().swap(0, 1);
        assert!(
            render(&reordered).is_err(),
            "same mount set, different order"
        );
        source.cleanup().unwrap();
    }
}
