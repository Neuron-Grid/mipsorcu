//! Credential-free native patch apply recipe. The authenticated inference
//! container and its gateway are never present in this worker. Immutable
//! patch bytes are mounted read-only; the separately registered seeded
//! workspace is the only writable external path. A recipe is not launch or
//! stop authority.
use crate::{
    artifact_receiver::hash_hex,
    containerd_cgroup::NativeResourceLimits,
    containerd_cli::NerdctlReadRecipe,
    containerd_preflight::{ContainerdScope, is_digest_image},
    containerd_validation_recipe::NativeValidationSeccomp,
    docker_preflight::docker_intent_labels,
    patch_apply_worker::{NATIVE_PATCH_INPUT, read_native_patch_file},
    source_snapshot::SourceSnapshot,
    supervisor_lock::{SupervisorIntent, WorkspaceBinding, acquire_workspace_registry},
};
use sha3::{Digest, Sha3_256};
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

pub(crate) const PATCH_RUNTIME: &str = "/run/mipsorcu/codex";
const PATCH_TMPFS: &str = "rw,noexec,nosuid,nodev,size=64m,mode=0700";
const PATCH_PATH: &str = "PATH=/usr/local/bin:/usr/bin:/bin";
const PATCH_MODE: &str = "native-offline-apply-patch-file-worker";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePatchApplyRecipeError {
    InvalidConfiguration,
    IdentityMismatch,
}

#[derive(Clone)]
pub struct NativePatchApplyImage {
    pub image: String,
    pub architecture: String,
    pub init_binary: PathBuf,
    pub seccomp_profile: PathBuf,
    pub seccomp_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InputIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
impl InputIdentity {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            nlink: m.nlink(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

pub(crate) struct NativePatchApplyRecipe<'a> {
    scope: ContainerdScope,
    intent: SupervisorIntent,
    image: NativePatchApplyImage,
    source: &'a SourceSnapshot,
    workspace: &'a WorkspaceBinding,
    patch: PathBuf,
    patch_digest: String,
    patch_identity: InputIdentity,
    gate: PathBuf,
    cidfile: PathBuf,
    limits: NativeResourceLimits,
}

impl<'a> NativePatchApplyRecipe<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        image: NativePatchApplyImage,
        source: &'a SourceSnapshot,
        workspace: &'a WorkspaceBinding,
        patch: PathBuf,
        patch_digest: String,
        state_directory: &Path,
        limits: NativeResourceLimits,
    ) -> Result<Self, NativePatchApplyRecipeError> {
        use NativePatchApplyRecipeError::*;
        docker_intent_labels(&intent).map_err(|_| InvalidConfiguration)?;
        if source.task_id() != intent.task_id
            || workspace.task_id() != intent.task_id
            || !is_digest_image(&image.image)
            || image.image.starts_with('-')
            || !matches!(image.architecture.as_str(), "arm64" | "amd64")
            || image.init_binary.file_name().and_then(|v| v.to_str()) != Some("tini")
            || image.seccomp_profile.extension().and_then(|v| v.to_str()) != Some("json")
            || image.seccomp_digest == [0; 32]
            || patch_digest.len() != 64
            || !patch_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !(32 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&limits.memory_bytes)
            || !(1000..=1_000_000).contains(&limits.cpu_period_micros)
            || limits.cpu_quota_micros == 0
            || limits.cpu_quota_micros > 4 * limits.cpu_period_micros
            || !(1..=128).contains(&limits.pids_limit)
            || patch
                != runtime
                    .directory()
                    .join(format!("patch-{}.input", intent.operation_id))
        {
            return Err(InvalidConfiguration);
        }
        let gate = state_directory.join(format!(".mipsorcu-gate-{}", intent.operation_id));
        let cidfile = runtime
            .directory()
            .join(format!("cid-{}", intent.operation_id));
        let roots = [
            source.path(),
            workspace.path(),
            state_directory,
            runtime.directory(),
            &image.init_binary,
            &image.seccomp_profile,
        ];
        if !roots.iter().all(|p| safe_path(p))
            || !safe_path(&patch)
            || !safe_path(&gate)
            || !safe_path(&cidfile)
            || roots
                .iter()
                .enumerate()
                .any(|(i, a)| roots[i + 1..].iter().any(|b| overlap(a, b)))
        {
            return Err(InvalidConfiguration);
        }
        let meta = fs::symlink_metadata(&patch).map_err(|_| IdentityMismatch)?;
        let patch_identity = InputIdentity::from_meta(&meta);
        let recipe = Self {
            scope: runtime.scope().clone(),
            intent,
            image,
            source,
            workspace,
            patch,
            patch_digest,
            patch_identity,
            gate,
            cidfile,
            limits,
        };
        recipe.verify_inputs()?;
        Ok(recipe)
    }

    pub(crate) fn verify_inputs(&self) -> Result<(), NativePatchApplyRecipeError> {
        let invalid = NativePatchApplyRecipeError::IdentityMismatch;
        self.source.verify_identity().map_err(|_| invalid)?;
        let (registry, _) =
            acquire_workspace_registry(self.workspace.path()).map_err(|_| invalid)?;
        registry
            .verify_task_workspace(self.workspace)
            .map_err(|_| invalid)?;
        let read_identity = || {
            fs::symlink_metadata(&self.patch)
                .map(|m| InputIdentity::from_meta(&m))
                .map_err(|_| invalid)
        };
        if read_identity()? != self.patch_identity {
            return Err(invalid);
        }
        let bytes = read_native_patch_file(&self.patch).map_err(|_| invalid)?;
        if hash_hex(&bytes) != self.patch_digest || read_identity()? != self.patch_identity {
            return Err(invalid);
        }
        Ok(())
    }
    /// Remove only our immutable input after independent stopped metadata
    /// reconciliation. A replaced path is never unlinked.
    pub(crate) fn cleanup_input_after_stop(&self) -> Result<(), NativePatchApplyRecipeError> {
        self.verify_inputs()?;
        let invalid = NativePatchApplyRecipeError::IdentityMismatch;
        let parent = self.patch_file().parent().ok_or(invalid)?;
        let directory = fs::File::open(parent).map_err(|_| invalid)?;
        if InputIdentity::from_meta(&fs::symlink_metadata(&self.patch).map_err(|_| invalid)?)
            != self.patch_identity
        {
            return Err(invalid);
        }
        fs::remove_file(&self.patch).map_err(|_| invalid)?;
        directory.sync_all().map_err(|_| invalid)
    }
    pub(crate) fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub(crate) fn image(&self) -> &str {
        &self.image.image
    }
    pub(crate) fn architecture(&self) -> &str {
        &self.image.architecture
    }
    pub(crate) fn init_binary(&self) -> &Path {
        &self.image.init_binary
    }
    pub(crate) fn gate(&self) -> &Path {
        &self.gate
    }
    pub(crate) fn cidfile(&self) -> &Path {
        &self.cidfile
    }
    pub(crate) fn patch_file(&self) -> &Path {
        &self.patch
    }
    pub(crate) fn patch_digest(&self) -> &str {
        &self.patch_digest
    }
    pub(crate) fn resource_limits(&self) -> NativeResourceLimits {
        self.limits
    }
    pub(crate) fn seccomp(&self) -> NativeValidationSeccomp {
        NativeValidationSeccomp {
            path: self.image.seccomp_profile.clone(),
            digest: self.image.seccomp_digest,
        }
    }
    pub(crate) fn name(&self) -> String {
        format!(
            "mipsorcu-{}-{}",
            self.intent.operation_id, self.intent.attempt
        )
    }
    pub(crate) fn tmpfs_options(&self) -> &'static str {
        PATCH_TMPFS
    }
    pub(crate) fn mounts(&self) -> [(&Path, &'static str, bool); 3] {
        [
            (&self.gate, "/run/mipsorcu/start-gate", true),
            (self.workspace.path(), "/workspace", false),
            (&self.patch, NATIVE_PATCH_INPUT, true),
        ]
    }
    pub(crate) fn expected_process_args(&self) -> Vec<String> {
        [
            "/sbin/tini",
            "--",
            "/usr/local/bin/mipsorcu-orchestrator",
            PATCH_MODE,
        ]
        .map(str::to_owned)
        .into_iter()
        .chain([
            self.intent.task_id.to_string(),
            self.intent.operation_id.to_string(),
            self.patch_digest.clone(),
        ])
        .collect()
    }
    pub(crate) fn expected_environment(&self) -> Vec<String> {
        [PATCH_PATH, "HOSTNAME=mipsorcu-apply"]
            .map(str::to_owned)
            .to_vec()
    }
    pub(crate) fn mount_annotations(&self) -> Result<Vec<String>, NativePatchApplyRecipeError> {
        let invalid = NativePatchApplyRecipeError::InvalidConfiguration;
        let mut result = vec![format!(
            r#"{{"Type":"tmpfs","Source":"tmpfs","Destination":"{PATCH_RUNTIME}","Mode":"{PATCH_TMPFS}","RW":true,"Propagation":""}}"#
        )];
        for (source, destination, readonly) in self.mounts() {
            let source =
                serde_json::to_string(source.to_str().ok_or(invalid)?).map_err(|_| invalid)?;
            let destination = serde_json::to_string(destination).map_err(|_| invalid)?;
            let mode = if readonly {
                "ro,rprivate,bind"
            } else {
                "rprivate,bind"
            };
            result.push(format!(r#"{{"Type":"bind","Source":{source},"Destination":{destination},"Mode":"{mode}","RW":{},"Propagation":"rprivate"}}"#,!readonly));
        }
        Ok(result)
    }
    pub(crate) fn create_args(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<OsString>, NativePatchApplyRecipeError> {
        let invalid = NativePatchApplyRecipeError::InvalidConfiguration;
        if runtime.scope() != &self.scope || self.cidfile.parent() != Some(runtime.directory()) {
            return Err(invalid);
        }
        self.verify_inputs()?;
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
                "--hostname=mipsorcu-apply",
                "--workdir=/",
                "--restart=no",
                "--no-healthcheck",
                "--log-driver=none",
                "--init=true",
                "--ulimit=core=0:0",
                "--ulimit=nofile=4096:4096",
                "--entrypoint=/usr/local/bin/mipsorcu-orchestrator",
            ]
            .map(OsString::from),
        );
        args.extend([
            format!(
                "--security-opt=seccomp={}",
                self.image.seccomp_profile.display()
            )
            .into(),
            format!("--memory={}", self.limits.memory_bytes).into(),
            format!("--memory-swap={}", self.limits.memory_bytes).into(),
            format!("--cpu-period={}", self.limits.cpu_period_micros).into(),
            format!("--cpu-quota={}", self.limits.cpu_quota_micros).into(),
            format!("--pids-limit={}", self.limits.pids_limit).into(),
            "--init-binary".into(),
            self.image.init_binary.as_os_str().to_owned(),
            "--platform".into(),
            format!("linux/{}", self.image.architecture).into(),
            "--name".into(),
            self.name().into(),
            "--cidfile".into(),
            self.cidfile.as_os_str().to_owned(),
        ]);
        for (source, destination, readonly) in self.mounts() {
            let source = source.to_str().ok_or(invalid)?;
            let mode = if readonly { ",readonly" } else { "" };
            args.extend(["--mount".into(),format!("type=bind,source={source},target={destination}{mode},bind-propagation=rprivate,bind-nonrecursive=true").into()]);
        }
        args.extend([
            format!("--tmpfs={PATCH_RUNTIME}:{PATCH_TMPFS}").into(),
            format!("--env={PATCH_PATH}").into(),
        ]);
        for (key, value) in docker_intent_labels(&self.intent).map_err(|_| invalid)? {
            args.extend(["--label".into(), format!("{key}={value}").into()]);
        }
        args.extend([
            "--".into(),
            self.image.image.clone().into(),
            PATCH_MODE.into(),
            self.intent.task_id.to_string().into(),
            self.intent.operation_id.to_string().into(),
            self.patch_digest.clone().into(),
        ]);
        Ok(args)
    }
    pub(crate) fn fingerprint(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<[u8; 32], NativePatchApplyRecipeError> {
        self.verify_inputs()?;
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:native-patch-apply-recipe:v1:");
        let mut add = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        add(&self.image.seccomp_digest);
        add(self.source.path().as_os_str().as_encoded_bytes());
        add(self.source.commit_sha().as_bytes());
        add(self.patch_digest.as_bytes());
        add(&self.patch_identity.dev.to_be_bytes());
        add(&self.patch_identity.ino.to_be_bytes());
        add(&self.patch_identity.len.to_be_bytes());
        for arg in self.create_args(runtime)? {
            add(arg.as_os_str().as_encoded_bytes());
        }
        for (key, value) in runtime.environment() {
            add(key.as_os_str().as_encoded_bytes());
            add(value.as_os_str().as_encoded_bytes());
        }
        Ok(hash.finalize().into())
    }
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn safe_path(path: &Path) -> bool {
    path.is_absolute()
        && path != Path::new("/")
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && path.to_str().is_some_and(|v| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        containerd_oci_contract::PinnedPatchApplyOciTemplate,
        containerd_preflight::ContainerdDaemonIdentity, containerd_reconcile::NativeContainerId,
        source_snapshot::synthetic_snapshot,
    };
    use serde_json::json;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use uuid::Uuid;

    struct TempRoot(PathBuf);
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // Pure fixed fixture, never derived from observed runtime metadata.
    #[test]
    fn native_patch_recipe_and_oci_reject_credential_mounts_and_mutated_inputs() {
        let root = TempRoot(PathBuf::from(format!(
            "/tmp/mips-apply-{}",
            Uuid::new_v4().simple()
        )));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700).create(&root.0).unwrap();
        let source_path = root.0.join("source");
        let workspaces = root.0.join("workspaces");
        let workspace_path = workspaces.join("candidate");
        let state = root.0.join("state");
        let runtime_dir = root.0.join("runtime");
        for path in [
            &source_path,
            &workspaces,
            &workspace_path,
            &state,
            &runtime_dir,
        ] {
            builder.create(path).unwrap();
        }
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let source = synthetic_snapshot(source_path, intent.task_id, &"b".repeat(40)).unwrap();
        let binding = {
            let (registry, path) = acquire_workspace_registry(&workspace_path).unwrap();
            registry.bind_task_workspace(intent.task_id, &path).unwrap()
        };
        let runtime = NerdctlReadRecipe::new(
            "/usr/bin/nerdctl".into(),
            runtime_dir.clone(),
            1000,
            ContainerdScope::new(
                Uuid::new_v4(),
                ContainerdDaemonIdentity {
                    uuid: Uuid::new_v4(),
                    pid: 10,
                    pid_namespace_inode: 11,
                },
                "overlayfs",
            )
            .unwrap(),
        )
        .unwrap();
        let seccomp = json!({"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_AARCH64"],"syscalls":[
            {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0x7e020000u64,"op":"SCMP_CMP_MASKED_EQ"}]},
            {"names":["socket","socketpair"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"}]}
        ]});
        let image = NativePatchApplyImage {
            image: format!("example.invalid/apply@sha256:{}", "a".repeat(64)),
            architecture: "arm64".into(),
            init_binary: "/usr/bin/tini".into(),
            seccomp_profile: root.0.join("apply.json"),
            seccomp_digest: Sha3_256::digest(serde_json::to_vec(&seccomp).unwrap()).into(),
        };
        let limits = NativeResourceLimits {
            memory_bytes: 128 * 1024 * 1024,
            cpu_quota_micros: 50000,
            cpu_period_micros: 100000,
            pids_limit: 32,
        };
        let patch = runtime_dir.join(format!("patch-{}.input", intent.operation_id));
        fs::write(&patch, b"test patch bytes").unwrap();
        fs::set_permissions(&patch, fs::Permissions::from_mode(0o600)).unwrap();
        let digest = hash_hex(b"test patch bytes");
        let plan = NativePatchApplyRecipe::new(
            &runtime,
            intent,
            image.clone(),
            &source,
            &binding,
            patch.clone(),
            digest.clone(),
            &state,
            limits,
        )
        .unwrap();
        let args = plan.create_args(&runtime).unwrap();
        for flag in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges=true",
            "--memory=134217728",
            "--memory-swap=134217728",
            "--pids-limit=32",
            "--user=0:0",
        ] {
            assert!(args.iter().any(|arg| arg == flag), "missing {flag}");
        }
        let mounts = args
            .windows(2)
            .filter(|pair| pair[0] == "--mount")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(mounts.len(), 3);
        assert!(mounts.iter().any(|v| {
            v.contains("target=/workspace,bind-propagation=rprivate,bind-nonrecursive=true")
        }));
        assert!(mounts.iter().any(|v| v.contains(&format!(
            "target={NATIVE_PATCH_INPUT},readonly,bind-propagation=rprivate,bind-nonrecursive=true"
        ))));
        assert!(!mounts.iter().any(|v| v.contains("target=/source")
            || v.contains("profile")
            || v.contains("socket")));
        for wrong in [
            SupervisorIntent {
                task_id: Uuid::new_v4(),
                ..intent
            },
            SupervisorIntent {
                operation_id: Uuid::new_v4(),
                ..intent
            },
        ] {
            assert!(
                NativePatchApplyRecipe::new(
                    &runtime,
                    wrong,
                    image.clone(),
                    &source,
                    &binding,
                    patch.clone(),
                    digest.clone(),
                    &state,
                    limits
                )
                .is_err()
            );
        }
        let marker = "@MIPSORCU_QUALIFIED_DYNAMIC@";
        let destinations = [
            "/proc",
            "/dev",
            "/sys",
            "/workspace",
            "/sbin/tini",
            "/dev/pts",
            "/dev/shm",
            "/dev/mqueue",
            "/sys/fs/cgroup",
            PATCH_RUNTIME,
            "/run/mipsorcu/start-gate",
            NATIVE_PATCH_INPUT,
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/hostname",
        ];
        let mounts=destinations.map(|destination|match destination {
            "/run/mipsorcu/start-gate"|NATIVE_PATCH_INPUT=>json!({"destination":destination,"source":marker,"type":"bind","options":["bind","ro","rprivate","noatime"]}),
            "/workspace"=>json!({"destination":destination,"source":marker,"type":"bind","options":["bind","rprivate","noatime"]}),
            PATCH_RUNTIME=>json!({"destination":destination,"source":"tmpfs","type":"tmpfs","options":PATCH_TMPFS.split(',').collect::<Vec<_>>()}),
            "/sbin/tini"|"/etc/resolv.conf"|"/etc/hosts"|"/etc/hostname"=>json!({"destination":destination,"source":marker}),
            _=>json!({"destination":destination,"source":"static"}),
        });
        let args = [
            "/sbin/tini",
            "--",
            "/usr/local/bin/mipsorcu-orchestrator",
            PATCH_MODE,
            marker,
            marker,
            marker,
        ];
        let template = json!({
            "process":{"args":args,"env":[PATCH_PATH,"HOSTNAME=mipsorcu-apply"],"cwd":"/","user":{"uid":0,"gid":0,"additionalGids":[0]},
                "noNewPrivileges":true,"capabilities":{},"rlimits":[{"type":"RLIMIT_CORE","hard":0,"soft":0},{"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}]},
            "root":{"readonly":true},
            "linux":{"cgroupsPath":marker,"seccomp":seccomp,"namespaces":(["mount","pid","network","ipc","uts","cgroup"].map(|kind|json!({"type":kind}))),
                "maskedPaths":crate::containerd_runtime_device_mounts::MASKED_PATHS,
                "readonlyPaths":crate::containerd_runtime_device_mounts::READONLY_PATHS,
                "resources":{"memory":{"limit":limits.memory_bytes,"swap":limits.memory_bytes},"cpu":{"quota":limits.cpu_quota_micros,"period":limits.cpu_period_micros},"pids":{"limit":limits.pids_limit}}},
            "mounts":mounts,
            "hooks":{"createRuntime":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}],
                "poststop":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}]},
            "annotations":{"nerdctl/host-config":marker,"nerdctl/mounts.0":marker,"nerdctl/mounts.1":marker,"nerdctl/mounts.2":marker,"nerdctl/mounts.3":marker,"nerdctl/name":marker,"nerdctl/namespace":marker,"nerdctl/state-dir":marker}
        });
        let id = NativeContainerId::from_cidfile_bytes(&[b'a'; 64]).unwrap();
        let render = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            PinnedPatchApplyOciTemplate::parse(
                &bytes,
                Sha3_256::digest(&bytes).into(),
                &image.image,
            )
            .unwrap()
            .render(&runtime, &plan, &id, 1000, "192.0.2.1".parse().unwrap())
        };
        let (_, policy) = render(&template).expect("independent synthetic patch spec renders");
        assert_eq!(policy.args, plan.expected_process_args());
        for (pointer, value) in [
            (
                "/process/args/3",
                json!("native-tool-free-codex-inference-channel"),
            ),
            ("/process/args/4", json!("unapproved task")),
            ("/process/env/1", json!("HOSTNAME=mipsorcu-inference")),
            ("/mounts/11/options", json!(["bind", "rw", "rprivate"])),
            ("/mounts/3/options", json!(["bind", "ro", "rprivate"])),
            (
                "/mounts/11/destination",
                json!(crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY),
            ),
            (
                "/mounts/9/options",
                json!(["rw", "exec", "nosuid", "nodev", "size=64m", "mode=0700"]),
            ),
            ("/linux/namespaces/2/type", json!("user")),
            ("/linux/seccomp/defaultAction", json!("SCMP_ACT_ALLOW")),
        ] {
            let mut changed = template.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(render(&changed).is_err(), "{pointer}");
        }
        let mut reordered = template.clone();
        reordered["mounts"].as_array_mut().unwrap().swap(0, 1);
        assert!(
            render(&reordered).is_err(),
            "same mount set, different order"
        );
        let before = plan.fingerprint(&runtime).unwrap();
        fs::write(&patch, b"wrong patch bytes").unwrap();
        assert!(plan.fingerprint(&runtime).is_err());
        assert!(plan.cleanup_input_after_stop().is_err());
        assert!(patch.exists());
        assert_ne!(before, [0; 32]);
    }
}
