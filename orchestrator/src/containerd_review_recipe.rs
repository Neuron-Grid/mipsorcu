//! Fixed native credentialed Claude Review recipe. It cannot embed a
//! candidate/workspace, select a model executable, or open a direct network.
//! Construction and hashing are configuration only, not launch authority.

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
    containerd_cgroup::NativeResourceLimits,
    containerd_cli::NerdctlReadRecipe,
    containerd_preflight::{ContainerdScope, is_digest_image},
    containerd_worker_socket::NativeWorkerListener,
    docker_preflight::docker_intent_labels,
    inference_egress::{GatewaySocketIdentity, WORKER_GATEWAY_SOCKET},
    native_claude_channel_worker::{NativeReadRole, WORKER_CHANNEL_SOCKET},
    supervisor::ToolFreeInferenceRoute,
    supervisor_lock::SupervisorIntent,
};

const WORKER_BINARY: &str = "/usr/local/bin/mipsorcu-orchestrator";
#[cfg(test)]
const WORKER_MODE: &str = "native-tool-free-claude-review-channel";
const REVIEW_PATH: &str = "PATH=/usr/local/bin:/usr/bin:/bin";
const REVIEW_TMPFS: &str = "rw,noexec,nosuid,nodev,size=64m,mode=0700";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeReviewRecipeError {
    InvalidConfiguration,
    BoundaryMismatch,
}

/// Operator-controlled image, init and custom seccomp profile. The actual
/// seccomp contents and complete rendered OCI must be checked separately
/// before successful metadata creation or opening the start gate.
#[derive(Clone)]
pub struct NativeReviewImage {
    pub image: String,
    pub architecture: String,
    pub init_binary: PathBuf,
    pub seccomp_profile: PathBuf,
    pub seccomp_digest: [u8; 32],
    pub worker_executable_sha3: [u8; 32],
}

#[derive(Clone)]
struct EndpointBinding {
    profile: PathBuf,
    profile_identity: (u64, u64),
    gateway: PathBuf,
    gateway_parent: PathBuf,
    gateway_digest: [u8; 32],
    channel: PathBuf,
    channel_parent: PathBuf,
    channel_digest: [u8; 32],
    policy_digest: [u8; 32],
}

pub struct NativeReviewRecipe {
    role: NativeReadRole,
    scope: ContainerdScope,
    intent: SupervisorIntent,
    invocation: Uuid,
    image: NativeReviewImage,
    endpoints: EndpointBinding,
    gate: PathBuf,
    cidfile: PathBuf,
    limits: NativeResourceLimits,
    forbidden_paths: Vec<PathBuf>,
}

impl NativeReviewRecipe {
    /// Only an independently configured gateway route, an already bound
    /// one-operation channel and a live exact gateway identity are admitted.
    /// No profile or credential bytes are read. Caller still owns the DB
    /// lease, operation, disclosure and durable start/gateway records.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        invocation: Uuid,
        image: NativeReviewImage,
        route: &ToolFreeInferenceRoute,
        channel: &NativeWorkerListener,
        gateway: &GatewaySocketIdentity,
        state_directory: &Path,
        forbidden_paths: &[&Path],
        limits: NativeResourceLimits,
    ) -> Result<Self, NativeReviewRecipeError> {
        Self::new_for_role(
            NativeReadRole::ClaudeReview,
            runtime,
            intent,
            invocation,
            image,
            route,
            channel,
            gateway,
            state_directory,
            forbidden_paths,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_plan(
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        invocation: Uuid,
        image: NativeReviewImage,
        route: &ToolFreeInferenceRoute,
        channel: &NativeWorkerListener,
        gateway: &GatewaySocketIdentity,
        state_directory: &Path,
        forbidden_paths: &[&Path],
        limits: NativeResourceLimits,
    ) -> Result<Self, NativeReviewRecipeError> {
        Self::new_for_role(
            NativeReadRole::CodexPlan,
            runtime,
            intent,
            invocation,
            image,
            route,
            channel,
            gateway,
            state_directory,
            forbidden_paths,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_role(
        role: NativeReadRole,
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        invocation: Uuid,
        image: NativeReviewImage,
        route: &ToolFreeInferenceRoute,
        channel: &NativeWorkerListener,
        gateway: &GatewaySocketIdentity,
        state_directory: &Path,
        forbidden_paths: &[&Path],
        limits: NativeResourceLimits,
    ) -> Result<Self, NativeReviewRecipeError> {
        let invalid = NativeReviewRecipeError::BoundaryMismatch;
        let configured = route.gateway().ok_or(invalid)?;
        if route.provider() != role.provider()
            || route.network() != "none"
            || channel.verify_bound_only().is_err()
            || gateway.verify().is_err()
            || gateway.path().parent() != Some(configured.parent.as_path())
        {
            return Err(invalid);
        }
        let channel_parent = channel.path().parent().ok_or(invalid)?;
        let mut forbidden = forbidden_paths.to_vec();
        forbidden.extend([runtime.directory(), state_directory, channel_parent]);
        route.verify_profile(&forbidden).map_err(|_| invalid)?;
        let endpoints = EndpointBinding {
            profile: route.profile().to_owned(),
            profile_identity: route.profile_identity(),
            gateway: gateway.path().to_owned(),
            gateway_parent: configured.parent.clone(),
            gateway_digest: gateway.digest(),
            channel: channel.path().to_owned(),
            channel_parent: channel_parent.to_owned(),
            channel_digest: channel.identity_digest().map_err(|_| invalid)?,
            policy_digest: configured.policy.digest(),
        };
        Self::from_binding(
            role,
            runtime,
            intent,
            invocation,
            image,
            endpoints,
            state_directory,
            forbidden_paths,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_binding(
        role: NativeReadRole,
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        invocation: Uuid,
        image: NativeReviewImage,
        endpoints: EndpointBinding,
        state_directory: &Path,
        forbidden_paths: &[&Path],
        limits: NativeResourceLimits,
    ) -> Result<Self, NativeReviewRecipeError> {
        let invalid = NativeReviewRecipeError::InvalidConfiguration;
        docker_intent_labels(&intent).map_err(|_| invalid)?;
        if invocation.is_nil()
            || !is_digest_image(&image.image)
            || image.image.starts_with('-')
            || !matches!(image.architecture.as_str(), "arm64" | "amd64")
            || image.init_binary.file_name().and_then(|v| v.to_str()) != Some("tini")
            || image.seccomp_profile.extension().and_then(|v| v.to_str()) != Some("json")
            || !(32 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&limits.memory_bytes)
            || !(1000..=1_000_000).contains(&limits.cpu_period_micros)
            || limits.cpu_quota_micros == 0
            || limits.cpu_quota_micros > 4 * limits.cpu_period_micros
            || !(1..=128).contains(&limits.pids_limit)
            || endpoints.profile_identity.1 == 0
            || endpoints.policy_digest == [0; 32]
            || endpoints.gateway_digest == [0; 32]
            || endpoints.channel_digest == [0; 32]
            || image.seccomp_digest == [0; 32]
            || image.worker_executable_sha3 == [0; 32]
        {
            return Err(invalid);
        }
        let gate = state_directory.join(format!(".mipsorcu-gate-{}", intent.operation_id));
        let cidfile = runtime
            .directory()
            .join(format!("cid-{}", intent.operation_id));
        let roots = [
            state_directory,
            runtime.directory(),
            &endpoints.profile,
            &endpoints.gateway_parent,
            &endpoints.channel_parent,
            &image.init_binary,
            &image.seccomp_profile,
        ];
        if !roots.iter().all(|p| safe_path(p))
            || !forbidden_paths.iter().all(|p| safe_path(p))
            || roots
                .iter()
                .enumerate()
                .any(|(i, a)| roots[i + 1..].iter().any(|b| overlap(a, b)))
            || roots
                .iter()
                .any(|a| forbidden_paths.iter().any(|b| overlap(a, b)))
            || endpoints.gateway
                != endpoints
                    .gateway_parent
                    .join(format!("egress-{}.sock", intent.operation_id))
            || endpoints.channel
                != endpoints
                    .channel_parent
                    .join(format!("worker-{}.sock", intent.operation_id))
            || !safe_path(&endpoints.gateway)
            || !safe_path(&endpoints.channel)
            || !safe_path(&gate)
            || !safe_path(&cidfile)
        {
            return Err(NativeReviewRecipeError::BoundaryMismatch);
        }
        Ok(Self {
            role,
            scope: runtime.scope().clone(),
            intent,
            invocation,
            image,
            endpoints,
            gate,
            cidfile,
            limits,
            forbidden_paths: forbidden_paths.iter().map(|p| p.to_path_buf()).collect(),
        })
    }

    /// Recheck the exact operator route and both socket identities. This
    /// must be used again before metadata create, start and disclosure.
    pub fn verify_bound_endpoints(
        &self,
        route: &ToolFreeInferenceRoute,
        channel: &NativeWorkerListener,
        gateway: &GatewaySocketIdentity,
    ) -> Result<(), NativeReviewRecipeError> {
        let invalid = NativeReviewRecipeError::BoundaryMismatch;
        let configured = route.gateway().ok_or(invalid)?;
        let mut forbidden = self
            .forbidden_paths
            .iter()
            .map(PathBuf::as_path)
            .collect::<Vec<_>>();
        forbidden.extend([
            self.gate.parent().ok_or(invalid)?,
            self.cidfile.parent().ok_or(invalid)?,
            self.endpoints.channel_parent.as_path(),
        ]);
        if route.provider() != self.role.provider()
            || route.network() != "none"
            || route.profile() != self.endpoints.profile
            || route.profile_identity() != self.endpoints.profile_identity
            || configured.parent != self.endpoints.gateway_parent
            || configured.policy.digest() != self.endpoints.policy_digest
            || gateway.path() != self.endpoints.gateway
            || gateway.digest() != self.endpoints.gateway_digest
            || gateway.verify().is_err()
            || channel.path() != self.endpoints.channel
            || channel.identity_digest().ok() != Some(self.endpoints.channel_digest)
        {
            return Err(invalid);
        }
        route.verify_profile(&forbidden).map_err(|_| invalid)
    }

    pub fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub fn gate(&self) -> &Path {
        &self.gate
    }
    pub fn cidfile(&self) -> &Path {
        &self.cidfile
    }
    pub(crate) fn role(&self) -> NativeReadRole {
        self.role
    }
    pub(crate) fn run_directory(&self) -> &'static str {
        self.role.run_directory()
    }

    pub fn resource_limits(&self) -> NativeResourceLimits {
        self.limits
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
    pub(crate) fn worker_executable_sha3(&self) -> [u8; 32] {
        self.image.worker_executable_sha3
    }
    pub(crate) fn seccomp_digest(&self) -> &[u8; 32] {
        &self.image.seccomp_digest
    }
    pub(crate) fn seccomp_file(
        &self,
    ) -> crate::containerd_validation_recipe::NativeValidationSeccomp {
        crate::containerd_validation_recipe::NativeValidationSeccomp {
            path: self.image.seccomp_profile.clone(),
            digest: self.image.seccomp_digest,
        }
    }
    pub(crate) fn endpoint_digests(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        (
            self.endpoints.policy_digest,
            self.endpoints.gateway_digest,
            self.endpoints.channel_digest,
        )
    }

    pub(crate) fn name(&self) -> String {
        format!(
            "mipsorcu-{}-{}",
            self.intent.operation_id, self.intent.attempt
        )
    }
    pub(crate) fn tmpfs_options(&self) -> &'static str {
        REVIEW_TMPFS
    }

    pub(crate) fn mounts(&self) -> [(&Path, &'static str, bool); 4] {
        [
            (&self.gate, "/run/mipsorcu/start-gate", true),
            (&self.endpoints.profile, INFERENCE_PROFILE_DIRECTORY, false),
            (&self.endpoints.gateway, WORKER_GATEWAY_SOCKET, true),
            (&self.endpoints.channel, WORKER_CHANNEL_SOCKET, true),
        ]
    }

    /// --tmpfs is parsed first; then the four fixed binds, exactly in recipe
    /// order, from nerdctl 2.3.5's generateMountOpts and SetMount.
    pub(crate) fn mount_annotations(&self) -> Result<Vec<String>, NativeReviewRecipeError> {
        let invalid = NativeReviewRecipeError::InvalidConfiguration;
        let runtime_directory = self.role.run_directory();
        let mut result = vec![format!(
            r#"{{"Type":"tmpfs","Source":"tmpfs","Destination":"{runtime_directory}","Mode":"{REVIEW_TMPFS}","RW":true,"Propagation":""}}"#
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
            result.push(format!(r#"{{"Type":"bind","Source":{source},"Destination":{destination},"Mode":"{mode}","RW":{},"Propagation":"rprivate"}}"#, !readonly));
        }
        Ok(result)
    }

    /// All create flags are fixed. The sole writable external path is the
    /// independently pinned Claude profile; no source or workspace mount.
    pub fn create_args(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<OsString>, NativeReviewRecipeError> {
        let invalid = NativeReviewRecipeError::InvalidConfiguration;
        if runtime.scope() != &self.scope || self.cidfile.parent() != Some(runtime.directory()) {
            return Err(invalid);
        }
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
                self.role.hostname_flag(),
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
            format!(
                "mipsorcu-{}-{}",
                self.intent.operation_id, self.intent.attempt
            )
            .into(),
            "--cidfile".into(),
            self.cidfile.as_os_str().to_owned(),
        ]);
        for (source, destination, readonly) in self.mounts() {
            let source = source.to_str().ok_or(invalid)?;
            let mode = if readonly { ",readonly" } else { "" };
            args.extend(["--mount".into(),format!("type=bind,source={source},target={destination}{mode},bind-propagation=rprivate,bind-nonrecursive=true").into()]);
        }
        args.extend([
            format!("--tmpfs={}:{REVIEW_TMPFS}", self.role.run_directory()).into(),
            format!("--env={REVIEW_PATH}").into(),
        ]);
        for (key, value) in docker_intent_labels(&self.intent).map_err(|_| invalid)? {
            args.extend(["--label".into(), format!("{key}={value}").into()]);
        }
        args.extend([
            "--".into(),
            self.image.image.clone().into(),
            self.role.wrapper_mode().into(),
            self.invocation.to_string().into(),
        ]);
        Ok(args)
    }

    /// Typed recipe and independent operator/peer identities, without
    /// profile content or candidate material.
    pub fn fingerprint(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<[u8; 32], NativeReviewRecipeError> {
        let mut hash = Sha3_256::new();
        hash.update(self.role.recipe_domain());
        let mut add = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        add(&self.endpoints.profile_identity.0.to_be_bytes());
        add(&self.endpoints.profile_identity.1.to_be_bytes());
        for digest in [
            &self.image.seccomp_digest,
            &self.image.worker_executable_sha3,
            &self.endpoints.policy_digest,
            &self.endpoints.gateway_digest,
            &self.endpoints.channel_digest,
        ] {
            add(digest);
        }
        for arg in self.create_args(runtime)? {
            add(arg.as_os_str().as_encoded_bytes());
        }
        for (key, value) in runtime.environment() {
            add(key.as_os_str().as_encoded_bytes());
            add(value.as_os_str().as_encoded_bytes());
        }
        Ok(hash.finalize().into())
    }

    /// Exact wrapper entrypoint, consumed by the independent OCI renderer.
    pub fn expected_process_args(&self) -> Vec<String> {
        ["/sbin/tini", "--", WORKER_BINARY, self.role.wrapper_mode()]
            .map(str::to_owned)
            .into_iter()
            .chain([self.invocation.to_string()])
            .collect()
    }
    pub fn expected_environment(&self) -> [String; 2] {
        [
            REVIEW_PATH.to_owned(),
            format!("HOSTNAME={}", self.role.hostname()),
        ]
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
        && path.to_str().is_some_and(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claude_review_worker::REVIEW_RUN_DIRECTORY;
    use crate::containerd_preflight::ContainerdDaemonIdentity;

    fn fixture() -> (
        NerdctlReadRecipe,
        SupervisorIntent,
        NativeReviewImage,
        EndpointBinding,
        NativeResourceLimits,
    ) {
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 1,
        };
        let runtime = NerdctlReadRecipe::new(
            "/usr/bin/nerdctl".into(),
            "/private/runtime".into(),
            1000,
            ContainerdScope::new(
                Uuid::from_u128(3),
                ContainerdDaemonIdentity {
                    uuid: Uuid::from_u128(4),
                    pid: 5,
                    pid_namespace_inode: 6,
                },
                "overlayfs",
            )
            .unwrap(),
        )
        .unwrap();
        let img = NativeReviewImage {
            image: format!("example.invalid/inference@sha256:{}", "a".repeat(64)),
            architecture: "arm64".into(),
            init_binary: "/usr/bin/tini".into(),
            seccomp_profile: "/private/operator/review.json".into(),
            seccomp_digest: [1; 32],
            worker_executable_sha3: [7; 32],
        };
        let endpoints = EndpointBinding {
            profile: "/private/profile".into(),
            profile_identity: (11, 12),
            gateway: Path::new("/private/gateway")
                .join(format!("egress-{}.sock", intent.operation_id)),
            gateway_parent: "/private/gateway".into(),
            gateway_digest: [2; 32],
            channel: Path::new("/private/channel")
                .join(format!("worker-{}.sock", intent.operation_id)),
            channel_parent: "/private/channel".into(),
            channel_digest: [3; 32],
            policy_digest: [4; 32],
        };
        let limits = NativeResourceLimits {
            memory_bytes: 1024 * 1024 * 1024,
            cpu_quota_micros: 100000,
            cpu_period_micros: 100000,
            pids_limit: 64,
        };
        (runtime, intent, img, endpoints, limits)
    }

    #[test]
    fn native_review_oci_requires_fixed_session_ro_endpoints_no_candidate_and_full_template() {
        use crate::{
            containerd_oci_contract::PinnedReviewOciTemplate,
            containerd_reconcile::NativeContainerId,
        };
        use serde_json::json;
        let (runtime, intent, mut img, endpoints, limits) = fixture();
        let marker = "@MIPSORCU_QUALIFIED_DYNAMIC@";
        let seccomp = json!({
            "defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_AARCH64"],
            "syscalls":[
                {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0x7e020000u64,"op":"SCMP_CMP_MASKED_EQ"}]},
                {"names":["socket","socketpair"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"}]}
            ]
        });
        img.seccomp_digest = Sha3_256::digest(serde_json::to_vec(&seccomp).unwrap()).into();
        let image = img.image.clone();
        let plan = NativeReviewRecipe::from_binding(
            NativeReadRole::ClaudeReview,
            &runtime,
            intent,
            Uuid::from_u128(5),
            img.clone(),
            endpoints.clone(),
            Path::new("/private/state"),
            &[
                Path::new("/private/source"),
                Path::new("/private/workspace"),
            ],
            limits,
        )
        .unwrap();
        let mut args = plan.expected_process_args();
        args[4] = marker.into();
        let destinations = [
            "/sys",
            "/proc",
            "/dev",
            "/dev/pts",
            "/dev/shm",
            "/dev/mqueue",
            "/sbin/tini",
            "/sys/fs/cgroup",
            REVIEW_RUN_DIRECTORY,
            "/run/mipsorcu/start-gate",
            INFERENCE_PROFILE_DIRECTORY,
            WORKER_GATEWAY_SOCKET,
            WORKER_CHANNEL_SOCKET,
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/hostname",
        ];
        let mounts=destinations.map(|destination|match destination{
            "/run/mipsorcu/start-gate"|WORKER_GATEWAY_SOCKET|WORKER_CHANNEL_SOCKET=>json!({"destination":destination,"source":marker,"type":"bind","options":["bind","ro","rprivate","noatime"]}),
            INFERENCE_PROFILE_DIRECTORY=>json!({"destination":destination,"source":marker,"type":"bind","options":["bind","rprivate","noatime"]}),
            REVIEW_RUN_DIRECTORY=>json!({"destination":destination,"source":"tmpfs","type":"tmpfs","options":REVIEW_TMPFS.split(',').collect::<Vec<_>>()}),
            "/sbin/tini"|"/etc/resolv.conf"|"/etc/hosts"|"/etc/hostname"=>json!({"destination":destination,"source":marker}),
            _=>json!({"destination":destination,"source":"static"}),
        });
        let template = json!({
            "process":{"args":args,"env":plan.expected_environment(),"cwd":"/","user":{"uid":0,"gid":0,"additionalGids":[0]},
                "noNewPrivileges":true,"capabilities":{},"rlimits":[{"type":"RLIMIT_CORE","hard":0,"soft":0},{"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}]},
            "root":{"readonly":true},
            "linux":{"cgroupsPath":marker,"seccomp":seccomp,
                "namespaces":(["mount","pid","network","ipc","uts","cgroup"].map(|kind|json!({"type":kind}))),
                "maskedPaths":crate::containerd_runtime_device_mounts::MASKED_PATHS,
                "readonlyPaths":crate::containerd_runtime_device_mounts::READONLY_PATHS,
                "resources":{"memory":{"limit":limits.memory_bytes,"swap":limits.memory_bytes},"cpu":{"quota":limits.cpu_quota_micros,"period":limits.cpu_period_micros},"pids":{"limit":limits.pids_limit}}},
            "mounts":mounts,
            "hooks":{"createRuntime":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}],
                "poststop":[{"path":"/usr/bin/nsenter","args":marker,"env":marker}]},
            "annotations":{"nerdctl/host-config":marker,"nerdctl/mounts.0":marker,"nerdctl/mounts.1":marker,
                "nerdctl/mounts.2":marker,"nerdctl/mounts.3":marker,"nerdctl/mounts.4":marker,
                "nerdctl/name":marker,"nerdctl/namespace":marker,"nerdctl/state-dir":marker}
        });
        let id = NativeContainerId::from_cidfile_bytes(&[b'a'; 64]).unwrap();
        let render = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            PinnedReviewOciTemplate::parse(&bytes, Sha3_256::digest(&bytes).into(), &image)
                .unwrap()
                .render(&runtime, &plan, &id, 1000, "192.0.2.1".parse().unwrap())
        };
        assert!(render(&template).is_ok());
        let codex = NativeReviewRecipe::from_binding(
            NativeReadRole::CodexPlan,
            &runtime,
            intent,
            Uuid::from_u128(5),
            img.clone(),
            endpoints.clone(),
            Path::new("/private/state"),
            &[
                Path::new("/private/source"),
                Path::new("/private/workspace"),
            ],
            limits,
        )
        .unwrap();
        assert_ne!(
            plan.fingerprint(&runtime).unwrap(),
            codex.fingerprint(&runtime).unwrap()
        );
        assert_eq!(
            codex.expected_process_args()[3],
            "native-tool-free-codex-plan-channel"
        );
        assert_eq!(codex.expected_environment()[1], "HOSTNAME=mipsorcu-plan");
        let review_bytes = serde_json::to_vec(&template).unwrap();
        let review_template = PinnedReviewOciTemplate::parse(
            &review_bytes,
            Sha3_256::digest(&review_bytes).into(),
            &image,
        )
        .unwrap();
        assert!(
            review_template
                .render(&runtime, &codex, &id, 1000, "192.0.2.1".parse().unwrap())
                .is_err()
        );
        // Synthetic independent role fixture, not an observed OCI oracle.
        let mut plan_template = template.clone();
        plan_template["process"]["args"][3] = json!("native-tool-free-codex-plan-channel");
        plan_template["process"]["env"][1] = json!("HOSTNAME=mipsorcu-plan");
        plan_template["mounts"][8]["destination"] =
            json!(crate::codex_adapter::CODEX_RUN_DIRECTORY);
        let plan_bytes = serde_json::to_vec(&plan_template).unwrap();
        let pinned_plan = PinnedReviewOciTemplate::parse_plan(
            &plan_bytes,
            Sha3_256::digest(&plan_bytes).into(),
            &image,
        )
        .unwrap();
        assert!(
            pinned_plan
                .render(&runtime, &codex, &id, 1000, "192.0.2.1".parse().unwrap())
                .is_ok()
        );
        assert!(
            pinned_plan
                .render(&runtime, &plan, &id, 1000, "192.0.2.1".parse().unwrap())
                .is_err()
        );
        let inference = NativeReviewRecipe::from_binding(
            NativeReadRole::CodexPatchInference,
            &runtime,
            intent,
            Uuid::from_u128(5),
            img,
            endpoints,
            Path::new("/private/state"),
            &[
                Path::new("/private/source"),
                Path::new("/private/workspace"),
            ],
            limits,
        )
        .unwrap();
        let mut inference_template = plan_template.clone();
        inference_template["process"]["args"][3] =
            json!("native-tool-free-codex-inference-channel");
        inference_template["process"]["env"][1] = json!("HOSTNAME=mipsorcu-patch-inference");
        let render_inference = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            PinnedReviewOciTemplate::parse_patch_inference(
                &bytes,
                Sha3_256::digest(&bytes).into(),
                &image,
            )
            .unwrap()
            .render(
                &runtime,
                &inference,
                &id,
                1000,
                "192.0.2.1".parse().unwrap(),
            )
        };
        assert!(render_inference(&inference_template).is_ok());
        let mut reordered_inference = inference_template.clone();
        reordered_inference["mounts"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(render_inference(&reordered_inference).is_err());
        let wrong_typed = PinnedReviewOciTemplate::parse_plan(
            &review_bytes,
            Sha3_256::digest(&review_bytes).into(),
            &image,
        )
        .unwrap();
        assert!(
            wrong_typed
                .render(&runtime, &codex, &id, 1000, "192.0.2.1".parse().unwrap())
                .is_err()
        );
        for (pointer, value) in [
            ("/process/args/4", json!("unapproved session")),
            ("/process/env/0", json!("UNAUTHORIZED=1")),
            ("/mounts/11/options", json!(["bind", "rw", "rprivate"])),
            ("/mounts/12/destination", json!("/source")),
            ("/mounts/10/options", json!(["bind", "ro", "rprivate"])),
            (
                "/mounts/8/options",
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
        let mut changed = template.clone();
        changed["annotations"]["nerdctl/mounts.5"] = json!("unknown");
        assert!(render(&changed).is_err());
    }

    #[test]
    fn native_review_recipe_fixed_guest_separate_mounts_no_candidate() {
        let (runtime, intent, img, endpoints, limits) = fixture();
        let build = |endpoint| {
            NativeReviewRecipe::from_binding(
                NativeReadRole::ClaudeReview,
                &runtime,
                intent,
                Uuid::from_u128(5),
                img.clone(),
                endpoint,
                Path::new("/private/state"),
                &[
                    Path::new("/private/source"),
                    Path::new("/private/workspace"),
                ],
                limits,
            )
        };
        let plan = build(endpoints.clone()).unwrap();
        let args = plan.create_args(&runtime).unwrap();
        for flag in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--user=0:0",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges=true",
        ] {
            assert!(args.iter().any(|v| v == flag));
        }
        let mounts = args
            .windows(2)
            .filter(|pair| pair[0] == "--mount")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(mounts.len(), 4);
        assert!(
            mounts
                .iter()
                .all(|v| !v.contains("/source") && !v.contains("/workspace"))
        );
        assert_eq!(
            mounts.iter().filter(|v| v.contains(",readonly,")).count(),
            3
        );
        assert!(
            mounts[1].contains(INFERENCE_PROFILE_DIRECTORY) && !mounts[1].contains(",readonly,")
        );
        assert!(
            mounts[2].contains(WORKER_GATEWAY_SOCKET) && mounts[3].contains(WORKER_CHANNEL_SOCKET)
        );
        assert_eq!(
            plan.expected_process_args(),
            [
                "/sbin/tini",
                "--",
                WORKER_BINARY,
                WORKER_MODE,
                &Uuid::from_u128(5).to_string()
            ]
        );
        let mut different = endpoints.clone();
        different.gateway_digest = [5; 32];
        assert_ne!(
            plan.fingerprint(&runtime).unwrap(),
            build(different).unwrap().fingerprint(&runtime).unwrap()
        );
        let mut bad = endpoints.clone();
        bad.profile = "/private/source".into();
        assert!(build(bad).is_err());
        let mut bad = endpoints.clone();
        bad.channel_parent = bad.gateway_parent.clone();
        bad.channel = bad
            .channel_parent
            .join(format!("worker-{}.sock", intent.operation_id));
        assert!(build(bad).is_err());
        let mut bad = endpoints;
        bad.gateway = bad.gateway_parent.join("egress-other.sock");
        assert!(build(bad).is_err());
    }
}
