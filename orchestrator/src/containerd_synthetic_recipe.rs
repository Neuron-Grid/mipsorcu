//! Non-executing command plan for the first explicitly authorized synthetic
//! containerd qualification. No repository, model, credentials, host socket,
//! or arbitrary payload is mounted. Runtime execution must separately verify
//! the image, init binary, gate file, complete OCI recipe, durable intent,
//! namespace, cgroup and process-stop evidence.

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use crate::{
    containerd_cli::NerdctlReadRecipe,
    containerd_preflight::{ContainerdScope, is_digest_image},
    docker_preflight::docker_intent_labels,
    supervisor_lock::SupervisorIntent,
};

// Qualification uses only these reviewed public Debian trixie-slim direct
// platform manifests. An arbitrary immutable digest is not an approved
// synthetic image (it could contain arbitrary executable bytes).
pub(crate) const SYNTHETIC_IMAGE_ARM64: &str = "docker.io/library/debian@sha256:ce37a7687975666b0c8a9df65d81d466f03c8bc7296f4e1d36ecc5e4a592e0e7";
pub(crate) const SYNTHETIC_IMAGE_AMD64: &str = "docker.io/library/debian@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea";

const GUEST_GATE: &str = "/run/mipsorcu/start-gate";
const SYNTHETIC_COMMAND: &str = r#"attempt=0
while [ ! -s /run/mipsorcu/start-gate ]; do
    [ "$attempt" -lt 1200 ] || exit 124
    attempt=$((attempt + 1))
    sleep 0.1
done
printf '%s\n' mipsorcu-containerd-synthetic-ok"#;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticRecipeError {
    InvalidImage,
    InvalidIntent,
    InvalidPath,
    InvalidArchitecture,
}

/// Fixed synthetic operation; the host gate/cid paths are generated from the
/// immutable intent in the separate private recipe directory. This type
/// cannot start either a synthetic or a real container.
pub struct NativeSyntheticRecipe {
    intent: SupervisorIntent,
    scope: ContainerdScope,
    image: String,
    init_binary: PathBuf,
    gate: PathBuf,
    cidfile: PathBuf,
    architecture: &'static str,
}

impl NativeSyntheticRecipe {
    pub fn new(
        runtime: &NerdctlReadRecipe,
        intent: SupervisorIntent,
        image: &str,
        init_binary: PathBuf,
        architecture: &str,
    ) -> Result<Self, SyntheticRecipeError> {
        docker_intent_labels(&intent).map_err(|_| SyntheticRecipeError::InvalidIntent)?;
        if !is_digest_image(image) || image.starts_with('-') {
            return Err(SyntheticRecipeError::InvalidImage);
        }
        let (architecture, approved_image) = match architecture {
            "x86_64" => ("linux/amd64", SYNTHETIC_IMAGE_AMD64),
            "aarch64" => ("linux/arm64", SYNTHETIC_IMAGE_ARM64),
            _ => return Err(SyntheticRecipeError::InvalidArchitecture),
        };
        if image != approved_image {
            return Err(SyntheticRecipeError::InvalidImage);
        }
        let gate = runtime
            .directory()
            .join(format!("gate-{}", intent.operation_id));
        let cidfile = runtime
            .directory()
            .join(format!("cid-{}", intent.operation_id));
        if !mount_safe_path(&gate)
            || !mount_safe_path(&cidfile)
            || !mount_safe_path(&init_binary)
            || init_binary.file_name().and_then(|name| name.to_str()) != Some("tini")
        {
            return Err(SyntheticRecipeError::InvalidPath);
        }
        Ok(Self {
            intent,
            scope: runtime.scope().clone(),
            image: image.to_owned(),
            init_binary,
            gate,
            cidfile,
            architecture,
        })
    }

    pub(crate) fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub(crate) fn image(&self) -> &str {
        &self.image
    }
    pub(crate) fn architecture(&self) -> &str {
        self.architecture.strip_prefix("linux/").unwrap_or("")
    }
    pub(crate) fn init_binary(&self) -> &Path {
        &self.init_binary
    }

    /// Fixed synthetic process policy for the qualified Debian image.
    /// Explicit numerical user:group yields only a duplicate primary GID
    /// in the installed nerdctl/containerd versions. No arbitrary groups,
    /// command, environment, or resource overrides are accepted.
    pub(crate) fn isolation_policy(&self) -> crate::containerd_preflight::NativeOciIsolationPolicy {
        crate::containerd_preflight::NativeOciIsolationPolicy {
            args: ["/sbin/tini", "--", "/bin/sh", "-ec", SYNTHETIC_COMMAND]
                .map(str::to_owned)
                .to_vec(),
            env: [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOSTNAME=mipsorcu-synthetic",
            ]
            .map(str::to_owned)
            .to_vec(),
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: 134217728,
            cpu_quota_micros: 50000,
            cpu_period_micros: 100000,
            pids_limit: 32,
        }
    }

    pub(crate) fn name(&self) -> String {
        format!(
            "mipsorcu-{}-{}",
            self.intent.operation_id, self.intent.attempt
        )
    }
    pub fn gate(&self) -> &Path {
        &self.gate
    }
    pub fn cidfile(&self) -> &Path {
        &self.cidfile
    }

    /// Bind exact generated arguments and allow-listed environment.
    pub(crate) fn fingerprint(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<[u8; 32], SyntheticRecipeError> {
        use sha3::{Digest, Sha3_256};
        use std::os::unix::ffi::OsStrExt;
        let args = self.create_args(runtime)?;
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:containerd-synthetic-recipe:v1:");
        for arg in args {
            let bytes = arg.as_os_str().as_bytes();
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        for (key, value) in runtime.environment() {
            for part in [key, value] {
                let bytes = part.as_os_str().as_bytes();
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            }
        }
        Ok(hash.finalize().into())
    }

    /// Render create only. The caller must establish every execution gate
    /// before invoking this plan; no image pull is allowed.
    pub fn create_args(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<OsString>, SyntheticRecipeError> {
        if &self.scope != runtime.scope()
            || self.gate.parent() != Some(runtime.directory())
            || self.cidfile.parent() != Some(runtime.directory())
        {
            return Err(SyntheticRecipeError::InvalidPath);
        }
        let gate = self
            .gate
            .to_str()
            .ok_or(SyntheticRecipeError::InvalidPath)?;
        let mut args = runtime.common_args();
        args.extend(
            [
                "create",
                "--pull=never",
                "--network=none",
                "--read-only=true",
                "--privileged=false",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges=true",
                "--ipc=private",
                "--cgroupns=private",
                "--user=0:0",
                "--hostname=mipsorcu-synthetic",
                "--workdir=/",
                "--restart=no",
                "--no-healthcheck",
                "--log-driver=none",
                "--init=true",
                "--memory=134217728",
                "--memory-swap=134217728",
                "--cpu-period=100000",
                "--cpu-quota=50000",
                "--pids-limit=32",
                "--entrypoint=/bin/sh",
            ]
            .map(OsString::from),
        );
        args.extend([
            "--init-binary".into(),
            self.init_binary.as_os_str().to_owned(),
        ]);
        args.extend(["--platform".into(), self.architecture.into()]);
        args.extend([
            "--name".into(),
            format!(
                "mipsorcu-{}-{}",
                self.intent.operation_id, self.intent.attempt
            )
            .into(),
        ]);
        args.extend(["--cidfile".into(), self.cidfile.as_os_str().to_owned()]);
        args.extend([
            "--mount".into(),
            // The deployed nerdctl 2.3.5 only supports bind-nonrecursive.
            // Newer releases keep this alias; verify the stored OCI mount.
            format!("type=bind,source={gate},target={GUEST_GATE},readonly,bind-propagation=rprivate,bind-nonrecursive=true").into(),
        ]);
        let labels =
            docker_intent_labels(&self.intent).map_err(|_| SyntheticRecipeError::InvalidIntent)?;
        for (key, value) in labels {
            args.extend(["--label".into(), format!("{key}={value}").into()]);
        }
        // End options before the pinned image and use only a fixed guest
        // script. No generated shell command or repository is accepted.
        args.extend([
            "--".into(),
            self.image.clone().into(),
            "-ec".into(),
            SYNTHETIC_COMMAND.into(),
        ]);
        Ok(args)
    }
}

/// Separate fixed channel qualification plan; not accepted by the plain
/// synthetic create/start path. No arbitrary worker or model command.
pub struct NativeSyntheticChannelPlan {
    base: NativeSyntheticRecipe,
    fixture_binary: PathBuf,
    fixture_sha3: [u8; 32],
    socket: PathBuf,
}

pub(crate) const CHANNEL_FIXTURE_DEST: &str = "/run/mipsorcu/channel-fixture";
pub(crate) const CHANNEL_SOCKET_DEST: &str = "/run/mipsorcu/worker-channel.sock";
pub(crate) const CHANNEL_FIXTURE_ENV: &str = "MIPSORCU_NATIVE_CHANNEL_FIXTURE=fixed-synthetic-v1";
pub(crate) const CHANNEL_FIXED_INPUT: &[u8] = b"mipsorcu-native-channel-v1\0\n";
pub(crate) const CHANNEL_FIXED_STDERR: &[u8] = b"mipsorcu-channel-stderr-v1";
pub(crate) const CHANNEL_FIXTURE_TEST: &str =
    "containerd_channel_guest_fixture::native_worker_channel_guest_fixed_frame";

impl NativeSyntheticChannelPlan {
    /// This constructs a pure plan, not a launch authorization. Live socket
    /// and executable identities, operator approval, full independent OCI
    /// comparison, and the native task lifecycle must be checked separately.
    pub fn new(
        base: NativeSyntheticRecipe,
        fixture_binary: PathBuf,
        fixture_sha3: [u8; 32],
        socket: PathBuf,
    ) -> Result<Self, SyntheticRecipeError> {
        if !mount_safe_path(&fixture_binary)
            || !mount_safe_path(&socket)
            || fixture_binary.file_name().and_then(|name| name.to_str()) != Some("test-elf")
            || socket.file_name().and_then(|name| name.to_str())
                != Some(format!("worker-{}.sock", base.intent.operation_id).as_str())
            || socket == fixture_binary
            || ![base.gate(), base.cidfile(), base.init_binary()]
                .iter()
                .all(|path| *path != fixture_binary.as_path() && *path != socket.as_path())
            || fixture_sha3 == [0; 32]
        {
            return Err(SyntheticRecipeError::InvalidPath);
        }
        Ok(Self {
            base,
            fixture_binary,
            fixture_sha3,
            socket,
        })
    }

    pub(crate) fn base(&self) -> &NativeSyntheticRecipe {
        &self.base
    }

    pub fn fixture_sha3(&self) -> &[u8; 32] {
        &self.fixture_sha3
    }

    pub(crate) fn added_mounts(&self) -> [(&Path, &'static str); 2] {
        [
            (&self.socket, CHANNEL_SOCKET_DEST),
            (&self.fixture_binary, CHANNEL_FIXTURE_DEST),
        ]
    }

    /// Exact delta against the already-qualified noninteractive recipe.
    /// The executable and two file paths must be independent operator pins;
    /// no model, arbitrary argument, credentials, network or extra image.
    pub fn create_args(
        &self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<OsString>, SyntheticRecipeError> {
        let mut args = self.base.create_args(runtime)?;
        let Some(entry) = args.iter().position(|arg| arg == "--entrypoint=/bin/sh") else {
            return Err(SyntheticRecipeError::InvalidPath);
        };
        args[entry] = format!("--entrypoint={CHANNEL_FIXTURE_DEST}").into();
        let Some(end) = args.iter().position(|arg| arg == "--") else {
            return Err(SyntheticRecipeError::InvalidPath);
        };
        if args.len() != end + 4
            || args[end + 1] != self.base.image.as_str()
            || args[end + 2] != "-ec"
            || args[end + 3] != SYNTHETIC_COMMAND
        {
            return Err(SyntheticRecipeError::InvalidPath);
        }
        args.truncate(end);
        for (host_path, dest) in self.added_mounts() {
            let host = host_path
                .to_str()
                .ok_or(SyntheticRecipeError::InvalidPath)?;
            args.extend([
                "--mount".into(),
                format!("type=bind,source={host},target={dest},readonly,bind-propagation=rprivate,bind-nonrecursive=true").into(),
            ]);
        }
        args.push(format!("--env={CHANNEL_FIXTURE_ENV}").into());
        args.extend([
            "--".into(),
            self.base.image.clone().into(),
            "--exact".into(),
            CHANNEL_FIXTURE_TEST.into(),
            "--ignored".into(),
            "--nocapture".into(),
            "--test-threads=1".into(),
        ]);
        Ok(args)
    }

    /// Domain-separated fingerprint including executable and actual socket
    /// identity. The lifecycle must independently validate those pins before
    /// create and again before start; a digest is not authorization.
    pub fn fingerprint(
        &self,
        runtime: &NerdctlReadRecipe,
        socket_identity: [u8; 32],
    ) -> Result<[u8; 32], SyntheticRecipeError> {
        use sha3::{Digest, Sha3_256};
        use std::os::unix::ffi::OsStrExt;
        if socket_identity == [0; 32] {
            return Err(SyntheticRecipeError::InvalidPath);
        }
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:containerd-channel-fixture:v1:");
        hash.update(self.base.fingerprint(runtime)?);
        hash.update(self.fixture_sha3);
        hash.update(socket_identity);
        for arg in self.create_args(runtime)? {
            let bytes = arg.as_os_str().as_bytes();
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        Ok(hash.finalize().into())
    }

    /// Exact nerdctl 2.3.5 indexed mount annotations for cleanup validation.
    /// No observed metadata is accepted as the expected value.
    pub(crate) fn mount_annotations(&self) -> Result<[String; 3], SyntheticRecipeError> {
        let mut annotations = Vec::new();
        for (path, destination) in
            std::iter::once((self.base.gate(), GUEST_GATE)).chain(self.added_mounts())
        {
            let source =
                serde_json::to_string(path.to_str().ok_or(SyntheticRecipeError::InvalidPath)?)
                    .map_err(|_| SyntheticRecipeError::InvalidPath)?;
            let dest = serde_json::to_string(destination)
                .map_err(|_| SyntheticRecipeError::InvalidPath)?;
            annotations.push(format!(
                r#"{{"Type":"bind","Source":{source},"Destination":{dest},"Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}}"#
            ));
        }
        annotations
            .try_into()
            .map_err(|_| SyntheticRecipeError::InvalidPath)
    }

    pub fn isolation_policy(&self) -> crate::containerd_preflight::NativeOciIsolationPolicy {
        let mut policy = self.base.isolation_policy();
        policy.args = [
            "/sbin/tini",
            "--",
            CHANNEL_FIXTURE_DEST,
            "--exact",
            CHANNEL_FIXTURE_TEST,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(str::to_owned)
        .to_vec();
        // nerdctl appends HOSTNAME after caller-supplied env and WithEnv
        // preserves the image's initial PATH; fixed explicit fixture marker.
        policy.env.insert(1, CHANNEL_FIXTURE_ENV.to_owned());
        policy
    }
}

fn mount_safe_path(path: &Path) -> bool {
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
    use crate::containerd_preflight::{ContainerdDaemonIdentity, ContainerdScope};
    use uuid::Uuid;

    fn runtime() -> NerdctlReadRecipe {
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
        NerdctlReadRecipe::new(
            "/usr/bin/nerdctl".into(),
            "/home/test/private-work".into(),
            1000,
            scope,
        )
        .unwrap()
    }

    fn intent() -> SupervisorIntent {
        SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        }
    }

    #[test]
    fn synthetic_create_has_no_real_code_or_credential_mounts_and_no_pull() {
        let rt = runtime();
        let image = SYNTHETIC_IMAGE_ARM64.to_owned();
        let recipe =
            NativeSyntheticRecipe::new(&rt, intent(), &image, "/usr/bin/tini".into(), "aarch64")
                .unwrap();
        let args = recipe.create_args(&rt).unwrap();
        for required in [
            "--pull=never",
            "--network=none",
            "--read-only=true",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges=true",
            "--pids-limit=32",
            "linux/arm64",
        ] {
            assert!(args.contains(&OsString::from(required)));
        }
        assert_eq!(args.iter().filter(|arg| *arg == "--mount").count(), 1);
        assert!(
            args.iter()
                .any(|arg| arg.to_string_lossy().contains("bind-nonrecursive=true"))
        );
        assert!(
            args.ends_with(&["--", image.as_str(), "-ec", SYNTHETIC_COMMAND].map(OsString::from))
        );
    }

    #[test]
    fn synthetic_channel_plan_only_adds_two_readonly_mounts_and_exact_fixture() {
        let rt = runtime();
        let intent = intent();
        let base = NativeSyntheticRecipe::new(
            &rt,
            intent,
            SYNTHETIC_IMAGE_ARM64,
            "/usr/bin/tini".into(),
            "aarch64",
        )
        .unwrap();
        let socket = format!("/home/test/private/worker-{}.sock", intent.operation_id);
        let plan = NativeSyntheticChannelPlan::new(
            base,
            "/home/test/private/test-elf".into(),
            [4; 32],
            socket.into(),
        )
        .unwrap();
        let args = plan.create_args(&rt).unwrap();
        assert_eq!(args.iter().filter(|arg| *arg == "--mount").count(), 3);
        assert!(args.contains(&OsString::from("--network=none")));
        assert!(args.contains(&OsString::from("--pull=never")));
        assert!(args.contains(&OsString::from("--cap-drop=ALL")));
        assert!(args.contains(&OsString::from(
            "--entrypoint=/run/mipsorcu/channel-fixture"
        )));
        assert!(
            args.ends_with(
                &[
                    "--",
                    SYNTHETIC_IMAGE_ARM64,
                    "--exact",
                    CHANNEL_FIXTURE_TEST,
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1"
                ]
                .map(OsString::from)
            )
        );
        let policy = plan.isolation_policy();
        assert_eq!(policy.env[1], CHANNEL_FIXTURE_ENV);
        assert_eq!(policy.args[2], CHANNEL_FIXTURE_DEST);
        assert_eq!(plan.fixture_sha3(), &[4; 32]);
        assert!(plan.fingerprint(&rt, [0; 32]).is_err());
        assert_ne!(
            plan.fingerprint(&rt, [1; 32]).unwrap(),
            plan.fingerprint(&rt, [2; 32]).unwrap()
        );
        let annotations = plan.mount_annotations().unwrap();
        assert!(annotations[1].contains(CHANNEL_SOCKET_DEST));
        assert!(annotations[2].contains(CHANNEL_FIXTURE_DEST));
    }

    #[test]
    fn mutable_tags_and_unsafe_path_syntax_are_rejected() {
        let rt = runtime();
        let image = SYNTHETIC_IMAGE_AMD64.to_owned();
        assert!(
            NativeSyntheticRecipe::new(
                &rt,
                intent(),
                "worker:latest",
                "/usr/bin/tini".into(),
                "x86_64"
            )
            .is_err()
        );
        assert!(
            NativeSyntheticRecipe::new(
                &rt,
                intent(),
                &format!("example.invalid/worker@sha256:{}", "a".repeat(64)),
                "/usr/bin/tini".into(),
                "x86_64",
            )
            .is_err()
        );
        assert!(
            NativeSyntheticRecipe::new(
                &rt,
                intent(),
                SYNTHETIC_IMAGE_ARM64,
                "/usr/bin/tini".into(),
                "x86_64"
            )
            .is_err()
        );
        assert!(
            NativeSyntheticRecipe::new(
                &rt,
                intent(),
                &image,
                "/usr/bin/tini,readonly".into(),
                "x86_64"
            )
            .is_err()
        );
        assert!(
            NativeSyntheticRecipe::new(&rt, intent(), &image, "/usr/bin/tini".into(), "unknown")
                .is_err()
        );
    }
}
