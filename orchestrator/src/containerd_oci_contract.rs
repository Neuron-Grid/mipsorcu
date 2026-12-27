//! Full native OCI spec comparison against independently pinned expected
//! configuration. An untrusted candidate or observed create response must
//! never establish its own expected spec. Equality is a configuration check,
//! not actual kernel isolation, runtime integrity or stop authorization.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha3::{Digest, Sha3_256};

const MAX_SPEC_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OciContractError {
    InvalidExpectedSpec,
    InvalidObservation,
    Mismatch,
    OutputLimit,
}

pub struct PinnedNativeOciSpec {
    expected: Value,
    digest: [u8; 32],
}

impl PinnedNativeOciSpec {
    /// Bind exact trusted expected-spec bytes. The supplied digest and bytes
    /// must come from the independently controlled worker recipe/qualification,
    /// not from the candidate or the create output.
    pub fn parse(bytes: &[u8], expected_digest: [u8; 32]) -> Result<Self, OciContractError> {
        if bytes.len() > MAX_SPEC_BYTES {
            return Err(OciContractError::OutputLimit);
        }
        if <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_digest {
            return Err(OciContractError::InvalidExpectedSpec);
        }
        let expected =
            parse_strict_json(bytes).map_err(|_| OciContractError::InvalidExpectedSpec)?;
        if !expected.as_object().is_some_and(|spec| {
            ["process", "root", "linux", "mounts", "hooks"]
                .iter()
                .all(|key| spec.contains_key(*key))
        }) {
            return Err(OciContractError::InvalidExpectedSpec);
        }
        Ok(Self {
            expected,
            digest: expected_digest,
        })
    }

    pub fn expected_digest(&self) -> &[u8; 32] {
        &self.digest
    }
    #[cfg(test)]
    pub(crate) fn qualification_evidence_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&self.expected).expect("pinned OCI JSON")
    }

    /// Compare the entire Spec including mounts, hook args/env, annotations
    /// and other fields, without deleting unknown keys or rewriting paths.
    /// The actual container/intent/image must be checked separately.
    pub(crate) fn check_native_inspect(&self, native_json: &[u8]) -> Result<(), OciContractError> {
        if native_json.len() > MAX_SPEC_BYTES {
            return Err(OciContractError::OutputLimit);
        }
        let value =
            parse_strict_json(native_json).map_err(|_| OciContractError::InvalidObservation)?;
        let [record] = value
            .as_array()
            .ok_or(OciContractError::InvalidObservation)?
            .as_slice()
        else {
            return Err(OciContractError::InvalidObservation);
        };
        let actual = record
            .get("Spec")
            .ok_or(OciContractError::InvalidObservation)?;
        if actual != &self.expected {
            return Err(OciContractError::Mismatch);
        }
        Ok(())
    }
}

/// Operator-pinned synthetic template with explicit placeholders. Its
/// static fields must have been independently reviewed for the exact
/// runtime versions *before* the candidate container is created. The only
/// post-create input is the already reconciled full native ID; no observed
/// Spec or labels are accepted as an expected value.
pub struct PinnedSyntheticOciTemplate {
    template: Value,
    digest: [u8; 32],
}

const PLACEHOLDER: &str = "@MIPSORCU_QUALIFIED_DYNAMIC@";

impl PinnedSyntheticOciTemplate {
    pub fn parse(bytes: &[u8], digest: [u8; 32]) -> Result<Self, OciContractError> {
        let pinned = PinnedNativeOciSpec::parse(bytes, digest)?;
        Ok(Self {
            template: pinned.expected,
            digest,
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Only the qualified detached-netns rootless v2.3.5 synthetic recipe.
    /// The gateway and host group must be separately obtained from the
    /// host at qualification time, not extracted from inspected OCI data.
    pub fn render(
        &self,
        runtime: &crate::containerd_cli::NerdctlReadRecipe,
        synthetic: &crate::containerd_synthetic_recipe::NativeSyntheticRecipe,
        id: &crate::containerd_reconcile::NativeContainerId,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<PinnedNativeOciSpec, OciContractError> {
        use serde_json::json;
        let invalid = OciContractError::InvalidExpectedSpec;
        let uid = runtime.host_uid();
        if host_gid != uid
            || host_gateway.is_unspecified()
            || host_gateway.is_loopback()
            || host_gateway.is_multicast()
            || runtime.scope().snapshotter() != "overlayfs"
            || synthetic.gate().parent() != Some(runtime.directory())
            || synthetic.cidfile().parent() != Some(runtime.directory())
        {
            return Err(invalid);
        }
        // The recipe independently rejects unsafe paths and option syntax.
        synthetic.create_args(runtime).map_err(|_| invalid)?;
        let text = |p: &std::path::Path| p.to_str().map(str::to_owned).ok_or(invalid);
        let work = text(runtime.directory())?;
        let gate = text(synthetic.gate())?;
        let cidfile = text(synthetic.cidfile())?;
        let init = text(synthetic.init_binary())?;
        let nerdctl = text(runtime.executable())?;
        let ns = runtime.scope().namespace();
        let data = format!("{work}/nerdctl-data");
        let state = format!("{data}/1935db59/containers/{ns}/{}", id.as_str());
        let hosts = format!("{data}/1935db59/etchosts/{ns}/{}/hosts", id.as_str());
        let runtime_dir = format!("/run/user/{uid}");
        let rootless_state = format!("{runtime_dir}/containerd-rootless");
        let systemd_scope = format!("user.slice:nerdctl:{}", id.as_str());
        let name = synthetic.name();

        // Go struct field order in v2.3.5 is part of these JSON string
        // annotations (not structural JSON inside the enclosing spec).
        // serde escapes the path; no interpolated untrusted shell code.
        let gate_json = serde_json::to_string(&gate).map_err(|_| invalid)?;
        let cid_json = serde_json::to_string(&cidfile).map_err(|_| invalid)?;
        let mount_annotation = format!(
            r#"{{"Type":"bind","Source":{gate_json},"Destination":"/run/mipsorcu/start-gate","Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}}"#
        );
        let host_annotation = format!(r#"{{"BlkioWeight":0,"CidFile":{cid_json},"Devices":null}}"#);

        let mut hook_args = vec![
            "/usr/bin/nsenter".to_owned(),
            format!("-n{rootless_state}/netns"),
            "-F".into(),
            "--".into(),
            nerdctl,
            "--address=/run/containerd/containerd.sock".into(),
            "--cgroup-manager=systemd".into(),
            format!("--data-root={data}"),
            format!("--n={ns}"),
            format!("--namespace={ns}"),
            "--snapshotter=overlayfs".into(),
            "internal".into(),
            "oci-hook".into(),
        ];
        let mut poststop_args = hook_args.clone();
        hook_args.push("createRuntime".into());
        poststop_args.push("postStop".into());
        // Exact os.Environ from fixed rootless CLI recipe, the variables
        // appended by ParentMain and the second PATH appended by
        // withNerdctlOCIHook (nerdctl v2.3.5 source).
        let hook_env = vec![
            format!("HOME={work}/home"),
            format!("NERDCTL_TOML={work}/nerdctl.toml"),
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
            format!("ROOTLESSKIT_STATE_DIR={rootless_state}"),
            format!("XDG_CONFIG_HOME={work}/config"),
            format!("XDG_DATA_HOME={work}/data"),
            format!("XDG_RUNTIME_DIR={runtime_dir}"),
            format!("PWD={work}"),
            format!("ROOTLESSKIT_PARENT_EUID={uid}"),
            format!("ROOTLESSKIT_PARENT_EGID={host_gid}"),
            format!("NERDCTL_HOST_GATEWAY_IP={host_gateway}"),
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/sbin:/sbin".into(),
        ];

        let mut expected = self.template.clone();
        // Verify the static hook surface before rendering. Further static
        // seccomp/mount flags etc. are held by the operator-pinned digest.
        if expected
            .get("hooks")
            .and_then(Value::as_object)
            .map(|o| o.len())
            != Some(2)
            || expected
                .pointer("/hooks/createRuntime")
                .and_then(Value::as_array)
                .map(Vec::len)
                != Some(1)
            || expected
                .pointer("/hooks/poststop")
                .and_then(Value::as_array)
                .map(Vec::len)
                != Some(1)
            || expected
                .pointer("/hooks/createRuntime/0/path")
                .and_then(Value::as_str)
                != Some("/usr/bin/nsenter")
            || expected
                .pointer("/hooks/poststop/0/path")
                .and_then(Value::as_str)
                != Some("/usr/bin/nsenter")
        {
            return Err(invalid);
        }
        let destinations = [
            "/proc",
            "/dev",
            "/sys",
            "/sbin/tini",
            "/dev/pts",
            "/dev/shm",
            "/dev/mqueue",
            "/sys/fs/cgroup",
            "/run/mipsorcu/start-gate",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/hostname",
        ];
        let mounts = expected
            .get("mounts")
            .and_then(Value::as_array)
            .ok_or(invalid)?;
        if mounts.len() != destinations.len()
            || !mounts
                .iter()
                .zip(destinations)
                .all(|(m, d)| m.get("destination").and_then(Value::as_str) == Some(d))
        {
            return Err(invalid);
        }
        for (pointer, value) in [
            ("/annotations/nerdctl~1host-config", json!(host_annotation)),
            ("/annotations/nerdctl~1mounts.0", json!(mount_annotation)),
            ("/annotations/nerdctl~1name", json!(name)),
            ("/annotations/nerdctl~1namespace", json!(ns)),
            ("/annotations/nerdctl~1state-dir", json!(state)),
            ("/linux/cgroupsPath", json!(systemd_scope)),
            ("/mounts/3/source", json!(init)),
            ("/mounts/8/source", json!(gate)),
            ("/mounts/9/source", json!(format!("{state}/resolv.conf"))),
            ("/mounts/10/source", json!(hosts)),
            ("/mounts/11/source", json!(format!("{state}/hostname"))),
            ("/hooks/createRuntime/0/args", json!(hook_args)),
            ("/hooks/createRuntime/0/env", json!(&hook_env)),
            ("/hooks/poststop/0/args", json!(poststop_args)),
            ("/hooks/poststop/0/env", json!(&hook_env)),
        ] {
            let slot = expected.pointer_mut(pointer).ok_or(invalid)?;
            if slot.as_str() != Some(PLACEHOLDER) {
                return Err(invalid);
            }
            *slot = value;
        }
        let bytes = serde_json::to_vec(&expected).map_err(|_| invalid)?;
        // No arbitrary string search/replacement, unknown placeholders or
        // observed values ever participate in the expected spec.
        if bytes
            .windows(PLACEHOLDER.len())
            .any(|w| w == PLACEHOLDER.as_bytes())
        {
            return Err(invalid);
        }
        PinnedNativeOciSpec::parse(&bytes, Sha3_256::digest(&bytes).into())
    }

    /// Offline expected-spec derivation for the separate channel fixture.
    /// Fixed delta from the independently pinned plain template, never from
    /// observed channel inspection. Only two exact read-only mounts, known
    /// annotations and fixed process args/env change. Qualified host mount
    /// flags must independently match the original source filesystem; a
    /// mismatch in actual metadata fails closed, it is not normalized.
    pub fn render_channel_plan(
        &self,
        runtime: &crate::containerd_cli::NerdctlReadRecipe,
        plan: &crate::containerd_synthetic_recipe::NativeSyntheticChannelPlan,
        id: &crate::containerd_reconcile::NativeContainerId,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<PinnedNativeOciSpec, OciContractError> {
        use serde_json::json;
        let invalid = OciContractError::InvalidExpectedSpec;
        plan.create_args(runtime).map_err(|_| invalid)?;
        let mut expected = self
            .render(runtime, plan.base(), id, host_gid, host_gateway)?
            .expected;
        let original = plan.base().isolation_policy();
        if expected.pointer("/process/args") != Some(&json!(original.args))
            || expected.pointer("/process/env") != Some(&json!(original.env))
            || expected.pointer("/mounts/8/options")
                != Some(&json!(["bind", "ro", "rprivate", "noatime"]))
            || expected.pointer("/mounts/8/type").and_then(Value::as_str) != Some("bind")
        {
            return Err(invalid);
        }
        let policy = plan.isolation_policy();
        *expected.pointer_mut("/process/args").ok_or(invalid)? = json!(policy.args);
        *expected.pointer_mut("/process/env").ok_or(invalid)? = json!(policy.env);
        let expected_annotations = plan.mount_annotations().map_err(|_| invalid)?;
        if expected
            .pointer("/annotations/nerdctl~1mounts.0")
            .and_then(Value::as_str)
            != Some(expected_annotations[0].as_str())
        {
            return Err(invalid);
        }
        for (i, (source, destination)) in plan.added_mounts().into_iter().enumerate() {
            let source = source.to_str().ok_or(invalid)?;
            let annotation = &expected_annotations[i + 1];
            let annotations = expected
                .get_mut("annotations")
                .and_then(Value::as_object_mut)
                .ok_or(invalid)?;
            let key = format!("nerdctl/mounts.{}", i + 1);
            if annotations.insert(key, json!(annotation)).is_some() {
                return Err(invalid);
            }
            let mounts = expected
                .get_mut("mounts")
                .and_then(Value::as_array_mut)
                .ok_or(invalid)?;
            mounts.insert(
                9 + i,
                json!({
                    "destination": destination, "source": source, "type": "bind",
                    "options": ["bind", "ro", "rprivate", "noatime"]
                }),
            );
        }
        let bytes = serde_json::to_vec(&expected).map_err(|_| invalid)?;
        PinnedNativeOciSpec::parse(&bytes, Sha3_256::digest(&bytes).into())
    }
}

/// An independently pinned OCI template specific to the exact validation
/// image, architecture, candidate profile and fixed runtime versions.
/// The template is not generated from a native inspect response. Its
/// static order (including tmpfs and mount flags) is preserved unchanged.
pub struct PinnedValidationOciTemplate {
    template: Value,
    digest: [u8; 32],
    image: String,
    profile: crate::supervisor::CandidateCheckProfile,
}

impl PinnedValidationOciTemplate {
    pub fn parse(
        bytes: &[u8],
        digest: [u8; 32],
        image: &str,
        profile: crate::supervisor::CandidateCheckProfile,
    ) -> Result<Self, OciContractError> {
        if !crate::containerd_preflight::is_digest_image(image) || image.starts_with('-') {
            return Err(OciContractError::InvalidExpectedSpec);
        }
        let spec = PinnedNativeOciSpec::parse(bytes, digest)?;
        Ok(Self {
            template: spec.expected,
            digest,
            image: image.into(),
            profile,
        })
    }

    pub(crate) fn matches_profile(
        &self,
        image: &str,
        profile: crate::supervisor::CandidateCheckProfile,
    ) -> bool {
        self.image == image && self.profile == profile
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Canonical profile digest comes only from the reviewed static OCI.
    pub(crate) fn seccomp_digest(&self, architecture: &str) -> Result<[u8; 32], OciContractError> {
        let profile = self
            .template
            .pointer("/linux/seccomp")
            .ok_or(OciContractError::InvalidExpectedSpec)?;
        verify_validation_seccomp(profile, architecture)?;
        Ok(Sha3_256::digest(
            serde_json::to_vec(profile).map_err(|_| OciContractError::InvalidExpectedSpec)?,
        )
        .into())
    }

    /// Return full expected OCI and the corresponding independently checked
    /// policy, both from the operator template and fixed typed recipe.
    /// No observed OCI bytes, arbitrary JSON pointers, model input or
    /// dynamic mount list can define a trusted contract.
    pub fn render(
        &self,
        runtime: &crate::containerd_cli::NerdctlReadRecipe,
        plan: &crate::containerd_validation_recipe::NativeValidationRecipe<'_>,
        id: &crate::containerd_reconcile::NativeContainerId,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<
        (
            PinnedNativeOciSpec,
            crate::containerd_preflight::NativeOciIsolationPolicy,
        ),
        OciContractError,
    > {
        use crate::containerd_preflight::NativeOciIsolationPolicy;
        let invalid = OciContractError::InvalidExpectedSpec;
        let uid = runtime.host_uid();
        if self.image != plan.image()
            || self.profile != plan.profile()
            || uid != host_gid
            || host_gateway.is_unspecified()
            || host_gateway.is_loopback()
            || host_gateway.is_multicast()
            || runtime.scope().snapshotter() != "overlayfs"
        {
            return Err(invalid);
        }
        if self.seccomp_digest(plan.architecture())? != plan.seccomp().digest {
            return Err(invalid);
        }
        plan.create_args(runtime).map_err(|_| invalid)?;
        let expected = self.template.clone();

        // Only the fixed program and fixed environment, including the
        // hostname added by the qualified nerdctl, are acceptable. Exact
        // environment order comes from the *independently pinned template*,
        // not from the candidate or the observed runtime.
        let env = expected
            .pointer("/process/env")
            .and_then(Value::as_array)
            .ok_or(invalid)?
            .iter()
            .map(|value| value.as_str().map(str::to_owned).ok_or(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        let mut required = crate::supervisor::COMPILE_ENV.to_vec();
        required.push("HOSTNAME=mipsorcu-validate");
        if env.len() != required.len()
            || !required
                .iter()
                .all(|entry| env.iter().filter(|v| v.as_str() == *entry).count() == 1)
        {
            return Err(invalid);
        }
        let limits = plan.resource_limits();
        let mut expected_args = vec!["/sbin/tini", "--", "/bin/sh"];
        expected_args.extend(plan.command_argv());
        let policy = NativeOciIsolationPolicy {
            args: expected_args.into_iter().map(str::to_owned).collect(),
            env,
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: limits.memory_bytes,
            cpu_quota_micros: limits.cpu_quota_micros,
            cpu_period_micros: limits.cpu_period_micros,
            pids_limit: limits.pids_limit,
        };

        verify_fixed_native_static(&expected)?;

        // nerdctl v2.3.5 fixed role: default mounts, tini prepend, tmpfs
        // before ordered binds, Go 1.26 sort.Slice by slash depth, then
        // resolver/hosts/hostname. Preserve exact order, not a set.
        let mounts = exact_native_mount_order(&expected, &VALIDATION_MOUNT_ORDER)?;
        for target in ["/source", "/run/mipsorcu/start-gate"] {
            let mount = mounts
                .iter()
                .find(|m| m.get("destination").and_then(Value::as_str) == Some(target))
                .ok_or(invalid)?;
            let opts = mount
                .get("options")
                .and_then(Value::as_array)
                .ok_or(invalid)?;
            if mount.get("type").and_then(Value::as_str) != Some("bind")
                || !["bind", "ro", "rprivate"]
                    .iter()
                    .all(|o| opts.iter().any(|v| v.as_str() == Some(o)))
                || opts.iter().any(|v| {
                    v.as_str().is_none_or(|o| {
                        !matches!(
                            o,
                            "bind"
                                | "ro"
                                | "rprivate"
                                | "nosuid"
                                | "nodev"
                                | "noexec"
                                | "noatime"
                                | "nodiratime"
                                | "relatime"
                                | "strictatime"
                        )
                    })
                })
            {
                return Err(invalid);
            }
        }
        let tmp = mounts
            .iter()
            .find(|m| m.get("destination").and_then(Value::as_str) == Some("/tmp"))
            .ok_or(invalid)?;
        let tmp_opts = tmp
            .get("options")
            .and_then(Value::as_array)
            .ok_or(invalid)?;
        // ProcessFlagTmpfs + MergeTmpfsOptions in the fixed nerdctl
        // dependency preserve the last explicit flag in this exact order.
        let required_options = self.profile.tmpfs().split(',').collect::<Vec<_>>();
        if tmp.get("type").and_then(Value::as_str) != Some("tmpfs")
            || tmp.get("source").and_then(Value::as_str) != Some("tmpfs")
            || tmp_opts.len() != required_options.len()
            || !tmp_opts
                .iter()
                .zip(required_options)
                .all(|(got, expected)| got.as_str() == Some(expected))
        {
            return Err(invalid);
        }
        let mounts = [
            (plan.init_binary(), "/sbin/tini"),
            (plan.source_path(), "/source"),
            (plan.gate(), "/run/mipsorcu/start-gate"),
        ];
        render_fixed_native_dynamic(
            expected,
            runtime,
            id,
            host_gid,
            host_gateway,
            plan.cidfile(),
            &plan.name(),
            &mounts,
            &plan.mount_annotations().map_err(|_| invalid)?,
            &[],
            policy,
        )
    }
}

/// Independently reviewed complete native Claude Review OCI template.
pub struct PinnedReviewOciTemplate {
    role: crate::native_claude_channel_worker::NativeReadRole,
    template: Value,
    digest: [u8; 32],
    image: String,
}
impl PinnedReviewOciTemplate {
    pub fn parse(bytes: &[u8], digest: [u8; 32], image: &str) -> Result<Self, OciContractError> {
        Self::parse_for_role(
            crate::native_claude_channel_worker::NativeReadRole::ClaudeReview,
            bytes,
            digest,
            image,
        )
    }
    pub fn parse_plan(
        bytes: &[u8],
        digest: [u8; 32],
        image: &str,
    ) -> Result<Self, OciContractError> {
        Self::parse_for_role(
            crate::native_claude_channel_worker::NativeReadRole::CodexPlan,
            bytes,
            digest,
            image,
        )
    }
    pub fn parse_patch_inference(
        bytes: &[u8],
        digest: [u8; 32],
        image: &str,
    ) -> Result<Self, OciContractError> {
        Self::parse_for_role(
            crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference,
            bytes,
            digest,
            image,
        )
    }

    fn parse_for_role(
        role: crate::native_claude_channel_worker::NativeReadRole,
        bytes: &[u8],
        digest: [u8; 32],
        image: &str,
    ) -> Result<Self, OciContractError> {
        if !crate::containerd_preflight::is_digest_image(image) || image.starts_with('-') {
            return Err(OciContractError::InvalidExpectedSpec);
        }
        let pinned = PinnedNativeOciSpec::parse(bytes, digest)?;
        Ok(Self {
            role,
            template: pinned.expected,
            digest,
            image: image.into(),
        })
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub(crate) fn matches_role(
        &self,
        role: crate::native_claude_channel_worker::NativeReadRole,
        image: &str,
    ) -> bool {
        self.role == role && self.image == image
    }

    pub fn render(
        &self,
        runtime: &crate::containerd_cli::NerdctlReadRecipe,
        plan: &crate::containerd_review_recipe::NativeReviewRecipe,
        id: &crate::containerd_reconcile::NativeContainerId,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<
        (
            PinnedNativeOciSpec,
            crate::containerd_preflight::NativeOciIsolationPolicy,
        ),
        OciContractError,
    > {
        use crate::containerd_preflight::NativeOciIsolationPolicy;
        use serde_json::json;
        let invalid = OciContractError::InvalidExpectedSpec;
        if self.image != plan.image() || self.role != plan.role() {
            return Err(invalid);
        }
        plan.create_args(runtime).map_err(|_| invalid)?;
        let expected = self.template.clone();
        let profile = expected.pointer("/linux/seccomp").ok_or(invalid)?;
        verify_validation_seccomp(profile, plan.architecture())?;
        let digest: [u8; 32] =
            Sha3_256::digest(serde_json::to_vec(profile).map_err(|_| invalid)?).into();
        if &digest != plan.seccomp_digest() {
            return Err(invalid);
        }
        verify_fixed_native_static(&expected)?;
        let limits = plan.resource_limits();
        let policy = NativeOciIsolationPolicy {
            args: plan.expected_process_args(),
            env: plan.expected_environment().into(),
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: limits.memory_bytes,
            cpu_quota_micros: limits.cpu_quota_micros,
            cpu_period_micros: limits.cpu_period_micros,
            pids_limit: limits.pids_limit,
        };
        // The session ID is the only process argv slot. It must be a
        // placeholder in independently pinned static template bytes.
        let mut static_args = policy.args.clone();
        let id_arg = static_args.last_mut().ok_or(invalid)?;
        *id_arg = PLACEHOLDER.into();
        if expected.pointer("/process/args") != Some(&json!(static_args))
            || expected.pointer("/process/env") != Some(&json!(policy.env))
        {
            return Err(invalid);
        }
        // nerdctl v2.3.5 fixed role: default mounts, tini prepend, tmpfs
        // before ordered binds, Go 1.26 sort.Slice by slash depth, then
        // resolver/hosts/hostname. Preserve exact order, not a set.
        // Thirteen pre-network mounts cross pdqsort's insertion threshold
        // (12), so the equal-depth order differs from Validation and Apply.
        let mounts =
            exact_native_mount_order(&expected, &native_read_mount_order(plan.run_directory()))?;
        for (_, destination, readonly) in plan.mounts() {
            let mount = mounts
                .iter()
                .find(|m| m.get("destination").and_then(Value::as_str) == Some(destination))
                .ok_or(invalid)?;
            let options = mount
                .get("options")
                .and_then(Value::as_array)
                .ok_or(invalid)?;
            let has = |option: &str| options.iter().any(|v| v.as_str() == Some(option));
            if mount.get("type").and_then(Value::as_str) != Some("bind")
                || !has("bind")
                || !has("rprivate")
                || has("ro") != readonly
                || (readonly && has("rw"))
                || options.iter().any(|v| {
                    v.as_str().is_none_or(|o| {
                        !matches!(
                            o,
                            "bind"
                                | "ro"
                                | "rw"
                                | "rprivate"
                                | "nosuid"
                                | "nodev"
                                | "noexec"
                                | "noatime"
                                | "nodiratime"
                                | "relatime"
                                | "strictatime"
                        )
                    })
                })
            {
                return Err(invalid);
            }
        }
        let tmpfs = mounts
            .iter()
            .find(|m| m.get("destination").and_then(Value::as_str) == Some(plan.run_directory()))
            .ok_or(invalid)?;
        let options = plan.tmpfs_options().split(',').collect::<Vec<_>>();
        if tmpfs.get("type").and_then(Value::as_str) != Some("tmpfs")
            || tmpfs.get("source").and_then(Value::as_str) != Some("tmpfs")
            || tmpfs.get("options") != Some(&json!(options))
        {
            return Err(invalid);
        }
        let mut dynamic = vec![(plan.init_binary(), "/sbin/tini")];
        dynamic.extend(
            plan.mounts()
                .map(|(source, destination, _)| (source, destination)),
        );
        let session = policy.args.last().ok_or(invalid)?.clone();
        render_fixed_native_dynamic(
            expected,
            runtime,
            id,
            host_gid,
            host_gateway,
            plan.cidfile(),
            &plan.name(),
            &dynamic,
            &plan.mount_annotations().map_err(|_| invalid)?,
            &[("/process/args/4", json!(session))],
            policy,
        )
    }
}

pub(crate) const VALIDATION_MOUNT_ORDER: [&str; 14] = [
    "/proc",
    "/dev",
    "/sys",
    "/tmp",
    "/source",
    "/sbin/tini",
    "/dev/pts",
    "/dev/shm",
    "/dev/mqueue",
    "/sys/fs/cgroup",
    "/run/mipsorcu/start-gate",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/hostname",
];

pub(crate) const PATCH_APPLY_MOUNT_ORDER: [&str; 15] = [
    "/proc",
    "/dev",
    "/sys",
    "/workspace",
    "/sbin/tini",
    "/dev/pts",
    "/dev/shm",
    "/dev/mqueue",
    "/sys/fs/cgroup",
    crate::containerd_patch_apply_recipe::PATCH_RUNTIME,
    "/run/mipsorcu/start-gate",
    crate::patch_apply_worker::NATIVE_PATCH_INPUT,
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/hostname",
];

pub(crate) fn native_read_mount_order(run_directory: &str) -> [&str; 16] {
    [
        "/sys",
        "/proc",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
        "/sbin/tini",
        "/sys/fs/cgroup",
        run_directory,
        "/run/mipsorcu/start-gate",
        crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
        crate::inference_egress::WORKER_GATEWAY_SOCKET,
        crate::native_claude_channel_worker::WORKER_CHANNEL_SOCKET,
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/hostname",
    ]
}

/// Require the fixed, source-derived mount order before a role template can
/// render. In particular, same-set reordering cannot become an OCI oracle.
/// The complete rendered spec must still match live metadata exactly.
pub(crate) fn exact_native_mount_order<'a>(
    expected: &'a Value,
    ordered: &[&str],
) -> Result<&'a [Value], OciContractError> {
    let invalid = OciContractError::InvalidExpectedSpec;
    let mounts = expected
        .get("mounts")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    if mounts.len() != ordered.len()
        || !mounts.iter().zip(ordered).all(|(mount, destination)| {
            mount.get("destination").and_then(Value::as_str) == Some(*destination)
        })
    {
        return Err(invalid);
    }
    Ok(mounts)
}

/// Shared mandatory hook, namespace and rlimit invariants. The complete
/// reviewed static spec is still compared without normalization.
/// Independent full OCI template for the credential-free patch apply
/// worker. The role is not interchangeable with a read or validation image.
pub struct PinnedPatchApplyOciTemplate {
    template: Value,
    digest: [u8; 32],
    image: String,
}
impl PinnedPatchApplyOciTemplate {
    pub fn parse(bytes: &[u8], digest: [u8; 32], image: &str) -> Result<Self, OciContractError> {
        if !crate::containerd_preflight::is_digest_image(image) || image.starts_with('-') {
            return Err(OciContractError::InvalidExpectedSpec);
        }
        let pinned = PinnedNativeOciSpec::parse(bytes, digest)?;
        Ok(Self {
            template: pinned.expected,
            digest,
            image: image.into(),
        })
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub(crate) fn matches_image(&self, image: &str) -> bool {
        self.image == image
    }
    pub(crate) fn render(
        &self,
        runtime: &crate::containerd_cli::NerdctlReadRecipe,
        plan: &crate::containerd_patch_apply_recipe::NativePatchApplyRecipe<'_>,
        id: &crate::containerd_reconcile::NativeContainerId,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<
        (
            PinnedNativeOciSpec,
            crate::containerd_preflight::NativeOciIsolationPolicy,
        ),
        OciContractError,
    > {
        use crate::{
            containerd_patch_apply_recipe::PATCH_RUNTIME,
            containerd_preflight::NativeOciIsolationPolicy,
        };
        use serde_json::json;
        let invalid = OciContractError::InvalidExpectedSpec;
        if self.image != plan.image() {
            return Err(invalid);
        }
        plan.create_args(runtime).map_err(|_| invalid)?;
        let expected = self.template.clone();
        let profile = expected.pointer("/linux/seccomp").ok_or(invalid)?;
        verify_validation_seccomp(profile, plan.architecture())?;
        let digest: [u8; 32] =
            Sha3_256::digest(serde_json::to_vec(profile).map_err(|_| invalid)?).into();
        if digest != plan.seccomp().digest {
            return Err(invalid);
        }
        verify_fixed_native_static(&expected)?;
        let limits = plan.resource_limits();
        let policy = NativeOciIsolationPolicy {
            args: plan.expected_process_args(),
            env: plan.expected_environment(),
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: limits.memory_bytes,
            cpu_quota_micros: limits.cpu_quota_micros,
            cpu_period_micros: limits.cpu_period_micros,
            pids_limit: limits.pids_limit,
        };
        let mut static_args = policy.args.clone();
        for argument in static_args.iter_mut().take(7).skip(4) {
            *argument = PLACEHOLDER.into();
        }
        if expected.pointer("/process/args") != Some(&json!(static_args))
            || expected.pointer("/process/env") != Some(&json!(policy.env))
        {
            return Err(invalid);
        }
        // nerdctl v2.3.5 fixed role: default mounts, tini prepend, tmpfs
        // before ordered binds, Go 1.26 sort.Slice by slash depth, then
        // resolver/hosts/hostname. Preserve exact order, not a set.
        let mounts = exact_native_mount_order(&expected, &PATCH_APPLY_MOUNT_ORDER)?;
        for (_, target, readonly) in plan.mounts() {
            let mount = mounts
                .iter()
                .find(|m| m.get("destination").and_then(Value::as_str) == Some(target))
                .ok_or(invalid)?;
            let options = mount
                .get("options")
                .and_then(Value::as_array)
                .ok_or(invalid)?;
            let has = |option: &str| options.iter().any(|v| v.as_str() == Some(option));
            if mount.get("type").and_then(Value::as_str) != Some("bind")
                || !has("bind")
                || !has("rprivate")
                || has("ro") != readonly
                || (readonly && has("rw"))
                || options.iter().any(|v| {
                    v.as_str().is_none_or(|o| {
                        !matches!(
                            o,
                            "bind"
                                | "ro"
                                | "rw"
                                | "rprivate"
                                | "nosuid"
                                | "nodev"
                                | "noexec"
                                | "noatime"
                                | "nodiratime"
                                | "relatime"
                                | "strictatime"
                        )
                    })
                })
            {
                return Err(invalid);
            }
        }
        let tmpfs = mounts
            .iter()
            .find(|m| m.get("destination").and_then(Value::as_str) == Some(PATCH_RUNTIME))
            .ok_or(invalid)?;
        let options = plan.tmpfs_options().split(',').collect::<Vec<_>>();
        if tmpfs.get("type").and_then(Value::as_str) != Some("tmpfs")
            || tmpfs.get("source").and_then(Value::as_str) != Some("tmpfs")
            || tmpfs.get("options") != Some(&json!(options))
        {
            return Err(invalid);
        }
        let mut dynamic = vec![(plan.init_binary(), "/sbin/tini")];
        dynamic.extend(
            plan.mounts()
                .map(|(source, destination, _)| (source, destination)),
        );
        let args = [
            ("/process/args/4", json!(policy.args[4])),
            ("/process/args/5", json!(policy.args[5])),
            ("/process/args/6", json!(policy.args[6])),
        ];
        render_fixed_native_dynamic(
            expected,
            runtime,
            id,
            host_gid,
            host_gateway,
            plan.cidfile(),
            &plan.name(),
            &dynamic,
            &plan.mount_annotations().map_err(|_| invalid)?,
            &args,
            policy,
        )
    }
}

pub(crate) fn verify_fixed_native_static(expected: &Value) -> Result<(), OciContractError> {
    use serde_json::json;
    let invalid = OciContractError::InvalidExpectedSpec;
    if expected
        .get("hooks")
        .and_then(Value::as_object)
        .map(|o| o.len())
        != Some(2)
        || expected
            .pointer("/hooks/createRuntime")
            .and_then(Value::as_array)
            .map(Vec::len)
            != Some(1)
        || expected
            .pointer("/hooks/poststop")
            .and_then(Value::as_array)
            .map(Vec::len)
            != Some(1)
        || expected
            .pointer("/hooks/createRuntime/0/path")
            .and_then(Value::as_str)
            != Some("/usr/bin/nsenter")
        || expected
            .pointer("/hooks/poststop/0/path")
            .and_then(Value::as_str)
            != Some("/usr/bin/nsenter")
    {
        return Err(invalid);
    }

    // RootlessKit supplies the user namespace. A second user mapping
    // or any inherited namespace would invalidate the host-side UID
    // and namespace checks. Rlimits are explicit, not host defaults.
    let namespaces = expected
        .pointer("/linux/namespaces")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    let required_namespaces = ["mount", "pid", "network", "ipc", "uts", "cgroup"];
    if namespaces.len() != required_namespaces.len()
        || !required_namespaces.iter().all(|kind| {
            namespaces
                .iter()
                .filter(|ns| **ns == json!({"type":kind}))
                .count()
                == 1
        })
        || expected.pointer("/process/rlimits")
            != Some(&json!([
                {"type":"RLIMIT_CORE","hard":0,"soft":0},
                {"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}
            ]))
        || expected.pointer("/linux/maskedPaths")
            != Some(&json!(
                crate::containerd_runtime_device_mounts::MASKED_PATHS
            ))
        || expected.pointer("/linux/readonlyPaths")
            != Some(&json!(
                crate::containerd_runtime_device_mounts::READONLY_PATHS
            ))
    {
        return Err(invalid);
    }

    Ok(())
}

/// Shared exact dynamic fields used by the fixed native validation and
/// Claude review profiles. Callers supply only typed recipe mount paths, the
/// exact reconciled CID and independently pinned host identity. No observed
/// OCI values or arbitrary user-supplied pointers are accepted.
#[allow(clippy::too_many_arguments)]
fn render_fixed_native_dynamic(
    mut expected: Value,
    runtime: &crate::containerd_cli::NerdctlReadRecipe,
    id: &crate::containerd_reconcile::NativeContainerId,
    host_gid: u32,
    host_gateway: std::net::Ipv4Addr,
    cidfile: &std::path::Path,
    name: &str,
    dynamic_mounts: &[(&std::path::Path, &str)],
    annotations: &[String],
    extra_slots: &[(&str, Value)],
    policy: crate::containerd_preflight::NativeOciIsolationPolicy,
) -> Result<
    (
        PinnedNativeOciSpec,
        crate::containerd_preflight::NativeOciIsolationPolicy,
    ),
    OciContractError,
> {
    use serde_json::json;
    let invalid = OciContractError::InvalidExpectedSpec;
    let uid = runtime.host_uid();
    if uid != host_gid
        || host_gateway.is_unspecified()
        || host_gateway.is_loopback()
        || host_gateway.is_multicast()
        || runtime.scope().snapshotter() != "overlayfs"
    {
        return Err(invalid);
    }
    let text = |p: &std::path::Path| p.to_str().map(str::to_owned).ok_or(invalid);
    let work = text(runtime.directory())?;
    let nerdctl = text(runtime.executable())?;
    let cidfile = text(cidfile)?;
    let ns = runtime.scope().namespace();
    let data = format!("{work}/nerdctl-data");
    let state = format!("{data}/1935db59/containers/{ns}/{}", id.as_str());
    let hosts = format!("{data}/1935db59/etchosts/{ns}/{}/hosts", id.as_str());
    let runtime_dir = format!("/run/user/{uid}");
    let rootless_state = format!("{runtime_dir}/containerd-rootless");
    let systemd_scope = format!("user.slice:nerdctl:{}", id.as_str());
    let cid_json = serde_json::to_string(&cidfile).map_err(|_| invalid)?;
    let host_annotation = format!(r#"{{"BlkioWeight":0,"CidFile":{cid_json},"Devices":null}}"#);
    let mut hook_args = vec![
        "/usr/bin/nsenter".to_owned(),
        format!("-n{rootless_state}/netns"),
        "-F".into(),
        "--".into(),
        nerdctl,
        "--address=/run/containerd/containerd.sock".into(),
        "--cgroup-manager=systemd".into(),
        format!("--data-root={data}"),
        format!("--n={ns}"),
        format!("--namespace={ns}"),
        "--snapshotter=overlayfs".into(),
        "internal".into(),
        "oci-hook".into(),
    ];
    let mut poststop_args = hook_args.clone();
    hook_args.push("createRuntime".into());
    poststop_args.push("postStop".into());
    let hook_env = vec![
        format!("HOME={work}/home"),
        format!("NERDCTL_TOML={work}/nerdctl.toml"),
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin".into(),
        format!("ROOTLESSKIT_STATE_DIR={rootless_state}"),
        format!("XDG_CONFIG_HOME={work}/config"),
        format!("XDG_DATA_HOME={work}/data"),
        format!("XDG_RUNTIME_DIR={runtime_dir}"),
        format!("PWD={work}"),
        format!("ROOTLESSKIT_PARENT_EUID={uid}"),
        format!("ROOTLESSKIT_PARENT_EGID={host_gid}"),
        format!("NERDCTL_HOST_GATEWAY_IP={host_gateway}"),
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/sbin:/sbin".into(),
    ];
    let labels = expected
        .get("annotations")
        .and_then(Value::as_object)
        .ok_or(invalid)?;
    if labels.contains_key("nerdctl/mounts")
        || labels
            .keys()
            .filter(|key| key.starts_with("nerdctl/mounts."))
            .count()
            != annotations.len()
        || !(0..annotations.len()).all(|i| {
            labels
                .get(&format!("nerdctl/mounts.{i}"))
                .and_then(Value::as_str)
                == Some(PLACEHOLDER)
        })
    {
        return Err(invalid);
    }
    let mounts = expected
        .get("mounts")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    let mut slots = Vec::<(String, Value)>::new();
    let mut add_mount = |source: String, target: &str| -> Result<(), OciContractError> {
        let mut positions = mounts
            .iter()
            .enumerate()
            .filter(|(_, m)| m.get("destination").and_then(Value::as_str) == Some(target));
        let (index, _) = positions.next().ok_or(invalid)?;
        if positions.next().is_some() {
            return Err(invalid);
        }
        slots.push((format!("/mounts/{index}/source"), json!(source)));
        Ok(())
    };
    for (source, target) in dynamic_mounts {
        add_mount(text(source)?, target)?;
    }
    add_mount(format!("{state}/resolv.conf"), "/etc/resolv.conf")?;
    add_mount(hosts, "/etc/hosts")?;
    add_mount(format!("{state}/hostname"), "/etc/hostname")?;
    slots.extend([
        (
            "/annotations/nerdctl~1host-config".into(),
            json!(host_annotation),
        ),
        ("/annotations/nerdctl~1name".into(), json!(name)),
        ("/annotations/nerdctl~1namespace".into(), json!(ns)),
        ("/annotations/nerdctl~1state-dir".into(), json!(state)),
        ("/linux/cgroupsPath".into(), json!(systemd_scope)),
        ("/hooks/createRuntime/0/args".into(), json!(hook_args)),
        ("/hooks/createRuntime/0/env".into(), json!(&hook_env)),
        ("/hooks/poststop/0/args".into(), json!(poststop_args)),
        ("/hooks/poststop/0/env".into(), json!(&hook_env)),
    ]);
    for (i, annotation) in annotations.iter().enumerate() {
        slots.push((
            format!("/annotations/nerdctl~1mounts.{i}"),
            json!(annotation),
        ));
    }
    slots.extend(
        extra_slots
            .iter()
            .map(|(pointer, value)| (pointer.to_string(), value.clone())),
    );
    for (ptr, value) in slots {
        let slot = expected.pointer_mut(&ptr).ok_or(invalid)?;
        if slot.as_str() != Some(PLACEHOLDER) {
            return Err(invalid);
        }
        *slot = value;
    }
    if !policy.matches_expected_value(&expected) {
        return Err(invalid);
    }
    let bytes = serde_json::to_vec(&expected).map_err(|_| invalid)?;
    if bytes
        .windows(PLACEHOLDER.len())
        .any(|w| w == PLACEHOLDER.as_bytes())
    {
        return Err(invalid);
    }
    Ok((
        PinnedNativeOciSpec::parse(&bytes, Sha3_256::digest(&bytes).into())?,
        policy,
    ))
}

/// Additional invariant check on the independently pinned complete profile,
/// not a replacement for exact comparison. The pinned containerd default
/// admits socketcall on compatibility ABIs, which bypasses argument filters
/// on direct socket. Use native ABI only, no multiplexed socketcall, and
/// explicit local socket families. Also remove unused cross-process and
/// kernel-configuration syscalls from the source-derived allow list.
pub(crate) fn verify_validation_seccomp(
    profile: &Value,
    architecture: &str,
) -> Result<(), OciContractError> {
    use serde_json::json;
    let invalid = OciContractError::InvalidExpectedSpec;
    let native = match architecture {
        "amd64" => "SCMP_ARCH_X86_64",
        "arm64" => "SCMP_ARCH_AARCH64",
        _ => return Err(invalid),
    };
    if profile.get("defaultAction").and_then(Value::as_str) != Some("SCMP_ACT_ERRNO")
        || profile.get("architectures") != Some(&json!([native]))
        || profile.get("listenerPath").is_some()
        || profile.get("listenerMetadata").is_some()
    {
        return Err(invalid);
    }
    let rules = profile
        .get("syscalls")
        .and_then(Value::as_array)
        .ok_or(invalid)?;
    let forbidden = [
        "socketcall",
        "mount",
        "umount",
        "umount2",
        "mount_setattr",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "open_tree",
        "move_mount",
        "unshare",
        "setns",
        "bpf",
        "clone3",
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "pidfd_getfd",
        "open_by_handle_at",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "perf_event_open",
        "fanotify_init",
        "kexec_load",
        "kexec_file_load",
    ];
    let mut clone = false;
    let mut unix_socket = false;
    let mut unix_pair = false;
    for rule in rules {
        let names = rule.get("names").and_then(Value::as_array).ok_or(invalid)?;
        if names.is_empty() {
            return Err(invalid);
        }
        let action = rule.get("action").and_then(Value::as_str).ok_or(invalid)?;
        if !matches!(action, "SCMP_ACT_ALLOW" | "SCMP_ACT_ERRNO") {
            return Err(invalid);
        }
        for name in names {
            let name = name.as_str().ok_or(invalid)?;
            if action != "SCMP_ACT_ALLOW" {
                continue;
            }
            if forbidden.contains(&name) {
                return Err(invalid);
            }
            if matches!(name, "clone" | "socket" | "socketpair") {
                let [arg] = rule
                    .get("args")
                    .and_then(Value::as_array)
                    .ok_or(invalid)?
                    .as_slice()
                else {
                    return Err(invalid);
                };
                // Go OCI json can omit zero ValueTwo. For an omitted
                // argument the runtime sees zero; any other type is invalid.
                let zero = |key: &str| arg.get(key).is_none_or(|v| v.as_u64() == Some(0));
                if !zero("index") || !zero("valueTwo") {
                    return Err(invalid);
                }
                let op = arg.get("op").and_then(Value::as_str).ok_or(invalid)?;
                let value = arg.get("value").and_then(Value::as_u64).ok_or(invalid)?;
                match name {
                    "clone" if op == "SCMP_CMP_MASKED_EQ" && value == 0x7e020000 => clone = true,
                    "socket" if op == "SCMP_CMP_EQ" && [1, 2, 10].contains(&value) => {
                        unix_socket |= value == 1;
                    }
                    "socketpair" if op == "SCMP_CMP_EQ" && value == 1 => unix_pair = true,
                    _ => return Err(invalid),
                }
            }
        }
    }
    if !clone || !unix_socket || !unix_pair {
        return Err(invalid);
    }
    Ok(())
}

pub(crate) fn canonical_seccomp_digest(bytes: &[u8]) -> Result<[u8; 32], OciContractError> {
    if bytes.is_empty() || bytes.len() > MAX_SPEC_BYTES {
        return Err(OciContractError::InvalidExpectedSpec);
    }
    let value = parse_strict_json(bytes).map_err(|_| OciContractError::InvalidExpectedSpec)?;
    Ok(Sha3_256::digest(
        serde_json::to_vec(&value).map_err(|_| OciContractError::InvalidExpectedSpec)?,
    )
    .into())
}

#[cfg(test)]
mod validation_seccomp_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fixed_native_static_requires_exact_masked_and_readonly_path_lists() {
        let expected = json!({
            "hooks": {
                "createRuntime": [{"path":"/usr/bin/nsenter"}],
                "poststop": [{"path":"/usr/bin/nsenter"}]
            },
            "process": {"rlimits":[
                {"type":"RLIMIT_CORE","hard":0,"soft":0},
                {"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}
            ]},
            "linux": {
                "namespaces": (["mount","pid","network","ipc","uts","cgroup"].map(|kind|json!({"type":kind}))),
                "maskedPaths": crate::containerd_runtime_device_mounts::MASKED_PATHS,
                "readonlyPaths": crate::containerd_runtime_device_mounts::READONLY_PATHS
            }
        });
        assert!(verify_fixed_native_static(&expected).is_ok());
        for key in ["maskedPaths", "readonlyPaths"] {
            let mut missing = expected.clone();
            missing["linux"].as_object_mut().unwrap().remove(key);
            assert!(verify_fixed_native_static(&missing).is_err());
            let mut added = expected.clone();
            added["linux"][key]
                .as_array_mut()
                .unwrap()
                .push(json!("/unexpected"));
            assert!(verify_fixed_native_static(&added).is_err());
            let mut unordered = expected.clone();
            unordered["linux"][key].as_array_mut().unwrap().swap(0, 1);
            assert!(verify_fixed_native_static(&unordered).is_err());
        }
    }

    #[test]
    fn only_native_abi_and_bounded_local_socket_families() {
        let good = json!({
            "defaultAction":"SCMP_ACT_ERRNO",
            "architectures":["SCMP_ARCH_AARCH64"],
            "syscalls":[
                {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0x7e020000u64,"op":"SCMP_CMP_MASKED_EQ"}]},
                {"names":["socket","socketpair"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"}]},
                {"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":2,"op":"SCMP_CMP_EQ"}]},
                {"names":["clone3"],"action":"SCMP_ACT_ERRNO","errnoRet":38}
            ]
        });
        assert!(verify_validation_seccomp(&good, "arm64").is_ok());
        assert!(verify_validation_seccomp(&good, "amd64").is_err());
        for (pointer, value) in [
            ("/defaultAction", json!("SCMP_ACT_ALLOW")),
            (
                "/architectures",
                json!(["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"]),
            ),
            ("/syscalls/0/args/0/value", json!(0)),
            ("/syscalls/0/args/0/index", json!(1)),
            ("/syscalls/0/args", json!([])),
            ("/syscalls/1/args/0/value", json!(40)),
            ("/syscalls/2/args/0/value", json!(38)),
            ("/syscalls/2/args/0/value", json!(16)),
            ("/syscalls/2/args/0/op", json!("SCMP_CMP_NE")),
            ("/syscalls/3/action", json!("SCMP_ACT_ALLOW")),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                verify_validation_seccomp(&changed, "arm64").is_err(),
                "{pointer}"
            );
        }
        for name in [
            "socketcall",
            "unshare",
            "mount",
            "setns",
            "bpf",
            "ptrace",
            "io_uring_setup",
        ] {
            let mut changed = good.clone();
            changed["syscalls"]
                .as_array_mut()
                .unwrap()
                .push(json!({"names":[name],"action":"SCMP_ACT_ALLOW"}));
            assert!(
                verify_validation_seccomp(&changed, "arm64").is_err(),
                "{name}"
            );
        }
        let mut changed = good.clone();
        changed["listenerPath"] = json!("/tmp/listener");
        assert!(verify_validation_seccomp(&changed, "arm64").is_err());
    }

    #[test]
    fn seccomp_file_digest_is_canonical_but_duplicate_keys_are_rejected() {
        assert_eq!(
            canonical_seccomp_digest(br#"{"a":1,"b":2}"#),
            canonical_seccomp_digest(br#"{ "b": 2, "a": 1 }"#)
        );
        assert!(canonical_seccomp_digest(br#"{"a":1,"a":2}"#).is_err());
    }
}

/// Extract only the OCI spec for an independently reviewed synthetic
/// qualification reference. This never pins the observed value as its own
/// expected contract; the review must establish the reference separately.
pub(crate) fn extract_synthetic_spec(native_json: &[u8]) -> Result<Vec<u8>, OciContractError> {
    if native_json.len() > MAX_SPEC_BYTES {
        return Err(OciContractError::OutputLimit);
    }
    let value = parse_strict_json(native_json).map_err(|_| OciContractError::InvalidObservation)?;
    let [record] = value
        .as_array()
        .ok_or(OciContractError::InvalidObservation)?
        .as_slice()
    else {
        return Err(OciContractError::InvalidObservation);
    };
    let spec = record
        .get("Spec")
        .filter(|spec| spec.is_object())
        .ok_or(OciContractError::InvalidObservation)?;
    serde_json::to_vec(spec).map_err(|_| OciContractError::InvalidObservation)
}

fn parse_strict_json(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    serde_json::from_slice::<UniqueValue>(bytes).map(|value| value.0)
}

/// serde_json::Value normally accepts repeated object keys. Reject all
/// repetitions recursively, including nested hooks, mounts and annotations.
struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON with unique object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(v.into())))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(v.into())))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                // OCI spec numeric fields are integral. Avoid rounding
                // while comparing an unqualified extension field.
                Err(E::custom("non-integral JSON number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(v)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<UniqueValue>()? {
                    values.push(value.0);
                }
                Ok(UniqueValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, UniqueValue>()? {
                    if values.insert(key, value.0).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn full_contract_rejects_changed_mounts_hooks_annotations_and_unknown_fields() {
        let spec = json!({
            "process":{"noNewPrivileges":true},"root":{"readonly":true},"linux":{},
            "mounts":[{"source":"/private/gate","destination":"/run/mipsorcu/start-gate","options":["bind","ro"]}],
            "hooks":{"createRuntime":[{"path":"/usr/bin/nerdctl","args":["nerdctl","internal","oci-hook"],"env":[]}]},
            "annotations":{}
        });
        let bytes = serde_json::to_vec(&spec).unwrap();
        let digest = Sha3_256::digest(&bytes).into();
        assert!(PinnedNativeOciSpec::parse(&bytes, [0; 32]).is_err());
        let pinned = PinnedNativeOciSpec::parse(&bytes, digest).unwrap();
        let mut native = json!([{"Spec":spec}]);
        assert_eq!(
            pinned.check_native_inspect(&serde_json::to_vec(&native).unwrap()),
            Ok(())
        );
        for (pointer, wrong) in [
            ("/0/Spec/mounts/0/source", json!("/")),
            (
                "/0/Spec/hooks/createRuntime/0/env",
                json!(["TOKEN=synthetic"]),
            ),
            (
                "/0/Spec/annotations",
                json!({"nerdctl/bypass4netns":"true"}),
            ),
        ] {
            let original = std::mem::replace(native.pointer_mut(pointer).unwrap(), wrong);
            assert_eq!(
                pinned.check_native_inspect(&serde_json::to_vec(&native).unwrap()),
                Err(OciContractError::Mismatch)
            );
            *native.pointer_mut(pointer).unwrap() = original;
        }
        native[0]["Spec"]["extra"] = json!(true);
        assert_eq!(
            pinned.check_native_inspect(&serde_json::to_vec(&native).unwrap()),
            Err(OciContractError::Mismatch)
        );
    }

    #[test]
    fn pinned_synthetic_template_only_renders_explicit_slots() {
        use crate::{
            containerd_cli::NerdctlReadRecipe,
            containerd_preflight::{ContainerdDaemonIdentity, ContainerdScope},
            containerd_reconcile::NativeContainerId,
            containerd_synthetic_recipe::NativeSyntheticRecipe,
            supervisor_lock::SupervisorIntent,
        };
        use uuid::Uuid;
        let scope = ContainerdScope::new(
            Uuid::new_v4(),
            ContainerdDaemonIdentity {
                uuid: Uuid::new_v4(),
                pid: 100,
                pid_namespace_inode: 55,
            },
            "overlayfs",
        )
        .unwrap();
        let runtime = NerdctlReadRecipe::new(
            "/usr/bin/nerdctl".into(),
            "/home/test/private-work".into(),
            1000,
            scope,
        )
        .unwrap();
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let synthetic = NativeSyntheticRecipe::new(
            &runtime,
            intent,
            crate::containerd_synthetic_recipe::SYNTHETIC_IMAGE_ARM64,
            "/usr/bin/tini".into(),
            "aarch64",
        )
        .unwrap();
        let id = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
        let destinations = [
            "/proc",
            "/dev",
            "/sys",
            "/sbin/tini",
            "/dev/pts",
            "/dev/shm",
            "/dev/mqueue",
            "/sys/fs/cgroup",
            "/run/mipsorcu/start-gate",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/hostname",
        ];
        let mounts = destinations.iter().enumerate().map(|(i, dest)| {
            json!({"destination": dest, "source": if matches!(i,3|8|9|10|11) { PLACEHOLDER } else { "static" }})
        }).collect::<Vec<_>>();
        let template = json!({
            "process": {}, "root": {"readonly":true},
            "linux":{"cgroupsPath":PLACEHOLDER},
            "mounts":mounts,
            "hooks":{
                "createRuntime":[{"path":"/usr/bin/nsenter","args":PLACEHOLDER,"env":PLACEHOLDER}],
                "poststop":[{"path":"/usr/bin/nsenter","args":PLACEHOLDER,"env":PLACEHOLDER}]
            },
            "annotations":{
                "nerdctl/host-config":PLACEHOLDER, "nerdctl/mounts.0":PLACEHOLDER,
                "nerdctl/name":PLACEHOLDER, "nerdctl/namespace":PLACEHOLDER,
                "nerdctl/state-dir":PLACEHOLDER,
            }
        });
        let pinned = |value: &Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            PinnedSyntheticOciTemplate::parse(&bytes, Sha3_256::digest(&bytes).into()).unwrap()
        };
        let gateway = "192.0.2.1".parse().unwrap();
        let render = |value: &Value| pinned(value).render(&runtime, &synthetic, &id, 1000, gateway);
        let spec = render(&template).unwrap();
        assert_eq!(
            spec.expected.pointer("/linux/cgroupsPath").unwrap(),
            &json!(format!("user.slice:nerdctl:{}", id.as_str()))
        );
        assert_eq!(
            spec.expected.pointer("/mounts/8/source").unwrap(),
            &json!(synthetic.gate())
        );
        assert_eq!(
            spec.expected
                .pointer("/hooks/createRuntime/0/args/4")
                .unwrap(),
            &json!("/usr/bin/nerdctl")
        );
        assert_eq!(
            spec.expected
                .pointer("/hooks/createRuntime/0/env/10")
                .unwrap(),
            &json!("NERDCTL_HOST_GATEWAY_IP=192.0.2.1")
        );
        assert_eq!(
            spec.expected
                .pointer("/annotations/nerdctl~1namespace")
                .unwrap(),
            &json!(runtime.scope().namespace())
        );
        let mut actual = json!([{"Spec":spec.expected}]);
        assert_eq!(
            spec.check_native_inspect(&serde_json::to_vec(&actual).unwrap()),
            Ok(())
        );
        actual[0]["Spec"]["mounts"][8]["source"] = json!("/");
        assert_eq!(
            spec.check_native_inspect(&serde_json::to_vec(&actual).unwrap()),
            Err(OciContractError::Mismatch)
        );
        for (ptr, wrong) in [
            ("/linux/cgroupsPath", json!("untrusted-existing")),
            ("/mounts/8/destination", json!("/wrong")),
            ("/hooks/createRuntime/0/path", json!("/untrusted")),
        ] {
            let mut changed = template.clone();
            *changed.pointer_mut(ptr).unwrap() = wrong;
            assert!(render(&changed).is_err(), "{ptr}");
        }
        let mut changed = template.clone();
        changed["extra"] = json!(PLACEHOLDER);
        assert!(render(&changed).is_err());
        assert!(
            pinned(&template)
                .render(&runtime, &synthetic, &id, 1001, gateway)
                .is_err()
        );
        let mut channel_base = template.clone();
        let isolation = synthetic.isolation_policy();
        channel_base["process"]["args"] = json!(isolation.args);
        channel_base["process"]["env"] = json!(isolation.env);
        channel_base["mounts"][8]["options"] = json!(["bind", "ro", "rprivate", "noatime"]);
        channel_base["mounts"][8]["type"] = json!("bind");
        let channel = crate::containerd_synthetic_recipe::NativeSyntheticChannelPlan::new(
            synthetic,
            "/home/test/private/test-elf".into(),
            [6; 32],
            format!("/home/test/private/worker-{}.sock", intent.operation_id).into(),
        )
        .unwrap();
        let expected = pinned(&channel_base)
            .render_channel_plan(&runtime, &channel, &id, 1000, gateway)
            .unwrap();
        assert_eq!(expected.expected["mounts"].as_array().unwrap().len(), 14);
        let mut observation = json!([{"Spec": expected.expected}]);
        assert_eq!(
            expected.check_native_inspect(&serde_json::to_vec(&observation).unwrap()),
            Ok(())
        );
        observation[0]["Spec"]["mounts"][9]["options"] = json!(["bind", "rw"]);
        assert_eq!(
            expected.check_native_inspect(&serde_json::to_vec(&observation).unwrap()),
            Err(OciContractError::Mismatch)
        );
        channel_base["annotations"]["nerdctl/mounts.1"] = json!("unexpected");
        assert!(
            pinned(&channel_base)
                .render_channel_plan(&runtime, &channel, &id, 1000, gateway)
                .is_err()
        );
    }

    /// Offline replay of an operator-recorded synthetic qualification
    /// reference. This test reads only the explicitly named fixture; it
    /// never connects to a daemon or authorizes a live start.
    #[test]
    #[ignore = "requires an independently generated template and explicit offline reference fixture"]
    fn containerd_native_template_offline_reference() {
        use crate::{
            containerd_cli::NerdctlReadRecipe,
            containerd_preflight::{ContainerdDaemonIdentity, ContainerdScope},
            containerd_reconcile::NativeContainerId,
            containerd_synthetic_recipe::NativeSyntheticRecipe,
            supervisor_lock::SupervisorIntent,
        };
        use std::{fs, path::PathBuf};
        use uuid::Uuid;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fixture {
            template: PathBuf,
            template_sha3: [u8; 32],
            reference: PathBuf,
            work_root: PathBuf,
            nerdctl: PathBuf,
            init: PathBuf,
            image: String,
            host_uid: u32,
            host_gid: u32,
            host_gateway: std::net::Ipv4Addr,
            deployment: Uuid,
            operation: Uuid,
            task: Uuid,
            attempt: u32,
            fencing: u64,
            daemon: Uuid,
            pid: u32,
            pidns: u64,
            id: String,
            architecture: String,
        }
        let path =
            std::env::var_os("MIPSORCU_NATIVE_TEMPLATE_FIXTURE").expect("explicit offline fixture");
        let fixture: Fixture = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let template = PinnedSyntheticOciTemplate::parse(
            &fs::read(fixture.template).unwrap(),
            fixture.template_sha3,
        )
        .expect("independently generated template");
        let scope = ContainerdScope::new(
            fixture.deployment,
            ContainerdDaemonIdentity {
                uuid: fixture.daemon,
                pid: fixture.pid,
                pid_namespace_inode: fixture.pidns,
            },
            "overlayfs",
        )
        .unwrap();
        let runtime =
            NerdctlReadRecipe::new(fixture.nerdctl, fixture.work_root, fixture.host_uid, scope)
                .unwrap();
        let synthetic = NativeSyntheticRecipe::new(
            &runtime,
            SupervisorIntent {
                task_id: fixture.task,
                operation_id: fixture.operation,
                attempt: fixture.attempt,
                fencing_token: fixture.fencing,
            },
            &fixture.image,
            fixture.init,
            &fixture.architecture,
        )
        .unwrap();
        let id = NativeContainerId::from_cidfile_bytes(fixture.id.as_bytes()).unwrap();
        let expected = template
            .render(
                &runtime,
                &synthetic,
                &id,
                fixture.host_gid,
                fixture.host_gateway,
            )
            .unwrap();
        let mut native = b"[{\"Spec\":".to_vec();
        native.extend(fs::read(fixture.reference).unwrap());
        native.extend(b"}]");
        assert_eq!(expected.check_native_inspect(&native), Ok(()));
        println!(
            "independent template render equals recorded complete native OCI; no runtime contacted"
        );
    }

    #[test]
    fn repeated_keys_and_floating_point_extension_are_rejected() {
        assert!(parse_strict_json(br#"{"outer":{"field":1,"field":2}}"#).is_err());
        assert!(parse_strict_json(br#"{"outer":[{"field":1,"field":2}]}"#).is_err());
        assert!(parse_strict_json(br#"{"field":1.0}"#).is_err());
        assert!(parse_strict_json(br#"{"field":1}"#).is_ok());
    }
}
