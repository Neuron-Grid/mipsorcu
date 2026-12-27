//! Independent task-specific disclosure and gateway configuration preflight.
//! This is not permission to forward data, access credentials, claim a lease,
//! open a gateway or run a model. Actual dispatch must recheck the same scope.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    agent::{AgentStage, Provider},
    inference_egress::ProviderEgressPolicy,
    native_runtime_pins::{
        DirectoryIdentity, FilePin, NativeRuntimePins, absolute_clean, ancestry_overlap,
        directory_groups_disjoint, observe_directory_ancestry, overlap,
        protected_files_outside_directory_roots,
    },
    policy::{PolicyBundle, TokenBudgetMode},
    provider_task_input::{
        PinnedIssueDisclosures, decode_disclosure_hash, read_private_operator_file,
    },
    run_preflight::ToolFreeReadRole,
    source_context::PinnedSourceContext,
    supervisor::ToolFreeInferenceRoute,
};

const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTaskPinError {
    InvalidPin,
    InvalidDisclosure,
    InvalidBoundary,
}

impl std::fmt::Display for NativeTaskPinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native task pin set is invalid",
            Self::InvalidDisclosure => "native task disclosure pins do not match",
            Self::InvalidBoundary => "native task gateway boundary is invalid",
        })
    }
}

impl std::error::Error for NativeTaskPinError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Role {
    source_scope: FilePin,
    profile: PathBuf,
    gateway_parent: PathBuf,
    allowed_hosts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    plan: Role,
    implement: Role,
    review: Role,
}

impl Roles {
    fn all(&self) -> [(Provider, AgentStage, &Role); 3] {
        [
            (Provider::Codex, AgentStage::Plan, &self.plan),
            (Provider::Codex, AgentStage::Implement, &self.implement),
            (Provider::Claude, AgentStage::Review, &self.review),
        ]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    task_id: Uuid,
    configuration_fingerprint: String,
    runtime_pin_sha3: String,
    issue_registry: FilePin,
    roles: Roles,
}

/// Locally verified, exact task-specific inputs for the existing native
/// connected composition. This struct is deliberately not a lease or a
/// provider authorization and its construction has no external side effects.
pub struct NativeTaskPins {
    digest: [u8; 32],
    task_id: Uuid,
    runtime_pin_digest: [u8; 32],
    policy_fingerprint: [u8; 32],
    protected_files: Vec<PathBuf>,
    registry: PinnedIssueDisclosures,
    implement_scope: PinnedSourceContext,
    inference_route: ToolFreeInferenceRoute,
    read_roles: [ToolFreeReadRole; 2],
}

impl NativeTaskPins {
    /// The manifest SHA3 must be selected independently, rather than read
    /// from the manifest. Each nested file has its own exact pin. Only
    /// private directory metadata is read, never credential/profile contents.
    pub fn load_operator_file(
        path: &Path,
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_id: Uuid,
        protected_paths: &[&Path],
    ) -> Result<Self, NativeTaskPinError> {
        let bytes = read_private_operator_file(path).map_err(|_| NativeTaskPinError::InvalidPin)?;
        let mut protected = protected_paths.to_vec();
        protected.push(path);
        Self::parse(&bytes, expected_sha3, bundle, runtime, task_id, &protected)
    }

    fn parse(
        bytes: &[u8],
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_id: Uuid,
        protected_paths: &[&Path],
    ) -> Result<Self, NativeTaskPinError> {
        use NativeTaskPinError::{InvalidBoundary, InvalidDisclosure, InvalidPin};
        if bytes.is_empty()
            || bytes.len() > MAX_BYTES
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_sha3
        {
            return Err(InvalidPin);
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        let fingerprint = bundle.operator_configuration_fingerprint();
        if manifest.version != 1
            || task_id.is_nil()
            || manifest.task_id != task_id
            || !runtime.matches_task_policy(bundle, task_id)
            || decode_disclosure_hash(&manifest.configuration_fingerprint)
                .map_err(|_| InvalidPin)?
                != fingerprint
            || decode_disclosure_hash(&manifest.runtime_pin_sha3).map_err(|_| InvalidPin)?
                != *runtime.digest()
            || bundle.token_budget_mode() != TokenBudgetMode::DevelopmentPostUsage
        {
            return Err(InvalidPin);
        }
        let roles = manifest.roles.all();
        let mut files = vec![manifest.issue_registry.path.as_path()];
        files.extend_from_slice(protected_paths);
        for (_, _, role) in roles {
            if files.contains(&role.source_scope.path.as_path()) {
                return Err(InvalidPin);
            }
            files.push(&role.source_scope.path);
        }
        manifest.issue_registry.digest().map_err(|_| InvalidPin)?;
        if !runtime.disjoint_from_task_paths(&files) {
            return Err(InvalidBoundary);
        }
        for (index, (provider, _, role)) in roles.iter().enumerate() {
            role.source_scope.digest().map_err(|_| InvalidPin)?;
            if !absolute_clean(&role.profile)
                || !absolute_clean(&role.gateway_parent)
                || overlap(&role.profile, &role.gateway_parent)
                || files
                    .iter()
                    .any(|file| overlap(file, &role.profile) || overlap(file, &role.gateway_parent))
                || !runtime.disjoint_from_task_paths(&[&role.profile, &role.gateway_parent])
            {
                return Err(InvalidBoundary);
            }
            for (other_provider, _, other) in &roles[..index] {
                // The same provider may share an exact profile or gateway
                // parent, but neither a nested nor cross-provider alias.
                let same_provider = provider == other_provider;
                if (overlap(&role.profile, &other.profile)
                    && !(same_provider && role.profile == other.profile))
                    || (overlap(&role.gateway_parent, &other.gateway_parent)
                        && !(same_provider && role.gateway_parent == other.gateway_parent))
                    || overlap(&role.profile, &other.gateway_parent)
                    || overlap(&role.gateway_parent, &other.profile)
                {
                    return Err(InvalidBoundary);
                }
            }
        }
        let registry = PinnedIssueDisclosures::load_operator_file(
            &manifest.issue_registry.path,
            manifest.issue_registry.digest().map_err(|_| InvalidPin)?,
            bundle,
        )
        .map_err(|_| InvalidDisclosure)?;
        let load_role = |provider, stage, role: &Role| {
            let source = PinnedSourceContext::load_operator_file(
                &role.source_scope.path,
                role.source_scope.digest().map_err(|_| InvalidPin)?,
                bundle,
            )
            .map_err(|_| InvalidDisclosure)?;
            let approval = registry
                .check_source_scope(bundle, task_id, provider, stage, &source)
                .map_err(|_| InvalidDisclosure)?;
            let policy = ProviderEgressPolicy::new(provider, &role.allowed_hosts)
                .map_err(|_| InvalidBoundary)?;
            let route =
                ToolFreeInferenceRoute::new_gateway(&role.profile, &role.gateway_parent, policy)
                    .map_err(|_| InvalidBoundary)?;
            Ok::<_, NativeTaskPinError>((
                source,
                route,
                approval.issue_number,
                approval.issue_digest,
            ))
        };
        let (plan_scope, plan_route, plan_issue, plan_digest) =
            load_role(Provider::Codex, AgentStage::Plan, &manifest.roles.plan)?;
        let (implement_scope, inference_route, implement_issue, implement_digest) = load_role(
            Provider::Codex,
            AgentStage::Implement,
            &manifest.roles.implement,
        )?;
        let (review_scope, review_route, review_issue, review_digest) =
            load_role(Provider::Claude, AgentStage::Review, &manifest.roles.review)?;
        if plan_scope.source_sha() != bundle.task_policy().base_sha
            || plan_issue != implement_issue
            || plan_issue != review_issue
            || plan_digest != implement_digest
            || plan_digest != review_digest
        {
            return Err(InvalidDisclosure);
        }
        // This only checks pinned directory identities; actual dispatch will
        // recheck against the source snapshot, workspace and lease state.
        let routes = [&plan_route, &inference_route, &review_route];
        for route in routes {
            route.verify_profile(&files).map_err(|_| InvalidBoundary)?;
        }
        let mut identities = Vec::with_capacity(6);
        for route in routes {
            let gateway = route.gateway().ok_or(InvalidBoundary)?;
            identities.push((
                route.provider(),
                false,
                route.profile(),
                route.profile_identity(),
            ));
            identities.push((
                route.provider(),
                true,
                gateway.parent.as_path(),
                route.gateway_identity().ok_or(InvalidBoundary)?,
            ));
        }
        if !distinct_route_identities(&identities) || !route_ancestries_disjoint(&identities)? {
            return Err(InvalidBoundary);
        }
        let route_directories: Vec<DirectoryIdentity> = identities
            .iter()
            .map(|entry| (entry.2.to_path_buf(), entry.3))
            .collect();
        if !protected_files_outside_roots(&files, &route_directories)? {
            return Err(InvalidBoundary);
        }
        Ok(Self {
            digest: expected_sha3,
            task_id,
            runtime_pin_digest: *runtime.digest(),
            policy_fingerprint: fingerprint,
            protected_files: files.iter().map(|path| path.to_path_buf()).collect(),
            registry,
            implement_scope,
            inference_route,
            read_roles: [
                ToolFreeReadRole {
                    stage: AgentStage::Plan,
                    source_scope: plan_scope,
                    route: plan_route,
                },
                ToolFreeReadRole {
                    stage: AgentStage::Review,
                    source_scope: review_scope,
                    route: review_route,
                },
            ],
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// The layout may share neither protected operator input paths nor
    /// profile/gateway boundaries, including same-directory aliases.
    pub(crate) fn verify_execution_layout(
        &self,
        runtime: &NativeRuntimePins,
        bundle: &PolicyBundle,
        task_id: Uuid,
        directories: &[DirectoryIdentity],
        layout_manifest_path: &Path,
    ) -> Result<(), NativeTaskPinError> {
        if self.task_id != task_id
            || self.runtime_pin_digest != *runtime.digest()
            || !runtime.matches_task_policy(bundle, task_id)
            || self.policy_fingerprint != bundle.operator_configuration_fingerprint()
        {
            return Err(NativeTaskPinError::InvalidPin);
        }
        let paths: Vec<_> = directories.iter().map(|entry| entry.0.as_path()).collect();
        if !runtime.disjoint_from_task_paths(&paths)
            || !runtime.disjoint_from_task_paths(&[layout_manifest_path])
            || self.protected_files.iter().any(|file| {
                overlap(file, layout_manifest_path) || paths.iter().any(|path| overlap(file, path))
            })
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        // The manifest itself also cannot reside in a provider-accessible route.
        for route in [
            &self.inference_route,
            &self.read_roles[0].route,
            &self.read_roles[1].route,
        ] {
            route
                .verify_profile(&[layout_manifest_path])
                .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
        }
        self.verify_runtime_disjoint(directories, &[layout_manifest_path])
    }

    /// Read-only construction of both halves of the registered native
    /// composition. Verify live local directory identities are disjoint
    /// across the runtime, channel, profile and gateway boundaries before
    /// and after bounded target/image inspection. No DB, credentials,
    /// gateway start, container start or model call is made here.
    pub async fn prepare_runtime_and_routes(
        self,
        runtime: &NativeRuntimePins,
        bundle: &PolicyBundle,
        task_id: Uuid,
    ) -> Result<PreparedNativeRuntimeAndRoutes, NativeTaskPinError> {
        if self.task_id != task_id
            || !runtime.matches_task_policy(bundle, task_id)
            || &self.runtime_pin_digest != runtime.digest()
            || self.policy_fingerprint != bundle.operator_configuration_fingerprint()
        {
            return Err(NativeTaskPinError::InvalidPin);
        }
        let directories = runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
        self.verify_runtime_disjoint(&directories, &runtime.pinned_file_paths())?;
        let runtimes = runtime
            .prepare_runtime_set()
            .await
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
        if runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?
            != directories
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        self.verify_runtime_disjoint(&directories, &runtime.pinned_file_paths())?;
        let routes = self.into_connected_inputs(runtime, bundle, task_id)?;
        Ok(PreparedNativeRuntimeAndRoutes { runtimes, routes })
    }

    fn verify_runtime_disjoint(
        &self,
        directories: &[DirectoryIdentity],
        extra_protected: &[&Path],
    ) -> Result<(), NativeTaskPinError> {
        let paths: Vec<&Path> = directories.iter().map(|entry| entry.0.as_path()).collect();
        let mut route_identities = Vec::with_capacity(6);
        for route in [
            &self.inference_route,
            &self.read_roles[0].route,
            &self.read_roles[1].route,
        ] {
            route
                .verify_profile(&paths)
                .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
            let gateway = route.gateway().ok_or(NativeTaskPinError::InvalidBoundary)?;
            route_identities.push((
                route.provider(),
                false,
                route.profile(),
                route.profile_identity(),
            ));
            route_identities.push((
                route.provider(),
                true,
                gateway.parent.as_path(),
                route
                    .gateway_identity()
                    .ok_or(NativeTaskPinError::InvalidBoundary)?,
            ));
        }
        if !distinct_route_identities(&route_identities)
            || !route_ancestries_disjoint(&route_identities)?
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        let route_directories: Vec<DirectoryIdentity> = route_identities
            .iter()
            .map(|entry| (entry.2.to_path_buf(), entry.3))
            .collect();
        if !directory_groups_disjoint(directories, &route_directories)
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        let mut protected: Vec<&Path> = self.protected_files.iter().map(PathBuf::as_path).collect();
        protected.extend_from_slice(extra_protected);
        if !protected_files_outside_roots(&protected, directories)?
            || !protected_files_outside_roots(&protected, &route_directories)?
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        Ok(())
    }

    /// Verify the actual local runtime/route boundary without a daemon
    /// request. Useful for the full layout composition before and after
    /// its independently bounded runtime/image observation.
    pub(crate) fn verify_host_runtime_boundary(
        &self,
        runtime: &NativeRuntimePins,
        bundle: &PolicyBundle,
        task_id: Uuid,
    ) -> Result<(), NativeTaskPinError> {
        if self.task_id != task_id
            || !runtime.matches_task_policy(bundle, task_id)
            || self.runtime_pin_digest != *runtime.digest()
            || self.policy_fingerprint != bundle.operator_configuration_fingerprint()
        {
            return Err(NativeTaskPinError::InvalidPin);
        }
        let directories = runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
        self.verify_runtime_disjoint(&directories, &runtime.pinned_file_paths())?;
        if runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?
            != directories
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        Ok(())
    }

    /// Paths whose metadata must resolve to the same objects in the
    /// RootlessKit child/daemon mount view. No profile contents are read.
    pub(crate) fn operator_path_view_inputs(&self) -> Result<Vec<PathBuf>, NativeTaskPinError> {
        let mut paths = self.protected_files.clone();
        for route in [
            &self.inference_route,
            &self.read_roles[0].route,
            &self.read_roles[1].route,
        ] {
            paths.push(route.profile().to_path_buf());
            paths.push(
                route
                    .gateway()
                    .ok_or(NativeTaskPinError::InvalidBoundary)?
                    .parent
                    .clone(),
            );
        }
        Ok(paths)
    }

    /// Check additional private operator records against both native work
    /// roots and provider-accessible route roots. This is a read-only boundary
    /// check and does not make the records execution authority.
    pub(crate) fn verify_additional_operator_files(
        &self,
        runtime: &NativeRuntimePins,
        bundle: &PolicyBundle,
        task_id: Uuid,
        layout_roots: &[DirectoryIdentity],
        files: &[&Path],
    ) -> Result<(), NativeTaskPinError> {
        self.verify_host_runtime_boundary(runtime, bundle, task_id)?;
        if files.is_empty()
            || files.iter().any(|file| {
                !absolute_clean(file)
                    || !runtime.disjoint_from_task_paths(&[file])
                    || self
                        .protected_files
                        .iter()
                        .any(|existing| existing.as_path() != *file && overlap(existing, file))
            })
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        let runtime_roots = runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
        self.verify_runtime_disjoint(layout_roots, files)?;
        self.verify_runtime_disjoint(&runtime_roots, files)?;
        if runtime
            .directory_identities()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)?
            != runtime_roots
        {
            return Err(NativeTaskPinError::InvalidBoundary);
        }
        Ok(())
    }

    /// Pass the existing strongly typed route inputs to a separately
    /// qualified connected execution. No model or database is touched.
    pub fn into_connected_inputs(
        self,
        runtime: &NativeRuntimePins,
        bundle: &PolicyBundle,
        task_id: Uuid,
    ) -> Result<NativeTaskRouteInputs, NativeTaskPinError> {
        if self.task_id != task_id
            || !runtime.matches_task_policy(bundle, task_id)
            || &self.runtime_pin_digest != runtime.digest()
            || self.policy_fingerprint != bundle.operator_configuration_fingerprint()
        {
            return Err(NativeTaskPinError::InvalidPin);
        }
        Ok(NativeTaskRouteInputs {
            registry: self.registry,
            implement_scope: self.implement_scope,
            inference_route: self.inference_route,
            read_roles: Vec::from(self.read_roles),
        })
    }
}

/// Detect an alias through a bind mount or other distinct path as well as
/// lexical overlap. A shared exact directory is permitted only for the
/// same provider and boundary kind.
fn distinct_route_identities(entries: &[(Provider, bool, &Path, (u64, u64))]) -> bool {
    entries.iter().enumerate().all(|(index, entry)| {
        entries[..index].iter().all(|prior| {
            if prior.2 == entry.2 || prior.3 == entry.3 {
                prior.0 == entry.0 && prior.1 == entry.1 && prior.2 == entry.2 && prior.3 == entry.3
            } else {
                true
            }
        })
    })
}

fn route_ancestries_disjoint(
    entries: &[(Provider, bool, &Path, (u64, u64))],
) -> Result<bool, NativeTaskPinError> {
    let paths: Vec<DirectoryIdentity> = entries
        .iter()
        .map(|entry| (entry.2.to_path_buf(), entry.3))
        .collect();
    let observe = || {
        paths
            .iter()
            .map(observe_directory_ancestry)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| NativeTaskPinError::InvalidBoundary)
    };
    let before = observe()?;
    let disjoint = entries.iter().enumerate().all(|(i, e)| {
        entries[..i].iter().enumerate().all(|(j, p)| {
            (e.0 == p.0 && e.1 == p.1 && e.2 == p.2 && e.3 == p.3)
                || !ancestry_overlap(&before[i], &before[j])
        })
    });
    if observe()? != before {
        return Err(NativeTaskPinError::InvalidBoundary);
    }
    Ok(disjoint)
}

fn protected_files_outside_roots(
    files: &[&Path],
    roots: &[DirectoryIdentity],
) -> Result<bool, NativeTaskPinError> {
    protected_files_outside_directory_roots(files, roots)
        .map_err(|_| NativeTaskPinError::InvalidBoundary)
}

/// Prepared configuration, not a qualification or authorization token.
/// In particular, this does not contain the separate runtime-qualification
/// evidence, trusted task store, GitHub connection or supervisor lock.
pub struct PreparedNativeRuntimeAndRoutes {
    pub runtimes: crate::run_preflight::NativeToolFreeRuntimeSet,
    pub routes: NativeTaskRouteInputs,
}

pub struct NativeTaskRouteInputs {
    pub registry: PinnedIssueDisclosures,
    pub implement_scope: PinnedSourceContext,
    pub inference_route: ToolFreeInferenceRoute,
    pub read_roles: Vec<ToolFreeReadRole>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{fs, os::unix::fs::PermissionsExt};

    struct Fixture {
        root: PathBuf,
        bundle: PolicyBundle,
        runtime: NativeRuntimePins,
        task: Uuid,
        manifest: Value,
        registry: Value,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn digest(bytes: &[u8]) -> String {
        Sha3_256::digest(bytes)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    fn write_pin(path: &Path, value: &Value) -> Value {
        let bytes = serde_json::to_vec(value).unwrap();
        fs::write(path, &bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        json!({"path":path,"sha3_256":digest(&bytes)})
    }

    impl Fixture {
        fn new() -> Self {
            Self::new_in(&std::env::temp_dir())
        }

        /// Runtime work roots deliberately reject every group/other writable
        /// ancestor, even a root-owned sticky /tmp. Use a real eligible
        /// filesystem for positive runtime-boundary fixtures instead of
        /// weakening the production check to accommodate a CI temp path.
        fn new_strict_runtime() -> Self {
            use std::os::unix::fs::MetadataExt;
            let uid = crate::supervisor_lock::current_uid().unwrap();
            let candidates = [
                Some(std::env::temp_dir()),
                Some(PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
                std::env::var_os("HOME").map(PathBuf::from),
            ];
            let parent = candidates
                .into_iter()
                .flatten()
                .filter_map(|path| fs::canonicalize(path).ok())
                .find(|path| {
                    path.ancestors().all(|ancestor| {
                        fs::symlink_metadata(ancestor).is_ok_and(|meta| {
                            meta.is_dir()
                                && (meta.uid() == 0 || meta.uid() == uid)
                                && meta.mode() & 0o022 == 0
                                && crate::provider_task_input::verify_operator_filesystem(ancestor)
                                    .is_ok()
                        })
                    })
                })
                .expect(
                    "positive runtime fixture requires an operator-owned, non-writable ancestry",
                );
            Self::new_in(&parent)
        }

        fn new_in(parent: &Path) -> Self {
            let root = parent.join(format!("mipsorcu-task-pin-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            for name in [
                "codex-profile",
                "claude-profile",
                "codex-gateway",
                "claude-gateway",
            ] {
                let path = root.join(name);
                fs::create_dir(&path).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let bundle = crate::native_runtime_pins::tests::policy();
            let task = Uuid::new_v4();
            let runtime_bytes =
                serde_json::to_vec(&crate::native_runtime_pins::tests::fixture(&bundle, task))
                    .unwrap();
            let runtime = NativeRuntimePins::parse(
                &runtime_bytes,
                Sha3_256::digest(&runtime_bytes).into(),
                &bundle,
                task,
            )
            .unwrap();
            let fingerprint = bundle
                .operator_configuration_fingerprint()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>();
            let runtime_digest = runtime
                .digest()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>();
            let mut roles = serde_json::Map::new();
            let mut entries = Vec::new();
            for (name, provider, sha) in [
                ("plan", "codex", bundle.task_policy().base_sha.clone()),
                ("implement", "codex", bundle.task_policy().base_sha.clone()),
                ("review", "claude", "b".repeat(40)),
            ] {
                let scope = json!({
                    "version":1,"configuration_fingerprint":fingerprint,"task_id":task,
                    "provider":provider,"stage":name,"source_sha":sha,"expires_unix_seconds":u64::MAX,
                    "files":[{"path":"src/lib.rs","sha3_256":"04".repeat(32)}]
                });
                let scope_pin = write_pin(&root.join(format!("{name}.json")), &scope);
                roles.insert(name.into(),json!({
                    "source_scope":scope_pin,"profile":root.join(format!("{provider}-profile")),
                    "gateway_parent":root.join(format!("{provider}-gateway")),
                    "allowed_hosts":if provider=="codex" {vec!["chatgpt.com"]} else {vec!["api.anthropic.com"]}
                }));
                entries.push(json!({
                    "configuration_fingerprint":fingerprint,"task_id":task,
                    "issue_number":7,"provider":provider,"stage":name,"source_sha":sha,
                    "issue_digest":"05".repeat(32),"expires_unix_seconds":u64::MAX
                }));
            }
            let registry = json!({"version":1,"entries":entries});
            let manifest = json!({
                "version":1,"task_id":task,"configuration_fingerprint":fingerprint,
                "runtime_pin_sha3":runtime_digest,"issue_registry":write_pin(&root.join("registry.json"),&registry),
                "roles":roles
            });
            Self {
                root,
                bundle,
                runtime,
                task,
                manifest,
                registry,
            }
        }
        fn load(&self, manifest: &Value) -> Result<NativeTaskPins, NativeTaskPinError> {
            let bytes = serde_json::to_vec(manifest).unwrap();
            NativeTaskPins::parse(
                &bytes,
                Sha3_256::digest(&bytes).into(),
                &self.bundle,
                &self.runtime,
                self.task,
                &[],
            )
        }
    }

    #[test]
    fn identity_aliases_are_rejected_even_with_distinct_paths() {
        let a = (Provider::Codex, false, Path::new("/private/a"), (1, 2));
        let same = a;
        assert!(distinct_route_identities(&[a, same]));
        for alias in [
            (Provider::Claude, false, Path::new("/private/a"), (1, 2)),
            (Provider::Codex, false, Path::new("/private/b"), (1, 2)),
            (Provider::Codex, true, Path::new("/private/b"), (1, 2)),
        ] {
            assert!(!distinct_route_identities(&[a, alias]));
        }
        assert!(distinct_route_identities(&[
            a,
            (Provider::Claude, false, Path::new("/private/b"), (1, 3))
        ]));
    }

    #[test]
    fn exact_task_source_and_issue_pins_construct_only_inactive_gateway_routes() {
        let fixture = Fixture::new();
        let pins = fixture.load(&fixture.manifest).unwrap();
        let config = pins
            .into_connected_inputs(&fixture.runtime, &fixture.bundle, fixture.task)
            .unwrap();
        assert_eq!(config.registry.entry_count(), 3);
        assert!(config.implement_scope.matches_task(fixture.task));
        assert_eq!(config.inference_route.provider(), Provider::Codex);
        assert_eq!(config.read_roles.len(), 2);
        for name in [
            "codex-profile",
            "claude-profile",
            "codex-gateway",
            "claude-gateway",
        ] {
            assert_eq!(fs::read_dir(fixture.root.join(name)).unwrap().count(), 0);
        }
        // These are only inactive routes and explicit input approvals, not a
        // database reservation, gateway process or model launch.
    }

    #[test]
    fn rejects_scope_alias_cross_provider_and_registry_disagreement() {
        let fixture = Fixture::new();
        for (pointer, replacement) in [
            ("/task_id", json!(Uuid::new_v4())),
            ("/runtime_pin_sha3", json!("aa".repeat(32))),
            (
                "/roles/review/profile",
                fixture.manifest["roles"]["plan"]["profile"].clone(),
            ),
            (
                "/roles/review/gateway_parent",
                fixture.manifest["roles"]["plan"]["gateway_parent"].clone(),
            ),
            ("/roles/plan/allowed_hosts", json!(["attacker.invalid"])),
            (
                "/roles/implement/source_scope",
                fixture.manifest["roles"]["plan"]["source_scope"].clone(),
            ),
        ] {
            let mut manifest = fixture.manifest.clone();
            *manifest.pointer_mut(pointer).unwrap() = replacement;
            assert!(fixture.load(&manifest).is_err(), "{pointer}");
        }

        for (name, pointer, replacement) in [
            ("head", "/entries/2/source_sha", json!("c".repeat(40))),
            ("issue", "/entries/2/issue_number", json!(9)),
            ("text", "/entries/2/issue_digest", json!("0a".repeat(32))),
            ("expired", "/entries/2/expires_unix_seconds", json!(1)),
        ] {
            let mut registry = fixture.registry.clone();
            *registry.pointer_mut(pointer).unwrap() = replacement;
            let mut manifest = fixture.manifest.clone();
            manifest["issue_registry"] =
                write_pin(&fixture.root.join(format!("bad-{name}.json")), &registry);
            assert!(fixture.load(&manifest).is_err(), "{pointer}");
        }
    }

    #[tokio::test]
    async fn execution_layout_is_pinned_and_separate_from_disclosure_and_runtime() {
        use crate::native_execution_layout::NativeExecutionLayout;
        let fixture = Fixture::new();
        let task_pins = fixture.load(&fixture.manifest).unwrap();
        let names = [
            "repository",
            "operation_root",
            "workspace_root",
            "state_directory",
            "evidence_workspace_root",
            "commit_base_snapshot_parent",
            "commit_candidate_snapshot_parent",
            "candidate_parent_snapshot_directory",
            "candidate_snapshot_directory",
            "candidate_validation_workspace",
            "published_snapshot_directory",
            "published_validation_workspace",
        ];
        let mut roots = serde_json::Map::new();
        for name in names {
            let directory = fixture.root.join(name);
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            roots.insert(name.into(), json!(directory));
        }
        let manifest = json!({
            "version": 1,
            "task_id": fixture.task,
            "configuration_fingerprint": fixture.runtime.matches_task_policy(&fixture.bundle,fixture.task)
                .then(|| fixture.bundle.operator_configuration_fingerprint().iter().map(|x| format!("{x:02x}")).collect::<String>()).unwrap(),
            "runtime_pin_sha3": fixture.runtime.digest().iter().map(|x| format!("{x:02x}")).collect::<String>(),
            "task_pin_sha3": task_pins.digest().iter().map(|x| format!("{x:02x}")).collect::<String>(),
            "owner": "test-worker",
            "lease_ttl_seconds": 60,
            "roots": roots
        });
        let path = fixture.root.join("execution-layout.json");
        let load = |value: &Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            fs::write(&path, &bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            NativeExecutionLayout::load_operator_file(
                &path,
                Sha3_256::digest(&bytes).into(),
                &fixture.bundle,
                &fixture.runtime,
                &task_pins,
                fixture.task,
            )
        };
        let layout = load(&manifest).unwrap();
        assert_eq!(
            layout.roots().candidate_staging_directory(),
            fixture.root.join("state_directory")
        );
        assert_eq!(layout.owner(), "test-worker");
        assert_eq!(layout.lease_ttl(), std::time::Duration::from_secs(60));
        // No local runtime target was prepared. Static success is no live permit.
        assert!(
            layout
                .verify_live_local_boundaries(
                    &fixture.bundle,
                    &fixture.runtime,
                    &task_pins,
                    fixture.task
                )
                .is_err()
        );
        // An independently pinned execution intent still cannot pass the
        // private boundary while the live runtime directories are missing.
        // In particular no read of the absent intent file is attempted,
        // and no daemon or credentials are used.
        let intent_context = crate::native_run_intent::NativeRunIntentContext {
            bundle: &fixture.bundle,
            runtime: &fixture.runtime,
            task_pins: &task_pins,
            layout: &layout,
            task_id: fixture.task,
            mode: crate::run_preflight::RunMode::Run,
            expected_qualification_sha3: [7; 32],
        };
        assert!(matches!(
            crate::native_run_intent::NativeRunIntent::load_operator_file(
                &fixture.root.join("missing-intent.json"),
                [8; 32],
                &intent_context,
            ),
            Err(crate::native_run_intent::NativeRunIntentError::InvalidBoundary)
        ));
        // Full typed composition fails on missing live runtime directories
        // before any daemon observation. No model or credentials are involved.
        assert!(
            layout
                .prepare_full_native(
                    &fixture.bundle,
                    &fixture.runtime,
                    fixture.load(&fixture.manifest).unwrap(),
                    fixture.task
                )
                .await
                .is_err()
        );
        for (pointer, value) in [
            ("/task_pin_sha3", json!("00".repeat(32))),
            ("/task_id", json!(Uuid::new_v4())),
            (
                "/roots/repository",
                manifest["roots"]["state_directory"].clone(),
            ),
            (
                "/roots/repository",
                fixture.manifest["roles"]["plan"]["profile"].clone(),
            ),
            ("/roots/state_directory", json!(fixture.root)),
            ("/owner", json!("bad\nowner")),
            ("/lease_ttl_seconds", json!(0)),
        ] {
            let mut bad = manifest.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(load(&bad).is_err(), "{pointer}");
        }
        fs::set_permissions(
            fixture.root.join("state_directory"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(load(&manifest).is_err());
        fs::set_permissions(
            fixture.root.join("state_directory"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(load(&manifest).is_ok());
        assert!(
            NativeExecutionLayout::load_operator_file(
                &path,
                [0; 32],
                &fixture.bundle,
                &fixture.runtime,
                &task_pins,
                fixture.task
            )
            .is_err()
        );
        assert!(
            names
                .iter()
                .all(|name| fs::read_dir(fixture.root.join(name)).unwrap().count() == 0)
        );
    }

    #[test]
    fn operator_run_intent_checks_all_local_file_boundaries_without_qualification() {
        use crate::{
            native_execution_layout::NativeExecutionLayout,
            native_run_intent::{NativeRunIntent, NativeRunIntentContext, NativeRunIntentError},
            run_preflight::RunMode,
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        let mut fixture = Fixture::new_strict_runtime();
        let uid = crate::supervisor_lock::current_uid().unwrap();
        let private_dir = |path: &Path| {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        };
        let hex = |bytes: &[u8; 32]| bytes.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let mut runtime_manifest =
            crate::native_runtime_pins::tests::fixture(&fixture.bundle, fixture.task);
        runtime_manifest["host"]["uid"] = json!(uid);
        runtime_manifest["host"]["gid"] = json!(uid);
        let pin_root = fixture.root.join("operator-runtime-pins");
        private_dir(&pin_root);
        for name in [
            "nerdctl",
            "ctr",
            "tini",
            "containerd",
            "rootlesskit",
            "runc",
            "containerd-shim-runc-v2",
            "nsenter",
        ] {
            runtime_manifest["binaries"][name] =
                write_pin(&pin_root.join(name), &json!("not an executable"));
        }
        let seccomp = write_pin(&pin_root.join("seccomp.json"), &json!("not a profile"));
        let channels = fixture.root.join("runtime-channels");
        private_dir(&channels);
        for name in ["plan", "review", "inference", "apply", "validation"] {
            let work = fixture.root.join(format!("runtime-{name}"));
            private_dir(&work);
            for sub in ["home", "config", "data", "nerdctl-data"] {
                private_dir(&work.join(sub));
            }
            let config = work.join("nerdctl.toml");
            fs::write(&config, b"").unwrap();
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
            runtime_manifest["roles"][name]["work_root"] = json!(work);
            runtime_manifest["roles"][name]["template"] = write_pin(
                &pin_root.join(format!("{name}.json")),
                &json!("not an OCI template"),
            );
            runtime_manifest["roles"][name]["seccomp"] = seccomp.clone();
            if matches!(name, "plan" | "review" | "inference") {
                runtime_manifest["roles"][name]["channel_parent"] = json!(channels);
            }
        }
        // A metadata-only synthetic layout is not qualification. No OCI
        // template is executed, no binary is invoked, and no daemon exists.
        let bytes = serde_json::to_vec(&runtime_manifest).unwrap();
        fixture.runtime = NativeRuntimePins::parse(
            &bytes,
            Sha3_256::digest(&bytes).into(),
            &fixture.bundle,
            fixture.task,
        )
        .unwrap();
        fixture.manifest["runtime_pin_sha3"] = json!(hex(fixture.runtime.digest()));
        let task_pins = fixture.load(&fixture.manifest).unwrap();
        let mut roots = serde_json::Map::new();
        for name in [
            "repository",
            "operation_root",
            "workspace_root",
            "state_directory",
            "evidence_workspace_root",
            "commit_base_snapshot_parent",
            "commit_candidate_snapshot_parent",
            "candidate_parent_snapshot_directory",
            "candidate_snapshot_directory",
            "candidate_validation_workspace",
            "published_snapshot_directory",
            "published_validation_workspace",
        ] {
            let path = fixture.root.join(name);
            private_dir(&path);
            roots.insert(name.into(), json!(path));
        }
        let layout_value = json!({
            "version":1,"task_id":fixture.task,
            "configuration_fingerprint":hex(&fixture.bundle.operator_configuration_fingerprint()),
            "runtime_pin_sha3":hex(fixture.runtime.digest()),
            "task_pin_sha3":hex(task_pins.digest()),
            "owner":"local-intent-test","lease_ttl_seconds":60,
            "roots":roots
        });
        let layout_path = fixture.root.join("layout.json");
        let layout_pin = write_pin(&layout_path, &layout_value);
        let layout = NativeExecutionLayout::load_operator_file(
            &layout_path,
            decode_disclosure_hash(layout_pin["sha3_256"].as_str().unwrap()).unwrap(),
            &fixture.bundle,
            &fixture.runtime,
            &task_pins,
            fixture.task,
        )
        .unwrap();
        let context = NativeRunIntentContext {
            bundle: &fixture.bundle,
            runtime: &fixture.runtime,
            task_pins: &task_pins,
            layout: &layout,
            task_id: fixture.task,
            mode: RunMode::Run,
            expected_qualification_sha3: [9; 32],
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let intent_value = json!({
            "version":1,"purpose":"native_task_execution_intent","task_id":fixture.task.to_string(),
            "mode":"run","configuration_fingerprint":hex(&fixture.bundle.operator_configuration_fingerprint()),
            "runtime_pin_sha3":hex(fixture.runtime.digest()),"task_pin_sha3":hex(task_pins.digest()),
            "layout_pin_sha3":hex(layout.digest()),
            "native_target_fingerprint":hex(fixture.runtime.pinned_target_fingerprint()),
            "runtime_qualification_sha3":"09".repeat(32),"owner":"local-intent-test",
            "lease_ttl_seconds":60,"max_attempts":3,"max_runtime_seconds":600,"max_model_tokens":10000,
            "not_before_unix_seconds":now.saturating_sub(10),"expires_unix_seconds":now+1200
        });
        let intent_path = fixture.root.join("intent.json");
        let intent_pin = write_pin(&intent_path, &intent_value);
        let expected = decode_disclosure_hash(intent_pin["sha3_256"].as_str().unwrap()).unwrap();
        let intent = NativeRunIntent::load_operator_file(&intent_path, expected, &context).unwrap();
        assert_eq!(intent.task_id(), fixture.task);
        assert_eq!(intent.qualification_digest(), &[9; 32]);
        // A synthetic sticky ancestor reproduces the usual Linux /tmp
        // layout. Only our own fixture is chmod'ed; the production runtime
        // rule must refuse it and the actual host /tmp is never changed.
        fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o1777)).unwrap();
        let sticky_ancestor = crate::containerd_cli_transport::validate_private_layout(
            &fixture.root.join("runtime-plan"),
            uid,
        );
        let sticky_intent = NativeRunIntent::load_operator_file(&intent_path, expected, &context);
        fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(sticky_ancestor.is_err());
        assert!(matches!(
            sticky_intent,
            Err(NativeRunIntentError::InvalidBoundary)
        ));
        assert!(matches!(
            NativeRunIntent::load_operator_file(&intent_path, [5; 32], &context),
            Err(NativeRunIntentError::InvalidPin)
        ));
        for root in [
            "runtime-plan",
            "workspace_root",
            "codex-profile",
            "claude-gateway",
            "runtime-channels",
        ] {
            let bad = fixture.root.join(root).join("intent.json");
            write_pin(&bad, &intent_value);
            assert!(
                matches!(
                    NativeRunIntent::load_operator_file(&bad, expected, &context),
                    Err(NativeRunIntentError::InvalidBoundary)
                ),
                "{root}"
            );
        }

        // A static clock statement binds the exact intent without reading
        // wall time or treating the fixture boot identity as actual.
        use crate::native_run_intent::NativeClockStatementFilePins;
        let anchor_value = json!({
            "version":1,"purpose":"native_operator_utc_anchor",
            "task_id":fixture.task.to_string(),"mode":"run",
            "intent_sha3":hex(&expected),
            "target_sha3":hex(fixture.runtime.pinned_target_fingerprint()),
            "authority_sha3":hex(&[7;32]),"owner":layout.owner(),
            "sample":{"boot_id":Uuid::from_u128(88),"time_namespace_device":4,
                "time_namespace_inode":5,"boottime_before_ns":100_000_000_000u64,
                "monotonic_raw_ns":99_000_000_000u64,"boottime_after_ns":100_000_000_001u64},
            "utc_lower_unix_ns":1_200_000_000_000u64,"utc_upper_unix_ns":1_201_000_000_000u64,
        });
        let anchor_path = fixture.root.join("operator-clock-statement.json");
        let anchor_pin = write_pin(&anchor_path, &anchor_value);
        let anchor_sha3 = decode_disclosure_hash(anchor_pin["sha3_256"].as_str().unwrap()).unwrap();
        let clock_pins = NativeClockStatementFilePins {
            intent_sha3: expected,
            anchor_sha3,
            clock_authority_sha3: [7; 32],
        };
        let statement = NativeRunIntent::load_operator_clock_statement(
            &intent_path,
            &anchor_path,
            &clock_pins,
            &context,
        )
        .unwrap();
        assert_eq!(statement.anchor_digest(), &anchor_sha3);
        assert!(
            NativeRunIntent::load_operator_clock_statement(
                &intent_path,
                &intent_path,
                &clock_pins,
                &context,
            )
            .is_err()
        );
        let bad_anchor = fixture
            .root
            .join("workspace_root")
            .join("operator-clock-statement.json");
        write_pin(&bad_anchor, &anchor_value);
        assert!(matches!(
            NativeRunIntent::load_operator_clock_statement(
                &intent_path,
                &bad_anchor,
                &clock_pins,
                &context
            ),
            Err(NativeRunIntentError::InvalidBoundary)
        ));
        fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            NativeRunIntent::load_operator_clock_statement(
                &intent_path,
                &anchor_path,
                &clock_pins,
                &context,
            )
            .is_err()
        );
        fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o600)).unwrap();

        // A separate pair of matching static documents is not evidence
        // provenance or authority. Both stay outside every disclosed root.
        use crate::native_qualification_record::{
            NativeQualificationFileContext, NativeQualificationRecordError,
            StaticQualificationRecord, tests::independent_document_fixtures,
        };
        let (record_value, expected_pins_value) =
            independent_document_fixtures(&fixture.runtime, layout.owner());
        let record_path = fixture.root.join("qualification-record.json");
        let evidence_pins_path = fixture.root.join("qualification-expected-pins.json");
        let record_file = write_pin(&record_path, &record_value);
        let pins_file = write_pin(&evidence_pins_path, &expected_pins_value);
        let record_sha3 =
            decode_disclosure_hash(record_file["sha3_256"].as_str().unwrap()).unwrap();
        let evidence_pins_sha3 =
            decode_disclosure_hash(pins_file["sha3_256"].as_str().unwrap()).unwrap();
        let qualification_context = NativeQualificationFileContext {
            bundle: &fixture.bundle,
            runtime: &fixture.runtime,
            task_pins: &task_pins,
            layout: &layout,
            task_id: fixture.task,
            expected_record_sha3: record_sha3,
            expected_pins_sha3: evidence_pins_sha3,
        };
        let checked = StaticQualificationRecord::load_operator_files(
            &record_path,
            &evidence_pins_path,
            &qualification_context,
        )
        .unwrap();
        assert_eq!(checked.digest(), &record_sha3);
        assert!(matches!(
            StaticQualificationRecord::load_operator_files(
                &record_path,
                &record_path,
                &qualification_context
            ),
            Err(NativeQualificationRecordError::InvalidBoundary)
        ));
        for root in [
            "runtime-plan",
            "workspace_root",
            "codex-profile",
            "claude-gateway",
            "runtime-channels",
        ] {
            let bad = fixture
                .root
                .join(root)
                .join("qualification-expected-pins.json");
            write_pin(&bad, &expected_pins_value);
            assert!(
                matches!(
                    StaticQualificationRecord::load_operator_files(
                        &record_path,
                        &bad,
                        &qualification_context
                    ),
                    Err(NativeQualificationRecordError::InvalidBoundary)
                ),
                "{root}"
            );
        }

        use crate::native_static_preflight::{
            CheckedStaticNativePreflight, StaticNativeLiveContext, StaticNativePreflightContext,
            StaticNativePreflightError,
        };
        // Bind the SAME checked qualification digest to the SAME immutable
        // intent and clock statement, not four individually valid documents
        // from unrelated deployments.
        let mut composed_intent = intent_value.clone();
        composed_intent["runtime_qualification_sha3"] = json!(hex(&record_sha3));
        let composed_intent_path = fixture.root.join("composed-intent.json");
        let composed_intent_pin = write_pin(&composed_intent_path, &composed_intent);
        let mut composed_anchor = anchor_value.clone();
        composed_anchor["intent_sha3"] = composed_intent_pin["sha3_256"].clone();
        let composed_anchor_path = fixture.root.join("composed-clock-anchor.json");
        let composed_anchor_pin = write_pin(&composed_anchor_path, &composed_anchor);
        let preflight = json!({
            "version":1,"purpose":"native_static_preflight_manifest",
            "task_id":fixture.task.to_string(),"mode":"run",
            "configuration_fingerprint":hex(&fixture.bundle.operator_configuration_fingerprint()),
            "runtime_pin_sha3":hex(fixture.runtime.digest()),
            "task_pin_sha3":hex(task_pins.digest()),
            "layout_pin_sha3":hex(layout.digest()),
            "native_target_fingerprint":hex(fixture.runtime.pinned_target_fingerprint()),
            "owner":layout.owner(),
            "qualification_record":record_file,
            "qualification_expected_pins":pins_file,
            "intent":composed_intent_pin,
            "clock_statement":composed_anchor_pin,
            "clock_authority_sha3":hex(&[7;32]),
        });
        let preflight_path = fixture.root.join("static-preflight.json");
        let preflight_context = StaticNativePreflightContext {
            bundle: &fixture.bundle,
            runtime: &fixture.runtime,
            task_pins: &task_pins,
            layout: &layout,
            task_id: fixture.task,
            mode: RunMode::Run,
        };
        let load = |value: &Value| {
            let pin = write_pin(&preflight_path, value);
            let sha3 = decode_disclosure_hash(pin["sha3_256"].as_str().unwrap()).unwrap();
            CheckedStaticNativePreflight::load_operator_file(
                &preflight_path,
                sha3,
                &preflight_context,
            )
        };
        let composed = load(&preflight).unwrap();
        assert_eq!(composed.qualification_digest(), &record_sha3);
        let expected_anchor =
            decode_disclosure_hash(preflight["clock_statement"]["sha3_256"].as_str().unwrap())
                .unwrap();
        assert_eq!(composed.clock_statement_digest(), &expected_anchor);
        let preflight_sha3: [u8; 32] =
            Sha3_256::digest(serde_json::to_vec(&preflight).unwrap()).into();
        assert_eq!(composed.digest(), &preflight_sha3);

        // Both negative live handoffs must fail before reading the synthetic
        // daemon identity or initiating any socket observation.
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let live_context = |mode| StaticNativeLiveContext {
            bundle: &fixture.bundle,
            runtime: &fixture.runtime,
            task_pins: fixture.load(&fixture.manifest).unwrap(),
            layout: &layout,
            task_id: fixture.task,
            mode,
        };
        assert_eq!(
            executor.block_on(composed.check_live_read_only(live_context(RunMode::Resume))),
            Err(StaticNativePreflightError::LiveBindingMismatch)
        );
        let mut changed_anchor = composed_anchor.clone();
        changed_anchor["owner"] = json!("different-owner");
        write_pin(&composed_anchor_path, &changed_anchor);
        assert_eq!(
            executor.block_on(composed.check_live_read_only(live_context(RunMode::Run))),
            Err(StaticNativePreflightError::InvalidManifest)
        );
        write_pin(&composed_anchor_path, &composed_anchor);

        for (key, wrong) in [
            ("task_id", json!(Uuid::from_u128(100))),
            ("mode", json!("resume")),
            ("owner", json!("another-owner")),
            ("native_target_fingerprint", json!(hex(&[8; 32]))),
            ("configuration_fingerprint", json!(hex(&[8; 32]))),
            ("runtime_pin_sha3", json!(hex(&[8; 32]))),
            ("task_pin_sha3", json!(hex(&[8; 32]))),
            ("layout_pin_sha3", json!(hex(&[8; 32]))),
            ("execution_authorized", json!(true)),
        ] {
            let mut bad = preflight.clone();
            bad[key] = wrong;
            assert!(
                matches!(load(&bad), Err(StaticNativePreflightError::InvalidManifest)),
                "{key}"
            );
        }
        let mut bad = preflight.clone();
        bad["clock_statement"]["path"] = bad["intent"]["path"].clone();
        assert!(matches!(
            load(&bad),
            Err(StaticNativePreflightError::InvalidBoundary)
        ));
        let mut bad = preflight.clone();
        bad["clock_statement"]["sha3_256"] = bad["intent"]["sha3_256"].clone();
        assert!(matches!(
            load(&bad),
            Err(StaticNativePreflightError::InvalidManifest)
        ));
        let mut bad = preflight.clone();
        bad["intent"] = intent_pin.clone();
        assert!(matches!(
            load(&bad),
            Err(StaticNativePreflightError::ClockStatementMismatch)
        ));

        fs::set_permissions(&evidence_pins_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            StaticQualificationRecord::load_operator_files(
                &record_path,
                &evidence_pins_path,
                &qualification_context,
            )
            .is_err()
        );
        fs::set_permissions(&evidence_pins_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut changed = expected_pins_value;
        changed["owner"] = json!("different-owner");
        write_pin(&evidence_pins_path, &changed);
        assert!(
            StaticQualificationRecord::load_operator_files(
                &record_path,
                &evidence_pins_path,
                &qualification_context,
            )
            .is_err()
        );

        // The binary/profile files contain invalid bytes; even the separate
        // static runtime file checks do not pass. Intent is not qualification.
        assert!(fixture.runtime.verify_static_files().is_err());
    }

    #[test]
    fn independent_manifest_digest_and_task_cannot_be_replaced() {
        let fixture = Fixture::new();
        let path = fixture.root.join("manifest.json");
        let bytes = serde_json::to_vec(&fixture.manifest).unwrap();
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = Sha3_256::digest(&bytes).into();
        assert!(
            NativeTaskPins::load_operator_file(
                &path,
                [0; 32],
                &fixture.bundle,
                &fixture.runtime,
                fixture.task,
                &[]
            )
            .is_err()
        );
        let pins = NativeTaskPins::load_operator_file(
            &path,
            expected,
            &fixture.bundle,
            &fixture.runtime,
            fixture.task,
            &[],
        )
        .unwrap();
        assert!(
            pins.into_connected_inputs(&fixture.runtime, &fixture.bundle, Uuid::new_v4())
                .is_err()
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            NativeTaskPins::load_operator_file(
                &path,
                expected,
                &fixture.bundle,
                &fixture.runtime,
                fixture.task,
                &[]
            )
            .is_err()
        );
    }
}
