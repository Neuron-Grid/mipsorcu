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
    native_runtime_pins::{DirectoryIdentity, FilePin, NativeRuntimePins, absolute_clean, overlap},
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
        if !distinct_route_identities(&identities) {
            return Err(InvalidBoundary);
        }
        Ok(Self {
            digest: expected_sha3,
            task_id,
            runtime_pin_digest: *runtime.digest(),
            policy_fingerprint: fingerprint,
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
        self.verify_runtime_disjoint(&directories)?;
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
        self.verify_runtime_disjoint(&directories)?;
        let routes = self.into_connected_inputs(runtime, bundle, task_id)?;
        Ok(PreparedNativeRuntimeAndRoutes { runtimes, routes })
    }

    fn verify_runtime_disjoint(
        &self,
        directories: &[DirectoryIdentity],
    ) -> Result<(), NativeTaskPinError> {
        let paths: Vec<&Path> = directories.iter().map(|entry| entry.0.as_path()).collect();
        for route in [
            &self.inference_route,
            &self.read_roles[0].route,
            &self.read_roles[1].route,
        ] {
            route
                .verify_profile(&paths)
                .map_err(|_| NativeTaskPinError::InvalidBoundary)?;
            let profile = route.profile_identity();
            let gateway = route
                .gateway_identity()
                .ok_or(NativeTaskPinError::InvalidBoundary)?;
            if directories
                .iter()
                .any(|entry| entry.1 == profile || entry.1 == gateway)
            {
                return Err(NativeTaskPinError::InvalidBoundary);
            }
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
            let root = std::env::temp_dir().join(format!("mipsorcu-task-pin-{}", Uuid::new_v4()));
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
