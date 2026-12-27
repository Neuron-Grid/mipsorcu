//! Static qualification-record validation. A matching independently supplied
//! pin checks the bytes and their binding, NOT evidence provenance, the
//! authority's signature, trusted UTC, a live target, or permission to run.
//! This type deliberately cannot be converted into an execution receipt or
//! authorization. The real composed runtime must separately verify those.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    native_execution_layout::NativeExecutionLayout,
    native_runtime_pins::NativeRuntimePins,
    native_task_pins::NativeTaskPins,
    policy::PolicyBundle,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
};

const MAX_RECORD_BYTES: usize = 64 * 1024;
const PURPOSE: &str = "native_runtime_qualification_record";
const PROOF_CLASS: &str = "closed_gate_test_only_v1";
const PIN_PURPOSE: &str = "native_runtime_qualification_expected_pins";
// V2 also requires the independently captured scope-independent rootless
// observation. A V1 record cannot silently claim this missing evidence.
const VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum QualificationRole {
    Apply,
    Inference,
    Plan,
    Review,
    Validation,
}

const ROLES: [QualificationRole; 5] = [
    QualificationRole::Apply,
    QualificationRole::Inference,
    QualificationRole::Plan,
    QualificationRole::Review,
    QualificationRole::Validation,
];

impl QualificationRole {
    fn closed_gate_exit(self) -> u8 {
        match self {
            Self::Validation => 125,
            _ => 1,
        }
    }
}

/// A separately selected expected role binding. These values must come from
/// an independently checked evidence channel, not the record being parsed,
/// provider output, task input, or a qualification record's own claims.
#[derive(Clone)]
pub struct RoleEvidencePin {
    pub role: QualificationRole,
    pub trial_deployment: Uuid,
    pub trial_target_fingerprint: [u8; 32],
    pub rootless_platform_observation_sha3: [u8; 32],
    pub operation_id: Uuid,
    pub image_manifest_sha256: [u8; 32],
    pub image_chain_id_sha256: [u8; 32],
    pub rendered_oci_sha3: [u8; 32],
    pub evidence_sha3: [u8; 32],
    pub observer_sha256: [u8; 32],
    /// Git object identifier, not an application authentication primitive.
    pub source_tree_oid: String,
}

/// Static context selected separately by the operator. These are expected
/// identifiers, not proof that the authority or platform has been qualified.
pub struct NativeQualificationContext<'a> {
    expected_record_sha3: [u8; 32],
    static_compatibility_profile_sha3: [u8; 32],
    platform_identity_sha3: [u8; 32],
    authority_descriptor_sha3: [u8; 32],
    production_deployment: Uuid,
    production_target_fingerprint: [u8; 32],
    owner: &'a str,
    expected_roles: &'a [RoleEvidencePin; 5],
}

impl<'a> NativeQualificationContext<'a> {
    /// Bind the static record to the actual separately pinned runtime
    /// manifest, not a target or image reported by the record. The owner
    /// must be selected from the independent execution layout. The
    /// authority descriptor and evidence pins still require independent
    /// provenance; this constructor performs no live observation.
    pub fn for_runtime(
        runtime: &NativeRuntimePins,
        owner: &'a str,
        expected_record_sha3: [u8; 32],
        platform_identity_sha3: [u8; 32],
        authority_descriptor_sha3: [u8; 32],
        expected_roles: &'a [RoleEvidencePin; 5],
    ) -> Result<Self, NativeQualificationRecordError> {
        let invalid = NativeQualificationRecordError::InvalidBinding;
        let images = runtime
            .qualification_image_manifest_digests()
            .map_err(|_| invalid)?;
        if !valid_owner(owner)
            || [
                expected_record_sha3,
                platform_identity_sha3,
                authority_descriptor_sha3,
            ]
            .contains(&[0; 32])
            || expected_roles
                .iter()
                .zip(ROLES)
                .zip(images)
                .any(|((pin, role), image)| pin.role != role || pin.image_manifest_sha256 != image)
        {
            return Err(invalid);
        }
        Ok(Self {
            expected_record_sha3,
            static_compatibility_profile_sha3: runtime
                .static_compatibility_profile_digest()
                .map_err(|_| invalid)?,
            platform_identity_sha3,
            authority_descriptor_sha3,
            production_deployment: runtime.qualification_deployment_id(),
            production_target_fingerprint: *runtime.pinned_target_fingerprint(),
            owner,
            expected_roles,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeQualificationRecordError {
    InvalidRecord,
    InvalidBoundary,
    InvalidBinding,
    IncompleteEvidenceClaims,
}
impl std::fmt::Display for NativeQualificationRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRecord => "invalid native static qualification record",
            Self::InvalidBoundary => "invalid native qualification operator file boundary",
            Self::InvalidBinding => "native static qualification binding mismatch",
            Self::IncompleteEvidenceClaims => "native static qualification claims are incomplete",
        })
    }
}
impl std::error::Error for NativeQualificationRecordError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    purpose: String,
    static_compatibility_profile_sha3: String,
    platform_identity_sha3: String,
    authority_descriptor_sha3: String,
    production_deployment: String,
    production_target_fingerprint: String,
    owner: String,
    roles: Vec<RoleManifest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleManifest {
    role: QualificationRole,
    proof_class: String,
    trial_deployment: String,
    trial_target_fingerprint: String,
    rootless_platform_observation_sha3: String,
    operation_id: String,
    platform_identity_sha3: String,
    image_manifest_sha256: String,
    image_chain_id_sha256: String,
    rendered_oci_sha3: String,
    evidence_sha3: String,
    observer_sha256: String,
    source_tree_oid: String,
    exit_status: u8,
    isolation_samples: u32,
    connection_accepts: u32,
    model_calls: u32,
    gate_released: bool,
    held_stop_proven: bool,
    clean_memory: bool,
    cleanup_exact: bool,
    test_namespace_disposed: bool,
    worker_receipt: bool,
    execution_authorized: bool,
}

/// Separate, independently selected operator pin document. It is deliberately
/// distinct from the qualification record and cannot be derived from its
/// claims during verification.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedPinManifest {
    version: u32,
    purpose: String,
    record_sha3: String,
    static_compatibility_profile_sha3: String,
    platform_identity_sha3: String,
    authority_descriptor_sha3: String,
    production_deployment: String,
    production_target_fingerprint: String,
    owner: String,
    roles: [ExpectedRolePin; 5],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedRolePin {
    role: QualificationRole,
    trial_deployment: String,
    trial_target_fingerprint: String,
    rootless_platform_observation_sha3: String,
    operation_id: String,
    image_manifest_sha256: String,
    image_chain_id_sha256: String,
    rendered_oci_sha3: String,
    evidence_sha3: String,
    observer_sha256: String,
    source_tree_oid: String,
}

fn nonzero_digest(value: &str) -> Result<[u8; 32], NativeQualificationRecordError> {
    decode_disclosure_hash(value)
        .ok()
        .filter(|value| *value != [0; 32])
        .ok_or(NativeQualificationRecordError::InvalidBinding)
}

fn canonical_uuid(value: &str) -> Result<Uuid, NativeQualificationRecordError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| matches_uuid(value, *id))
        .ok_or(NativeQualificationRecordError::InvalidBinding)
}

impl ExpectedRolePin {
    fn into_pin(self) -> Result<RoleEvidencePin, NativeQualificationRecordError> {
        if !valid_tree_oid(&self.source_tree_oid) {
            return Err(NativeQualificationRecordError::InvalidBinding);
        }
        Ok(RoleEvidencePin {
            role: self.role,
            trial_deployment: canonical_uuid(&self.trial_deployment)?,
            trial_target_fingerprint: nonzero_digest(&self.trial_target_fingerprint)?,
            rootless_platform_observation_sha3: nonzero_digest(
                &self.rootless_platform_observation_sha3,
            )?,
            operation_id: canonical_uuid(&self.operation_id)?,
            image_manifest_sha256: nonzero_digest(&self.image_manifest_sha256)?,
            image_chain_id_sha256: nonzero_digest(&self.image_chain_id_sha256)?,
            rendered_oci_sha3: nonzero_digest(&self.rendered_oci_sha3)?,
            evidence_sha3: nonzero_digest(&self.evidence_sha3)?,
            observer_sha256: nonzero_digest(&self.observer_sha256)?,
            source_tree_oid: self.source_tree_oid,
        })
    }
}

/// Static local inputs, including two independent command-line digests.
/// Matching bytes does not authenticate the origin of the pins or proof.
pub struct NativeQualificationFileContext<'a> {
    pub bundle: &'a PolicyBundle,
    pub runtime: &'a NativeRuntimePins,
    pub task_pins: &'a NativeTaskPins,
    pub layout: &'a NativeExecutionLayout,
    pub task_id: Uuid,
    pub expected_record_sha3: [u8; 32],
    pub expected_pins_sha3: [u8; 32],
}

struct ParsedExpectedPins {
    roles: [RoleEvidencePin; 5],
    platform: [u8; 32],
    authority: [u8; 32],
}

fn parse_independent_pins(
    bytes: &[u8],
    expected_pins_sha3: [u8; 32],
    expected_record_sha3: [u8; 32],
    runtime: &NativeRuntimePins,
    owner: &str,
) -> Result<ParsedExpectedPins, NativeQualificationRecordError> {
    use NativeQualificationRecordError::{InvalidBinding, InvalidRecord};
    if bytes.is_empty()
        || bytes.len() > MAX_RECORD_BYTES
        || expected_pins_sha3 == [0; 32]
        || expected_record_sha3 == [0; 32]
        || expected_pins_sha3 == expected_record_sha3
        || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_pins_sha3
    {
        return Err(InvalidRecord);
    }
    let pins: ExpectedPinManifest = serde_json::from_slice(bytes).map_err(|_| InvalidRecord)?;
    if pins.version != VERSION
        || pins.purpose != PIN_PURPOSE
        || !matches_digest(&pins.record_sha3, &expected_record_sha3)
        || !valid_owner(owner)
        || pins.owner != owner
        || !matches_uuid(
            &pins.production_deployment,
            runtime.qualification_deployment_id(),
        )
        || !matches_digest(
            &pins.production_target_fingerprint,
            runtime.pinned_target_fingerprint(),
        )
        || !matches_digest(
            &pins.static_compatibility_profile_sha3,
            &runtime
                .static_compatibility_profile_digest()
                .map_err(|_| InvalidBinding)?,
        )
    {
        return Err(InvalidBinding);
    }
    let platform = nonzero_digest(&pins.platform_identity_sha3)?;
    let authority = nonzero_digest(&pins.authority_descriptor_sha3)?;
    let role_pins: [RoleEvidencePin; 5] = pins
        .roles
        .into_iter()
        .map(ExpectedRolePin::into_pin)
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| InvalidBinding)?;
    Ok(ParsedExpectedPins {
        roles: role_pins,
        platform,
        authority,
    })
}

fn matches_digest(value: &str, expected: &[u8; 32]) -> bool {
    *expected != [0; 32] && decode_disclosure_hash(value).ok().as_ref() == Some(expected)
}
fn matches_uuid(value: &str, expected: Uuid) -> bool {
    !expected.is_nil() && expected.to_string() == value
}
fn valid_tree_oid(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}
fn valid_owner(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Only byte/binding-checked claims, never qualified authority. No gate,
/// provider, credential, task claim, or filesystem access is exposed here.
pub struct StaticQualificationRecord {
    digest: [u8; 32],
    static_profile: [u8; 32],
    production_target: [u8; 32],
    role_image_chains: [[u8; 32]; 5],
    rootless_platform_observation: [u8; 32],
}

impl StaticQualificationRecord {
    /// Load separate private pins and record files, checking both boundaries
    /// before and after reading; no provider, daemon, database, clock or
    /// credentials are consulted. This is still a static claims check.
    pub fn load_operator_files(
        record_path: &Path,
        pins_path: &Path,
        context: &NativeQualificationFileContext<'_>,
    ) -> Result<Self, NativeQualificationRecordError> {
        use NativeQualificationRecordError::{InvalidBoundary, InvalidRecord};
        if record_path == pins_path
            || !record_path.is_absolute()
            || !pins_path.is_absolute()
            || context.expected_record_sha3 == context.expected_pins_sha3
            || context.expected_pins_sha3 == [0; 32]
            || context.expected_record_sha3 == [0; 32]
        {
            return Err(InvalidBoundary);
        }
        let check_boundary = || {
            context
                .layout
                .verify_additional_operator_files(
                    context.bundle,
                    context.runtime,
                    context.task_pins,
                    context.task_id,
                    &[record_path, pins_path],
                )
                .map_err(|_| InvalidBoundary)
        };
        let read = |path| read_private_operator_file(path).map_err(|_| InvalidRecord);
        check_boundary()?;
        let pins_bytes = read(pins_path)?;
        let record_bytes = read(record_path)?;
        let pins = parse_independent_pins(
            &pins_bytes,
            context.expected_pins_sha3,
            context.expected_record_sha3,
            context.runtime,
            context.layout.owner(),
        )?;
        let static_context = NativeQualificationContext::for_runtime(
            context.runtime,
            context.layout.owner(),
            context.expected_record_sha3,
            pins.platform,
            pins.authority,
            &pins.roles,
        )?;
        let result = Self::parse(&record_bytes, &static_context)?;
        check_boundary()?;
        if read(pins_path)? != pins_bytes || read(record_path)? != record_bytes {
            return Err(InvalidRecord);
        }
        check_boundary()?;
        Ok(result)
    }

    pub fn parse(
        bytes: &[u8],
        context: &NativeQualificationContext<'_>,
    ) -> Result<Self, NativeQualificationRecordError> {
        use NativeQualificationRecordError::{
            IncompleteEvidenceClaims, InvalidBinding, InvalidRecord,
        };
        if bytes.is_empty()
            || bytes.len() > MAX_RECORD_BYTES
            || context.expected_record_sha3 == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != context.expected_record_sha3
        {
            return Err(InvalidRecord);
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| InvalidRecord)?;
        if manifest.version != VERSION || manifest.purpose != PURPOSE {
            return Err(InvalidRecord);
        }
        if !valid_owner(context.owner)
            || manifest.owner != context.owner
            || !matches_digest(
                &manifest.static_compatibility_profile_sha3,
                &context.static_compatibility_profile_sha3,
            )
            || !matches_digest(
                &manifest.platform_identity_sha3,
                &context.platform_identity_sha3,
            )
            || !matches_digest(
                &manifest.authority_descriptor_sha3,
                &context.authority_descriptor_sha3,
            )
            || !matches_uuid(
                &manifest.production_deployment,
                context.production_deployment,
            )
            || !matches_digest(
                &manifest.production_target_fingerprint,
                &context.production_target_fingerprint,
            )
        {
            return Err(InvalidBinding);
        }
        if manifest.roles.len() != ROLES.len() {
            return Err(IncompleteEvidenceClaims);
        }
        let mut evidence_digests = BTreeSet::new();
        let mut operation_ids = BTreeSet::new();
        let mut deployments = BTreeMap::new();
        let mut targets = BTreeMap::new();
        let mut image_chains = BTreeMap::new();
        // Require the same rootless daemon/process lifetime across the
        // five test-only role records. Restart or boot change needs new
        // evidence, not a rebinding of the old partial observations.
        let rootless_observation = context.expected_roles[0].rootless_platform_observation_sha3;
        if rootless_observation == [0; 32]
            || rootless_observation == context.platform_identity_sha3
            || rootless_observation == context.production_target_fingerprint
        {
            return Err(InvalidBinding);
        }
        for ((claim, expected), role) in
            manifest.roles.iter().zip(context.expected_roles).zip(ROLES)
        {
            // Multiple roles may be tested in one dedicated synthetic
            // namespace. Distinct scopes may not alias the same fingerprint.
            if claim.role != role
                || expected.role != role
                || expected.trial_deployment == context.production_deployment
                || expected.trial_target_fingerprint == context.production_target_fingerprint
                || expected.trial_target_fingerprint == rootless_observation
                || expected.rootless_platform_observation_sha3 != rootless_observation
                || !matches_digest(&claim.rootless_platform_observation_sha3, &rootless_observation)
                || !matches_uuid(&claim.trial_deployment, expected.trial_deployment)
                || !matches_digest(
                    &claim.trial_target_fingerprint,
                    &expected.trial_target_fingerprint,
                )
                || !matches_uuid(&claim.operation_id, expected.operation_id)
                || !matches_digest(
                    &claim.platform_identity_sha3,
                    &context.platform_identity_sha3,
                )
                || !matches_digest(
                    &claim.image_manifest_sha256,
                    &expected.image_manifest_sha256,
                )
                || !matches_digest(
                    &claim.image_chain_id_sha256,
                    &expected.image_chain_id_sha256,
                )
                || !matches_digest(&claim.rendered_oci_sha3, &expected.rendered_oci_sha3)
                || !matches_digest(&claim.evidence_sha3, &expected.evidence_sha3)
                || !matches_digest(&claim.observer_sha256, &expected.observer_sha256)
                || !valid_tree_oid(&expected.source_tree_oid)
                || claim.source_tree_oid != expected.source_tree_oid
                || !evidence_digests.insert(expected.evidence_sha3)
                || !operation_ids.insert(expected.operation_id)
                // The pinned platform manifest includes the image config
                // digest; equal manifests cannot have different ChainIDs.
                || image_chains
                    .insert(expected.image_manifest_sha256, expected.image_chain_id_sha256)
                    .is_some_and(|old| old != expected.image_chain_id_sha256)
                || deployments
                    .insert(expected.trial_deployment, expected.trial_target_fingerprint)
                    .is_some_and(|old| old != expected.trial_target_fingerprint)
                || targets
                    .insert(expected.trial_target_fingerprint, expected.trial_deployment)
                    .is_some_and(|old| old != expected.trial_deployment)
            {
                return Err(InvalidBinding);
            }
            // These flags are only claims bound to separately pinned
            // evidence. The parser does NOT decide that those claims are
            // true, nor permit a test-only receipt to authorize execution.
            if claim.proof_class != PROOF_CLASS
                || claim.exit_status != role.closed_gate_exit()
                || claim.isolation_samples != 2
                || claim.connection_accepts != 0
                || claim.model_calls != 0
                || claim.gate_released
                || !claim.held_stop_proven
                || !claim.clean_memory
                || !claim.cleanup_exact
                || !claim.test_namespace_disposed
                || claim.worker_receipt
                || claim.execution_authorized
            {
                return Err(IncompleteEvidenceClaims);
            }
        }
        Ok(Self {
            digest: context.expected_record_sha3,
            static_profile: context.static_compatibility_profile_sha3,
            production_target: context.production_target_fingerprint,
            role_image_chains: std::array::from_fn(|i| {
                context.expected_roles[i].image_chain_id_sha256
            }),
            rootless_platform_observation: rootless_observation,
        })
    }

    /// Independently pinned claim compared with a live read-only image
    /// observation. This does not authenticate the image bytes or evidence.
    pub(crate) fn check_observed_image_chain(
        &self,
        role: QualificationRole,
        chain: &crate::containerd_image::NativeImageChain,
    ) -> Result<(), NativeQualificationRecordError> {
        let index = ROLES
            .iter()
            .position(|candidate| *candidate == role)
            .ok_or(NativeQualificationRecordError::InvalidBinding)?;
        if !chain
            .leaf
            .strip_prefix("sha256:")
            .is_some_and(|value| matches_digest(value, &self.role_image_chains[index]))
        {
            return Err(NativeQualificationRecordError::InvalidBinding);
        }
        Ok(())
    }

    /// Partial rootless daemon/socket/namespace lifetime match only. Does
    /// not establish full platform identity or qualification authority.
    pub(crate) fn check_rootless_observation(
        &self,
        observed: &[u8; 32],
    ) -> Result<(), NativeQualificationRecordError> {
        if observed != &self.rootless_platform_observation {
            return Err(NativeQualificationRecordError::InvalidBinding);
        }
        Ok(())
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn static_compatibility_profile_digest(&self) -> &[u8; 32] {
        &self.static_profile
    }

    pub fn production_target_fingerprint(&self) -> &[u8; 32] {
        &self.production_target
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn pins() -> [RoleEvidencePin; 5] {
        std::array::from_fn(|index| {
            let n = u8::try_from(index).unwrap();
            let separate_validation = index == 4;
            RoleEvidencePin {
                role: ROLES[index],
                trial_deployment: Uuid::from_u128(if separate_validation { 12 } else { 11 }),
                trial_target_fingerprint: [if separate_validation { 12 } else { 11 }; 32],
                rootless_platform_observation_sha3: [13; 32],
                operation_id: Uuid::from_u128(100 + index as u128),
                image_manifest_sha256: [30 + n; 32],
                image_chain_id_sha256: [40 + n; 32],
                rendered_oci_sha3: [50 + n; 32],
                evidence_sha3: [60 + n; 32],
                observer_sha256: [70; 32],
                source_tree_oid: "a".repeat(40),
            }
        })
    }
    fn role_name(role: QualificationRole) -> &'static str {
        match role {
            QualificationRole::Apply => "apply",
            QualificationRole::Inference => "inference",
            QualificationRole::Plan => "plan",
            QualificationRole::Review => "review",
            QualificationRole::Validation => "validation",
        }
    }
    fn fixture(expected: &[RoleEvidencePin; 5]) -> Value {
        let roles: Vec<_> = expected
            .iter()
            .map(|pin| {
                json!({
                    "role": role_name(pin.role), "proof_class": PROOF_CLASS,
                    "trial_deployment":pin.trial_deployment.to_string(),
                    "trial_target_fingerprint":hex(&pin.trial_target_fingerprint),
                    "rootless_platform_observation_sha3":hex(&pin.rootless_platform_observation_sha3),
                    "operation_id":pin.operation_id.to_string(),
                    "platform_identity_sha3":hex(&[2;32]),
                    "image_manifest_sha256":hex(&pin.image_manifest_sha256),
                    "image_chain_id_sha256":hex(&pin.image_chain_id_sha256),
                    "rendered_oci_sha3":hex(&pin.rendered_oci_sha3),
                    "evidence_sha3":hex(&pin.evidence_sha3),
                    "observer_sha256":hex(&pin.observer_sha256),
                    "source_tree_oid":pin.source_tree_oid,
                    "exit_status":pin.role.closed_gate_exit(),
                    "isolation_samples":2,"connection_accepts":0,"model_calls":0,
                    "gate_released":false,"held_stop_proven":true,"clean_memory":true,
                    "cleanup_exact":true,"test_namespace_disposed":true,
                    "worker_receipt":false,"execution_authorized":false,
                })
            })
            .collect();
        json!({
            "version":VERSION,"purpose":PURPOSE,
            "static_compatibility_profile_sha3":hex(&[1;32]),
            "platform_identity_sha3":hex(&[2;32]),
            "authority_descriptor_sha3":hex(&[3;32]),
            "production_deployment":Uuid::from_u128(99).to_string(),
            "production_target_fingerprint":hex(&[9;32]),
            "owner":"fixture-owner","roles":roles,
        })
    }
    fn context<'a>(
        bytes: &[u8],
        roles: &'a [RoleEvidencePin; 5],
    ) -> NativeQualificationContext<'a> {
        NativeQualificationContext {
            expected_record_sha3: Sha3_256::digest(bytes).into(),
            static_compatibility_profile_sha3: [1; 32],
            platform_identity_sha3: [2; 32],
            authority_descriptor_sha3: [3; 32],
            production_deployment: Uuid::from_u128(99),
            production_target_fingerprint: [9; 32],
            owner: "fixture-owner",
            expected_roles: roles,
        }
    }
    fn parse_fixture(
        value: &Value,
        roles: &[RoleEvidencePin; 5],
    ) -> Result<StaticQualificationRecord, NativeQualificationRecordError> {
        let bytes = serde_json::to_vec(value).unwrap();
        StaticQualificationRecord::parse(&bytes, &context(&bytes, roles))
    }

    pub(crate) fn independent_document_fixtures(
        runtime: &NativeRuntimePins,
        owner: &str,
    ) -> (Value, Value) {
        let mut expected = pins();
        let mut chains = BTreeMap::new();
        for (pin, image) in expected
            .iter_mut()
            .zip(runtime.qualification_image_manifest_digests().unwrap())
        {
            pin.image_manifest_sha256 = image;
            pin.image_chain_id_sha256 = *chains.entry(image).or_insert(pin.image_chain_id_sha256);
        }
        let mut record = fixture(&expected);
        record["static_compatibility_profile_sha3"] =
            json!(hex(&runtime.static_compatibility_profile_digest().unwrap()));
        record["production_deployment"] = json!(runtime.qualification_deployment_id().to_string());
        record["production_target_fingerprint"] = json!(hex(runtime.pinned_target_fingerprint()));
        record["owner"] = json!(owner);
        let roles: Vec<_> = expected
            .iter()
            .map(|pin| {
                json!({
                    "role": role_name(pin.role),
                    "trial_deployment": pin.trial_deployment.to_string(),
                    "trial_target_fingerprint": hex(&pin.trial_target_fingerprint),
                    "rootless_platform_observation_sha3": hex(&pin.rootless_platform_observation_sha3),
                    "operation_id": pin.operation_id.to_string(),
                    "image_manifest_sha256": hex(&pin.image_manifest_sha256),
                    "image_chain_id_sha256": hex(&pin.image_chain_id_sha256),
                    "rendered_oci_sha3": hex(&pin.rendered_oci_sha3),
                    "evidence_sha3": hex(&pin.evidence_sha3),
                    "observer_sha256": hex(&pin.observer_sha256),
                    "source_tree_oid": pin.source_tree_oid,
                })
            })
            .collect();
        let expected_pins = json!({
            "version":VERSION,
            "purpose": PIN_PURPOSE,
            "record_sha3": hex(&Sha3_256::digest(serde_json::to_vec(&record).unwrap()).into()),
            "static_compatibility_profile_sha3": record["static_compatibility_profile_sha3"],
            "production_deployment": record["production_deployment"],
            "production_target_fingerprint": record["production_target_fingerprint"],
            "platform_identity_sha3": record["platform_identity_sha3"],
            "authority_descriptor_sha3": record["authority_descriptor_sha3"],
            "owner":owner,
            "roles":roles,
        });
        (record, expected_pins)
    }

    #[test]
    fn independent_expected_pins_require_exact_record_role_bindings_and_schema() {
        let bundle = crate::native_runtime_pins::tests::policy();
        let task = Uuid::from_u128(51);
        let value = crate::native_runtime_pins::tests::fixture(&bundle, task);
        let raw = serde_json::to_vec(&value).unwrap();
        let runtime =
            NativeRuntimePins::parse(&raw, Sha3_256::digest(&raw).into(), &bundle, task).unwrap();
        let owner = "fixture-owner";
        let (record, pins) = independent_document_fixtures(&runtime, owner);
        let raw = serde_json::to_vec(&record).unwrap();
        let record_digest = Sha3_256::digest(&raw).into();
        let check = |pin_value: &Value| {
            let bytes = serde_json::to_vec(pin_value).unwrap();
            let selected = parse_independent_pins(
                &bytes,
                Sha3_256::digest(&bytes).into(),
                record_digest,
                &runtime,
                owner,
            )?;
            let context = NativeQualificationContext::for_runtime(
                &runtime,
                owner,
                record_digest,
                selected.platform,
                selected.authority,
                &selected.roles,
            )?;
            StaticQualificationRecord::parse(&raw, &context)
        };
        assert!(check(&pins).is_ok());
        for (field, wrong) in [
            ("version", json!(1)),
            ("purpose", json!(PURPOSE)),
            ("record_sha3", json!(hex(&[9; 32]))),
            ("static_compatibility_profile_sha3", json!(hex(&[9; 32]))),
            ("production_target_fingerprint", json!(hex(&[9; 32]))),
            ("production_deployment", json!(Uuid::nil().to_string())),
            ("platform_identity_sha3", json!(hex(&[0; 32]))),
            ("authority_descriptor_sha3", json!(hex(&[0; 32]))),
            ("owner", json!("other-owner")),
            ("execution_authorized", json!(true)),
        ] {
            let mut bad = pins.clone();
            bad[field] = wrong;
            assert!(check(&bad).is_err(), "{field}");
        }
        for (field, wrong) in [
            ("role", json!("review")),
            ("operation_id", json!(Uuid::nil().to_string())),
            (
                "trial_deployment",
                json!("00000000000000000000000000000011"),
            ),
            ("image_manifest_sha256", json!(hex(&[9; 32]))),
            ("image_chain_id_sha256", json!(hex(&[9; 32]))),
            ("trial_target_fingerprint", json!(hex(&[9; 32]))),
            ("rootless_platform_observation_sha3", json!(hex(&[9; 32]))),
            ("rendered_oci_sha3", json!(hex(&[9; 32]))),
            ("evidence_sha3", json!(hex(&[9; 32]))),
            ("observer_sha256", json!(hex(&[9; 32]))),
            ("source_tree_oid", json!("A".repeat(40))),
            ("held_stop_proven", json!(true)),
        ] {
            let mut bad = pins.clone();
            bad["roles"][0][field] = wrong;
            assert!(check(&bad).is_err(), "{field}");
        }
        let mut bad = pins.clone();
        bad["roles"].as_array_mut().unwrap().pop();
        assert!(check(&bad).is_err());
        let mut bad = pins.clone();
        bad["roles"].as_array_mut().unwrap().swap(0, 1);
        assert!(check(&bad).is_err());
        let pin_bytes = serde_json::to_vec(&pins).unwrap();
        assert!(
            parse_independent_pins(&pin_bytes, [9; 32], record_digest, &runtime, owner).is_err()
        );
        assert!(
            parse_independent_pins(&pin_bytes, record_digest, record_digest, &runtime, owner)
                .is_err()
        );
        let text = String::from_utf8(pin_bytes).unwrap();
        let duplicate = format!("{},\"version\":1}}", &text[..text.len() - 1]);
        let bytes = duplicate.as_bytes();
        assert!(
            parse_independent_pins(
                bytes,
                Sha3_256::digest(bytes).into(),
                record_digest,
                &runtime,
                owner
            )
            .is_err()
        );
    }

    #[test]
    fn context_uses_pinned_runtime_images_and_deployment_not_evidence_claims() {
        let bundle = crate::native_runtime_pins::tests::policy();
        let task = Uuid::from_u128(50);
        let value = crate::native_runtime_pins::tests::fixture(&bundle, task);
        let raw = serde_json::to_vec(&value).unwrap();
        let runtime =
            NativeRuntimePins::parse(&raw, Sha3_256::digest(&raw).into(), &bundle, task).unwrap();
        let mut expected = pins();
        let mut chains = BTreeMap::new();
        for (pin, image) in expected
            .iter_mut()
            .zip(runtime.qualification_image_manifest_digests().unwrap())
        {
            pin.image_manifest_sha256 = image;
            pin.image_chain_id_sha256 = *chains.entry(image).or_insert(pin.image_chain_id_sha256);
        }
        let context = NativeQualificationContext::for_runtime(
            &runtime,
            "fixture-owner",
            [1; 32],
            [2; 32],
            [3; 32],
            &expected,
        )
        .unwrap();
        assert_eq!(
            context.production_deployment,
            runtime.qualification_deployment_id()
        );
        assert_eq!(
            &context.production_target_fingerprint,
            runtime.pinned_target_fingerprint()
        );
        assert_eq!(
            context.static_compatibility_profile_sha3,
            runtime.static_compatibility_profile_digest().unwrap()
        );
        expected[0].image_manifest_sha256 = [255; 32];
        assert!(
            NativeQualificationContext::for_runtime(
                &runtime,
                "fixture-owner",
                [1; 32],
                [2; 32],
                [3; 32],
                &expected
            )
            .is_err()
        );
        assert!(
            NativeQualificationContext::for_runtime(
                &runtime,
                "fixture-owner",
                [1; 32],
                [0; 32],
                [3; 32],
                &expected
            )
            .is_err()
        );
    }

    #[test]
    fn static_record_binds_independent_five_role_pins_but_is_not_authority() {
        let expected = pins();
        let value = fixture(&expected);
        let bytes = serde_json::to_vec(&value).unwrap();
        let mut context = context(&bytes, &expected);
        let record = StaticQualificationRecord::parse(&bytes, &context).unwrap();
        assert_eq!(record.digest(), &context.expected_record_sha3);
        assert_eq!(record.static_compatibility_profile_digest(), &[1; 32]);
        assert_eq!(record.production_target_fingerprint(), &[9; 32]);
        context.expected_record_sha3 = [0; 32];
        assert!(StaticQualificationRecord::parse(&bytes, &context).is_err());
        context.expected_record_sha3 = Sha3_256::digest(&bytes).into();
        context.authority_descriptor_sha3 = [99; 32];
        assert!(StaticQualificationRecord::parse(&bytes, &context).is_err());
    }

    #[test]
    fn v2_role_observations_bind_same_rootless_lifetime_and_reject_v1() {
        let expected = pins();
        let value = fixture(&expected);
        let record = parse_fixture(&value, &expected).unwrap();
        assert!(record.check_rootless_observation(&[13; 32]).is_ok());
        for changed in [[0; 32], [14; 32], [11; 32], [9; 32], [2; 32]] {
            assert!(record.check_rootless_observation(&changed).is_err());
        }
        let mut old = value.clone();
        old["version"] = json!(1);
        assert!(parse_fixture(&old, &expected).is_err());
        let mut missing = value.clone();
        missing["roles"][0]
            .as_object_mut()
            .unwrap()
            .remove("rootless_platform_observation_sha3");
        assert!(parse_fixture(&missing, &expected).is_err());
        let mut contradictory = pins();
        contradictory[4].rootless_platform_observation_sha3 = [14; 32];
        assert!(parse_fixture(&fixture(&contradictory), &contradictory).is_err());
        for invalid in [[0; 32], [11; 32], [9; 32], [2; 32]] {
            let mut aliased = pins();
            for pin in &mut aliased {
                pin.rootless_platform_observation_sha3 = invalid;
            }
            assert!(parse_fixture(&fixture(&aliased), &aliased).is_err());
        }
        let mut wrong = value;
        wrong["roles"][4]["rootless_platform_observation_sha3"] = json!(hex(&[14; 32]));
        assert!(parse_fixture(&wrong, &expected).is_err());
    }

    #[test]
    fn role_image_chain_claims_reject_conflicting_manifest_and_live_observations() {
        use crate::containerd_image::NativeImageChain;
        let mut expected = pins();
        expected[2].image_manifest_sha256 = expected[1].image_manifest_sha256;
        assert!(parse_fixture(&fixture(&expected), &expected).is_err());
        expected[2].image_chain_id_sha256 = expected[1].image_chain_id_sha256;
        let record = parse_fixture(&fixture(&expected), &expected).unwrap();
        for pin in &expected {
            let matching = NativeImageChain {
                leaf: format!("sha256:{}", hex(&pin.image_chain_id_sha256)),
                parent: None,
            };
            assert!(
                record
                    .check_observed_image_chain(pin.role, &matching)
                    .is_ok()
            );
            for wrong in [
                format!("sha256:{}", hex(&[255; 32])),
                format!("sha3:{}", hex(&pin.image_chain_id_sha256)),
                hex(&pin.image_chain_id_sha256),
            ] {
                let wrong = NativeImageChain {
                    leaf: wrong,
                    parent: None,
                };
                assert!(record.check_observed_image_chain(pin.role, &wrong).is_err());
            }
        }
        let apply = NativeImageChain {
            leaf: format!("sha256:{}", hex(&expected[0].image_chain_id_sha256)),
            parent: None,
        };
        assert!(
            record
                .check_observed_image_chain(QualificationRole::Validation, &apply)
                .is_err()
        );
        // Different manifests may validly reference identical ordered DiffIDs.
        expected[3].image_chain_id_sha256 = expected[0].image_chain_id_sha256;
        assert!(parse_fixture(&fixture(&expected), &expected).is_ok());
    }

    #[test]
    fn static_record_rejects_missing_validation_and_cross_role_or_target_reuse() {
        let expected = pins();
        let mut value = fixture(&expected);
        value["roles"].as_array_mut().unwrap().pop();
        assert!(parse_fixture(&value, &expected).is_err());
        let mut value = fixture(&expected);
        value["roles"].as_array_mut().unwrap().swap(0, 1);
        assert!(parse_fixture(&value, &expected).is_err());
        let mut bad = pins();
        bad[1].operation_id = bad[0].operation_id;
        assert!(parse_fixture(&fixture(&bad), &bad).is_err());
        let mut reused = pins();
        reused[1].evidence_sha3 = reused[0].evidence_sha3;
        assert!(parse_fixture(&fixture(&reused), &reused).is_err());
        let mut wrong = pins();
        wrong[0].trial_deployment = Uuid::from_u128(99);
        assert!(parse_fixture(&fixture(&wrong), &wrong).is_err());
        let mut wrong = pins();
        wrong[0].trial_target_fingerprint = [9; 32];
        assert!(parse_fixture(&fixture(&wrong), &wrong).is_err());
        let mut aliased = pins();
        aliased[4].trial_target_fingerprint = aliased[0].trial_target_fingerprint;
        assert!(parse_fixture(&fixture(&aliased), &aliased).is_err());
        let mut aliased = pins();
        aliased[1].trial_target_fingerprint = [77; 32];
        assert!(parse_fixture(&fixture(&aliased), &aliased).is_err());
    }

    #[test]
    fn static_hash_match_does_not_replace_complete_test_only_claims() {
        let expected = pins();
        for (field, bad) in [
            ("proof_class", json!("production")),
            ("gate_released", json!(true)),
            ("execution_authorized", json!(true)),
            ("worker_receipt", json!(true)),
            ("connection_accepts", json!(1)),
            ("model_calls", json!(1)),
            ("isolation_samples", json!(1)),
            ("held_stop_proven", json!(false)),
            ("clean_memory", json!(false)),
            ("cleanup_exact", json!(false)),
            ("test_namespace_disposed", json!(false)),
            ("exit_status", json!(0)),
            ("evidence_sha3", json!("00".repeat(32))),
            ("rendered_oci_sha3", json!("ab".repeat(32))),
            ("observer_sha256", json!("cd".repeat(32))),
            ("source_tree_oid", json!("B".repeat(40))),
            ("image_manifest_sha256", json!("ff".repeat(32))),
            ("image_chain_id_sha256", json!("ff".repeat(32))),
        ] {
            let mut value = fixture(&expected);
            value["roles"][0][field] = bad;
            assert!(parse_fixture(&value, &expected).is_err(), "{field}");
        }
        let mut value = fixture(&expected);
        value["roles"][4]["exit_status"] = json!(1);
        assert!(parse_fixture(&value, &expected).is_err());
        let mut value = fixture(&expected);
        value["runtime_qualified"] = json!(true);
        assert!(parse_fixture(&value, &expected).is_err());
        let mut value = fixture(&expected);
        value["roles"][0]["approved"] = json!(true);
        assert!(parse_fixture(&value, &expected).is_err());
    }

    #[test]
    fn static_record_refuses_duplicate_json_and_wrong_platform_or_owner() {
        let expected = pins();
        let value = fixture(&expected);
        let raw = serde_json::to_string(&value).unwrap();
        let duplicate = format!("{},\"version\":1}}", &raw[..raw.len() - 1]);
        let bytes = duplicate.as_bytes();
        assert!(StaticQualificationRecord::parse(bytes, &context(bytes, &expected)).is_err());
        for (field, wrong) in [
            ("platform_identity_sha3", json!(hex(&[8; 32]))),
            ("production_target_fingerprint", json!(hex(&[8; 32]))),
            ("static_compatibility_profile_sha3", json!(hex(&[8; 32]))),
            ("authority_descriptor_sha3", json!(hex(&[8; 32]))),
            ("owner", json!("different-owner")),
        ] {
            let mut bad = value.clone();
            bad[field] = wrong;
            assert!(parse_fixture(&bad, &expected).is_err());
        }
    }
}
