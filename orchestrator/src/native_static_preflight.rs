//! Composition of independently pinned private native preflight documents.
//! A successful read matches claims and boundaries only. It does not verify
//! provenance, trusted UTC, effective runtime isolation, or permission to
//! claim a lease, use credentials, start a gateway, or execute any worker.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    native_clock_anchor::{CheckedOperatorClockWindow, NativeClockAnchorError},
    native_execution_layout::{NativeExecutionLayout, PreparedNativeBinding},
    native_qualification_record::{NativeQualificationFileContext, StaticQualificationRecord},
    native_run_intent::{
        BoundOperatorClockStatement, NativeClockStatementFilePins, NativeRunIntent,
        NativeRunIntentContext,
    },
    native_runtime_pins::{NativeRuntimePins, absolute_clean},
    native_task_pins::NativeTaskPins,
    policy::PolicyBundle,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
    run_preflight::RunMode,
};

const MAX_MANIFEST_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaticNativePreflightError {
    InvalidManifest,
    InvalidBoundary,
    QualificationClaimsMismatch,
    ClockStatementMismatch,
    LiveBindingMismatch,
}
impl std::fmt::Display for StaticNativePreflightError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidManifest => "native static preflight manifest is invalid",
            Self::InvalidBoundary => "native static preflight file boundary is invalid",
            Self::QualificationClaimsMismatch => {
                "native static preflight qualification claims mismatch"
            }
            Self::ClockStatementMismatch => "native static preflight clock statement mismatch",
            Self::LiveBindingMismatch => "native static preflight live target or binding mismatch",
        })
    }
}
impl std::error::Error for StaticNativePreflightError {}

pub struct StaticNativePreflightContext<'a> {
    pub bundle: &'a PolicyBundle,
    pub runtime: &'a NativeRuntimePins,
    pub task_pins: &'a NativeTaskPins,
    pub layout: &'a NativeExecutionLayout,
    pub task_id: Uuid,
    pub mode: RunMode,
}

/// Parameters for explicitly selected read-only local target observation.
/// No credentials, DB, gateway, or model are present.
pub struct StaticNativeLiveContext<'a> {
    pub bundle: &'a PolicyBundle,
    pub runtime: &'a NativeRuntimePins,
    pub task_pins: NativeTaskPins,
    pub layout: &'a NativeExecutionLayout,
    pub task_id: Uuid,
    pub mode: RunMode,
}

fn expected_binding(context: &StaticNativePreflightContext<'_>) -> PreparedNativeBinding {
    let policy = context.bundle.task_policy();
    PreparedNativeBinding {
        task_id: context.task_id,
        configuration_fingerprint: context.bundle.operator_configuration_fingerprint(),
        runtime_pin_digest: *context.runtime.digest(),
        task_pin_digest: *context.task_pins.digest(),
        layout_pin_digest: *context.layout.digest(),
        target_fingerprint: *context.runtime.pinned_target_fingerprint(),
        owner: context.layout.owner().to_owned(),
        lease_ttl: context.layout.lease_ttl(),
        max_attempts: policy.max_attempts,
        max_runtime: policy.max_runtime,
        max_model_tokens: policy.max_model_tokens,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePin {
    path: PathBuf,
    sha3_256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    purpose: String,
    task_id: String,
    mode: String,
    configuration_fingerprint: String,
    runtime_pin_sha3: String,
    task_pin_sha3: String,
    layout_pin_sha3: String,
    native_target_fingerprint: String,
    owner: String,
    qualification_record: FilePin,
    qualification_expected_pins: FilePin,
    intent: FilePin,
    clock_statement: FilePin,
    clock_authority_sha3: String,
}

struct CheckedFile {
    path: PathBuf,
    sha3: [u8; 32],
}
impl FilePin {
    fn check(self) -> Result<CheckedFile, StaticNativePreflightError> {
        if !absolute_clean(&self.path) {
            return Err(StaticNativePreflightError::InvalidBoundary);
        }
        Ok(CheckedFile {
            path: self.path,
            sha3: digest(&self.sha3_256)?,
        })
    }
}
struct CheckedManifest {
    qualification_record: CheckedFile,
    qualification_expected_pins: CheckedFile,
    intent: CheckedFile,
    clock_statement: CheckedFile,
    clock_authority: [u8; 32],
}
impl CheckedManifest {
    fn files(&self) -> [&CheckedFile; 4] {
        [
            &self.qualification_record,
            &self.qualification_expected_pins,
            &self.intent,
            &self.clock_statement,
        ]
    }
}

fn digest(text: &str) -> Result<[u8; 32], StaticNativePreflightError> {
    decode_disclosure_hash(text)
        .ok()
        .filter(|value| *value != [0; 32])
        .ok_or(StaticNativePreflightError::InvalidManifest)
}
fn matches(text: &str, expected: &[u8; 32]) -> bool {
    digest(text).ok().as_ref() == Some(expected)
}
fn check_manifest(
    raw: &[u8],
    path: &Path,
    expected: [u8; 32],
    context: &StaticNativePreflightContext<'_>,
) -> Result<CheckedManifest, StaticNativePreflightError> {
    use StaticNativePreflightError::{InvalidBoundary, InvalidManifest};
    if raw.is_empty()
        || raw.len() > MAX_MANIFEST_BYTES
        || expected == [0; 32]
        || <[u8; 32]>::from(Sha3_256::digest(raw)) != expected
        || context.task_id.is_nil()
    {
        return Err(InvalidManifest);
    }
    let manifest: Manifest = serde_json::from_slice(raw).map_err(|_| InvalidManifest)?;
    if manifest.version != 1
        || manifest.purpose != "native_static_preflight_manifest"
        || manifest.task_id != context.task_id.to_string()
        || manifest.mode
            != match context.mode {
                RunMode::Run => "run",
                RunMode::Resume => "resume",
            }
        || !matches(
            &manifest.configuration_fingerprint,
            &context.bundle.operator_configuration_fingerprint(),
        )
        || !matches(&manifest.runtime_pin_sha3, context.runtime.digest())
        || !matches(&manifest.task_pin_sha3, context.task_pins.digest())
        || !matches(&manifest.layout_pin_sha3, context.layout.digest())
        || !matches(
            &manifest.native_target_fingerprint,
            context.runtime.pinned_target_fingerprint(),
        )
        || manifest.owner != context.layout.owner()
    {
        return Err(InvalidManifest);
    }
    let checked = CheckedManifest {
        qualification_record: manifest.qualification_record.check()?,
        qualification_expected_pins: manifest.qualification_expected_pins.check()?,
        intent: manifest.intent.check()?,
        clock_statement: manifest.clock_statement.check()?,
        clock_authority: digest(&manifest.clock_authority_sha3)?,
    };
    let mut paths = BTreeSet::from([path]);
    let mut hashes = BTreeSet::from([expected, checked.clock_authority]);
    if hashes.len() != 2 {
        return Err(InvalidManifest);
    }
    for file in checked.files() {
        if !paths.insert(file.path.as_path()) {
            return Err(InvalidBoundary);
        }
        if !hashes.insert(file.sha3) {
            return Err(InvalidManifest);
        }
    }
    Ok(checked)
}

/// Static composition only. This is explicitly not a runtime qualification
/// or authority object and has no production handoff method.
pub struct CheckedStaticNativePreflight {
    digest: [u8; 32],
    qualification: StaticQualificationRecord,
    clock_statement: BoundOperatorClockStatement,
    binding: PreparedNativeBinding,
    mode: RunMode,
    documents: Vec<CheckedFile>,
}
impl CheckedStaticNativePreflight {
    pub fn load_operator_file(
        path: &Path,
        expected: [u8; 32],
        context: &StaticNativePreflightContext<'_>,
    ) -> Result<Self, StaticNativePreflightError> {
        use StaticNativePreflightError::{
            ClockStatementMismatch, InvalidBoundary, InvalidManifest, QualificationClaimsMismatch,
        };
        let verify = |files: &[&Path]| {
            context
                .layout
                .verify_additional_operator_files(
                    context.bundle,
                    context.runtime,
                    context.task_pins,
                    context.task_id,
                    files,
                )
                .map_err(|_| InvalidBoundary)
        };
        let read = |file| read_private_operator_file(file).map_err(|_| InvalidManifest);
        if !absolute_clean(path) || expected == [0; 32] {
            return Err(InvalidManifest);
        }
        verify(&[path])?;
        let raw = read(path)?;
        let pins = check_manifest(&raw, path, expected, context)?;
        let mut paths = vec![path];
        paths.extend(pins.files().into_iter().map(|file| file.path.as_path()));
        verify(&paths)?;
        let qual_context = NativeQualificationFileContext {
            bundle: context.bundle,
            runtime: context.runtime,
            task_pins: context.task_pins,
            layout: context.layout,
            task_id: context.task_id,
            expected_record_sha3: pins.qualification_record.sha3,
            expected_pins_sha3: pins.qualification_expected_pins.sha3,
        };
        let qualification = StaticQualificationRecord::load_operator_files(
            &pins.qualification_record.path,
            &pins.qualification_expected_pins.path,
            &qual_context,
        )
        .map_err(|_| QualificationClaimsMismatch)?;
        let intent_context = NativeRunIntentContext {
            bundle: context.bundle,
            runtime: context.runtime,
            task_pins: context.task_pins,
            layout: context.layout,
            task_id: context.task_id,
            mode: context.mode,
            expected_qualification_sha3: *qualification.digest(),
        };
        let clock_pins = NativeClockStatementFilePins {
            intent_sha3: pins.intent.sha3,
            anchor_sha3: pins.clock_statement.sha3,
            clock_authority_sha3: pins.clock_authority,
        };
        let clock_statement = NativeRunIntent::load_operator_clock_statement(
            &pins.intent.path,
            &pins.clock_statement.path,
            &clock_pins,
            &intent_context,
        )
        .map_err(|_| ClockStatementMismatch)?;
        // The whole bundle must still be the exact independently selected
        // set after both separate checks. Never derive an expected digest
        // from the document whose bytes are being verified.
        verify(&paths)?;
        if read(path)? != raw {
            return Err(InvalidManifest);
        }
        for file in pins.files() {
            let bytes = read(&file.path)?;
            if <[u8; 32]>::from(Sha3_256::digest(&bytes)) != file.sha3 {
                return Err(InvalidManifest);
            }
        }
        verify(&paths)?;
        let documents = vec![
            CheckedFile {
                path: path.to_owned(),
                sha3: expected,
            },
            pins.qualification_record,
            pins.qualification_expected_pins,
            pins.intent,
            pins.clock_statement,
        ];
        Ok(Self {
            digest: expected,
            qualification,
            clock_statement,
            binding: expected_binding(context),
            mode: context.mode,
            documents,
        })
    }

    fn check_binding(
        &self,
        candidate: &PreparedNativeBinding,
        mode: RunMode,
    ) -> Result<(), StaticNativePreflightError> {
        if candidate != &self.binding
            || mode != self.mode
            || &candidate.target_fingerprint != self.qualification.production_target_fingerprint()
        {
            return Err(StaticNativePreflightError::LiveBindingMismatch);
        }
        Ok(())
    }

    fn recheck_documents(&self) -> Result<(), StaticNativePreflightError> {
        for file in &self.documents {
            let raw = read_private_operator_file(&file.path)
                .map_err(|_| StaticNativePreflightError::InvalidManifest)?;
            if <[u8; 32]>::from(Sha3_256::digest(&raw)) != file.sha3 {
                return Err(StaticNativePreflightError::InvalidManifest);
            }
        }
        Ok(())
    }

    /// Explicit read-only diagnostic: validate the static binding first,
    /// then observe the pinned live target/images and operator path views.
    /// An internally consistent target observation cannot authenticate
    /// prior test evidence or the clock authority. No prepared runtime
    /// object is released for execution by this method.
    pub async fn check_live_read_only(
        &self,
        context: StaticNativeLiveContext<'_>,
    ) -> Result<(), StaticNativePreflightError> {
        use StaticNativePreflightError::{InvalidBoundary, LiveBindingMismatch};
        let candidate = expected_binding(&StaticNativePreflightContext {
            bundle: context.bundle,
            runtime: context.runtime,
            task_pins: &context.task_pins,
            layout: context.layout,
            task_id: context.task_id,
            mode: context.mode,
        });
        self.check_binding(&candidate, context.mode)?;
        self.recheck_documents()?;
        let paths: Vec<&Path> = self
            .documents
            .iter()
            .map(|file| file.path.as_path())
            .collect();
        context
            .layout
            .verify_additional_operator_files(
                context.bundle,
                context.runtime,
                &context.task_pins,
                context.task_id,
                &paths,
            )
            .map_err(|_| InvalidBoundary)?;
        let prepared = context
            .layout
            .prepare_full_native_with_operator_files(
                context.bundle,
                context.runtime,
                context.task_pins,
                context.task_id,
                &paths,
                Some(&self.qualification),
            )
            .await
            .map_err(|_| LiveBindingMismatch)?;
        self.check_binding(prepared.binding(), context.mode)?;
        self.recheck_documents()?;
        let target = prepared.runtimes().plan.target();
        self.qualification
            .check_rootless_observation(&target.rootless_platform_observation_digest())
            .map_err(|_| LiveBindingMismatch)?;
        let paths: Vec<PathBuf> = paths.into_iter().map(Path::to_path_buf).collect();
        target
            .verify_operator_path_view(&paths)
            .await
            .map_err(|_| InvalidBoundary)?;
        target.recheck().await.map_err(|_| LiveBindingMismatch)?;
        self.qualification
            .check_rootless_observation(&target.rootless_platform_observation_digest())
            .map_err(|_| LiveBindingMismatch)?;
        self.recheck_documents()?;
        Ok(())
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn qualification_digest(&self) -> &[u8; 32] {
        self.qualification.digest()
    }
    pub fn clock_statement_digest(&self) -> &[u8; 32] {
        self.clock_statement.anchor_digest()
    }

    /// Also check the locally observed monotonic window. Does not verify
    /// the actual UTC authority or qualify any worker.
    pub fn check_local_clock_window(
        self,
    ) -> Result<CheckedOperatorClockWindow, NativeClockAnchorError> {
        self.clock_statement.check_window()
    }
}
