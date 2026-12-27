//! A separately pinned operator intent for a specific future native run.
//!
//! Checking this document does NOT qualify a runtime, authorize a lease,
//! start a provider, or grant credentials. In particular the separately
//! supplied qualification digest is a binding to a record, not evidence that
//! the record proves effective isolation or an actual worker stop. The public
//! run/resume CLI must remain closed until runtime qualification is established
//! and independently checked by the production composition.

use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
    run_preflight::RunMode,
};

const MAX_INTENT_BYTES: usize = 8 * 1024;
const INTENT_PURPOSE: &str = "native_task_execution_intent";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRunIntentError {
    InvalidPin,
    InvalidBoundary,
    InvalidWindow,
}

impl std::fmt::Display for NativeRunIntentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native task execution intent pin is invalid",
            Self::InvalidBoundary => "native task execution intent file boundary is invalid",
            Self::InvalidWindow => {
                "native task execution intent is not valid for the policy runtime"
            }
        })
    }
}

impl std::error::Error for NativeRunIntentError {}

/// The caller has separately selected every expected pin, including the
/// qualification record digest. This type does not assert qualification.
pub struct NativeRunIntentContext<'a> {
    pub bundle: &'a PolicyBundle,
    pub runtime: &'a NativeRuntimePins,
    pub task_pins: &'a NativeTaskPins,
    pub layout: &'a NativeExecutionLayout,
    pub task_id: Uuid,
    pub mode: RunMode,
    pub expected_qualification_sha3: [u8; 32],
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum IntentMode {
    Run,
    Resume,
}

impl From<RunMode> for IntentMode {
    fn from(mode: RunMode) -> Self {
        match mode {
            RunMode::Run => Self::Run,
            RunMode::Resume => Self::Resume,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    purpose: String,
    task_id: String,
    mode: IntentMode,
    configuration_fingerprint: String,
    runtime_pin_sha3: String,
    task_pin_sha3: String,
    layout_pin_sha3: String,
    native_target_fingerprint: String,
    runtime_qualification_sha3: String,
    owner: String,
    lease_ttl_seconds: u64,
    max_attempts: u32,
    max_runtime_seconds: u64,
    max_model_tokens: u64,
    not_before_unix_seconds: u64,
    expires_unix_seconds: u64,
}

struct Binding<'a> {
    task_id: Uuid,
    mode: RunMode,
    configuration_fingerprint: [u8; 32],
    runtime_pin_sha3: [u8; 32],
    task_pin_sha3: [u8; 32],
    layout_pin_sha3: [u8; 32],
    target: [u8; 32],
    qualification: [u8; 32],
    owner: &'a str,
    lease_ttl: Duration,
    max_attempts: u32,
    max_runtime: Duration,
    max_model_tokens: u64,
}

impl<'a> From<&'a NativeRunIntentContext<'a>> for Binding<'a> {
    fn from(context: &'a NativeRunIntentContext<'a>) -> Self {
        let policy = context.bundle.task_policy();
        Self {
            task_id: context.task_id,
            mode: context.mode,
            configuration_fingerprint: context.bundle.operator_configuration_fingerprint(),
            runtime_pin_sha3: *context.runtime.digest(),
            task_pin_sha3: *context.task_pins.digest(),
            layout_pin_sha3: *context.layout.digest(),
            target: *context.runtime.pinned_target_fingerprint(),
            qualification: context.expected_qualification_sha3,
            owner: context.layout.owner(),
            lease_ttl: context.layout.lease_ttl(),
            max_attempts: policy.max_attempts,
            max_runtime: policy.max_runtime,
            max_model_tokens: policy.max_model_tokens,
        }
    }
}

/// An exact local operator intent, deliberately not named or usable as an
/// execution permit. Future production composition must check qualification,
/// live target/image, scope and credentials independently before any action.
pub struct NativeRunIntent {
    digest: [u8; 32],
    task_id: Uuid,
    mode: RunMode,
    qualification_digest: [u8; 32],
    not_before: u64,
    expires: u64,
}

impl NativeRunIntent {
    /// Validate a private, canonical, independently pinned file in the
    /// operator-only boundary. The preflight reads no token, DB, GitHub,
    /// daemon, or model. No task claim or actual qualification is created.
    pub fn load_operator_file(
        path: &Path,
        expected_sha3: [u8; 32],
        context: &NativeRunIntentContext<'_>,
    ) -> Result<Self, NativeRunIntentError> {
        if expected_sha3 == [0; 32] || context.expected_qualification_sha3 == [0; 32] {
            return Err(NativeRunIntentError::InvalidPin);
        }
        let boundary = || {
            context
                .layout
                .verify_additional_operator_files(
                    context.bundle,
                    context.runtime,
                    context.task_pins,
                    context.task_id,
                    &[path],
                )
                .map_err(|_| NativeRunIntentError::InvalidBoundary)
        };
        boundary()?;
        let raw = read_private_operator_file(path).map_err(|_| NativeRunIntentError::InvalidPin)?;
        let binding = Binding::from(context);
        let now = unix_now()?;
        let checked = Self::parse(&raw, expected_sha3, &binding, now)?;
        boundary()?;
        // The file must not change while the independent boundary checks
        // run. Check the same pinned bytes again before returning.
        let after =
            read_private_operator_file(path).map_err(|_| NativeRunIntentError::InvalidPin)?;
        if raw != after {
            return Err(NativeRunIntentError::InvalidPin);
        }
        boundary()?;
        checked.check_window(unix_now()?, binding.max_runtime)?;
        Ok(checked)
    }

    fn parse(
        bytes: &[u8],
        expected_sha3: [u8; 32],
        binding: &Binding<'_>,
        now: u64,
    ) -> Result<Self, NativeRunIntentError> {
        use NativeRunIntentError::InvalidPin;
        if bytes.is_empty()
            || bytes.len() > MAX_INTENT_BYTES
            || expected_sha3 == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_sha3
            || binding.task_id.is_nil()
        {
            return Err(InvalidPin);
        }
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        let matches_digest = |text: &str, expected: [u8; 32]| {
            expected != [0; 32] && decode_disclosure_hash(text).ok() == Some(expected)
        };
        if manifest.version != 1
            || manifest.purpose != INTENT_PURPOSE
            || manifest.task_id != binding.task_id.to_string()
            || manifest.mode != binding.mode.into()
            || !matches_digest(
                &manifest.configuration_fingerprint,
                binding.configuration_fingerprint,
            )
            || !matches_digest(&manifest.runtime_pin_sha3, binding.runtime_pin_sha3)
            || !matches_digest(&manifest.task_pin_sha3, binding.task_pin_sha3)
            || !matches_digest(&manifest.layout_pin_sha3, binding.layout_pin_sha3)
            || !matches_digest(&manifest.native_target_fingerprint, binding.target)
            || !matches_digest(&manifest.runtime_qualification_sha3, binding.qualification)
            || manifest.owner != binding.owner
            || binding.owner.is_empty()
            || Duration::from_secs(manifest.lease_ttl_seconds) != binding.lease_ttl
            || manifest.max_attempts != binding.max_attempts
            || Duration::from_secs(manifest.max_runtime_seconds) != binding.max_runtime
            || manifest.max_model_tokens != binding.max_model_tokens
        {
            return Err(InvalidPin);
        }
        let checked = Self {
            digest: expected_sha3,
            task_id: binding.task_id,
            mode: binding.mode,
            qualification_digest: binding.qualification,
            not_before: manifest.not_before_unix_seconds,
            expires: manifest.expires_unix_seconds,
        };
        checked.check_window(now, binding.max_runtime)?;
        Ok(checked)
    }

    fn check_window(&self, now: u64, max_runtime: Duration) -> Result<(), NativeRunIntentError> {
        // The remaining intent window must cover the full policy runtime:
        // no betting on an early task completion or extending the window.
        let needed = max_runtime
            .as_secs()
            .checked_add(u64::from(max_runtime.subsec_nanos() != 0))
            .ok_or(NativeRunIntentError::InvalidWindow)?;
        if self.not_before >= self.expires
            || now < self.not_before
            || now >= self.expires
            || needed == 0
            // now is the floor of wall-clock seconds. Requiring a strict
            // remainder avoids spending the fractional current second twice.
            || now.checked_add(needed).is_none_or(|end| end >= self.expires)
        {
            return Err(NativeRunIntentError::InvalidWindow);
        }
        Ok(())
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn task_id(&self) -> Uuid {
        self.task_id
    }

    pub fn mode(&self) -> RunMode {
        self.mode
    }

    pub fn qualification_digest(&self) -> &[u8; 32] {
        &self.qualification_digest
    }

    pub fn expires_unix_seconds(&self) -> u64 {
        self.expires
    }
}

fn unix_now() -> Result<u64, NativeRunIntentError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| NativeRunIntentError::InvalidWindow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn binding(mode: RunMode) -> Binding<'static> {
        Binding {
            task_id: Uuid::from_u128(7),
            mode,
            configuration_fingerprint: [1; 32],
            runtime_pin_sha3: [2; 32],
            task_pin_sha3: [3; 32],
            layout_pin_sha3: [4; 32],
            target: [5; 32],
            qualification: [6; 32],
            owner: "test-owner",
            lease_ttl: Duration::from_secs(60),
            max_attempts: 3,
            max_runtime: Duration::from_secs(600),
            max_model_tokens: 10000,
        }
    }

    fn fixture() -> Value {
        json!({
            "version":1, "purpose": INTENT_PURPOSE,
            "task_id":Uuid::from_u128(7).to_string(), "mode":"run",
            "configuration_fingerprint":"01".repeat(32),
            "runtime_pin_sha3":"02".repeat(32),
            "task_pin_sha3":"03".repeat(32),
            "layout_pin_sha3":"04".repeat(32),
            "native_target_fingerprint":"05".repeat(32),
            "runtime_qualification_sha3":"06".repeat(32),
            "owner":"test-owner", "lease_ttl_seconds":60,
            "max_attempts":3, "max_runtime_seconds":600, "max_model_tokens":10000,
            "not_before_unix_seconds":1000, "expires_unix_seconds":2000
        })
    }

    fn parse(
        value: &Value,
        binding: &Binding<'_>,
        now: u64,
    ) -> Result<NativeRunIntent, NativeRunIntentError> {
        let bytes = serde_json::to_vec(value).unwrap();
        NativeRunIntent::parse(&bytes, Sha3_256::digest(&bytes).into(), binding, now)
    }

    #[test]
    fn exact_operator_intent_binds_mode_task_target_and_independent_qualification() {
        let context = binding(RunMode::Run);
        let intent = parse(&fixture(), &context, 1200).unwrap();
        assert_eq!(intent.task_id(), context.task_id);
        assert_eq!(intent.mode(), context.mode);
        assert_eq!(intent.qualification_digest(), &context.qualification);
        assert_eq!(intent.expires_unix_seconds(), 2000);
        assert!(parse(&fixture(), &binding(RunMode::Resume), 1200).is_err());
        let mut resume = fixture();
        resume["mode"] = json!("resume");
        assert!(parse(&resume, &binding(RunMode::Resume), 1200).is_ok());
        let mut other = binding(RunMode::Run);
        other.qualification = [9; 32];
        assert!(parse(&fixture(), &other, 1200).is_err());
        let bytes = serde_json::to_vec(&fixture()).unwrap();
        assert!(NativeRunIntent::parse(&bytes, [9; 32], &context, 1200).is_err());
    }

    #[test]
    fn rejects_substitution_even_when_the_substituted_bytes_are_pinned() {
        let context = binding(RunMode::Run);
        for (key, replacement) in [
            ("version", json!(2)),
            ("purpose", json!("closed_gate_test")),
            ("task_id", json!(Uuid::from_u128(8).to_string())),
            ("mode", json!("resume")),
            ("configuration_fingerprint", json!("07".repeat(32))),
            ("runtime_pin_sha3", json!("07".repeat(32))),
            ("task_pin_sha3", json!("07".repeat(32))),
            ("layout_pin_sha3", json!("07".repeat(32))),
            ("native_target_fingerprint", json!("07".repeat(32))),
            ("runtime_qualification_sha3", json!("07".repeat(32))),
            ("owner", json!("another-owner")),
            ("lease_ttl_seconds", json!(61)),
            ("max_attempts", json!(4)),
            ("max_runtime_seconds", json!(601)),
            ("max_model_tokens", json!(10001)),
        ] {
            let mut value = fixture();
            value[key] = replacement;
            assert!(parse(&value, &context, 1200).is_err(), "{key}");
        }
        let mut value = fixture();
        value["runtime_qualified"] = json!(true);
        assert!(parse(&value, &context, 1200).is_err());
    }

    #[test]
    fn malformed_and_ambiguous_records_do_not_become_intent() {
        let context = binding(RunMode::Run);
        let bytes = serde_json::to_vec(&fixture()).unwrap();
        let mut duplicate = bytes.clone();
        duplicate.pop();
        duplicate.extend_from_slice(br#","purpose":"native_task_execution_intent"}"#);
        for input in [
            Vec::new(),
            vec![b' '; MAX_INTENT_BYTES + 1],
            duplicate,
            vec![0xff],
        ] {
            assert!(
                NativeRunIntent::parse(&input, Sha3_256::digest(&input).into(), &context, 1200)
                    .is_err()
            );
        }
        let mut empty_qualification = binding(RunMode::Run);
        empty_qualification.qualification = [0; 32];
        let mut value = fixture();
        value["runtime_qualification_sha3"] = json!("00".repeat(32));
        assert!(parse(&value, &empty_qualification, 1200).is_err());
    }

    #[test]
    fn window_must_cover_the_full_policy_runtime() {
        let context = binding(RunMode::Run);
        assert!(parse(&fixture(), &context, 999).is_err());
        assert!(parse(&fixture(), &context, 1000).is_ok());
        assert!(parse(&fixture(), &context, 1399).is_ok());
        assert!(parse(&fixture(), &context, 1400).is_err());
        assert!(parse(&fixture(), &context, 2000).is_err());
        assert!(parse(&fixture(), &context, u64::MAX).is_err());
        let mut value = fixture();
        value["expires_unix_seconds"] = json!(1000);
        assert!(parse(&value, &context, 1000).is_err());
    }
}
