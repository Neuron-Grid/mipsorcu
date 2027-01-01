//! Independent read-only recovery observation. A verified completion record
//! is not proof of the old process's stopping or of external effects.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

use crate::audit::{AuditAction, AuditEventId, AuditMetadata, AuditResult, RequestId};
use crate::ledger::{LedgerEntryId, LedgerEntryType, LedgerHash, LedgerResult, LedgerSequenceNo};
use crate::server::supabase::{LedgerVerificationMaterialRow, SupabaseClient};

use super::{
    RecoveryReport, RecoverySnapshot, RunSnapshot, RunStatus, SCHEDULED_JOB_SPECS, required_option,
};

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryCompletionCandidate {
    sequence_no: i64,
    ledger_entry_id: String,
    entry_hash: String,
    #[serde(deserialize_with = "required_option")]
    audit_event_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_request_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_action: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_result: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_metadata: Option<Value>,
    #[serde(deserialize_with = "required_option")]
    audit_actor_user_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_actor_device_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_target_secret_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    audit_key_version: Option<i32>,
}

#[derive(Debug, Serialize)]
struct VerifiedRecord {
    ledger_entry_id: String,
    sequence_no: u64,
    entry_hash: String,
    audit_event_id: String,
    request_id: String,
    observed_chain_head_sequence: u64,
    observed_chain_head_hash: String,
}

#[derive(Serialize)]
pub(super) struct EvidenceReport {
    observation: RecoveryReport,
    completion_evidence: &'static str,
    verified_record: Option<VerifiedRecord>,
    previous_process_stopped: bool,
    external_side_effects_verified: bool,
    release_authorized: bool,
    retry_authorized: bool,
}

fn empty_report(observation: RecoveryReport, outcome: &'static str) -> EvidenceReport {
    EvidenceReport {
        observation,
        completion_evidence: outcome,
        verified_record: None,
        previous_process_stopped: false,
        external_side_effects_verified: false,
        release_authorized: false,
        retry_authorized: false,
    }
}

fn same_observation(first: &RecoverySnapshot, last: &RecoverySnapshot) -> bool {
    first.job_name == last.job_name
        && first.run == last.run
        && first.lease == last.lease
        && last.observed_at >= first.observed_at
}

fn exact_tuple(value: &Value, job: &str, slot: &str, run: &RunSnapshot) -> bool {
    value["job_name"].as_str() == Some(job)
        && value["scheduled_at"].as_str() == Some(slot)
        && value["scheduler_generation"].as_i64() == Some(run.fencing_token)
        && value["scheduler_owner_id"].as_str()
            == Some(run.owner_id.0.hyphenated().to_string().as_str())
}

fn matches_period(
    payload: &Value,
    audit: &Value,
    snapshot: &RecoverySnapshot,
    run: &RunSnapshot,
) -> bool {
    if matches!(
        snapshot.job_name.as_str(),
        "monthly_digest_generate" | "monthly_archive_upload" | "monthly_timestamping_obtain"
    ) {
        let Ok(period) =
            super::super::jobs::previous_month_period(run.scheduled_at.0.to_offset(UtcOffset::UTC))
        else {
            return false;
        };
        payload["target_year_month"].as_str() == Some(period.as_str())
            && audit["result_summary"]["target_year_month"].as_str() == Some(period.as_str())
    } else {
        payload.get("target_year_month").is_none()
    }
}

fn valid_chronology(audit: &Value, snapshot: &RecoverySnapshot, run: &RunSnapshot) -> bool {
    let timestamp = |name: &str| {
        audit[name]
            .as_str()
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
    };
    match (timestamp("started_at"), timestamp("completed_at")) {
        (Some(start), Some(end)) => {
            run.scheduled_at.0 <= start && start <= end && end <= snapshot.observed_at.0
        }
        _ => false,
    }
}

fn matches_record(
    candidate: &RecoveryCompletionCandidate,
    material: &LedgerVerificationMaterialRow,
    snapshot: &RecoverySnapshot,
    run: &RunSnapshot,
    slot: &str,
) -> bool {
    let Ok(entry) = material.try_restore_signed_ledger_entry() else {
        return false;
    };
    let Ok(Some(key)) = material.try_restore_verifying_key() else {
        return false;
    };
    let Some(audit) = &candidate.audit_metadata else {
        return false;
    };
    let Some(audit_event_id) = candidate.audit_event_id.as_deref() else {
        return false;
    };
    let Ok(audit_id) = AuditEventId::parse(audit_event_id) else {
        return false;
    };
    let Some(request_id) = candidate.audit_request_id.as_deref() else {
        return false;
    };
    let Ok(request) = RequestId::parse(request_id) else {
        return false;
    };
    let Ok(metadata) = AuditMetadata::new(audit.clone()) else {
        return false;
    };
    let payload = entry.payload().as_value();
    LedgerEntryId::parse(&candidate.ledger_entry_id)
        .ok()
        .as_ref()
        == Some(entry.ledger_entry_id())
        && LedgerSequenceNo::from_i64(candidate.sequence_no).ok() == Some(entry.sequence_no())
        && LedgerHash::from_bytea_hex(&candidate.entry_hash).ok() == Some(entry.entry_hash())
        && entry.entry_type() == LedgerEntryType::SchedulerJobCompleted
        && entry.result() == LedgerResult::Success
        && entry.error_code().is_none()
        && entry.source_event_id() == Some(&audit_id)
        && entry.request_id() == &request
        && entry.target_secret_id().is_none()
        && entry.target_secret_version_id().is_none()
        && entry.actor_user_id().is_none()
        && entry.actor_device_id().is_none()
        && matches!(material.pk_status.as_deref(), Some("active" | "retired"))
        && entry.recompute_entry_hash() == entry.entry_hash()
        && entry.verify_signature(&key).is_ok()
        && candidate.audit_action.as_deref() == Some("scheduler_job_completed")
        && candidate.audit_result.as_deref() == Some("success")
        && candidate.audit_actor_user_id.is_none()
        && candidate.audit_actor_device_id.is_none()
        && candidate.audit_target_secret_id.is_none()
        && candidate.audit_key_version.is_none()
        && metadata
            .validate_allowlist_for_action(AuditAction::SchedulerJobCompleted, AuditResult::Success)
            .is_ok()
        && exact_tuple(&payload, &snapshot.job_name, slot, run)
        && exact_tuple(audit, &snapshot.job_name, slot, run)
        && audit["source_event_at"].as_str() == Some(entry.source_event_at().as_str())
        && audit["completed_at"] == audit["source_event_at"]
        && payload["duration_ms"] == audit["duration_ms"]
        && matches_period(&payload, audit, snapshot, run)
        && valid_chronology(audit, snapshot, run)
}

pub(super) async fn observe_completion(
    client: &SupabaseClient,
    observation: RecoveryReport,
) -> Result<EvidenceReport, &'static str> {
    if observation.outcome != "reconciliation_required" {
        return Ok(empty_report(observation, "not_current_held_run"));
    }
    let snapshot = &observation.snapshot;
    let run = snapshot
        .run
        .as_ref()
        .ok_or("scheduler recovery run absent")?;
    if run.status != RunStatus::Started {
        return Err("scheduler recovery run is not held");
    }
    let spec = SCHEDULED_JOB_SPECS
        .iter()
        .find(|spec| spec.name.as_str() == snapshot.job_name)
        .ok_or("scheduler recovery unknown job")?;
    let time = run.scheduled_at.0.to_offset(UtcOffset::UTC);
    if spec.schedule.due_slot(time) != Some(time) {
        return Err("scheduler recovery slot is not in the job schedule");
    }
    let slot = time
        .format(&Rfc3339)
        .map_err(|_| "scheduler recovery invalid slot")?;
    let candidates = client
        .scheduler_recovery_completion_candidates(
            &snapshot.job_name,
            &slot,
            run.owner_id.0,
            run.fencing_token,
        )
        .await
        .map_err(|_| "scheduler recovery completion lookup failed")?;
    let verified_record = if let [candidate] = candidates.as_slice() {
        let head = client
            .fetch_ledger_chain_head()
            .await
            .map_err(|_| "scheduler recovery chain head failed")?;
        let end = LedgerSequenceNo::new(head.last_sequence_no())
            .map_err(|_| "scheduler recovery empty chain")?;
        let start =
            LedgerSequenceNo::new(1).map_err(|_| "scheduler recovery invalid chain start")?;
        let rows = client
            .export_ledger_verification_materials(start, end)
            .await
            .map_err(|_| "scheduler recovery ledger export failed")?;
        let material = rows
            .iter()
            .find(|row| row.sequence_no.as_i64().ok() == Some(candidate.sequence_no));
        let verified = material
            .is_some_and(|row| matches_record(candidate, row, snapshot, run, &slot))
            && super::super::jobs::verify_signature_rows(rows.clone())?.valid
            && super::super::jobs::verify_hash_chain_rows(head, rows)?.valid;
        if verified {
            Some(VerifiedRecord {
                ledger_entry_id: candidate.ledger_entry_id.clone(),
                sequence_no: u64::try_from(candidate.sequence_no)
                    .map_err(|_| "scheduler recovery invalid sequence")?,
                entry_hash: candidate.entry_hash.clone(),
                audit_event_id: candidate
                    .audit_event_id
                    .clone()
                    .ok_or("scheduler recovery absent audit")?,
                request_id: candidate
                    .audit_request_id
                    .clone()
                    .ok_or("scheduler recovery absent request")?,
                observed_chain_head_sequence: head.last_sequence_no(),
                observed_chain_head_hash: head.last_entry_hash().to_hex(),
            })
        } else {
            None
        }
    } else {
        None
    };
    let last = client
        .scheduler_recovery_snapshot(&snapshot.job_name)
        .await
        .map_err(|_| "scheduler recovery observation recheck failed")?;
    let last_report = last.report(&snapshot.job_name)?;
    if last_report.outcome != "reconciliation_required"
        || !same_observation(snapshot, &last_report.snapshot)
    {
        return Ok(empty_report(observation, "observation_changed"));
    }
    let outcome = match (candidates.len(), verified_record.is_some()) {
        (0, _) => "exact_completion_record_absent",
        (1, true) => "signed_completion_and_observed_chain_verified",
        (1, false) => "completion_record_verification_failed",
        _ => "multiple_completion_records",
    };
    Ok(EvidenceReport {
        verified_record,
        ..empty_report(observation, outcome)
    })
}

/// Only a newly acquired, matching single-host process scope plus independent
/// signed completion evidence is permitted to reach the atomic mutation.
#[cfg(unix)]
pub(super) async fn settle(
    config: &crate::server::config::AppConfig,
    job: &str,
) -> Result<(), &'static str> {
    use crate::server::archive::{build_ledger_appender, build_supabase_client};

    if !super::super::recovery_scope::eligible(job) {
        return Err("scheduler recovery job requires independent external-effect proof");
    }
    let scope = super::super::recovery_scope::recovery_scope()?;
    let client =
        build_supabase_client(config).map_err(|_| "scheduler recovery configuration failed")?;
    let appender = build_ledger_appender(config, client.clone());
    let result = settle_with_scope(&client, &appender, &scope, job).await?;
    println!("{result}");
    Ok(())
}

#[cfg(unix)]
async fn settle_with_scope(
    client: &SupabaseClient,
    appender: &crate::server::ledger_appender::LedgerAppender,
    scope: &super::super::recovery_scope::RecoveryScope,
    job: &str,
) -> Result<Value, &'static str> {
    use crate::ledger::{LedgerChainHead, LedgerPayload};
    use crate::server::audit_reporter::{OperationalAuditEvent, build_operational_audit_event};
    use crate::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts};
    use crate::types::SourceEventAt;
    if !super::super::recovery_scope::eligible(job) {
        return Err("scheduler recovery job requires independent external-effect proof");
    }
    let snapshot = client
        .scheduler_recovery_snapshot(job)
        .await
        .map_err(|_| "scheduler recovery observation failed")?;
    let report = snapshot.report(job)?;
    let run = report
        .snapshot
        .run
        .as_ref()
        .ok_or("scheduler recovery run absent")?;
    if report.outcome != "reconciliation_required"
        || scope.owner(job, run.scheduled_at.0)? != run.owner_id.0
    {
        return Err("scheduler recovery scope does not prove the held run stopped");
    }
    let run = run.clone();
    let evidence = observe_completion(client, report).await?;
    let record = evidence
        .verified_record
        .ok_or("scheduler recovery signed completion not verified")?;
    let payload_value = serde_json::json!({
        "job_name":job,
        "scheduled_at":run.scheduled_at.0.to_offset(UtcOffset::UTC).format(&Rfc3339).map_err(|_| "scheduler recovery slot invalid")?,
        "scheduler_owner_id":run.owner_id.0.hyphenated().to_string(),
        "scheduler_generation":run.fencing_token,
        "target_sequence_no":record.sequence_no,
        "reconciled_entry_hash":LedgerHash::from_bytea_hex(&record.entry_hash).map_err(|_| "scheduler recovery entry hash invalid")?.to_hex()
    });
    let timestamp = SourceEventAt::now_utc().map_err(|_| "scheduler recovery time invalid")?;
    let mut audit_value = payload_value.clone();
    audit_value["source_event_at"] = serde_json::json!(timestamp.as_str());
    let event = build_operational_audit_event(OperationalAuditEvent {
        audit_event_id: AuditEventId::generate()
            .map_err(|_| "scheduler recovery audit ID failed")?,
        request_id: RequestId::generate().map_err(|_| "scheduler recovery request ID failed")?,
        actor_user_id: None,
        action: AuditAction::SchedulerJobReconciled,
        result: AuditResult::Success,
        key_version: None,
        metadata: AuditMetadata::new(audit_value)
            .map_err(|_| "scheduler recovery audit invalid")?,
    })
    .map_err(|_| "scheduler recovery audit invalid")?;
    let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
        ledger_entry_id: LedgerEntryId::generate()
            .map_err(|_| "scheduler recovery ledger ID failed")?,
        entry_type: LedgerEntryType::SchedulerJobReconciled,
        source_event_at: timestamp,
        request_id: event.request_id().clone(),
        source_event_id: Some(event.audit_event_id().clone()),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload: LedgerPayload::new(LedgerEntryType::SchedulerJobReconciled, payload_value)
            .map_err(|_| "scheduler recovery payload invalid")?,
    })
    .map_err(|_| "scheduler recovery ledger invalid")?;
    let head = LedgerChainHead::new(
        record.observed_chain_head_sequence,
        LedgerHash::from_hex(&record.observed_chain_head_hash)
            .map_err(|_| "scheduler recovery chain hash invalid")?,
    )
    .map_err(|_| "scheduler recovery chain head invalid")?;
    let entries = appender
        .sign_entries_from_head(&[draft], head)
        .map_err(|_| "scheduler recovery signing failed")?;
    let [entry] = entries.as_slice() else {
        return Err("scheduler recovery signing incomplete");
    };
    scope.recheck()?;
    let receipt = client
        .call_scheduler_reconcile(&event, entry)
        .await
        .map_err(|_| "scheduler recovery settlement outcome uncertain; observe without retry")?;
    scope.recheck()?;
    Ok(serde_json::json!({
        "outcome":"reconciled_completed", "job_name":job, "previous_process_stopped":true,
        "external_side_effects_applicable":false, "old_slot_retry_authorized":false,
        "ledger_entry_id":receipt.ledger_entry_id().as_canonical_string(),
        "sequence_no":receipt.sequence_no().get(), "entry_hash":receipt.entry_hash().to_hex()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{
        LEDGER_CANONICALIZATION_VERSION_V1, LEDGER_HASH_ALGORITHM_SHA3_256,
        LEDGER_SIGNATURE_ALGORITHM_ED25519, LedgerEntryDraft, LedgerEntryDraftParts, LedgerPayload,
        LedgerSignatureKeyVersion, LedgerSigningKey,
    };
    use crate::types::SourceEventAt;
    use serde_json::json;

    const JOB: &str = "monthly_archive_upload";
    const SLOT: &str = "2027-01-01T03:30:00Z";
    const OWNER: &str = "11111111-1111-4111-8111-111111111111";
    const END: &str = "2027-01-01T03:31:00Z";

    fn fixture() -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
    ) {
        fixture_for(JOB, SLOT, OWNER)
    }

    fn fixture_for(
        job: &str,
        slot: &str,
        owner: &str,
    ) -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
    ) {
        let snapshot: RecoverySnapshot = serde_json::from_value(json!({
            "job_name": job, "observed_at":"2027-01-01T05:00:00Z",
            "run":{"scheduled_at": slot, "status":"started", "owner_id":owner,
                "fencing_token":1, "updated_at":"2027-01-01T03:30:02Z"},
            "lease":{"scheduled_at":slot, "owner_id":null, "fencing_token":1,
                "acquired_at":"2027-01-01T03:30:02Z", "expires_at":"2027-01-01T04:30:02Z"}
        }))
        .unwrap();
        let audit_id = AuditEventId::generate().unwrap();
        let request_id = RequestId::generate().unwrap();
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let version = LedgerSignatureKeyVersion::new(1).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(version, &seed).unwrap();
        let mut payload_json = json!({
            "job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,
            "scheduler_generation":1,"trigger":"background","duration_ms":58000
        });
        if job == JOB {
            payload_json["target_year_month"] = json!("2026-12");
        }
        let result_summary = if job == JOB {
            json!({"target_year_month":"2026-12"})
        } else {
            json!({"valid":true,"checked_count":0})
        };
        let entry = LedgerEntryDraft::new(LedgerEntryDraftParts {
            ledger_entry_id: LedgerEntryId::generate().unwrap(),
            sequence_no: LedgerSequenceNo::new(1).unwrap(),
            entry_type: LedgerEntryType::SchedulerJobCompleted,
            source_event_at: SourceEventAt::parse(END).unwrap(),
            request_id: request_id.clone(),
            source_event_id: Some(audit_id.clone()),
            target_secret_id: None,
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: LedgerResult::Success,
            error_code: None,
            payload: LedgerPayload::new(LedgerEntryType::SchedulerJobCompleted, payload_json)
                .unwrap(),
            previous_entry_hash: LedgerHash::genesis(),
            signature_key_version: version,
        })
        .unwrap()
        .sign(&key)
        .unwrap();
        let candidate = RecoveryCompletionCandidate {
            sequence_no: 1,
            ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
            entry_hash: format!("\\x{}", entry.entry_hash().to_hex()),
            audit_event_id: Some(audit_id.as_canonical_string()),
            audit_request_id: Some(request_id.as_canonical_string()),
            audit_action: Some("scheduler_job_completed".into()),
            audit_result: Some("success".into()),
            audit_metadata: Some(json!({
                "job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,
                "scheduler_generation":1,"duration_ms":58000,"started_at":"2027-01-01T03:30:02Z",
                "completed_at":END,"source_event_at":END,
                "result_summary":result_summary
            })),
            audit_actor_user_id: None,
            audit_actor_device_id: None,
            audit_target_secret_id: None,
            audit_key_version: None,
        };
        let material = LedgerVerificationMaterialRow {
            ledger_entry_id: entry.ledger_entry_id().clone(),
            sequence_no: entry.sequence_no(),
            entry_hash: entry.entry_hash(),
            previous_entry_hash: entry.previous_entry_hash(),
            signature: entry.signature(),
            signature_key_version: version,
            entry_type: entry.entry_type().as_str().to_owned(),
            source_event_at: END.to_owned(),
            request_id: request_id.as_canonical_string(),
            source_event_id: Some(audit_id.as_canonical_string()),
            target_secret_id: None,
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: "success".into(),
            error_code: None,
            payload: entry.payload().as_value(),
            canonicalization_version: LEDGER_CANONICALIZATION_VERSION_V1 as i32,
            hash_algorithm: LEDGER_HASH_ALGORITHM_SHA3_256.into(),
            signature_algorithm: LEDGER_SIGNATURE_ALGORITHM_ED25519.into(),
            pk_key_version: Some(1),
            pk_public_key: Some(format!(
                "\\x{}",
                hex::encode(key.verification_key().as_bytes())
            )),
            pk_algorithm: Some("ed25519".into()),
            pk_status: Some("active".into()),
        };
        (snapshot, candidate, material)
    }

    fn check(
        s: &RecoverySnapshot,
        c: &RecoveryCompletionCandidate,
        m: &LedgerVerificationMaterialRow,
    ) -> bool {
        matches_record(c, m, s, s.run.as_ref().unwrap(), SLOT)
    }

    #[test]
    fn exact_signed_completion_with_matching_audit_is_verified_without_authorizing_release() {
        let (s, c, m) = fixture();
        assert!(check(&s, &c, &m));
        let report = empty_report(s.report(JOB).unwrap(), "test");
        assert!(
            !report.release_authorized
                && !report.retry_authorized
                && !report.previous_process_stopped
                && !report.external_side_effects_verified
        );
    }

    #[test]
    fn run_binding_and_audit_chronology_cannot_be_substituted() {
        for (field, value) in [
            ("scheduler_generation", json!(2)),
            (
                "scheduler_owner_id",
                json!("22222222-2222-4222-8222-222222222222"),
            ),
            ("scheduled_at", json!("2026-12-01T03:30:00Z")),
            ("job_name", json!("monthly_digest_generate")),
            ("duration_ms", json!(1)),
            ("started_at", json!("2027-01-01T03:00:00Z")),
            ("completed_at", json!("2027-01-01T06:00:00Z")),
            ("result_summary", json!({"target_year_month":"2026-11"})),
        ] {
            let (s, mut c, m) = fixture();
            c.audit_metadata.as_mut().unwrap()[field] = value;
            assert!(!check(&s, &c, &m), "{field}");
        }
    }

    #[test]
    fn material_signature_and_audit_identity_cannot_be_substituted() {
        let (s, mut c, mut m) = fixture();
        c.audit_request_id = Some(RequestId::generate().unwrap().as_canonical_string());
        assert!(!check(&s, &c, &m));
        c.audit_request_id = Some(m.request_id.clone());
        m.pk_public_key = Some(format!("\\x{}", hex::encode([0u8; 32])));
        assert!(!check(&s, &c, &m));
        let (s, c, mut m) = fixture();
        m.payload["scheduler_generation"] = json!(2);
        assert!(!check(&s, &c, &m));
    }

    #[test]
    fn changed_run_or_lease_cannot_reuse_an_observation() {
        let (first, _, _) = fixture();
        let mut second = first.clone();
        assert!(same_observation(&first, &second));
        second.run.as_mut().unwrap().fencing_token = 2;
        assert!(!same_observation(&first, &second));
        second = first.clone();
        second.lease.as_mut().unwrap().fencing_token = 2;
        assert!(!same_observation(&first, &second));
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn held_scope_and_signed_completion_reach_only_one_atomic_settlement() {
        use super::super::super::recovery_scope::RecoveryScope;
        use crate::ledger::{LedgerSignature, SignedLedgerEntry, SignedLedgerEntryParts};
        use crate::server::ledger_appender::LedgerAppender;
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        use wiremock::{
            Mock, MockServer, Request, ResponseTemplate,
            matchers::{method, path},
        };

        let job = "monthly_hash_chain_verify";
        let slot = "2027-01-01T02:00:00Z";
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("mipsorcu-settlement-test-{}", hex::encode(random)));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let scope = RecoveryScope::open(&root.join("scope"), true).unwrap();
        let owner = scope
            .owner(job, OffsetDateTime::parse(slot, &Rfc3339).unwrap())
            .unwrap()
            .hyphenated()
            .to_string();
        let (snapshot, candidate, material) = fixture_for(job, slot, &owner);
        let material_json = json!({
            "ledger_entry_id":material.ledger_entry_id.as_canonical_string(),
            "sequence_no":material.sequence_no.get(),
            "entry_hash":material.entry_hash.to_bytea_hex(),"previous_entry_hash":material.previous_entry_hash.to_bytea_hex(),
            "signature":material.signature.to_bytea_hex(),"signature_key_version":material.signature_key_version.get(),
            "entry_type":material.entry_type,"source_event_at":material.source_event_at,
            "request_id":material.request_id,"source_event_id":material.source_event_id,
            "target_secret_id":null,"target_secret_version_id":null,"actor_user_id":null,"actor_device_id":null,
            "result":material.result,"error_code":null,"payload":material.payload,
            "canonicalization_version":material.canonicalization_version,"hash_algorithm":material.hash_algorithm,
            "signature_algorithm":material.signature_algorithm,"pk_key_version":material.pk_key_version,
            "pk_public_key":material.pk_public_key,"pk_algorithm":material.pk_algorithm,"pk_status":material.pk_status,
            "pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null
        });
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let signing_key = LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(1).unwrap(),
            &seed,
        )
        .unwrap();
        let verifying_key = signing_key.verification_key();
        let mock = MockServer::start().await;
        let client = Arc::new(SupabaseClient::new(
            reqwest::Client::new(),
            mock.uri(),
            "synthetic-service-role",
            "synthetic-publishable",
        ));
        let appender = LedgerAppender::new(client.clone(), signing_key);
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_scheduler_recovery_snapshot"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&snapshot))
            .expect(2)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_scheduler_recovery_completion_candidates",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json([&candidate]))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/ledger_chain_state"))
            .respond_with(ResponseTemplate::new(200).set_body_json([
                json!({"last_sequence_no":1,"last_entry_hash":material.entry_hash.to_bytea_hex()}),
            ]))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_export_ledger_verification_materials",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json([material_json]))
            .expect(1)
            .mount(&mock)
            .await;
        let previous = material.entry_hash;
        Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_scheduler_reconcile_verified"))
            .respond_with(move |request:&Request|{
                let body:Value=request.body_json().unwrap();
                let field=|name: &str| body[name].as_str().unwrap();
                assert_eq!(field("p_action"),"scheduler_job_reconciled");
                assert_eq!(field("p_entry_type"),"scheduler_job_reconciled");
                assert_eq!(body["p_sequence_no"],2);
                assert_eq!(body["p_payload"]["scheduler_owner_id"],owner);
                assert_eq!(body["p_payload"]["scheduled_at"],slot);
                assert_eq!(body["p_payload"]["target_sequence_no"],1);
                assert_eq!(body["p_payload"]["reconciled_entry_hash"],previous.to_hex());
                assert_eq!(body["p_previous_entry_hash"],previous.to_bytea_hex());
                let mut audit=body["p_metadata_json"].clone();
                audit.as_object_mut().unwrap().remove("source_event_at");
                assert_eq!(audit,body["p_payload"]);
                let entry=SignedLedgerEntry::from_stored_parts(SignedLedgerEntryParts{
                    ledger_entry_id:LedgerEntryId::parse(field("p_ledger_entry_id")).unwrap(),
                    sequence_no:LedgerSequenceNo::new(2).unwrap(),
                    entry_type:LedgerEntryType::SchedulerJobReconciled,
                    source_event_at:SourceEventAt::parse(field("p_source_event_at")).unwrap(),
                    request_id:RequestId::parse(field("p_request_id")).unwrap(),
                    source_event_id:Some(AuditEventId::parse(field("p_audit_event_id")).unwrap()),
                    target_secret_id:None,target_secret_version_id:None,actor_user_id:None,actor_device_id:None,
                    result:LedgerResult::Success,error_code:None,
                    payload:LedgerPayload::new(LedgerEntryType::SchedulerJobReconciled,body["p_payload"].clone()).unwrap(),
                    previous_entry_hash:previous,
                    entry_hash:LedgerHash::from_bytea_hex(field("p_entry_hash")).unwrap(),
                    signature:LedgerSignature::from_bytea_hex(field("p_signature")).unwrap(),
                    signature_key_version:LedgerSignatureKeyVersion::new(1).unwrap(),
                }).unwrap();
                assert_eq!(entry.recompute_entry_hash(),entry.entry_hash());
                assert!(entry.verify_signature(&verifying_key).is_ok());
                ResponseTemplate::new(200).set_body_json([json!({
                    "ledger_entry_id":field("p_ledger_entry_id"), "sequence_no":2,"entry_hash":field("p_entry_hash"),
                    "chain_last_sequence_no":2,"chain_last_entry_hash":field("p_entry_hash"),"replayed":false
                })])
            }).expect(1).mount(&mock).await;
        let outcome = settle_with_scope(&client, &appender, &scope, job)
            .await
            .unwrap();
        assert_eq!(outcome["outcome"], "reconciled_completed");
        assert_eq!(outcome["old_slot_retry_authorized"], false);
        assert_eq!(mock.received_requests().await.unwrap().len(), 6);
        drop(scope);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_owner_and_unsupported_job_never_reach_the_settlement_rpc() {
        use super::super::super::recovery_scope::RecoveryScope;
        use crate::server::ledger_appender::LedgerAppender;
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "mipsorcu-settlement-rejected-{}",
            hex::encode(random)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let scope = RecoveryScope::open(&root.join("scope"), true).unwrap();
        let job = "monthly_signature_verify";
        let slot = "2027-01-01T02:30:00Z";
        let (snapshot, _, _) = fixture_for(job, slot, OWNER);
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(1).unwrap(),
            &seed,
        )
        .unwrap();
        let mock = MockServer::start().await;
        let client = Arc::new(SupabaseClient::new(
            reqwest::Client::new(),
            mock.uri(),
            "synthetic-service-role",
            "synthetic-publishable",
        ));
        let appender = LedgerAppender::new(client.clone(), key);
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_scheduler_recovery_snapshot"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&snapshot))
            .expect(1)
            .mount(&mock)
            .await;
        assert_eq!(
            settle_with_scope(&client, &appender, &scope, job)
                .await
                .unwrap_err(),
            "scheduler recovery scope does not prove the held run stopped"
        );
        assert_eq!(
            settle_with_scope(&client, &appender, &scope, JOB)
                .await
                .unwrap_err(),
            "scheduler recovery job requires independent external-effect proof"
        );
        assert_eq!(mock.received_requests().await.unwrap().len(), 1);
        drop(scope);
        std::fs::remove_dir_all(root).unwrap();
    }
}
