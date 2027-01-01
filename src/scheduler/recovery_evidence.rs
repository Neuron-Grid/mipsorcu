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

/// Independent observation of all lifecycle events for the held slot.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryLifecycleAudit {
    audit_event_id: String,
    audit_request_id: String,
    audit_action: String,
    audit_result: String,
    audit_metadata: Value,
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
    start_audit_event_id: String,
    completion_ack_binding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest_reference: Option<crate::types::SchedulerDigestReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_reference: Option<crate::types::SchedulerArchiveReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp_reference: Option<crate::types::SchedulerTimestampReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restore_reference: Option<crate::types::SchedulerRestoreReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    migration_reference: Option<crate::types::SchedulerMigrationReference>,
    #[serde(skip)]
    digest_material: Option<crate::ledger::SignedMonthlyDigest>,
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
        && payload.get("completion_ack_binding") == audit.get("completion_ack_binding")
        && (!matches!(
            snapshot.job_name.as_str(),
            "quarterly_signing_key_review_reminder" | "quarterly_auditor_privilege_review_reminder"
        ) || audit["result_summary"] == serde_json::json!({"reminder":snapshot.job_name}))
        && matches_period(&payload, audit, snapshot, run)
        && valid_chronology(audit, snapshot, run)
}

/// Exactly one bound start and the same independently observed completion
/// are required. Any extra start/failure/completion for the same slot blocks.
fn matches_lifecycle<'a>(
    lifecycle: &'a [RecoveryLifecycleAudit],
    candidate: &RecoveryCompletionCandidate,
    snapshot: &RecoverySnapshot,
    run: &RunSnapshot,
    slot: &str,
) -> Option<&'a str> {
    let [first, second] = lifecycle else {
        return None;
    };
    let (start, complete) = match (first.audit_action.as_str(), second.audit_action.as_str()) {
        ("scheduler_job_started", "scheduler_job_completed") => (first, second),
        ("scheduler_job_completed", "scheduler_job_started") => (second, first),
        _ => return None,
    };
    let start_id = AuditEventId::parse(&start.audit_event_id).ok()?;
    let start_req = RequestId::parse(&start.audit_request_id).ok()?;
    if start_id.as_canonical_string() != start.audit_event_id
        || start_req.as_canonical_string() != start.audit_request_id
        || start.audit_event_id == complete.audit_event_id
        || start.audit_request_id == complete.audit_request_id
        || [start, complete].iter().any(|event| {
            event.audit_result != "success"
                || event.audit_actor_user_id.is_some()
                || event.audit_actor_device_id.is_some()
                || event.audit_target_secret_id.is_some()
                || event.audit_key_version.is_some()
        })
        || candidate.audit_event_id.as_deref() != Some(complete.audit_event_id.as_str())
        || candidate.audit_request_id.as_deref() != Some(complete.audit_request_id.as_str())
        || candidate.audit_metadata.as_ref() != Some(&complete.audit_metadata)
        || !exact_tuple(&start.audit_metadata, &snapshot.job_name, slot, run)
        || !exact_tuple(&complete.audit_metadata, &snapshot.job_name, slot, run)
        || start.audit_metadata["source_event_at"] != start.audit_metadata["started_at"]
        || start.audit_metadata["started_at"] != complete.audit_metadata["started_at"]
        || !valid_chronology(&complete.audit_metadata, snapshot, run)
    {
        return None;
    }
    let start_metadata = AuditMetadata::new(start.audit_metadata.clone()).ok()?;
    start_metadata
        .validate_allowlist_for_action(AuditAction::SchedulerJobStarted, AuditResult::Success)
        .ok()?;
    Some(start.audit_event_id.as_str())
}

/// Confirm the referenced postcondition from the full observed ledger and an
/// independently retrieved business audit. No digest is generated or retried.
async fn verify_digest_reference(
    client: &std::sync::Arc<SupabaseClient>,
    candidate: &RecoveryCompletionCandidate,
    completion: &LedgerVerificationMaterialRow,
    rows: &[LedgerVerificationMaterialRow],
) -> Option<(
    crate::types::SchedulerDigestReference,
    crate::ledger::SignedMonthlyDigest,
)> {
    use crate::server::use_cases::verify_monthly_digest::{
        VerifyMonthlyDigestInput, verify_monthly_digest,
    };
    let reference =
        crate::types::SchedulerDigestReference::from_record(completion.payload.as_object()?)?;
    let audit_reference = crate::types::SchedulerDigestReference::from_record(
        candidate.audit_metadata.as_ref()?.as_object()?,
    )?;
    if reference != audit_reference
        || reference.digest_ledger_sequence_no >= candidate.sequence_no
        || (completion.payload["job_name"].as_str() == Some("monthly_digest_generate")
            && candidate.audit_metadata.as_ref()?["result_summary"]["digest_hash"].as_str()
                != Some(reference.digest_hash.as_str()))
    {
        return None;
    }
    let mut digest_rows = rows.iter().filter(|row| {
        row.entry_type == "monthly_digest"
            && row.payload["target_year_month"].as_str()
                == Some(reference.target_year_month.as_str())
    });
    let row = digest_rows.next()?;
    if digest_rows.next().is_some()
        || row.sequence_no.as_i64().ok() != Some(reference.digest_ledger_sequence_no)
        || row.ledger_entry_id.as_canonical_string() != reference.digest_ledger_entry_id
        || row.entry_hash.to_hex() != reference.digest_ledger_entry_hash
        || row.source_event_id.as_deref() != Some(reference.digest_audit_event_id.as_str())
        || row.request_id != reference.digest_request_id
        || row.result != "success"
        || row.error_code.is_some()
        || row.actor_user_id.is_some()
        || row.actor_device_id.is_some()
        || row.target_secret_id.is_some()
        || row.target_secret_version_id.is_some()
        || row.payload["digest_hash"].as_str() != Some(reference.digest_hash.as_str())
        || OffsetDateTime::parse(&row.source_event_at, &Rfc3339).ok()?
            > OffsetDateTime::parse(&completion.source_event_at, &Rfc3339).ok()?
    {
        return None;
    }
    if client
        .scheduler_digest_reference(&reference.target_year_month)
        .await
        .ok()
        .flatten()
        .as_ref()
        != Some(&reference)
    {
        return None;
    }
    let period = crate::ledger::MonthlyDigestPeriod::parse(&reference.target_year_month).ok()?;
    let verified = verify_monthly_digest(
        client,
        &VerifyMonthlyDigestInput {
            period,
            request_id: RequestId::generate().ok()?,
        },
    )
    .await
    .ok()?;
    if verified.digest_hash.to_hex() != reference.digest_hash
        || row.payload["start_sequence_no"].as_u64() != Some(verified.start_sequence_no.get())
        || row.payload["end_sequence_no"].as_u64() != Some(verified.end_sequence_no.get())
        || verified.end_sequence_no >= row.sequence_no
        || row.payload["entry_count"].as_u64() != Some(verified.entry_count)
        || row.source_event_at != verified.digest_generated_at.as_str()
        || row.signature_key_version != verified.signature_key_version
        || row.payload["sbc_signature"].as_str()
            != Some(hex::encode(verified.sbc_signature.as_bytes()).as_str())
    {
        return None;
    }
    Some((reference, verified))
}

/// Independent business result identity from the same signed global chain.
/// No inference from month or timestamp alone and no external storage request.
async fn verify_archive_reference(
    client: &SupabaseClient,
    candidate: &RecoveryCompletionCandidate,
    completion: &LedgerVerificationMaterialRow,
    rows: &[LedgerVerificationMaterialRow],
    digest: &crate::types::SchedulerDigestReference,
    material: &crate::ledger::SignedMonthlyDigest,
) -> Option<crate::types::SchedulerArchiveReference> {
    let reference =
        crate::types::SchedulerArchiveReference::from_record(completion.payload.as_object()?)?;
    let audit = crate::types::SchedulerArchiveReference::from_record(
        candidate.audit_metadata.as_ref()?.as_object()?,
    )?;
    let business = &reference.business;
    if reference.business != audit.business
        || reference.observation != audit.observation
        || business.target_year_month != digest.target_year_month
        || business.digest_hash != digest.digest_hash
        || business.archive_ledger_sequence_no <= digest.digest_ledger_sequence_no
        || business.archive_ledger_sequence_no >= candidate.sequence_no
    {
        return None;
    }
    let mut matches = rows.iter().filter(|row| {
        row.entry_type == "archive_exported" && row.request_id == business.archive_request_id
    });
    let row = matches.next()?;
    let row_time = OffsetDateTime::parse(&row.source_event_at, &Rfc3339).ok()?;
    let completed = OffsetDateTime::parse(&completion.source_event_at, &Rfc3339).ok()?;
    if matches.next().is_some()
        || row.sequence_no.as_i64().ok() != Some(business.archive_ledger_sequence_no)
        || row.ledger_entry_id.as_canonical_string() != business.archive_ledger_entry_id
        || row.entry_hash.to_hex() != business.archive_ledger_entry_hash
        || row.source_event_id.as_deref() != Some(business.archive_audit_event_id.as_str())
        || row.result != "success"
        || row.error_code.is_some()
        || row.actor_user_id.is_some()
        || row.actor_device_id.is_some()
        || row.target_secret_id.is_some()
        || row.target_secret_version_id.is_some()
        || row.payload["archive_key"].as_str() != Some(business.archive_key.as_str())
        || row.payload["target_year_month"].as_str() != Some(business.target_year_month.as_str())
        || row.payload["digest_hash"].as_str() != Some(business.digest_hash.as_str())
        || row_time < OffsetDateTime::parse(material.digest_generated_at.as_str(), &Rfc3339).ok()?
        || row_time > completed
        || reference.observation.retain_time()? <= completed
    {
        return None;
    }
    let request = RequestId::parse(&business.archive_request_id).ok()?;
    if client
        .scheduler_archive_reference(&request)
        .await
        .ok()
        .flatten()
        .as_ref()
        != Some(business)
    {
        return None;
    }
    Some(reference)
}

async fn verify_timestamp_reference(
    client: &SupabaseClient,
    candidate: &RecoveryCompletionCandidate,
    completion: &LedgerVerificationMaterialRow,
    rows: &[LedgerVerificationMaterialRow],
    digest: &crate::types::SchedulerDigestReference,
    material: &crate::ledger::SignedMonthlyDigest,
) -> Option<crate::types::SchedulerTimestampReference> {
    let reference =
        crate::types::SchedulerTimestampReference::from_record(completion.payload.as_object()?)?;
    let audit = crate::types::SchedulerTimestampReference::from_record(
        candidate.audit_metadata.as_ref()?.as_object()?,
    )?;
    let business = &reference.business;
    if reference.business != audit.business
        || reference.observation != audit.observation
        || reference.trust_binding != audit.trust_binding
        || candidate.audit_metadata.as_ref()?["result_summary"]["timestamp_token_hash"].as_str()
            != Some(business.timestamp_token_hash.as_str())
        || business.target_year_month != digest.target_year_month
        || business.digest_hash != digest.digest_hash
        || business.timestamp_ledger_sequence_no <= digest.digest_ledger_sequence_no
        || business.timestamp_ledger_sequence_no >= candidate.sequence_no
    {
        return None;
    }
    let mut matches = rows.iter().filter(|row| {
        row.entry_type == "digest_timestamped" && row.request_id == business.timestamp_request_id
    });
    let row = matches.next()?;
    let row_time = OffsetDateTime::parse(&row.source_event_at, &Rfc3339).ok()?;
    let completed = OffsetDateTime::parse(&completion.source_event_at, &Rfc3339).ok()?;
    if matches.next().is_some()
        || row.sequence_no.as_i64().ok() != Some(business.timestamp_ledger_sequence_no)
        || row.ledger_entry_id.as_canonical_string() != business.timestamp_ledger_entry_id
        || row.entry_hash.to_hex() != business.timestamp_ledger_entry_hash
        || row.source_event_id.as_deref() != Some(business.timestamp_audit_event_id.as_str())
        || row.result != "success"
        || row.error_code.is_some()
        || row.actor_user_id.is_some()
        || row.actor_device_id.is_some()
        || row.target_secret_id.is_some()
        || row.target_secret_version_id.is_some()
        || row.payload["timestamp_token_hash"].as_str()
            != Some(business.timestamp_token_hash.as_str())
        || row.payload["target_year_month"].as_str() != Some(business.target_year_month.as_str())
        || row.payload["digest_hash"].as_str() != Some(business.digest_hash.as_str())
        || row_time < OffsetDateTime::parse(material.digest_generated_at.as_str(), &Rfc3339).ok()?
        || row_time > completed
        || reference.observation.retain_time()? <= completed
    {
        return None;
    }
    let request = RequestId::parse(&business.timestamp_request_id).ok()?;
    if client
        .scheduler_timestamp_reference(&request)
        .await
        .ok()
        .flatten()
        .as_ref()
        != Some(business)
    {
        return None;
    }
    Some(reference)
}

/// Independently check the exact completed restore-test business audit and
/// signed global-ledger row. The result is historical local sample success,
/// not external backup restore, SIEM delivery or current data availability.
async fn verify_restore_reference(
    client: &SupabaseClient,
    candidate: &RecoveryCompletionCandidate,
    completion: &LedgerVerificationMaterialRow,
    rows: &[LedgerVerificationMaterialRow],
) -> Option<crate::types::SchedulerRestoreReference> {
    let reference =
        crate::types::SchedulerRestoreReference::from_record(completion.payload.as_object()?)?;
    let metadata = candidate.audit_metadata.as_ref()?;
    let audit = crate::types::SchedulerRestoreReference::from_record(metadata.as_object()?)?;
    if reference != audit || reference.restore_ledger_sequence_no >= candidate.sequence_no {
        return None;
    }
    let mut matches = rows.iter().filter(|row| {
        row.entry_type == "restore_test_completed" && row.request_id == reference.restore_request_id
    });
    let row = matches.next()?;
    let row_time = OffsetDateTime::parse(&row.source_event_at, &Rfc3339).ok()?;
    let completed = OffsetDateTime::parse(&completion.source_event_at, &Rfc3339).ok()?;
    let started = OffsetDateTime::parse(metadata["started_at"].as_str()?, &Rfc3339).ok()?;
    if matches.next().is_some()
        || row.sequence_no.as_i64().ok() != Some(reference.restore_ledger_sequence_no)
        || row.ledger_entry_id.as_canonical_string() != reference.restore_ledger_entry_id
        || row.entry_hash.to_hex() != reference.restore_ledger_entry_hash
        || row.source_event_id.as_deref() != Some(reference.restore_audit_event_id.as_str())
        || row.result != "success"
        || row.error_code.is_some()
        || row.actor_user_id.is_some()
        || row.actor_device_id.is_some()
        || row.target_secret_id.is_some()
        || row.target_secret_version_id.is_some()
        || row.payload["sample_count"].as_u64() != Some(u64::from(reference.restore_sample_count))
        || row.payload["success_count"].as_u64() != Some(u64::from(reference.restore_sample_count))
        || row.payload["failure_count"].as_u64() != Some(0)
        || row.payload["trigger"].as_str() != Some("background")
        || started > row_time
        || row_time > completed
    {
        return None;
    }
    let request = RequestId::parse(&reference.restore_request_id).ok()?;
    if client
        .scheduler_restore_reference(&request)
        .await
        .ok()
        .flatten()
        .as_ref()
        != Some(&reference)
    {
        return None;
    }
    Some(reference)
}

/// Check every linked migration business transaction in the exact historical
/// workset. This proves only the bounded run's successful mutations, not that
/// all legacy data was converted or that the rows remain unchanged today.
async fn verify_migration_reference(
    client: &SupabaseClient,
    candidate: &RecoveryCompletionCandidate,
    completion: &LedgerVerificationMaterialRow,
    rows: &[LedgerVerificationMaterialRow],
) -> Option<crate::types::SchedulerMigrationReference> {
    use crate::types::{MigrationRunIdentity, SchedulerMigrationReference};
    let payload = completion.payload.as_object()?;
    let identity = MigrationRunIdentity::from_record(payload)?;
    let reference = SchedulerMigrationReference::from_record(payload)?;
    let metadata = candidate.audit_metadata.as_ref()?;
    let audit = SchedulerMigrationReference::from_record(metadata.as_object()?)?;
    if reference != audit {
        return None;
    }
    let started = OffsetDateTime::parse(metadata["started_at"].as_str()?, &Rfc3339).ok()?;
    let completed = OffsetDateTime::parse(&completion.source_event_at, &Rfc3339).ok()?;
    let max_batches = metadata["result_summary"]["max_batches"].as_u64()?;
    let batch_size = metadata["result_summary"]["batch_size"].as_u64()?;
    if u64::from(reference.batch_count) > max_batches || batch_size == 0 || batch_size > 1000 {
        return None;
    }
    let actual = client
        .scheduler_migration_receipts(&identity)
        .await
        .ok()
        .flatten()?;
    if SchedulerMigrationReference::from_rows(
        &identity,
        actual,
        reference.batch_count,
        reference.selected_count,
        reference.success_count,
        reference.failure_count,
    )
    .as_ref()
        != Some(&reference)
    {
        return None;
    }
    let linked_rows: Vec<_> = rows
        .iter()
        .filter(|row| {
            row.entry_type == "envelope_migration_batch_completed"
                && row
                    .payload
                    .as_object()
                    .and_then(MigrationRunIdentity::from_record)
                    .as_ref()
                    == Some(&identity)
        })
        .collect();
    if linked_rows.len() != reference.rows.len() {
        return None;
    }
    for (row, receipt) in linked_rows.into_iter().zip(&reference.rows) {
        let row_time = OffsetDateTime::parse(&row.source_event_at, &Rfc3339).ok()?;
        if row.sequence_no.as_i64().ok() != Some(receipt.sequence_no)
            || receipt.sequence_no >= candidate.sequence_no
            || row.ledger_entry_id.as_canonical_string() != receipt.ledger_entry_id
            || row.entry_hash.to_hex() != receipt.entry_hash
            || row.source_event_id.as_deref() != Some(receipt.audit_event_id.as_str())
            || row.request_id != receipt.request_id
            || row.result != "success"
            || row.error_code.is_some()
            || row.actor_user_id.is_some()
            || row.actor_device_id.is_some()
            || row.target_secret_id.is_some()
            || row.target_secret_version_id.is_some()
            || row.payload["migration_batch_ordinal"].as_u64() != Some(u64::from(receipt.ordinal))
            || row.payload["batch_size"].as_u64() != Some(u64::from(receipt.batch_size))
            || row.payload["success_count"].as_u64() != Some(u64::from(receipt.success_count))
            || row.payload["failure_count"].as_u64() != Some(0)
            || u64::from(receipt.batch_size) > batch_size
            || started > row_time
            || row_time > completed
        {
            return None;
        }
    }
    Some(reference)
}

pub(super) async fn observe_completion(
    client: &std::sync::Arc<SupabaseClient>,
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
        let lifecycle = client
            .scheduler_recovery_lifecycle(
                &snapshot.job_name,
                &slot,
                run.owner_id.0,
                run.fencing_token,
            )
            .await
            .map_err(|_| "scheduler recovery lifecycle lookup failed")?;
        let start_id = matches_lifecycle(&lifecycle, candidate, snapshot, run, &slot);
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
        let needs_digest = matches!(
            snapshot.job_name.as_str(),
            "monthly_digest_generate" | "monthly_archive_upload" | "monthly_timestamping_obtain"
        );
        let needs_archive = snapshot.job_name == "monthly_archive_upload";
        let (digest_reference, digest_material) = if needs_digest {
            match material {
                Some(row) => match verify_digest_reference(client, candidate, row, &rows).await {
                    Some((r, d)) => (Some(r), Some(d)),
                    None => (None, None),
                },
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let archive_reference = if needs_archive {
            match (
                material,
                digest_reference.as_ref(),
                digest_material.as_ref(),
            ) {
                (Some(row), Some(digest), Some(verified)) => {
                    verify_archive_reference(client, candidate, row, &rows, digest, verified).await
                }
                _ => None,
            }
        } else {
            None
        };
        let needs_timestamp = snapshot.job_name == "monthly_timestamping_obtain";
        let timestamp_reference = if needs_timestamp {
            match (
                material,
                digest_reference.as_ref(),
                digest_material.as_ref(),
            ) {
                (Some(row), Some(digest), Some(verified)) => {
                    verify_timestamp_reference(client, candidate, row, &rows, digest, verified)
                        .await
                }
                _ => None,
            }
        } else {
            None
        };
        let needs_restore = snapshot.job_name == "quarterly_restore_drill_reminder";
        let restore_reference = if needs_restore {
            match material {
                Some(row) => verify_restore_reference(client, candidate, row, &rows).await,
                None => None,
            }
        } else {
            None
        };
        let needs_migration = snapshot.job_name == "daily_envelope_lazy_migration";
        let migration_reference = if needs_migration {
            match material {
                Some(row) => verify_migration_reference(client, candidate, row, &rows).await,
                None => None,
            }
        } else {
            None
        };
        let verified = (!needs_digest || digest_reference.is_some())
            && (!needs_archive || archive_reference.is_some())
            && (!needs_timestamp || timestamp_reference.is_some())
            && (!needs_restore || restore_reference.is_some())
            && (!needs_migration || migration_reference.is_some())
            && start_id.is_some()
            && material.is_some_and(|row| matches_record(candidate, row, snapshot, run, &slot))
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
                start_audit_event_id: start_id
                    .ok_or("scheduler recovery start audit absent")?
                    .to_owned(),
                completion_ack_binding: candidate
                    .audit_metadata
                    .as_ref()
                    .and_then(|a| a.get("completion_ack_binding"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                digest_reference,
                archive_reference,
                timestamp_reference,
                restore_reference,
                migration_reference,
                digest_material,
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
    let archive_backend = if matches!(
        job,
        "monthly_archive_upload" | "monthly_timestamping_obtain"
    ) {
        match crate::server::archive::build_backend(config)
            .map_err(|_| "scheduler archive recovery backend unavailable")?
        {
            crate::archive::AnyArchiveBackend::S3(backend) => Some(backend),
            _ => return Err("scheduler archive recovery requires qualified AWS backend"),
        }
    } else {
        None
    };
    let timestamp_verifier = if job == "monthly_timestamping_obtain" {
        Some(
            crate::server::timestamping::build_recovery_verifier()
                .ok_or("scheduler timestamp recovery independent trust unavailable")?,
        )
    } else {
        None
    };
    let result = settle_with_scope(
        &client,
        &appender,
        &scope,
        job,
        archive_backend.as_deref(),
        timestamp_verifier.as_ref(),
    )
    .await?;
    println!("{result}");
    Ok(())
}

/// Private read-only adapter boundary. The production entry point supplies
/// only the qualified concrete S3 backend; tests use an isolated observer.
#[cfg(unix)]
trait ArchiveRecoveryRead {
    async fn read_package(
        &self,
        key: &crate::archive::ArchiveObjectKey,
        package: &crate::archive::ArchiveExportPackage,
    ) -> Option<crate::archive::s3::recovery::AwsArchiveRecoveryEvidence>;
    async fn read_token(
        &self,
        _key: &crate::archive::ArchiveObjectKey,
    ) -> Option<(
        crate::timestamping::TimestampingToken,
        crate::archive::s3::recovery::AwsArchiveRecoveryEvidence,
    )> {
        None
    }
}
#[cfg(unix)]
impl ArchiveRecoveryRead for crate::archive::s3::S3ImmutableArchiveBackend {
    async fn read_package(
        &self,
        key: &crate::archive::ArchiveObjectKey,
        package: &crate::archive::ArchiveExportPackage,
    ) -> Option<crate::archive::s3::recovery::AwsArchiveRecoveryEvidence> {
        self.observe_recovery_package(key, package).await
    }
    async fn read_token(
        &self,
        key: &crate::archive::ArchiveObjectKey,
    ) -> Option<(
        crate::timestamping::TimestampingToken,
        crate::archive::s3::recovery::AwsArchiveRecoveryEvidence,
    )> {
        self.observe_recovery_token(key, None).await
    }
}

#[cfg(unix)]
async fn settle_with_scope(
    client: &std::sync::Arc<SupabaseClient>,
    appender: &crate::server::ledger_appender::LedgerAppender,
    scope: &super::super::recovery_scope::RecoveryScope,
    job: &str,
    archive_backend: Option<&impl ArchiveRecoveryRead>,
    timestamp_verifier: Option<&crate::timestamping::rfc3161::TsaRecoveryVerifier>,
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
    let binding = record
        .completion_ack_binding
        .clone()
        .ok_or("scheduler recovery completion ACK binding absent")?;
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: run.owner_id.0,
        fencing_token: run.fencing_token,
        scheduled_at: run.scheduled_at.0,
    };
    let slot = run
        .scheduled_at
        .0
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| "scheduler recovery slot invalid")?;
    let receipt_proof = super::super::recovery_scope::CompletionAckReceipt {
        binding: binding.clone(),
        job_name: job.to_owned(),
        scheduled_at: slot,
        scheduler_owner_id: run.owner_id.0.hyphenated().to_string(),
        scheduler_generation: run.fencing_token,
        sequence_no: record.sequence_no,
        ledger_entry_id: record.ledger_entry_id.clone(),
        entry_hash: LedgerHash::from_bytea_hex(&record.entry_hash)
            .map_err(|_| "scheduler recovery entry hash invalid")?
            .to_hex(),
        audit_event_id: record.audit_event_id.clone(),
        request_id: record.request_id.clone(),
    };
    scope.verify_completion_ack(job, lease, &receipt_proof)?;
    let archive_reference = if job == "monthly_archive_upload" {
        let reference = record
            .archive_reference
            .as_ref()
            .ok_or("scheduler archive recovery reference absent")?;
        let digest = record
            .digest_material
            .as_ref()
            .ok_or("scheduler archive recovery digest absent")?;
        let backend = archive_backend.ok_or("scheduler archive recovery backend unavailable")?;
        let key = crate::archive::ArchiveObjectKey::for_monthly_digest(&digest.period)
            .map_err(|_| "scheduler archive recovery key invalid")?;
        let package = crate::archive::ArchiveExportPackage::from_digest(digest)
            .map_err(|_| "scheduler archive recovery package invalid")?;
        let current = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            backend.read_package(&key, &package),
        )
        .await
        .ok()
        .flatten()
        .ok_or("scheduler archive recovery external proof unavailable")?;
        let latest = client
            .scheduler_recovery_snapshot(job)
            .await
            .map_err(|_| "scheduler archive recovery observation unavailable")?;
        if !same_observation(&evidence.observation.snapshot, &latest)
            || !reference
                .observation
                .matches_retained_postcondition(&current, latest.observed_at.0)
        {
            return Err("scheduler archive recovery external proof changed");
        }
        Some(reference)
    } else {
        None
    };
    let timestamp_reference = if job == "monthly_timestamping_obtain" {
        let reference = record
            .timestamp_reference
            .as_ref()
            .ok_or("scheduler timestamp recovery reference absent")?;
        let digest = record
            .digest_material
            .as_ref()
            .ok_or("scheduler timestamp recovery digest absent")?;
        let backend = archive_backend.ok_or("scheduler timestamp recovery backend unavailable")?;
        let verifier =
            timestamp_verifier.ok_or("scheduler timestamp recovery trust unavailable")?;
        if verifier.trust_binding() != reference.trust_binding {
            return Err("scheduler timestamp recovery trust changed");
        }
        let key = crate::archive::ArchiveObjectKey::for_timestamping_token(&digest.period)
            .map_err(|_| "scheduler timestamp recovery key invalid")?;
        let (token, current) =
            tokio::time::timeout(std::time::Duration::from_secs(5), backend.read_token(&key))
                .await
                .ok()
                .flatten()
                .ok_or("scheduler timestamp recovery storage proof unavailable")?;
        if crate::timestamping::TimestampingTokenHash::from_token(&token).to_hex()
            != reference.business.timestamp_token_hash
            || !verifier.verifies(&token, &digest.digest_hash)
        {
            return Err("scheduler timestamp recovery token unverified");
        }
        let latest = client
            .scheduler_recovery_snapshot(job)
            .await
            .map_err(|_| "scheduler timestamp recovery observation unavailable")?;
        if !same_observation(&evidence.observation.snapshot, &latest)
            || !reference
                .observation
                .matches_retained_postcondition(&current, latest.observed_at.0)
        {
            return Err("scheduler timestamp recovery storage proof changed");
        }
        Some(reference)
    } else {
        None
    };
    let mut payload_value = serde_json::json!({
        "job_name":job,
        "scheduled_at":run.scheduled_at.0.to_offset(UtcOffset::UTC).format(&Rfc3339).map_err(|_| "scheduler recovery slot invalid")?,
        "scheduler_owner_id":run.owner_id.0.hyphenated().to_string(),
        "scheduler_generation":run.fencing_token,
        "target_sequence_no":record.sequence_no,
        "start_audit_event_id":record.start_audit_event_id,
        "completion_ack_binding":binding,
        "reconciled_entry_hash":LedgerHash::from_bytea_hex(&record.entry_hash).map_err(|_| "scheduler recovery entry hash invalid")?.to_hex()
    });
    if let Some(reference) = record.digest_reference.as_ref() {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = archive_reference {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = timestamp_reference {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = record.restore_reference.as_ref() {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = record.migration_reference.as_ref() {
        reference.insert_into(&mut payload_value);
    }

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
        .prepare_entries_for_write_from_head(&[draft], head)
        .await
        .map_err(|_| "scheduler recovery signing failed")?;
    let [entry] = entries.as_slice() else {
        return Err("scheduler recovery signing incomplete");
    };
    scope.verify_completion_ack(job, lease, &receipt_proof)?;
    let receipt = client
        .call_scheduler_reconcile(&event, entry)
        .await
        .map_err(|_| "scheduler recovery settlement outcome uncertain; observe without retry")?;
    scope.verify_completion_ack(job, lease, &receipt_proof)?;
    Ok(serde_json::json!({
        "outcome":"reconciled_completed", "job_name":job, "previous_process_stopped":true,
        "external_side_effects_applicable":matches!(job,"monthly_archive_upload"|"monthly_timestamping_obtain"), "external_side_effects_verified":matches!(job,"monthly_archive_upload"|"monthly_timestamping_obtain"), "old_slot_retry_authorized":false,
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
        fixture_for_ack(job, slot, owner, None)
    }

    fn fixture_for_ack(
        job: &str,
        slot: &str,
        owner: &str,
        binding: Option<&str>,
    ) -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
    ) {
        let slot_time = OffsetDateTime::parse(slot, &Rfc3339).unwrap();
        let at = |seconds| {
            (slot_time + time::Duration::seconds(seconds))
                .format(&Rfc3339)
                .unwrap()
        };
        let started = at(2);
        let end = at(60);
        let snapshot: RecoverySnapshot = serde_json::from_value(json!({
            "job_name": job, "observed_at":at(5400),
            "run":{"scheduled_at": slot, "status":"started", "owner_id":owner,
                "fencing_token":1, "updated_at":started},
            "lease":{"scheduled_at":slot, "owner_id":null, "fencing_token":1,
                "acquired_at":started, "expires_at":at(3602)}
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
        if let Some(binding) = binding {
            payload_json["completion_ack_binding"] = json!(binding);
        }
        if job == JOB {
            payload_json["target_year_month"] = json!("2026-12");
        }
        let result_summary = if job == JOB {
            json!({"target_year_month":"2026-12"})
        } else if job.starts_with("quarterly_") {
            json!({"reminder":job})
        } else {
            json!({"valid":true,"checked_count":0})
        };
        let entry = LedgerEntryDraft::new(LedgerEntryDraftParts {
            ledger_entry_id: LedgerEntryId::generate().unwrap(),
            sequence_no: LedgerSequenceNo::new(1).unwrap(),
            entry_type: LedgerEntryType::SchedulerJobCompleted,
            source_event_at: SourceEventAt::parse(&end).unwrap(),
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
        let mut candidate = RecoveryCompletionCandidate {
            sequence_no: 1,
            ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
            entry_hash: format!("\\x{}", entry.entry_hash().to_hex()),
            audit_event_id: Some(audit_id.as_canonical_string()),
            audit_request_id: Some(request_id.as_canonical_string()),
            audit_action: Some("scheduler_job_completed".into()),
            audit_result: Some("success".into()),
            audit_metadata: Some(json!({
                "job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,
                "scheduler_generation":1,"duration_ms":58000,"started_at":started,
                "completed_at":end,"source_event_at":end,
                "result_summary":result_summary
            })),
            audit_actor_user_id: None,
            audit_actor_device_id: None,
            audit_target_secret_id: None,
            audit_key_version: None,
        };
        if let Some(binding) = binding {
            candidate.audit_metadata.as_mut().unwrap()["completion_ack_binding"] = json!(binding);
        }
        let material = LedgerVerificationMaterialRow {
            ledger_entry_id: entry.ledger_entry_id().clone(),
            sequence_no: entry.sequence_no(),
            entry_hash: entry.entry_hash(),
            previous_entry_hash: entry.previous_entry_hash(),
            signature: entry.signature(),
            signature_key_version: version,
            entry_type: entry.entry_type().as_str().to_owned(),
            source_event_at: end,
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

    fn lifecycle_fixture(candidate: &RecoveryCompletionCandidate) -> Vec<RecoveryLifecycleAudit> {
        let audit = candidate.audit_metadata.as_ref().unwrap();
        vec![
            RecoveryLifecycleAudit {
                audit_event_id: AuditEventId::generate().unwrap().as_canonical_string(),
                audit_request_id: RequestId::generate().unwrap().as_canonical_string(),
                audit_action: "scheduler_job_started".into(),
                audit_result: "success".into(),
                audit_metadata: json!({
                    "job_name":audit["job_name"],"scheduled_at":audit["scheduled_at"],
                    "scheduler_owner_id":audit["scheduler_owner_id"],"scheduler_generation":audit["scheduler_generation"],
                    "started_at":audit["started_at"],"source_event_at":audit["started_at"],
                }),
                audit_actor_user_id: None,
                audit_actor_device_id: None,
                audit_target_secret_id: None,
                audit_key_version: None,
            },
            RecoveryLifecycleAudit {
                audit_event_id: candidate.audit_event_id.clone().unwrap(),
                audit_request_id: candidate.audit_request_id.clone().unwrap(),
                audit_action: "scheduler_job_completed".into(),
                audit_result: "success".into(),
                audit_metadata: audit.clone(),
                audit_actor_user_id: None,
                audit_actor_device_id: None,
                audit_target_secret_id: None,
                audit_key_version: None,
            },
        ]
    }

    #[test]
    fn exact_lifecycle_refuses_missing_duplicate_failure_mismatched_or_legacy_audit() {
        let (s, c, _) = fixture();
        let run = s.run.as_ref().unwrap();
        let valid = lifecycle_fixture(&c);
        assert_eq!(
            matches_lifecycle(&valid, &c, &s, run, SLOT),
            Some(valid[0].audit_event_id.as_str())
        );
        for (field, value) in [
            ("scheduler_generation", json!(2)),
            (
                "scheduler_owner_id",
                json!("22222222-2222-4222-8222-222222222222"),
            ),
            ("started_at", json!("2027-01-01T03:31:01Z")),
            ("source_event_at", json!("2027-01-01T03:31:01Z")),
        ] {
            let mut rows = lifecycle_fixture(&c);
            rows[0].audit_metadata[field] = value;
            assert!(
                matches_lifecycle(&rows, &c, &s, run, SLOT).is_none(),
                "{field}"
            );
        }
        let mut rows = lifecycle_fixture(&c);
        rows[0]
            .audit_metadata
            .as_object_mut()
            .unwrap()
            .remove("scheduler_generation");
        assert!(matches_lifecycle(&rows, &c, &s, run, SLOT).is_none());
        let mut rows = lifecycle_fixture(&c);
        rows[1].audit_action = "scheduler_job_failed".into();
        assert!(matches_lifecycle(&rows, &c, &s, run, SLOT).is_none());
        let mut rows = lifecycle_fixture(&c);
        rows.push(lifecycle_fixture(&c).remove(0));
        assert!(matches_lifecycle(&rows, &c, &s, run, SLOT).is_none());
        let mut rows = lifecycle_fixture(&c);
        rows[1].audit_metadata["duration_ms"] = json!(1);
        assert!(matches_lifecycle(&rows, &c, &s, run, SLOT).is_none());
        assert!(matches_lifecycle(&valid[1..], &c, &s, run, SLOT).is_none());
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
    #[test]
    fn ack_requires_a_fresh_exact_receipt_and_rejects_prepublication_replacement() {
        use super::super::super::recovery_scope::RecoveryScope;
        use std::os::unix::fs::PermissionsExt;
        for mode in ["replayed", "wrong_hash", "replaced"] {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("mipsorcu-ack-test-{}", hex::encode(random)));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let scope = RecoveryScope::open(&root.join("scope"), true).unwrap();
            let job = "monthly_hash_chain_verify";
            let slot = "2027-01-01T02:00:00Z";
            let scheduled_at = OffsetDateTime::parse(slot, &Rfc3339).unwrap();
            let owner_id = scope.owner(job, scheduled_at).unwrap();
            let owner = owner_id.hyphenated().to_string();
            let lease = crate::server::supabase::SchedulerLease {
                owner_id,
                fencing_token: 1,
                scheduled_at,
            };
            let intent = scope.prepare_ack(job, lease).unwrap();
            let (_, _, material) = fixture_for_ack(job, slot, &owner, Some(intent.binding()));
            let signed = material.try_restore_signed_ledger_entry().unwrap();
            let hash = if mode == "wrong_hash" {
                LedgerHash::genesis()
            } else {
                signed.entry_hash()
            };
            let outcome = crate::types::supabase::AppendLedgerEntryOutcome::new(
                signed.ledger_entry_id().clone(),
                signed.sequence_no(),
                hash,
                crate::LedgerChainHead::new(signed.sequence_no().get(), signed.entry_hash())
                    .unwrap(),
                mode == "replayed",
            );
            let data = root.join(format!(".mipsorcu-ack-{owner}-1.receipt"));
            let marker = root.join(format!(".mipsorcu-ack-{owner}-1.commit"));
            if mode == "replaced" {
                std::fs::rename(&data, root.join("held-data")).unwrap();
                std::fs::write(&data, []).unwrap();
                std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(
                intent
                    .publish_after_validated_receipt(&signed, &outcome)
                    .is_err(),
                "{mode}"
            );
            assert_eq!(std::fs::read(&marker).unwrap().len(), 0, "{mode}");
            assert_eq!(std::fs::read(&data).unwrap().len(), 0, "{mode}");
            drop(scope);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    struct ArchiveFixture {
        reference: crate::types::SchedulerArchiveReference,
        expected_bytes: Vec<u8>,
    }
    #[cfg(unix)]
    struct TimestampFixture {
        reference: crate::types::SchedulerTimestampReference,
        token: crate::timestamping::TimestampingToken,
        verifier: crate::timestamping::rfc3161::TsaRecoveryVerifier,
    }
    #[cfg(unix)]
    struct SyntheticArchiveRead {
        evidence: crate::archive::s3::recovery::AwsArchiveRecoveryEvidence,
        expected: Vec<u8>,
        token: Option<crate::timestamping::TimestampingToken>,
        calls: std::sync::atomic::AtomicUsize,
    }
    #[cfg(unix)]
    impl ArchiveRecoveryRead for SyntheticArchiveRead {
        async fn read_package(
            &self,
            key: &crate::archive::ArchiveObjectKey,
            package: &crate::archive::ArchiveExportPackage,
        ) -> Option<crate::archive::s3::recovery::AwsArchiveRecoveryEvidence> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (key.as_str() == "digests/2026-12/digest.json"
                && package.to_json_bytes().ok()?.as_slice() == self.expected.as_slice())
            .then(|| self.evidence.clone())
        }
        async fn read_token(
            &self,
            key: &crate::archive::ArchiveObjectKey,
        ) -> Option<(
            crate::timestamping::TimestampingToken,
            crate::archive::s3::recovery::AwsArchiveRecoveryEvidence,
        )> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if key.as_str() != "timestamping/2026-12/token.tsr" {
                return None;
            }
            Some((self.token.clone()?, self.evidence.clone()))
        }
    }

    #[cfg(unix)]
    struct DigestFixture {
        reference: crate::types::SchedulerDigestReference,
        preceding_rows: Vec<Value>,
        verification: Value,
        range: Value,
        archive: Option<ArchiveFixture>,
        timestamp: Option<TimestampFixture>,
    }

    #[cfg(unix)]
    fn digest_settlement_fixture(
        job: &str,
        slot: &str,
        owner: &str,
        binding: &str,
    ) -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
        DigestFixture,
    ) {
        use crate::ledger::{
            DigestHash, MonthlyDigestPeriod, SignedLedgerEntry, build_monthly_digest_canonical_form,
        };
        let (snapshot, mut candidate, _) = fixture_for(job, slot, owner);
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let version = LedgerSignatureKeyVersion::new(1).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(version, &seed).unwrap();
        let pubkey = format!("\\x{}", hex::encode(key.verification_key().as_bytes()));
        let make = |n, kind, at: &str, payload, prev| {
            LedgerEntryDraft::new(LedgerEntryDraftParts {
                ledger_entry_id: LedgerEntryId::generate().unwrap(),
                sequence_no: LedgerSequenceNo::new(n).unwrap(),
                entry_type: kind,
                source_event_at: SourceEventAt::parse(at).unwrap(),
                request_id: RequestId::generate().unwrap(),
                source_event_id: Some(AuditEventId::generate().unwrap()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: LedgerResult::Success,
                error_code: None,
                payload: LedgerPayload::new(kind, payload).unwrap(),
                previous_entry_hash: prev,
                signature_key_version: version,
            })
            .unwrap()
            .sign(&key)
            .unwrap()
        };
        let row = |entry: &SignedLedgerEntry| {
            json!({
                "ledger_entry_id":entry.ledger_entry_id().as_canonical_string(),"sequence_no":entry.sequence_no().get(),
                "entry_hash":entry.entry_hash().to_bytea_hex(),"previous_entry_hash":entry.previous_entry_hash().to_bytea_hex(),
                "signature":entry.signature().to_bytea_hex(),"signature_key_version":version.get(),"entry_type":entry.entry_type().as_str(),
                "source_event_at":entry.source_event_at().as_str(),"request_id":entry.request_id().as_canonical_string(),
                "source_event_id":entry.source_event_id().unwrap().as_canonical_string(),"target_secret_id":null,"target_secret_version_id":null,
                "actor_user_id":null,"actor_device_id":null,"result":"success","error_code":null,"payload":entry.payload().as_value(),
                "canonicalization_version":LEDGER_CANONICALIZATION_VERSION_V1 as i32,"hash_algorithm":LEDGER_HASH_ALGORITHM_SHA3_256,
                "signature_algorithm":LEDGER_SIGNATURE_ALGORITHM_ED25519,"pk_key_version":1,"pk_public_key":pubkey,
                "pk_algorithm":"ed25519","pk_status":"active","pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null,
            })
        };
        let first = make(
            1,
            LedgerEntryType::IntegrityCheckCompleted,
            "2026-12-31T12:00:00Z",
            json!({
                "checked_secret_count":0,"checked_secret_version_count":0,"checked_audit_event_count":0,"violation_count":0,"duration_ms":1,
            }),
            LedgerHash::genesis(),
        );
        let period = MonthlyDigestPeriod::parse("2026-12").unwrap();
        let generated = SourceEventAt::parse("2027-01-01T01:00:00Z").unwrap();
        let canonical = build_monthly_digest_canonical_form(
            &period,
            first.sequence_no(),
            first.sequence_no(),
            first.entry_hash(),
            first.entry_hash(),
            1,
            &generated,
            version,
        )
        .unwrap();
        let digest_hash = DigestHash::from_canonical_bytes(&canonical).to_hex();
        let digest_signature = key.sign_raw_bytes(version, canonical.as_bytes()).unwrap();
        let signature = hex::encode(digest_signature.as_bytes());
        let digest = make(
            2,
            LedgerEntryType::MonthlyDigest,
            generated.as_str(),
            json!({
                "target_year_month":period.as_str(),"digest_hash":digest_hash,"start_sequence_no":1,"end_sequence_no":1,"entry_count":1,"sbc_signature":signature,
            }),
            first.entry_hash(),
        );
        let reference = crate::types::SchedulerDigestReference {
            target_year_month: period.as_str().into(),
            digest_hash: digest_hash.clone(),
            digest_ledger_entry_id: digest.ledger_entry_id().as_canonical_string(),
            digest_ledger_entry_hash: digest.entry_hash().to_hex(),
            digest_ledger_sequence_no: 2,
            digest_audit_event_id: digest.source_event_id().unwrap().as_canonical_string(),
            digest_request_id: digest.request_id().as_canonical_string(),
        };
        let mut payload = json!({"job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,"scheduler_generation":1,"trigger":"background","duration_ms":58000,"completion_ack_binding":binding});
        reference.insert_into(&mut payload);
        let audit = candidate.audit_metadata.as_mut().unwrap();
        reference.insert_into(audit);
        audit["result_summary"] =
            json!({"target_year_month":period.as_str(),"digest_hash":digest_hash});
        audit["completion_ack_binding"] = json!(binding);
        let mut preceding_rows = vec![row(&first), row(&digest)];
        let (archive, timestamp, completion_sequence, previous) = if job == "monthly_archive_upload"
        {
            let archive_time = (OffsetDateTime::parse(slot, &Rfc3339).unwrap()
                + time::Duration::seconds(3))
            .format(&Rfc3339)
            .unwrap();
            let archive_entry = make(
                3,
                LedgerEntryType::ArchiveExported,
                &archive_time,
                json!({"target_year_month":period.as_str(),"digest_hash":digest_hash,"archive_key":"digests/2026-12/digest.json"}),
                digest.entry_hash(),
            );
            let business = crate::types::ArchiveBusinessReference {
                target_year_month: period.as_str().into(),
                digest_hash: digest_hash.clone(),
                archive_key: "digests/2026-12/digest.json".into(),
                archive_ledger_entry_id: archive_entry.ledger_entry_id().as_canonical_string(),
                archive_ledger_entry_hash: archive_entry.entry_hash().to_hex(),
                archive_ledger_sequence_no: 3,
                archive_audit_event_id: archive_entry
                    .source_event_id()
                    .unwrap()
                    .as_canonical_string(),
                archive_request_id: archive_entry.request_id().as_canonical_string(),
            };
            let observation=serde_json::from_value(json!({"archive_destination_binding":"ab".repeat(32),"archive_version_binding":"bc".repeat(32),"archive_package_binding":"cd".repeat(32),"archive_retain_until":"2027-02-01T00:00:00Z"})).unwrap();
            let archive_reference = crate::types::SchedulerArchiveReference {
                business,
                observation,
            };
            archive_reference.insert_into(&mut payload);
            archive_reference.insert_into(audit);
            let expected_digest = crate::ledger::SignedMonthlyDigest {
                period: period.clone(),
                start_sequence_no: first.sequence_no(),
                end_sequence_no: first.sequence_no(),
                start_entry_hash: first.entry_hash(),
                end_entry_hash: first.entry_hash(),
                entry_count: 1,
                digest_generated_at: generated.clone(),
                signature_key_version: version,
                canonical_bytes: canonical,
                digest_hash: DigestHash::from_canonical_bytes(
                    &build_monthly_digest_canonical_form(
                        &period,
                        first.sequence_no(),
                        first.sequence_no(),
                        first.entry_hash(),
                        first.entry_hash(),
                        1,
                        &generated,
                        version,
                    )
                    .unwrap(),
                ),
                sbc_signature: digest_signature,
            };
            let expected_bytes =
                crate::archive::ArchiveExportPackage::from_digest(&expected_digest)
                    .unwrap()
                    .to_json_bytes()
                    .unwrap();
            preceding_rows.push(row(&archive_entry));
            (
                Some(ArchiveFixture {
                    reference: archive_reference,
                    expected_bytes,
                }),
                None,
                4,
                archive_entry.entry_hash(),
            )
        } else if job == "monthly_timestamping_obtain" {
            let digest_value = DigestHash::from_canonical_bytes(&canonical);
            let (token, verifier) =
                crate::timestamping::rfc3161::recovery_fixture::signed_token_and_verifier(
                    &digest_value,
                );
            let token_hash =
                crate::timestamping::TimestampingTokenHash::from_token(&token).to_hex();
            let at = (OffsetDateTime::parse(slot, &Rfc3339).unwrap() + time::Duration::seconds(3))
                .format(&Rfc3339)
                .unwrap();
            let business_entry = make(
                3,
                LedgerEntryType::DigestTimestamped,
                &at,
                json!({
                    "target_year_month":period.as_str(),"digest_hash":digest_hash,"timestamp_token_hash":token_hash
                }),
                digest.entry_hash(),
            );
            let business = crate::types::TimestampBusinessReference {
                target_year_month: period.as_str().into(),
                digest_hash: digest_hash.clone(),
                timestamp_key: "timestamping/2026-12/token.tsr".into(),
                timestamp_token_hash: token_hash.clone(),
                timestamp_ledger_entry_id: business_entry.ledger_entry_id().as_canonical_string(),
                timestamp_ledger_entry_hash: business_entry.entry_hash().to_hex(),
                timestamp_ledger_sequence_no: 3,
                timestamp_audit_event_id: business_entry
                    .source_event_id()
                    .unwrap()
                    .as_canonical_string(),
                timestamp_request_id: business_entry.request_id().as_canonical_string(),
            };
            let observation=serde_json::from_value(json!({
                "archive_destination_binding":"ab".repeat(32),"archive_version_binding":"bc".repeat(32),"archive_package_binding":"cd".repeat(32),"archive_retain_until":"2027-02-01T00:00:00Z"
            })).unwrap();
            let timestamp_reference = crate::types::SchedulerTimestampReference {
                business,
                observation,
                trust_binding: verifier.trust_binding(),
            };
            timestamp_reference.insert_into(&mut payload);
            timestamp_reference.insert_into(audit);
            audit["result_summary"]["timestamp_token_hash"] = json!(token_hash);
            preceding_rows.push(row(&business_entry));
            (
                None,
                Some(TimestampFixture {
                    reference: timestamp_reference,
                    token,
                    verifier,
                }),
                4,
                business_entry.entry_hash(),
            )
        } else {
            (None, None, 3, digest.entry_hash())
        };
        let completion = make(
            completion_sequence,
            LedgerEntryType::SchedulerJobCompleted,
            audit["source_event_at"].as_str().unwrap(),
            payload,
            previous,
        );
        candidate.sequence_no = completion_sequence as i64;
        candidate.ledger_entry_id = completion.ledger_entry_id().as_canonical_string();
        candidate.entry_hash = completion.entry_hash().to_bytea_hex();
        candidate.audit_event_id =
            Some(completion.source_event_id().unwrap().as_canonical_string());
        candidate.audit_request_id = Some(completion.request_id().as_canonical_string());
        let verification = json!({"start_sequence_no":1,"end_sequence_no":1,"stored_entry_count":1,"stored_digest_hash":digest_hash,
            "target_year_month":period.as_str(),"digest_generated_at":generated.as_str(),"signature":digest.signature().to_bytea_hex(),
            "sbc_signature":signature,"signature_key_version":1,"public_key":pubkey,"start_entry_hash":first.entry_hash().to_bytea_hex(),"end_entry_hash":first.entry_hash().to_bytea_hex()});
        let range = json!({"start_sequence_no":1,"end_sequence_no":1,"entry_count":1,"start_entry_hash":first.entry_hash().to_bytea_hex(),"end_entry_hash":first.entry_hash().to_bytea_hex()});
        (
            snapshot,
            candidate,
            LedgerVerificationMaterialRow {
                ledger_entry_id: completion.ledger_entry_id().clone(),
                sequence_no: completion.sequence_no(),
                entry_hash: completion.entry_hash(),
                previous_entry_hash: completion.previous_entry_hash(),
                signature: completion.signature(),
                signature_key_version: version,
                entry_type: completion.entry_type().as_str().into(),
                source_event_at: completion.source_event_at().as_str().into(),
                request_id: completion.request_id().as_canonical_string(),
                source_event_id: Some(completion.source_event_id().unwrap().as_canonical_string()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: "success".into(),
                error_code: None,
                payload: completion.payload().as_value(),
                canonicalization_version: LEDGER_CANONICALIZATION_VERSION_V1 as i32,
                hash_algorithm: LEDGER_HASH_ALGORITHM_SHA3_256.into(),
                signature_algorithm: LEDGER_SIGNATURE_ALGORITHM_ED25519.into(),
                pk_key_version: Some(1),
                pk_public_key: Some(pubkey.clone()),
                pk_algorithm: Some("ed25519".into()),
                pk_status: Some("active".into()),
            },
            DigestFixture {
                reference,
                preceding_rows,
                verification,
                range,
                archive,
                timestamp,
            },
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn monthly_digest_settlement_checks_exact_signed_postcondition() {
        settlement_for("monthly_digest_generate", "2027-01-01T03:00:00Z", false).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn monthly_digest_wrong_business_reference_keeps_hold() {
        settlement_for("monthly_digest_generate", "2027-01-01T03:00:00Z", true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn archive_settlement_uses_only_the_verified_existing_postcondition() {
        settlement_for("monthly_archive_upload", "2027-01-01T03:30:00Z", false).await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn changed_external_version_keeps_archive_held() {
        settlement_for("monthly_archive_upload", "2027-01-01T03:30:00Z", true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn held_scope_and_signed_completion_reach_only_one_atomic_settlement() {
        settlement_for("monthly_hash_chain_verify", "2027-01-01T02:00:00Z", false).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quarterly_signing_key_reminder_only_settles_exact_success() {
        settlement_for(
            "quarterly_signing_key_review_reminder",
            "2027-01-01T05:10:00Z",
            false,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quarterly_auditor_reminder_only_settles_exact_success() {
        settlement_for(
            "quarterly_auditor_privilege_review_reminder",
            "2027-01-01T05:20:00Z",
            false,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timestamp_settlement_validates_a_preserved_signed_token_without_resend() {
        settlement_for("monthly_timestamping_obtain", "2027-01-01T04:00:00Z", false).await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn replaced_timestamp_token_cannot_settle() {
        settlement_for("monthly_timestamping_obtain", "2027-01-01T04:00:00Z", true).await;
    }

    #[cfg(unix)]
    struct RestoreFixture {
        reference: crate::types::SchedulerRestoreReference,
        row: Value,
    }

    #[cfg(unix)]
    fn restore_settlement_fixture(
        slot: &str,
        owner: &str,
        binding: &str,
    ) -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
        RestoreFixture,
    ) {
        let job = "quarterly_restore_drill_reminder";
        let (snapshot, mut candidate, _) = fixture_for(job, slot, owner);
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let version = LedgerSignatureKeyVersion::new(1).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(version, &seed).unwrap();
        let pubkey = format!("\\x{}", hex::encode(key.verification_key().as_bytes()));
        let make = |n, kind, at: &str, payload, prev| {
            LedgerEntryDraft::new(LedgerEntryDraftParts {
                ledger_entry_id: LedgerEntryId::generate().unwrap(),
                sequence_no: LedgerSequenceNo::new(n).unwrap(),
                entry_type: kind,
                source_event_at: SourceEventAt::parse(at).unwrap(),
                request_id: RequestId::generate().unwrap(),
                source_event_id: Some(AuditEventId::generate().unwrap()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: LedgerResult::Success,
                error_code: None,
                payload: LedgerPayload::new(kind, payload).unwrap(),
                previous_entry_hash: prev,
                signature_key_version: version,
            })
            .unwrap()
            .sign(&key)
            .unwrap()
        };
        let row = |entry: &crate::ledger::SignedLedgerEntry| {
            json!({
                "ledger_entry_id":entry.ledger_entry_id().as_canonical_string(),"sequence_no":entry.sequence_no().get(),
                "entry_hash":entry.entry_hash().to_bytea_hex(),"previous_entry_hash":entry.previous_entry_hash().to_bytea_hex(),
                "signature":entry.signature().to_bytea_hex(),"signature_key_version":version.get(),"entry_type":entry.entry_type().as_str(),
                "source_event_at":entry.source_event_at().as_str(),"request_id":entry.request_id().as_canonical_string(),
                "source_event_id":entry.source_event_id().unwrap().as_canonical_string(),"target_secret_id":null,"target_secret_version_id":null,
                "actor_user_id":null,"actor_device_id":null,"result":"success","error_code":null,"payload":entry.payload().as_value(),
                "canonicalization_version":LEDGER_CANONICALIZATION_VERSION_V1 as i32,"hash_algorithm":LEDGER_HASH_ALGORITHM_SHA3_256,
                "signature_algorithm":LEDGER_SIGNATURE_ALGORITHM_ED25519,"pk_key_version":1,"pk_public_key":pubkey,
                "pk_algorithm":"ed25519","pk_status":"active","pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null
            })
        };
        let count = if slot.starts_with("2026-10") { 0 } else { 2 };
        let at = (OffsetDateTime::parse(slot, &Rfc3339).unwrap() + time::Duration::seconds(3))
            .format(&Rfc3339)
            .unwrap();
        let business = make(
            1,
            LedgerEntryType::RestoreTestCompleted,
            &at,
            json!({
                "sample_count":count,"success_count":count,"failure_count":0,"trigger":"background","duration_ms":10
            }),
            LedgerHash::genesis(),
        );
        let reference = crate::types::SchedulerRestoreReference {
            restore_ledger_entry_id: business.ledger_entry_id().as_canonical_string(),
            restore_ledger_entry_hash: business.entry_hash().to_hex(),
            restore_ledger_sequence_no: 1,
            restore_request_id: business.request_id().as_canonical_string(),
            restore_audit_event_id: business.source_event_id().unwrap().as_canonical_string(),
            restore_sample_count: count,
        };
        let mut payload = json!({"job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,"scheduler_generation":1,"trigger":"background","duration_ms":58000,"completion_ack_binding":binding});
        reference.insert_into(&mut payload);
        let audit = candidate.audit_metadata.as_mut().unwrap();
        reference.insert_into(audit);
        audit["completion_ack_binding"] = json!(binding);
        let completion = make(
            2,
            LedgerEntryType::SchedulerJobCompleted,
            audit["source_event_at"].as_str().unwrap(),
            payload,
            business.entry_hash(),
        );
        candidate.sequence_no = 2;
        candidate.ledger_entry_id = completion.ledger_entry_id().as_canonical_string();
        candidate.entry_hash = completion.entry_hash().to_bytea_hex();
        candidate.audit_event_id =
            Some(completion.source_event_id().unwrap().as_canonical_string());
        candidate.audit_request_id = Some(completion.request_id().as_canonical_string());
        (
            snapshot,
            candidate,
            LedgerVerificationMaterialRow {
                ledger_entry_id: completion.ledger_entry_id().clone(),
                sequence_no: completion.sequence_no(),
                entry_hash: completion.entry_hash(),
                previous_entry_hash: completion.previous_entry_hash(),
                signature: completion.signature(),
                signature_key_version: version,
                entry_type: completion.entry_type().as_str().into(),
                source_event_at: completion.source_event_at().as_str().into(),
                request_id: completion.request_id().as_canonical_string(),
                source_event_id: Some(completion.source_event_id().unwrap().as_canonical_string()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: "success".into(),
                error_code: None,
                payload: completion.payload().as_value(),
                canonicalization_version: LEDGER_CANONICALIZATION_VERSION_V1 as i32,
                hash_algorithm: LEDGER_HASH_ALGORITHM_SHA3_256.into(),
                signature_algorithm: LEDGER_SIGNATURE_ALGORITHM_ED25519.into(),
                pk_key_version: Some(1),
                pk_public_key: Some(pubkey.clone()),
                pk_algorithm: Some("ed25519".into()),
                pk_status: Some("active".into()),
            },
            RestoreFixture {
                reference,
                row: row(&business),
            },
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restore_settlement_requires_the_exact_signed_internal_result() {
        settlement_for(
            "quarterly_restore_drill_reminder",
            "2027-01-01T05:00:00Z",
            false,
        )
        .await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn empty_but_successful_restore_sample_can_settle_without_repeating() {
        settlement_for(
            "quarterly_restore_drill_reminder",
            "2026-10-01T05:00:00Z",
            false,
        )
        .await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn mismatched_restore_business_reference_keeps_held_run() {
        settlement_for(
            "quarterly_restore_drill_reminder",
            "2027-01-01T05:00:00Z",
            true,
        )
        .await;
    }

    #[cfg(unix)]
    struct MigrationFixture {
        reference: crate::types::SchedulerMigrationReference,
        rows: Vec<Value>,
    }

    #[cfg(unix)]
    fn migration_settlement_fixture(
        slot: &str,
        owner: &str,
        binding: &str,
    ) -> (
        RecoverySnapshot,
        RecoveryCompletionCandidate,
        LedgerVerificationMaterialRow,
        MigrationFixture,
    ) {
        let job = "daily_envelope_lazy_migration";
        let (snapshot, mut candidate, _) = fixture_for(job, slot, owner);
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let version = LedgerSignatureKeyVersion::new(1).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(version, &seed).unwrap();
        let pubkey = format!("\\x{}", hex::encode(key.verification_key().as_bytes()));
        let make = |n, kind, at: &str, payload, prev| {
            LedgerEntryDraft::new(LedgerEntryDraftParts {
                ledger_entry_id: LedgerEntryId::generate().unwrap(),
                sequence_no: LedgerSequenceNo::new(n).unwrap(),
                entry_type: kind,
                source_event_at: SourceEventAt::parse(at).unwrap(),
                request_id: RequestId::generate().unwrap(),
                source_event_id: Some(AuditEventId::generate().unwrap()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: LedgerResult::Success,
                error_code: None,
                payload: LedgerPayload::new(kind, payload).unwrap(),
                previous_entry_hash: prev,
                signature_key_version: version,
            })
            .unwrap()
            .sign(&key)
            .unwrap()
        };
        let row = |entry: &crate::ledger::SignedLedgerEntry| {
            json!({
                "ledger_entry_id":entry.ledger_entry_id().as_canonical_string(),"sequence_no":entry.sequence_no().get(),
                "entry_hash":entry.entry_hash().to_bytea_hex(),"previous_entry_hash":entry.previous_entry_hash().to_bytea_hex(),
                "signature":entry.signature().to_bytea_hex(),"signature_key_version":version.get(),"entry_type":entry.entry_type().as_str(),
                "source_event_at":entry.source_event_at().as_str(),"request_id":entry.request_id().as_canonical_string(),
                "source_event_id":entry.source_event_id().unwrap().as_canonical_string(),"target_secret_id":null,"target_secret_version_id":null,
                "actor_user_id":null,"actor_device_id":null,"result":"success","error_code":null,"payload":entry.payload().as_value(),
                "canonicalization_version":LEDGER_CANONICALIZATION_VERSION_V1 as i32,"hash_algorithm":LEDGER_HASH_ALGORITHM_SHA3_256,
                "signature_algorithm":LEDGER_SIGNATURE_ALGORITHM_ED25519,"pk_key_version":1,"pk_public_key":pubkey,
                "pk_algorithm":"ed25519","pk_status":"active","pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null
            })
        };
        let identity =
            crate::types::MigrationRunIdentity::new(slot.into(), owner.into(), 1).unwrap();
        let count: u32 = if slot.starts_with("2026-12-31") { 0 } else { 2 };
        let mut business_rows = Vec::new();
        let mut receipts = Vec::new();
        let mut previous = LedgerHash::genesis();
        for ordinal in 1..=count {
            let at = (OffsetDateTime::parse(slot, &Rfc3339).unwrap()
                + time::Duration::seconds(2 + i64::from(ordinal)))
            .format(&Rfc3339)
            .unwrap();
            let mut batch = json!({"batch_size":1,"success_count":1,"failure_count":0});
            identity.insert_batch_link(&mut batch, ordinal);
            let entry = make(
                u64::from(ordinal),
                LedgerEntryType::EnvelopeMigrationBatchCompleted,
                &at,
                batch,
                previous,
            );
            receipts.push(crate::types::MigrationBatchReceipt {
                ordinal,
                sequence_no: i64::from(ordinal),
                ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
                entry_hash: entry.entry_hash().to_hex(),
                audit_event_id: entry.source_event_id().unwrap().as_canonical_string(),
                request_id: entry.request_id().as_canonical_string(),
                batch_size: 1,
                success_count: 1,
                failure_count: 0,
            });
            previous = entry.entry_hash();
            business_rows.push(row(&entry));
        }
        let reference = crate::types::SchedulerMigrationReference::from_rows(
            &identity,
            receipts,
            count,
            u64::from(count),
            u64::from(count),
            0,
        )
        .unwrap();
        let mut payload = json!({"job_name":job,"scheduled_at":slot,"scheduler_owner_id":owner,"scheduler_generation":1,"trigger":"background","duration_ms":58000,"completion_ack_binding":binding});
        reference.insert_into(&mut payload);
        let audit = candidate.audit_metadata.as_mut().unwrap();
        reference.insert_into(audit);
        audit["completion_ack_binding"] = json!(binding);
        audit["result_summary"] = json!({"batch_size":10,"max_batches":10});
        let completion = make(
            u64::from(count) + 1,
            LedgerEntryType::SchedulerJobCompleted,
            audit["source_event_at"].as_str().unwrap(),
            payload,
            previous,
        );
        candidate.sequence_no = i64::from(count) + 1;
        candidate.ledger_entry_id = completion.ledger_entry_id().as_canonical_string();
        candidate.entry_hash = completion.entry_hash().to_bytea_hex();
        candidate.audit_event_id =
            Some(completion.source_event_id().unwrap().as_canonical_string());
        candidate.audit_request_id = Some(completion.request_id().as_canonical_string());
        (
            snapshot,
            candidate,
            LedgerVerificationMaterialRow {
                ledger_entry_id: completion.ledger_entry_id().clone(),
                sequence_no: completion.sequence_no(),
                entry_hash: completion.entry_hash(),
                previous_entry_hash: completion.previous_entry_hash(),
                signature: completion.signature(),
                signature_key_version: version,
                entry_type: completion.entry_type().as_str().into(),
                source_event_at: completion.source_event_at().as_str().into(),
                request_id: completion.request_id().as_canonical_string(),
                source_event_id: Some(completion.source_event_id().unwrap().as_canonical_string()),
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: "success".into(),
                error_code: None,
                payload: completion.payload().as_value(),
                canonicalization_version: LEDGER_CANONICALIZATION_VERSION_V1 as i32,
                hash_algorithm: LEDGER_HASH_ALGORITHM_SHA3_256.into(),
                signature_algorithm: LEDGER_SIGNATURE_ALGORITHM_ED25519.into(),
                pk_key_version: Some(1),
                pk_public_key: Some(pubkey.clone()),
                pk_algorithm: Some("ed25519".into()),
                pk_status: Some("active".into()),
            },
            MigrationFixture {
                reference,
                rows: business_rows,
            },
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn migration_settlement_checks_every_linked_signed_batch() {
        settlement_for(
            "daily_envelope_lazy_migration",
            "2027-01-01T04:00:00Z",
            false,
        )
        .await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn migration_settlement_zero_workset_is_explicit_success_only() {
        settlement_for(
            "daily_envelope_lazy_migration",
            "2026-12-31T04:00:00Z",
            false,
        )
        .await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn mismatched_migration_business_receipt_keeps_hold() {
        settlement_for(
            "daily_envelope_lazy_migration",
            "2027-01-01T04:00:00Z",
            true,
        )
        .await;
    }

    #[cfg(unix)]
    async fn settlement_for(job: &'static str, slot: &'static str, reject_reference: bool) {
        use super::super::super::recovery_scope::RecoveryScope;
        use crate::ledger::{LedgerSignature, SignedLedgerEntry, SignedLedgerEntryParts};
        use crate::server::ledger_appender::LedgerAppender;
        use std::{os::unix::fs::PermissionsExt, sync::Arc};
        use wiremock::{
            Mock, MockServer, Request, ResponseTemplate,
            matchers::{body_json, method, path},
        };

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
        let lease = crate::server::supabase::SchedulerLease {
            owner_id: uuid::Uuid::parse_str(&owner).unwrap(),
            fencing_token: 1,
            scheduled_at: OffsetDateTime::parse(slot, &Rfc3339).unwrap(),
        };
        let intent = scope.prepare_ack(job, lease).unwrap();
        let binding = intent.binding().to_owned();
        let (snapshot, candidate, material, digest_fixture, restore_fixture, migration_fixture) =
            if matches!(
                job,
                "monthly_digest_generate"
                    | "monthly_archive_upload"
                    | "monthly_timestamping_obtain"
            ) {
                let (snapshot, candidate, material, fixture) =
                    digest_settlement_fixture(job, slot, &owner, &binding);
                (snapshot, candidate, material, Some(fixture), None, None)
            } else if job == "quarterly_restore_drill_reminder" {
                let (snapshot, candidate, material, fixture) =
                    restore_settlement_fixture(slot, &owner, &binding);
                (snapshot, candidate, material, None, Some(fixture), None)
            } else if job == "daily_envelope_lazy_migration" {
                let (snapshot, candidate, material, fixture) =
                    migration_settlement_fixture(slot, &owner, &binding);
                (snapshot, candidate, material, None, None, Some(fixture))
            } else {
                let (snapshot, candidate, material) =
                    fixture_for_ack(job, slot, &owner, Some(&binding));
                (snapshot, candidate, material, None, None, None)
            };
        let original_sequence = material.sequence_no.get();
        let next_sequence = original_sequence + 1;
        let signed = material.try_restore_signed_ledger_entry().unwrap();
        let outcome = crate::types::supabase::AppendLedgerEntryOutcome::new(
            signed.ledger_entry_id().clone(),
            signed.sequence_no(),
            signed.entry_hash(),
            crate::LedgerChainHead::new(signed.sequence_no().get(), signed.entry_hash()).unwrap(),
            false,
        );
        let expected = super::super::super::recovery_scope::CompletionAckReceipt {
            binding: binding.clone(),
            job_name: job.into(),
            scheduled_at: slot.into(),
            scheduler_owner_id: owner.clone(),
            scheduler_generation: 1,
            sequence_no: original_sequence,
            ledger_entry_id: signed.ledger_entry_id().as_canonical_string(),
            entry_hash: signed.entry_hash().to_hex(),
            audit_event_id: signed.source_event_id().unwrap().as_canonical_string(),
            request_id: signed.request_id().as_canonical_string(),
        };
        assert!(scope.verify_completion_ack(job, lease, &expected).is_err());
        assert!(scope.prepare_ack(job, lease).is_err());
        intent
            .publish_after_validated_receipt(&signed, &outcome)
            .unwrap();
        assert!(scope.verify_completion_ack(job, lease, &expected).is_ok());
        let commit = root.join(format!(".mipsorcu-ack-{owner}-1.commit"));
        let digest = std::fs::read(&commit).unwrap();
        std::fs::write(&commit, &digest[..31]).unwrap();
        assert!(scope.verify_completion_ack(job, lease, &expected).is_err());
        std::fs::write(&commit, &digest).unwrap();
        let renamed = root.join("commit-held");
        std::fs::rename(&commit, &renamed).unwrap();
        std::fs::write(&commit, &digest).unwrap();
        std::fs::set_permissions(&commit, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(scope.verify_completion_ack(job, lease, &expected).is_err());
        std::fs::remove_file(&commit).unwrap();
        std::fs::rename(&renamed, &commit).unwrap();
        assert!(scope.verify_completion_ack(job, lease, &expected).is_ok());
        let lifecycle = lifecycle_fixture(&candidate);
        let start_id = lifecycle[0].audit_event_id.clone();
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
            .expect(
                if matches!(
                    job,
                    "monthly_archive_upload" | "monthly_timestamping_obtain"
                ) && !(job == "monthly_timestamping_obtain" && reject_reference)
                {
                    3
                } else {
                    2
                },
            )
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
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_scheduler_recovery_lifecycle"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&lifecycle))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/ledger_chain_state"))
            .respond_with(ResponseTemplate::new(200).set_body_json([
                json!({"last_sequence_no":original_sequence,"last_entry_hash":material.entry_hash.to_bytea_hex()}),
            ]))
            .expect(1)
            .mount(&mock)
            .await;
        let reject_digest = reject_reference && job == "monthly_digest_generate";
        let mut synthetic_archive = None;
        let archive_reference = digest_fixture
            .as_ref()
            .and_then(|f| f.archive.as_ref())
            .map(|a| a.reference.clone());
        let digest_reference = digest_fixture
            .as_ref()
            .map(|fixture| fixture.reference.clone());
        let timestamp_reference = digest_fixture
            .as_ref()
            .and_then(|f| f.timestamp.as_ref())
            .map(|t| t.reference.clone());
        let mut timestamp_verifier = None;

        let restore_reference = restore_fixture.as_ref().map(|f| f.reference.clone());
        let migration_reference = migration_fixture.as_ref().map(|f| f.reference.clone());
        let mut materials = Vec::new();
        if let Some(mut fixture) = restore_fixture {
            if reject_reference {
                fixture.reference.restore_sample_count = 3;
            }
            Mock::given(method("POST"))
                .and(path("/rest/v1/rpc/rpc_scheduler_restore_reference"))
                .and(body_json(
                    json!({"p_request_id":fixture.reference.restore_request_id}),
                ))
                .respond_with(ResponseTemplate::new(200).set_body_json([&fixture.reference]))
                .expect(1)
                .mount(&mock)
                .await;
            materials.push(fixture.row);
        }
        if let Some(mut fixture) = digest_fixture {
            if reject_digest {
                fixture.reference.digest_request_id =
                    RequestId::generate().unwrap().as_canonical_string();
            }
            Mock::given(method("POST"))
                .and(path("/rest/v1/rpc/rpc_scheduler_monthly_digest_reference"))
                .and(body_json(json!({"p_year_month":"2026-12"})))
                .respond_with(ResponseTemplate::new(200).set_body_json([&fixture.reference]))
                .expect(1)
                .mount(&mock)
                .await;
            Mock::given(method("POST"))
                .and(path(
                    "/rest/v1/rpc/rpc_fetch_monthly_digest_for_verification",
                ))
                .and(body_json(json!({"p_year_month":"2026-12"})))
                .respond_with(ResponseTemplate::new(200).set_body_json([fixture.verification]))
                .expect(if reject_digest { 0 } else { 1 })
                .mount(&mock)
                .await;
            Mock::given(method("POST"))
                .and(path("/rest/v1/rpc/rpc_fetch_ledger_range_for_month"))
                .and(body_json(json!({"p_year_month":"2026-12"})))
                .respond_with(ResponseTemplate::new(200).set_body_json([fixture.range]))
                .expect(if reject_digest { 0 } else { 1 })
                .mount(&mock)
                .await;
            Mock::given(method("POST"))
                .and(path(
                    "/rest/v1/rpc/rpc_export_ledger_verification_materials",
                ))
                .and(body_json(
                    json!({"p_start_sequence_no":1,"p_end_sequence_no":1}),
                ))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json([&fixture.preceding_rows[0]]),
                )
                .expect(if reject_digest { 0 } else { 1 })
                .mount(&mock)
                .await;
            if let Some(archive) = fixture.archive {
                Mock::given(method("POST"))
                    .and(path("/rest/v1/rpc/rpc_scheduler_archive_reference"))
                    .and(body_json(
                        json!({"p_request_id":archive.reference.business.archive_request_id}),
                    ))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_json([&archive.reference.business]),
                    )
                    .expect(1)
                    .mount(&mock)
                    .await;
                let mut evidence = serde_json::to_value(&archive.reference.observation).unwrap();
                if reject_reference {
                    evidence["archive_version_binding"] = json!("ef".repeat(32));
                }
                synthetic_archive = Some(SyntheticArchiveRead {
                    evidence: serde_json::from_value(evidence).unwrap(),
                    expected: archive.expected_bytes,
                    token: None,
                    calls: std::sync::atomic::AtomicUsize::new(0),
                });
            }
            if let Some(timestamp) = fixture.timestamp {
                Mock::given(method("POST"))
                    .and(path("/rest/v1/rpc/rpc_scheduler_timestamp_reference"))
                    .and(body_json(
                        json!({"p_request_id":timestamp.reference.business.timestamp_request_id}),
                    ))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_json([&timestamp.reference.business]),
                    )
                    .expect(1)
                    .mount(&mock)
                    .await;
                let token = if reject_reference {
                    crate::timestamping::TimestampingToken::new(vec![1, 2, 3]).unwrap()
                } else {
                    timestamp.token
                };
                synthetic_archive = Some(SyntheticArchiveRead {
                    evidence: timestamp.reference.observation,
                    expected: Vec::new(),
                    token: Some(token),
                    calls: std::sync::atomic::AtomicUsize::new(0),
                });
                timestamp_verifier = Some(timestamp.verifier);
            }
            materials = fixture.preceding_rows;
        }
        if let Some(mut fixture) = migration_fixture {
            if reject_reference {
                fixture.reference.rows[0].entry_hash = "cd".repeat(32);
            }
            Mock::given(method("POST"))
                .and(path("/rest/v1/rpc/rpc_scheduler_migration_receipts"))
                .and(body_json(
                    json!({"p_slot":slot,"p_owner":owner,"p_generation":1}),
                ))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"rows":fixture.reference.rows})),
                )
                .expect(1)
                .mount(&mock)
                .await;
            materials = fixture.rows;
        }
        materials.push(material_json);
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_export_ledger_verification_materials",
            ))
            .and(body_json(
                json!({"p_start_sequence_no":1,"p_end_sequence_no":original_sequence}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(materials))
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
                assert_eq!(body["p_sequence_no"],next_sequence);
                assert_eq!(body["p_payload"]["scheduler_owner_id"],owner);
                assert_eq!(body["p_payload"]["scheduled_at"],slot);
                assert_eq!(body["p_payload"]["target_sequence_no"],original_sequence);
                if let Some(reference)=digest_reference.as_ref() {
                    assert_eq!(crate::types::SchedulerDigestReference::from_record(body["p_payload"].as_object().unwrap()).as_ref(),Some(reference));
                }
                assert_eq!(body["p_payload"]["start_audit_event_id"],start_id);
                assert_eq!(body["p_payload"]["completion_ack_binding"],binding);
                if let Some(reference)=archive_reference.as_ref(){let actual=crate::types::SchedulerArchiveReference::from_record(body["p_payload"].as_object().unwrap()).unwrap();assert_eq!(actual.business,reference.business);assert_eq!(actual.observation,reference.observation);}
                if let Some(reference)=timestamp_reference.as_ref(){let actual=crate::types::SchedulerTimestampReference::from_record(body["p_payload"].as_object().unwrap()).unwrap();assert_eq!(&actual,reference);}
                if let Some(reference)=restore_reference.as_ref(){let actual=crate::types::SchedulerRestoreReference::from_record(body["p_payload"].as_object().unwrap()).unwrap();assert_eq!(&actual,reference);}
                if let Some(reference)=migration_reference.as_ref(){let actual=crate::types::SchedulerMigrationReference::from_record(body["p_payload"].as_object().unwrap()).unwrap();assert_eq!(&actual,reference);}
                assert_eq!(body["p_payload"]["reconciled_entry_hash"],previous.to_hex());
                assert_eq!(body["p_previous_entry_hash"],previous.to_bytea_hex());
                let mut audit=body["p_metadata_json"].clone();
                audit.as_object_mut().unwrap().remove("source_event_at");
                assert_eq!(audit,body["p_payload"]);
                let entry=SignedLedgerEntry::from_stored_parts(SignedLedgerEntryParts{
                    ledger_entry_id:LedgerEntryId::parse(field("p_ledger_entry_id")).unwrap(),
                    sequence_no:LedgerSequenceNo::new(next_sequence).unwrap(),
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
                    "ledger_entry_id":field("p_ledger_entry_id"), "sequence_no":next_sequence,"entry_hash":field("p_entry_hash"),
                    "chain_last_sequence_no":next_sequence,"chain_last_entry_hash":field("p_entry_hash"),"replayed":false
                })])
            }).expect(if reject_reference {0} else {1}).mount(&mock).await;
        let outcome = settle_with_scope(
            &client,
            &appender,
            &scope,
            job,
            synthetic_archive.as_ref(),
            timestamp_verifier.as_ref(),
        )
        .await;
        if let Some(observer) = synthetic_archive.as_ref() {
            assert_eq!(observer.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
        if reject_reference {
            assert_eq!(
                outcome.unwrap_err(),
                if job == "monthly_archive_upload" {
                    "scheduler archive recovery external proof changed"
                } else if job == "monthly_timestamping_obtain" {
                    "scheduler timestamp recovery token unverified"
                } else {
                    "scheduler recovery signed completion not verified"
                }
            );
        } else {
            let outcome = outcome.unwrap();
            assert_eq!(outcome["outcome"], "reconciled_completed");
            assert_eq!(outcome["old_slot_retry_authorized"], false);
        }
        assert_eq!(
            mock.received_requests().await.unwrap().len(),
            if job == "monthly_archive_upload" {
                if reject_reference { 12 } else { 13 }
            } else if job == "monthly_timestamping_obtain" {
                if reject_reference { 11 } else { 13 }
            } else if matches!(
                job,
                "quarterly_restore_drill_reminder" | "daily_envelope_lazy_migration"
            ) {
                if reject_reference { 7 } else { 8 }
            } else if job == "monthly_digest_generate" && !reject_reference {
                11
            } else {
                7
            }
        );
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
            settle_with_scope(
                &client,
                &appender,
                &scope,
                job,
                None::<&crate::archive::s3::S3ImmutableArchiveBackend>,
                None,
            )
            .await
            .unwrap_err(),
            "scheduler recovery scope does not prove the held run stopped"
        );
        assert_eq!(
            settle_with_scope(
                &client,
                &appender,
                &scope,
                "siem_buffer_flush",
                None::<&crate::archive::s3::S3ImmutableArchiveBackend>,
                None,
            )
            .await
            .unwrap_err(),
            "scheduler recovery job requires independent external-effect proof"
        );
        assert_eq!(mock.received_requests().await.unwrap().len(), 1);
        drop(scope);
        std::fs::remove_dir_all(root).unwrap();
    }
}
