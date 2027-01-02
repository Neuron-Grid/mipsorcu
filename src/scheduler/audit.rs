use serde_json::json;

use crate::audit::{
    AuditAction, AuditEvent, AuditEventId, AuditMetadata, AuditRecordOutcome, AuditResult,
    AuditTrigger, RequestId, SchedulerSkipReason,
};
use crate::ledger::{LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult};
use crate::server::audit_reporter::{OperationalAuditEvent, build_operational_audit_event};
use crate::server::incident::{DetectedIncident, record_and_dispatch_incident};
use crate::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts};
use crate::server::state::AppState;
use crate::server::supabase::SchedulerLease;
use crate::types::SourceEventAt;
use time::format_description::well_known::Rfc3339;

use super::catalog::{ScheduledJobName, ScheduledJobSpec};
use super::jobs::JobExecutionSummary;

pub(crate) async fn record_scheduler_started(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: SchedulerLease,
    started_at: &SourceEventAt,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(with_run_identity(
        json!({
            "job_name": spec.name.as_str(),
            "started_at": started_at.as_str(),
            "source_event_at": started_at.as_str(),
        }),
        Some(lease),
    )?)
    .map_err(|_| "scheduler_metadata_build_failed")?;
    record_scheduler_audit_event(
        state,
        AuditAction::SchedulerJobStarted,
        AuditResult::Success,
        metadata,
    )
    .await
    .map(|_| ())
}

/// Evidence is optional and observed once, after the normal archive job has
/// successfully stored/verified the package and its business audit/ledger.
async fn prepare_archive_recovery_reference(
    state: &AppState,
    context: &super::jobs::ArchiveRecoveryContext,
) -> Option<(
    crate::types::SchedulerDigestReference,
    crate::types::SchedulerArchiveReference,
)> {
    if !context.backend.recovery_qualified_key(&context.key) {
        return None;
    }
    let period = context.digest.period.as_str();
    let digest_hash = context.digest.digest_hash.to_hex();
    let digest = state
        .supabase_client
        .scheduler_digest_reference(period)
        .await
        .ok()
        .flatten()?;
    let business = state
        .supabase_client
        .scheduler_archive_reference(&context.request_id)
        .await
        .ok()
        .flatten()?;
    if digest.digest_hash != digest_hash
        || business.digest_hash != digest_hash
        || business.target_year_month != period
        || business.archive_key != context.key.as_str()
        || business.archive_ledger_sequence_no <= digest.digest_ledger_sequence_no
    {
        return None;
    }
    let package = crate::archive::ArchiveExportPackage::from_digest(&context.digest).ok()?;
    let observation = context
        .backend
        .observe_recovery_package(&context.key, &package)
        .await?;
    if !context
        .observation
        .matches_retained_postcondition(&observation, time::OffsetDateTime::now_utc())
    {
        return None;
    }
    Some((
        digest,
        crate::types::SchedulerArchiveReference {
            business,
            observation,
        },
    ))
}

/// Optional independent timestamp recovery proof, only after the normal
/// job has finished. No timestamp request is available to this function.
async fn prepare_timestamp_recovery_reference(
    state: &AppState,
    context: &super::jobs::TimestampRecoveryContext,
) -> Option<(
    crate::types::SchedulerDigestReference,
    crate::types::SchedulerTimestampReference,
)> {
    let key =
        crate::archive::ArchiveObjectKey::for_timestamping_token(&context.digest.period).ok()?;
    if !context.backend.recovery_qualified_key(&key)
        || context.token.len() > crate::archive::s3::recovery::MAX_RECOVERY_PACKAGE_BYTES
        || !context
            .verifier
            .verifies(&context.token, &context.digest.digest_hash)
    {
        return None;
    }
    let period = context.digest.period.as_str();
    let digest_hash = context.digest.digest_hash.to_hex();
    let digest = state
        .supabase_client
        .scheduler_digest_reference(period)
        .await
        .ok()
        .flatten()?;
    let business = state
        .supabase_client
        .scheduler_timestamp_reference(&context.request_id)
        .await
        .ok()
        .flatten()?;
    if digest.digest_hash != digest_hash
        || business.digest_hash != digest_hash
        || business.target_year_month != period
        || business.timestamp_key != key.as_str()
        || business.timestamp_token_hash
            != crate::timestamping::TimestampingTokenHash::from_token(&context.token).to_hex()
        || business.timestamp_ledger_sequence_no <= digest.digest_ledger_sequence_no
    {
        return None;
    }
    let (_, observation) = context
        .backend
        .observe_recovery_token(&key, Some(&context.token))
        .await?;
    Some((
        digest,
        crate::types::SchedulerTimestampReference {
            business,
            observation,
            trust_binding: context.verifier.trust_binding(),
        },
    ))
}

pub(crate) async fn record_scheduler_completed(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: Option<SchedulerLease>,
    started_at: &SourceEventAt,
    completed_at: &SourceEventAt,
    summary: &JobExecutionSummary,
) -> Result<(), &'static str> {
    // Intents are prepared before the signed completion, but only a fresh
    // validated append receipt may publish an ACK. Unavailable ACK evidence
    // does not turn normal job execution into a failure.
    // This optional read executes *after* the business job has returned and
    // renewed its lease. It has its own short deadline, so an unavailable
    // recovery reference cannot turn the successful job body into a timeout.
    let mut digest_reference =
        if spec.name == ScheduledJobName::MonthlyDigestGenerate && lease.is_some() {
            match (
                summary.target_year_month.as_ref(),
                summary.result_summary["digest_hash"].as_str(),
            ) {
                (Some(period), Some(hash)) => tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    state
                        .supabase_client
                        .scheduler_digest_reference(period.as_str()),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
                .filter(|reference| reference.digest_hash == hash),
                _ => None,
            }
        } else {
            None
        };
    if spec.name == ScheduledJobName::MonthlyDigestGenerate
        && lease.is_some()
        && digest_reference.is_none()
    {
        tracing::warn!(
            "monthly digest recovery reference unavailable; normal completion may not be reconcilable"
        );
    }
    // No extra provider request when no eligible persistent recovery scope is
    // configured (including the non-Unix path) or the lease has another owner.
    let archive_scope_bound = lease.is_some_and(|lease| {
        spec.name == ScheduledJobName::MonthlyArchiveUpload
            && super::recovery_scope::server_owner(spec.name.as_str(), lease.scheduled_at)
                .ok()
                .flatten()
                == Some(lease.owner_id)
    });
    let archive_reference = if archive_scope_bound {
        let proof = match summary.archive_context.as_ref() {
            Some(context) => tokio::time::timeout(
                std::time::Duration::from_secs(5),
                prepare_archive_recovery_reference(state, context),
            )
            .await
            .ok()
            .flatten(),
            None => None,
        };
        match proof {
            Some((digest, archive)) => {
                digest_reference = Some(digest);
                Some(archive)
            }
            None => {
                tracing::warn!(
                    "archive recovery evidence unavailable; normal completion may not be reconcilable"
                );
                None
            }
        }
    } else {
        None
    };
    let timestamp_scope_bound = lease.is_some_and(|lease| {
        spec.name == ScheduledJobName::MonthlyTimestampingObtain
            && super::recovery_scope::server_owner(spec.name.as_str(), lease.scheduled_at)
                .ok()
                .flatten()
                == Some(lease.owner_id)
    });
    let timestamp_reference = if timestamp_scope_bound {
        let proof = match summary.timestamp_context.as_ref() {
            Some(context) => tokio::time::timeout(
                std::time::Duration::from_secs(5),
                prepare_timestamp_recovery_reference(state, context),
            )
            .await
            .ok()
            .flatten(),
            None => None,
        };
        match proof {
            Some((digest, timestamp)) => {
                digest_reference = Some(digest);
                Some(timestamp)
            }
            None => None,
        }
    } else {
        None
    };
    let restore_scope_bound = lease.is_some_and(|lease| {
        spec.name == ScheduledJobName::QuarterlyRestoreDrillReminder
            && super::recovery_scope::server_owner(spec.name.as_str(), lease.scheduled_at)
                .ok()
                .flatten()
                == Some(lease.owner_id)
    });
    // Restore business proof is an optional read of the exact existing
    // signed result, not a second sample fetch, decryption, or SIEM send.
    let restore_reference = if restore_scope_bound {
        match summary.restore_context.as_ref() {
            Some(context) if context.sample_count <= u64::from(context.sample_limit) => {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    state
                        .supabase_client
                        .scheduler_restore_reference(&context.request_id),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
                .filter(|r| u64::from(r.restore_sample_count) == context.sample_count)
            }
            _ => None,
        }
    } else {
        None
    };
    let migration_reference = if spec.name == ScheduledJobName::DailyEnvelopeLazyMigration {
        match summary.migration_context.as_ref() {
            Some(context)
                if lease.is_some_and(|lease| {
                    super::recovery_scope::server_owner(spec.name.as_str(), lease.scheduled_at)
                        .ok()
                        .flatten()
                        == Some(lease.owner_id)
                        && lease.owner_id.hyphenated().to_string() == context.identity.owner
                        && lease.fencing_token == context.identity.generation
                        && lease.scheduled_at.format(&Rfc3339).ok().as_deref()
                            == Some(context.identity.slot.as_str())
                }) =>
            {
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    state
                        .supabase_client
                        .scheduler_migration_receipts(&context.identity),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
                .and_then(|rows| {
                    crate::types::SchedulerMigrationReference::from_rows(
                        &context.identity,
                        rows,
                        context.reference.batch_count,
                        context.reference.selected_count,
                        context.reference.success_count,
                        context.reference.failure_count,
                    )
                })
                .filter(|reference| reference == &context.reference)
            }
            _ => None,
        }
    } else {
        None
    };
    #[cfg(unix)]
    let has_recovery_proof = match spec.name {
        ScheduledJobName::MonthlyDigestGenerate => digest_reference.is_some(),
        ScheduledJobName::MonthlyArchiveUpload => {
            archive_reference.is_some() && digest_reference.is_some()
        }
        ScheduledJobName::MonthlyTimestampingObtain => {
            timestamp_reference.is_some() && digest_reference.is_some()
        }
        ScheduledJobName::QuarterlyRestoreDrillReminder => restore_reference.is_some(),
        ScheduledJobName::DailyEnvelopeLazyMigration => migration_reference.is_some(),
        _ => true,
    };
    #[cfg(unix)]
    let ack = if let Some(lease) = lease
        && has_recovery_proof
    {
        let job = spec.name.as_str();
        match tokio::task::spawn_blocking(move || {
            super::recovery_scope::prepare_completion_ack(job, lease)
        })
        .await
        {
            Ok(Ok(intent)) => intent,
            _ => {
                tracing::warn!(job_name = job, "scheduler recovery ACK intent unavailable");
                None
            }
        }
    } else {
        None
    };
    #[cfg(unix)]
    let ack_binding = ack.as_ref().map(|intent| intent.binding());
    #[cfg(not(unix))]
    let ack_binding: Option<&str> = None;
    let mut metadata_value = with_run_identity(
        json!({
            "job_name":spec.name.as_str(),"started_at":started_at.as_str(),
            "completed_at":completed_at.as_str(),"duration_ms":summary.duration_ms,
            "result_summary":summary.result_summary,"source_event_at":completed_at.as_str()
        }),
        lease,
    )?;
    if let Some(binding) = ack_binding {
        metadata_value["completion_ack_binding"] = json!(binding);
    }
    if let Some(reference) = digest_reference.as_ref() {
        reference.insert_into(&mut metadata_value);
    }
    if let Some(reference) = archive_reference.as_ref() {
        reference.insert_into(&mut metadata_value);
    }
    if let Some(reference) = timestamp_reference.as_ref() {
        reference.insert_into(&mut metadata_value);
    }
    if let Some(reference) = restore_reference.as_ref() {
        reference.insert_into(&mut metadata_value);
    }
    if let Some(reference) = migration_reference.as_ref() {
        reference.insert_into(&mut metadata_value);
    }
    let metadata =
        AuditMetadata::new(metadata_value).map_err(|_| "scheduler_metadata_build_failed")?;
    let request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
    let audit_event_id = AuditEventId::generate().map_err(|_| "scheduler_audit_event_id_failed")?;
    let event = build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id,
        actor_user_id: None,
        action: AuditAction::SchedulerJobCompleted,
        result: AuditResult::Success,
        key_version: None,
        metadata,
    })
    .map_err(|_| "scheduler_audit_event_build_failed")?;
    let draft = build_scheduler_ledger_draft(
        spec.name,
        lease,
        &event,
        summary,
        ack_binding,
        digest_reference.as_ref(),
        (
            archive_reference.as_ref(),
            timestamp_reference.as_ref(),
            restore_reference.as_ref(),
            migration_reference.as_ref(),
        ),
    )?;
    let (receipt, signed_entry) = state
        .ledger_appender
        .append_with_audit_event(&event, &draft)
        .await
        .map_err(|_| "scheduler_audit_ledger_record_failed")?;
    // From this point a successful completion audit is already confirmed.
    // Never propagate an ACK write failure into the job-failure audit path.
    #[cfg(unix)]
    if let Some(intent) = ack
        && !matches!(
            tokio::task::spawn_blocking(
                move || intent.publish_after_validated_receipt(&signed_entry, &receipt)
            )
            .await,
            Ok(Ok(()))
        )
    {
        tracing::warn!(
            job_name = spec.name.as_str(),
            "scheduler recovery ACK unavailable; a held run will remain blocked"
        );
    }
    #[cfg(not(unix))]
    let _ = (receipt, signed_entry);
    Ok(())
}

pub(crate) async fn record_scheduler_failed(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: Option<SchedulerLease>,
    started_at: &SourceEventAt,
    failed_at: &SourceEventAt,
    error_code: &'static str,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(with_run_identity(
        json!({
            "job_name": spec.name.as_str(),
            "started_at": started_at.as_str(),
            "failed_at": failed_at.as_str(),
            "error_code": error_code,
            "retry_count": 0,
            "source_event_at": failed_at.as_str(),
        }),
        lease,
    )?)
    .map_err(|_| "scheduler_metadata_build_failed")?;
    record_scheduler_audit_event(
        state,
        AuditAction::SchedulerJobFailed,
        AuditResult::Failure,
        metadata,
    )
    .await
    .and_then(|outcome| match outcome {
        AuditRecordOutcome::PrimarySucceeded => Ok(()),
        AuditRecordOutcome::FallbackSucceeded => Err("scheduler_failure_audit_pending"),
    })
}

pub(crate) async fn record_scheduler_skipped(
    state: &AppState,
    spec: ScheduledJobSpec,
    skipped_at: &SourceEventAt,
    reason: SchedulerSkipReason,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(json!({
        "job_name": spec.name.as_str(),
        "skipped_at": skipped_at.as_str(),
        "reason": reason.as_str(),
        "source_event_at": skipped_at.as_str(),
    }))
    .map_err(|_| "scheduler_metadata_build_failed")?;
    record_scheduler_audit_event(
        state,
        AuditAction::SchedulerJobSkipped,
        AuditResult::Success,
        metadata,
    )
    .await
    .map(|_| ())
}

pub(crate) async fn record_scheduler_failure_incident(
    state: &AppState,
    spec: ScheduledJobSpec,
    failure_streak: u32,
    error_code: &'static str,
) {
    match state
        .incident_detector
        .scheduler_failure(spec.name.as_str(), failure_streak, error_code)
    {
        Ok(Some(notification)) => {
            let detected =
                DetectedIncident::from_notification(notification, spec.name.as_str(), error_code);
            record_and_dispatch_incident(state, detected).await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(
                job_name = spec.name.as_str(),
                error = %error,
                "scheduler failure incident detection failed"
            );
        }
    }
}

async fn record_scheduler_audit_event(
    state: &AppState,
    action: AuditAction,
    result: AuditResult,
    metadata: AuditMetadata,
) -> Result<AuditRecordOutcome, &'static str> {
    let request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
    let event = AuditEvent::build_with_current_source_event_at(
        request_id, None, None, action, None, result, None, metadata,
    )
    .map_err(|_| "scheduler_audit_event_build_failed")?;
    state
        .audit_recorder
        .record(&event)
        .await
        .map_err(|_| "scheduler_audit_record_failed")
}

// derive both audit and signed ledger correlation from the same acquired lease;
// no identity is invented for acquisition failures or legacy fixtures.
fn with_run_identity(
    mut value: serde_json::Value,
    lease: Option<SchedulerLease>,
) -> Result<serde_json::Value, &'static str> {
    if let Some(lease) = lease {
        let fields = value
            .as_object_mut()
            .ok_or("scheduler_metadata_build_failed")?;
        let slot = lease
            .scheduled_at
            .format(&Rfc3339)
            .map_err(|_| "scheduler_slot_invalid")?;
        SourceEventAt::parse(&slot).map_err(|_| "scheduler_slot_invalid")?;
        fields.insert("scheduled_at".to_owned(), json!(slot));
        fields.insert(
            "scheduler_owner_id".to_owned(),
            json!(lease.owner_id.hyphenated().to_string()),
        );
        fields.insert(
            "scheduler_generation".to_owned(),
            json!(lease.fencing_token),
        );
    }
    Ok(value)
}

fn build_scheduler_ledger_draft(
    job_name: ScheduledJobName,
    lease: Option<SchedulerLease>,
    event: &AuditEvent,
    summary: &JobExecutionSummary,
    ack_binding: Option<&str>,
    digest_reference: Option<&crate::types::SchedulerDigestReference>,
    external_references: (
        Option<&crate::types::SchedulerArchiveReference>,
        Option<&crate::types::SchedulerTimestampReference>,
        Option<&crate::types::SchedulerRestoreReference>,
        Option<&crate::types::SchedulerMigrationReference>,
    ),
) -> Result<LedgerAppendDraft, &'static str> {
    let entry_type = LedgerEntryType::SchedulerJobCompleted;
    let mut payload_value = serde_json::json!({
        "duration_ms": summary.duration_ms,
        "job_name": job_name.as_str(),
        "trigger": AuditTrigger::Background.as_str(),
    });
    if let (Some(period), Some(object)) = (
        summary.target_year_month.as_ref(),
        payload_value.as_object_mut(),
    ) {
        object.insert(
            "target_year_month".to_owned(),
            serde_json::Value::String(period.as_str().to_owned()),
        );
    }
    if let Some(binding) = ack_binding {
        payload_value["completion_ack_binding"] = json!(binding);
    }
    if let Some(reference) = digest_reference {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = external_references.0 {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = external_references.1 {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = external_references.2 {
        reference.insert_into(&mut payload_value);
    }
    if let Some(reference) = external_references.3 {
        reference.insert_into(&mut payload_value);
    }
    let payload = LedgerPayload::new(entry_type, with_run_identity(payload_value, lease)?)
        .map_err(|_| "scheduler_ledger_payload_failed")?;
    let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
        ledger_entry_id: LedgerEntryId::generate().map_err(|_| "scheduler_ledger_id_failed")?,
        entry_type,
        source_event_at: event
            .source_event_at()
            .map_err(|_| "scheduler_source_event_at_invalid")?,
        request_id: event.request_id().clone(),
        source_event_id: Some(event.audit_event_id().clone()),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload,
    })
    .map_err(|_| "scheduler_ledger_draft_failed")?;
    Ok(draft)
}
