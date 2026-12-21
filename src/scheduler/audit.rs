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
use crate::types::SourceEventAt;

use super::catalog::{ScheduledJobName, ScheduledJobSpec};
use super::jobs::JobExecutionSummary;

pub(crate) async fn record_scheduler_started(
    state: &AppState,
    spec: ScheduledJobSpec,
    scheduled_at: &SourceEventAt,
    started_at: &SourceEventAt,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(json!({
        "job_name": spec.name.as_str(),
        "scheduled_at": scheduled_at.as_str(),
        "started_at": started_at.as_str(),
        "source_event_at": started_at.as_str(),
    }))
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

pub(crate) async fn record_scheduler_completed(
    state: &AppState,
    spec: ScheduledJobSpec,
    started_at: &SourceEventAt,
    completed_at: &SourceEventAt,
    summary: &JobExecutionSummary,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(json!({
        "job_name": spec.name.as_str(),
        "started_at": started_at.as_str(),
        "completed_at": completed_at.as_str(),
        "duration_ms": summary.duration_ms,
        "result_summary": summary.result_summary,
        "source_event_at": completed_at.as_str(),
    }))
    .map_err(|_| "scheduler_metadata_build_failed")?;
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
    let draft = build_scheduler_ledger_draft(spec.name, &event, summary)?;
    state
        .ledger_appender
        .append_with_audit_event(&event, &draft)
        .await
        .map(|_| ())
        .map_err(|_| "scheduler_audit_ledger_record_failed")
}

pub(crate) async fn record_scheduler_failed(
    state: &AppState,
    spec: ScheduledJobSpec,
    started_at: &SourceEventAt,
    failed_at: &SourceEventAt,
    error_code: &'static str,
) -> Result<(), &'static str> {
    let metadata = AuditMetadata::new(json!({
        "job_name": spec.name.as_str(),
        "started_at": started_at.as_str(),
        "failed_at": failed_at.as_str(),
        "error_code": error_code,
        "retry_count": 0,
        "source_event_at": failed_at.as_str(),
    }))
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

fn build_scheduler_ledger_draft(
    job_name: ScheduledJobName,
    event: &AuditEvent,
    summary: &JobExecutionSummary,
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
    let payload = LedgerPayload::new(entry_type, payload_value)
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
