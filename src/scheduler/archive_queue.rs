//! Monthly S3 storage only. The queue worker is polled by the existing live
//! fenced job future, never by an independent replay loop or after restart.
use super::catalog::{SCHEDULED_JOB_SPECS, ScheduledJobName};
use super::recovery_scope::{RecoveryScope, server_archive_scope};
use crate::archive::s3::S3ImmutableArchiveBackend;
use crate::archive::s3::client::qualified_queue::{
    QualifiedArchiveTransfer, QueuePutObservation, QueueReadObservation,
};
use crate::archive::s3::durable_queue::ArchiveQueueIdentity;
use crate::archive::s3::recovery::AwsArchiveRecoveryEvidence;
use crate::audit::RequestId;
use crate::ledger::SignedMonthlyDigest;
use crate::server::state::AppState;
use crate::server::supabase::SchedulerLease;
use std::time::Duration;
use time::OffsetDateTime;

const MAX_READ_ATTEMPTS: usize = 3;

async fn check_live(state: &AppState, scope: &RecoveryScope, lease: SchedulerLease) -> bool {
    let Some(spec) = SCHEDULED_JOB_SPECS
        .iter()
        .find(|spec| spec.name == ScheduledJobName::MonthlyArchiveUpload)
    else {
        return false;
    };
    // DB owner+generation are independently checked under the current lock;
    // the scope-derived owner includes the exact slot and job. Request ID is
    // local journal identity, not a field of the existing DB lease.
    scope.check_archive_lease(lease).is_ok()
        && super::engine::renew_lease(state, *spec, lease)
            .await
            .is_ok()
        && scope.check_archive_lease(lease).is_ok()
}

/// Persist before any lookup, then retry only qualified read-only transport
/// failures within this same run. No prior journal or old Pending is reopened.
pub(super) async fn run(
    state: &AppState,
    backend: &S3ImmutableArchiveBackend,
    digest: &SignedMonthlyDigest,
    scheduled_at: OffsetDateTime,
    lease: Option<SchedulerLease>,
    request_id: &RequestId,
) -> Result<AwsArchiveRecoveryEvidence, &'static str> {
    let lease = lease
        .filter(|l| l.scheduled_at == scheduled_at)
        .ok_or("archive_export_queue_lease_required")?;
    let scope = server_archive_scope(lease)?;
    let mut transfer = QualifiedArchiveTransfer::new(backend.config(), digest)
        .ok_or("archive_export_queue_target_unqualified")?;
    let identity = ArchiveQueueIdentity {
        scheduled_at,
        owner_id: lease.owner_id,
        fencing_token: lease.fencing_token,
        request_id: request_id.clone(),
        destination_binding: transfer
            .destination_binding()
            .ok_or("archive_export_queue_target_unqualified")?,
    };
    let mut journal = scope.prepare_archive_journal(lease, &identity, digest)?;
    // Retry only the read-only preflight, never a possible PUT. The ordinary
    // scheduler heartbeat still supervises every poll and cancels on lease loss.
    let mut proof = None;
    for retry in 0..MAX_READ_ATTEMPTS {
        if !check_live(state, scope, lease).await {
            return Err("archive_export_queue_lease_lost");
        }
        match transfer.read(OffsetDateTime::now_utc()).await {
            QueueReadObservation::Verified(evidence) => {
                proof = Some(evidence);
                break;
            }
            QueueReadObservation::Absent => {
                if transfer
                    .put_once(&mut journal, &identity, check_live(state, scope, lease))
                    .await
                    != QueuePutObservation::ReadBackRequired
                {
                    return Err("archive_export_queue_attempt_held");
                }
                // Neither a successful PUT response nor a conflict proves
                // receipt; exactly verified readback is mandatory.
                if let QueueReadObservation::Verified(evidence) =
                    transfer.read(OffsetDateTime::now_utc()).await
                {
                    proof = Some(evidence);
                }
                break;
            }
            QueueReadObservation::RetryReadOnly if retry + 1 < MAX_READ_ATTEMPTS => {
                tokio::time::sleep(Duration::from_secs(1)).await
            }
            _ => break,
        }
    }
    let proof = proof.ok_or("archive_export_queue_receipt_held")?;
    if !check_live(state, scope, lease).await {
        return Err("archive_export_queue_lease_lost");
    }
    Ok(proof)
}
