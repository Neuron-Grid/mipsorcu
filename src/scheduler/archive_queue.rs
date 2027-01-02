//! Monthly S3 storage only. The queue worker is polled by the existing live
//! fenced job future, never by an independent replay loop or after restart.
use super::catalog::{SCHEDULED_JOB_SPECS, ScheduledJobName};
use super::recovery_scope::{RecoveryScope, server_archive_scope};
use crate::archive::s3::S3ImmutableArchiveBackend;
use crate::archive::s3::client::qualified_queue::{
    QualifiedArchiveTransfer, QueuePutObservation, QueueReadObservation,
};
use crate::archive::s3::durable_queue::{ArchivePreparedJournal, ArchiveQueueIdentity};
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
    let transfer = QualifiedArchiveTransfer::new(backend.config(), digest)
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
    let journal = scope.prepare_archive_journal(lease, &identity, digest)?;
    // Production has exactly this concrete adapter. The shared controller is
    // private, and only tests provide scripted observations.
    drive(&mut LiveQueue {
        state,
        scope,
        lease,
        identity,
        journal,
        transfer,
    })
    .await
}

trait QueueActions {
    fn live(&mut self) -> impl Future<Output = bool> + Send;
    fn read(&mut self) -> impl Future<Output = QueueReadObservation> + Send;
    fn put_once(&mut self) -> impl Future<Output = QueuePutObservation> + Send;
}

struct LiveQueue<'a> {
    state: &'a AppState,
    scope: &'a RecoveryScope,
    lease: SchedulerLease,
    identity: ArchiveQueueIdentity,
    journal: ArchivePreparedJournal,
    transfer: QualifiedArchiveTransfer<'a>,
}

impl QueueActions for LiveQueue<'_> {
    async fn live(&mut self) -> bool {
        check_live(self.state, self.scope, self.lease).await
    }

    async fn read(&mut self) -> QueueReadObservation {
        self.transfer.read(OffsetDateTime::now_utc()).await
    }

    async fn put_once(&mut self) -> QueuePutObservation {
        self.transfer
            .put_once(
                &mut self.journal,
                &self.identity,
                check_live(self.state, self.scope, self.lease),
            )
            .await
    }
}

async fn drive(queue: &mut impl QueueActions) -> Result<AwsArchiveRecoveryEvidence, &'static str> {
    // Retry only the read-only preflight, never a possible PUT. The ordinary
    // scheduler heartbeat still supervises every poll and cancels on lease loss.
    let mut proof = None;
    for retry in 0..MAX_READ_ATTEMPTS {
        if !queue.live().await {
            return Err("archive_export_queue_lease_lost");
        }
        match queue.read().await {
            QueueReadObservation::Verified(evidence) => {
                proof = Some(evidence);
                break;
            }
            QueueReadObservation::Absent => {
                if queue.put_once().await != QueuePutObservation::ReadBackRequired {
                    return Err("archive_export_queue_attempt_held");
                }
                // Neither a successful PUT response nor a conflict proves
                // receipt; exactly verified readback is mandatory.
                if let QueueReadObservation::Verified(evidence) = queue.read().await {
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
    if !queue.live().await {
        return Err("archive_export_queue_lease_lost");
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    // A synthetic typed observation to test controller decisions only. The
    // real transfer's exact byte/WORM/version/owner checks are tested in its
    // own module; this fixture is never a production receipt or authority.
    fn evidence() -> AwsArchiveRecoveryEvidence {
        serde_json::from_value(serde_json::json!({
            "archive_destination_binding": "12".repeat(32),
            "archive_version_binding": "34".repeat(32),
            "archive_package_binding": "56".repeat(32),
            "archive_retain_until": "2027-02-01T00:00:00Z"
        }))
        .unwrap()
    }

    enum Step {
        Live(bool),
        Read(QueueReadObservation),
        // This is the production adapter's whole durable intent/independent
        // live check/single HTTP decision, not a synthetic authority grant.
        Attempt(QueuePutObservation),
    }
    struct Script(VecDeque<Step>);
    impl QueueActions for Script {
        async fn live(&mut self) -> bool {
            match self.0.pop_front() {
                Some(Step::Live(live)) => live,
                _ => panic!("unexpected live check"),
            }
        }
        async fn read(&mut self) -> QueueReadObservation {
            match self.0.pop_front() {
                Some(Step::Read(read)) => read,
                _ => panic!("unexpected read"),
            }
        }
        async fn put_once(&mut self) -> QueuePutObservation {
            match self.0.pop_front() {
                Some(Step::Attempt(result)) => result,
                _ => panic!("unexpected second or unqualified PUT attempt"),
            }
        }
    }

    async fn check(steps: Vec<Step>, expected: Result<AwsArchiveRecoveryEvidence, &'static str>) {
        let mut script = Script(steps.into());
        assert_eq!(drive(&mut script).await, expected);
        assert!(script.0.is_empty(), "controller skipped a required action");
    }

    #[tokio::test(start_paused = true)]
    async fn existing_exact_receipt_reuses_without_put() {
        let proof = evidence();
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::Verified(proof.clone())),
                Step::Live(true),
            ],
            Ok(proof),
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_absence_requires_single_attempt_readback_and_live_completion() {
        let proof = evidence();
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::Absent),
                Step::Attempt(QueuePutObservation::ReadBackRequired),
                Step::Read(QueueReadObservation::Verified(proof.clone())),
                Step::Live(true),
            ],
            Ok(proof),
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn only_preflight_transient_read_is_retried_and_bounded() {
        let proof = evidence();
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
                Step::Live(true),
                Step::Read(QueueReadObservation::Verified(proof.clone())),
                Step::Live(true),
            ],
            Ok(proof),
        )
        .await;
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
            ],
            Err("archive_export_queue_receipt_held"),
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn ambiguous_attempt_or_readback_never_retries_put_or_claims_completion() {
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::Absent),
                Step::Attempt(QueuePutObservation::Held),
            ],
            Err("archive_export_queue_attempt_held"),
        )
        .await;
        for read in [
            QueueReadObservation::RetryReadOnly,
            QueueReadObservation::Absent,
            QueueReadObservation::Held,
        ] {
            check(
                vec![
                    Step::Live(true),
                    Step::Read(QueueReadObservation::Absent),
                    Step::Attempt(QueuePutObservation::ReadBackRequired),
                    Step::Read(read),
                ],
                Err("archive_export_queue_receipt_held"),
            )
            .await;
        }
        check(
            vec![Step::Live(true), Step::Read(QueueReadObservation::Held)],
            Err("archive_export_queue_receipt_held"),
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn lease_loss_before_preflight_during_retry_or_after_receipt_holds() {
        check(
            vec![Step::Live(false)],
            Err("archive_export_queue_lease_lost"),
        )
        .await;
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::RetryReadOnly),
                Step::Live(false),
            ],
            Err("archive_export_queue_lease_lost"),
        )
        .await;
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::Verified(evidence())),
                Step::Live(false),
            ],
            Err("archive_export_queue_lease_lost"),
        )
        .await;
        check(
            vec![
                Step::Live(true),
                Step::Read(QueueReadObservation::Absent),
                Step::Attempt(QueuePutObservation::ReadBackRequired),
                Step::Read(QueueReadObservation::Verified(evidence())),
                Step::Live(false),
            ],
            Err("archive_export_queue_lease_lost"),
        )
        .await;
    }
}
