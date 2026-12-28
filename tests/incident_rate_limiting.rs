use std::sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use mipsorcu::{
    AuditAction, AuditAppendError, AuditEvent, AuditEventAppender, AuditRecorder, ComponentName,
    DummyNotificationSink, FailingNotificationSink, IncidentCategory, IncidentDispatchOutcome,
    IncidentDispatcher, IncidentError, IncidentId, IncidentNotification, IncidentNotifier,
    IncidentNotifierKind, IncidentRetryPolicy, IncidentSeverity, IncidentSummary,
    LocalAuditFallbackStore, NotificationReceipt, SourceEventAt,
};
use tokio::sync::Notify;

#[derive(Clone, Default)]
struct RecordingAuditAppender {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl RecordingAuditAppender {
    fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl AuditEventAppender for RecordingAuditAppender {
    async fn append_audit_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> Result<(), AuditAppendError> {
        let mut guard =
            self.events
                .lock()
                .map_err(|_| AuditAppendError::ExternalDependencyFailed {
                    code: "test_lock_poisoned",
                })?;
        guard.push(event.clone());
        Ok(())
    }
}

struct BlockingNotificationSink {
    inner: DummyNotificationSink,
    block_summary: &'static str,
    blocked: AtomicBool,
    entered: Notify,
    release: Notify,
}

impl BlockingNotificationSink {
    fn new(block_summary: &'static str) -> Self {
        Self {
            inner: DummyNotificationSink::new(),
            block_summary,
            blocked: AtomicBool::new(false),
            entered: Notify::new(),
            release: Notify::new(),
        }
    }

    async fn wait_until_blocked(&self) {
        tokio::time::timeout(Duration::from_secs(60), self.entered.notified())
            .await
            .expect("notification must reach controlled gate");
    }
}

impl IncidentNotifier for BlockingNotificationSink {
    fn notifier_kind(&self) -> IncidentNotifierKind {
        IncidentNotifierKind::Dummy
    }

    async fn notify(
        &self,
        notification: &IncidentNotification,
    ) -> Result<NotificationReceipt, IncidentError> {
        if notification.summary.as_str() == self.block_summary
            && !self.blocked.swap(true, Ordering::SeqCst)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.notify(notification).await
    }
}

fn timestamp(value: &str) -> SourceEventAt {
    SourceEventAt::parse(value).expect("test timestamp must be valid")
}

fn notification(incident_id: &str, severity: IncidentSeverity) -> IncidentNotification {
    notification_for(
        incident_id,
        IncidentCategory::SchedulerFailure,
        severity,
        vec![ComponentName::scheduler()],
        "scheduler job failed three consecutive times",
    )
}

fn notification_for(
    incident_id: &str,
    category: IncidentCategory,
    severity: IncidentSeverity,
    affected_components: Vec<ComponentName>,
    summary: &str,
) -> IncidentNotification {
    IncidentNotification::new(
        IncidentId::parse(incident_id).unwrap(),
        timestamp("2026-06-01T02:00:00Z"),
        category,
        severity,
        IncidentSummary::new(summary).unwrap(),
        affected_components,
        timestamp("2026-06-01T02:00:00Z"),
    )
    .unwrap()
}

fn dispatcher<N>(
    sink: Arc<N>,
    appender: RecordingAuditAppender,
    window: Duration,
) -> IncidentDispatcher<N, RecordingAuditAppender>
where
    N: IncidentNotifier,
{
    let fallback_path = std::env::temp_dir().join(format!(
        "mipsorcu-incident-rate-limit-{}.jsonl",
        std::process::id()
    ));
    let audit_recorder = Arc::new(AuditRecorder::new(
        appender,
        LocalAuditFallbackStore::new(fallback_path),
    ));
    IncidentDispatcher::new(sink, audit_recorder)
        .with_rate_limit_window(window)
        .with_retry_policy(IncidentRetryPolicy {
            max_attempts: 1,
            initial_backoff: Duration::ZERO,
            max_total_backoff: Duration::ZERO,
        })
}

#[tokio::test(start_paused = true)]
async fn non_critical_incidents_are_rate_limited_and_audited() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_secs(300));

    let first = notification(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        IncidentSeverity::High,
    );
    let second = notification(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        IncidentSeverity::High,
    );

    assert_eq!(
        dispatcher.dispatch(first).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher.dispatch(second).await,
        IncidentDispatchOutcome::Suppressed
    );

    assert_eq!(sink.notification_count(), 1);
    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        vec![
            AuditAction::IncidentNotificationSent,
            AuditAction::IncidentNotificationSuppressed,
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn critical_incidents_bypass_rate_limit() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender, Duration::from_secs(300));

    let first = notification(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        IncidentSeverity::Critical,
    );
    let second = notification(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        IncidentSeverity::Critical,
    );

    assert_eq!(
        dispatcher.dispatch(first).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher.dispatch(second).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(sink.notification_count(), 2);
}

#[tokio::test(start_paused = true)]
async fn aggregate_notification_is_sent_after_window_expires() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_millis(1));

    let first = notification(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        IncidentSeverity::High,
    );
    let second = notification(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        IncidentSeverity::High,
    );

    assert_eq!(
        dispatcher.dispatch(first).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher.dispatch(second).await,
        IncidentDispatchOutcome::Suppressed
    );
    tokio::time::advance(Duration::from_millis(5)).await;
    dispatcher.flush_due_aggregates().await;

    assert_eq!(sink.notification_count(), 2);
    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        vec![
            AuditAction::IncidentNotificationSent,
            AuditAction::IncidentNotificationSuppressed,
            AuditAction::IncidentNotificationSent,
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn due_aggregate_is_not_sent_twice() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_millis(1));

    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );

    tokio::time::advance(Duration::from_millis(5)).await;
    dispatcher.flush_due_aggregates().await;
    dispatcher.flush_due_aggregates().await;

    assert_eq!(sink.notification_count(), 2);
    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions,
        vec![
            AuditAction::IncidentNotificationSent,
            AuditAction::IncidentNotificationSuppressed,
            AuditAction::IncidentNotificationSent,
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn independent_rate_limit_keys_emit_independent_aggregates() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_millis(1));

    let scheduler_first = notification_for(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        IncidentCategory::SchedulerFailure,
        IncidentSeverity::High,
        vec![ComponentName::scheduler()],
        "scheduler job failed three consecutive times",
    );
    let scheduler_second = notification_for(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        IncidentCategory::SchedulerFailure,
        IncidentSeverity::High,
        vec![ComponentName::scheduler()],
        "scheduler job failed three consecutive times",
    );
    let archive_first = notification_for(
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        IncidentCategory::ArchiveFailurePersistent,
        IncidentSeverity::High,
        vec![ComponentName::archive()],
        "archive export failed for more than twenty four hours",
    );
    let archive_second = notification_for(
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        IncidentCategory::ArchiveFailurePersistent,
        IncidentSeverity::High,
        vec![ComponentName::archive()],
        "archive export failed for more than twenty four hours",
    );

    assert_eq!(
        dispatcher.dispatch(scheduler_first).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher.dispatch(scheduler_second).await,
        IncidentDispatchOutcome::Suppressed
    );
    assert_eq!(
        dispatcher.dispatch(archive_first).await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher.dispatch(archive_second).await,
        IncidentDispatchOutcome::Suppressed
    );

    tokio::time::advance(Duration::from_millis(5)).await;
    dispatcher.flush_due_aggregates().await;

    assert_eq!(sink.notification_count(), 4);
    let aggregate_summaries = sink
        .notifications()
        .into_iter()
        .filter_map(|notification| {
            let summary = notification.summary.as_str().to_owned();
            summary.starts_with("suppressed ").then_some(summary)
        })
        .collect::<Vec<_>>();
    assert_eq!(aggregate_summaries.len(), 2);
    assert!(
        aggregate_summaries
            .iter()
            .any(|summary| summary.contains("scheduler_failure"))
    );
    assert!(
        aggregate_summaries
            .iter()
            .any(|summary| summary.contains("archive_failure_persistent"))
    );

    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationSent)
            .count(),
        4
    );
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationSuppressed)
            .count(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn expired_window_without_suppression_does_not_emit_aggregate() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_millis(1));

    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    tokio::time::advance(Duration::from_millis(5)).await;

    dispatcher.flush_due_aggregates().await;

    assert_eq!(sink.notification_count(), 1);
    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(actions, vec![AuditAction::IncidentNotificationSent]);
}

#[tokio::test(start_paused = true)]
async fn aggregate_notification_preserves_context_and_suppressed_count() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender, Duration::from_millis(1));

    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::Medium
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                IncidentSeverity::Medium
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                IncidentSeverity::Medium
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );

    tokio::time::advance(Duration::from_millis(5)).await;
    dispatcher.flush_due_aggregates().await;

    let notifications = sink.notifications();
    assert_eq!(notifications.len(), 2);
    let aggregate = notifications
        .iter()
        .find(|notification| notification.summary.as_str().starts_with("suppressed "))
        .expect("aggregate notification should be sent");
    assert_eq!(aggregate.category, IncidentCategory::SchedulerFailure);
    assert_eq!(aggregate.severity, IncidentSeverity::Medium);
    assert_eq!(
        aggregate
            .affected_components
            .iter()
            .map(ComponentName::as_str)
            .collect::<Vec<_>>(),
        vec!["scheduler"]
    );
    assert_eq!(
        aggregate.summary.as_str(),
        "suppressed 2 incident notifications for scheduler_failure"
    );
}

#[tokio::test(start_paused = true)]
async fn failed_aggregate_is_audited_once_and_not_retried_by_later_flushes() {
    let sink = Arc::new(FailingNotificationSink::new("test_notifier_failed"));
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink, appender.clone(), Duration::from_millis(1));

    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Failed
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );

    tokio::time::advance(Duration::from_millis(5)).await;
    dispatcher.flush_due_aggregates().await;
    dispatcher.flush_due_aggregates().await;

    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationFailed)
            .count(),
        2
    );
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationSuppressed)
            .count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn expired_window_is_not_lost_while_initial_flush_is_awaiting_notifier() {
    let sink = Arc::new(BlockingNotificationSink::new(
        "suppressed 1 incident notifications for scheduler_failure",
    ));
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_secs(10));
    let archive = |id| {
        notification_for(
            id,
            IncidentCategory::ArchiveFailurePersistent,
            IncidentSeverity::High,
            vec![ComponentName::archive()],
            "archive export failed for more than twenty four hours",
        )
    };
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );

    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(
        dispatcher
            .dispatch(archive("cccccccc-cccc-4ccc-8ccc-cccccccccccc"))
            .await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher
            .dispatch(archive("dddddddd-dddd-4ddd-8ddd-dddddddddddd"))
            .await,
        IncidentDispatchOutcome::Suppressed
    );
    tokio::time::advance(Duration::from_secs(5)).await;

    // Scheduler's window expires at t=10, but archive's expires at t=15.
    // Dispatch must not overwrite archive's old count after the awaited flush.
    let (outcome, ()) = tokio::join!(
        dispatcher.dispatch(archive("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")),
        async {
            sink.wait_until_blocked().await;
            tokio::time::advance(Duration::from_secs(5)).await;
            sink.release.notify_one();
        }
    );
    assert_eq!(outcome, IncidentDispatchOutcome::Sent);

    let notifications = sink.inner.notifications();
    assert_eq!(notifications.len(), 5);
    assert_eq!(
        notifications[2].summary.as_str(),
        "suppressed 1 incident notifications for scheduler_failure"
    );
    assert_eq!(
        notifications[3].summary.as_str(),
        "suppressed 1 incident notifications for archive_failure_persistent"
    );
    assert_eq!(
        notifications[4].incident_id,
        IncidentId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap()
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    dispatcher.flush_due_aggregates().await;
    dispatcher.flush_due_aggregates().await;
    assert_eq!(sink.inner.notification_count(), 5);
    let actions = appender
        .events()
        .into_iter()
        .map(|event| event.action())
        .collect::<Vec<_>>();
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationSent)
            .count(),
        5
    );
    assert_eq!(
        actions
            .iter()
            .filter(|action| **action == AuditAction::IncidentNotificationSuppressed)
            .count(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn admission_reserves_window_before_awaited_notification_and_critical_bypasses() {
    let sink = Arc::new(BlockingNotificationSink::new(
        "scheduler job failed three consecutive times",
    ));
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender.clone(), Duration::from_secs(10));
    let (first, (second, critical)) = tokio::join!(
        dispatcher.dispatch(notification(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            IncidentSeverity::High
        )),
        async {
            sink.wait_until_blocked().await;
            tokio::time::advance(Duration::from_secs(4)).await;
            let second = dispatcher
                .dispatch(notification(
                    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                    IncidentSeverity::High,
                ))
                .await;
            let critical = dispatcher
                .dispatch(notification(
                    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                    IncidentSeverity::Critical,
                ))
                .await;
            sink.release.notify_one();
            (second, critical)
        },
    );
    assert_eq!(first, IncidentDispatchOutcome::Sent);
    assert_eq!(second, IncidentDispatchOutcome::Suppressed);
    assert_eq!(critical, IncidentDispatchOutcome::Sent);
    assert_eq!(sink.inner.notification_count(), 2);
    // The suppression audit belongs to the window at admission, not a later one.
    let suppression = appender
        .events()
        .into_iter()
        .find(|event| event.action() == AuditAction::IncidentNotificationSuppressed)
        .unwrap();
    let metadata = suppression.metadata_json().as_value();
    assert_eq!(metadata["suppressed_count"], 1);
    assert_eq!(metadata["window_remaining_sec"], 6);
    tokio::time::advance(Duration::from_secs(6)).await;
    dispatcher.flush_due_aggregates().await;
    dispatcher.flush_due_aggregates().await;
    assert_eq!(sink.inner.notification_count(), 3);
}

#[tokio::test(start_paused = true)]
async fn exact_boundary_retires_old_window_once_and_reserves_new_window() {
    let sink = Arc::new(DummyNotificationSink::new());
    let appender = RecordingAuditAppender::default();
    let dispatcher = dispatcher(sink.clone(), appender, Duration::from_secs(10));
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    tokio::time::advance(Duration::from_secs(10) - Duration::from_nanos(1)).await;
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );
    tokio::time::advance(Duration::from_nanos(1)).await;
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Sent
    );
    assert_eq!(
        dispatcher
            .dispatch(notification(
                "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                IncidentSeverity::High
            ))
            .await,
        IncidentDispatchOutcome::Suppressed
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    dispatcher.flush_due_aggregates().await;
    dispatcher.flush_due_aggregates().await;
    let notifications = sink.notifications();
    assert_eq!(notifications.len(), 4);
    assert_eq!(
        notifications[1].summary.as_str(),
        "suppressed 1 incident notifications for scheduler_failure"
    );
    assert_eq!(
        notifications[3].summary.as_str(),
        "suppressed 1 incident notifications for scheduler_failure"
    );
}

#[test]
fn simultaneous_first_admissions_reserve_one_window_per_key() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 16;
    for round in 0..ROUNDS {
        let sink = Arc::new(DummyNotificationSink::new());
        let appender = RecordingAuditAppender::default();
        let dispatcher = dispatcher(sink.clone(), appender, Duration::from_secs(3600));
        let barrier = Barrier::new(THREADS);
        let incidents = (0..THREADS)
            .map(|thread| {
                notification(
                    &format!("aaaaaaaa-aaaa-4aaa-8aaa-{:012x}", round * THREADS + thread),
                    IncidentSeverity::High,
                )
            })
            .collect::<Vec<_>>();
        let outcomes = std::thread::scope(|scope| {
            let workers = incidents
                .into_iter()
                .map(|incident| {
                    let dispatcher = &dispatcher;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap();
                        barrier.wait();
                        runtime.block_on(dispatcher.dispatch(incident))
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("worker must complete"))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == IncidentDispatchOutcome::Sent)
                .count(),
            1,
            "round {round}: {outcomes:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == IncidentDispatchOutcome::Suppressed)
                .count(),
            THREADS - 1
        );
        assert_eq!(sink.notification_count(), 1);
    }
}
