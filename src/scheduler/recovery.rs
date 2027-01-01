//! Read-only operator recovery observation; never grants permission to retry a run.
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::catalog::SCHEDULED_JOB_SPECS;
use crate::server::archive::build_supabase_client;
use crate::server::config::AppConfig;

#[path = "recovery_evidence.rs"]
mod evidence;
pub(crate) use evidence::{RecoveryCompletionCandidate, RecoveryLifecycleAudit};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SnapshotTime(OffsetDateTime);

impl<'de> Deserialize<'de> for SnapshotTime {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&value, &Rfc3339)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for SnapshotTime {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = self.0.format(&Rfc3339).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
struct SnapshotOwner(Uuid);

impl TryFrom<String> for SnapshotOwner {
    type Error = uuid::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Uuid::parse_str(&value).map(Self)
    }
}

impl From<SnapshotOwner> for String {
    fn from(owner: SnapshotOwner) -> Self {
        owner.0.hyphenated().to_string()
    }
}

// SQL always returns the keys, including explicit null for absent rows.
fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoverySnapshot {
    job_name: String,
    observed_at: SnapshotTime,
    #[serde(deserialize_with = "required_option")]
    run: Option<RunSnapshot>,
    #[serde(deserialize_with = "required_option")]
    lease: Option<LeaseSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RunSnapshot {
    scheduled_at: SnapshotTime,
    status: RunStatus,
    owner_id: SnapshotOwner,
    fencing_token: i64,
    updated_at: SnapshotTime,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RunStatus {
    Started,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LeaseSnapshot {
    #[serde(deserialize_with = "required_option")]
    scheduled_at: Option<SnapshotTime>,
    #[serde(deserialize_with = "required_option")]
    owner_id: Option<SnapshotOwner>,
    fencing_token: i64,
    acquired_at: SnapshotTime,
    expires_at: SnapshotTime,
}

#[derive(Debug, Serialize)]
struct RecoveryReport {
    snapshot: RecoverySnapshot,
    outcome: &'static str,
    release_authorized: bool,
    retry_authorized: bool,
    required_checks: &'static [&'static str],
}

fn known_job(job_name: &str) -> bool {
    SCHEDULED_JOB_SPECS
        .iter()
        .any(|spec| spec.name.as_str() == job_name)
}

impl RecoverySnapshot {
    fn report(self, expected_job: &str) -> Result<RecoveryReport, &'static str> {
        if self.job_name != expected_job || !known_job(expected_job) {
            return Err("scheduler recovery snapshot job mismatch");
        }
        if let Some(run) = &self.run {
            if run.fencing_token <= 0
                || run.scheduled_at > run.updated_at
                || run.updated_at > self.observed_at
                || (run.status == RunStatus::Failed
                    && !matches!(
                        expected_job,
                        "monthly_hash_chain_verify" | "monthly_signature_verify"
                    ))
            {
                return Err("invalid scheduler run snapshot");
            }
            let Some(lease) = &self.lease else {
                return Err("scheduler run without lease history");
            };
            if lease.fencing_token < run.fencing_token {
                return Err("scheduler lease precedes run generation");
            }
            if lease.fencing_token == run.fencing_token
                && (lease.scheduled_at != Some(run.scheduled_at)
                    || lease.owner_id.is_some_and(|owner| owner != run.owner_id))
            {
                return Err("scheduler run and lease identity mismatch");
            }
        }
        if let Some(lease) = &self.lease
            && (lease.fencing_token < 0
                || lease.acquired_at >= lease.expires_at
                || lease.acquired_at > self.observed_at
                || lease
                    .scheduled_at
                    .is_some_and(|slot| slot > lease.acquired_at)
                || (lease.owner_id.is_some()
                    && (lease.fencing_token <= 0 || lease.scheduled_at.is_none())))
        {
            return Err("invalid scheduler lease snapshot");
        }

        let active = self
            .lease
            .as_ref()
            .is_some_and(|lease| lease.owner_id.is_some() && lease.expires_at > self.observed_at);
        let (outcome, required_checks): (&'static str, &'static [&'static str]) = if active {
            ("lease_observed_active", &["wait_and_observe_again"])
        } else {
            match self.run.as_ref().map(|run| &run.status) {
                Some(RunStatus::Started) => (
                    "reconciliation_required",
                    &[
                        "confirm_previous_process_stopped",
                        "match_job_slot_and_generation",
                        "verify_audit_and_signed_ledger",
                        "verify_external_side_effects_if_applicable",
                    ],
                ),
                Some(RunStatus::Completed | RunStatus::Failed) => ("terminal_run_observed", &[]),
                None => ("no_persisted_run_observed", &[]),
            }
        };
        Ok(RecoveryReport {
            snapshot: self,
            outcome,
            release_authorized: false,
            retry_authorized: false,
            required_checks,
        })
    }
}

pub(crate) fn usage() -> String {
    [
        "  mipsorcu scheduler recovery-status --job <job_name> --format json",
        "  mipsorcu scheduler recovery-evidence --job <job_name> --format json",
        "  mipsorcu scheduler recovery-settle --job <job_name> --format json --confirm",
    ]
    .join("\n")
}

pub(crate) async fn run_cli(config: AppConfig, args: &[String]) -> Result<(), String> {
    if let [command, job_flag, job_name, format_flag, format, confirm] = args
        && command == "recovery-settle"
        && job_flag == "--job"
        && format_flag == "--format"
        && format == "json"
        && confirm == "--confirm"
        && known_job(job_name)
    {
        #[cfg(unix)]
        return evidence::settle(&config, job_name)
            .await
            .map_err(str::to_owned);
        #[cfg(not(unix))]
        return Err("scheduler settlement unsupported on this platform".into());
    }
    let [command, job_flag, job_name, format_flag, format] = args else {
        return Err(usage());
    };
    if !matches!(command.as_str(), "recovery-status" | "recovery-evidence")
        || job_flag != "--job"
        || format_flag != "--format"
        || format != "json"
        || !known_job(job_name)
    {
        return Err(usage());
    }
    let supabase =
        build_supabase_client(&config).map_err(|_| "scheduler recovery configuration failed")?;
    let snapshot = supabase
        .scheduler_recovery_snapshot(job_name)
        .await
        .map_err(|_| "scheduler recovery observation failed")?;
    let report = snapshot.report(job_name)?;
    let output = if command == "recovery-evidence" {
        let evidence = evidence::observe_completion(&supabase, report).await?;
        serde_json::to_string(&evidence)
    } else {
        serde_json::to_string(&report)
    }
    .map_err(|_| "scheduler recovery serialization failed")?;
    println!("{output}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const JOB: &str = "monthly_archive_upload";

    fn started() -> Value {
        json!({
            "job_name": JOB,
            "observed_at": "2027-01-01T05:00:00+00:00",
            "run": {
                "scheduled_at": "2027-01-01T03:30:00+00:00",
                "status": "started",
                "owner_id": "00000000-0000-4000-8000-000000000001",
                "fencing_token": 1,
                "updated_at": "2027-01-01T03:30:01+00:00"
            },
            "lease": {
                "scheduled_at": "2027-01-01T03:30:00+00:00",
                "owner_id": null,
                "fencing_token": 1,
                "acquired_at": "2027-01-01T03:30:01+00:00",
                "expires_at": "2027-01-01T04:30:01+00:00"
            }
        })
    }

    fn checked(value: Value) -> Result<RecoveryReport, &'static str> {
        serde_json::from_value::<RecoverySnapshot>(value)
            .map_err(|_| "invalid response")?
            .report(JOB)
    }

    #[test]
    fn expired_or_released_lease_does_not_authorize_recovery() {
        let report = checked(started()).unwrap();
        assert_eq!(report.outcome, "reconciliation_required");
        assert!(!report.release_authorized && !report.retry_authorized);
        assert_eq!(report.required_checks.len(), 4);
    }

    #[test]
    fn active_lease_is_not_safe_to_recover() {
        let mut value = started();
        value["lease"]["owner_id"] = value["run"]["owner_id"].clone();
        value["lease"]["expires_at"] = json!("2027-01-01T05:30:00Z");
        let report = checked(value).unwrap();
        assert_eq!(report.outcome, "lease_observed_active");
        assert!(!report.release_authorized && !report.retry_authorized);
    }

    #[test]
    fn advanced_rejected_lease_does_not_clear_started_run() {
        let mut value = started();
        value["lease"]["fencing_token"] = json!(2);
        value["lease"]["scheduled_at"] = json!("2027-01-01T04:30:00Z");
        value["lease"]["acquired_at"] = json!("2027-01-01T04:30:01Z");
        value["lease"]["expires_at"] = json!("2027-01-01T04:30:02Z");
        assert_eq!(checked(value).unwrap().outcome, "reconciliation_required");
    }

    #[test]
    fn absence_and_completion_are_observations_not_authorizations() {
        let mut value = started();
        value["run"]["status"] = json!("completed");
        let report = checked(value).unwrap();
        assert_eq!(report.outcome, "terminal_run_observed");
        assert!(!report.release_authorized && !report.retry_authorized);
        let report = checked(json!({
            "job_name": JOB, "observed_at": "2027-01-01T05:00:00Z",
            "run": null, "lease": null
        }))
        .unwrap();
        assert_eq!(report.outcome, "no_persisted_run_observed");
        assert!(!report.release_authorized && !report.retry_authorized);
    }

    #[test]
    fn rejects_invalid_or_incomplete_snapshots() {
        for (field, replacement) in [
            ("job_name", json!("other_job")),
            ("observed_at", json!("not a date")),
            ("lease", Value::Null),
        ] {
            let mut value = started();
            value[field] = replacement;
            assert!(checked(value).is_err());
        }
        for (field, replacement) in [
            ("status", json!("failed")), // only verification jobs can be settled failed
            ("fencing_token", json!(2)),
            ("scheduled_at", json!("2027-01-01T04:00:00Z")),
        ] {
            let mut value = started();
            value["run"][field] = replacement;
            assert!(checked(value).is_err());
        }
        let mut value = started();
        value.as_object_mut().unwrap().remove("run");
        assert!(checked(value).is_err());
        let mut value = started();
        value["lease"].as_object_mut().unwrap().remove("owner_id");
        assert!(checked(value).is_err());
    }

    #[tokio::test]
    async fn observes_only_the_recovery_rpc() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{body_json, method, path},
        };
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_scheduler_recovery_snapshot"))
            .and(body_json(json!({"p_job_name": JOB})))
            .respond_with(ResponseTemplate::new(200).set_body_json(started()))
            .expect(1)
            .mount(&mock)
            .await;
        let client = crate::server::supabase::SupabaseClient::new(
            reqwest::Client::new(),
            mock.uri(),
            "synthetic-service-role",
            "synthetic-publishable",
        );
        let snapshot = client.scheduler_recovery_snapshot(JOB).await.unwrap();
        assert_eq!(
            snapshot.report(JOB).unwrap().outcome,
            "reconciliation_required"
        );
        assert_eq!(mock.received_requests().await.unwrap().len(), 1);
    }
}
