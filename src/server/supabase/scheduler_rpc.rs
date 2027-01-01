use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::response::ensure_success;
use super::{SupabaseClient, SupabaseRpcError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SchedulerLease {
    pub(crate) owner_id: Uuid,
    pub(crate) fencing_token: i64,
    pub(crate) scheduled_at: OffsetDateTime,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SchedulerRunOutcome {
    Completed,
    Failed,
}

impl SupabaseClient {
    pub(crate) async fn scheduler_archive_reference(
        &self,
        request_id: &crate::audit::RequestId,
    ) -> Result<Option<crate::types::ArchiveBusinessReference>, SupabaseRpcError> {
        let response = self
            .post_rpc(
                "rpc_scheduler_archive_reference",
                &serde_json::json!({"p_request_id":request_id.as_canonical_string()}),
            )
            .await?;
        let rows: Vec<crate::types::ArchiveBusinessReference> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        match rows.as_slice() {
            [] => Ok(None),
            [reference]
                if reference.checked()
                    && reference.archive_request_id == request_id.as_canonical_string() =>
            {
                Ok(Some(reference.clone()))
            }
            _ => Err(SupabaseRpcError::InvalidResponse(
                "invalid archive recovery business reference".into(),
            )),
        }
    }

    pub(crate) async fn scheduler_timestamp_reference(
        &self,
        request_id: &crate::audit::RequestId,
    ) -> Result<Option<crate::types::TimestampBusinessReference>, SupabaseRpcError> {
        let response = self
            .post_rpc(
                "rpc_scheduler_timestamp_reference",
                &serde_json::json!({"p_request_id":request_id.as_canonical_string()}),
            )
            .await?;
        let rows: Vec<crate::types::TimestampBusinessReference> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        match rows.as_slice() {
            [] => Ok(None),
            [reference]
                if reference.checked()
                    && reference.timestamp_request_id == request_id.as_canonical_string() =>
            {
                Ok(Some(reference.clone()))
            }
            _ => Err(SupabaseRpcError::InvalidResponse(
                "invalid timestamp recovery business reference".into(),
            )),
        }
    }

    /// Exact non-secret identity of a unique signed digest and its business audit.
    pub(crate) async fn scheduler_digest_reference(
        &self,
        period: &str,
    ) -> Result<Option<crate::types::SchedulerDigestReference>, SupabaseRpcError> {
        let response = self
            .post_rpc(
                "rpc_scheduler_monthly_digest_reference",
                &serde_json::json!({"p_year_month":period}),
            )
            .await?;
        let rows: Vec<crate::types::SchedulerDigestReference> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        match rows.as_slice() {
            [] => Ok(None),
            [reference] if reference.checked() && reference.target_year_month == period => {
                Ok(Some(reference.clone()))
            }
            _ => Err(SupabaseRpcError::InvalidResponse(
                "invalid monthly digest recovery reference".into(),
            )),
        }
    }

    pub(crate) async fn scheduler_recovery_snapshot(
        &self,
        job_name: &str,
    ) -> Result<crate::scheduler::recovery::RecoverySnapshot, SupabaseRpcError> {
        let params = serde_json::json!({"p_job_name": job_name});
        let response = self
            .post_rpc("rpc_scheduler_recovery_snapshot", &params)
            .await?;
        ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }

    pub(crate) async fn scheduler_recovery_completion_candidates(
        &self,
        job_name: &str,
        scheduled_at: &str,
        owner_id: Uuid,
        generation: i64,
    ) -> Result<Vec<crate::scheduler::recovery::RecoveryCompletionCandidate>, SupabaseRpcError>
    {
        let params = serde_json::json!({
            "p_job_name": job_name,
            "p_scheduled_at": scheduled_at,
            "p_owner_id": owner_id.hyphenated().to_string(),
            "p_generation": generation,
        });
        let response = self
            .post_rpc("rpc_scheduler_recovery_completion_candidates", &params)
            .await?;
        ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }

    pub(crate) async fn scheduler_recovery_lifecycle(
        &self,
        job_name: &str,
        scheduled_at: &str,
        owner_id: Uuid,
        generation: i64,
    ) -> Result<Vec<crate::scheduler::recovery::RecoveryLifecycleAudit>, SupabaseRpcError> {
        let params = serde_json::json!({
            "p_job_name": job_name, "p_scheduled_at": scheduled_at,
            "p_owner_id": owner_id.hyphenated().to_string(), "p_generation": generation
        });
        let response = self
            .post_rpc("rpc_scheduler_recovery_lifecycle", &params)
            .await?;
        ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }

    pub(crate) async fn acquire_scheduler_lock(
        &self,
        job_name: &str,
        owner_id: Uuid,
        scheduled_at: OffsetDateTime,
        ttl_seconds: u32,
    ) -> Result<Option<SchedulerLease>, SupabaseRpcError> {
        let params = SchedulerAcquireLockParams {
            p_job_name: job_name.to_owned(),
            p_owner_id: owner_id.hyphenated().to_string(),
            p_scheduled_at: scheduled_at
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?,
            p_ttl_seconds: ttl_seconds,
        };
        let response = self.post_rpc("rpc_acquire_scheduler_lock", &params).await?;
        let result = ensure_success(response)
            .await?
            .json::<SchedulerAcquireLockResult>()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        match (result.acquired, result.fencing_token) {
            (true, Some(fencing_token)) if fencing_token > 0 => Ok(Some(SchedulerLease {
                owner_id,
                fencing_token,
                scheduled_at,
            })),
            (false, None) => Ok(None),
            _ => Err(SupabaseRpcError::InvalidResponse(
                "invalid scheduler lease response".to_owned(),
            )),
        }
    }

    pub(crate) async fn renew_scheduler_lock(
        &self,
        job_name: &str,
        lease: SchedulerLease,
        ttl_seconds: u32,
    ) -> Result<bool, SupabaseRpcError> {
        let params = SchedulerRenewLockParams {
            p_job_name: job_name.to_owned(),
            p_owner_id: lease.owner_id.hyphenated().to_string(),
            p_fencing_token: lease.fencing_token,
            p_ttl_seconds: ttl_seconds,
        };
        let response = self.post_rpc("rpc_renew_scheduler_lock", &params).await?;
        ensure_success(response)
            .await?
            .json::<bool>()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }

    pub(crate) async fn complete_scheduler_run(
        &self,
        job_name: &str,
        lease: SchedulerLease,
        outcome: SchedulerRunOutcome,
    ) -> Result<bool, SupabaseRpcError> {
        let params = SchedulerCompleteRunParams {
            p_outcome: outcome,
            p_job_name: job_name.to_owned(),
            p_owner_id: lease.owner_id.hyphenated().to_string(),
            p_fencing_token: lease.fencing_token,
            p_scheduled_at: lease
                .scheduled_at
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?,
        };
        let response = self.post_rpc("rpc_complete_scheduler_run", &params).await?;
        ensure_success(response)
            .await?
            .json::<bool>()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }

    pub(crate) async fn release_scheduler_lock(
        &self,
        job_name: &str,
        lease: SchedulerLease,
    ) -> Result<bool, SupabaseRpcError> {
        let params = SchedulerReleaseLockParams {
            p_job_name: job_name.to_owned(),
            p_owner_id: lease.owner_id.hyphenated().to_string(),
            p_fencing_token: lease.fencing_token,
        };
        let response = self.post_rpc("rpc_release_scheduler_lock", &params).await?;
        ensure_success(response)
            .await?
            .json::<bool>()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))
    }
}

#[derive(Serialize)]
struct SchedulerAcquireLockParams {
    p_job_name: String,
    p_owner_id: String,
    p_scheduled_at: String,
    p_ttl_seconds: u32,
}

#[derive(Deserialize)]
struct SchedulerAcquireLockResult {
    acquired: bool,
    fencing_token: Option<i64>,
}

#[derive(Serialize)]
struct SchedulerRenewLockParams {
    p_job_name: String,
    p_owner_id: String,
    p_fencing_token: i64,
    p_ttl_seconds: u32,
}

#[derive(Serialize)]
struct SchedulerCompleteRunParams {
    p_outcome: SchedulerRunOutcome,
    p_job_name: String,
    p_owner_id: String,
    p_fencing_token: i64,
    p_scheduled_at: String,
}

#[derive(Serialize)]
struct SchedulerReleaseLockParams {
    p_job_name: String,
    p_owner_id: String,
    p_fencing_token: i64,
}
