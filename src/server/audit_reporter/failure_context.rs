use std::fmt::Display;

use crate::audit::{
    AuditAction, AuditMetadata, AuditRecordError, AuditRecordOutcome, PrePrepareWriteFailureCode,
    PrePrepareWriteFailureMetadata, RequestId,
};
use crate::server::state::AppState;
use crate::server::supabase::SupabaseRpcError;
use crate::{OwnerUserId, SecretId};

use super::failure::record_failure_audit_with_metadata;

pub struct FailureAuditContext<'a> {
    state: &'a AppState,
    request_id: &'a RequestId,
    actor_user_id: Option<&'a OwnerUserId>,
    target_secret_id: Option<&'a SecretId>,
    action: AuditAction,
}

impl<'a> FailureAuditContext<'a> {
    pub fn new(
        state: &'a AppState,
        request_id: &'a RequestId,
        actor_user_id: Option<&'a OwnerUserId>,
        target_secret_id: Option<&'a SecretId>,
        action: AuditAction,
    ) -> Self {
        Self {
            state,
            request_id,
            actor_user_id,
            target_secret_id,
            action,
        }
    }

    pub fn log(&self, error: &impl Display, stage: &'static str) {
        match self.target_secret_id {
            Some(secret_id) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    secret_id = %secret_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    stage,
                    "request handling failed"
                );
            }
            None => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    stage,
                    "request handling failed"
                );
            }
        }
    }

    pub async fn record(&self) -> Result<AuditRecordOutcome, AuditRecordError> {
        record_failure_audit_with_metadata(
            self.state,
            self.request_id,
            self.actor_user_id,
            self.target_secret_id,
            self.action,
            AuditMetadata::empty(),
        )
        .await
    }

    pub async fn record_with_metadata(
        &self,
        metadata_json: AuditMetadata,
    ) -> Result<AuditRecordOutcome, AuditRecordError> {
        record_failure_audit_with_metadata(
            self.state,
            self.request_id,
            self.actor_user_id,
            self.target_secret_id,
            self.action,
            metadata_json,
        )
        .await
    }

    pub async fn log_and_record(
        &self,
        error: &impl Display,
        stage: &'static str,
    ) -> Result<AuditRecordOutcome, AuditRecordError> {
        self.log(error, stage);
        self.record().await
    }

    pub fn log_upstream_failure(&self, error: &SupabaseRpcError, stage: &'static str) {
        match (self.target_secret_id, error.upstream_status()) {
            (Some(secret_id), Some(upstream_status)) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    secret_id = %secret_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    upstream_status,
                    stage,
                    "request handling failed"
                );
            }
            (Some(secret_id), None) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    secret_id = %secret_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    stage,
                    "request handling failed"
                );
            }
            (None, Some(upstream_status)) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    upstream_status,
                    stage,
                    "request handling failed"
                );
            }
            (None, None) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    error = %error,
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    stage,
                    "request handling failed"
                );
            }
        }
    }

    pub fn log_upstream_failure_without_error_value(
        &self,
        error: &SupabaseRpcError,
        stage: &'static str,
    ) {
        match (self.target_secret_id, error.upstream_status()) {
            (Some(secret_id), Some(upstream_status)) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    secret_id = %secret_id.as_canonical_string(),
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    upstream_status,
                    stage,
                    "request handling failed"
                );
            }
            (Some(secret_id), None) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    secret_id = %secret_id.as_canonical_string(),
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    stage,
                    "request handling failed"
                );
            }
            (None, Some(upstream_status)) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    upstream_status,
                    stage,
                    "request handling failed"
                );
            }
            (None, None) => {
                tracing::error!(
                    request_id = %self.request_id.as_canonical_string(),
                    action = self.action.as_str(),
                    result = "failure",
                    error_code = "upstream_dependency_failed",
                    stage,
                    "request handling failed"
                );
            }
        }
    }

    /// Record the fixed pre-prepare phase without inventing a version or target.
    pub async fn record_pre_prepare_write_and_warn(
        &self,
        code: PrePrepareWriteFailureCode,
        attempted_secret_id: Option<&SecretId>,
    ) {
        let mut builder = PrePrepareWriteFailureMetadata::new(code);
        // The existing request parser accepts the v4 bits regardless of UUID variant.
        // Omit optional attempted identity if the stricter audit UUID shape is not met.
        if let Some(id) = attempted_secret_id
            && matches!(
                id.as_canonical_string().as_bytes().get(19),
                Some(b'8' | b'9' | b'a' | b'b')
            )
        {
            builder = builder.with_attempted_secret_id(id.clone());
        }
        let result = match builder.build() {
            Ok(metadata) => self.record_with_metadata(metadata).await,
            Err(error) => {
                self.state.readiness_state.mark_failure_audit_both_failed();
                Err(AuditRecordError::EventConstructionFailed(error))
            }
        };
        if let Err(audit_err) = result {
            tracing::error!(
                request_id = %self.request_id.as_canonical_string(),
                error = %audit_err,
                "failure audit recording also failed"
            );
        }
    }

    /// 失敗 audit の記録を試み、記録自体が失敗した場合のみ二次エラーを warn ログに残す。
    ///
    /// 既に別経路でエラーをログ済みであることを前提とし、ここでは元エラーを上書きしない。
    pub async fn record_and_warn_on_secondary_failure(&self) {
        if let Err(audit_err) = self.record().await {
            tracing::error!(
                request_id = %self.request_id.as_canonical_string(),
                error = %audit_err,
                "failure audit recording also failed"
            );
        }
    }

    /// エラーをログし、失敗 audit を記録する。記録自体が失敗した場合は二次エラーを warn ログに残す。
    pub async fn record_and_warn(&self, error: &impl Display, stage: &'static str) {
        self.log(error, stage);
        self.record_and_warn_on_secondary_failure().await;
    }

    /// upstream 失敗をログし、失敗 audit を記録する。記録失敗時は二次エラーを warn ログに残す。
    pub async fn record_upstream_and_warn(&self, error: &SupabaseRpcError, stage: &'static str) {
        self.log_upstream_failure(error, stage);
        self.record_and_warn_on_secondary_failure().await;
    }
}
