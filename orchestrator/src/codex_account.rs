use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_FRAME_BYTES: u64 = 64 * 1024;
const MAX_FRAMES_PER_RESPONSE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodexAccountError {
    Transport,
    InvalidResponse,
    ResponseTooLarge,
    RequestRejected,
    AuthenticationRequired,
    UnsupportedRoute,
    UnsupportedPlan,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexPlan {
    Go,
    Plus,
    Pro,
    #[serde(rename = "prolite")]
    ProLite,
    #[serde(rename = "promax")]
    ProMax,
    Team,
    Business,
    Enterprise,
    Edu,
    #[serde(other)]
    Other,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct CodexAccountObservation {
    pub plan: CodexPlan,
    /// The byte stream reports this flag when the backend validated the active account.
    pub ordinary_usage_allowed: Option<bool>,
    pub primary: Option<CodexQuotaWindow>,
    pub secondary: Option<CodexQuotaWindow>,
    pub workspace_credits_available: Option<bool>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all(deserialize = "camelCase"))]
pub struct CodexQuotaWindow {
    pub used_percent: u8,
    pub window_duration_mins: Option<u64>,
    pub resets_at: Option<u64>,
}

/// Conservative classification of a subscription allowance observation. No
/// variant grants execution permission or proves a provider can enforce a
/// token ceiling. Percentage windows are not an absolute token budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexQuotaAssessment {
    Unknown,
    Insufficient,
    PotentialCreditCharge,
    AvailableButNotAuthorized,
}

impl CodexAccountObservation {
    /// Assess one freshly obtained account observation at the time it was
    /// received. A missing or expired window cannot be inferred to have reset;
    /// the caller must obtain a new observation before checking again.
    pub fn assess_subscription_quota(&self, now_unix_seconds: u64) -> CodexQuotaAssessment {
        use CodexQuotaAssessment::*;

        if self.ordinary_usage_allowed == Some(false) {
            return Insufficient;
        }
        if self.workspace_credits_available == Some(true) {
            return PotentialCreditCharge;
        }
        let (Some(primary), Some(secondary)) = (&self.primary, &self.secondary) else {
            return Unknown;
        };
        let current = |window: &CodexQuotaWindow| {
            window.used_percent <= 100
                && window
                    .window_duration_mins
                    .is_some_and(|minutes| minutes > 0)
                && window
                    .resets_at
                    .is_some_and(|reset| reset > now_unix_seconds)
        };
        if !current(primary) || !current(secondary) {
            return Unknown;
        }
        if primary.used_percent == 100 || secondary.used_percent == 100 {
            return Insufficient;
        }
        if self.ordinary_usage_allowed != Some(true)
            || self.workspace_credits_available != Some(false)
        {
            return Unknown;
        }
        AvailableButNotAuthorized
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountResponse {
    account: Option<Account>,
    requires_openai_auth: bool,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
enum Account {
    #[serde(rename = "chatgpt")]
    ChatGpt {
        #[serde(rename = "planType")]
        plan: CodexPlan,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuotaResponse {
    rate_limits: QuotaSnapshot,
    rate_limits_by_limit_id: Option<BTreeMap<String, QuotaSnapshot>>,
    ordinary_usage_allowed: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuotaSnapshot {
    limit_id: Option<String>,
    primary: Option<CodexQuotaWindow>,
    secondary: Option<CodexQuotaWindow>,
    credits: Option<CreditsSnapshot>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreditsSnapshot {
    has_credits: bool,
    unlimited: bool,
}

/// Requests only account metadata on the provided app-server transport.
/// The caller owns the process, trusted configuration and I/O deadlines.
pub async fn observe_codex_account(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> Result<CodexAccountObservation, CodexAccountError> {
    send(
        writer,
        json!({"id": 1, "method": "initialize", "params": {"clientInfo": {
            "name": "mipsorcu_orchestrator", "version": env!("CARGO_PKG_VERSION")
        }}}),
    )
    .await?;
    let _: BTreeMap<String, serde::de::IgnoredAny> = receive(reader, 1).await?;
    send(writer, json!({"method": "initialized"})).await?;
    send(
        writer,
        json!({"id": 2, "method": "account/read", "params": {"refreshToken": false}}),
    )
    .await?;
    let account: AccountResponse = receive(reader, 2).await?;
    let plan = match (account.requires_openai_auth, account.account) {
        (
            true,
            Some(Account::ChatGpt {
                plan: CodexPlan::Other,
            }),
        ) => {
            return Err(CodexAccountError::UnsupportedPlan);
        }
        (true, Some(Account::ChatGpt { plan })) => plan,
        (true, None) => return Err(CodexAccountError::AuthenticationRequired),
        _ => return Err(CodexAccountError::UnsupportedRoute),
    };

    send(
        writer,
        json!({"id": 3, "method": "account/rateLimits/read"}),
    )
    .await?;
    let quota: QuotaResponse = receive(reader, 3).await?;
    let snapshot = quota
        .rate_limits_by_limit_id
        .and_then(|mut limits| limits.remove("codex"))
        .or_else(|| {
            quota
                .rate_limits
                .limit_id
                .as_deref()
                .is_none_or(|id| id == "codex")
                .then_some(quota.rate_limits)
        });
    let mut observation = CodexAccountObservation {
        plan,
        ordinary_usage_allowed: quota.ordinary_usage_allowed,
        primary: None,
        secondary: None,
        workspace_credits_available: None,
    };
    if let Some(snapshot) = snapshot {
        if snapshot.limit_id.as_deref().is_some_and(|id| id != "codex")
            || [&snapshot.primary, &snapshot.secondary]
                .into_iter()
                .flatten()
                .any(|window| {
                    window.used_percent > 100
                        || window.window_duration_mins == Some(0)
                        || window.resets_at == Some(0)
                })
        {
            return Err(CodexAccountError::InvalidResponse);
        }
        observation.primary = snapshot.primary;
        observation.secondary = snapshot.secondary;
        observation.workspace_credits_available = snapshot
            .credits
            .map(|credits| credits.has_credits || credits.unlimited);
    }
    Ok(observation)
}

async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    message: Value,
) -> Result<(), CodexAccountError> {
    let mut data = serde_json::to_vec(&message).map_err(|_| CodexAccountError::InvalidResponse)?;
    data.push(b'\n');
    writer
        .write_all(&data)
        .await
        .map_err(|_| CodexAccountError::Transport)?;
    writer
        .flush()
        .await
        .map_err(|_| CodexAccountError::Transport)
}

async fn receive<T: DeserializeOwned>(
    reader: &mut (impl AsyncBufRead + Unpin),
    request_id: u64,
) -> Result<T, CodexAccountError> {
    for _ in 0..MAX_FRAMES_PER_RESPONSE {
        let mut frame = Vec::new();
        (&mut *reader)
            .take(MAX_FRAME_BYTES + 1)
            .read_until(b'\n', &mut frame)
            .await
            .map_err(|_| CodexAccountError::Transport)?;
        if frame.len() as u64 > MAX_FRAME_BYTES {
            return Err(CodexAccountError::ResponseTooLarge);
        }
        if frame.last() != Some(&b'\n') {
            return Err(CodexAccountError::InvalidResponse);
        }
        let mut envelope: serde_json::Map<String, Value> =
            serde_json::from_slice(&frame).map_err(|_| CodexAccountError::InvalidResponse)?;
        if !envelope.contains_key("id")
            && envelope.get("method").and_then(Value::as_str).is_some()
            && !envelope.contains_key("result")
            && !envelope.contains_key("error")
        {
            continue;
        }
        if envelope.get("id").and_then(Value::as_u64) != Some(request_id)
            || envelope.contains_key("method")
        {
            return Err(CodexAccountError::InvalidResponse);
        }
        return match (envelope.remove("result"), envelope.remove("error")) {
            (Some(result), None) => {
                serde_json::from_value(result).map_err(|_| CodexAccountError::InvalidResponse)
            }
            (None, Some(Value::Object(_))) => Err(CodexAccountError::RequestRejected),
            _ => Err(CodexAccountError::InvalidResponse),
        };
    }
    Err(CodexAccountError::ResponseTooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INIT: &str = r#"{"id":1,"result":{"userAgent":"synthetic"}}"#;
    const ACCOUNT: &str = r#"{"id":2,"result":{"account":{"type":"chatgpt","planType":"pro","email":"private@example.invalid"},"requiresOpenaiAuth":true,"userId":"private-user-id"}}"#;

    async fn observe(
        frames: &[&str],
    ) -> (
        Result<CodexAccountObservation, CodexAccountError>,
        Vec<Value>,
    ) {
        let data = format!("{}\n", frames.join("\n"));
        let mut reader = data.as_bytes();
        let mut output = Vec::new();
        let result = observe_codex_account(&mut reader, &mut output).await;
        let requests = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (result, requests)
    }

    #[tokio::test]
    async fn reads_only_account_and_quota_and_projects_safe_fields() {
        let (result, requests) = observe(&[
            INIT,
            r#"{"method":"account/updated","params":{"private":"private-source"}}"#,
            ACCOUNT,
            r#"{"id":3,"result":{"accountId":"private-account","ordinaryUsageAllowed":false,"rateLimits":{"limitId":"other"},"rateLimitsByLimitId":{"codex":{"limitId":"codex","primary":{"usedPercent":100,"windowDurationMins":300,"resetsAt":1799999999},"credits":{"hasCredits":true,"unlimited":false,"balance":"private-balance"}}}}}"#,
        ]).await;
        let observation = result.unwrap();
        assert_eq!(observation.plan, CodexPlan::Pro);
        assert_eq!(observation.ordinary_usage_allowed, Some(false));
        assert_eq!(observation.primary.unwrap().used_percent, 100);
        assert_eq!(observation.workspace_credits_available, Some(true));
        let requests: Vec<_> = requests
            .iter()
            .map(|request| {
                (
                    request["method"].as_str().unwrap(),
                    request.get("id").and_then(Value::as_u64),
                )
            })
            .collect();
        assert_eq!(
            requests,
            [
                ("initialize", Some(1)),
                ("initialized", None),
                ("account/read", Some(2)),
                ("account/rateLimits/read", Some(3)),
            ]
        );
    }

    #[tokio::test]
    async fn account_usage_percentages_do_not_imply_permission_or_credits() {
        let (result, requests) = observe(&[
            INIT,
            ACCOUNT,
            r#"{"id":3,"result":{"rateLimits":{"primary":{"usedPercent":1}}}}"#,
        ])
        .await;
        let projection = serde_json::to_string(&result.unwrap()).unwrap();
        assert!(projection.contains(r#""ordinary_usage_allowed":null"#));
        assert!(projection.contains(r#""workspace_credits_available":null"#));
        assert!(!projection.contains("private"));
        assert_eq!(
            requests[2],
            json!({"id": 2, "method": "account/read", "params": {"refreshToken": false}})
        );
    }

    #[test]
    fn quota_assessment_rejects_stale_missing_exhausted_or_credit_backed_allowance() {
        use CodexQuotaAssessment::*;
        let mut observation = CodexAccountObservation {
            plan: CodexPlan::Plus,
            ordinary_usage_allowed: Some(true),
            primary: Some(CodexQuotaWindow {
                used_percent: 1,
                window_duration_mins: Some(300),
                resets_at: Some(1_100),
            }),
            secondary: Some(CodexQuotaWindow {
                used_percent: 20,
                window_duration_mins: Some(10_080),
                resets_at: Some(2_000),
            }),
            workspace_credits_available: Some(false),
        };
        assert_eq!(
            observation.assess_subscription_quota(1_000),
            AvailableButNotAuthorized
        );
        assert_eq!(observation.assess_subscription_quota(1_100), Unknown);
        observation.primary.as_mut().unwrap().used_percent = 100;
        assert_eq!(observation.assess_subscription_quota(1_000), Insufficient);
        observation.primary.as_mut().unwrap().used_percent = 1;
        observation.secondary.as_mut().unwrap().used_percent = 100;
        assert_eq!(observation.assess_subscription_quota(1_000), Insufficient);
        observation.secondary.as_mut().unwrap().used_percent = 20;
        observation.workspace_credits_available = Some(true);
        assert_eq!(
            observation.assess_subscription_quota(1_000),
            PotentialCreditCharge
        );
        observation.workspace_credits_available = None;
        assert_eq!(observation.assess_subscription_quota(1_000), Unknown);
        observation.workspace_credits_available = Some(false);
        observation.ordinary_usage_allowed = Some(false);
        assert_eq!(observation.assess_subscription_quota(1_000), Insufficient);
        observation.ordinary_usage_allowed = None;
        assert_eq!(observation.assess_subscription_quota(1_000), Unknown);
        observation.ordinary_usage_allowed = Some(true);
        observation.primary.as_mut().unwrap().window_duration_mins = None;
        assert_eq!(observation.assess_subscription_quota(1_000), Unknown);
        observation.primary = None;
        assert_eq!(observation.assess_subscription_quota(1_000), Unknown);
    }

    #[tokio::test]
    async fn rejects_wrong_or_missing_auth_without_requesting_quota() {
        for (account, expected) in [
            (
                r#"{"id":2,"result":{"account":null,"requiresOpenaiAuth":true}}"#,
                CodexAccountError::AuthenticationRequired,
            ),
            (
                r#"{"id":2,"result":{"account":{"type":"apiKey"},"requiresOpenaiAuth":true}}"#,
                CodexAccountError::UnsupportedRoute,
            ),
            (
                r#"{"id":2,"result":{"account":{"type":"chatgpt","planType":"pro"},"requiresOpenaiAuth":false}}"#,
                CodexAccountError::UnsupportedRoute,
            ),
            (
                r#"{"id":2,"result":{"account":{"type":"chatgpt","planType":"unknown"},"requiresOpenaiAuth":true}}"#,
                CodexAccountError::UnsupportedPlan,
            ),
        ] {
            let (result, requests) = observe(&[INIT, account]).await;
            assert_eq!(result, Err(expected));
            assert_eq!(requests.len(), 3);
        }
    }

    #[tokio::test]
    async fn rejects_server_requests_wrong_ids_oversize_and_rpc_errors() {
        let oversized = "x".repeat(MAX_FRAME_BYTES as usize);
        for (frame, expected) in [
            (
                r#"{"id":2,"method":"account/login/start"}"#,
                CodexAccountError::InvalidResponse,
            ),
            (
                r#"{"id":3,"result":{"account":null,"requiresOpenaiAuth":true}}"#,
                CodexAccountError::InvalidResponse,
            ),
            (oversized.as_str(), CodexAccountError::ResponseTooLarge),
            (
                r#"{"id":2,"error":{"message":"private token"}}"#,
                CodexAccountError::RequestRejected,
            ),
        ] {
            let (result, requests) = observe(&[INIT, frame]).await;
            assert_eq!(result, Err(expected));
            assert_eq!(requests.len(), 3);
        }
    }
}
