//! Read-only observation of an Experiential Labs account's plan and allowance.
//!
//! The transport reads credits, the presented key's limits, and model deployments.
//! The observations do not authorize inference or prove that it is free.
//!
//! [`ExperientialAccountObservation`] serializes as a compact JSON object with
//! `tier`, `allowance_today`, `allowance_billing_cycle`, `requested_model`,
//! `requested_model_evidence`, `total_credits`, and `total_usage` fields.
//! Reset times, shared quotas and credit fallback stay local to the assessment.
//! Evidence classifications serialize as `included`, `not_listed`, or
//! `unknown`. Plan tiers serialize in snake case.

use std::time::Duration;

use crate::utc::parse_utc_timestamp;
use reqwest::{Client, StatusCode, Url, header};
use serde::Serialize;
use serde_json::{Value, json};

const CREDITS_URL: &str = "https://api.experientiallabs.ai/api/v1/credits";
const CURRENT_KEY_URL: &str = "https://api.experientiallabs.ai/api/v1/key";
const MODEL_CATALOG_URL: &str = "https://api.experientiallabs.ai/api/models";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_MODEL_BYTES: usize = 256;

/// A safe classification of the account plan tier reported by the API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExperientialPlanTier {
    /// The API reports the Pro tier.
    Pro,
    /// The API reports the Free tier.
    Free,
    /// The API reports another recognized paid tier.
    OtherPaid,
    /// The API reports an unrecognized tier value.
    Unknown,
    /// The plan field is `null` and temporarily unavailable.
    Unavailable,
}

/// One documented credit allowance window.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CreditAllowanceWindow {
    /// Credits consumed in this window.
    pub used_credits: f64,
    /// Credit limit for this window.
    pub limit_credits: f64,
    /// Credits remaining in this window.
    pub remaining_credits: f64,
}

/// Included-model token usage for one documented period.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ModelTokenWindow {
    /// The documented period (`5h`, `day`, `week`, or `month`).
    pub period: String,
    /// Tokens consumed in this window.
    pub used_tokens: u64,
    /// Token limit for this window.
    pub limit_tokens: u64,
    /// Tokens remaining in this window.
    pub remaining_tokens: u64,
}

/// Whether the documented Free core offer may continue by consuming account credits.
/// This describes the observed billing setting and does not authorize inference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CreditFallbackEvidence {
    MayConsumeCredits,
    PausesAfterAllowance,
    NotApplicable,
    Unknown,
}

/// Result of comparing the reported model and organization token windows with a
/// requested token budget. Even `AvailableButNotAuthorized` is observation only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaAssessment {
    Unknown,
    Insufficient,
    PotentialCreditCharge,
    AvailableButNotAuthorized,
}

/// Evidence about whether the exact requested model is in the plan's
/// `included_models` list. `Unknown` means no plan data was available.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RequestedModelPlanEvidence {
    /// The exact model slug was listed with its reported token windows.
    Included {
        /// Documented token windows returned for that model.
        windows: Vec<ModelTokenWindow>,
    },
    /// The plan was available, but did not list the exact requested slug.
    NotListed,
    /// The API did not provide a plan, or reported an unknown plan shape.
    Unknown,
}

/// A bounded, non-secret projection of the account response.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ExperientialAccountObservation {
    tier: ExperientialPlanTier,
    allowance_today: Option<CreditAllowanceWindow>,
    allowance_billing_cycle: Option<CreditAllowanceWindow>,
    requested_model: String,
    requested_model_evidence: RequestedModelPlanEvidence,
    // Retain every reported deadline for freshness checks and repeat reads
    // without changing the public window types or the CLI projection.
    #[serde(skip)]
    reset_unix_seconds: Vec<i64>,
    #[serde(skip)]
    reset_evidence_complete: bool,
    #[serde(skip)]
    org_wide: Option<Vec<ModelTokenWindow>>,
    #[serde(skip)]
    credit_fallback: CreditFallbackEvidence,
    #[serde(skip)]
    allowance_complete: bool,
    #[serde(skip)]
    retiring_benefits_complete: bool,
    #[serde(skip)]
    requested_model_retiring: bool,
    total_credits: f64,
    total_usage: f64,
}

/// A read-only preflight for an operator-selected Experiential Labs route.
#[derive(PartialEq, Serialize)]
pub struct ExperientialRouteObservation {
    account: ExperientialAccountObservation,
    key_limit_usd: Option<f64>,
    key_limit_remaining_usd: Option<f64>,
    /// Request options for an active platform-managed streaming route.
    /// Presence is not evidence of Pro entitlement or billing protection.
    gateway_options: Option<Value>,
}

impl ExperientialRouteObservation {
    /// Compare two independent reads of the requested route. A zero spend cap
    /// is conservative evidence only. It does not attest to Pro overage policy.
    pub fn recheck_quota(
        &self,
        current: &Self,
        model: &str,
        route_id: &str,
        required_tokens: u64,
        now_unix_seconds: i64,
    ) -> QuotaAssessment {
        if self != current
            || model != self.account.requested_model
            || route_id.is_empty()
            || route_id.len() > MAX_MODEL_BYTES
            || self.gateway_options.as_ref() != Some(&gateway_options(route_id))
        {
            return QuotaAssessment::Unknown;
        }
        match (self.key_limit_usd, self.key_limit_remaining_usd) {
            (Some(0.0), Some(0.0)) => {
                assess_model_quota(&self.account, required_tokens, now_unix_seconds)
            }
            (Some(limit), Some(remaining)) if remaining <= limit => {
                QuotaAssessment::PotentialCreditCharge
            }
            _ => QuotaAssessment::Unknown,
        }
    }
}

/// A stable, credential-free error category for account observation failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExperientialAccountError {
    /// Token or expected model input is empty, too long, or cannot be sent safely.
    InvalidInput,
    /// The service rejected the token.
    Authentication,
    /// The service rate-limited this read request.
    RateLimited,
    /// The service redirected the request or returned another non-success status.
    HttpStatus,
    /// The response exceeded the configured byte limit.
    ResponseTooLarge,
    /// The request timed out or could not be completed.
    Transport,
    /// The response was not valid JSON with the documented required fields.
    InvalidResponse,
}

impl std::fmt::Display for ExperientialAccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid account observation input",
            Self::Authentication => "Experiential Labs rejected the account token",
            Self::RateLimited => "Experiential Labs rate-limited the account read",
            Self::HttpStatus => "Experiential Labs account read returned an unexpected status",
            Self::ResponseTooLarge => "Experiential Labs account response exceeded the size limit",
            Self::Transport => "Experiential Labs account request failed",
            Self::InvalidResponse => "Experiential Labs account response was invalid",
        })
    }
}

impl std::error::Error for ExperientialAccountError {}

/// Reads and safely projects the Experiential Labs account plan and allowance.
///
/// This function sends one authenticated GET request to the pinned credits
/// endpoint. It does not send model prompts or establish that billing or live
/// dispatch is available. Redirects, proxy use, and retries are disabled.
///
/// # Errors
///
/// Returns a static error category that never includes the token, response body,
/// or upstream error text.
pub async fn observe_experiential_account(
    token: &str,
    expected_model: &str,
) -> Result<ExperientialAccountObservation, ExperientialAccountError> {
    observe_at(token, expected_model, endpoint(CREDITS_URL)?, true).await
}

/// Compare an observation with a bounded request budget and caller-supplied UTC time.
/// This is evidence classification only and can never authorize inference dispatch.
pub fn assess_model_quota(
    observation: &ExperientialAccountObservation,
    required_tokens: u64,
    now_unix_seconds: i64,
) -> QuotaAssessment {
    if required_tokens == 0 || now_unix_seconds < 0 {
        return QuotaAssessment::Unknown;
    }
    match observation.credit_fallback {
        CreditFallbackEvidence::MayConsumeCredits => return QuotaAssessment::PotentialCreditCharge,
        CreditFallbackEvidence::Unknown => return QuotaAssessment::Unknown,
        CreditFallbackEvidence::PausesAfterAllowance => {}
        // No paid-plan API field establishes that overage cannot draw from credits.
        CreditFallbackEvidence::NotApplicable => return QuotaAssessment::Unknown,
    }
    let Some(org_wide) = observation.org_wide.as_ref() else {
        return QuotaAssessment::Unknown;
    };
    let RequestedModelPlanEvidence::Included { windows } = &observation.requested_model_evidence
    else {
        return QuotaAssessment::Unknown;
    };
    if !matches!(
        observation.tier,
        ExperientialPlanTier::Free | ExperientialPlanTier::Pro
    ) || windows.is_empty()
        || org_wide.is_empty()
    {
        return QuotaAssessment::Unknown;
    }
    if !observation.reset_evidence_complete
        || observation
            .reset_unix_seconds
            .iter()
            .any(|reset| *reset <= now_unix_seconds)
    {
        return QuotaAssessment::Unknown;
    }
    if windows
        .iter()
        .chain(org_wide)
        .any(|window| window.remaining_tokens < required_tokens)
    {
        return QuotaAssessment::Insufficient;
    }
    if !observation.allowance_complete
        || !observation.retiring_benefits_complete
        || observation.requested_model_retiring
    {
        return QuotaAssessment::Unknown;
    }
    QuotaAssessment::AvailableButNotAuthorized
}

/// Read the plan, the current key's spend cap, and the exact model deployment.
///
/// Sends at most three authenticated GET requests to fixed Experiential Labs
/// endpoints. Reports a route pin and retry settings when the deployment meets
/// the streaming transport requirements. The Pro overage toggle is not
/// exposed by these endpoints, so this is not a dispatch permission.
pub async fn observe_experiential_route(
    token: &str,
    model: &str,
    route_id: &str,
) -> Result<ExperientialRouteObservation, ExperientialAccountError> {
    validate_inputs(token, model)?;
    // A canonical catalog slug occupies exactly one path segment.
    if model == "."
        || model == ".."
        || model.contains('/')
        || route_id.is_empty()
        || route_id.len() > MAX_MODEL_BYTES
        || !route_id.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(ExperientialAccountError::InvalidInput);
    }
    let catalog = endpoint(&format!("{MODEL_CATALOG_URL}/{model}/providers"))?;
    observe_route_at(
        token,
        model,
        route_id,
        [endpoint(CREDITS_URL)?, endpoint(CURRENT_KEY_URL)?, catalog],
        true,
    )
    .await
}

async fn observe_route_at(
    token: &str,
    model: &str,
    route_id: &str,
    [credits, key, deployments]: [Url; 3],
    https_only: bool,
) -> Result<ExperientialRouteObservation, ExperientialAccountError> {
    let (client, authorization) = account_client(token, https_only)?;
    let account = project_response(
        &read_account_json(&client, &authorization, credits).await?,
        model,
    )?;
    let key_evidence = read_account_json(&client, &authorization, key).await?;
    let key_evidence = key_evidence
        .get("data")
        .and_then(Value::as_object)
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let key_limit_usd = optional_spend_limit(key_evidence.get("limit"))?;
    let key_limit_remaining_usd = optional_spend_limit(key_evidence.get("limit_remaining"))?;
    let catalog = read_account_json(&client, &authorization, deployments).await?;
    let gateway_options = gateway_for_deployment(&catalog, model, route_id)?;
    Ok(ExperientialRouteObservation {
        account,
        key_limit_usd,
        key_limit_remaining_usd,
        gateway_options,
    })
}

fn optional_spend_limit(value: Option<&Value>) -> Result<Option<f64>, ExperientialAccountError> {
    if value == Some(&Value::Null) {
        return Ok(None);
    }
    required_finite_number(value).map(Some)
}

fn gateway_for_deployment(
    catalog: &Value,
    model: &str,
    route_id: &str,
) -> Result<Option<Value>, ExperientialAccountError> {
    let model_id = catalog
        .get("model_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    if catalog.get("slug").and_then(Value::as_str) != Some(model) {
        return Err(ExperientialAccountError::InvalidResponse);
    }
    let mut matches = catalog
        .get("providers")
        .and_then(Value::as_array)
        .ok_or(ExperientialAccountError::InvalidResponse)?
        .iter()
        .filter(|row| row.get("route_id").and_then(Value::as_str) == Some(route_id));
    let Some(row) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() || row.get("model_id").and_then(Value::as_str) != Some(model_id) {
        return Err(ExperientialAccountError::InvalidResponse);
    }
    if !row
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty() && !id.starts_with("byok:"))
        || row.get("billing_source").and_then(Value::as_str) != Some("host_managed")
        || row.get("status").and_then(Value::as_str) != Some("active")
        || row.get("routable").and_then(Value::as_bool) != Some(true)
        || row
            .pointer("/capabilities/supports_streaming")
            .and_then(Value::as_bool)
            != Some(true)
        || ["base_url", "provider_connection_id", "owning_org_id"]
            .into_iter()
            .any(|field| row.get(field) != Some(&Value::Null))
        || ["requires_payment", "requires_purchase", "hidden_fallback"]
            .into_iter()
            .any(|field| row.get(field).and_then(Value::as_bool) != Some(false))
    {
        return Ok(None);
    }
    Ok(Some(gateway_options(route_id)))
}

pub(crate) fn gateway_options(route_id: &str) -> Value {
    json!({
        "retry": {
            "max_attempts_per_route": 1,
            "max_total_attempts": 1,
            "backoff": { "type": "none" }
        },
        "routing": { "route_id": route_id, "allow_fallbacks": false }
    })
}

fn endpoint(url: &str) -> Result<Url, ExperientialAccountError> {
    Url::parse(url).map_err(|_| ExperientialAccountError::Transport)
}

async fn observe_at(
    token: &str,
    expected_model: &str,
    url: Url,
    https_only: bool,
) -> Result<ExperientialAccountObservation, ExperientialAccountError> {
    validate_inputs(token, expected_model)?;
    let (client, authorization) = account_client(token, https_only)?;
    let value = read_account_json(&client, &authorization, url).await?;
    project_response(&value, expected_model)
}

fn account_client(
    token: &str,
    https_only: bool,
) -> Result<(Client, header::HeaderValue), ExperientialAccountError> {
    let mut builder = Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());
    if https_only {
        builder = builder.https_only(true);
    }
    let client = builder
        .build()
        .map_err(|_| ExperientialAccountError::Transport)?;
    let mut bearer = String::with_capacity(token.len().saturating_add(7));
    bearer.push_str("Bearer ");
    bearer.push_str(token);
    let authorization = header::HeaderValue::from_str(&bearer)
        .map_err(|_| ExperientialAccountError::InvalidInput)?;
    drop(bearer);
    let mut authorization = authorization;
    authorization.set_sensitive(true);
    Ok((client, authorization))
}

async fn read_account_json(
    client: &Client,
    authorization: &header::HeaderValue,
    url: Url,
) -> Result<Value, ExperientialAccountError> {
    let response = client
        .get(url)
        .header(header::ACCEPT, "application/json")
        .header(header::AUTHORIZATION, authorization.clone())
        .send()
        .await
        .map_err(|_| ExperientialAccountError::Transport)?;
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(ExperientialAccountError::Authentication);
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Err(ExperientialAccountError::RateLimited);
    }
    if status != StatusCode::OK {
        return Err(ExperientialAccountError::HttpStatus);
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(ExperientialAccountError::ResponseTooLarge);
    }
    let mut response = response;
    let mut bytes = Vec::with_capacity(response.content_length().unwrap_or(0) as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ExperientialAccountError::Transport)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(ExperientialAccountError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| ExperientialAccountError::InvalidResponse)
}

fn validate_inputs(token: &str, expected_model: &str) -> Result<(), ExperientialAccountError> {
    if token.len() <= "xpl_".len()
        || !token.starts_with("xpl_")
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        || expected_model.is_empty()
        || expected_model.len() > MAX_MODEL_BYTES
        || !expected_model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(ExperientialAccountError::InvalidInput);
    }
    Ok(())
}

fn project_response(
    root: &Value,
    expected_model: &str,
) -> Result<ExperientialAccountObservation, ExperientialAccountError> {
    let data = root
        .get("data")
        .and_then(Value::as_object)
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let total_credits = required_finite_number(data.get("total_credits"))?;
    let total_usage = required_finite_number(data.get("total_usage"))?;
    let Some(plan) = data.get("plan").filter(|plan| !plan.is_null()) else {
        return Ok(ExperientialAccountObservation {
            tier: ExperientialPlanTier::Unavailable,
            allowance_today: None,
            allowance_billing_cycle: None,
            requested_model: expected_model.to_owned(),
            requested_model_evidence: RequestedModelPlanEvidence::Unknown,
            reset_unix_seconds: Vec::new(),
            reset_evidence_complete: false,
            org_wide: None,
            credit_fallback: CreditFallbackEvidence::Unknown,
            allowance_complete: false,
            retiring_benefits_complete: false,
            requested_model_retiring: false,
            total_credits,
            total_usage,
        });
    };
    let plan = plan
        .as_object()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let tier = match plan.get("tier").and_then(Value::as_str) {
        Some("pro") => ExperientialPlanTier::Pro,
        Some("free") => ExperientialPlanTier::Free,
        Some("max" | "ultra") => ExperientialPlanTier::OtherPaid,
        Some(_) => ExperientialPlanTier::Unknown,
        None => return Err(ExperientialAccountError::InvalidResponse),
    };
    let mut reset_unix_seconds = Vec::new();
    let mut reset_evidence_complete = true;
    let (allowance_today, allowance_billing_cycle) = match plan.get("allowance") {
        None | Some(Value::Null) => (None, None),
        Some(value) => {
            let allowance = value
                .as_object()
                .ok_or(ExperientialAccountError::InvalidResponse)?;
            (
                allowance_window(
                    allowance.get("today"),
                    &mut reset_unix_seconds,
                    &mut reset_evidence_complete,
                )?,
                allowance_window(
                    allowance.get("billing_cycle"),
                    &mut reset_unix_seconds,
                    &mut reset_evidence_complete,
                )?,
            )
        }
    };
    let mut requested_model_evidence = match plan.get("included_models") {
        None | Some(Value::Null) => RequestedModelPlanEvidence::Unknown,
        Some(models) => {
            let models = models
                .as_array()
                .ok_or(ExperientialAccountError::InvalidResponse)?;
            let mut matching = models
                .iter()
                .filter(|model| model.get("slug").and_then(Value::as_str) == Some(expected_model));
            match (matching.next(), matching.next()) {
                (Some(model), None) => {
                    let windows = model
                        .get("windows")
                        .and_then(Value::as_array)
                        .ok_or(ExperientialAccountError::InvalidResponse)?;
                    RequestedModelPlanEvidence::Included {
                        windows: token_windows(
                            windows,
                            &mut reset_unix_seconds,
                            &mut reset_evidence_complete,
                        )?,
                    }
                }
                (None, None) => RequestedModelPlanEvidence::NotListed,
                _ => return Err(ExperientialAccountError::InvalidResponse),
            }
        }
    };
    let mut org_wide = match plan.get("org_wide") {
        None | Some(Value::Null) => None,
        Some(value) => Some(token_windows(
            value
                .as_array()
                .ok_or(ExperientialAccountError::InvalidResponse)?,
            &mut reset_unix_seconds,
            &mut reset_evidence_complete,
        )?),
    };
    let free_core = free_core_evidence(
        plan.get("free_core"),
        tier,
        expected_model,
        &mut reset_unix_seconds,
        &mut reset_evidence_complete,
    )?;
    if tier == ExperientialPlanTier::Free {
        requested_model_evidence = free_core.model;
        org_wide = free_core.windows;
    }
    let (retiring_benefits_complete, requested_model_retiring) = retiring_benefits(
        plan.get("retiring_benefits"),
        tier,
        expected_model,
        &mut reset_unix_seconds,
    )?;
    let credit_fallback = match tier {
        // Paid-plan allowances are finite credit budgets. The read API does not
        // expose a no-overage guarantee for Pro/Max/Ultra, so never infer one.
        ExperientialPlanTier::Pro | ExperientialPlanTier::OtherPaid => {
            CreditFallbackEvidence::Unknown
        }
        ExperientialPlanTier::Free => free_core.fallback,
        ExperientialPlanTier::Unknown | ExperientialPlanTier::Unavailable => {
            CreditFallbackEvidence::Unknown
        }
    };
    let allowance_complete = match tier {
        ExperientialPlanTier::Free => {
            plan.get("allowance") == Some(&Value::Null) && free_core.complete
        }
        ExperientialPlanTier::Pro | ExperientialPlanTier::OtherPaid => {
            allowance_today.is_some() && allowance_billing_cycle.is_some()
        }
        ExperientialPlanTier::Unknown | ExperientialPlanTier::Unavailable => false,
    };
    Ok(ExperientialAccountObservation {
        tier,
        allowance_today,
        allowance_billing_cycle,
        requested_model: expected_model.to_owned(),
        requested_model_evidence,
        reset_unix_seconds,
        reset_evidence_complete,
        org_wide,
        credit_fallback,
        allowance_complete,
        retiring_benefits_complete,
        requested_model_retiring,
        total_credits,
        total_usage,
    })
}

struct FreeCoreEvidence {
    fallback: CreditFallbackEvidence,
    model: RequestedModelPlanEvidence,
    windows: Option<Vec<ModelTokenWindow>>,
    complete: bool,
}

fn free_core_evidence(
    value: Option<&Value>,
    tier: ExperientialPlanTier,
    expected_model: &str,
    resets: &mut Vec<i64>,
    reset_complete: &mut bool,
) -> Result<FreeCoreEvidence, ExperientialAccountError> {
    let unknown = FreeCoreEvidence {
        fallback: CreditFallbackEvidence::Unknown,
        model: RequestedModelPlanEvidence::Unknown,
        windows: None,
        complete: false,
    };
    if tier != ExperientialPlanTier::Free {
        return Ok(FreeCoreEvidence {
            fallback: CreditFallbackEvidence::NotApplicable,
            complete: value == Some(&Value::Null),
            ..unknown
        });
    }
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(unknown);
    };
    let core = value
        .as_object()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let models = core
        .get("models")
        .and_then(Value::as_array)
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let mut requested_model_included = false;
    for model in models {
        let model = model
            .as_object()
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        let slug = model
            .get("slug")
            .and_then(Value::as_str)
            .filter(|slug| !slug.is_empty())
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        requested_model_included |= slug == expected_model;
    }
    let today = core.get("today");
    let Some(today) = today.filter(|today| !today.is_null()) else {
        return Ok(unknown);
    };
    let mut windows = token_windows(std::slice::from_ref(today), resets, reset_complete)?;
    let today_window = windows
        .pop()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let continue_on_credits = core.get("continue_on_credits").and_then(Value::as_bool);
    let credit_fallback = match continue_on_credits {
        Some(true) => CreditFallbackEvidence::MayConsumeCredits,
        Some(false) => CreditFallbackEvidence::PausesAfterAllowance,
        None => CreditFallbackEvidence::Unknown,
    };
    let model_evidence = if requested_model_included {
        RequestedModelPlanEvidence::Included {
            windows: vec![today_window.clone()],
        }
    } else {
        RequestedModelPlanEvidence::NotListed
    };
    Ok(FreeCoreEvidence {
        fallback: credit_fallback,
        model: model_evidence,
        windows: Some(vec![today_window]),
        complete: continue_on_credits.is_some(),
    })
}

fn retiring_benefits(
    value: Option<&Value>,
    tier: ExperientialPlanTier,
    expected_model: &str,
    resets: &mut Vec<i64>,
) -> Result<(bool, bool), ExperientialAccountError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok((false, false));
    };
    let benefits = value
        .as_array()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let tier_name = match tier {
        ExperientialPlanTier::Free => "free",
        ExperientialPlanTier::Pro => "pro",
        ExperientialPlanTier::OtherPaid => "max_or_ultra",
        ExperientialPlanTier::Unknown | ExperientialPlanTier::Unavailable => {
            return Ok((false, false));
        }
    };
    let mut requested_model_retiring = false;
    for benefit in benefits {
        let object = benefit
            .as_object()
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        let slug = object
            .get("slug")
            .and_then(Value::as_str)
            .filter(|slug| !slug.is_empty())
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        if object
            .get("name")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(ExperientialAccountError::InvalidResponse);
        }
        let benefit_tier = object
            .get("plan")
            .and_then(Value::as_str)
            .filter(|plan| matches!(*plan, "free" | "pro" | "max" | "ultra"))
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        let percent_off = required_finite_number(object.get("percent_off"))?;
        if percent_off > 100.0 {
            return Err(ExperientialAccountError::InvalidResponse);
        }
        let ends_at = required_utc_reset(object.get("ends_at"))?;
        let tier_matches = benefit_tier == tier_name
            || (tier_name == "max_or_ultra" && matches!(benefit_tier, "max" | "ultra"));
        let applies_to_requested_model = slug == expected_model && tier_matches;
        if applies_to_requested_model {
            resets.push(ends_at);
            requested_model_retiring = true;
        }
    }
    Ok((true, requested_model_retiring))
}

fn required_finite_number(value: Option<&Value>) -> Result<f64, ExperientialAccountError> {
    value
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite() && *number >= 0.0)
        .ok_or(ExperientialAccountError::InvalidResponse)
}

fn allowance_window(
    value: Option<&Value>,
    resets: &mut Vec<i64>,
    reset_complete: &mut bool,
) -> Result<Option<CreditAllowanceWindow>, ExperientialAccountError> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    let used_credits = required_finite_number(object.get("used_credits"))?;
    let limit_credits = required_finite_number(object.get("limit_credits"))?;
    let remaining_credits = required_finite_number(object.get("remaining_credits"))?;
    if used_credits > limit_credits || remaining_credits > limit_credits {
        return Err(ExperientialAccountError::InvalidResponse);
    }
    if let Some(reset) = optional_utc_reset(object.get("resets_at"), reset_complete)? {
        resets.push(reset);
    }
    Ok(Some(CreditAllowanceWindow {
        used_credits,
        limit_credits,
        remaining_credits,
    }))
}

fn token_windows(
    windows: &[Value],
    resets: &mut Vec<i64>,
    reset_complete: &mut bool,
) -> Result<Vec<ModelTokenWindow>, ExperientialAccountError> {
    let mut parsed: Vec<ModelTokenWindow> = Vec::new();
    for window in windows {
        let object = window
            .as_object()
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        let period = object
            .get("window")
            .and_then(Value::as_str)
            .filter(|period| matches!(*period, "5h" | "day" | "week" | "month"))
            .ok_or(ExperientialAccountError::InvalidResponse)?;
        if parsed.iter().any(|window| window.period == period) {
            return Err(ExperientialAccountError::InvalidResponse);
        }
        let used_tokens = required_u64(object.get("used_tokens"))?;
        let limit_tokens = required_u64(object.get("limit_tokens"))?;
        let remaining_tokens = required_u64(object.get("remaining_tokens"))?;
        if used_tokens
            .checked_add(remaining_tokens)
            .is_none_or(|sum| sum > limit_tokens)
        {
            return Err(ExperientialAccountError::InvalidResponse);
        }
        if let Some(reset) = optional_utc_reset(object.get("resets_at"), reset_complete)? {
            resets.push(reset);
        }
        parsed.push(ModelTokenWindow {
            period: period.to_owned(),
            used_tokens,
            limit_tokens,
            remaining_tokens,
        });
    }
    Ok(parsed)
}

fn required_utc_reset(value: Option<&Value>) -> Result<i64, ExperientialAccountError> {
    value
        .and_then(Value::as_str)
        .and_then(parse_utc_timestamp)
        .ok_or(ExperientialAccountError::InvalidResponse)
}

fn optional_utc_reset(
    value: Option<&Value>,
    complete: &mut bool,
) -> Result<Option<i64>, ExperientialAccountError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        *complete = false;
        return Ok(None);
    };
    let timestamp = value
        .as_str()
        .ok_or(ExperientialAccountError::InvalidResponse)?;
    parse_utc_timestamp(timestamp)
        .map(Some)
        .ok_or(ExperientialAccountError::InvalidResponse)
}

fn required_u64(value: Option<&Value>) -> Result<u64, ExperientialAccountError> {
    value
        .and_then(Value::as_u64)
        .ok_or(ExperientialAccountError::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    fn synthetic_response(status: &str, body: &str) -> (Url, thread::JoinHandle<String>) {
        synthetic_response_at(status, body, "/api/v1/credits")
    }

    fn synthetic_response_at(
        status: &str,
        body: &str,
        path: &str,
    ) -> (Url, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        let address = listener.local_addr().expect("read loopback address");
        let body = body.to_owned();
        let status = status.to_owned();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept loopback request");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            loop {
                let count = stream.read(&mut buffer).expect("read request");
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() < 16 * 1024, "request headers bounded");
            }
            let request = String::from_utf8(request).expect("request headers are ASCII");
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            request
        });
        (
            Url::parse(&format!("http://{address}{path}")).expect("parse test URL"),
            server,
        )
    }

    const VALID_RESPONSE: &str = r#"{"data":{"total_credits":45,"total_usage":12.5,"plan":{"tier":"pro","allowance":{"today":{"used_credits":150,"limit_credits":700,"remaining_credits":550,"resets_at":"2026-11-22T00:00:00Z"},"billing_cycle":{"used_credits":1200,"limit_credits":2000,"remaining_credits":800,"resets_at":"2026-12-03T00:00:00Z"}},"included_models":[{"slug":"deepseek-v4.1-flash-1017","name":"DeepSeek V4.1 Flash","windows":[{"window":"5h","used_tokens":25,"limit_tokens":500,"remaining_tokens":475,"resets_at":"2026-12-13T10:00:00Z"},{"window":"day","used_tokens":100,"limit_tokens":1000,"remaining_tokens":900,"resets_at":"2026-12-14T00:00:00Z"}]}],"org_wide":[{"window":"day","used_tokens":120,"limit_tokens":2000,"remaining_tokens":1880,"resets_at":"2026-12-14T00:00:00Z"}],"free_core":null,"retiring_benefits":[]}}}"#;

    const MODEL: &str = "deepseek-v4.1-flash-1017";
    const ROUTE: &str = "rt_fixture";

    fn deployment_catalog() -> Value {
        json!({
            "slug": MODEL,
            "model_id": "fixture-model-id",
            "providers": [{
                "id": "fixture-deployment-id",
                "model_id": "fixture-model-id",
                "route_id": ROUTE,
                "status": "active",
                "routable": true,
                "billing_source": "host_managed",
                "base_url": null,
                "provider_connection_id": null,
                "owning_org_id": null,
                "requires_payment": false,
                "requires_purchase": false,
                "hidden_fallback": false,
                "capabilities": { "supports_streaming": true }
            }]
        })
    }

    #[tokio::test]
    async fn route_observation_uses_three_reads_and_projects_only_the_exact_route() {
        let route_path = format!("/api/models/{MODEL}/providers");
        let (credits, credits_server) = synthetic_response("200 OK", VALID_RESPONSE);
        let (key, key_server) = synthetic_response_at(
            "200 OK",
            r#"{"data":{"label":"redact-this","limit":0,"limit_remaining":0}}"#,
            "/api/v1/key",
        );
        let (deployments, deployments_server) =
            synthetic_response_at("200 OK", &deployment_catalog().to_string(), &route_path);
        let observation = observe_route_at(
            "xpl_synthetic",
            MODEL,
            ROUTE,
            [credits, key, deployments],
            false,
        )
        .await
        .unwrap();
        for (server, path) in [
            (credits_server, "/api/v1/credits"),
            (key_server, "/api/v1/key"),
            (deployments_server, route_path.as_str()),
        ] {
            let request = server.join().unwrap();
            assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer xpl_synthetic\r\n")
            );
        }
        assert_eq!(observation.account.tier, ExperientialPlanTier::Pro);
        assert_eq!(observation.key_limit_usd, Some(0.0));
        assert_eq!(observation.key_limit_remaining_usd, Some(0.0));
        assert_eq!(
            observation.gateway_options,
            Some(json!({
                "retry": {
                    "max_attempts_per_route": 1,
                    "max_total_attempts": 1,
                    "backoff": { "type": "none" }
                },
                "routing": { "route_id": ROUTE, "allow_fallbacks": false }
            }))
        );
        let serialized = serde_json::to_string(&observation).unwrap();
        assert!(serialized.contains("\"gateway_options\":"));
        for private_value in [
            "redact-this",
            "xpl_synthetic",
            "fixture-model-id",
            "fixture-deployment-id",
        ] {
            assert!(!serialized.contains(private_value));
        }
    }

    #[test]
    fn does_not_offer_gateway_options_for_other_private_paid_or_unroutable_deployments() {
        let catalog = deployment_catalog();
        assert_eq!(
            gateway_for_deployment(&catalog, MODEL, "rt_other"),
            Ok(None)
        );
        for (path, value) in [
            ("/id", json!("byok:other-account")),
            ("/billing_source", json!("customer_managed")),
            ("/provider_connection_id", json!("other-account")),
            ("/base_url", json!("https://example.invalid")),
            ("/owning_org_id", json!("private-org")),
            ("/status", json!("inactive")),
            ("/routable", Value::Null),
            ("/capabilities/supports_streaming", json!(false)),
            ("/requires_payment", json!(true)),
            ("/requires_payment", json!("false")),
            ("/requires_purchase", json!(true)),
            ("/hidden_fallback", json!(true)),
            ("/hidden_fallback", Value::Null),
        ] {
            let mut mutated = catalog.clone();
            let row = &mut mutated["providers"][0];
            *row.pointer_mut(path).unwrap() = value;
            assert_eq!(
                gateway_for_deployment(&mutated, MODEL, ROUTE),
                Ok(None),
                "{path}"
            );
        }
        for field in ["requires_payment", "requires_purchase", "hidden_fallback"] {
            let mut missing = catalog.clone();
            missing["providers"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert_eq!(
                gateway_for_deployment(&missing, MODEL, ROUTE),
                Ok(None),
                "{field}"
            );
        }

        assert_eq!(
            gateway_for_deployment(&catalog, "different-model", ROUTE),
            Err(ExperientialAccountError::InvalidResponse)
        );
        let mut ambiguous = catalog.clone();
        ambiguous["providers"] = json!([catalog["providers"][0], catalog["providers"][0]]);
        assert_eq!(
            gateway_for_deployment(&ambiguous, MODEL, ROUTE),
            Err(ExperientialAccountError::InvalidResponse)
        );
    }

    #[tokio::test]
    async fn rejects_noncanonical_route_inputs_before_connecting() {
        for (model, route_id) in [("..", ROUTE), ("with/slash", ROUTE), (MODEL, "rt_\n")] {
            assert!(matches!(
                observe_experiential_route("xpl_synthetic", model, route_id).await,
                Err(ExperientialAccountError::InvalidInput)
            ));
        }
    }

    #[test]
    fn rejects_non_array_and_duplicate_quota_windows() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        let windows = &mut response["data"]["plan"]["included_models"][0]["windows"];
        let original = windows.clone();
        *windows = serde_json::json!({"day": original[1]});
        assert_eq!(
            project_response(&response, "deepseek-v4.1-flash-1017"),
            Err(ExperientialAccountError::InvalidResponse),
        );
        response["data"]["plan"]["included_models"][0]["windows"] =
            serde_json::json!([original[0], original[0]]);
        assert_eq!(
            project_response(&response, "deepseek-v4.1-flash-1017"),
            Err(ExperientialAccountError::InvalidResponse),
        );
    }

    #[test]
    fn missing_reset_evidence_is_unknown_and_malformed_resets_are_rejected() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["allowance"]["today"]
            .as_object_mut()
            .unwrap()
            .remove("resets_at");
        let observation = project_response(&response, MODEL).unwrap();
        assert!(!observation.reset_evidence_complete);
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::Unknown
        );

        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["included_models"][0]["windows"][0]["resets_at"] =
            json!("2026-02-30T10:00:00+00:00");
        assert_eq!(
            project_response(&response, MODEL),
            Err(ExperientialAccountError::InvalidResponse),
        );
    }

    #[test]
    fn rejects_quota_counters_above_their_reported_limits() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["included_models"][0]["windows"][0]["remaining_tokens"] =
            json!(501);
        assert_eq!(
            project_response(&response, MODEL),
            Err(ExperientialAccountError::InvalidResponse),
        );

        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["allowance"]["today"]["remaining_credits"] = json!(701);
        assert_eq!(
            project_response(&response, MODEL),
            Err(ExperientialAccountError::InvalidResponse),
        );
    }

    #[test]
    fn free_plan_with_credit_continuation_is_classified_as_potentially_chargeable() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["tier"] = json!("free");
        response["data"]["plan"]["allowance"] = Value::Null;
        response["data"]["plan"]["free_core"] = json!({
            "models": [{"slug": MODEL, "name": "DeepSeek V4.1 Flash"}],
            "today": {
                "window": "day",
                "used_tokens": 100,
                "limit_tokens": 2000,
                "remaining_tokens": 1900,
                "resets_at": "2026-12-14T00:00:00Z"
            },
            "continue_on_credits": true
        });
        let observation = project_response(&response, MODEL).unwrap();
        assert!(matches!(
            &observation.requested_model_evidence,
            RequestedModelPlanEvidence::Included { .. }
        ));
        assert_eq!(
            observation.credit_fallback,
            CreditFallbackEvidence::MayConsumeCredits
        );
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::PotentialCreditCharge
        );
    }

    #[test]
    fn recheck_rejects_route_quota_and_spend_limit_changes() {
        let observe = || ExperientialRouteObservation {
            account: project_response(&serde_json::from_str(VALID_RESPONSE).unwrap(), MODEL)
                .unwrap(),
            key_limit_usd: Some(0.0),
            key_limit_remaining_usd: Some(0.0),
            gateway_options: Some(gateway_options(ROUTE)),
        };
        let before = observe();
        let mut current = observe();
        assert_eq!(
            before.recheck_quota(&current, MODEL, ROUTE, 100, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            before.recheck_quota(&current, MODEL, "rt_other", 100, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            before.recheck_quota(&current, "other", ROUTE, 100, 0),
            QuotaAssessment::Unknown
        );
        current.account.org_wide.as_mut().unwrap()[0].remaining_tokens = 0;
        assert_eq!(
            before.recheck_quota(&current, MODEL, ROUTE, 100, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            assess_model_quota(&current.account, 100, 0),
            QuotaAssessment::Unknown
        );
        current = observe();
        current.key_limit_usd = Some(1.0);
        assert_eq!(
            before.recheck_quota(&current, MODEL, ROUTE, 100, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            current.recheck_quota(&current, MODEL, ROUTE, 100, 0),
            QuotaAssessment::PotentialCreditCharge
        );
        current.gateway_options = None;
        assert_eq!(
            current.recheck_quota(&current, MODEL, ROUTE, 100, 0),
            QuotaAssessment::Unknown
        );
    }

    #[test]
    fn quota_assessment_requires_current_model_and_org_wide_windows_and_never_authorizes() {
        let observation =
            project_response(&serde_json::from_str(VALID_RESPONSE).unwrap(), MODEL).unwrap();
        assert_eq!(
            assess_model_quota(&observation, 400, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            assess_model_quota(&observation, 1_000, 0),
            QuotaAssessment::Unknown
        );
        assert_eq!(
            assess_model_quota(&observation, 400, 2_000_000_000),
            QuotaAssessment::Unknown
        );
        let mut missing_org_wide = observation;
        missing_org_wide.org_wide = Some(Vec::new());
        assert_eq!(
            assess_model_quota(&missing_org_wide, 400, 0),
            QuotaAssessment::Unknown
        );
        missing_org_wide.org_wide = None;
        assert_eq!(
            assess_model_quota(&missing_org_wide, 400, 0),
            QuotaAssessment::Unknown
        );
    }

    #[test]
    fn paid_plan_never_treats_credit_fallback_as_not_applicable() {
        let mut observation =
            project_response(&serde_json::from_str(VALID_RESPONSE).unwrap(), MODEL).unwrap();
        assert_eq!(observation.credit_fallback, CreditFallbackEvidence::Unknown);
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::Unknown
        );

        observation.credit_fallback = CreditFallbackEvidence::NotApplicable;
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::Unknown
        );
    }

    #[test]
    fn incomplete_paid_allowance_and_retirement_evidence_remains_unknown() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["allowance"]["today"]["resets_at"] = Value::Null;
        response["data"]["plan"]["retiring_benefits"] = Value::Null;
        let observation = project_response(&response, MODEL).unwrap();
        assert!(!observation.reset_evidence_complete);
        assert!(!observation.retiring_benefits_complete);
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::Unknown
        );

        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["allowance"] = Value::Null;
        response["data"]["plan"]
            .as_object_mut()
            .unwrap()
            .remove("retiring_benefits");
        let observation = project_response(&response, MODEL).unwrap();
        assert!(!observation.allowance_complete);
        assert!(!observation.retiring_benefits_complete);
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::Unknown
        );
    }

    #[test]
    fn requested_model_with_a_retiring_benefit_is_unknown() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["retiring_benefits"] = json!([{
            "slug": MODEL,
            "name": "DeepSeek V4.1 Flash",
            "plan": "pro",
            "percent_off": 100,
            "ends_at": "2026-12-20T00:00:00Z"
        }]);
        let observation = project_response(&response, MODEL).unwrap();
        assert!(observation.requested_model_retiring);
        assert_eq!(
            assess_model_quota(&observation, 100, 1_800_000_000),
            QuotaAssessment::Unknown
        );
    }

    #[test]
    fn free_core_uses_the_shared_token_window_and_credit_switch() {
        let mut response: Value = serde_json::from_str(VALID_RESPONSE).unwrap();
        response["data"]["plan"]["tier"] = json!("free");
        response["data"]["plan"]["allowance"] = Value::Null;
        response["data"]["plan"]["free_core"] = json!({
            "models": [{"slug": MODEL, "name": "DeepSeek V4.1 Flash"}],
            "today": {
                "window": "day",
                "used_tokens": 100,
                "limit_tokens": 2000,
                "remaining_tokens": 1900,
                "resets_at": "2026-12-14T00:00:00Z"
            },
            "continue_on_credits": false
        });
        let observation = project_response(&response, MODEL).unwrap();
        assert_eq!(
            assess_model_quota(&observation, 100, 0),
            QuotaAssessment::AvailableButNotAuthorized
        );
        assert_eq!(
            assess_model_quota(&observation, 2_000, 0),
            QuotaAssessment::Insufficient
        );
    }

    #[tokio::test]
    async fn reads_exact_credits_path_and_projects_safe_pro_and_model_evidence() {
        let (url, server) = synthetic_response("200 OK", VALID_RESPONSE);
        let result = observe_at("xpl_synthetic", "deepseek-v4.1-flash-1017", url, false).await;
        let request = server.join().expect("join synthetic server");
        let observation = result.expect("valid synthetic response");
        assert!(request.starts_with("GET /api/v1/credits HTTP/1.1\r\n"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer xpl_synthetic\r\n")
        );
        assert_eq!(observation.tier, ExperientialPlanTier::Pro);
        assert_eq!(
            observation
                .allowance_today
                .as_ref()
                .map(|value| value.remaining_credits),
            Some(550.0)
        );
        assert_eq!(observation.total_credits, 45.0);
        assert_eq!(observation.total_usage, 12.5);
        let serialized = serde_json::to_string(&observation).expect("serialize safe observation");
        assert!(serialized.contains("\"tier\":\"pro\""));
        assert!(serialized.contains("\"requested_model_evidence\":{\"status\":\"included\""));
        assert!(serialized.contains("\"allowance_billing_cycle\""));
        assert!(!serialized.contains("resets_at"));
        assert!(!serialized.contains("reset_unix_seconds"));
        assert!(!serialized.contains("org_wide"));
        assert!(!serialized.contains("credit_fallback"));
        assert_eq!(observation.org_wide.as_ref().map(Vec::len), Some(1));
        assert_eq!(observation.reset_unix_seconds.len(), 5);
        assert_eq!(
            observation.reset_unix_seconds.first().copied(),
            parse_utc_timestamp("2026-11-22T00:00:00Z")
        );
        match observation.requested_model_evidence {
            RequestedModelPlanEvidence::Included { windows } => {
                assert_eq!(windows.len(), 2);
                assert_eq!(windows[0].period, "5h");
                assert_eq!(windows[0].remaining_tokens, 475);
                assert_eq!(
                    observation.reset_unix_seconds.get(2).copied(),
                    parse_utc_timestamp("2026-12-13T10:00:00Z")
                );
                assert_eq!(windows[1].period, "day");
                assert_eq!(windows[1].remaining_tokens, 900);
            }
            other => panic!("unexpected evidence: {other:?}"),
        }
    }

    #[tokio::test]
    async fn unknown_plan_and_unlisted_model_remain_unknown_or_unavailable() {
        for body in [
            r#"{"data":{"total_credits":1,"total_usage":0,"plan":null}}"#,
            r#"{"data":{"total_credits":1,"total_usage":0}}"#,
        ] {
            let (url, server) = synthetic_response("200 OK", body);
            let result = observe_at("xpl_synthetic", "candidate-model", url, false).await;
            let _ = server.join().expect("join synthetic server");
            let observation = result.expect("unavailable plan is a valid unknown observation");
            assert_eq!(observation.tier, ExperientialPlanTier::Unavailable);
            assert!(observation.allowance_today.is_none());
            assert!(observation.allowance_billing_cycle.is_none());
            assert_eq!(
                observation.requested_model_evidence,
                RequestedModelPlanEvidence::Unknown
            );
        }

        let body = r#"{"data":{"total_credits":1,"total_usage":0,"plan":{"tier":"pro","allowance":null,"included_models":[]}}}"#;
        let (url, server) = synthetic_response("200 OK", body);
        let result = observe_at("xpl_synthetic", "candidate-model", url, false).await;
        let _ = server.join().expect("join synthetic server");
        let observation = result.expect("empty model list is valid evidence");
        assert_eq!(
            observation.requested_model_evidence,
            RequestedModelPlanEvidence::NotListed
        );
        assert!(observation.allowance_today.is_none());
        assert!(observation.allowance_billing_cycle.is_none());
    }

    #[tokio::test]
    async fn rejects_invalid_shapes_auth_rate_limit_and_redirect_without_body_errors() {
        for (status, body, expected) in [
            (
                "401 Unauthorized",
                "secret response text",
                ExperientialAccountError::Authentication,
            ),
            (
                "429 Too Many Requests",
                "secret response text",
                ExperientialAccountError::RateLimited,
            ),
            (
                "302 Found",
                "secret response text",
                ExperientialAccountError::HttpStatus,
            ),
            (
                "200 OK",
                r#"{"data":{"total_credits":1,"plan":null}}"#,
                ExperientialAccountError::InvalidResponse,
            ),
            (
                "200 OK",
                r#"{"data":{"total_credits":"1","total_usage":0,"plan":null}}"#,
                ExperientialAccountError::InvalidResponse,
            ),
        ] {
            let (url, server) = synthetic_response(status, body);
            let result = observe_at("xpl_synthetic", "candidate-model", url, false).await;
            let request = server.join().expect("join synthetic server");
            assert!(request.starts_with("GET /api/v1/credits HTTP/1.1\r\n"));
            let error = result.expect_err("response must fail closed");
            assert_eq!(error, expected);
            assert!(!error.to_string().contains("secret response text"));
            assert!(!format!("{error:?}").contains("xpl_synthetic"));
        }
    }

    #[tokio::test]
    async fn rejects_oversized_body_and_bad_inputs() {
        let body = " ".repeat(MAX_RESPONSE_BYTES + 1);
        let (url, server) = synthetic_response("200 OK", &body);
        let result = observe_at("xpl_synthetic", "candidate-model", url, false).await;
        let _ = server.join().expect("join synthetic server");
        assert_eq!(result, Err(ExperientialAccountError::ResponseTooLarge));
        assert_eq!(
            validate_inputs("bad\ntoken", "candidate-model"),
            Err(ExperientialAccountError::InvalidInput)
        );
        assert_eq!(
            validate_inputs("xpl_synthetic", "model?redirect"),
            Err(ExperientialAccountError::InvalidInput)
        );
    }
}
