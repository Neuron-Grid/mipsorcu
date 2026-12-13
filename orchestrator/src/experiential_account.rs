//! Read-only observation of an Experiential Labs account's plan and allowance.
//!
//! The transport calls only `GET https://api.experientiallabs.ai/api/v1/credits`.
//! It does not prove billing status, model dispatch availability, or successful
//! inference. Account data and credentials are projected into bounded safe
//! values; response bodies and credentials are not retained by this module.
//!
//! [`ExperientialAccountObservation`] serializes as a compact JSON object with
//! `tier`, `allowance_today`, `allowance_billing_cycle`, `requested_model`,
//! `requested_model_evidence`, `total_credits`, and `total_usage` fields.
//! Evidence classifications serialize as `included`, `not_listed`, or
//! `unknown`; plan tiers serialize in snake case. Upstream reset strings and
//! other unrecognized fields are intentionally omitted from this projection.

use std::time::Duration;

use reqwest::{Client, StatusCode, Url, header};
use serde::Serialize;
use serde_json::Value;

const CREDITS_URL: &str = "https://api.experientiallabs.ai/api/v1/credits";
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
    total_credits: f64,
    total_usage: f64,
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
    let url = Url::parse(CREDITS_URL).map_err(|_| ExperientialAccountError::Transport)?;
    observe_at(token, expected_model, url, true).await
}

async fn observe_at(
    token: &str,
    expected_model: &str,
    url: Url,
    https_only: bool,
) -> Result<ExperientialAccountObservation, ExperientialAccountError> {
    validate_inputs(token, expected_model)?;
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
    let response = client
        .get(url)
        .header(header::ACCEPT, "application/json")
        .header(header::AUTHORIZATION, authorization)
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
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| ExperientialAccountError::InvalidResponse)?;
    drop(bytes);
    project_response(&value, expected_model)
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
    let (allowance_today, allowance_billing_cycle) = match plan.get("allowance") {
        None | Some(Value::Null) => (None, None),
        Some(value) => {
            let allowance = value
                .as_object()
                .ok_or(ExperientialAccountError::InvalidResponse)?;
            (
                allowance_window(allowance.get("today"))?,
                allowance_window(allowance.get("billing_cycle"))?,
            )
        }
    };
    let requested_model_evidence = match plan.get("included_models") {
        None => RequestedModelPlanEvidence::Unknown,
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
                        windows: token_windows(windows)?,
                    }
                }
                (None, None) => RequestedModelPlanEvidence::NotListed,
                _ => return Err(ExperientialAccountError::InvalidResponse),
            }
        }
    };
    Ok(ExperientialAccountObservation {
        tier,
        allowance_today,
        allowance_billing_cycle,
        requested_model: expected_model.to_owned(),
        requested_model_evidence,
        total_credits,
        total_usage,
    })
}

fn required_finite_number(value: Option<&Value>) -> Result<f64, ExperientialAccountError> {
    value
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite() && *number >= 0.0)
        .ok_or(ExperientialAccountError::InvalidResponse)
}

fn allowance_window(
    value: Option<&Value>,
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
    Ok(Some(CreditAllowanceWindow {
        used_credits: required_finite_number(object.get("used_credits"))?,
        limit_credits: required_finite_number(object.get("limit_credits"))?,
        remaining_credits: required_finite_number(object.get("remaining_credits"))?,
    }))
}

fn token_windows(windows: &[Value]) -> Result<Vec<ModelTokenWindow>, ExperientialAccountError> {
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
        parsed.push(ModelTokenWindow {
            period: period.to_owned(),
            used_tokens: required_u64(object.get("used_tokens"))?,
            limit_tokens: required_u64(object.get("limit_tokens"))?,
            remaining_tokens: required_u64(object.get("remaining_tokens"))?,
        });
    }
    Ok(parsed)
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
            Url::parse(&format!("http://{address}/api/v1/credits")).expect("parse test URL"),
            server,
        )
    }

    const VALID_RESPONSE: &str = r#"{"data":{"total_credits":45,"total_usage":12.5,"plan":{"tier":"pro","allowance":{"today":{"used_credits":150,"limit_credits":700,"remaining_credits":550,"resets_at":"2026-11-22T00:00:00Z"},"billing_cycle":{"used_credits":1200,"limit_credits":2000,"remaining_credits":800,"resets_at":"2026-12-03T00:00:00Z"}},"included_models":[{"slug":"deepseek-v4.1-flash-1017","name":"DeepSeek V4.1 Flash","windows":[{"window":"5h","used_tokens":25,"limit_tokens":500,"remaining_tokens":475,"resets_at":"2026-12-13T10:00:00Z"},{"window":"day","used_tokens":100,"limit_tokens":1000,"remaining_tokens":900,"resets_at":"2026-12-14T00:00:00Z"}]}]}}}"#;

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
        match observation.requested_model_evidence {
            RequestedModelPlanEvidence::Included { windows } => {
                assert_eq!(windows.len(), 2);
                assert_eq!(windows[0].period, "5h");
                assert_eq!(windows[0].remaining_tokens, 475);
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
