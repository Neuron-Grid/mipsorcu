//! One-shot HTTP transport for an Experiential Labs Plan request.
//!
//! The offline entry point requires the isolated worker environment and has
//! only a loopback destination. Route metadata does not establish permission
//! to send prompts to a live service.

use std::{
    io::{self, Read, Write},
    num::NonZeroU16,
    path::Path,
    time::Duration,
};

use reqwest::{Client, StatusCode, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    agent::Cancellation,
    deepseek_plan_worker::DEEPSEEK_RUN_DIRECTORY,
    engine::ExecutionBudget,
    experiential_account::gateway_options,
    experiential_plan_result::{
        PlanStreamError, PlanStreamEvidence, PlanStreamStatus, verify_plan_stream,
        verify_settled_plan_usage,
    },
    offline_worker::verify_offline_environment,
};

const COMPLETIONS_PATH: &str = "/v1/chat/completions";
const FIXTURE_MODEL: &str = "deepseek-plan-fixture";
const FIXTURE_ROUTE: &str = "rt_offline_plan_fixture";
const FIXTURE_OUTPUT_TOKENS: u32 = 256;
const MAX_REQUEST_BYTES: usize = 128 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_MESSAGES: usize = 16;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HarnessChatRequest {
    model: String,
    messages: Vec<ChatMessage>,
    stream: bool,
    stream_options: Option<StreamOptions>,
    max_tokens: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamOptions {
    include_usage: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ChatMessage {
    role: ChatRole,
    content: ChatContent,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ChatRole {
    System,
    Developer,
    User,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum ChatContent {
    Text(String),
    Parts(Vec<TextPart>),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TextPart {
    #[serde(rename = "type")]
    kind: TextPartKind,
    text: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum TextPartKind {
    Text,
}

impl ChatContent {
    fn has_text(&self) -> bool {
        match self {
            Self::Text(text) => !text.trim().is_empty(),
            Self::Parts(parts) => {
                !parts.is_empty() && parts.iter().all(|part| !part.text.trim().is_empty())
            }
        }
    }
}

struct PreparedPlanRequest {
    body: Vec<u8>,
}

/// Prepare an inert wire body for a single text-only Plan request. The
/// expected model, route and output budget come from the trusted supervisor,
/// not from the harness. This function does not authorize inference or
/// establish a total input/output bound.
pub fn prepare_pinned_plan_body(
    input: &[u8],
    expected_model: &str,
    route_id: &str,
    max_output_tokens: u32,
) -> Result<Vec<u8>, &'static str> {
    let valid_selector =
        |s: &str| !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !valid_selector(expected_model) || !valid_selector(route_id) || max_output_tokens == 0 {
        return Err("invalid trusted Plan route");
    }
    if input.len() > MAX_REQUEST_BYTES {
        return Err("Plan request is too large");
    }
    let request: HarnessChatRequest =
        serde_json::from_slice(input).map_err(|_| "unsupported Plan request")?;
    if request.model != expected_model
        || !request.stream
        || request
            .stream_options
            .is_some_and(|options| !options.include_usage)
        || request.max_tokens == 0
        || request.messages.len() > MAX_MESSAGES
        || request
            .messages
            .iter()
            .any(|message| !message.content.has_text())
        || request
            .messages
            .last()
            .is_none_or(|message| message.role != ChatRole::User)
        || request
            .messages
            .iter()
            .filter(|message| message.role == ChatRole::User)
            .count()
            != 1
    {
        return Err("unsupported Plan request");
    }
    let body = serde_json::to_vec(&json!({
        "model": expected_model,
        "messages": request.messages,
        "stream": true,
        "stream_options": { "include_usage": true },
        "max_tokens": request.max_tokens.min(max_output_tokens),
        "gateway": gateway_options(route_id),
    }))
    .map_err(|_| "unsupported Plan request")?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err("Plan request is too large");
    }
    Ok(body)
}

impl PreparedPlanRequest {
    fn prepare(input: &[u8]) -> Result<Self, &'static str> {
        Ok(Self {
            body: prepare_pinned_plan_body(
                input,
                FIXTURE_MODEL,
                FIXTURE_ROUTE,
                FIXTURE_OUTPUT_TOKENS,
            )?,
        })
    }

    // Consuming the prepared request leaves no retry path for an ambiguous POST.
    async fn send(self, port: NonZeroU16) -> Result<Vec<u8>, &'static str> {
        let url = Url::parse(&format!("http://127.0.0.1:{port}{COMPLETIONS_PATH}"))
            .map_err(|_| "Plan transport is unavailable")?;
        let client = transport_client(REQUEST_TIMEOUT, false)?;
        let (_, output) = exchange_once(&client, url, self.body, None).await?;
        if !complete_fixture_stream(&output) {
            return Err("Plan stream did not complete");
        }
        Ok(output)
    }
}

fn transport_client(timeout: Duration, https: bool) -> Result<Client, &'static str> {
    if timeout.is_zero() {
        return Err("Plan deadline elapsed");
    }
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .https_only(https)
        .timeout(timeout)
        .connect_timeout(CONNECT_TIMEOUT.min(timeout))
        .build()
        .map_err(|_| "Plan transport is unavailable")
}

async fn exchange_once(
    client: &Client,
    url: Url,
    body: Vec<u8>,
    authorization: Option<&header::HeaderValue>,
) -> Result<(header::HeaderMap, Vec<u8>), &'static str> {
    let mut request = client
        .post(url)
        .header(header::ACCEPT, "text/event-stream")
        .header("X-Explabs-Storage", "none")
        .header("X-Explabs-Cache", "false")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body);
    if let Some(auth) = authorization {
        request = request.header(header::AUTHORIZATION, auth.clone());
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| "Plan request transport failed")?;
    if response.status() != StatusCode::OK {
        return Err("Plan request was refused");
    }
    let headers = response.headers().clone();
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let stream_type = types
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next());
    if types.next().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
        || !stream_type.is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
    {
        return Err("Plan response is not a stream");
    }
    let output = bounded_body(&mut response).await?;
    Ok((headers, output))
}

async fn bounded_body(response: &mut reqwest::Response) -> Result<Vec<u8>, &'static str> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("Plan response is too large");
    }
    let mut output = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Plan stream transport failed")?
    {
        if chunk.len() > MAX_RESPONSE_BYTES - output.len() {
            return Err("Plan response is too large");
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

/// A route-specific upper bound supplied by an independently verified policy.
/// A catalog's model-wide context size or an estimated tokenizer count is not
/// sufficient authority. Reserve the full admitted input and full generated
/// output ceiling (including reasoning), even if the requested output is lower:
/// the gateway documents that unsupported parameters can be dropped.
#[derive(Clone, Copy)]
pub struct PlanRouteCeiling {
    pub max_input: u64,
    pub max_generated: u64,
}

/// A prepared request with a conservative, checked reservation. It has no
/// credentials, and creating it does not authorize inference.
pub struct ReservedPlanRequest {
    body: Vec<u8>,
    model: String,
    provider: String,
    route: String,
    ceiling: PlanRouteCeiling,
    reserved: u64,
    requested_output: u64,
    deadline: tokio::time::Instant,
}

impl ReservedPlanRequest {
    pub fn prepare(
        input: &[u8],
        model: &str,
        provider: &str,
        route: &str,
        ceiling: PlanRouteCeiling,
        max_output: u32,
        budget: ExecutionBudget,
    ) -> Result<Self, &'static str> {
        let reserved = ceiling
            .max_input
            .checked_add(ceiling.max_generated)
            .filter(|&bound| {
                bound <= 9_007_199_254_740_991 && bound <= budget.remaining_model_tokens
            })
            .ok_or("Plan token ceiling exceeds task budget")?;
        if ceiling.max_input == 0
            || ceiling.max_generated == 0
            || budget.remaining_runtime.is_zero()
            || max_output == 0
            || u64::from(max_output) > ceiling.max_generated
            || provider.is_empty()
            || provider.len() > 256
            || !provider.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err("invalid Plan route ceiling");
        }
        let body = prepare_pinned_plan_body(input, model, route, max_output)?;
        let wire: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| "invalid Plan body")?;
        let requested_output = wire["max_tokens"].as_u64().ok_or("invalid Plan body")?;
        let deadline = tokio::time::Instant::now()
            .checked_add(budget.remaining_runtime)
            .ok_or("invalid Plan runtime budget")?;
        Ok(Self {
            body,
            model: model.to_owned(),
            provider: provider.to_owned(),
            route: route.to_owned(),
            ceiling,
            reserved,
            requested_output,
            deadline,
        })
    }

    pub fn reserved_tokens(&self) -> u64 {
        self.reserved
    }

    /// Digest of the exact approved wire bytes, not merely the task metadata.
    pub fn body_digest(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        Sha3_256::digest(&self.body).into()
    }

    fn verify_response(
        &self,
        headers: &header::HeaderMap,
        body: &[u8],
    ) -> Result<PlanStreamEvidence, PlanStreamError> {
        let mut evidence = verify_plan_stream(
            headers,
            body,
            &self.model,
            &self.provider,
            self.reserved,
            self.requested_output,
        )?;
        // Do not let a smaller output mask a violation of the input bound.
        if evidence.status != PlanStreamStatus::BillingViolation
            && evidence.usage.input_tokens > self.ceiling.max_input
        {
            evidence.status = PlanStreamStatus::BudgetExceeded;
        }
        Ok(evidence)
    }
}

/// A one-use authorization from the real supervisor, not from API metadata
/// or user-controlled request fields. No production constructor exists yet:
/// it requires independent route ceiling and operator authorization evidence,
/// disclosure, durable reservation and stop/reconciliation authority.
/// Keeping the fields private makes accidental live use impossible until a
/// separately reviewed authorizer is connected.
pub struct LivePlanPermit {
    body_digest: [u8; 32],
    credential_digest: [u8; 32],
    model: String,
    provider: String,
    route: String,
    reserved: u64,
    org_id: String,
    key_id: String,
    expires_at: tokio::time::Instant,
}

/// Private output, never Debug or serializable. Even settled usage is not
/// proof of local worker termination; the supervisor must establish that
/// separately before handing output to the Engine.
pub struct LivePlanReceipt {
    pub evidence: PlanStreamEvidence,
    body: Vec<u8>,
    org_id: String,
    key_id: String,
    deadline: tokio::time::Instant,
}

impl LivePlanReceipt {
    /// Reconcile the exact request with a complete authenticated settlement
    /// page before returning the raw SSE to the already isolated planner.
    /// This consumes the receipt. Missing evidence must not cause a resend.
    fn accept_settlement(self, page: &[u8]) -> Result<Vec<u8>, PlanStreamError> {
        verify_settled_plan_usage(&self.evidence, page, &self.org_id, &self.key_id)?;
        Ok(self.body)
    }

    /// Read the gateway's settled usage page. This is a GET, not an inference
    /// retry. A delayed or paginated result stays unverified. Keep the scope
    /// to the independently authorized organization and key.
    pub async fn settle(self, token: &str) -> Result<Vec<u8>, PlanStreamError> {
        if self.evidence.status != PlanStreamStatus::Complete {
            return Err(PlanStreamError::InvalidMetadata);
        }
        let duration = self
            .deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(PlanStreamError::MissingUsage)?;
        let client = transport_client(duration, true).map_err(|_| PlanStreamError::MissingUsage)?;
        let auth = bearer(token).map_err(|_| PlanStreamError::InvalidMetadata)?;
        let url = Url::parse_with_params(
            "https://api.experientiallabs.ai/api/gateway/usage/events",
            [
                ("org_id", self.org_id.as_str()),
                ("api_key_id", self.key_id.as_str()),
                ("limit", "200"),
            ],
        )
        .map_err(|_| PlanStreamError::InvalidMetadata)?;
        let read = async {
            let mut response = client
                .get(url)
                .header(header::AUTHORIZATION, auth)
                .header(header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|_| PlanStreamError::MissingUsage)?;
            if response.status() != StatusCode::OK
                || response.headers().contains_key(header::CONTENT_ENCODING)
            {
                return Err(PlanStreamError::MissingUsage);
            }
            let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
            if types
                .next()
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_none_or(|value| !value.trim().eq_ignore_ascii_case("application/json"))
                || types.next().is_some()
            {
                return Err(PlanStreamError::InvalidMetadata);
            }
            bounded_body(&mut response)
                .await
                .map_err(|_| PlanStreamError::MissingUsage)
        };
        let page = tokio::time::timeout_at(self.deadline, read)
            .await
            .map_err(|_| PlanStreamError::MissingUsage)??;
        self.accept_settlement(&page)
    }
}

/// Errors after a send is initiated have unknown side effects unless a
/// correlated settlement proves otherwise; never retry a POST on this error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LivePlanError {
    NotDispatched,
    UnknownAfterDispatch,
}

fn validate_permit(
    request: &ReservedPlanRequest,
    permit: &LivePlanPermit,
    cancellation: &Cancellation,
    now: tokio::time::Instant,
) -> Result<Duration, LivePlanError> {
    if cancellation.cancelled()
        || permit.body_digest != request.body_digest()
        || permit.model != request.model
        || permit.provider != request.provider
        || permit.route != request.route
        || permit.reserved != request.reserved
        || permit.org_id.is_empty()
        || permit.key_id.is_empty()
        || permit.expires_at > request.deadline
        || permit.expires_at <= now
    {
        return Err(LivePlanError::NotDispatched);
    }
    Ok(permit.expires_at.duration_since(now))
}

fn bearer(token: &str) -> Result<header::HeaderValue, LivePlanError> {
    if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(LivePlanError::NotDispatched);
    }
    let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| LivePlanError::NotDispatched)?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

/// Fixed TLS endpoint, one POST, no redirects/proxies/retries, bounded body and
/// deadline. Cancellation after starting the POST deliberately yields unknown,
/// not proof that the remote model stopped. No caller can currently acquire a
/// live permit. This transport must run outside the candidate's credential-free
/// sandbox, with a trusted supervisor that owns the durable reservation.
pub async fn send_reserved_live_plan(
    request: ReservedPlanRequest,
    permit: LivePlanPermit,
    token: &str,
    cancellation: Cancellation,
) -> Result<LivePlanReceipt, LivePlanError> {
    let duration = validate_permit(
        &request,
        &permit,
        &cancellation,
        tokio::time::Instant::now(),
    )?;
    let authorization = bearer(token)?;
    use sha3::{Digest, Sha3_256};
    let credential_digest: [u8; 32] = Sha3_256::digest(token.as_bytes()).into();
    if permit.credential_digest != credential_digest {
        return Err(LivePlanError::NotDispatched);
    }
    // The operator's trusted permit binds this exact credential and route.
    // How the operator manages its provider plan or credits is outside this
    // transport. Never mistake a quota observation for dispatch authority.
    let client = transport_client(duration, true).map_err(|_| LivePlanError::NotDispatched)?;
    let url = Url::parse("https://api.experientiallabs.ai/v1/chat/completions")
        .map_err(|_| LivePlanError::NotDispatched)?;
    validate_permit(
        &request,
        &permit,
        &cancellation,
        tokio::time::Instant::now(),
    )?;
    // Keep the exact request available for its digest and response checks.
    // The consumed permit and this one call have no retry path.
    let body = request.body.clone();
    let call = exchange_once(&client, url, body, Some(&authorization));
    let wait_cancelled = async {
        while !cancellation.cancelled() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let (headers, body) = tokio::select! {
        biased;
        _ = wait_cancelled => return Err(LivePlanError::UnknownAfterDispatch),
        result = tokio::time::timeout_at(permit.expires_at, call) => result
            .map_err(|_| LivePlanError::UnknownAfterDispatch)?
            .map_err(|_| LivePlanError::UnknownAfterDispatch)?,
    };
    let evidence = request
        .verify_response(&headers, &body)
        .map_err(|_| LivePlanError::UnknownAfterDispatch)?;
    Ok(LivePlanReceipt {
        evidence,
        body,
        org_id: permit.org_id,
        key_id: permit.key_id,
        deadline: permit.expires_at,
    })
}

// The credential-free listener emits one usage-only event, never model text.
// A terminal marker cannot make a preceding error or arbitrary payload safe to forward.
fn complete_fixture_stream(output: &[u8]) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Event {
        choices: [(); 0],
        usage: Usage,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Usage {
        total_tokens: u64,
    }

    let Ok(stream) = std::str::from_utf8(output) else {
        return false;
    };
    let mut lines = stream.lines();
    let Some(payload) = lines.next().and_then(|line| line.strip_prefix("data:")) else {
        return false;
    };
    if payload.contains('\r')
        || lines.next() != Some("")
        || !matches!(lines.next(), Some("data: [DONE]" | "data:[DONE]"))
        || lines.next() != Some("")
        || lines.next().is_some()
    {
        return false;
    }
    matches!(
        serde_json::from_str::<Event>(payload),
        Ok(Event {
            choices: [],
            usage: Usage { total_tokens: 1.. }
        })
    )
}

/// Run a credential-free wire probe against a fixture in the same isolated
/// network namespace as the worker. Only the probe's streaming reply is
/// written to stdout after the bounded HTTP exchange succeeds.
pub async fn run_offline_plan_probe(port: NonZeroU16) -> Result<(), &'static str> {
    let request = tokio::task::spawn_blocking(|| {
        verify_offline_environment(Path::new(DEEPSEEK_RUN_DIRECTORY))?;
        let mut input = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_REQUEST_BYTES as u64 + 1)
            .read_to_end(&mut input)
            .map_err(|_| "Plan input could not be read")?;
        PreparedPlanRequest::prepare(&input)
    })
    .await
    .map_err(|_| "Plan input could not be read")??;
    let output = request.send(port).await?;
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "Plan output could not be written")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        thread,
    };

    fn request() -> Value {
        json!({
            "model": FIXTURE_MODEL,
            "messages": [
                { "role": "system", "content": "Synthetic planner" },
                { "role": "user", "content": [{ "type": "text", "text": "Synthetic task" }] }
            ],
            "stream": true,
            "max_tokens": 1024,
        })
    }

    fn plan(input: Value) -> Result<PreparedPlanRequest, &'static str> {
        PreparedPlanRequest::prepare(input.to_string().as_bytes())
    }

    fn reserved(
        available: u64,
        input: u64,
        output: u64,
    ) -> Result<ReservedPlanRequest, &'static str> {
        ReservedPlanRequest::prepare(
            request().to_string().as_bytes(),
            FIXTURE_MODEL,
            "test-provider",
            FIXTURE_ROUTE,
            PlanRouteCeiling {
                max_input: input,
                max_generated: output,
            },
            16,
            ExecutionBudget {
                remaining_runtime: Duration::from_secs(30),
                remaining_model_tokens: available,
            },
        )
    }

    #[test]
    fn reserves_full_route_ceiling_even_when_requested_output_is_small() {
        assert!(reserved(999, 800, 200).is_err());
        let p = reserved(1000, 800, 200).unwrap();
        assert_eq!(p.reserved_tokens(), 1000);
        assert_eq!(p.requested_output, 16);
        for (input, output) in [(0, 200), (800, 0), (u64::MAX, 200), (800, 15)] {
            assert!(reserved(u64::MAX, input, output).is_err());
        }
        assert_ne!(p.body_digest(), [0; 32]);
    }

    #[test]
    fn live_permit_binds_exact_bytes_and_deadline() {
        let p = reserved(1000, 800, 200).unwrap();
        let now = tokio::time::Instant::now();
        let mut permit = LivePlanPermit {
            body_digest: p.body_digest(),
            credential_digest: [0; 32],
            model: p.model.clone(),
            provider: p.provider.clone(),
            route: p.route.clone(),
            reserved: p.reserved,
            org_id: "org".into(),
            key_id: "key".into(),
            expires_at: now + Duration::from_secs(5),
        };
        let cancel = Cancellation::default();
        assert!(validate_permit(&p, &permit, &cancel, now).is_ok());
        permit.route = "wrong".into();
        assert_eq!(
            validate_permit(&p, &permit, &cancel, now),
            Err(LivePlanError::NotDispatched)
        );
        permit.route = p.route.clone();
        permit.body_digest[0] ^= 1;
        assert!(validate_permit(&p, &permit, &cancel, now).is_err());
        permit.body_digest = p.body_digest();
        permit.expires_at = p.deadline + Duration::from_secs(1);
        assert!(validate_permit(&p, &permit, &cancel, now).is_err());
        permit.expires_at = now;
        assert!(validate_permit(&p, &permit, &cancel, now).is_err());
        permit.expires_at = now + Duration::from_secs(5);
        cancel.cancel();
        assert!(validate_permit(&p, &permit, &cancel, now).is_err());
    }

    #[test]
    fn rejects_input_ceiling_overrun_even_when_total_is_within_reservation() {
        let p = reserved(1000, 800, 200).unwrap();
        let mut headers = header::HeaderMap::new();
        for (k, v) in [
            ("x-gateway-provider", "test-provider"),
            ("x-gateway-canonical-model", FIXTURE_MODEL),
            ("x-gateway-route-reason", "direct"),
            ("x-request-id", "req_fixture"),
        ] {
            headers.insert(k, v.parse().unwrap());
        }
        let first = json!({"id":"fixture","object":"chat.completion.chunk","model":FIXTURE_MODEL,
            "provider":"test-provider","choices":[{"index":0,"delta":{"content":"plan"},"finish_reason":"stop"}]});
        let response = |input: u64| {
            format!(
                "data: {first}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({
                    "id":"fixture","object":"chat.completion.chunk","model":FIXTURE_MODEL,"provider":"test-provider",
                    "choices":[],"usage":{"prompt_tokens":input,"completion_tokens":10,"total_tokens":input+10,"cost":0,"is_byok":false}
                })
            )
        };
        assert_eq!(
            p.verify_response(&headers, response(800).as_bytes())
                .unwrap()
                .status,
            PlanStreamStatus::Complete
        );
        let over = p
            .verify_response(&headers, response(801).as_bytes())
            .unwrap();
        assert_eq!(over.status, PlanStreamStatus::BudgetExceeded);
        assert_eq!(over.usage.total_tokens, 811);
    }

    #[test]
    fn operator_pin_controls_the_live_request_envelope_not_the_harness() {
        let mut input = request();
        input["model"] = json!("approved-model");
        let body = prepare_pinned_plan_body(
            input.to_string().as_bytes(),
            "approved-model",
            "rt_approved",
            12,
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["model"], "approved-model");
        assert_eq!(body["max_tokens"], 12);
        assert_eq!(body["gateway"]["retry"]["max_total_attempts"], 1);
        assert_eq!(body["gateway"]["routing"]["allow_fallbacks"], false);
        assert_eq!(body["gateway"]["routing"]["route_id"], "rt_approved");
        assert!(
            prepare_pinned_plan_body(
                input.to_string().as_bytes(),
                "wrong-model",
                "rt_approved",
                12
            )
            .is_err()
        );
        assert!(
            prepare_pinned_plan_body(
                input.to_string().as_bytes(),
                "approved-model",
                "rt_approved",
                0
            )
            .is_err()
        );
        input["gateway"] = json!({"routing":{"route_id":"rt_unapproved"}});
        assert!(
            prepare_pinned_plan_body(
                input.to_string().as_bytes(),
                "approved-model",
                "rt_approved",
                12
            )
            .is_err()
        );
    }

    #[test]
    fn limits_both_message_count_and_final_wire_bytes() {
        let mut input = request();
        let messages = input["messages"].as_array_mut().unwrap();
        while messages.len() < MAX_MESSAGES {
            messages.insert(0, json!({"role":"developer","content":"context"}));
        }
        assert!(plan(input.clone()).is_ok());
        input["messages"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"role":"system","content":"extra"}));
        assert!(plan(input).is_err());

        let mut input = request();
        input["messages"][1]["content"] = json!("");
        let space = MAX_REQUEST_BYTES - input.to_string().len();
        input["messages"][1]["content"] = json!("a".repeat(space));
        assert_eq!(input.to_string().len(), MAX_REQUEST_BYTES);
        assert!(matches!(plan(input), Err("Plan request is too large")));
    }

    #[test]
    fn only_forwards_a_complete_usage_only_fixture_stream() {
        let usage = r#"data: {"choices":[],"usage":{"total_tokens":5}}"#;
        let done = "data: [DONE]\n\n";
        let reply = format!("{usage}\n\n{done}");
        assert!(complete_fixture_stream(
            reply.replace('\n', "\r\n").as_bytes()
        ));
        for invalid in [
            done.to_owned(),
            format!("{usage}\n{done}"),
            format!("{usage}\n\n{reply}"),
            format!("{reply}{done}"),
            format!("data: {{\"error\":true}}\n\n{reply}"),
            format!("{reply}data: extra\n\n"),
            reply.trim_end().to_owned(),
            reply.replace(":5", ":0"),
            reply.replace(":5", ":5,\"total_tokens\":6"),
            reply.replace("[]", "[{\"delta\":{\"tool_calls\":[]}}]"),
            reply.replace("[]", "[],\"error\":null"),
            reply.replace("[]", "[],\"model\":\"other\""),
            reply.replace("[]", "[],\"choices\":[]"),
        ] {
            assert!(!complete_fixture_stream(invalid.as_bytes()));
        }
        assert!(!complete_fixture_stream(&[0xff]));
    }

    #[test]
    fn rejects_request_fields_that_could_change_routing_or_enable_tools() {
        for (field, value) in [
            ("model", json!("other-model")),
            ("gateway", json!({"routing": {"allow_fallbacks": true}})),
            ("gateway", json!({"routing": {"route_id": "rt_unapproved"}})),
            ("gateway", json!({"retry": {"max_total_attempts": 8}})),
            ("provider", json!({"only": ["other-provider"]})),
            ("provider", json!({"allow_fallbacks": true})),
            ("tools", json!([{"type": "web_search"}])),
            ("max_tokens", json!(0)),
            ("stream", json!(false)),
            ("stream_options", json!({"include_usage": false})),
            (
                "messages",
                json!([{"role": "user", "content": [
                    {"type": "image_url", "image_url": {"url": "https://example.invalid/image"}}
                ]}]),
            ),
            (
                "messages",
                json!([
                    {"role": "user", "content": "Older request"},
                    {"role": "user", "content": "Current request"}
                ]),
            ),
        ] {
            let mut input = request();
            input[field] = value;
            assert!(plan(input).is_err(), "{field}");
        }
        assert!(PreparedPlanRequest::prepare(&vec![b' '; MAX_REQUEST_BYTES + 1]).is_err());
        assert!(PreparedPlanRequest::prepare(
            br#"{"model":"other-model","model":"deepseek-plan-fixture","messages":[{"role":"user","content":"one"}],"stream":true,"max_tokens":4}"#
        ).is_err());
    }

    fn fixture(
        status: &str,
        extra_headers: &str,
        body: &str,
    ) -> (NonZeroU16, TcpListener, thread::JoinHandle<(String, Value)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = NonZeroU16::new(listener.local_addr().unwrap().port()).unwrap();
        let observer = listener.try_clone().unwrap();
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
            body.len()
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                headers.push_str(&line);
            }
            let length = headers
                .to_ascii_lowercase()
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap();
            let mut body = Vec::new();
            reader.take(length).read_to_end(&mut body).unwrap();
            assert_eq!(u64::try_from(body.len()).unwrap(), length);
            stream.write_all(response.as_bytes()).unwrap();
            (headers, serde_json::from_slice(&body).unwrap())
        });
        (port, observer, server)
    }

    #[tokio::test]
    async fn sends_exactly_one_pinned_streaming_request_with_storage_disabled() {
        let reply = "data: {\"choices\":[],\"usage\":{\"total_tokens\":5}}\n\ndata: [DONE]\n\n";
        let (port, listener, server) = fixture("200 OK", "", reply);
        let input = request();
        assert_eq!(
            plan(input.clone()).unwrap().send(port).await.unwrap(),
            reply.as_bytes()
        );
        let (headers, wire) = server.join().unwrap();
        let headers = headers.to_ascii_lowercase();
        assert!(headers.starts_with("post /v1/chat/completions http/1.1\r\n"));
        assert!(headers.contains("\r\nx-explabs-storage: none\r\n"));
        assert!(!headers.contains("\r\nauthorization:"));
        assert_eq!(
            wire,
            json!({
                "model": FIXTURE_MODEL,
                "messages": input["messages"],
                "stream": true,
                "stream_options": { "include_usage": true },
                "max_tokens": 256,
                "gateway": {
                    "retry": { "max_attempts_per_route": 1, "max_total_attempts": 1, "backoff": {"type": "none"} },
                    "routing": { "route_id": "rt_offline_plan_fixture", "allow_fallbacks": false }
                }
            })
        );
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn refusals_redirects_and_incomplete_streams_do_not_dispatch_again() {
        for (status, headers, body, expected) in [
            ("401 Unauthorized", "", "", "Plan request was refused"),
            ("403 Forbidden", "", "", "Plan request was refused"),
            (
                "429 Too Many Requests",
                "Retry-After: 0\r\n",
                "",
                "Plan request was refused",
            ),
            (
                "200 OK",
                "Content-Type: text/plain\r\n",
                "",
                "Plan response is not a stream",
            ),
            (
                "200 OK",
                "",
                "data: {\"error\":true}\n\ndata: [DONE]\n\n",
                "Plan stream did not complete",
            ),
            (
                "503 Service Unavailable",
                "Retry-After: 0\r\n",
                "fixture refusal",
                "Plan request was refused",
            ),
            (
                "307 Temporary Redirect",
                "Location: /redirected\r\n",
                "",
                "Plan request was refused",
            ),
            (
                "200 OK",
                "",
                "data: {\"choices\":[]}\n\n",
                "Plan stream did not complete",
            ),
        ] {
            let (port, listener, server) = fixture(status, headers, body);
            assert_eq!(
                plan(request()).unwrap().send(port).await.unwrap_err(),
                expected
            );
            server.join().unwrap();
            listener.set_nonblocking(true).unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
}
