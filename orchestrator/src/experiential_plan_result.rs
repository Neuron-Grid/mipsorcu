//! Post-response verification for a pinned, one-request Experiential Plan lane.
//!
//! Only a trusted transport may call this on its own TLS-authenticated response.
//! This does not authorize a route, guarantee a hard pre-dispatch token ceiling,
//! or establish the exact internal deployment or independent worker stop proof.
//! See https://docs.experientiallabs.ai/docs/streaming and
//! https://docs.experientiallabs.ai/docs/data-controls.

use reqwest::header::HeaderMap;
use serde::Deserialize;

const MAX_STREAM_BYTES: usize = 1024 * 1024;
const MAX_FRAME_BYTES: usize = 128 * 1024;
const MAX_ID_BYTES: usize = 256;
const MAX_SAFE_COUNT: u64 = 9_007_199_254_740_991;

/// Safe accounting projection; never includes the response text or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

/// An overrun, rejected output, or billing violation is still a usage observation.
/// It must not be retried or treated as a successful Plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanStreamStatus {
    Complete,
    OutputRejected,
    BudgetExceeded,
    BillingViolation,
}

pub struct PlanStreamEvidence {
    pub usage: PlanUsage,
    pub status: PlanStreamStatus,
    // Keep the request identifier private to correlate the later settled usage
    // record. The header alone does not identify the internal deployment.
    request_id: String,
    model: String,
    provider: String,
}

impl PlanStreamEvidence {
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanStreamError {
    InvalidMetadata,
    InvalidStream,
    MissingUsage,
}

#[derive(Deserialize)]
struct Chunk {
    id: String,
    object: String,
    model: String,
    choices: Vec<Choice>,
    provider: Option<String>,
    usage: Option<Usage>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Choice {
    index: u32,
    delta: Delta,
    finish_reason: Option<String>,
}

// Restrict the subset that a plan is allowed to consume. In particular a
// tool call/refusal or unknown output field cannot be forwarded as plan text.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    role: Option<String>,
    content: Option<String>,
    reasoning_content: Option<String>,
}

#[derive(Deserialize)]
struct Usage {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
    cost: f64,
    is_byok: bool,
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, PlanStreamError> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .and_then(|value| value.to_str().ok())
        .filter(|value| safe_id(value))
        .ok_or(PlanStreamError::InvalidMetadata)?;
    if values.next().is_some() {
        return Err(PlanStreamError::InvalidMetadata);
    }
    Ok(first)
}

/// Validate the complete body before forwarding any bytes to an isolated
/// planner. Expected provider/model come from operator-pinned configuration,
/// not from request text. Reject ignored parameters, unexpected provider/model,
/// and BYOK billing. A preceding request must independently pin the route and
/// disable fallback/cache; route ID and attempt count must also be reconciled by
/// the caller against the gateway's settled evidence, and authorization
/// independently established before making the request at all.
pub fn verify_plan_stream(
    headers: &HeaderMap,
    body: &[u8],
    expected_model: &str,
    expected_provider: &str,
    reserved_total: u64,
    max_output: u64,
) -> Result<PlanStreamEvidence, PlanStreamError> {
    if !safe_id(expected_model)
        || !safe_id(expected_provider)
        || reserved_total == 0
        || reserved_total > MAX_SAFE_COUNT
        || max_output == 0
        || max_output > reserved_total
        || one_header(headers, "x-gateway-provider")? != expected_provider
        || one_header(headers, "x-gateway-canonical-model")? != expected_model
        || one_header(headers, "x-gateway-route-reason")? != "direct"
        || headers.contains_key("x-experiential-ignored-parameters")
        || headers.contains_key("x-gateway-warning")
    {
        return Err(PlanStreamError::InvalidMetadata);
    }
    let request_id = one_header(headers, "x-request-id")?.to_owned();
    if body.is_empty() || body.len() > MAX_STREAM_BYTES {
        return Err(PlanStreamError::InvalidStream);
    }
    let stream = std::str::from_utf8(body).map_err(|_| PlanStreamError::InvalidStream)?;
    // This implementation accepts LF SSE with one JSON data line per
    // event. Reject other encodings instead of silently normalizing them.
    if !stream.ends_with("\n\n") || stream.contains('\r') {
        return Err(PlanStreamError::InvalidStream);
    }
    let mut completion_id = None;
    let mut finish = None;
    let mut meaningful_text = false;
    let mut usage = None;
    let mut done = false;
    let mut outcome_rejected = false;
    for event in stream
        .strip_suffix("\n\n")
        .ok_or(PlanStreamError::InvalidStream)?
        .split("\n\n")
    {
        if done || event.len() > MAX_FRAME_BYTES || event.contains('\n') {
            return Err(PlanStreamError::InvalidStream);
        }
        let data = event
            .strip_prefix("data:")
            .map(str::trim_start)
            .ok_or(PlanStreamError::InvalidStream)?;
        if data == "[DONE]" {
            done = true;
            continue;
        }
        if usage.is_some() {
            return Err(PlanStreamError::InvalidStream);
        }
        let chunk: Chunk =
            serde_json::from_str(data).map_err(|_| PlanStreamError::InvalidStream)?;
        if chunk.error.is_some()
            || chunk.object != "chat.completion.chunk"
            || !safe_id(&chunk.id)
            || chunk.model != expected_model
            || chunk
                .provider
                .as_deref()
                .is_some_and(|p| p != expected_provider)
            || completion_id.as_ref().is_some_and(|id| id != &chunk.id)
        {
            return Err(PlanStreamError::InvalidStream);
        }
        completion_id.get_or_insert(chunk.id);
        if let Some(record) = chunk.usage {
            // The authoritative final usage chunk must have no choices and
            // identify the same provider, with no more data chunks after it.
            if !chunk.choices.is_empty()
                || chunk.provider.as_deref() != Some(expected_provider)
                || record.prompt_tokens == 0
                || record.completion_tokens == 0
                || record.prompt_tokens > MAX_SAFE_COUNT
                || record.completion_tokens > MAX_SAFE_COUNT
                || record.total_tokens == 0
                || record.total_tokens > MAX_SAFE_COUNT
                || record.prompt_tokens.checked_add(record.completion_tokens)
                    != Some(record.total_tokens)
                || !record.cost.is_finite()
                || record.cost < 0.0
            {
                return Err(PlanStreamError::InvalidStream);
            }
            usage = Some(record);
            continue;
        }
        let [choice] = chunk.choices.as_slice() else {
            return Err(PlanStreamError::InvalidStream);
        };
        if finish.is_some()
            || choice.index != 0
            || choice
                .delta
                .role
                .as_deref()
                .is_some_and(|r| r != "assistant")
        {
            return Err(PlanStreamError::InvalidStream);
        }
        if choice
            .delta
            .content
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            meaningful_text = true;
        }
        // Reasoning is model output too, but is not the actual deliverable.
        if choice
            .delta
            .reasoning_content
            .as_ref()
            .is_some_and(|s| s.contains('\0'))
            || choice
                .delta
                .content
                .as_ref()
                .is_some_and(|s| s.contains('\0'))
        {
            outcome_rejected = true;
        }
        if let Some(reason) = &choice.finish_reason {
            finish = Some(reason.clone());
        }
    }
    if !done {
        return Err(PlanStreamError::InvalidStream);
    }
    let observed = usage.ok_or(PlanStreamError::MissingUsage)?;
    let status = if observed.cost != 0.0 || observed.is_byok {
        PlanStreamStatus::BillingViolation
    } else if observed.total_tokens > reserved_total || observed.completion_tokens > max_output {
        PlanStreamStatus::BudgetExceeded
    } else if finish.as_deref() != Some("stop") || !meaningful_text || outcome_rejected {
        PlanStreamStatus::OutputRejected
    } else {
        PlanStreamStatus::Complete
    };
    Ok(PlanStreamEvidence {
        usage: PlanUsage {
            input_tokens: observed.prompt_tokens,
            output_tokens: observed.completion_tokens,
            total_tokens: observed.total_tokens,
        },
        status,
        request_id,
        model: expected_model.to_owned(),
        provider: expected_provider.to_owned(),
    })
}

#[derive(Deserialize)]
struct SettledPage {
    org_id: String,
    events: Vec<SettledEvent>,
    next_cursor: serde_json::Value,
}

#[derive(Deserialize)]
struct SettledEvent {
    request_id: String,
    api_key_id: Option<String>,
    alias: String,
    provider: Option<String>,
    lane: Option<String>,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    reasoning_tokens: u64,
    cost_nano_usd: u64,
    estimated_cost_nano_usd: u64,
    status: String,
    attempt_count: u64,
}

/// Compare a complete, authenticated usage-event response for the operator's
/// independently pinned org and key with the stream evidence. Only one
/// completed platform-funded dispatch of the exact model and provider with
/// matching usage and zero integer charge passes. A missing/paginated result
/// is not evidence of success; callers may re-read without resending a prompt.
/// A settled usage row still is not proof of the internal route deployment,
/// pre-request budget enforcement, or local process termination.
/// https://docs.experientiallabs.ai/reference/list-gateway-usage-events
pub fn verify_settled_plan_usage(
    stream: &PlanStreamEvidence,
    body: &[u8],
    expected_org: &str,
    expected_key_id: &str,
) -> Result<(), PlanStreamError> {
    if stream.status != PlanStreamStatus::Complete
        || !safe_id(expected_org)
        || !safe_id(expected_key_id)
        || body.is_empty()
        || body.len() > MAX_STREAM_BYTES
    {
        return Err(PlanStreamError::InvalidMetadata);
    }
    let page: SettledPage =
        serde_json::from_slice(body).map_err(|_| PlanStreamError::InvalidMetadata)?;
    if page.org_id != expected_org || !page.next_cursor.is_null() || page.events.len() > 200 {
        return Err(PlanStreamError::InvalidMetadata);
    }
    let mut matching = page
        .events
        .iter()
        .filter(|row| row.request_id == stream.request_id);
    let row = matching.next().ok_or(PlanStreamError::MissingUsage)?;
    if matching.next().is_some()
        || row.api_key_id.as_deref() != Some(expected_key_id)
        || row.alias != stream.model
        || row.provider.as_deref() != Some(stream.provider.as_str())
        || row.lane.as_deref() != Some("platform_funded")
        || row.status != "completed"
        || row.attempt_count != 1
        || row.input_tokens != stream.usage.input_tokens
        || row.output_tokens != stream.usage.output_tokens
        || row.cached_input_tokens > row.input_tokens
        || row.reasoning_tokens > row.output_tokens
        || row.cost_nano_usd != 0
        || row.estimated_cost_nano_usd != 0
    {
        return Err(PlanStreamError::InvalidMetadata);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("x-gateway-provider", "fixture_provider"),
            ("x-gateway-canonical-model", "fixture-model"),
            ("x-gateway-route-reason", "direct"),
            ("x-request-id", "req_fixture"),
        ] {
            h.insert(k, v.parse().unwrap());
        }
        h
    }
    fn chunk(choices: serde_json::Value, usage: serde_json::Value) -> String {
        format!(
            "data: {}\n\n",
            json!({
                "id":"completion-fixture", "object":"chat.completion.chunk",
                "model":"fixture-model","provider":"fixture_provider",
                "choices":choices,"usage":usage
            })
        )
    }
    fn stream(cost: f64, is_byok: bool, finish: &str, text: &str, output: u64) -> String {
        format!(
            "{}{}{}data: [DONE]\n\n",
            chunk(
                json!([{"index":0,"delta":{"role":"assistant","content":text},"finish_reason":null}]),
                serde_json::Value::Null
            ),
            chunk(
                json!([{"index":0,"delta":{},"finish_reason":finish}]),
                serde_json::Value::Null
            ),
            chunk(
                json!([]),
                json!({"prompt_tokens":10,"completion_tokens":output,"total_tokens":10+output,"cost":cost,"is_byok":is_byok})
            )
        )
    }

    #[test]
    fn exact_complete_stream_reports_usage_without_exposing_text() {
        let body = stream(0.0, false, "stop", "synthetic plan", 12);
        let e = verify_plan_stream(
            &headers(),
            body.as_bytes(),
            "fixture-model",
            "fixture_provider",
            22,
            12,
        )
        .unwrap();
        assert_eq!(e.status, PlanStreamStatus::Complete);
        assert_eq!(
            e.usage,
            PlanUsage {
                input_tokens: 10,
                output_tokens: 12,
                total_tokens: 22
            }
        );
        assert_eq!(e.request_id(), "req_fixture");
    }

    #[test]
    fn charges_overrun_and_non_stop_keep_the_reported_usage_not_success() {
        for (body, status) in [
            (
                stream(0.05, false, "stop", "plan", 12),
                PlanStreamStatus::BillingViolation,
            ),
            (
                stream(0.0, true, "stop", "plan", 12),
                PlanStreamStatus::BillingViolation,
            ),
            (
                stream(0.0, false, "stop", "plan", 13),
                PlanStreamStatus::BudgetExceeded,
            ),
            (
                stream(0.0, false, "length", "plan", 12),
                PlanStreamStatus::OutputRejected,
            ),
            (
                stream(0.0, false, "stop", " ", 12),
                PlanStreamStatus::OutputRejected,
            ),
        ] {
            let e = verify_plan_stream(
                &headers(),
                body.as_bytes(),
                "fixture-model",
                "fixture_provider",
                22,
                12,
            )
            .unwrap();
            assert_eq!(e.status, status);
            assert!(e.usage.total_tokens >= 22);
        }
    }

    #[test]
    fn settlement_requires_one_completed_platform_funded_matching_dispatch() {
        let body = stream(0.0, false, "stop", "plan", 12);
        let e = verify_plan_stream(
            &headers(),
            body.as_bytes(),
            "fixture-model",
            "fixture_provider",
            22,
            12,
        )
        .unwrap();
        let row = json!({
            "request_id":"req_fixture","api_key_id":"key_fixture",
            "alias":"fixture-model","provider":"fixture_provider","lane":"platform_funded",
            "input_tokens":10,"output_tokens":12,"cached_input_tokens":0,
            "reasoning_tokens":1,"cost_nano_usd":0,"estimated_cost_nano_usd":0,
            "status":"completed","attempt_count":1
        });
        let page = |events: serde_json::Value, cursor: serde_json::Value| {
            json!({"org_id":"org_fixture","events":events,"next_cursor":cursor}).to_string()
        };
        let good = page(json!([row.clone()]), serde_json::Value::Null);
        assert_eq!(
            verify_settled_plan_usage(&e, good.as_bytes(), "org_fixture", "key_fixture"),
            Ok(())
        );
        for (key, value) in [
            ("request_id", json!("other")),
            ("api_key_id", json!("other")),
            ("alias", json!("other-model")),
            ("provider", json!("other-provider")),
            ("lane", json!("pass_through")),
            ("status", json!("incomplete")),
            ("attempt_count", json!(2)),
            ("cost_nano_usd", json!(1)),
            ("estimated_cost_nano_usd", json!(1)),
            ("input_tokens", json!(11)),
            ("reasoning_tokens", json!(13)),
        ] {
            let mut changed = row.clone();
            changed[key] = value;
            let body = page(json!([changed]), serde_json::Value::Null);
            assert!(
                verify_settled_plan_usage(&e, body.as_bytes(), "org_fixture", "key_fixture")
                    .is_err(),
                "{key}"
            );
        }
        for bad in [
            page(json!([row.clone(), row.clone()]), serde_json::Value::Null),
            page(json!([row]), json!("next-page")),
        ] {
            assert!(
                verify_settled_plan_usage(&e, bad.as_bytes(), "org_fixture", "key_fixture")
                    .is_err()
            );
        }
    }

    #[test]
    fn truncated_ambiguous_or_wrong_route_cannot_pass() {
        let good = stream(0.0, false, "stop", "plan", 12);
        for bad in [
            good.replace("data: [DONE]\n\n", ""),
            good.replace("fixture-model", "other-model"),
            good.replace("fixture_provider", "other-provider"),
            good.replace("\"total_tokens\":22", "\"total_tokens\":21"),
            good.replace(
                "\"content\":\"plan\"",
                "\"content\":\"plan\",\"tool_calls\":[]",
            ),
            format!("{good}data: [DONE]\n\n"),
        ] {
            assert!(
                verify_plan_stream(
                    &headers(),
                    bad.as_bytes(),
                    "fixture-model",
                    "fixture_provider",
                    22,
                    12
                )
                .is_err()
            );
        }
        let mut bad_headers = headers();
        bad_headers.append("x-gateway-provider", "fixture_provider".parse().unwrap());
        assert!(
            verify_plan_stream(
                &bad_headers,
                good.as_bytes(),
                "fixture-model",
                "fixture_provider",
                22,
                12
            )
            .is_err()
        );
        let mut bad_headers = headers();
        bad_headers.insert(
            "x-experiential-ignored-parameters",
            "max_tokens->dropped".parse().unwrap(),
        );
        assert!(
            verify_plan_stream(
                &bad_headers,
                good.as_bytes(),
                "fixture-model",
                "fixture_provider",
                22,
                12
            )
            .is_err()
        );
    }
}
