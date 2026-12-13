//! Claude Code CLI command specification and result validation only.
//!
//! This module never starts a process or checks authentication/billing. In particular,
//! the caller must not treat a command spec as proof that subscription auth is selected.
//! Structured findings are retained only in memory and are never serialized here.

use std::fmt;

use serde::{Deserialize, de::MapAccess, de::SeqAccess, de::Visitor};
use uuid::Uuid;

use crate::agent::{AgentRequest, AgentRole, AgentStage, Failure, Outcome};

const MAX_PROMPT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_FINDINGS: usize = 32;
const MAX_FINDING_BYTES: usize = 2048;
const MAX_FINDINGS_BYTES: usize = 32 * 1024;
const MAX_MODEL_USAGE_ENTRIES: usize = 32;
const MAX_MODEL_NAME_BYTES: usize = 128;
const MAX_SAFE_TOKEN_COUNT: u64 = 9_007_199_254_740_991;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"task_id":{"type":"string"},"operation_id":{"type":"string"},"invocation_id":{"type":"string"},"outcome":{"type":"string","enum":["approved","changes_requested"]},"findings":{"type":"array","items":{"type":"string","maxLength":2048},"maxItems":32}},"required":["task_id","operation_id","invocation_id","outcome","findings"],"additionalProperties":false}"#;

/// Inert command data for a future trusted supervisor. It is not an execution capability.
pub struct ClaudeCommand {
    stdin: String,
    request: AgentRequest,
    invocation_id: Uuid,
    session_id: String,
}

impl ClaudeCommand {
    pub fn program(&self) -> &'static str {
        "claude"
    }

    pub fn args(&self) -> Vec<&str> {
        command_arguments(&self.session_id)
    }

    pub fn schema(&self) -> &'static str {
        OUTPUT_SCHEMA
    }

    pub fn stdin(&self) -> &[u8] {
        self.stdin.as_bytes()
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    #[cfg(test)]
    pub(crate) fn invocation_id(&self) -> Uuid {
        self.invocation_id
    }
}

pub(crate) fn command_arguments(session_id: &str) -> Vec<&str> {
    vec![
        "-p",
        "--restricted",
        "--safe-mode",
        "--no-session-persistence",
        "--session-id",
        session_id,
        "--strict-mcp-config",
        "--permission-mode",
        "plan",
        "--permission-prompts",
        "none",
        "--tools",
        "Read,Grep,Glob",
        "--output-format",
        "json",
        "--json-schema",
        OUTPUT_SCHEMA,
    ]
}

impl fmt::Debug for ClaudeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeCommand")
            .field("stdin", &"[REDACTED]")
            .finish()
    }
}

fn validate_request(request: AgentRequest) -> Result<(), Failure> {
    if request.task_id.is_nil()
        || request.operation_id.is_nil()
        || request.role != AgentRole::Reviewer
        || request.stage != AgentStage::Review
        || request.attempt > 3
    {
        return Err(Failure::InvalidInput);
    }
    Ok(())
}

/// Builds an inert command specification. A future supervisor must independently
/// authorize and inspect the prompt before sending any of it to a provider.
pub fn command_spec(request: AgentRequest, prompt: &str) -> Result<ClaudeCommand, Failure> {
    validate_request(request)?;
    if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_BYTES || prompt.contains('\0') {
        return Err(Failure::InvalidInput);
    }
    let invocation_id = Uuid::new_v4();
    let stdin = format!(
        "Task ID: {}\nOperation ID: {}\nInvocation ID: {invocation_id}\nRole: reviewer\nStage: review\nAttempt: {}\nReturn the task ID, operation ID, invocation ID, review outcome, and bounded natural-language findings matching the JSON schema. Include at least one non-empty finding for changes_requested and no findings for approved.\n\n{prompt}",
        request.task_id, request.operation_id, request.attempt
    );
    if stdin.len() > MAX_PROMPT_BYTES {
        return Err(Failure::InvalidInput);
    }
    Ok(ClaudeCommand {
        stdin,
        request,
        invocation_id,
        session_id: Uuid::new_v4().to_string(),
    })
}

#[derive(Eq, PartialEq)]
pub struct ClaudeResult {
    /// Correlation only: `--no-session-persistence` sessions cannot be resumed.
    pub session_id: Uuid,
    pub outcome: Outcome,
    /// Provider-reported cumulative token total for this single fresh query,
    /// when the CLI supplied it. SDK documentation describes `modelUsage` as
    /// query-wide; equivalence with the CLI JSON schema remains unverified.
    /// `None` means usage is unavailable; it must not be treated as zero or as
    /// evidence that a model budget was satisfied.
    pub model_tokens: Option<u64>,
    review_request: AgentRequest,
    findings: Vec<String>,
}

impl ClaudeResult {
    /// Returns untrusted findings retained in memory. They can contain secrets;
    /// callers must not log or persist them, or forward them without authorization
    /// and an independently established confidentiality boundary.
    pub fn findings(&self) -> &[String] {
        &self.findings
    }

    pub(crate) fn review_request(&self) -> AgentRequest {
        self.review_request
    }
}

impl fmt::Debug for ClaudeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeResult")
            .field("session_id", &self.session_id)
            .field("outcome", &self.outcome)
            .field("findings", &"[REDACTED]")
            .finish()
    }
}

struct BoundedFindings(Vec<String>);

impl<'de> Deserialize<'de> for BoundedFindings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FindingsVisitor;

        impl<'de> Visitor<'de> for FindingsVisitor {
            type Value = BoundedFindings;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded array of non-empty review findings")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut findings = Vec::new();
                let mut total_bytes = 0usize;
                loop {
                    if findings.len() == MAX_FINDINGS {
                        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            return Err(serde::de::Error::custom("too many findings"));
                        }
                        break;
                    }
                    let Some(finding) = seq.next_element::<String>()? else {
                        break;
                    };
                    if finding.trim().is_empty()
                        || finding.contains('\0')
                        || finding.len() > MAX_FINDING_BYTES
                    {
                        return Err(serde::de::Error::custom("invalid finding"));
                    }
                    total_bytes = total_bytes
                        .checked_add(finding.len())
                        .filter(|total| *total <= MAX_FINDINGS_BYTES)
                        .ok_or_else(|| serde::de::Error::custom("findings too large"))?;
                    findings.push(finding);
                }
                Ok(BoundedFindings(findings))
            }
        }

        deserializer.deserialize_seq(FindingsVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredOutcome {
    task_id: String,
    operation_id: String,
    invocation_id: String,
    outcome: String,
    findings: BoundedFindings,
}

fn validate_findings(findings: &[String], outcome: Outcome) -> Result<(), Failure> {
    if (outcome == Outcome::Approved && !findings.is_empty())
        || (outcome == Outcome::ChangesRequested && findings.is_empty())
    {
        return Err(Failure::InvalidInput);
    }
    Ok(())
}

#[derive(Deserialize)]
struct JsonEnvelope {
    #[serde(rename = "type")]
    kind: String,
    subtype: String,
    is_error: bool,
    session_id: String,
    structured_output: Option<StructuredOutcome>,
    /// The Agent SDK documents this field, but the CLI JSON contract is not
    /// verified to be identical to that SDK type. Missing is retained as None
    /// for parser compatibility; present malformed usage fails closed.
    #[serde(default)]
    #[serde(rename = "modelUsage")]
    model_usage: ParsedModelUsage,
}

#[derive(Default)]
enum ParsedModelUsage {
    #[default]
    Missing,
    Present(u64),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelUsageCounts {
    input_tokens: u64,
    output_tokens: u64,
    cache_read_input_tokens: u64,
    cache_creation_input_tokens: u64,
    #[serde(default, deserialize_with = "deserialize_optional_token_count")]
    thinking_tokens: Option<u64>,
    #[serde(
        default,
        rename = "cacheCreationEphemeral5mInputTokens",
        deserialize_with = "deserialize_optional_token_count"
    )]
    cache_creation_ephemeral_5m_input_tokens: Option<u64>,
    #[serde(
        default,
        rename = "cacheCreationEphemeral1hInputTokens",
        deserialize_with = "deserialize_optional_token_count"
    )]
    cache_creation_ephemeral_1h_input_tokens: Option<u64>,
}

fn deserialize_optional_token_count<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

impl<'de> Deserialize<'de> for ParsedModelUsage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ModelUsageVisitor;

        impl<'de> Visitor<'de> for ModelUsageVisitor {
            type Value = ParsedModelUsage;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded non-empty model usage object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut model_count = 0usize;
                let mut total_tokens = 0u64;
                let mut model_names = Vec::new();
                while let Some(model_name) = map.next_key::<String>()? {
                    model_count = model_count
                        .checked_add(1)
                        .filter(|count| *count <= MAX_MODEL_USAGE_ENTRIES)
                        .ok_or_else(|| serde::de::Error::custom("too many model usage entries"))?;
                    if model_name.is_empty()
                        || model_name.len() > MAX_MODEL_NAME_BYTES
                        || model_name.contains('\0')
                        || model_names.contains(&model_name)
                    {
                        return Err(serde::de::Error::custom("invalid model usage key"));
                    }
                    model_names.push(model_name);

                    let usage = map.next_value::<ModelUsageCounts>()?;
                    // These optional fields are validated as integer counts but
                    // excluded from the total: thinking is already in output,
                    // and the TTL cache-write breakdown is inside the aggregate.
                    let ModelUsageCounts {
                        input_tokens,
                        output_tokens,
                        cache_read_input_tokens,
                        cache_creation_input_tokens,
                        thinking_tokens,
                        cache_creation_ephemeral_5m_input_tokens,
                        cache_creation_ephemeral_1h_input_tokens,
                    } = usage;
                    if thinking_tokens.is_some_and(|thinking| thinking > output_tokens) {
                        return Err(serde::de::Error::custom(
                            "thinking token count exceeds output token count",
                        ));
                    }
                    cache_creation_ephemeral_5m_input_tokens
                        .unwrap_or(0)
                        .checked_add(cache_creation_ephemeral_1h_input_tokens.unwrap_or(0))
                        .filter(|total| *total <= cache_creation_input_tokens)
                        .ok_or_else(|| {
                            serde::de::Error::custom("cache creation breakdown exceeds total")
                        })?;
                    for count in [
                        thinking_tokens,
                        cache_creation_ephemeral_5m_input_tokens,
                        cache_creation_ephemeral_1h_input_tokens,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if count > MAX_SAFE_TOKEN_COUNT {
                            return Err(serde::de::Error::custom("model usage count out of range"));
                        }
                    }
                    for count in [
                        input_tokens,
                        output_tokens,
                        cache_read_input_tokens,
                        cache_creation_input_tokens,
                    ] {
                        if count > MAX_SAFE_TOKEN_COUNT {
                            return Err(serde::de::Error::custom("model usage count out of range"));
                        }
                        total_tokens = total_tokens
                            .checked_add(count)
                            .filter(|total| *total <= i64::MAX as u64)
                            .ok_or_else(|| {
                                serde::de::Error::custom("model usage total overflow")
                            })?;
                    }
                }
                if model_count == 0 {
                    return Err(serde::de::Error::custom("empty model usage"));
                }
                Ok(ParsedModelUsage::Present(total_tokens))
            }
        }

        deserializer.deserialize_map(ModelUsageVisitor)
    }
}

/// Validate the documented `--output-format json --json-schema` envelope without
/// retaining unstructured CLI/model text.
pub fn parse_json(
    bytes: &[u8],
    command: &ClaudeCommand,
    exit_success: bool,
) -> Result<ClaudeResult, Failure> {
    validate_request(command.request)?;
    if !exit_success {
        return Err(Failure::Unavailable);
    }
    if bytes.is_empty() || bytes.len() > MAX_OUTPUT_BYTES {
        return Err(Failure::InvalidInput);
    }
    let envelope: JsonEnvelope =
        serde_json::from_slice(bytes).map_err(|_| Failure::InvalidInput)?;
    if envelope.kind != "result" || envelope.subtype != "success" || envelope.is_error {
        return Err(Failure::Unavailable);
    }
    let session_id = Uuid::parse_str(&envelope.session_id).map_err(|_| Failure::InvalidSession)?;
    if session_id.is_nil() || envelope.session_id != command.session_id {
        return Err(Failure::InvalidSession);
    }
    let output = envelope.structured_output.ok_or(Failure::InvalidSession)?;
    if Uuid::parse_str(&output.task_id).ok() != Some(command.request.task_id)
        || Uuid::parse_str(&output.operation_id).ok() != Some(command.request.operation_id)
        || Uuid::parse_str(&output.invocation_id).ok() != Some(command.invocation_id)
    {
        return Err(Failure::InvalidSession);
    }
    let outcome = match output.outcome.as_str() {
        "approved" => Outcome::Approved,
        "changes_requested" => Outcome::ChangesRequested,
        _ => return Err(Failure::InvalidInput),
    };
    validate_findings(&output.findings.0, outcome)?;
    let model_tokens = match envelope.model_usage {
        ParsedModelUsage::Missing => None,
        ParsedModelUsage::Present(tokens) => Some(tokens),
    };
    Ok(ClaudeResult {
        session_id,
        outcome,
        model_tokens,
        review_request: command.request,
        findings: output.findings.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> AgentRequest {
        AgentRequest {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            stage: AgentStage::Review,
            role: AgentRole::Reviewer,
            attempt: 0,
        }
    }

    fn output_with_findings(command: &ClaudeCommand, outcome: &str, findings: &[&str]) -> Vec<u8> {
        serde_json::json!({
            "type": "result",
            "subtype": "success",
            "is_error": false,
            "session_id": command.session_id,
            "total_cost_usd": 1.0,
            "structured_output": {
                "task_id": command.request.task_id.to_string(),
                "operation_id": command.request.operation_id.to_string(),
                "invocation_id": command.invocation_id.to_string(),
                "outcome": outcome,
                "findings": findings
            },
            "result": "sensitive free-form result"
        })
        .to_string()
        .into_bytes()
    }

    fn output(command: &ClaudeCommand, outcome: &str) -> Vec<u8> {
        let findings = if outcome == "changes_requested" {
            vec!["Review finding: validate the input before use."]
        } else {
            vec![]
        };
        output_with_findings(command, outcome, &findings)
    }

    fn output_with_model_usage(
        command: &ClaudeCommand,
        outcome: &str,
        model_usage: serde_json::Value,
    ) -> Vec<u8> {
        let mut output: serde_json::Value =
            serde_json::from_slice(&output(command, outcome)).unwrap();
        output["modelUsage"] = model_usage;
        output.to_string().into_bytes()
    }

    #[test]
    fn command_spec_uses_documented_print_and_schema_modes_without_secrets_in_debug() {
        let command = command_spec(request(), "private review input").unwrap();
        let args = command.args();
        assert_eq!(command.program(), "claude");
        assert!(args.contains(&"-p"));
        assert!(args.contains(&"--restricted"));
        assert!(args.contains(&"--safe-mode"));
        assert!(args.contains(&"--no-session-persistence"));
        assert!(args.contains(&"--strict-mcp-config"));
        assert!(args.contains(&"--permission-mode"));
        assert!(args.contains(&"plan"));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--permission-prompts", "none"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--tools", "Read,Grep,Glob"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--output-format", "json"])
        );
        assert!(!args.contains(&"--bare"));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--json-schema", command.schema()])
        );
        assert!(serde_json::from_str::<serde_json::Value>(command.schema()).is_ok());
        assert!(
            std::str::from_utf8(command.stdin())
                .unwrap()
                .contains("private review input")
        );
        assert!(!format!("{command:?}").contains("private review input"));
    }

    #[test]
    fn parses_only_correlated_structured_review_outcomes() {
        let command = command_spec(request(), "review input").unwrap();
        for (outcome, expected) in [
            ("approved", Outcome::Approved),
            ("changes_requested", Outcome::ChangesRequested),
        ] {
            let result = parse_json(&output(&command, outcome), &command, true).unwrap();
            assert_eq!(result.session_id.to_string(), command.session_id);
            assert_eq!(result.outcome, expected);
            assert_eq!(result.model_tokens, None);
            if expected == Outcome::ChangesRequested {
                assert_eq!(
                    result.findings(),
                    ["Review finding: validate the input before use."]
                );
            } else {
                assert!(result.findings().is_empty());
            }
            assert!(!format!("{result:?}").contains("Review finding"));
            assert!(!format!("{result:?}").contains("sensitive free-form result"));
        }

        let mut wrong =
            serde_json::from_slice::<serde_json::Value>(&output(&command, "approved")).unwrap();
        wrong["structured_output"]["invocation_id"] = Uuid::from_u128(99).to_string().into();
        assert_eq!(
            parse_json(&wrong.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidSession)
        );
    }

    #[test]
    fn sums_all_models_and_cache_counts_once_without_retaining_model_names() {
        let command = command_spec(request(), "review input").unwrap();
        let model_usage = serde_json::json!({
            "provider-model-secret-name": {
                "inputTokens": 2,
                "outputTokens": 3,
                "cacheReadInputTokens": 5,
                "cacheCreationInputTokens": 17,
                "thinkingTokens": 2,
                "cacheCreationEphemeral5mInputTokens": 5,
                "cacheCreationEphemeral1hInputTokens": 6
            },
            "second-model-secret-name": {
                "inputTokens": 11,
                "outputTokens": 13,
                "cacheReadInputTokens": 17,
                "cacheCreationInputTokens": 23,
                "thinkingTokens": 12,
                "cacheCreationEphemeral5mInputTokens": 7,
                "cacheCreationEphemeral1hInputTokens": 8
            }
        });
        let result = parse_json(
            &output_with_model_usage(&command, "approved", model_usage),
            &command,
            true,
        )
        .unwrap();

        assert_eq!(result.model_tokens, Some(91));
        let debug = format!("{result:?}");
        assert!(!debug.contains("provider-model-secret-name"));
        assert!(!debug.contains("second-model-secret-name"));
        assert!(!debug.contains("cacheCreationEphemeral"));
    }

    #[test]
    fn rejects_null_non_object_empty_and_excessive_model_usage() {
        let command = command_spec(request(), "review input").unwrap();
        let cases = [
            serde_json::Value::Null,
            serde_json::json!("not an object"),
            serde_json::json!(42),
            serde_json::json!([]),
            serde_json::json!({}),
            serde_json::Value::Object(
                (0..=MAX_MODEL_USAGE_ENTRIES)
                    .map(|index| {
                        (
                            format!("model-{index}"),
                            serde_json::json!({
                                "inputTokens": 0,
                                "outputTokens": 0,
                                "cacheReadInputTokens": 0,
                                "cacheCreationInputTokens": 0
                            }),
                        )
                    })
                    .collect(),
            ),
            serde_json::json!({
                "x".repeat(MAX_MODEL_NAME_BYTES + 1): {
                    "inputTokens": 0,
                    "outputTokens": 0,
                    "cacheReadInputTokens": 0,
                    "cacheCreationInputTokens": 0
                }
            }),
        ];
        for model_usage in cases {
            assert_eq!(
                parse_json(
                    &output_with_model_usage(&command, "approved", model_usage),
                    &command,
                    true
                ),
                Err(Failure::InvalidInput)
            );
        }

        let missing =
            serde_json::from_slice::<serde_json::Value>(&output(&command, "approved")).unwrap();
        assert!(missing.get("modelUsage").is_none());
        assert_eq!(
            parse_json(&missing.to_string().into_bytes(), &command, true)
                .unwrap()
                .model_tokens,
            None
        );
    }

    #[test]
    fn rejects_duplicate_model_usage_keys_in_raw_json() {
        let command = command_spec(request(), "review input").unwrap();
        let original = String::from_utf8(output(&command, "approved")).unwrap();
        let raw = original.replacen(
            "{",
            "{\"modelUsage\":{\"duplicate\":{\"inputTokens\":0,\"outputTokens\":0,\"cacheReadInputTokens\":0,\"cacheCreationInputTokens\":0},\"duplicate\":{\"inputTokens\":0,\"outputTokens\":0,\"cacheReadInputTokens\":0,\"cacheCreationInputTokens\":0}},",
            1,
        );

        assert_eq!(
            parse_json(raw.as_bytes(), &command, true),
            Err(Failure::InvalidInput)
        );
    }

    #[test]
    fn enforces_safe_integer_boundaries_for_required_usage_fields() {
        let command = command_spec(request(), "review input").unwrap();
        for field in [
            "inputTokens",
            "outputTokens",
            "cacheReadInputTokens",
            "cacheCreationInputTokens",
        ] {
            let mut model = serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            });
            model[field] = serde_json::json!(MAX_SAFE_TOKEN_COUNT);
            assert_eq!(
                parse_json(
                    &output_with_model_usage(
                        &command,
                        "approved",
                        serde_json::json!({"model": model})
                    ),
                    &command,
                    true
                )
                .unwrap()
                .model_tokens,
                Some(MAX_SAFE_TOKEN_COUNT)
            );

            model[field] = serde_json::json!(MAX_SAFE_TOKEN_COUNT + 1);
            assert_eq!(
                parse_json(
                    &output_with_model_usage(
                        &command,
                        "approved",
                        serde_json::json!({"model": model})
                    ),
                    &command,
                    true
                ),
                Err(Failure::InvalidInput)
            );
        }
    }

    #[test]
    fn rejects_null_optional_usage_counts_and_accepts_safe_boundaries() {
        let command = command_spec(request(), "review input").unwrap();
        for field in [
            "thinkingTokens",
            "cacheCreationEphemeral5mInputTokens",
            "cacheCreationEphemeral1hInputTokens",
        ] {
            let mut model = serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            });
            model[field] = serde_json::Value::Null;
            assert_eq!(
                parse_json(
                    &output_with_model_usage(
                        &command,
                        "approved",
                        serde_json::json!({"model": model})
                    ),
                    &command,
                    true
                ),
                Err(Failure::InvalidInput)
            );
        }

        let model = serde_json::json!({
            "inputTokens": 0,
            "outputTokens": MAX_SAFE_TOKEN_COUNT,
            "cacheReadInputTokens": 0,
            "cacheCreationInputTokens": MAX_SAFE_TOKEN_COUNT,
            "thinkingTokens": MAX_SAFE_TOKEN_COUNT,
            "cacheCreationEphemeral5mInputTokens": MAX_SAFE_TOKEN_COUNT,
            "cacheCreationEphemeral1hInputTokens": 0
        });
        assert_eq!(
            parse_json(
                &output_with_model_usage(&command, "approved", serde_json::json!({"model": model})),
                &command,
                true
            )
            .unwrap()
            .model_tokens,
            Some(MAX_SAFE_TOKEN_COUNT * 2)
        );
    }

    #[test]
    fn rejects_inexact_negative_and_overflowing_model_usage_counts() {
        let command = command_spec(request(), "review input").unwrap();
        let valid = serde_json::json!({
            "inputTokens": 0,
            "outputTokens": 0,
            "cacheReadInputTokens": 0,
            "cacheCreationInputTokens": 0
        });
        let invalid_entries = [
            serde_json::json!({
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            }),
            serde_json::json!({
                "inputTokens": -1,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            }),
            serde_json::json!({
                "inputTokens": 0.5,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            }),
            serde_json::json!({
                "inputTokens": 18446744073709551615_u64,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            }),
            serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0,
                "thinkingTokens": -1
            }),
            serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 1,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0,
                "thinkingTokens": 2
            }),
            serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 0,
                "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 2,
                "cacheCreationEphemeral5mInputTokens": 2,
                "cacheCreationEphemeral1hInputTokens": 1
            }),
        ];
        for model in invalid_entries {
            assert_eq!(
                parse_json(
                    &output_with_model_usage(
                        &command,
                        "approved",
                        serde_json::json!({"model": model})
                    ),
                    &command,
                    true
                ),
                Err(Failure::InvalidInput)
            );
        }

        let individually_large = serde_json::json!({
            "inputTokens": 9223372036854775808_u64,
            "outputTokens": 0,
            "cacheReadInputTokens": 0,
            "cacheCreationInputTokens": 0
        });
        assert_eq!(
            parse_json(
                &output_with_model_usage(
                    &command,
                    "approved",
                    serde_json::json!({"model": individually_large})
                ),
                &command,
                true
            ),
            Err(Failure::InvalidInput)
        );

        let total_overflow = serde_json::json!({
            "inputTokens": 9223372036854775807_u64,
            "outputTokens": 1,
            "cacheReadInputTokens": 0,
            "cacheCreationInputTokens": 0
        });
        assert_eq!(
            parse_json(
                &output_with_model_usage(
                    &command,
                    "approved",
                    serde_json::json!({"model": total_overflow})
                ),
                &command,
                true
            ),
            Err(Failure::InvalidInput)
        );

        assert_eq!(
            parse_json(
                &output_with_model_usage(&command, "approved", serde_json::json!({"model": valid})),
                &command,
                true
            )
            .unwrap()
            .model_tokens,
            Some(0)
        );
    }

    #[test]
    fn rejects_findings_that_violate_outcome_or_memory_bounds() {
        let command = command_spec(request(), "review input").unwrap();
        let invalid_findings: Vec<Vec<String>> = vec![
            vec![],
            vec!["  \n".to_owned()],
            vec!["bad\0finding".to_owned()],
            vec!["x".repeat(MAX_FINDING_BYTES + 1)],
            vec!["💥".repeat(MAX_FINDING_BYTES / 4 + 1)],
            (0..=MAX_FINDINGS).map(|_| "finding".to_owned()).collect(),
            (0..=MAX_FINDINGS_BYTES / MAX_FINDING_BYTES)
                .map(|_| "x".repeat(MAX_FINDING_BYTES))
                .collect(),
        ];
        for findings in invalid_findings {
            let references: Vec<&str> = findings.iter().map(String::as_str).collect();
            assert_eq!(
                parse_json(
                    &output_with_findings(&command, "changes_requested", &references),
                    &command,
                    true
                ),
                Err(Failure::InvalidInput)
            );
        }

        assert_eq!(
            parse_json(
                &output_with_findings(&command, "approved", &["unexpected finding"]),
                &command,
                true
            ),
            Err(Failure::InvalidInput)
        );

        let mut missing_findings =
            serde_json::from_slice::<serde_json::Value>(&output(&command, "approved")).unwrap();
        missing_findings["structured_output"]
            .as_object_mut()
            .unwrap()
            .remove("findings");
        assert_eq!(
            parse_json(&missing_findings.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidInput)
        );
    }

    #[test]
    fn rejects_high_density_findings_during_deserialization() {
        let command = command_spec(request(), "review input").unwrap();
        let findings = vec!["x"; 10_000];
        let bytes = output_with_findings(&command, "changes_requested", &findings);
        assert!(bytes.len() < MAX_OUTPUT_BYTES);
        assert_eq!(
            parse_json(&bytes, &command, true),
            Err(Failure::InvalidInput)
        );
    }

    #[test]
    fn rejects_cli_errors_missing_structured_output_and_invalid_outcomes() {
        let command = command_spec(request(), "review input").unwrap();
        assert_eq!(
            parse_json(&output(&command, "approved"), &command, false),
            Err(Failure::Unavailable)
        );
        let mut error =
            serde_json::from_slice::<serde_json::Value>(&output(&command, "approved")).unwrap();
        error["is_error"] = true.into();
        assert_eq!(
            parse_json(&error.to_string().into_bytes(), &command, true),
            Err(Failure::Unavailable)
        );
        error["is_error"] = false.into();
        error["session_id"] = "not-a-session-id".into();
        assert_eq!(
            parse_json(&error.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidSession)
        );
        error["session_id"] = Uuid::nil().to_string().into();
        assert_eq!(
            parse_json(&error.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidSession)
        );
        error["session_id"] = Uuid::new_v4().to_string().into();
        assert_eq!(
            parse_json(&error.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidSession)
        );
        error["session_id"] = command.session_id.clone().into();
        error.as_object_mut().unwrap().remove("structured_output");
        assert_eq!(
            parse_json(&error.to_string().into_bytes(), &command, true),
            Err(Failure::InvalidSession)
        );
        assert_eq!(
            parse_json(&output(&command, "uncertain"), &command, true),
            Err(Failure::InvalidInput)
        );
        assert!(parse_json(&[b'x'; MAX_OUTPUT_BYTES + 1], &command, true).is_err());
    }

    #[test]
    fn rejects_requests_outside_the_independent_review_role() {
        assert!(command_spec(request(), "review input").is_ok());
        assert!(
            command_spec(
                AgentRequest {
                    stage: AgentStage::Implement,
                    ..request()
                },
                "x"
            )
            .is_err()
        );
        assert!(
            command_spec(
                AgentRequest {
                    role: AgentRole::Implementer,
                    ..request()
                },
                "x"
            )
            .is_err()
        );
        assert!(command_spec(request(), "\0").is_err());
    }
}
