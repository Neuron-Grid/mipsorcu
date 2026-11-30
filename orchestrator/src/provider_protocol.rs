//! Common inert command and parsed-result boundary for supported provider CLIs.
//!
//! This module does not launch processes, read credentials, or authorize billing.
//! A caller must provide output from the exact prepared invocation to `parse`.

use std::fmt;

use uuid::Uuid;

use crate::{
    agent::{AgentRequest, Failure, Outcome, Provider},
    claude_adapter::{self, ClaudeCommand, ClaudeResult},
    codex_adapter::{self, CodexCommand, CodexPlan},
    deepseek_adapter::{self, DeepSeekCommand},
};

/// A bounded-by-protocol process result. The byte fields may contain private task
/// data and intentionally have no `Debug` or serialization implementation.
pub struct ProviderOutput<'a> {
    pub stdout: &'a [u8],
    /// Codex writes a second, invocation-specific final-message file.
    pub final_message: Option<&'a [u8]>,
    pub exit_success: bool,
}

/// The command remains inert until a separately authorized supervisor executes it.
pub struct PreparedProviderCommand {
    provider: Provider,
    request: AgentRequest,
    command: Command,
}

enum Command {
    Codex(CodexCommand),
    Claude(ClaudeCommand),
    DeepSeek(DeepSeekCommand),
}

impl PreparedProviderCommand {
    pub fn provider(&self) -> Provider {
        self.provider
    }

    pub fn request(&self) -> AgentRequest {
        self.request
    }

    pub fn program(&self) -> &'static str {
        match &self.command {
            Command::Codex(command) => command.program(),
            Command::Claude(command) => command.program(),
            Command::DeepSeek(command) => command.program(),
        }
    }

    /// Returns the existing CLI's fixed arguments as owned strings.
    pub fn args(&self) -> Vec<String> {
        match &self.command {
            Command::Codex(command) => command.args().into_iter().map(str::to_owned).collect(),
            Command::Claude(command) => command.args().into_iter().map(str::to_owned).collect(),
            Command::DeepSeek(command) => command.args().into_iter().map(str::to_owned).collect(),
        }
    }

    /// Input is secret-bearing task data; callers must not log or persist it.
    pub fn stdin(&self) -> &[u8] {
        match &self.command {
            Command::Codex(command) => command.stdin(),
            Command::Claude(command) => command.stdin(),
            Command::DeepSeek(command) => command.stdin(),
        }
    }

    /// Codex requires this schema to be staged at the fixed path in its arguments.
    pub fn output_schema(&self) -> Option<&'static str> {
        match &self.command {
            Command::Codex(command) => Some(command.schema()),
            Command::Claude(_) | Command::DeepSeek(_) => None,
        }
    }
}

impl fmt::Debug for PreparedProviderCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedProviderCommand")
            .field("provider", &self.provider)
            .field("request", &self.request)
            .field("program", &self.program())
            .field("stdin", &"[REDACTED]")
            .field("args", &"[REDACTED]")
            .finish()
    }
}

/// Total usage keeps the source of the number explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TotalTokenUsage {
    Unknown,
    Reported(u64),
    DerivedFromModelUsage(u64),
}

/// Usage retains missing fields and distinguishes CLI totals from aggregates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub total_tokens: TotalTokenUsage,
}

/// Parsed metadata for one CLI invocation. Review findings remain in memory and
/// must not be persisted or logged; the custom Debug implementation redacts them.
pub struct ProviderResult {
    pub provider: Provider,
    pub request: AgentRequest,
    pub session_id: Uuid,
    pub outcome: Outcome,
    pub usage: ProviderUsage,
    claude_review: Option<ClaudeResult>,
    codex_plan: Option<CodexPlan>,
}

impl ProviderResult {
    pub fn review_findings(&self) -> Option<&[String]> {
        self.claude_review.as_ref().map(ClaudeResult::findings)
    }

    /// Returns the in-memory Claude result needed by the existing repair prompt
    /// builder. It contains untrusted findings and must not be logged or stored.
    pub fn claude_review(&self) -> Option<&ClaudeResult> {
        self.claude_review.as_ref()
    }

    /// Returns untrusted Plan text retained in memory for the current invocation.
    /// It is not a persisted checkpoint or execution permit.
    pub fn codex_plan(&self) -> Option<&CodexPlan> {
        self.codex_plan.as_ref()
    }
}

impl fmt::Debug for ProviderResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderResult")
            .field("provider", &self.provider)
            .field("request", &self.request)
            .field("outcome", &self.outcome)
            .field("usage", &self.usage)
            .field("session_id", &"[REDACTED]")
            .field("claude_review", &"[REDACTED]")
            .field("codex_plan", &"[REDACTED]")
            .finish()
    }
}

/// Reuses the provider-specific command builders and strict response parsers
/// behind one common protocol boundary. It never executes a provider command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderProtocol {
    Codex,
    Claude,
    DeepSeekHarness,
}

impl ProviderProtocol {
    pub fn provider(self) -> Provider {
        match self {
            Self::Codex => Provider::Codex,
            Self::Claude => Provider::Claude,
            Self::DeepSeekHarness => Provider::DeepSeekHarness,
        }
    }

    pub fn prepare(
        self,
        request: AgentRequest,
        prompt: &str,
    ) -> Result<PreparedProviderCommand, Failure> {
        let command = match self {
            Self::Codex => Command::Codex(codex_adapter::command_spec(request, prompt)?),
            Self::Claude => Command::Claude(claude_adapter::command_spec(request, prompt)?),
            Self::DeepSeekHarness => {
                Command::DeepSeek(deepseek_adapter::command_spec(request, prompt)?)
            }
        };
        Ok(PreparedProviderCommand {
            provider: self.provider(),
            request,
            command,
        })
    }

    pub fn parse(
        self,
        command: &PreparedProviderCommand,
        output: ProviderOutput<'_>,
    ) -> Result<ProviderResult, Failure> {
        if command.provider != self.provider() {
            return Err(Failure::InvalidInput);
        }
        match &command.command {
            Command::Codex(spec) if self == Self::Codex => {
                let final_message = output.final_message.ok_or(Failure::InvalidInput)?;
                let (session_id, input_tokens, output_tokens, codex_plan) =
                    if command.request.stage == crate::agent::AgentStage::Plan {
                        let parsed = codex_adapter::parse_plan_jsonl(
                            output.stdout,
                            final_message,
                            spec,
                            output.exit_success,
                        )?;
                        (
                            parsed.session_id,
                            parsed.input_tokens,
                            parsed.output_tokens,
                            Some(parsed.plan),
                        )
                    } else {
                        let parsed = codex_adapter::parse_jsonl(
                            output.stdout,
                            final_message,
                            spec,
                            output.exit_success,
                        )?;
                        (
                            parsed.session_id,
                            parsed.input_tokens,
                            parsed.output_tokens,
                            None,
                        )
                    };
                Ok(ProviderResult {
                    provider: self.provider(),
                    request: command.request,
                    session_id,
                    outcome: Outcome::Completed,
                    usage: ProviderUsage {
                        input_tokens: Some(input_tokens),
                        output_tokens: Some(output_tokens),
                        total_tokens: TotalTokenUsage::Unknown,
                    },
                    claude_review: None,
                    codex_plan,
                })
            }
            Command::Claude(spec) if self == Self::Claude && output.final_message.is_none() => {
                let parsed: ClaudeResult =
                    claude_adapter::parse_json(output.stdout, spec, output.exit_success)?;
                Ok(ProviderResult {
                    provider: self.provider(),
                    request: command.request,
                    session_id: parsed.session_id,
                    outcome: parsed.outcome,
                    usage: ProviderUsage {
                        input_tokens: None,
                        output_tokens: None,
                        total_tokens: parsed.model_tokens.map_or(
                            TotalTokenUsage::Unknown,
                            TotalTokenUsage::DerivedFromModelUsage,
                        ),
                    },
                    claude_review: Some(parsed),
                    codex_plan: None,
                })
            }
            Command::DeepSeek(spec)
                if self == Self::DeepSeekHarness && output.final_message.is_none() =>
            {
                let parsed =
                    deepseek_adapter::parse_jsonl(output.stdout, spec, output.exit_success)?;
                Ok(ProviderResult {
                    provider: self.provider(),
                    request: parsed.request,
                    session_id: parsed.session_id,
                    outcome: Outcome::Completed,
                    usage: ProviderUsage {
                        input_tokens: Some(parsed.input_tokens),
                        output_tokens: Some(parsed.output_tokens),
                        total_tokens: TotalTokenUsage::Reported(parsed.model_tokens),
                    },
                    claude_review: None,
                    codex_plan: None,
                })
            }
            _ => Err(Failure::InvalidInput),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn implement_request() -> AgentRequest {
        AgentRequest {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            stage: crate::agent::AgentStage::Plan,
            role: crate::agent::AgentRole::Implementer,
            attempt: 0,
        }
    }

    fn review_request() -> AgentRequest {
        AgentRequest {
            stage: crate::agent::AgentStage::Review,
            role: crate::agent::AgentRole::Reviewer,
            ..implement_request()
        }
    }

    fn field(command: &PreparedProviderCommand, name: &str) -> String {
        command
            .stdin()
            .split(|byte| *byte == b'\n')
            .filter_map(|line| std::str::from_utf8(line).ok())
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .expect("command field")
            .to_owned()
    }

    #[test]
    fn codex_command_and_parser_share_the_common_contract() {
        let protocol = ProviderProtocol::Codex;
        let request = implement_request();
        let command = protocol.prepare(request, "private task").unwrap();
        assert_eq!(command.program(), "codex");
        assert!(command.args().contains(&"--ignore-user-config".to_owned()));
        assert!(command.output_schema().is_some());
        assert_eq!(command.request(), request);

        let final_message = json!({
            "task_id": request.task_id.to_string(),
            "operation_id": request.operation_id.to_string(),
            "invocation_id": field(&command, "Invocation ID"),
            "outcome": "completed",
            "plan": {"requirements":["untrusted requirement"],"steps":["untrusted step"]}
        })
        .to_string();
        let final_message = final_message.as_bytes();
        let events = [
            json!({"type":"thread.started", "thread_id":Uuid::from_u128(3).to_string()}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed", "item":{"type":"agent_message", "text":std::str::from_utf8(final_message).unwrap()}}),
            json!({"type":"turn.completed", "usage":{"input_tokens":10,"output_tokens":3}}),
        ];
        let stdout = events
            .iter()
            .map(|event| event.to_string() + "\n")
            .collect::<String>();
        let result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: stdout.as_bytes(),
                    final_message: Some(final_message),
                    exit_success: true,
                },
            )
            .unwrap();
        assert_eq!(result.request, request);
        assert_eq!(result.outcome, Outcome::Completed);
        let plan = result.codex_plan().expect("correlated Plan output");
        assert_eq!(plan.requirements(), &["untrusted requirement"]);
        assert_eq!(plan.steps(), &["untrusted step"]);
        assert_eq!(result.usage.input_tokens, Some(10));
        assert_eq!(result.usage.output_tokens, Some(3));
        assert_eq!(result.usage.total_tokens, TotalTokenUsage::Unknown);
        assert!(!format!("{result:?}").contains("untrusted requirement"));
    }

    #[test]
    fn codex_implement_uses_the_existing_outcome_schema_without_plan_payload() {
        let protocol = ProviderProtocol::Codex;
        let request = AgentRequest {
            stage: crate::agent::AgentStage::Implement,
            ..implement_request()
        };
        let command = protocol.prepare(request, "private task").unwrap();
        let schema: serde_json::Value =
            serde_json::from_str(command.output_schema().unwrap()).unwrap();
        assert!(schema["properties"].get("plan").is_none());
        let final_message = json!({
            "task_id": request.task_id.to_string(),
            "operation_id": request.operation_id.to_string(),
            "invocation_id": field(&command, "Invocation ID"),
            "outcome": "completed"
        })
        .to_string();
        let events = [
            json!({"type":"thread.started", "thread_id":Uuid::from_u128(3).to_string()}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed", "item":{"type":"agent_message", "text":final_message}}),
            json!({"type":"turn.completed", "usage":{"input_tokens":10,"output_tokens":3}}),
        ];
        let stdout = events
            .iter()
            .map(|event| event.to_string() + "\n")
            .collect::<String>();
        let result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: stdout.as_bytes(),
                    final_message: Some(final_message.as_bytes()),
                    exit_success: true,
                },
            )
            .unwrap();
        assert_eq!(result.request, request);
        assert!(result.codex_plan().is_none());
    }

    #[test]
    fn claude_command_and_parser_preserve_usage_provenance_and_review_for_repair() {
        let protocol = ProviderProtocol::Claude;
        let request = review_request();
        let command = protocol.prepare(request, "private review context").unwrap();
        assert_eq!(command.program(), "claude");
        assert!(
            command
                .args()
                .contains(&"--no-session-persistence".to_owned())
        );
        assert_eq!(command.output_schema(), None);
        let args = command.args();
        let session = args
            .windows(2)
            .find(|pair| pair[0] == "--session-id")
            .unwrap()[1]
            .clone();
        let mut output = json!({
            "type":"result", "subtype":"success", "is_error":false,
            "session_id":session,
            "structured_output":{
                "task_id":request.task_id.to_string(),
                "operation_id":request.operation_id.to_string(),
                "invocation_id":field(&command, "Invocation ID"),
                "outcome":"changes_requested",
                "findings":["private finding"]
            }
        });
        let missing_usage = output.to_string();
        let missing_result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: missing_usage.as_bytes(),
                    final_message: None,
                    exit_success: true,
                },
            )
            .unwrap();
        assert_eq!(missing_result.usage.total_tokens, TotalTokenUsage::Unknown);
        assert_eq!(
            missing_result
                .claude_review()
                .expect("retained Claude result")
                .model_tokens,
            None
        );

        output["modelUsage"] = json!({"model":{"inputTokens":1,"outputTokens":2,"cacheReadInputTokens":3,"cacheCreationInputTokens":4}});
        let output = output.to_string();
        let result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: output.as_bytes(),
                    final_message: None,
                    exit_success: true,
                },
            )
            .unwrap();
        assert_eq!(result.request, request);
        assert_eq!(result.outcome, Outcome::ChangesRequested);
        assert_eq!(
            result.usage.total_tokens,
            TotalTokenUsage::DerivedFromModelUsage(10)
        );
        assert_eq!(
            result.review_findings(),
            Some(["private finding".to_owned()].as_slice())
        );
        let repair = crate::codex_adapter::repair_command_spec(
            result.claude_review().expect("retained Claude result"),
            AgentRequest {
                operation_id: Uuid::from_u128(4),
                stage: crate::agent::AgentStage::Implement,
                role: crate::agent::AgentRole::Implementer,
                attempt: 1,
                ..request
            },
            "original task",
        )
        .expect("common result flows to the existing repair builder");
        assert!(
            std::str::from_utf8(repair.stdin())
                .unwrap()
                .contains("private finding")
        );
        let debug = format!("{result:?}");
        assert!(!debug.contains("private finding"));
    }

    #[test]
    fn deepseek_command_and_parser_share_the_common_contract() {
        let protocol = ProviderProtocol::DeepSeekHarness;
        let request = implement_request();
        let command = protocol.prepare(request, "private task").unwrap();
        assert_eq!(command.program(), "dsh");
        assert_eq!(command.args(), ["--profile", "headless", "--json"]);
        assert_eq!(command.output_schema(), None);
        let session_id = Uuid::from_u128(3);
        let stdout = format!(
            concat!(
                "{{\"type\":\"session\",\"sessionId\":\"session-{session}\",\"cwd\":\"/work\"}}\n",
                "{{\"type\":\"status\",\"phase\":\"turn_start\",\"turn\":1}}\n",
                "{{\"type\":\"status\",\"phase\":\"step_start\",\"turn\":1,\"step\":1}}\n",
                "{{\"type\":\"status\",\"phase\":\"step_end\",\"turn\":1,\"step\":1,\"usage\":{{\"inputTokens\":2,\"outputTokens\":3,\"totalTokens\":8}}}}\n",
                "{{\"type\":\"status\",\"phase\":\"turn_end\",\"turn\":1,\"reason\":{{\"kind\":\"completed\"}}}}\n",
                "{{\"type\":\"final\",\"text\":\"done\"}}\n"
            ),
            session = session_id
        );
        let result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: stdout.as_bytes(),
                    final_message: None,
                    exit_success: true,
                },
            )
            .unwrap();
        assert_eq!(result.request, request);
        assert_eq!(result.session_id, session_id);
        assert_eq!(result.outcome, Outcome::Completed);
        assert_eq!(result.usage.input_tokens, Some(2));
        assert_eq!(result.usage.output_tokens, Some(3));
        assert_eq!(result.usage.total_tokens, TotalTokenUsage::Reported(8));
    }

    #[test]
    fn protocol_refuses_cross_provider_commands_and_unexpected_codex_payload_shape() {
        let codex = ProviderProtocol::Codex
            .prepare(implement_request(), "task")
            .unwrap();
        assert_eq!(
            ProviderProtocol::Claude
                .parse(
                    &codex,
                    ProviderOutput {
                        stdout: b"{}",
                        final_message: None,
                        exit_success: true,
                    }
                )
                .err(),
            Some(Failure::InvalidInput)
        );
        assert_eq!(
            ProviderProtocol::Codex
                .parse(
                    &codex,
                    ProviderOutput {
                        stdout: b"{}",
                        final_message: None,
                        exit_success: true,
                    }
                )
                .err(),
            Some(Failure::InvalidInput)
        );
    }
}
