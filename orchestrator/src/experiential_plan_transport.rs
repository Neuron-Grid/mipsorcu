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

use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    deepseek_plan_worker::DEEPSEEK_RUN_DIRECTORY, experiential_account::gateway_options,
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

impl PreparedPlanRequest {
    fn prepare(input: &[u8]) -> Result<Self, &'static str> {
        if input.len() > MAX_REQUEST_BYTES {
            return Err("Plan request is too large");
        }
        let request: HarnessChatRequest =
            serde_json::from_slice(input).map_err(|_| "unsupported Plan request")?;
        if request.model != FIXTURE_MODEL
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
        // Pinning the route adds fields. Bound the actual wire bytes as well as stdin.
        let body = serde_json::to_vec(&json!({
            "model": FIXTURE_MODEL,
            "messages": request.messages,
            "stream": true,
            "stream_options": { "include_usage": true },
            "max_tokens": request.max_tokens.min(FIXTURE_OUTPUT_TOKENS),
            "gateway": gateway_options(FIXTURE_ROUTE),
        }))
        .map_err(|_| "unsupported Plan request")?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err("Plan request is too large");
        }
        Ok(Self { body })
    }

    // Consuming the prepared request leaves no retry path for an ambiguous POST.
    async fn send(self, port: NonZeroU16) -> Result<Vec<u8>, &'static str> {
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|_| "Plan transport is unavailable")?;
        let mut response = client
            .post(format!("http://127.0.0.1:{port}{COMPLETIONS_PATH}"))
            .header(header::ACCEPT, "text/event-stream")
            .header("X-Explabs-Storage", "none")
            .header(header::CONTENT_TYPE, "application/json")
            .body(self.body)
            .send()
            .await
            .map_err(|_| "Plan request transport failed")?;
        if response.status() != StatusCode::OK {
            return Err("Plan request was refused");
        }
        let mut types = response.headers().get_all(header::CONTENT_TYPE).iter();
        let stream_type = types
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());
        if types.next().is_some()
            || response.headers().contains_key(header::CONTENT_ENCODING)
            || !stream_type
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
        {
            return Err("Plan response is not a stream");
        }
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
        if !complete_fixture_stream(&output) {
            return Err("Plan stream did not complete");
        }
        Ok(output)
    }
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
