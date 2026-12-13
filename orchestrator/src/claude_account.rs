//! Bounded parser for Claude Code's local `auth status --json` output.
//!
//! This module does not start Claude Code, inspect credentials, or fetch plan usage.
//! A successful result only observes the documented `claude.ai` authentication method
//! and configuration directory; it does not prove that a model request would be billed
//! to a subscription or that subscription quota remains.

use std::{fmt, path::Path};

pub(crate) const MAX_AUTH_STATUS_BYTES: usize = 16 * 1024;

/// Safe, typed failures from observing Claude Code authentication status.
///
/// Variants intentionally contain no provider output, account data, or paths, so their
/// `Debug` and `Display` representations are safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaudeAccountError {
    ProcessFailed,
    UnexpectedExitCode,
    NotSignedIn,
    OtherAuthenticationMethod,
    InvalidExpectedConfigurationDirectory,
    OutputTooLarge,
    InvalidOutput,
    ConfigurationDirectoryMismatch,
}

impl fmt::Display for ClaudeAccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ProcessFailed => "Claude auth status process did not return an exit code",
            Self::UnexpectedExitCode => "Claude auth status returned an unexpected exit code",
            Self::NotSignedIn => "Claude Code is not signed in",
            Self::OtherAuthenticationMethod => {
                "Claude Code is using a non-subscription authentication method"
            }
            Self::InvalidExpectedConfigurationDirectory => {
                "expected Claude configuration directory is not valid UTF-8"
            }
            Self::OutputTooLarge => "Claude auth status output exceeded the size limit",
            Self::InvalidOutput => "Claude auth status output was invalid",
            Self::ConfigurationDirectoryMismatch => {
                "Claude auth status used a different configuration directory"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for ClaudeAccountError {}

/// Accepts only a positively observed native Claude subscription login.
///
/// Claude Code documents exit code 0 for signed-in and 1 for signed-out status, and
/// documents `authMethod` and `configDirectory` in the JSON output. The complete JSON
/// schema is not documented. This parser therefore requires those documented fields
/// for a positive result and accepts a negative result only when exit code 1 agrees with
/// `authMethod: "none"`. A signed-out response may omit `configDirectory`; if present,
/// it still must match the requested configuration directory.
pub fn parse_claude_auth_status(
    exit_code: Option<i32>,
    bytes: &[u8],
    expected_config_directory: &Path,
) -> Result<(), ClaudeAccountError> {
    let exit_code = exit_code.ok_or(ClaudeAccountError::ProcessFailed)?;
    if bytes.len() > MAX_AUTH_STATUS_BYTES {
        return Err(ClaudeAccountError::OutputTooLarge);
    }

    let expected_config_directory = expected_config_directory
        .to_str()
        .ok_or(ClaudeAccountError::InvalidExpectedConfigurationDirectory)?;
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| ClaudeAccountError::InvalidOutput)?;
    let object = value.as_object().ok_or(ClaudeAccountError::InvalidOutput)?;
    let auth_method = object
        .get("authMethod")
        .and_then(serde_json::Value::as_str)
        .ok_or(ClaudeAccountError::InvalidOutput)?;

    if auth_method != "none" && auth_method != "claude.ai" {
        return Err(ClaudeAccountError::OtherAuthenticationMethod);
    }

    let logged_in = match object.get("loggedIn") {
        Some(value) => Some(value.as_bool().ok_or(ClaudeAccountError::InvalidOutput)?),
        None => None,
    };
    let config_directory = match object.get("configDirectory") {
        Some(value) => Some(value.as_str().ok_or(ClaudeAccountError::InvalidOutput)?),
        None => None,
    };

    match (exit_code, auth_method) {
        (0, "claude.ai") => {
            if logged_in == Some(false) {
                return Err(ClaudeAccountError::InvalidOutput);
            }
            let config_directory = config_directory.ok_or(ClaudeAccountError::InvalidOutput)?;
            if config_directory != expected_config_directory {
                return Err(ClaudeAccountError::ConfigurationDirectoryMismatch);
            }
            Ok(())
        }
        (0, "none") => Err(ClaudeAccountError::InvalidOutput),
        (1, "none") => {
            if logged_in == Some(true) {
                return Err(ClaudeAccountError::InvalidOutput);
            }
            if config_directory.is_some_and(|directory| directory != expected_config_directory) {
                return Err(ClaudeAccountError::ConfigurationDirectoryMismatch);
            }
            Err(ClaudeAccountError::NotSignedIn)
        }
        (1, "claude.ai") => Err(ClaudeAccountError::InvalidOutput),
        _ => Err(ClaudeAccountError::UnexpectedExitCode),
    }
}

#[cfg(test)]
mod tests {
    use super::{ClaudeAccountError, MAX_AUTH_STATUS_BYTES, parse_claude_auth_status};
    use std::path::Path;

    const CONFIG_DIR: &str = "/tmp/claude-config";

    fn parse(exit_code: Option<i32>, json: &[u8]) -> Result<(), ClaudeAccountError> {
        parse_claude_auth_status(exit_code, json, Path::new(CONFIG_DIR))
    }

    #[test]
    fn accepts_documented_subscription_method_for_expected_directory() {
        let result = parse(
            Some(0),
            br#"{"authMethod":"claude.ai","configDirectory":"/tmp/claude-config"}"#,
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn accepts_signed_out_status_without_config_directory() {
        let result = parse(Some(1), br#"{"authMethod":"none","loggedIn":false}"#);
        assert_eq!(result, Err(ClaudeAccountError::NotSignedIn));
    }

    #[test]
    fn accepts_signed_out_status_with_matching_config_directory() {
        let result = parse(
            Some(1),
            br#"{"authMethod":"none","configDirectory":"/tmp/claude-config"}"#,
        );
        assert_eq!(result, Err(ClaudeAccountError::NotSignedIn));
    }

    #[test]
    fn rejects_other_documented_auth_methods_without_echoing_output() {
        for method in ["api_key", "api_key_helper", "oauth_token", "third_party"] {
            let input =
                format!(r#"{{"authMethod":"{method}","configDirectory":"/tmp/claude-config"}}"#);
            let result = parse(Some(0), input.as_bytes());
            assert_eq!(result, Err(ClaudeAccountError::OtherAuthenticationMethod));
            assert!(!format!("{result:?}").contains(method));
            assert!(!result.unwrap_err().to_string().contains(method));
        }
    }

    #[test]
    fn rejects_unknown_auth_method_without_echoing_provider_value() {
        let result = parse(
            Some(0),
            br#"{"authMethod":"secret-provider-token","configDirectory":"/tmp/claude-config"}"#,
        );
        assert_eq!(result, Err(ClaudeAccountError::OtherAuthenticationMethod));
        assert!(!format!("{result:?}").contains("secret-provider-token"));
    }

    #[test]
    fn rejects_a_different_configuration_directory_without_echoing_it() {
        let result = parse(
            Some(0),
            br#"{"authMethod":"claude.ai","configDirectory":"/private/account-home"}"#,
        );
        assert_eq!(
            result,
            Err(ClaudeAccountError::ConfigurationDirectoryMismatch)
        );
        assert!(!format!("{result:?}").contains("account-home"));
        assert!(!result.unwrap_err().to_string().contains("account-home"));
    }

    #[test]
    fn rejects_conflicting_or_incomplete_status_shapes() {
        let invalid = [
            (Some(0), br#"{"authMethod":"claude.ai"}"#.as_slice()),
            (
                Some(0),
                br#"{"authMethod":"claude.ai","loggedIn":false,"configDirectory":"/tmp/claude-config"}"#,
            ),
            (Some(0), br#"{"authMethod":"none"}"#),
            (Some(1), br#"{"authMethod":"claude.ai"}"#),
            (
                Some(1),
                br#"{"authMethod":"none","loggedIn":true}"#,
            ),
            (Some(2), br#"{"authMethod":"none"}"#),
        ];

        for (exit_code, output) in invalid {
            assert!(parse(exit_code, output).is_err());
        }
    }

    #[test]
    fn rejects_missing_process_exit_status() {
        assert_eq!(
            parse(
                None,
                br#"{"authMethod":"claude.ai","configDirectory":"/tmp/claude-config"}"#
            ),
            Err(ClaudeAccountError::ProcessFailed)
        );
    }

    #[test]
    fn rejects_malformed_and_oversized_output() {
        assert_eq!(
            parse(Some(0), b"not json"),
            Err(ClaudeAccountError::InvalidOutput)
        );
        assert_eq!(
            parse(Some(0), &vec![b' '; MAX_AUTH_STATUS_BYTES + 1]),
            Err(ClaudeAccountError::OutputTooLarge)
        );
    }

    #[test]
    fn rejects_wrong_types_for_known_optional_fields() {
        assert_eq!(
            parse(
                Some(0),
                br#"{"authMethod":"claude.ai","configDirectory":"/tmp/claude-config","loggedIn":"true"}"#,
            ),
            Err(ClaudeAccountError::InvalidOutput)
        );
        assert_eq!(
            parse(
                Some(0),
                br#"{"authMethod":"claude.ai","configDirectory":null}"#,
            ),
            Err(ClaudeAccountError::InvalidOutput)
        );
    }
}
