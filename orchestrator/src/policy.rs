//! Strict, non-secret task policy loaded from an operator-controlled JSON file.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{fs, io::Read, net::IpAddr, path::Path, time::Duration};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};

use crate::{
    agent::{AutonomyConfig, Provider},
    domain::TrustedPolicy,
    github::{GitHubError, GitHubPolicy, GitHubUserId, RequiredCheck, TrustedLogDestination},
};

const MAX_POLICY_BYTES: u64 = 64 * 1024;
const CONFIGURATION_FINGERPRINT_DOMAIN: &[u8] = b"mipsorcu:operator-configuration-snapshot:v1";
const CONFIGURATION_FINGERPRINT_DOMAIN_V2: &[u8] = b"mipsorcu:operator-configuration-snapshot:v2";
const CONFIGURATION_FINGERPRINT_DOMAIN_V3: &[u8] = b"mipsorcu:operator-configuration-snapshot:v3";
const CONFIGURATION_FINGERPRINT_DOMAIN_V4: &[u8] = b"mipsorcu:operator-configuration-snapshot:v4";
const CONFIGURATION_FINGERPRINT_DOMAIN_V5: &[u8] = b"mipsorcu:operator-configuration-snapshot:v5";

/// Strict by default. The opt-in mode is limited to the development workflow
/// and requires a separately authorized supervisor that measures usage. Plan
/// and billing/quota administration is external to the orchestrator; this
/// setting does not authorize any route or change the recorded usage limit.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TokenBudgetMode {
    #[default]
    Strict,
    DevelopmentPostUsage,
}

#[derive(Clone)]
pub struct PolicyBundle {
    task: TrustedPolicy,
    github: GitHubPolicy,
    validation_check: String,
    log_destination: Option<TrustedLogDestination>,
    close_issue_on_merge: bool,
    allowed_assignee_id: Option<GitHubUserId>,
    planner_provider: Provider,
    token_budget_mode: TokenBudgetMode,
    configuration_fingerprint: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    Io,
    TooLarge,
    InvalidFormat,
    InvalidValue,
    InvalidGitHubPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u32,
    repository: String,
    base_branch: String,
    base_sha: String,
    head_repository: String,
    head_ref_prefix: String,
    pull_author: String,
    allowed_assignee: String,
    required_checks: Vec<CheckFile>,
    minimum_approvals: usize,
    validation_check: String,
    log_destination: Option<LogDestinationFile>,
    #[serde(default)]
    close_issue_on_merge: bool,
    #[serde(default, deserialize_with = "deserialize_allowed_assignee_id")]
    allowed_assignee_id: Option<GitHubUserId>,
    #[serde(default, deserialize_with = "deserialize_planner")]
    planner: Option<Provider>,
    #[serde(default, deserialize_with = "deserialize_token_budget_mode")]
    token_budget_mode: Option<TokenBudgetMode>,
    limits: LimitsFile,
}

fn deserialize_token_budget_mode<'de, D>(
    deserializer: D,
) -> Result<Option<TokenBudgetMode>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    TokenBudgetMode::deserialize(deserializer).map(Some)
}

fn deserialize_planner<'de, D>(deserializer: D) -> Result<Option<Provider>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // The policy uses the same names as the engine. Null is not omission.
    match String::deserialize(deserializer)?.as_str() {
        "codex" => Ok(Some(Provider::Codex)),
        "deepseek_harness" => Ok(Some(Provider::DeepSeekHarness)),
        "claude" => Ok(Some(Provider::Claude)),
        _ => Err(serde::de::Error::custom("unknown planner")),
    }
}

fn deserialize_allowed_assignee_id<'de, D>(
    deserializer: D,
) -> Result<Option<GitHubUserId>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    GitHubUserId::new(value)
        .map(Some)
        .map_err(|_| <D::Error as serde::de::Error>::custom("GitHub user ID must be positive"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogDestinationFile {
    hostname: String,
    addresses: Vec<IpAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckFile {
    name: String,
    app_id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    max_attempts: u32,
    max_runtime_seconds: u64,
    max_model_tokens: u64,
}

impl PolicyBundle {
    /// Loads an operator-pinned base SHA. A base branch advance requires an explicit
    /// trusted-policy update and task replan; database values never supply this SHA.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let mut file = open_policy_file(path)?;
        if file.metadata().map_err(|_| PolicyError::Io)?.len() > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_POLICY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| PolicyError::Io)?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        Self::parse(&bytes)
    }

    /// Production execution requires an absolute canonical operator-owned
    /// policy in a private directory, with a nonlinked 0400 or 0600 file.
    /// This is only the policy loader, not permission to execute a route.
    #[cfg(target_os = "linux")]
    pub fn load_private_for_execution(path: &Path) -> Result<Self, PolicyError> {
        let bytes = crate::provider_task_input::read_private_operator_file(path)
            .map_err(|_| PolicyError::InvalidValue)?;
        Self::parse(&bytes)
    }

    pub fn task_policy(&self) -> &TrustedPolicy {
        &self.task
    }

    pub fn github_policy(&self) -> &GitHubPolicy {
        &self.github
    }

    pub fn validation_check(&self) -> &str {
        &self.validation_check
    }

    /// Whether the operator enables a separate post-merge Issue-close effect.
    /// This operator-file setting never comes from task or database state.
    pub fn close_issue_on_merge(&self) -> bool {
        self.close_issue_on_merge
    }

    /// Returns the operator-provided stable GitHub user ID for the allowed assignee.
    /// The ID is never inferred from the mutable login name or task/database state.
    pub fn allowed_assignee_id(&self) -> Option<GitHubUserId> {
        self.allowed_assignee_id
    }

    /// Identifies the validated operator configuration values loaded into this bundle.
    ///
    /// This is a configuration snapshot fingerprint only. It is not a complete execution
    /// fingerprint, GitHub rules observation, authorization proof, or merge permit.
    pub fn operator_configuration_fingerprint(&self) -> [u8; 32] {
        self.configuration_fingerprint
    }

    /// Only use a bundle loaded from an operator-controlled path, not a task or database.
    pub fn log_destination(&self) -> Option<&TrustedLogDestination> {
        self.log_destination.as_ref()
    }

    /// Returns the operator-selected Plan provider. Policy version 1 retains Codex.
    pub fn planner_provider(&self) -> Provider {
        self.planner_provider
    }

    pub fn token_budget_mode(&self) -> TokenBudgetMode {
        self.token_budget_mode
    }

    /// Builds the fixed autonomy settings with this policy's planner selection.
    pub fn autonomy_config(&self) -> AutonomyConfig {
        AutonomyConfig {
            planner: self.planner_provider,
            ..AutonomyConfig::approved_mock_defaults()
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }
        let file: PolicyFile =
            serde_json::from_slice(bytes).map_err(|_| PolicyError::InvalidFormat)?;
        let planner_provider = match (file.version, file.planner) {
            (1, None) => Provider::Codex,
            (2 | 3, planner) => planner.unwrap_or(Provider::DeepSeekHarness),
            _ => return Err(PolicyError::InvalidValue),
        };
        let token_budget_mode = match (file.version, file.token_budget_mode) {
            (1 | 2, None) => TokenBudgetMode::Strict,
            (3, Some(mode)) => mode,
            _ => return Err(PolicyError::InvalidValue),
        };
        if !matches!(
            planner_provider,
            Provider::Codex | Provider::DeepSeekHarness
        ) || file.base_branch != "develop"
            || !valid_sha(&file.base_sha)
            || file.allowed_assignee.trim().is_empty()
            || file.required_checks.is_empty()
            || file.validation_check.trim().is_empty()
            || file.limits.max_attempts
                != u32::from(AutonomyConfig::approved_mock_defaults().max_repair_attempts)
            || file.limits.max_runtime_seconds == 0
            || file.limits.max_runtime_seconds > i64::MAX as u64
            || file.limits.max_model_tokens == 0
            || file.limits.max_model_tokens > i64::MAX as u64
        {
            return Err(PolicyError::InvalidValue);
        }

        let mut checks = Vec::with_capacity(file.required_checks.len());
        for check in &file.required_checks {
            checks.push(
                RequiredCheck::new(check.name.clone(), check.app_id)
                    .map_err(|_| PolicyError::InvalidValue)?,
            );
        }
        for (index, check) in checks.iter().enumerate() {
            if checks[..index]
                .iter()
                .any(|previous| previous.name == check.name)
            {
                return Err(PolicyError::InvalidValue);
            }
        }
        if !checks
            .iter()
            .any(|check| check.name == file.validation_check)
        {
            return Err(PolicyError::InvalidValue);
        }

        let configuration_fingerprint = fingerprint_policy_file(&file)?;

        let github = GitHubPolicy::new(
            file.repository,
            file.base_branch.clone(),
            file.head_repository,
            file.head_ref_prefix,
            file.pull_author,
            checks.clone(),
            file.minimum_approvals,
        )
        .map_err(map_github_error)?;
        let task = TrustedPolicy {
            base_ref: file.base_branch,
            base_sha: file.base_sha.to_ascii_lowercase(),
            allowed_assignee: file.allowed_assignee,
            required_checks: checks.into_iter().map(|check| check.name).collect(),
            max_attempts: file.limits.max_attempts,
            max_runtime: Duration::from_secs(file.limits.max_runtime_seconds),
            max_model_tokens: file.limits.max_model_tokens,
        };
        let log_destination = file
            .log_destination
            .map(|destination| {
                TrustedLogDestination::new(&destination.hostname, &destination.addresses)
                    .map_err(|_| PolicyError::InvalidValue)
            })
            .transpose()?;
        Ok(Self {
            task,
            github,
            validation_check: file.validation_check,
            log_destination,
            close_issue_on_merge: file.close_issue_on_merge,
            allowed_assignee_id: file.allowed_assignee_id,
            planner_provider,
            token_budget_mode,
            configuration_fingerprint,
        })
    }
}

/// Hashes every accepted PolicyFile value using a fixed, tagged, length-prefixed encoding.
/// Keep this list in sync with PolicyFile; adding a configuration field requires adding it
/// here and advancing the fingerprint schema domain above.
fn fingerprint_policy_file(file: &PolicyFile) -> Result<[u8; 32], PolicyError> {
    let PolicyFile {
        version,
        repository,
        base_branch,
        base_sha,
        head_repository,
        head_ref_prefix,
        pull_author,
        allowed_assignee,
        required_checks,
        minimum_approvals,
        validation_check,
        log_destination,
        close_issue_on_merge,
        allowed_assignee_id,
        planner,
        token_budget_mode,
        limits,
    } = file;
    let LimitsFile {
        max_attempts,
        max_runtime_seconds,
        max_model_tokens,
    } = limits;

    let mut digest = Sha3_256::new();
    // Keep version 1 configurations on their historical fingerprint domains.
    // Version 2 binds the selected planner in a distinct fingerprint domain.
    digest.update(if *version == 3 {
        CONFIGURATION_FINGERPRINT_DOMAIN_V5
    } else if *version == 2 {
        CONFIGURATION_FINGERPRINT_DOMAIN_V4
    } else if allowed_assignee_id.is_some() {
        CONFIGURATION_FINGERPRINT_DOMAIN_V3
    } else if *close_issue_on_merge {
        CONFIGURATION_FINGERPRINT_DOMAIN_V2
    } else {
        CONFIGURATION_FINGERPRINT_DOMAIN
    });

    hash_u64_field(&mut digest, b"file_version", u64::from(*version))?;
    hash_bytes_field(&mut digest, b"repository", repository.as_bytes())?;
    hash_bytes_field(&mut digest, b"base_branch", base_branch.as_bytes())?;
    hash_bytes_field(
        &mut digest,
        b"base_sha",
        base_sha.to_ascii_lowercase().as_bytes(),
    )?;
    hash_bytes_field(&mut digest, b"head_repository", head_repository.as_bytes())?;
    hash_bytes_field(&mut digest, b"head_ref_prefix", head_ref_prefix.as_bytes())?;
    hash_bytes_field(&mut digest, b"pull_author", pull_author.as_bytes())?;
    hash_bytes_field(
        &mut digest,
        b"allowed_assignee",
        allowed_assignee.as_bytes(),
    )?;

    hash_u64_field(
        &mut digest,
        b"required_checks.count",
        u64::try_from(required_checks.len()).map_err(|_| PolicyError::InvalidValue)?,
    )?;
    for CheckFile { name, app_id } in required_checks {
        hash_bytes_field(&mut digest, b"required_checks.name", name.as_bytes())?;
        hash_u64_field(&mut digest, b"required_checks.app_id", *app_id)?;
    }
    hash_u64_field(
        &mut digest,
        b"minimum_approvals",
        u64::try_from(*minimum_approvals).map_err(|_| PolicyError::InvalidValue)?,
    )?;
    hash_bytes_field(
        &mut digest,
        b"validation_check",
        validation_check.as_bytes(),
    )?;
    hash_u64_field(
        &mut digest,
        b"limits.max_attempts",
        u64::from(*max_attempts),
    )?;
    hash_u64_field(
        &mut digest,
        b"limits.max_runtime_seconds",
        *max_runtime_seconds,
    )?;
    hash_u64_field(&mut digest, b"limits.max_model_tokens", *max_model_tokens)?;

    match log_destination {
        None => hash_bytes_field(&mut digest, b"log_destination", b"absent")?,
        Some(LogDestinationFile {
            hostname,
            addresses,
        }) => {
            hash_bytes_field(&mut digest, b"log_destination", b"present")?;
            hash_bytes_field(
                &mut digest,
                b"log_destination.hostname",
                hostname.as_bytes(),
            )?;
            hash_u64_field(
                &mut digest,
                b"log_destination.addresses.count",
                u64::try_from(addresses.len()).map_err(|_| PolicyError::InvalidValue)?,
            )?;
            for address in addresses {
                hash_bytes_field(
                    &mut digest,
                    b"log_destination.addresses.item",
                    address.to_string().as_bytes(),
                )?;
            }
        }
    }

    if *close_issue_on_merge {
        hash_u64_field(&mut digest, b"close_issue_on_merge", 1)?;
    }

    if let Some(assignee_id) = allowed_assignee_id {
        hash_u64_field(&mut digest, b"allowed_assignee_id", assignee_id.get())?;
    }

    if matches!(*version, 2 | 3) {
        let planner = planner.unwrap_or(Provider::DeepSeekHarness);
        let planner_name: &[u8] = match planner {
            Provider::Codex => b"codex",
            Provider::DeepSeekHarness => b"deepseek_harness",
            Provider::Claude => return Err(PolicyError::InvalidValue),
        };
        hash_bytes_field(&mut digest, b"planner", planner_name)?;
    }

    if *version == 3 {
        let mode: &[u8] = match token_budget_mode {
            Some(TokenBudgetMode::Strict) => b"strict",
            Some(TokenBudgetMode::DevelopmentPostUsage) => b"development_post_usage",
            None => return Err(PolicyError::InvalidValue),
        };
        hash_bytes_field(&mut digest, b"token_budget_mode", mode)?;
    }

    Ok(digest.finalize().into())
}

fn hash_bytes_field(digest: &mut Sha3_256, tag: &[u8], value: &[u8]) -> Result<(), PolicyError> {
    digest.update(
        u64::try_from(tag.len())
            .map_err(|_| PolicyError::InvalidValue)?
            .to_be_bytes(),
    );
    digest.update(tag);
    digest.update(
        u64::try_from(value.len())
            .map_err(|_| PolicyError::InvalidValue)?
            .to_be_bytes(),
    );
    digest.update(value);
    Ok(())
}

fn hash_u64_field(digest: &mut Sha3_256, tag: &[u8], value: u64) -> Result<(), PolicyError> {
    hash_bytes_field(digest, tag, &value.to_be_bytes())
}

fn open_policy_file(path: &Path) -> Result<fs::File, PolicyError> {
    let before = fs::symlink_metadata(path).map_err(|_| PolicyError::Io)?;
    if !before.file_type().is_file() {
        return Err(PolicyError::InvalidValue);
    }
    let file = fs::File::open(path).map_err(|_| PolicyError::Io)?;
    let opened = file.metadata().map_err(|_| PolicyError::Io)?;
    let after = fs::symlink_metadata(path).map_err(|_| PolicyError::Io)?;
    if !opened.is_file()
        || !after.file_type().is_file()
        || !same_file(&before, &opened)
        || !same_file(&opened, &after)
    {
        return Err(PolicyError::InvalidValue);
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    false
}

fn map_github_error(error: GitHubError) -> PolicyError {
    match error {
        GitHubError::InvalidPolicy => PolicyError::InvalidGitHubPolicy,
        _ => PolicyError::InvalidGitHubPolicy,
    }
}

fn valid_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::{PolicyBundle, PolicyError, TokenBudgetMode};
    use crate::agent::Provider;

    const VALID: &str = r#"{
        "version": 1,
        "repository": "org/repo",
        "base_branch": "develop",
        "base_sha": "0123456789012345678901234567890123456789",
        "head_repository": "org/repo",
        "head_ref_prefix": "orchestrator",
        "pull_author": "orchestrator-bot",
        "allowed_assignee": "codex-worker",
        "required_checks": [{"name":"ci", "app_id": 42}],
        "minimum_approvals": 1,
        "validation_check": "ci",
        "limits": {"max_attempts": 3, "max_runtime_seconds": 600, "max_model_tokens": 10000}
    }"#;

    #[test]
    fn development_post_usage_is_explicit_versioned_and_fingerprint_bound() {
        let old = PolicyBundle::parse(VALID.as_bytes()).unwrap();
        assert_eq!(old.token_budget_mode(), TokenBudgetMode::Strict);
        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["token_budget_mode"] = serde_json::json!("development_post_usage");
        assert!(PolicyBundle::parse(value.to_string().as_bytes()).is_err());
        value["version"] = serde_json::json!(3);
        value["planner"] = serde_json::json!("codex");
        let dev = PolicyBundle::parse(value.to_string().as_bytes()).unwrap();
        assert_eq!(
            dev.token_budget_mode(),
            TokenBudgetMode::DevelopmentPostUsage
        );
        assert_eq!(dev.task_policy(), old.task_policy());
        assert!(!dev.autonomy_config().allow_extra_api_billing);
        assert_ne!(
            dev.operator_configuration_fingerprint(),
            old.operator_configuration_fingerprint()
        );
        value["token_budget_mode"] = serde_json::json!("strict");
        let strict = PolicyBundle::parse(value.to_string().as_bytes()).unwrap();
        assert_ne!(
            dev.operator_configuration_fingerprint(),
            strict.operator_configuration_fingerprint()
        );
        for bad in [
            serde_json::Value::Null,
            serde_json::json!("other"),
            serde_json::json!(true),
        ] {
            value["token_budget_mode"] = bad;
            assert!(PolicyBundle::parse(value.to_string().as_bytes()).is_err());
        }
        value.as_object_mut().unwrap().remove("token_budget_mode");
        assert!(PolicyBundle::parse(value.to_string().as_bytes()).is_err());
        value["token_budget_mode"] = serde_json::json!("development_post_usage");
        value["planner"] = serde_json::json!("deepseek_harness");
        let other = PolicyBundle::parse(value.to_string().as_bytes()).unwrap();
        assert_eq!(
            other.token_budget_mode(),
            TokenBudgetMode::DevelopmentPostUsage
        );
        assert_ne!(
            other.operator_configuration_fingerprint(),
            dev.operator_configuration_fingerprint()
        );
    }

    #[test]
    fn parses_strict_policy_and_uses_pinned_base_sha() {
        let bundle = PolicyBundle::parse(VALID.as_bytes()).expect("valid fixture parses");
        let policy = bundle.task_policy();
        assert_eq!(policy.base_sha, "0123456789012345678901234567890123456789");
        assert_eq!(policy.base_ref, "develop");
        assert_eq!(policy.allowed_assignee, "codex-worker");
        assert_eq!(policy.required_checks, ["ci"]);
        assert_eq!(policy.max_attempts, 3);
        assert_eq!(policy.max_runtime.as_secs(), 600);
        assert_eq!(policy.max_model_tokens, 10_000);
        let _github_policy = bundle.github_policy();
        assert!(!bundle.close_issue_on_merge());
        assert!(bundle.log_destination().is_none());
        assert!(bundle.allowed_assignee_id().is_none());
        assert_eq!(bundle.planner_provider(), Provider::Codex);
        assert_eq!(bundle.autonomy_config().planner, Provider::Codex);
    }

    #[test]
    fn policy_v2_defaults_planner_to_deepseek_and_allows_explicit_codex() {
        let version_two = VALID.replace("\"version\": 1", "\"version\": 2");
        let defaulted = PolicyBundle::parse(version_two.as_bytes()).expect("v2 default parses");
        assert_eq!(defaulted.planner_provider(), Provider::DeepSeekHarness);
        assert_eq!(
            defaulted.autonomy_config().planner,
            Provider::DeepSeekHarness
        );

        let explicit_codex = version_two.replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"planner\": \"codex\",",
        );
        let codex = PolicyBundle::parse(explicit_codex.as_bytes()).expect("Codex is explicit");
        let explicit_deepseek = explicit_codex.replace("\"codex\"", "\"deepseek_harness\"");
        assert_eq!(
            defaulted.operator_configuration_fingerprint(),
            PolicyBundle::parse(explicit_deepseek.as_bytes())
                .expect("explicit DeepSeek")
                .operator_configuration_fingerprint()
        );
        let null_planner = explicit_codex.replace("\"codex\"", "null");
        assert_eq!(
            PolicyBundle::parse(null_planner.as_bytes()).err(),
            Some(PolicyError::InvalidFormat)
        );
        assert_eq!(codex.planner_provider(), Provider::Codex);
        assert_ne!(
            defaulted.operator_configuration_fingerprint(),
            codex.operator_configuration_fingerprint()
        );
    }

    #[test]
    fn policy_v1_keeps_codex_and_rejects_planner_overrides() {
        let with_planner = VALID.replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"planner\": \"deepseek_harness\",",
        );
        assert_eq!(
            PolicyBundle::parse(with_planner.as_bytes()).err(),
            Some(PolicyError::InvalidValue)
        );

        let invalid_v2 = VALID.replace("\"version\": 1", "\"version\": 2").replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"planner\": \"claude\",",
        );
        assert_eq!(
            PolicyBundle::parse(invalid_v2.as_bytes()).err(),
            Some(PolicyError::InvalidValue)
        );
    }

    #[test]
    fn close_issue_on_merge_is_opt_in_and_versions_only_enabled_fingerprints() {
        let absent = PolicyBundle::parse(VALID.as_bytes()).expect("valid v1 fixture");
        let explicitly_disabled = VALID.replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"close_issue_on_merge\": false,",
        );
        let explicitly_disabled =
            PolicyBundle::parse(explicitly_disabled.as_bytes()).expect("false option parses");
        let enabled = VALID.replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"close_issue_on_merge\": true,",
        );
        let enabled = PolicyBundle::parse(enabled.as_bytes()).expect("true option parses");

        assert!(!absent.close_issue_on_merge());
        assert!(!explicitly_disabled.close_issue_on_merge());
        assert!(enabled.close_issue_on_merge());
        assert_eq!(
            absent.operator_configuration_fingerprint(),
            explicitly_disabled.operator_configuration_fingerprint(),
            "absent and explicit false retain the historical v1 fingerprint"
        );
        assert_ne!(
            absent.operator_configuration_fingerprint(),
            enabled.operator_configuration_fingerprint(),
            "enabled setting is stamped under a distinct v2 fingerprint domain"
        );
        assert_eq!(
            hex(&absent.operator_configuration_fingerprint()),
            "41395c39c1cc33dc0e7e7115e88b5ed96bf2c08f5667988e1699858f6edb3fac",
            "policies without close-on-merge retain the historical v1 digest"
        );
        assert_eq!(
            hex(&enabled.operator_configuration_fingerprint()),
            "e0dc950f587bb3918be1e1c374a62e5d9dbaa57c27672a5073a82f29769bb2f9",
            "close-on-merge policies without an assignee ID retain the historical v2 digest"
        );
    }

    #[test]
    fn allowed_assignee_id_is_operator_pinned_and_fingerprinted() {
        let with_id = VALID.replace(
            "\"validation_check\": \"ci\",",
            "\"validation_check\": \"ci\",\n        \"allowed_assignee_id\": 42,",
        );
        let bundle = PolicyBundle::parse(with_id.as_bytes()).expect("positive numeric ID parses");
        assert_eq!(bundle.allowed_assignee_id().map(|id| id.get()), Some(42));
        assert_eq!(
            hex(&bundle.operator_configuration_fingerprint()),
            "095b0fac2bbea1fbeef2f5c6454d4c4798a0622b6438a6aa6b6450ae3764aa06",
            "an assignee ID uses the v3 domain and explicit ID tag"
        );

        let other_id =
            with_id.replace("\"allowed_assignee_id\": 42", "\"allowed_assignee_id\": 43");
        let other_bundle = PolicyBundle::parse(other_id.as_bytes()).unwrap();
        assert_ne!(
            bundle.operator_configuration_fingerprint(),
            other_bundle.operator_configuration_fingerprint(),
            "changing the stable ID changes the configuration fingerprint"
        );

        let with_close_and_id = with_id.replace(
            "\"allowed_assignee_id\": 42,",
            "\"allowed_assignee_id\": 42,\n        \"close_issue_on_merge\": true,",
        );
        let with_close_and_id = PolicyBundle::parse(with_close_and_id.as_bytes()).unwrap();
        assert_ne!(
            bundle.operator_configuration_fingerprint(),
            with_close_and_id.operator_configuration_fingerprint(),
            "the v3 fingerprint retains the close-on-merge contribution"
        );
    }

    #[test]
    fn allowed_assignee_id_rejects_null_wrong_types_and_zero() {
        for value in ["null", "0", "-1", "1.5", "\"42\"", "true", "[]", "{}"] {
            let invalid = VALID.replace(
                "\"validation_check\": \"ci\",",
                &format!(
                    "\"validation_check\": \"ci\",\n        \"allowed_assignee_id\": {value},"
                ),
            );
            assert!(
                matches!(
                    PolicyBundle::parse(invalid.as_bytes()),
                    Err(PolicyError::InvalidFormat | PolicyError::InvalidValue)
                ),
                "value {value} must be rejected"
            );
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn close_issue_on_merge_rejects_non_boolean_values() {
        for value in ["null", "0", "\"true\"", "[]", "{}"] {
            let invalid = VALID.replace(
                "\"validation_check\": \"ci\",",
                &format!(
                    "\"validation_check\": \"ci\",\n        \"close_issue_on_merge\": {value},"
                ),
            );
            assert_eq!(
                PolicyBundle::parse(invalid.as_bytes()).err(),
                Some(PolicyError::InvalidFormat),
                "value {value} must not be coerced to a boolean"
            );
        }
    }

    #[test]
    fn configuration_fingerprint_ignores_json_formatting_and_object_key_order() {
        let parsed: serde_json::Value = serde_json::from_str(VALID).unwrap();
        let reordered = serde_json::to_vec(&parsed).unwrap();
        let compact = VALID.split_whitespace().collect::<String>();
        let original = PolicyBundle::parse(VALID.as_bytes()).unwrap();
        let reordered = PolicyBundle::parse(&reordered).unwrap();
        let compact = PolicyBundle::parse(compact.as_bytes()).unwrap();

        assert_eq!(
            original.operator_configuration_fingerprint(),
            reordered.operator_configuration_fingerprint()
        );
        assert_eq!(
            original.operator_configuration_fingerprint(),
            compact.operator_configuration_fingerprint()
        );
    }

    #[test]
    fn configuration_fingerprint_changes_with_validated_policy_values() {
        let base_fingerprint = PolicyBundle::parse(VALID.as_bytes())
            .unwrap()
            .operator_configuration_fingerprint();
        let mut configurations: Vec<serde_json::Value> = Vec::new();

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["repository"] = serde_json::json!("org/other");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["base_sha"] = serde_json::json!("abcdef0123456789abcdef0123456789abcdef01");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["head_repository"] = serde_json::json!("fork/repo");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["head_ref_prefix"] = serde_json::json!("tasks");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["pull_author"] = serde_json::json!("another-bot");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["allowed_assignee"] = serde_json::json!("another-worker");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["required_checks"][0]["name"] = serde_json::json!("verify");
        value["validation_check"] = serde_json::json!("verify");
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["required_checks"][0]["app_id"] = serde_json::json!(43);
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["minimum_approvals"] = serde_json::json!(2);
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["limits"]["max_runtime_seconds"] = serde_json::json!(601);
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["limits"]["max_model_tokens"] = serde_json::json!(10001);
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["log_destination"] = serde_json::json!({
            "hostname": "logs.example",
            "addresses": ["1.1.1.1"]
        });
        configurations.push(value);

        let mut value: serde_json::Value = serde_json::from_str(VALID).unwrap();
        value["log_destination"] = serde_json::json!({
            "hostname": "logs.example",
            "addresses": ["1.0.0.1"]
        });
        let with_log_destination = serde_json::to_vec(&value).unwrap();
        let with_log_destination = PolicyBundle::parse(&with_log_destination)
            .unwrap()
            .operator_configuration_fingerprint();
        let mut other_log_destination: serde_json::Value = serde_json::from_str(VALID).unwrap();
        other_log_destination["log_destination"] = serde_json::json!({
            "hostname": "logs.example",
            "addresses": ["1.1.1.1"]
        });
        let other_log_destination = serde_json::to_vec(&other_log_destination).unwrap();
        assert_ne!(
            with_log_destination,
            PolicyBundle::parse(&other_log_destination)
                .unwrap()
                .operator_configuration_fingerprint()
        );

        for configuration in configurations {
            let encoded = serde_json::to_vec(&configuration).unwrap();
            assert_ne!(
                base_fingerprint,
                PolicyBundle::parse(&encoded)
                    .unwrap()
                    .operator_configuration_fingerprint()
            );
        }
    }

    #[test]
    fn configuration_fingerprint_uses_the_normalized_base_sha() {
        let lower_sha = "abcdef0123456789abcdef0123456789abcdef01";
        let lower = VALID.replace("0123456789012345678901234567890123456789", lower_sha);
        let uppercase = lower.replace(lower_sha, &lower_sha.to_uppercase());
        assert_eq!(
            PolicyBundle::parse(lower.as_bytes())
                .unwrap()
                .operator_configuration_fingerprint(),
            PolicyBundle::parse(uppercase.as_bytes())
                .unwrap()
                .operator_configuration_fingerprint()
        );
    }

    #[test]
    fn serde_rejects_duplicate_policy_fields_at_each_struct_level() {
        for invalid in [
            VALID.replace(
                "\"version\": 1,",
                "\"version\": 1, \"version\": 1,",
            ),
            VALID.replace(
                "\"max_runtime_seconds\": 600,",
                "\"max_runtime_seconds\": 600, \"max_runtime_seconds\": 600,",
            ),
            VALID.replace(
                "\"app_id\": 42",
                "\"app_id\": 42, \"app_id\": 42",
            ),
            VALID.replace(
                "\"version\": 1,",
                "\"version\": 1, \"log_destination\": {\"hostname\":\"logs.example\",\"hostname\":\"logs.example\",\"addresses\":[\"1.1.1.1\"]},",
            ),
        ] {
            assert!(matches!(
                PolicyBundle::parse(invalid.as_bytes()),
                Err(PolicyError::InvalidFormat)
            ));
        }
    }

    #[test]
    fn log_destination_is_optional_and_rejects_untrusted_addresses() {
        let with_destination = |value: &str| {
            VALID.replace(
                "\"version\": 1,",
                &format!("\"version\": 1, \"log_destination\": {value},"),
            )
        };
        let policy = with_destination(r#"{"hostname":"logs.example","addresses":["1.1.1.1"]}"#);
        assert!(
            PolicyBundle::parse(policy.as_bytes())
                .unwrap()
                .log_destination()
                .is_some()
        );
        for value in [
            r#"{"hostname":"logs.example","addresses":["127.0.0.1"]}"#,
            r#"{"hostname":"logs.example","addresses":[]}"#,
            r#"{"hostname":"logs.example","addresses":["1.1.1.1"],"extra":true}"#,
            r#"{"hostname":"logs.example","addresses":["not-an-ip"]}"#,
        ] {
            assert!(PolicyBundle::parse(with_destination(value).as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_unknown_fields_and_unsafe_or_empty_limits() {
        let unknown = VALID.replace("\"version\": 1,", "\"version\": 1, \"token\": \"secret\",");
        assert!(matches!(
            PolicyBundle::parse(unknown.as_bytes()),
            Err(PolicyError::InvalidFormat)
        ));
        let zero_limit = VALID.replace("\"max_attempts\": 3", "\"max_attempts\": 0");
        assert!(matches!(
            PolicyBundle::parse(zero_limit.as_bytes()),
            Err(PolicyError::InvalidValue)
        ));
        let invalid_sha = VALID.replace("0123456789012345678901234567890123456789", "deadbeef");
        assert!(matches!(
            PolicyBundle::parse(invalid_sha.as_bytes()),
            Err(PolicyError::InvalidValue)
        ));
        let duplicate_check = VALID.replace(
            "[{\"name\":\"ci\", \"app_id\": 42}]",
            "[{\"name\":\"ci\", \"app_id\": 42}, {\"name\":\"ci\", \"app_id\": 42}]",
        );
        assert!(matches!(
            PolicyBundle::parse(duplicate_check.as_bytes()),
            Err(PolicyError::InvalidValue)
        ));
    }

    #[test]
    fn rejects_other_base_branches_and_repair_limits() {
        for invalid in [
            VALID.replace("\"base_branch\": \"develop\"", "\"base_branch\": \"main\""),
            VALID.replace(
                "\"base_branch\": \"develop\"",
                "\"base_branch\": \"release\"",
            ),
            VALID.replace("\"max_attempts\": 3", "\"max_attempts\": 2"),
            VALID.replace("\"max_attempts\": 3", "\"max_attempts\": 4"),
        ] {
            assert!(matches!(
                PolicyBundle::parse(invalid.as_bytes()),
                Err(PolicyError::InvalidValue)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn loads_only_the_regular_file_opened_at_the_policy_path() {
        use std::{fs, os::unix::fs::symlink};

        let root = std::env::temp_dir().join(format!("mipsorcu-policy-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).expect("temporary directory is created");
        let policy_path = root.join("policy.json");
        let link_path = root.join("policy-link.json");
        let configured = VALID.replace(
            "\"version\": 1,",
            "\"version\": 1, \"log_destination\": {\"hostname\":\"logs.example\",\"addresses\":[\"1.1.1.1\"]},",
        );
        fs::write(&policy_path, configured).expect("policy fixture is written");
        symlink(&policy_path, &link_path).expect("symlink fixture is created");

        assert!(
            PolicyBundle::load(&policy_path)
                .unwrap()
                .log_destination()
                .is_some()
        );
        assert_eq!(
            PolicyBundle::load(&link_path).err(),
            Some(PolicyError::InvalidValue)
        );

        fs::remove_dir_all(root).expect("temporary directory is removed");
    }

    #[test]
    fn rejects_invalid_repository_branches_approvals_and_check_identity() {
        for invalid in [
            VALID.replace("org/repo", "org/../repo"),
            VALID.replace("develop", "../main"),
            VALID.replace("\"minimum_approvals\": 1", "\"minimum_approvals\": 0"),
            VALID.replace("\"app_id\": 42", "\"app_id\": 0"),
        ] {
            assert!(matches!(
                PolicyBundle::parse(invalid.as_bytes()),
                Err(PolicyError::InvalidValue | PolicyError::InvalidGitHubPolicy)
            ));
        }
    }
}
