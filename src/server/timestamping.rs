//! 外部 timestamping CLI コマンド（task-11、ADR-0040）。
//!
//! 使い方:
//!   mipsorcu timestamping send   --month YYYY-MM --format json
//!   mipsorcu timestamping verify --month YYYY-MM --format json
//!
//! provider は `MIPSORCU_TIMESTAMPING_PROVIDER`（`local_dummy` | `rfc3161`）で選択する。
//! RFC 3161 の TSA URL は `MIPSORCU_TSA_URL`（`,` 区切りで複数指定可、順次 fallback）。
//! 独立設定の TSA CA DER ファイルは `MIPSORCU_TSA_TRUST_ANCHOR_FILES`（`,` 区切り）で必須。
//! credential は `MIPSORCU_TSA_USERNAME` / `MIPSORCU_TSA_PASSWORD`（任意、ログに出さない）。
//! TSA token の保管先 archive backend は `MIPSORCU_ARCHIVE_BACKEND`（archive CLI と共通）。
//!
//! 信頼境界ノート: backend へ渡るのは `&DigestHash`（32B SHA3-256）と token のみ。
//! 平文・鍵・JWT・TSA credential を型レベル / ログレベルで漏らさない。`send` は
//! 取得した token を archive の opaque object 経路で保管・照合してから、
//! `digest_timestamped` ledger + `digest_timestamping` 監査を同じ RPC で記録する。
//! `verify` は read-only で
//! あり新規 audit action を足さず、不一致時は既存 `incident_detected` 経路に記録する。

use std::sync::Arc;

use serde::Serialize;

use crate::archive::{ArchiveBackend, ArchiveObjectKey, ArchiveOpaqueObject};
use crate::audit::RequestId;
use crate::incident::{IncidentRecorder, digest_timestamping_incident_input};
use crate::ledger::{
    LedgerEntryId, LedgerEntryType, LedgerHash, LedgerResult, LedgerSequenceNo,
    MonthlyDigestPeriod, SignedMonthlyDigest,
};
use crate::server::archive::{
    ArchiveCliError, build_audit_recorder, build_backend, build_ledger_appender,
    build_supabase_client,
};
use crate::server::config::AppConfig;
use crate::server::supabase::{
    AuditUiLedgerEntriesParams, AuditUiLedgerEntryRow, LedgerVerificationMaterialRow,
    SupabaseClient,
};
use crate::server::use_cases::request_timestamping_for_digest::{
    RequestTimestampingError, acquire_token, record_digest_timestamping_failure_audit,
    record_digest_timestamping_success,
};
use crate::server::use_cases::verify_monthly_digest::{
    VerifyMonthlyDigestInput, record_monthly_digest_verify_failure_audit,
    record_monthly_digest_verify_success_audit, verify_monthly_digest,
};
use crate::timestamping::{
    AnyTimestampingProvider, InMemoryTimestampingService, RetryingTimestampingService,
    Rfc3161TimestampingService, TimestampVerification, TimestampingRetryPolicy,
    TimestampingService, TimestampingToken, TimestampingTokenHash, TsaCredentials, TsaTrustStore,
};
use crate::types::{SecretString, SourceEventAt};

const ENV_PROVIDER: &str = "MIPSORCU_TIMESTAMPING_PROVIDER";
const ENV_TSA_URL: &str = "MIPSORCU_TSA_URL";
const ENV_TSA_TRUST_ANCHORS: &str = "MIPSORCU_TSA_TRUST_ANCHOR_FILES";
const ENV_TSA_USERNAME: &str = "MIPSORCU_TSA_USERNAME";
const ENV_TSA_PASSWORD: &str = "MIPSORCU_TSA_PASSWORD";
const PROVIDER_LOCAL_DUMMY: &str = "local_dummy";
const PROVIDER_RFC3161: &str = "rfc3161";

#[derive(Debug)]
pub enum TimestampingCliError {
    Usage(String),
    Config(String),
    DigestNotFound { period: String },
    VerifyDigestFailed(String),
    RequestFailed(String),
    ArchivePersistFailed(String),
    VerifyNotValid { verify_result: String },
    Serialization(String),
}

impl std::fmt::Display for TimestampingCliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(message) => write!(formatter, "{message}"),
            Self::Config(message) => write!(formatter, "timestamping config error: {message}"),
            Self::DigestNotFound { period } => write!(
                formatter,
                "monthly digest not found for {period} (run `mipsorcu digest generate` first)"
            ),
            Self::VerifyDigestFailed(message) => write!(
                formatter,
                "timestamping aborted: digest verification failed: {message}"
            ),
            Self::RequestFailed(message) => {
                write!(formatter, "timestamping request failed: {message}")
            }
            Self::ArchivePersistFailed(message) => write!(
                formatter,
                "timestamping token archive persistence failed: {message}"
            ),
            Self::VerifyNotValid { verify_result } => {
                write!(
                    formatter,
                    "timestamping verification result: {verify_result}"
                )
            }
            Self::Serialization(message) => {
                write!(formatter, "timestamping serialization error: {message}")
            }
        }
    }
}

impl std::error::Error for TimestampingCliError {}

impl From<ArchiveCliError> for TimestampingCliError {
    fn from(error: ArchiveCliError) -> Self {
        match error {
            ArchiveCliError::DigestNotFound { period } => Self::DigestNotFound { period },
            other => Self::Config(other.to_string()),
        }
    }
}

pub fn usage() -> String {
    [
        "usage:",
        "  mipsorcu timestamping send   --month YYYY-MM --format json",
        "  mipsorcu timestamping verify --month YYYY-MM --format json",
    ]
    .join("\n")
}

/// timestamping CLI のサブコマンドと、検証済みの実行パラメータ。
#[derive(Debug, PartialEq, Eq)]
enum TimestampingCommand {
    Send { period: MonthlyDigestPeriod },
    Verify { period: MonthlyDigestPeriod },
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedTimestampingArgs {
    command: TimestampingCommand,
}

/// CLI 引数を解析し、サブコマンドと検証済み期間を返す（純粋・I/O なし）。
///
/// 解析順序は既存挙動を踏襲する: 引数ループ → `--format json` 検査 →
/// サブコマンド解決 → `--month` のパース。
fn parse_timestamping_args(
    args: &[String],
) -> Result<ParsedTimestampingArgs, TimestampingCliError> {
    let mut subcommand: Option<&str> = None;
    let mut month: Option<String> = None;
    let mut format: Option<&String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            command @ ("send" | "verify") if subcommand.is_none() => {
                subcommand = Some(command);
            }
            "--month" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| TimestampingCliError::Usage(usage()))?;
                if value.starts_with("--") {
                    return Err(TimestampingCliError::Usage(usage()));
                }
                month = Some(value.clone());
                i += 1;
            }
            "--format" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| TimestampingCliError::Usage(usage()))?;
                if value.starts_with("--") {
                    return Err(TimestampingCliError::Usage(usage()));
                }
                format = Some(value);
                i += 1;
            }
            _ => return Err(TimestampingCliError::Usage(usage())),
        }
        i += 1;
    }

    match format {
        Some(f) if f == "json" => {}
        _ => return Err(TimestampingCliError::Usage(usage())),
    }

    let command = match subcommand {
        Some("send") => TimestampingCommand::Send {
            period: parse_period(month)?,
        },
        Some("verify") => TimestampingCommand::Verify {
            period: parse_period(month)?,
        },
        _ => return Err(TimestampingCliError::Usage(usage())),
    };

    Ok(ParsedTimestampingArgs { command })
}

pub async fn run_cli(config: AppConfig, args: &[String]) -> Result<(), TimestampingCliError> {
    let ParsedTimestampingArgs { command } = parse_timestamping_args(args)?;

    match command {
        TimestampingCommand::Send { period } => {
            let output = run_send_command(&config, period).await?;
            print_json(&output)?;
        }
        TimestampingCommand::Verify { period } => {
            let output = run_verify_command(&config, period).await?;
            print_json(&output)?;
            if output.verify_result != "valid" {
                return Err(TimestampingCliError::VerifyNotValid {
                    verify_result: output.verify_result,
                });
            }
        }
    }

    Ok(())
}

fn print_json<T: Serialize>(output: &T) -> Result<(), TimestampingCliError> {
    let json_output = serde_json::to_string_pretty(output)
        .map_err(|error| TimestampingCliError::Serialization(error.to_string()))?;
    println!("{json_output}");
    Ok(())
}

fn parse_period(month: Option<String>) -> Result<MonthlyDigestPeriod, TimestampingCliError> {
    let month = month.ok_or_else(|| TimestampingCliError::Usage(usage()))?;
    MonthlyDigestPeriod::parse(&month)
        .map_err(|error| TimestampingCliError::Usage(format!("invalid --month: {error}")))
}

#[derive(Debug, Serialize)]
struct TimestampingSendOutput {
    period: String,
    digest_hash: String,
    provider_kind: String,
    archive_object_key: String,
    timestamp_token_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tsa_serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gen_time: Option<String>,
}

async fn run_send_command(
    config: &AppConfig,
    period: MonthlyDigestPeriod,
) -> Result<TimestampingSendOutput, TimestampingCliError> {
    let supabase_client = build_supabase_client(config)?;
    let audit_recorder = build_audit_recorder(config, supabase_client.clone());

    // 1. timestamping 前に digest を検証する（改ざんされた digest を timestamping しない）。
    let request_id =
        RequestId::generate().map_err(|error| TimestampingCliError::Config(error.to_string()))?;
    let verified_at = SourceEventAt::now_utc()
        .map_err(|error| TimestampingCliError::Config(error.to_string()))?;
    let verify_input = VerifyMonthlyDigestInput {
        period: period.clone(),
        request_id: request_id.clone(),
    };
    let signed_digest = match verify_monthly_digest(&supabase_client, &verify_input).await {
        Ok(signed_digest) => signed_digest,
        Err(error) => {
            record_monthly_digest_verify_failure_audit(
                &audit_recorder,
                &request_id,
                &period,
                &error,
                &verified_at,
            )
            .await;
            return Err(TimestampingCliError::VerifyDigestFailed(error.to_string()));
        }
    };
    record_monthly_digest_verify_success_audit(&audit_recorder, &request_id, &period, &verified_at)
        .await;

    // 2. provider を env から構築する（local_dummy / rfc3161）。
    let provider = build_provider(config)?;
    let provider_kind = provider.kind_label().to_owned();

    // 3. 既存 token を digest に対して検証し、なければ TSA から取得する。
    let request_timestamping_id =
        RequestId::generate().map_err(|error| TimestampingCliError::Config(error.to_string()))?;
    let requested_at = SourceEventAt::now_utc()
        .map_err(|error| TimestampingCliError::Config(error.to_string()))?;
    let backend = build_backend(config)?;
    let object_key = ArchiveObjectKey::for_timestamping_token(&period)
        .map_err(|error| TimestampingCliError::Config(error.to_string()))?;
    let token = match backend
        .get_opaque_object(&object_key)
        .await
        .map_err(|error| TimestampingCliError::ArchivePersistFailed(error.to_string()))?
    {
        Some(bytes) => {
            let token = TimestampingToken::new(bytes).map_err(|_| {
                TimestampingCliError::ArchivePersistFailed(
                    "stored timestamp token is invalid".to_owned(),
                )
            })?;
            match provider
                .verify_timestamp(&token, &signed_digest.digest_hash)
                .await
            {
                Ok(TimestampVerification::Valid(_)) => token,
                Ok(TimestampVerification::Invalid { .. }) | Err(_) => {
                    let error = RequestTimestampingError::BackendFailed {
                        code: "digest_timestamping_stored_token_invalid".to_owned(),
                    };
                    record_digest_timestamping_failure_audit(
                        &audit_recorder,
                        &request_timestamping_id,
                        &period,
                        &signed_digest.digest_hash.to_hex(),
                        error.as_error_code(),
                        &requested_at,
                    )
                    .await;
                    return Err(map_request_error(error));
                }
            }
        }
        None => {
            let token = acquire_token(
                &provider,
                &audit_recorder,
                &signed_digest,
                request_timestamping_id.clone(),
                requested_at.clone(),
            )
            .await
            .map_err(map_request_error)?;
            if !matches!(
                provider
                    .verify_timestamp(&token, &signed_digest.digest_hash)
                    .await,
                Ok(TimestampVerification::Valid(_))
            ) {
                let code = "digest_timestamping_invalid_response";
                record_digest_timestamping_failure_audit(
                    &audit_recorder,
                    &request_timestamping_id,
                    &period,
                    &signed_digest.digest_hash.to_hex(),
                    code,
                    &requested_at,
                )
                .await;
                return Err(TimestampingCliError::RequestFailed(code.to_owned()));
            }
            let object = ArchiveOpaqueObject::from_timestamping_token(&token);
            backend
                .put_opaque_object(&object_key, &object)
                .await
                .map_err(|error| TimestampingCliError::ArchivePersistFailed(error.to_string()))?;
            match backend
                .get_opaque_object(&object_key)
                .await
                .map_err(|error| TimestampingCliError::ArchivePersistFailed(error.to_string()))?
            {
                Some(stored_bytes) if stored_bytes == token.as_bytes() => token,
                _ => {
                    let error = RequestTimestampingError::BackendFailed {
                        code: "digest_timestamping_token_persist_mismatch".to_owned(),
                    };
                    record_digest_timestamping_failure_audit(
                        &audit_recorder,
                        &request_timestamping_id,
                        &period,
                        &signed_digest.digest_hash.to_hex(),
                        error.as_error_code(),
                        &requested_at,
                    )
                    .await;
                    return Err(map_request_error(error));
                }
            }
        }
    };

    // 4. archive への保存と照合後に成功監査と ledger を同時記録する。
    let ledger_appender = build_ledger_appender(config, supabase_client.clone());
    record_digest_timestamping_success(
        &audit_recorder,
        &ledger_appender,
        &signed_digest,
        &token,
        &request_timestamping_id,
        &requested_at,
    )
    .await
    .map_err(map_request_error)?;

    let token_hash_hex = TimestampingTokenHash::from_token(&token).to_hex();

    // 5. 取得した token を自己検証し、serial / gen_time を出力に載せる（best-effort）。
    let (tsa_serial, gen_time) = match provider
        .verify_timestamp(&token, &signed_digest.digest_hash)
        .await
    {
        Ok(TimestampVerification::Valid(meta)) => (Some(meta.tsa_serial_hex), meta.gen_time),
        Ok(TimestampVerification::Invalid { failure_kind }) => {
            tracing::warn!(
                period = period.as_str(),
                failure_kind = failure_kind.as_str(),
                "obtained timestamp token failed self-verification"
            );
            (None, None)
        }
        Err(error) => {
            tracing::warn!(period = period.as_str(), error = %error, "self-verification of obtained token errored");
            (None, None)
        }
    };

    Ok(TimestampingSendOutput {
        period: period.as_str().to_owned(),
        digest_hash: signed_digest.digest_hash.to_hex(),
        provider_kind,
        archive_object_key: object_key.as_str().to_owned(),
        timestamp_token_hash: token_hash_hex,
        tsa_serial,
        gen_time,
    })
}

#[derive(Debug, Serialize)]
struct TimestampingVerifyOutput {
    period: String,
    object_key: String,
    verify_result: String,
    provider_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tsa_serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gen_time: Option<String>,
}

async fn run_verify_command(
    config: &AppConfig,
    period: MonthlyDigestPeriod,
) -> Result<TimestampingVerifyOutput, TimestampingCliError> {
    let supabase_client = build_supabase_client(config)?;
    let input = VerifyMonthlyDigestInput {
        period: period.clone(),
        request_id: RequestId::generate()
            .map_err(|error| TimestampingCliError::Config(error.to_string()))?,
    };
    let signed_digest = verify_monthly_digest(&supabase_client, &input)
        .await
        .map_err(|error| TimestampingCliError::VerifyDigestFailed(error.to_string()))?;

    let provider = build_provider(config)?;
    let provider_kind = provider.kind_label().to_owned();

    let backend = build_backend(config)?;
    let object_key = ArchiveObjectKey::for_timestamping_token(&period)
        .map_err(|error| TimestampingCliError::Config(error.to_string()))?;

    let stored = backend
        .get_opaque_object(&object_key)
        .await
        .map_err(|error| TimestampingCliError::Config(error.to_string()))?;

    let (verify_result, incident_code, tsa_serial, gen_time): (
        &'static str,
        Option<&'static str>,
        Option<String>,
        Option<String>,
    ) = match stored {
        None => (
            "not_found",
            Some("digest_timestamping_verify_not_found"),
            None,
            None,
        ),
        Some(bytes) => match TimestampingToken::new(bytes) {
            Err(_) => (
                "invalid",
                Some("digest_timestamping_verify_invalid"),
                None,
                None,
            ),
            Ok(token) => match provider
                .verify_timestamp(&token, &signed_digest.digest_hash)
                .await
            {
                Ok(TimestampVerification::Valid(meta)) => {
                    let token_hash = TimestampingTokenHash::from_token(&token);
                    match verify_timestamp_ledger_binding(
                        &supabase_client,
                        &signed_digest,
                        token_hash,
                    )
                    .await
                    {
                        Ok(true) => ("valid", None, Some(meta.tsa_serial_hex), meta.gen_time),
                        Ok(false) => (
                            "invalid",
                            Some("digest_timestamping_verify_invalid"),
                            None,
                            None,
                        ),
                        Err(_) => (
                            "error",
                            Some("digest_timestamping_verify_failed"),
                            None,
                            None,
                        ),
                    }
                }
                Ok(TimestampVerification::Invalid { failure_kind }) => {
                    tracing::warn!(
                        period = period.as_str(),
                        failure_kind = failure_kind.as_str(),
                        "stored timestamp token failed verification"
                    );
                    (
                        "invalid",
                        Some("digest_timestamping_verify_invalid"),
                        None,
                        None,
                    )
                }
                Err(error) => {
                    tracing::error!(period = period.as_str(), error = %error, "timestamp verify backend error");
                    (
                        "error",
                        Some("digest_timestamping_verify_failed"),
                        None,
                        None,
                    )
                }
            },
        },
    };

    if let Some(code) = incident_code {
        record_timestamping_verify_incident(config, supabase_client.clone(), &period, code).await;
    }

    Ok(TimestampingVerifyOutput {
        period: period.as_str().to_owned(),
        object_key: object_key.as_str().to_owned(),
        verify_result: verify_result.to_owned(),
        provider_kind,
        tsa_serial,
        gen_time,
    })
}

/// 既存の読み取り専用 RPC で、保存 token を同じ月の署名済み ledger 記録に結び付ける。
/// DB の検索結果の完全性と公開鍵レジストリは既存の監査モデルに従う。
/// これは TSA 証明書チェーンや CMS 署名の検証ではない。
async fn verify_timestamp_ledger_binding(
    client: &SupabaseClient,
    digest: &SignedMonthlyDigest,
    token_hash: TimestampingTokenHash,
) -> Result<bool, TimestampingCliError> {
    let failure =
        || TimestampingCliError::VerifyDigestFailed("timestamping ledger lookup failed".to_owned());
    let first = digest
        .end_sequence_no
        .as_i64()
        .map_err(|_| failure())?
        .checked_add(1)
        .ok_or_else(failure)?;
    let mut end = i64::try_from(
        client
            .fetch_ledger_chain_head()
            .await
            .map_err(|_| failure())?
            .last_sequence_no(),
    )
    .map_err(|_| failure())?;
    let mut found = false;
    // 固定した上限から降順 keyset pagination。新規 append で検索範囲を動かさない。
    while end >= first {
        let rows = client
            .fetch_audit_ui_ledger_entries(AuditUiLedgerEntriesParams {
                p_limit: 100,
                p_offset: 0,
                p_start_sequence_no: Some(first),
                p_end_sequence_no: Some(end),
                p_entry_type: Some(LedgerEntryType::DigestTimestamped),
                p_result: Some("success".to_owned()),
            })
            .await
            .map_err(|_| failure())?;
        if rows.is_empty() {
            break;
        }
        if rows.len() > 100 {
            return Ok(false);
        }
        for candidate in rows {
            if candidate.sequence_no < first
                || candidate.sequence_no > end
                || candidate.entry_type != "digest_timestamped"
                || candidate.result != "success"
            {
                return Ok(false);
            }
            end = candidate.sequence_no - 1;
            let Some(month) = candidate
                .payload
                .get("target_year_month")
                .and_then(|value| value.as_str())
            else {
                return Ok(false);
            };
            if MonthlyDigestPeriod::parse(month).is_err() {
                return Ok(false);
            }
            if month != digest.period.as_str() {
                continue;
            }
            let sequence =
                LedgerSequenceNo::from_i64(candidate.sequence_no).map_err(|_| failure())?;
            let materials = client
                .export_ledger_verification_materials(sequence, sequence)
                .await
                .map_err(|_| failure())?;
            let [material] = materials.as_slice() else {
                return Ok(false);
            };
            if !matches_timestamp_ledger_record(&candidate, material, digest, token_hash) {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(found)
}

fn matches_timestamp_ledger_record(
    candidate: &AuditUiLedgerEntryRow,
    material: &LedgerVerificationMaterialRow,
    digest: &SignedMonthlyDigest,
    token_hash: TimestampingTokenHash,
) -> bool {
    let Ok(entry) = material.try_restore_signed_ledger_entry() else {
        return false;
    };
    let Ok(Some(key)) = material.try_restore_verifying_key() else {
        return false;
    };
    if LedgerEntryId::parse(&candidate.ledger_entry_id)
        .ok()
        .as_ref()
        != Some(entry.ledger_entry_id())
        || LedgerSequenceNo::from_i64(candidate.sequence_no).ok() != Some(entry.sequence_no())
        || LedgerHash::from_bytea_hex(&candidate.entry_hash).ok() != Some(entry.entry_hash())
        || entry.sequence_no() <= digest.end_sequence_no
        || entry.entry_type() != LedgerEntryType::DigestTimestamped
        || entry.result() != LedgerResult::Success
        || entry.recompute_entry_hash() != entry.entry_hash()
        || entry.verify_signature(&key).is_err()
    {
        return false;
    }
    let expected_payload = serde_json::json!({
        "target_year_month": digest.period.as_str(),
        "digest_hash": digest.digest_hash.to_hex(),
        "timestamp_token_hash": token_hash.to_hex(),
    });
    entry.payload().as_value() == expected_payload && candidate.payload == expected_payload
}

/// `RequestTimestampingError` を CLI エラーへ変換する（error code のみ、秘密を含まない）。
fn map_request_error(error: RequestTimestampingError) -> TimestampingCliError {
    TimestampingCliError::RequestFailed(error.as_error_code().to_owned())
}

/// `MIPSORCU_TIMESTAMPING_PROVIDER` に従って provider を構築する。
///
/// 値は必須（誤って production digest を dummy provider へ送らないため）。
/// rfc3161 の場合 TSA URL と独立 CA 証明書の設定を必須とし、credential は
/// `SecretString` に閉じる。
pub(crate) fn build_provider(
    config: &AppConfig,
) -> Result<AnyTimestampingProvider, TimestampingCliError> {
    let provider_kind = std::env::var(ENV_PROVIDER)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());

    match provider_kind.as_deref() {
        Some(PROVIDER_LOCAL_DUMMY) => Ok(AnyTimestampingProvider::LocalDummy(
            InMemoryTimestampingService::new(),
        )),
        Some(PROVIDER_RFC3161) => {
            let urls = parse_tsa_urls()?;
            let credentials = parse_tsa_credentials()?;
            let trust = load_tsa_trust_anchors()?;
            let http_client = crate::server::config::build_outbound_http_client(config)
                .map_err(|error| TimestampingCliError::Config(error.to_string()))?;
            let backends = urls
                .into_iter()
                .map(|url| {
                    Rfc3161TimestampingService::new(
                        http_client.clone(),
                        url,
                        credentials.clone(),
                        trust.clone(),
                    )
                })
                .collect::<Vec<_>>();
            Ok(AnyTimestampingProvider::Rfc3161(
                RetryingTimestampingService::new(backends, TimestampingRetryPolicy::default()),
            ))
        }
        Some(other) => Err(TimestampingCliError::Config(format!(
            "{ENV_PROVIDER} has unsupported value '{other}' (expected '{PROVIDER_LOCAL_DUMMY}' or '{PROVIDER_RFC3161}')"
        ))),
        None => Err(TimestampingCliError::Config(format!(
            "{ENV_PROVIDER} must be set to '{PROVIDER_LOCAL_DUMMY}' or '{PROVIDER_RFC3161}'"
        ))),
    }
}

/// Recovery intentionally does not construct a timestamp-request provider or
/// read credentials. It only uses the independent operator CA set.
pub(crate) fn build_recovery_verifier() -> Option<crate::timestamping::rfc3161::TsaRecoveryVerifier>
{
    if std::env::var(ENV_PROVIDER).ok()?.trim() != PROVIDER_RFC3161 {
        return None;
    }
    Some(crate::timestamping::rfc3161::TsaRecoveryVerifier::new(
        load_tsa_trust_anchors().ok()?,
    ))
}

/// `MIPSORCU_TSA_URL`（`,` 区切り）から fallback 順の URL 列を取り出す。
fn parse_tsa_urls() -> Result<Vec<String>, TimestampingCliError> {
    let raw = std::env::var(ENV_TSA_URL)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            TimestampingCliError::Config(format!(
                "{ENV_TSA_URL} must be set for the rfc3161 provider"
            ))
        })?;
    let urls = raw
        .split(',')
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
        .collect::<Vec<_>>();
    if urls.is_empty() {
        return Err(TimestampingCliError::Config(format!(
            "{ENV_TSA_URL} did not contain any non-empty TSA URL"
        )));
    }
    Ok(urls)
}

/// 運用者が独立に用意した DER CA 証明書だけを trust anchor にする。
fn load_tsa_trust_anchors() -> Result<TsaTrustStore, TimestampingCliError> {
    use crate::timestamping::cms_verify::{MAX_CERTIFICATE_BYTES, MAX_TRUST_ANCHORS};
    use std::io::Read as _;

    let invalid = || {
        TimestampingCliError::Config(format!(
            "{ENV_TSA_TRUST_ANCHORS} must name 1 to {MAX_TRUST_ANCHORS} valid DER CA certificate files"
        ))
    };
    let raw = std::env::var(ENV_TSA_TRUST_ANCHORS).map_err(|_| invalid())?;
    let paths = raw.split(',').map(str::trim).collect::<Vec<_>>();
    if paths.is_empty()
        || paths.len() > MAX_TRUST_ANCHORS
        || paths.iter().any(|path| path.is_empty())
    {
        return Err(invalid());
    }
    let mut certificates = Vec::with_capacity(paths.len());
    for path in paths {
        // Check before opening to reject an accidentally configured FIFO/device.
        if !std::fs::metadata(path).map_err(|_| invalid())?.is_file() {
            return Err(invalid());
        }
        let file = std::fs::File::open(path).map_err(|_| invalid())?;
        if !file.metadata().map_err(|_| invalid())?.is_file() {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take((MAX_CERTIFICATE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        certificates.push(bytes);
    }
    TsaTrustStore::from_der_certificates(certificates).map_err(|_| invalid())
}

/// 任意の TSA Basic 認証 credential を読む。password は `SecretString` に閉じる。
fn parse_tsa_credentials() -> Result<Option<TsaCredentials>, TimestampingCliError> {
    let username = std::env::var(ENV_TSA_USERNAME)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let password = std::env::var(ENV_TSA_PASSWORD)
        .ok()
        .filter(|value| !value.is_empty());

    match (username, password) {
        (Some(username), Some(password)) => {
            let secret = SecretString::new(password).map_err(|error| {
                TimestampingCliError::Config(format!("{ENV_TSA_PASSWORD}: {error}"))
            })?;
            Ok(Some(TsaCredentials::new(username, secret)))
        }
        (None, None) => Ok(None),
        _ => Err(TimestampingCliError::Config(format!(
            "{ENV_TSA_USERNAME} and {ENV_TSA_PASSWORD} must be set together or not at all"
        ))),
    }
}

/// timestamping verify 失敗（未検出・無効・backend エラー）を incident として記録する。
/// 新規 audit action は追加せず、既存 `incident_detected` 経路を再利用する（archive と同方針）。
async fn record_timestamping_verify_incident(
    config: &AppConfig,
    supabase_client: Arc<SupabaseClient>,
    period: &MonthlyDigestPeriod,
    error_code: &str,
) {
    let Some(input) =
        digest_timestamping_incident_input("digest_timestamping_verify", error_code, period)
    else {
        return;
    };

    let ledger_appender = config.ledger_appender(supabase_client.clone());
    let incident_recorder = IncidentRecorder::new(supabase_client, ledger_appender, "none");

    match incident_recorder.record(input).await {
        Ok(result) => {
            tracing::info!(
                period = period.as_str(),
                error_code,
                notification_result = result.notification_result.as_str(),
                suppressed = result.suppressed,
                "timestamping verify incident recorded"
            );
        }
        Err(record_error) => {
            tracing::error!(
                period = period.as_str(),
                error_code,
                error = %record_error,
                "timestamping verify incident recording failed"
            );
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/timestamping/tests.rs"]
mod tests;
