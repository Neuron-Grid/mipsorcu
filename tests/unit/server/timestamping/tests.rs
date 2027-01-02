use super::*;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn period(value: &str) -> MonthlyDigestPeriod {
    MonthlyDigestPeriod::parse(value).expect("valid period")
}

fn usage_message(result: Result<ParsedTimestampingArgs, TimestampingCliError>) -> String {
    match result {
        Err(TimestampingCliError::Usage(message)) => message,
        other => panic!("expected Usage error, got {other:?}"),
    }
}

#[test]
fn parses_send_with_period_and_json() {
    let parsed =
        parse_timestamping_args(&args(&["send", "--month", "2025-01", "--format", "json"]))
            .expect("valid args");

    assert_eq!(
        parsed,
        ParsedTimestampingArgs {
            command: TimestampingCommand::Send {
                period: period("2025-01")
            }
        }
    );
}

#[test]
fn parses_verify_with_period_and_json() {
    let parsed =
        parse_timestamping_args(&args(&["verify", "--month", "2025-01", "--format", "json"]))
            .expect("valid args");

    assert_eq!(
        parsed,
        ParsedTimestampingArgs {
            command: TimestampingCommand::Verify {
                period: period("2025-01")
            }
        }
    );
}

#[test]
fn flag_order_is_independent() {
    let parsed =
        parse_timestamping_args(&args(&["--format", "json", "send", "--month", "2025-01"]))
            .expect("valid args");

    assert_eq!(
        parsed,
        ParsedTimestampingArgs {
            command: TimestampingCommand::Send {
                period: period("2025-01")
            }
        }
    );
}

#[test]
fn empty_args_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&[])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn duplicate_subcommand_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&[
            "send", "verify", "--month", "2025-01", "--format", "json"
        ])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn month_without_value_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--month"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn month_followed_by_flag_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--month", "--format", "json"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn unknown_flag_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--bogus", "--format", "json"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn missing_format_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--month", "2025-01"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn non_json_format_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--month", "2025-01", "--format", "yaml"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn send_without_month_is_usage_error() {
    assert!(matches!(
        parse_timestamping_args(&args(&["send", "--format", "json"])),
        Err(TimestampingCliError::Usage(_))
    ));
}

#[test]
fn invalid_month_reports_invalid_message() {
    let message = usage_message(parse_timestamping_args(&args(&[
        "send",
        "--month",
        "not-a-month",
        "--format",
        "json",
    ])));

    assert!(
        message.contains("invalid --month"),
        "expected invalid --month message, got: {message}"
    );
}

#[test]
fn format_check_precedes_month_parse() {
    let message = usage_message(parse_timestamping_args(&args(&[
        "send",
        "--month",
        "not-a-month",
        "--format",
        "yaml",
    ])));

    assert!(
        !message.contains("invalid --month"),
        "format error must take precedence over month parse, got: {message}"
    );
    assert_eq!(message, usage());
}

#[tokio::test]
async fn persisted_token_requires_matching_signed_ledger_record() {
    assert_persisted_token_requires_matching_signed_ledger_record(false).await;
}

#[tokio::test]
async fn legacy_timestamp_record_without_source_event_id_remains_verifiable() {
    assert_persisted_token_requires_matching_signed_ledger_record(true).await;
}

async fn assert_persisted_token_requires_matching_signed_ledger_record(legacy: bool) {
    use crate::audit::AuditEventId;
    use crate::ledger::{
        DigestHash, LedgerEntryDraft, LedgerEntryDraftParts, LedgerPayload, LedgerSignature,
        LedgerSignatureKeyVersion, LedgerSigningKey, build_monthly_digest_canonical_form,
    };
    let period = period("2026-05");
    let sequence = LedgerSequenceNo::new(1).expect("sequence");
    let key_version = LedgerSignatureKeyVersion::new(1).expect("version");
    let generated_at = SourceEventAt::parse("2026-06-01T00:00:00Z").expect("time");
    let canonical = build_monthly_digest_canonical_form(
        &period,
        sequence,
        sequence,
        LedgerHash::genesis(),
        LedgerHash::genesis(),
        1,
        &generated_at,
        key_version,
    )
    .expect("digest form");
    let digest = SignedMonthlyDigest {
        period,
        start_sequence_no: sequence,
        end_sequence_no: sequence,
        start_entry_hash: LedgerHash::genesis(),
        end_entry_hash: LedgerHash::genesis(),
        entry_count: 1,
        digest_generated_at: generated_at.clone(),
        signature_key_version: key_version,
        digest_hash: DigestHash::from_canonical_bytes(&canonical),
        canonical_bytes: canonical,
        sbc_signature: LedgerSignature::from_bytes(&[0; 64]).expect("signature shape"),
    };
    let token = TimestampingToken::new(vec![1, 2, 3]).expect("token");
    let token_hash = TimestampingTokenHash::from_token(&token);
    let payload = serde_json::json!({
        "target_year_month": digest.period.as_str(),
        "digest_hash": digest.digest_hash.to_hex(),
        "timestamp_token_hash": token_hash.to_hex(),
    });
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).expect("test signing key randomness");
    let key = LedgerSigningKey::from_secret_key_bytes(key_version, secret.as_ref()).expect("key");
    let signed = LedgerEntryDraft::new(LedgerEntryDraftParts {
        ledger_entry_id: LedgerEntryId::generate().expect("id"),
        sequence_no: LedgerSequenceNo::new(2).expect("sequence"),
        entry_type: LedgerEntryType::DigestTimestamped,
        source_event_at: generated_at.clone(),
        request_id: RequestId::generate().expect("request"),
        source_event_id: (!legacy).then(|| AuditEventId::generate().expect("audit id")),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload: LedgerPayload::new(LedgerEntryType::DigestTimestamped, payload.clone())
            .expect("payload"),
        previous_entry_hash: LedgerHash::genesis(),
        signature_key_version: key_version,
    })
    .expect("draft")
    .sign(&key)
    .expect("sign");
    let candidate = AuditUiLedgerEntryRow {
        ledger_entry_id: signed.ledger_entry_id().as_canonical_string(),
        sequence_no: 2,
        entry_type: "digest_timestamped".to_owned(),
        source_event_at: generated_at.as_str().to_owned(),
        request_id: signed.request_id().as_canonical_string(),
        source_event_id: signed
            .source_event_id()
            .map(AuditEventId::as_canonical_string),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: "success".to_owned(),
        error_code: None,
        payload,
        canonicalization_version: 1,
        previous_entry_hash: signed.previous_entry_hash().to_bytea_hex(),
        entry_hash: signed.entry_hash().to_bytea_hex(),
        hash_algorithm: "sha3-256".to_owned(),
        signature: signed.signature().to_bytea_hex(),
        signature_algorithm: "ed25519".to_owned(),
        signature_key_version: 1,
        created_at: generated_at.as_str().to_owned(),
    };
    let row = LedgerVerificationMaterialRow {
        ledger_entry_id: signed.ledger_entry_id().clone(),
        sequence_no: signed.sequence_no(),
        entry_hash: signed.entry_hash(),
        previous_entry_hash: signed.previous_entry_hash(),
        signature: signed.signature(),
        signature_key_version: key_version,
        entry_type: candidate.entry_type.clone(),
        source_event_at: candidate.source_event_at.clone(),
        request_id: candidate.request_id.clone(),
        source_event_id: candidate.source_event_id.clone(),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: candidate.result.clone(),
        error_code: None,
        payload: candidate.payload.clone(),
        canonicalization_version: 1,
        hash_algorithm: candidate.hash_algorithm.clone(),
        signature_algorithm: candidate.signature_algorithm.clone(),
        pk_key_version: Some(1),
        pk_public_key: Some(format!(
            "\\x{}",
            hex::encode(key.verification_key().as_bytes())
        )),
        pk_algorithm: Some("ed25519".to_owned()),
        pk_status: Some("active".to_owned()),
    };
    assert!(matches_timestamp_ledger_record(
        &candidate, &row, &digest, token_hash
    ));
    let other = TimestampingTokenHash::from_token(&TimestampingToken::new(vec![4]).expect("token"));
    assert!(!matches_timestamp_ledger_record(
        &candidate, &row, &digest, other
    ));
    let mut tampered = row.clone();
    tampered.signature = LedgerSignature::from_bytes(&[0; 64]).expect("signature shape");
    assert!(!matches_timestamp_ledger_record(
        &candidate, &tampered, &digest, token_hash
    ));
    let mut missing_key = row.clone();
    missing_key.pk_public_key = None;
    assert!(!matches_timestamp_ledger_record(
        &candidate,
        &missing_key,
        &digest,
        token_hash
    ));
    let mut different_candidate = candidate.clone();
    different_candidate.sequence_no = 3;
    assert!(!matches_timestamp_ledger_record(
        &different_candidate,
        &row,
        &digest,
        token_hash
    ));
    let mut wrong_payload = row.clone();
    wrong_payload.payload["timestamp_token_hash"] = serde_json::json!(other.to_hex());
    assert!(!matches_timestamp_ledger_record(
        &candidate,
        &wrong_payload,
        &digest,
        token_hash
    ));

    // Exercise the real lookup path, including exact sequence export and rejection of missing evidence.
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let client = SupabaseClient::new(
        reqwest::Client::new(),
        server.uri(),
        "synthetic-service",
        "synthetic-public",
    );
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                "last_sequence_no": 2, "last_entry_hash": candidate.entry_hash,
            }])),
        )
        .mount(&server)
        .await;
    let mut exported = serde_json::to_value(&candidate).expect("candidate JSON");
    let object = exported.as_object_mut().expect("object");
    object.remove("created_at");
    for (name, value) in [
        ("pk_key_version", serde_json::json!(row.pk_key_version)),
        ("pk_public_key", serde_json::json!(row.pk_public_key)),
        ("pk_algorithm", serde_json::json!(row.pk_algorithm)),
        ("pk_status", serde_json::json!(row.pk_status)),
    ] {
        object.insert(name.to_owned(), value);
    }
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_audit_ui_ledger_entries"))
        .respond_with(ResponseTemplate::new(200).set_body_json([&candidate]))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_export_ledger_verification_materials",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json([exported]))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        verify_timestamp_ledger_binding(&client, &digest, token_hash)
            .await
            .expect("lookup")
    );
    // A query that successfully returns no evidence must not report validation success.
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!([{
                "last_sequence_no": 2, "last_entry_hash": candidate.entry_hash,
            }])),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_audit_ui_ledger_entries"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        !verify_timestamp_ledger_binding(&client, &digest, token_hash)
            .await
            .expect("lookup")
    );
}
