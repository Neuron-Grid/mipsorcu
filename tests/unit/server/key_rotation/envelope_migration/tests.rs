use super::*;
use crate::crypto::open_dispatched;
use crate::{
    DeviceId, KekVersion, MASTER_KEY_LENGTH, MasterKey, NewSecretVersionInput, Plaintext,
    prepare_new_secret_version,
};

#[test]
fn prepared_migration_row_round_trips_with_v02_open_dispatched()
-> Result<(), Box<dyn std::error::Error>> {
    let legacy_key = MasterKey::from_bytes([11u8; MASTER_KEY_LENGTH]);
    let keyring = MasterKeyRing::from_key_entries(
        KeyVersion::new(2)?,
        [
            (
                KeyVersion::new(1)?,
                MasterKey::from_bytes([11u8; MASTER_KEY_LENGTH]),
            ),
            (
                KeyVersion::new(2)?,
                MasterKey::from_bytes([12u8; MASTER_KEY_LENGTH]),
            ),
        ],
    )?;
    let plaintext_bytes = b"task-07 envelope migration round trip".to_vec();
    let legacy = prepare_new_secret_version(
        &legacy_key,
        NewSecretVersionInput::new(
            OwnerUserId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")?,
            Classification::new("confidential")?,
            DeviceId::new("sbc-device-1")?,
            CreatedAt::parse("2026-04-08T12:00:00Z")?,
            KeyVersion::new(1)?,
            Plaintext::new(plaintext_bytes.clone()),
        ),
    )?;
    let row = EnvelopeMigrationBatchRow {
        id: legacy.secret_version_id().as_canonical_string(),
        secret_id: legacy.secret_id().as_canonical_string(),
        version: i32::try_from(legacy.version().get())?,
        ciphertext: encode_bytea(legacy.ciphertext().as_bytes()),
        encrypted_data_key: encode_bytea(
            legacy
                .encrypted_data_key()
                .ok_or("legacy fixture is missing encrypted_data_key")?
                .as_bytes(),
        ),
        key_version: i32::try_from(legacy.key_version().get())?,
        algorithm: legacy.algorithm().to_owned(),
        classification: legacy.classification().as_str().to_owned(),
        nonce_or_iv: encode_bytea(legacy.nonce_or_iv().as_bytes()),
        aad_context: legacy.aad_context().clone(),
        created_at: legacy.created_at().as_rfc3339_utc()?,
        owner_user_id: legacy.owner_user_id().as_canonical_string(),
    };

    let migrated = match prepare_row(&keyring, row) {
        Ok(row) => row,
        Err(RowPreparationError::Failure(failure)) => {
            panic!("migration fixture failed with {}", failure.error_code);
        }
        Err(RowPreparationError::Fatal(error)) => return Err(Box::new(error)),
    };
    assert_eq!(migrated.dek_wrap_algorithm, "envvar-xchacha-v2");
    assert_eq!(migrated.kek_version, 2);

    let aad = AadV1::from_stored_context(legacy.aad_context())?;
    let record = SecretVersionRecord {
        secret_id: SecretId::parse(&migrated.secret_id)?,
        key_version: KeyVersion::new(migrated.kek_version)?,
        ciphertext: Ciphertext::new(decode_bytea(&migrated.ciphertext)?)?,
        nonce: Nonce::parse(&decode_bytea(&migrated.nonce_or_iv)?)?,
        encrypted_data_key: None,
        wrapped_dek: Some(crate::WrappedDek::parse(
            KekVersion::new(migrated.kek_version)?,
            &decode_bytea(&migrated.wrapped_dek)?,
        )?),
        dek_wrap_algorithm: Some(KekAlgorithm::EnvvarXchachaV2),
    };
    let opened = open_dispatched(&keyring, &record, &aad)?;
    assert_eq!(opened.as_bytes(), plaintext_bytes.as_slice());

    Ok(())
}

#[test]
fn prepare_batch_maps_pre_crypto_failures_to_safe_error_codes()
-> Result<(), Box<dyn std::error::Error>> {
    let (keyring, mut aad_mismatch_row) = migration_fixture_row()?;
    aad_mismatch_row.aad_context["classification"] = serde_json::json!("restricted");
    assert_single_failure_code(&keyring, aad_mismatch_row, "aad_context_mismatch")?;

    let (keyring, mut encrypted_data_key_row) = migration_fixture_row()?;
    encrypted_data_key_row.encrypted_data_key = "\\x00".to_owned();
    assert_single_failure_code(
        &keyring,
        encrypted_data_key_row,
        "encrypted_data_key_invalid",
    )?;

    let (keyring, mut nonce_row) = migration_fixture_row()?;
    nonce_row.nonce_or_iv = "\\x00".to_owned();
    assert_single_failure_code(&keyring, nonce_row, "nonce_invalid")?;

    let (keyring, mut decrypt_row) = migration_fixture_row()?;
    decrypt_row.ciphertext = format!("\\x{}", "ff".repeat(32));
    assert_single_failure_code(&keyring, decrypt_row, "legacy_decrypt_failed")?;

    Ok(())
}

fn assert_single_failure_code(
    keyring: &MasterKeyRing,
    row: EnvelopeMigrationBatchRow,
    expected_error_code: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let prepared = prepare_batch(keyring, vec![row])?;
    assert!(prepared.success_rows.is_empty());
    assert_eq!(prepared.failure_rows.len(), 1);
    assert_eq!(prepared.failure_rows[0].error_code, expected_error_code);

    Ok(())
}

fn migration_fixture_row()
-> Result<(MasterKeyRing, EnvelopeMigrationBatchRow), Box<dyn std::error::Error>> {
    let legacy_key = MasterKey::from_bytes([11u8; MASTER_KEY_LENGTH]);
    let keyring = MasterKeyRing::from_key_entries(
        KeyVersion::new(2)?,
        [
            (
                KeyVersion::new(1)?,
                MasterKey::from_bytes([11u8; MASTER_KEY_LENGTH]),
            ),
            (
                KeyVersion::new(2)?,
                MasterKey::from_bytes([12u8; MASTER_KEY_LENGTH]),
            ),
        ],
    )?;
    let legacy = prepare_new_secret_version(
        &legacy_key,
        NewSecretVersionInput::new(
            OwnerUserId::parse("f47ac10b-58cc-4372-a567-0e02b2c3d479")?,
            Classification::new("confidential")?,
            DeviceId::new("sbc-device-1")?,
            CreatedAt::parse("2026-04-08T12:00:00Z")?,
            KeyVersion::new(1)?,
            Plaintext::new(b"task-07 envelope migration failure mapping".to_vec()),
        ),
    )?;
    let row = EnvelopeMigrationBatchRow {
        id: legacy.secret_version_id().as_canonical_string(),
        secret_id: legacy.secret_id().as_canonical_string(),
        version: i32::try_from(legacy.version().get())?,
        ciphertext: encode_bytea(legacy.ciphertext().as_bytes()),
        encrypted_data_key: encode_bytea(
            legacy
                .encrypted_data_key()
                .ok_or("legacy fixture is missing encrypted_data_key")?
                .as_bytes(),
        ),
        key_version: i32::try_from(legacy.key_version().get())?,
        algorithm: legacy.algorithm().to_owned(),
        classification: legacy.classification().as_str().to_owned(),
        nonce_or_iv: encode_bytea(legacy.nonce_or_iv().as_bytes()),
        aad_context: legacy.aad_context().clone(),
        created_at: legacy.created_at().as_rfc3339_utc()?,
        owner_user_id: legacy.owner_user_id().as_canonical_string(),
    };

    Ok((keyring, row))
}

fn dummy_supabase_client() -> SupabaseClient {
    SupabaseClient::new(
        reqwest::Client::new(),
        "http://localhost",
        "service-role-key",
        "publishable-key",
    )
}

fn conflict_error(marker: &str) -> crate::server::supabase::SupabaseRpcError {
    crate::server::supabase::SupabaseRpcError::NonSuccessStatus {
        status: 500,
        body: format!(r#"{{"code":"40001","message":"{marker}"}}"#),
    }
}

#[test]
fn is_envelope_migration_conflict_classifies_all_40001_markers() {
    let client = dummy_supabase_client();
    let markers = [
        "envelope_migration_nonce_reuse",
        "envelope_migration_row_conflict",
        "envelope_migration_row_locked",
        "envelope_migration_failure_row_conflict",
        "envelope_migration_failure_row_locked",
    ];
    for marker in markers {
        assert!(
            client.is_envelope_migration_conflict(&conflict_error(marker)),
            "marker {marker} should classify as a retryable conflict"
        );
    }
}

#[test]
fn is_envelope_migration_conflict_ignores_unrelated_errors() {
    let client = dummy_supabase_client();

    let unrelated = crate::server::supabase::SupabaseRpcError::NonSuccessStatus {
        status: 400,
        body: r#"{"code":"22023","message":"invalid_rpc_input"}"#.to_owned(),
    };
    assert!(!client.is_envelope_migration_conflict(&unrelated));
    assert!(
        !client.is_envelope_migration_conflict(
            &crate::server::supabase::SupabaseRpcError::EmptyResult
        )
    );
    assert!(!client.is_envelope_migration_conflict(
        &crate::server::supabase::SupabaseRpcError::InvalidResponse("boom".to_owned())
    ));
}

#[test]
fn envelope_migration_conflict_maps_to_dedicated_incident_code() {
    // retryable conflict は汎用 Supabase 失敗と区別した incident コードを返す。
    assert_eq!(
        KeyRotationCliError::EnvelopeMigrationConflict.incident_error_code(),
        Some("key_rotation_envelope_conflict")
    );
    assert_ne!(
        KeyRotationCliError::EnvelopeMigrationConflict.incident_error_code(),
        KeyRotationCliError::Supabase(crate::server::supabase::SupabaseRpcError::EmptyResult)
            .incident_error_code()
    );
}

#[tokio::test]
async fn linked_batch_receipt_is_captured_only_after_validated_apply_preserving_operator_shape() {
    use crate::ledger::{LedgerSignatureKeyVersion, LedgerSigningKey};
    use wiremock::{
        Mock, MockServer, Request, ResponseTemplate,
        matchers::{method, path},
    };
    for linked in [false, true] {
        let mock = MockServer::start().await;
        let client = Arc::new(SupabaseClient::new(
            reqwest::Client::new(),
            mock.uri(),
            "synthetic-service-role",
            "synthetic-publishable",
        ));
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).unwrap();
        let appender = LedgerAppender::new(
            client.clone(),
            LedgerSigningKey::from_secret_key_bytes(
                LedgerSignatureKeyVersion::new(1).unwrap(),
                &seed,
            )
            .unwrap(),
        );
        Mock::given(method("GET"))
            .and(path("/rest/v1/ledger_chain_state"))
            .respond_with(ResponseTemplate::new(200).set_body_json([
                json!({"last_sequence_no":0,"last_entry_hash":format!("\\x{}","00".repeat(32))}),
            ]))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_apply_envelope_migration_batch"))
            .respond_with(move |request:&Request|{
                let body:serde_json::Value=request.body_json().unwrap();
                let payload=&body["p_ledger_entry"]["p_payload"];
                assert_eq!(payload["batch_size"],1);
                assert_eq!(payload["success_count"],1);
                assert_eq!(payload["failure_count"],0);
                if linked {
                    assert_eq!(payload["job_name"],"daily_envelope_lazy_migration");
                    assert_eq!(payload["migration_batch_ordinal"],1);
                    assert_eq!(payload["scheduled_at"],"2027-01-01T04:00:00Z");
                } else {
                    assert_eq!(payload,&json!({"batch_size":1,"success_count":1,"failure_count":0}));
                }
                ResponseTemplate::new(200).set_body_json([json!({"success_count":1,"failure_count":0,"remaining_legacy_rows":0,"ledger_receipt":null})])
            }).expect(1).mount(&mock).await;
        let prepared = PreparedBatch {
            success_rows: vec![EnvelopeMigrationApplyRow {
                id: "11111111-1111-4111-8111-111111111111".into(),
                secret_id: "22222222-2222-4222-8222-222222222222".into(),
                version: 1,
                key_version: 1,
                ciphertext: "synthetic".into(),
                nonce_or_iv: "synthetic".into(),
                wrapped_dek: "synthetic".into(),
                dek_wrap_algorithm: "envvar-xchacha-v2".into(),
                kek_version: 1,
            }],
            failure_rows: vec![],
        };
        let identity = crate::types::MigrationRunIdentity::new(
            "2027-01-01T04:00:00Z".into(),
            "33333333-3333-4333-8333-333333333333".into(),
            1,
        )
        .unwrap();
        let mut totals = RunTotals {
            dry_run: false,
            selected_count: 1,
            success_count: 0,
            failure_count: 0,
            remaining_legacy_rows: 0,
            last_request_id: None,
        };
        let receipt = apply_prepared_batch(
            &client,
            &appender,
            &prepared,
            &mut totals,
            linked.then_some((&identity, 1)),
        )
        .await
        .unwrap();
        assert_eq!(totals.success_count, 1);
        assert_eq!(receipt.is_some(), linked);
        if let Some(receipt) = receipt {
            let requests = mock.received_requests().await.unwrap();
            let body: serde_json::Value = requests
                .iter()
                .find(|r| r.url.path().ends_with("rpc_apply_envelope_migration_batch"))
                .unwrap()
                .body_json()
                .unwrap();
            assert_eq!(receipt.request_id, body["p_request_id"].as_str().unwrap());
            assert_eq!(
                receipt.audit_event_id,
                body["p_audit_event_id"].as_str().unwrap()
            );
            assert_eq!(
                receipt.ledger_entry_id,
                body["p_ledger_entry"]["p_ledger_entry_id"]
                    .as_str()
                    .unwrap()
            );
            assert_eq!(
                format!("\\x{}", receipt.entry_hash),
                body["p_ledger_entry"]["p_entry_hash"].as_str().unwrap()
            );
        }
    }
}
