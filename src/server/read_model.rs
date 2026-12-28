use crate::aad::AadV1;
use crate::auth::{RawJwt, VerifiedJwtClaims};
use crate::crypto::ALGORITHM_XCHACHA20_POLY1305;
use crate::read::{DecryptCurrentSecretVersionInput, DecryptCurrentSecretVersionInputParts};
use crate::server::errors::ApiError;
use crate::server::state::AppState;
use crate::server::supabase::SupabaseRpcError;
use crate::types::supabase::{
    RestoreTestSampleRow, SecretAliasResolveRow, SecretVersionReadRow, SecretVersionWriteStateRow,
};
use crate::types::{
    Ciphertext, Classification, CreatedAt, EncryptedDataKey, KekAlgorithm, KekVersion, KeyVersion,
    Nonce, OwnerUserId, SecretAliasId, SecretId, SecretRef, SecretVersion, SecretVersionId,
    WrappedDek,
};
use crate::write::CurrentSecretVersionState;
use crate::{compute_lookup_fingerprint, decrypt_alias_row};

pub enum FetchCurrentSecretVersionError {
    Upstream(SupabaseRpcError),
    Api(ApiError),
}

impl From<FetchCurrentSecretVersionError> for ApiError {
    fn from(error: FetchCurrentSecretVersionError) -> Self {
        match error {
            FetchCurrentSecretVersionError::Upstream(error) => Self::from(error),
            FetchCurrentSecretVersionError::Api(error) => error,
        }
    }
}

pub enum ResolveSecretRefError {
    Upstream(SupabaseRpcError),
    Api(ApiError),
}

impl From<ResolveSecretRefError> for ApiError {
    fn from(error: ResolveSecretRefError) -> Self {
        match error {
            ResolveSecretRefError::Upstream(error) => Self::from(error),
            ResolveSecretRefError::Api(error) => error,
        }
    }
}

pub struct PreparedDecryptRow {
    secret_id: SecretId,
    secret_version_id: SecretVersionId,
    version: SecretVersion,
    owner_user_id: OwnerUserId,
    classification: Classification,
    created_at: CreatedAt,
    key_version: KeyVersion,
    encrypted_data_key: Option<EncryptedDataKey>,
    wrapped_dek: Option<WrappedDek>,
    dek_wrap_algorithm: Option<KekAlgorithm>,
    nonce_or_iv: Nonce,
    ciphertext: Ciphertext,
    aad_context: serde_json::Value,
}

pub struct PreparedCurrentSecretWriteState {
    secret_id: SecretId,
    version: SecretVersion,
    owner_user_id: OwnerUserId,
    classification: Classification,
}

struct PreparedCurrentSecretWriteStateParts {
    secret_id: String,
    version: i32,
    owner_user_id: String,
    classification: String,
}

struct PreparedDecryptRowParts {
    secret_id: String,
    secret_version_id: String,
    version: i32,
    owner_user_id: String,
    classification: String,
    created_at: String,
    key_version: i32,
    encrypted_data_key: Option<String>,
    wrapped_dek: Option<String>,
    dek_wrap_algorithm: Option<String>,
    kek_version: Option<i32>,
    nonce_or_iv: String,
    ciphertext: String,
    aad_context: serde_json::Value,
}

struct ReadModelMessages {
    secret_id_invalid: &'static str,
    version_invalid: &'static str,
    owner_user_id_invalid: &'static str,
    classification_invalid: &'static str,
    created_at_invalid: &'static str,
    key_version_invalid: &'static str,
    encrypted_data_key_invalid: &'static str,
    wrapped_dek_invalid: &'static str,
    dek_wrap_algorithm_invalid: &'static str,
    kek_version_invalid: &'static str,
    nonce_or_iv_invalid: &'static str,
    ciphertext_invalid: &'static str,
}

impl PreparedDecryptRow {
    pub fn secret_id(&self) -> &SecretId {
        &self.secret_id
    }

    pub fn secret_version_id(&self) -> &SecretVersionId {
        &self.secret_version_id
    }

    pub fn version(&self) -> SecretVersion {
        self.version
    }

    pub fn owner_user_id(&self) -> &OwnerUserId {
        &self.owner_user_id
    }

    pub fn key_version(&self) -> KeyVersion {
        self.key_version
    }

    pub fn into_decrypt_input(self, claims: VerifiedJwtClaims) -> DecryptCurrentSecretVersionInput {
        DecryptCurrentSecretVersionInput::new(DecryptCurrentSecretVersionInputParts {
            claims,
            secret_id: self.secret_id,
            version: self.version,
            current_version: self.version,
            owner_user_id: self.owner_user_id,
            classification: self.classification,
            created_at: self.created_at,
            key_version: self.key_version,
            encrypted_data_key: self.encrypted_data_key,
            wrapped_dek: self.wrapped_dek,
            dek_wrap_algorithm: self.dek_wrap_algorithm,
            nonce_or_iv: self.nonce_or_iv,
            ciphertext: self.ciphertext,
            aad_context: self.aad_context,
        })
    }
}

impl PreparedCurrentSecretWriteState {
    pub fn owner_user_id(&self) -> &OwnerUserId {
        &self.owner_user_id
    }

    pub fn into_current_secret_version_state(self) -> CurrentSecretVersionState {
        CurrentSecretVersionState::from_metadata(
            self.secret_id,
            self.version,
            self.owner_user_id,
            self.classification,
        )
    }
}

pub async fn fetch_current_secret_version(
    state: &AppState,
    secret_id: &SecretId,
    raw_jwt: &RawJwt,
) -> Result<PreparedDecryptRow, FetchCurrentSecretVersionError> {
    let rows = state
        .supabase_client
        .fetch_current_secret_version_for_user(secret_id, raw_jwt)
        .await
        .map_err(FetchCurrentSecretVersionError::Upstream)?;

    validate_requested_secret_rows(secret_id, rows.iter().map(|row| row.secret_id.as_str()))
        .and_then(|()| select_single_current_secret_version_row(rows))
        .and_then(parse_decrypt_row)
        .map_err(FetchCurrentSecretVersionError::Api)
}

pub async fn fetch_current_secret_write_state(
    state: &AppState,
    secret_id: &SecretId,
    raw_jwt: &RawJwt,
) -> Result<PreparedCurrentSecretWriteState, FetchCurrentSecretVersionError> {
    let rows = state
        .supabase_client
        .fetch_current_secret_write_state_for_user(secret_id, raw_jwt)
        .await
        .map_err(FetchCurrentSecretVersionError::Upstream)?;

    validate_requested_secret_rows(secret_id, rows.iter().map(|row| row.secret_id.as_str()))
        .and_then(|()| select_single_current_secret_write_state_row(rows))
        .and_then(parse_current_secret_write_state)
        .map_err(FetchCurrentSecretVersionError::Api)
}

// The DB query is filtered by secret_id. Even an internally valid row for another
// secret must never be used for decrypt, write preparation or alias authorization.
fn validate_requested_secret_rows<'a>(
    requested: &SecretId,
    row_ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), ApiError> {
    for row_id in row_ids {
        let actual = SecretId::parse(row_id)
            .map_err(|_| ApiError::DbIntegrityViolation("secret_id is invalid".to_owned()))?;
        if &actual != requested {
            return Err(ApiError::DbIntegrityViolation(
                "secret_id does not match the requested secret".to_owned(),
            ));
        }
    }
    Ok(())
}

pub async fn resolve_secret_ref(
    state: &AppState,
    secret_ref: SecretRef,
    owner_user_id: &OwnerUserId,
) -> Result<SecretId, ResolveSecretRefError> {
    match secret_ref {
        SecretRef::Id(secret_id) => Ok(secret_id),
        SecretRef::Alias(alias) => {
            let fingerprint =
                compute_lookup_fingerprint(&state.alias_fingerprint_key, owner_user_id, &alias)
                    .map_err(|error| {
                        ResolveSecretRefError::Api(ApiError::InternalError(error.to_string()))
                    })?;
            let row = state
                .supabase_client
                .call_resolve_secret_alias(owner_user_id, &fingerprint)
                .await
                .map_err(ResolveSecretRefError::Upstream)?
                .ok_or_else(|| {
                    ResolveSecretRefError::Api(ApiError::NotFound("secret not found".to_owned()))
                })?;

            parse_resolved_secret_alias_row(state, owner_user_id.clone(), row, &alias)
                .map_err(ResolveSecretRefError::Api)
        }
    }
}

fn parse_current_secret_write_state(
    row: SecretVersionWriteStateRow,
) -> Result<PreparedCurrentSecretWriteState, ApiError> {
    validate_write_state_row_invariants(&row)?;

    build_current_secret_write_state(PreparedCurrentSecretWriteStateParts {
        secret_id: row.secret_id,
        version: row.version,
        owner_user_id: row.secrets.owner_user_id,
        classification: row.classification,
    })
}

fn parse_resolved_secret_alias_row(
    state: &AppState,
    owner_user_id: OwnerUserId,
    row: SecretAliasResolveRow,
    requested_alias: &crate::NormalizedAlias,
) -> Result<SecretId, ApiError> {
    let ciphertext = decode_bytea(&row.alias_ciphertext).map_err(|_| {
        ApiError::DbIntegrityViolation("secret alias ciphertext is invalid".to_owned())
    })?;
    let nonce = decode_bytea(&row.alias_nonce)
        .map_err(|_| ApiError::DbIntegrityViolation("secret alias nonce is invalid".to_owned()))?;
    let secret_alias_id = SecretAliasId::parse(&row.id)
        .map_err(|_| ApiError::DbIntegrityViolation("secret alias id is invalid".to_owned()))?;
    let secret_id = SecretId::parse(&row.secret_id).map_err(|_| {
        ApiError::DbIntegrityViolation("secret alias secret_id is invalid".to_owned())
    })?;
    let alias_key_version =
        parse_key_version(row.alias_key_version, "secret alias key_version is invalid")?;
    let ciphertext = Ciphertext::new(ciphertext).map_err(|_| {
        ApiError::DbIntegrityViolation("secret alias ciphertext is invalid".to_owned())
    })?;
    let nonce = Nonce::parse(&nonce)
        .map_err(|_| ApiError::DbIntegrityViolation("secret alias nonce is invalid".to_owned()))?;
    let decrypted = decrypt_alias_row(
        &state.alias_encryption_key,
        secret_alias_id,
        secret_id.clone(),
        owner_user_id,
        alias_key_version,
        &ciphertext,
        &nonce,
        &row.aad_context,
    )
    .map_err(|_| {
        ApiError::DbIntegrityViolation("secret alias encrypted material is invalid".to_owned())
    })?;

    if decrypted.alias != *requested_alias {
        return Err(ApiError::DbIntegrityViolation(
            "resolved secret alias plaintext mismatch".to_owned(),
        ));
    }

    Ok(secret_id)
}

fn parse_decrypt_row(row: SecretVersionReadRow) -> Result<PreparedDecryptRow, ApiError> {
    validate_decrypt_row_invariants(&row)?;
    build_prepared_decrypt_row(
        PreparedDecryptRowParts {
            secret_id: row.secret_id,
            secret_version_id: row.id,
            version: row.version,
            owner_user_id: row.secrets.owner_user_id,
            classification: row.classification,
            created_at: row.created_at,
            key_version: row.key_version,
            encrypted_data_key: row.encrypted_data_key,
            wrapped_dek: row.wrapped_dek,
            dek_wrap_algorithm: row.dek_wrap_algorithm,
            kek_version: row.kek_version,
            nonce_or_iv: row.nonce_or_iv,
            ciphertext: row.ciphertext,
            aad_context: row.aad_context,
        },
        ReadModelMessages {
            secret_id_invalid: "secret_id is invalid",
            version_invalid: "version is invalid",
            owner_user_id_invalid: "owner_user_id is invalid",
            classification_invalid: "secret version classification is invalid",
            created_at_invalid: "created_at is invalid",
            key_version_invalid: "key_version is invalid",
            encrypted_data_key_invalid: "encrypted_data_key is invalid",
            wrapped_dek_invalid: "wrapped_dek is invalid",
            dek_wrap_algorithm_invalid: "dek_wrap_algorithm is invalid",
            kek_version_invalid: "kek_version is invalid",
            nonce_or_iv_invalid: "nonce_or_iv is invalid",
            ciphertext_invalid: "ciphertext is invalid",
        },
    )
}

pub fn parse_restore_test_sample(
    row: RestoreTestSampleRow,
) -> Result<PreparedDecryptRow, ApiError> {
    let secret_id = SecretId::parse(&row.secret_id).map_err(|_| {
        ApiError::DbIntegrityViolation("restore test secret_id is invalid".to_owned())
    })?;
    let version = parse_secret_version(row.version, "restore test version is invalid")?;
    let classification = Classification::new(&row.classification).map_err(|_| {
        ApiError::DbIntegrityViolation("restore test classification is invalid".to_owned())
    })?;
    let created_at = CreatedAt::parse(&row.created_at).map_err(|_| {
        ApiError::DbIntegrityViolation("restore test created_at is invalid".to_owned())
    })?;
    let stored_aad = AadV1::from_stored_context(&row.aad_context).map_err(|_| {
        ApiError::DbIntegrityViolation("restore test aad_context is invalid".to_owned())
    })?;
    let owner_user_id = stored_aad.owner_user_id().clone();
    let row_aad = AadV1::from_row_metadata(
        secret_id.clone(),
        version,
        owner_user_id.clone(),
        classification.clone(),
        created_at.clone(),
    );
    let stored_bytes = stored_aad.canonical_bytes().map_err(|_| {
        ApiError::DbIntegrityViolation("restore test aad_context is invalid".to_owned())
    })?;
    let row_bytes = row_aad.canonical_bytes().map_err(|_| {
        ApiError::DbIntegrityViolation("restore test aad_context does not match row".to_owned())
    })?;

    if stored_bytes != row_bytes {
        return Err(ApiError::DbIntegrityViolation(
            "restore test aad_context does not match row".to_owned(),
        ));
    }

    build_prepared_decrypt_row(
        PreparedDecryptRowParts {
            secret_id: secret_id.as_canonical_string(),
            secret_version_id: row.id,
            version: row.version,
            owner_user_id: owner_user_id.as_canonical_string(),
            classification: row.classification,
            created_at: row.created_at,
            key_version: row.key_version,
            encrypted_data_key: row.encrypted_data_key,
            wrapped_dek: row.wrapped_dek,
            dek_wrap_algorithm: row.dek_wrap_algorithm,
            kek_version: row.kek_version,
            nonce_or_iv: row.nonce_or_iv,
            ciphertext: row.ciphertext,
            aad_context: row.aad_context,
        },
        ReadModelMessages {
            secret_id_invalid: "restore test secret_id is invalid",
            version_invalid: "restore test version is invalid",
            owner_user_id_invalid: "restore test owner_user_id is invalid",
            classification_invalid: "restore test classification is invalid",
            created_at_invalid: "restore test created_at is invalid",
            key_version_invalid: "restore test key_version is invalid",
            encrypted_data_key_invalid: "restore test encrypted_data_key is invalid",
            wrapped_dek_invalid: "restore test wrapped_dek is invalid",
            dek_wrap_algorithm_invalid: "restore test dek_wrap_algorithm is invalid",
            kek_version_invalid: "restore test kek_version is invalid",
            nonce_or_iv_invalid: "restore test nonce_or_iv is invalid",
            ciphertext_invalid: "restore test ciphertext is invalid",
        },
    )
}

fn select_single_current_secret_version_row(
    rows: Vec<SecretVersionReadRow>,
) -> Result<SecretVersionReadRow, ApiError> {
    let current_rows = rows
        .into_iter()
        .filter(|row| row.secrets.current_version_id == row.id)
        .collect::<Vec<_>>();

    match current_rows.len() {
        0 => Err(ApiError::NotFound("secret not found".to_owned())),
        1 => current_rows
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::InternalInvariantViolation("missing read row".to_owned())),
        count => Err(ApiError::InternalInvariantViolation(format!(
            "expected one current secret version row, got {count}"
        ))),
    }
}

fn select_single_current_secret_write_state_row(
    rows: Vec<SecretVersionWriteStateRow>,
) -> Result<SecretVersionWriteStateRow, ApiError> {
    let current_rows = rows
        .into_iter()
        .filter(|row| row.secrets.current_version_id == row.id)
        .collect::<Vec<_>>();

    match current_rows.len() {
        0 => Err(ApiError::NotFound("secret not found".to_owned())),
        1 => current_rows
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::InternalInvariantViolation("missing write row".to_owned())),
        count => Err(ApiError::InternalInvariantViolation(format!(
            "expected one current secret write state row, got {count}"
        ))),
    }
}

fn decode_bytea(value: &str) -> Result<Vec<u8>, ApiError> {
    let hex_value = value.strip_prefix("\\x").ok_or(ApiError::DecryptFailed)?;
    hex::decode(hex_value).map_err(|_| ApiError::DecryptFailed)
}

fn build_prepared_decrypt_row(
    parts: PreparedDecryptRowParts,
    messages: ReadModelMessages,
) -> Result<PreparedDecryptRow, ApiError> {
    let nonce_or_iv = decode_bytea(&parts.nonce_or_iv)
        .map_err(|_| ApiError::DbIntegrityViolation(messages.nonce_or_iv_invalid.to_owned()))?;
    let ciphertext = decode_bytea(&parts.ciphertext)
        .map_err(|_| ApiError::DbIntegrityViolation(messages.ciphertext_invalid.to_owned()))?;
    let key_version = parse_key_version(parts.key_version, messages.key_version_invalid)?;
    let dek_wrap_algorithm =
        parse_dek_wrap_algorithm(parts.dek_wrap_algorithm.as_deref(), &messages)?;
    let key_material = parse_decrypt_key_material(
        key_version,
        dek_wrap_algorithm,
        parts.encrypted_data_key.as_deref(),
        parts.wrapped_dek.as_deref(),
        parts.kek_version,
        &messages,
    )?;

    Ok(PreparedDecryptRow {
        secret_id: SecretId::parse(&parts.secret_id)
            .map_err(|_| ApiError::DbIntegrityViolation(messages.secret_id_invalid.to_owned()))?,
        secret_version_id: SecretVersionId::parse(&parts.secret_version_id).map_err(|_| {
            ApiError::DbIntegrityViolation("secret version id is invalid".to_owned())
        })?,
        version: parse_secret_version(parts.version, messages.version_invalid)?,
        owner_user_id: OwnerUserId::parse(&parts.owner_user_id).map_err(|_| {
            ApiError::DbIntegrityViolation(messages.owner_user_id_invalid.to_owned())
        })?,
        classification: Classification::new(&parts.classification).map_err(|_| {
            ApiError::DbIntegrityViolation(messages.classification_invalid.to_owned())
        })?,
        created_at: CreatedAt::parse(&parts.created_at)
            .map_err(|_| ApiError::DbIntegrityViolation(messages.created_at_invalid.to_owned()))?,
        key_version,
        encrypted_data_key: key_material.encrypted_data_key,
        wrapped_dek: key_material.wrapped_dek,
        dek_wrap_algorithm,
        nonce_or_iv: Nonce::parse(&nonce_or_iv)
            .map_err(|_| ApiError::DbIntegrityViolation(messages.nonce_or_iv_invalid.to_owned()))?,
        ciphertext: Ciphertext::new(ciphertext)
            .map_err(|_| ApiError::DbIntegrityViolation(messages.ciphertext_invalid.to_owned()))?,
        aad_context: parts.aad_context,
    })
}

struct ParsedDecryptKeyMaterial {
    encrypted_data_key: Option<EncryptedDataKey>,
    wrapped_dek: Option<WrappedDek>,
}

fn parse_decrypt_key_material(
    key_version: KeyVersion,
    dek_wrap_algorithm: Option<KekAlgorithm>,
    encrypted_data_key: Option<&str>,
    wrapped_dek: Option<&str>,
    kek_version: Option<i32>,
    messages: &ReadModelMessages,
) -> Result<ParsedDecryptKeyMaterial, ApiError> {
    match dek_wrap_algorithm {
        None | Some(KekAlgorithm::LegacyMasterKeyV1) => {
            let encrypted_data_key =
                parse_required_encrypted_data_key(encrypted_data_key, messages)?;

            Ok(ParsedDecryptKeyMaterial {
                encrypted_data_key: Some(encrypted_data_key),
                wrapped_dek: None,
            })
        }
        Some(KekAlgorithm::EnvvarXchachaV2) => {
            let kek_version = kek_version
                .ok_or_else(|| {
                    ApiError::DbIntegrityViolation(messages.kek_version_invalid.to_owned())
                })
                .and_then(|value| parse_kek_version(value, messages.kek_version_invalid))?;

            if KeyVersion::from(kek_version) != key_version {
                return Err(ApiError::DbIntegrityViolation(
                    messages.kek_version_invalid.to_owned(),
                ));
            }

            let wrapped_dek = parse_required_wrapped_dek(kek_version, wrapped_dek, messages)?;

            Ok(ParsedDecryptKeyMaterial {
                encrypted_data_key: None,
                wrapped_dek: Some(wrapped_dek),
            })
        }
    }
}

fn parse_required_encrypted_data_key(
    value: Option<&str>,
    messages: &ReadModelMessages,
) -> Result<EncryptedDataKey, ApiError> {
    let value = value.ok_or_else(|| {
        ApiError::DbIntegrityViolation(messages.encrypted_data_key_invalid.to_owned())
    })?;
    let bytes = decode_bytea(value).map_err(|_| {
        ApiError::DbIntegrityViolation(messages.encrypted_data_key_invalid.to_owned())
    })?;

    EncryptedDataKey::parse(&bytes)
        .map_err(|_| ApiError::DbIntegrityViolation(messages.encrypted_data_key_invalid.to_owned()))
}

fn parse_required_wrapped_dek(
    kek_version: KekVersion,
    value: Option<&str>,
    messages: &ReadModelMessages,
) -> Result<WrappedDek, ApiError> {
    let value = value
        .ok_or_else(|| ApiError::DbIntegrityViolation(messages.wrapped_dek_invalid.to_owned()))?;
    let bytes = decode_bytea(value)
        .map_err(|_| ApiError::DbIntegrityViolation(messages.wrapped_dek_invalid.to_owned()))?;

    WrappedDek::parse(kek_version, &bytes)
        .map_err(|_| ApiError::DbIntegrityViolation(messages.wrapped_dek_invalid.to_owned()))
}

fn parse_dek_wrap_algorithm(
    value: Option<&str>,
    messages: &ReadModelMessages,
) -> Result<Option<KekAlgorithm>, ApiError> {
    value
        .map(KekAlgorithm::parse)
        .transpose()
        .map_err(|_| ApiError::DbIntegrityViolation(messages.dek_wrap_algorithm_invalid.to_owned()))
}

fn build_current_secret_write_state(
    parts: PreparedCurrentSecretWriteStateParts,
) -> Result<PreparedCurrentSecretWriteState, ApiError> {
    Ok(PreparedCurrentSecretWriteState {
        secret_id: SecretId::parse(&parts.secret_id)
            .map_err(|_| ApiError::DbIntegrityViolation("secret_id is invalid".to_owned()))?,
        version: parse_secret_version(parts.version, "version is invalid")?,
        owner_user_id: OwnerUserId::parse(&parts.owner_user_id)
            .map_err(|_| ApiError::DbIntegrityViolation("owner_user_id is invalid".to_owned()))?,
        classification: Classification::new(&parts.classification).map_err(|_| {
            ApiError::DbIntegrityViolation("secret version classification is invalid".to_owned())
        })?,
    })
}

fn validate_decrypt_row_invariants(row: &SecretVersionReadRow) -> Result<(), ApiError> {
    if row.algorithm != ALGORITHM_XCHACHA20_POLY1305 {
        return Err(ApiError::DbIntegrityViolation(
            "secret version algorithm is invalid".to_owned(),
        ));
    }

    if row.secrets.current_version_id != row.id {
        return Err(ApiError::DbIntegrityViolation(
            "current_version_id does not match the selected version row".to_owned(),
        ));
    }

    if row.created_by_user_id != row.secrets.owner_user_id {
        return Err(ApiError::DbIntegrityViolation(
            "created_by_user_id does not match owner_user_id".to_owned(),
        ));
    }

    if row.classification != row.secrets.classification {
        return Err(ApiError::DbIntegrityViolation(
            "secret version classification does not match secret classification".to_owned(),
        ));
    }

    Ok(())
}

fn validate_write_state_row_invariants(row: &SecretVersionWriteStateRow) -> Result<(), ApiError> {
    if row.secrets.current_version_id != row.id {
        return Err(ApiError::DbIntegrityViolation(
            "current_version_id does not match the selected version row".to_owned(),
        ));
    }

    if row.created_by_user_id != row.secrets.owner_user_id {
        return Err(ApiError::DbIntegrityViolation(
            "created_by_user_id does not match owner_user_id".to_owned(),
        ));
    }

    if row.classification != row.secrets.classification {
        return Err(ApiError::DbIntegrityViolation(
            "secret version classification does not match secret classification".to_owned(),
        ));
    }

    if CreatedAt::parse(&row.created_at).is_err() {
        return Err(ApiError::DbIntegrityViolation(
            "created_at is invalid".to_owned(),
        ));
    }

    Ok(())
}

fn parse_secret_version(
    value: i32,
    invalid_message: &'static str,
) -> Result<SecretVersion, ApiError> {
    u32::try_from(value)
        .ok()
        .and_then(|parsed| SecretVersion::new(parsed).ok())
        .ok_or_else(|| ApiError::DbIntegrityViolation(invalid_message.to_owned()))
}

fn parse_key_version(value: i32, invalid_message: &'static str) -> Result<KeyVersion, ApiError> {
    u32::try_from(value)
        .ok()
        .and_then(|parsed| KeyVersion::new(parsed).ok())
        .ok_or_else(|| ApiError::DbIntegrityViolation(invalid_message.to_owned()))
}

fn parse_kek_version(value: i32, invalid_message: &'static str) -> Result<KekVersion, ApiError> {
    u32::try_from(value)
        .ok()
        .and_then(|parsed| KekVersion::new(parsed).ok())
        .ok_or_else(|| ApiError::DbIntegrityViolation(invalid_message.to_owned()))
}
