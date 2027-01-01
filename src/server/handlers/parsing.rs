use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::NormalizedAlias;
use crate::server::dto::{CreateSecretAliasRequest, CreateSecretRequest, RotateSecretRequest};
use crate::server::errors::ApiError;
use crate::types::{
    Classification, CreatedAt, DeviceId, Plaintext, SecretAliasId, SecretId, SecretRef,
};

#[derive(Debug)]
pub(super) struct ParsedCreateSecretRequest {
    pub(super) classification: Classification,
    pub(super) device_id: DeviceId,
    pub(super) plaintext: Plaintext,
    pub(super) created_at: CreatedAt,
}

#[derive(Debug)]
pub(super) struct ParsedRotateSecretRequest {
    pub(super) device_id: DeviceId,
    pub(super) plaintext: Plaintext,
    pub(super) created_at: CreatedAt,
}

#[derive(Debug)]
pub(super) struct ParsedCreateSecretAliasRequest {
    pub(super) alias: NormalizedAlias,
}

pub(super) fn parse_create_secret_request(
    body: CreateSecretRequest,
) -> Result<ParsedCreateSecretRequest, ApiError> {
    Ok(ParsedCreateSecretRequest {
        classification: parse_classification(&body.classification)?,
        device_id: parse_device_id(&body.device_id)?,
        plaintext: parse_hex_plaintext(&body.plaintext_hex)?,
        created_at: current_created_at()?,
    })
}

pub(super) fn parse_rotate_secret_request(
    body: RotateSecretRequest,
) -> Result<ParsedRotateSecretRequest, ApiError> {
    Ok(ParsedRotateSecretRequest {
        device_id: parse_device_id(&body.device_id)?,
        plaintext: parse_hex_plaintext(&body.plaintext_hex)?,
        created_at: current_created_at()?,
    })
}

pub(super) fn parse_create_secret_alias_request(
    body: CreateSecretAliasRequest,
) -> Result<ParsedCreateSecretAliasRequest, ApiError> {
    Ok(ParsedCreateSecretAliasRequest {
        alias: parse_new_secret_alias(&body.alias)?,
    })
}

pub(super) fn parse_secret_ref(value: &str) -> Result<SecretRef, ApiError> {
    SecretRef::parse(value).map_err(|error| ApiError::BadRequest(error.to_string()))
}

pub(super) fn parse_secret_id(value: &str) -> Result<SecretId, ApiError> {
    SecretId::parse(value.trim()).map_err(|error| ApiError::BadRequest(error.to_string()))
}

pub(super) fn parse_secret_alias_id(value: &str) -> Result<SecretAliasId, ApiError> {
    SecretAliasId::parse(value.trim()).map_err(|error| ApiError::BadRequest(error.to_string()))
}

fn parse_classification(value: &str) -> Result<Classification, ApiError> {
    Classification::new(value).map_err(|error| ApiError::BadRequest(error.to_string()))
}

fn parse_device_id(value: &str) -> Result<DeviceId, ApiError> {
    DeviceId::new(value).map_err(|error| ApiError::BadRequest(error.to_string()))
}

pub(super) fn parse_secret_alias(value: &str) -> Result<NormalizedAlias, ApiError> {
    NormalizedAlias::parse(value).map_err(|error| ApiError::BadRequest(error.to_string()))
}

// Reject ambiguous new names without making existing encrypted aliases unreadable.
pub(super) fn parse_new_secret_alias(value: &str) -> Result<NormalizedAlias, ApiError> {
    let alias = parse_secret_alias(value)?;
    if uuid::Uuid::parse_str(alias.as_str()).is_ok() {
        return Err(ApiError::BadRequest("alias must not be a UUID".to_owned()));
    }
    Ok(alias)
}

fn parse_hex_plaintext(value: &str) -> Result<Plaintext, ApiError> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ApiError::BadRequest(
            "invalid plaintext_hex encoding: must be lowercase hex with even length".to_owned(),
        ));
    }

    hex::decode(value)
        .map(Plaintext::new)
        .map_err(|error| ApiError::BadRequest(format!("invalid plaintext_hex encoding: {error}")))
}

fn current_created_at() -> Result<CreatedAt, ApiError> {
    write_timestamp(OffsetDateTime::now_utc())
}

fn write_timestamp(now: OffsetDateTime) -> Result<CreatedAt, ApiError> {
    // The timestamp is authenticated before PostgreSQL stores it at microsecond precision.
    let nanosecond = (now.nanosecond() / 1_000) * 1_000;
    let normalized = now
        .replace_nanosecond(nanosecond)
        .map_err(|error| ApiError::InternalError(error.to_string()))?;
    let rfc3339 = normalized
        .format(&Rfc3339)
        .map_err(|error| ApiError::InternalError(error.to_string()))?;

    CreatedAt::parse(&rfc3339).map_err(|error| ApiError::InternalError(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{parse_new_secret_alias, parse_secret_alias, write_timestamp};
    use crate::aad::AadV1;
    use time::OffsetDateTime;

    #[test]
    fn legacy_alias_remains_readable_but_cannot_be_registered_again() {
        let name = "123e4567-e89b-42d3-a456-426614174001";
        assert!(parse_secret_alias(name).is_ok());
        assert!(parse_new_secret_alias(name).is_err());
        let ordinary = parse_new_secret_alias("  Prod_API-1  ").expect("valid alias");
        assert_eq!(ordinary.as_str(), "Prod_API-1");
    }

    fn fixed_timestamp(value: &str) -> OffsetDateTime {
        OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .expect("fixed test timestamp should parse")
    }

    #[test]
    fn floors_new_write_timestamp_to_microsecond_precision() {
        let cases = [
            ("2026-12-17T12:00:00Z", "2026-12-17T12:00:00Z"),
            ("2024-02-29T23:59:59.1000009Z", "2024-02-29T23:59:59.1Z"),
            (
                "2026-12-31T23:59:59.99999999Z",
                "2026-12-31T23:59:59.999999Z",
            ),
            ("2026-12-17T12:00:00.000000001Z", "2026-12-17T12:00:00Z"),
            (
                "2026-12-17T12:00:00.000001999Z",
                "2026-12-17T12:00:00.000001Z",
            ),
            ("2026-12-17T12:00:00.123456Z", "2026-12-17T12:00:00.123456Z"),
            (
                "2026-12-17T12:00:00.123456789Z",
                "2026-12-17T12:00:00.123456Z",
            ),
            (
                "2026-12-17T23:59:59.999999999Z",
                "2026-12-17T23:59:59.999999Z",
            ),
        ];

        for (input, expected) in cases {
            let created_at = write_timestamp(fixed_timestamp(input))
                .expect("timestamp normalization should succeed");
            assert_eq!(
                created_at
                    .as_rfc3339_utc()
                    .expect("normalized timestamp should format"),
                expected
            );
        }
    }

    #[test]
    fn aad_matches_microsecond_row_even_when_raw_time_would_round_to_tomorrow() {
        let raw = "2026-12-17T23:59:59.999999999Z";
        let aad = |timestamp| {
            AadV1::parse(
                "550e8400-e29b-41d4-a716-446655440000",
                1,
                "f47ac10b-58cc-4372-a567-0e02b2c3d479",
                "confidential",
                timestamp,
            )
            .expect("fixed test AAD")
        };
        let row = aad("2026-12-17T23:59:59.999999+00:00");
        let normalized = write_timestamp(fixed_timestamp(raw))
            .expect("timestamp")
            .as_rfc3339_utc()
            .expect("UTC");
        let stored = AadV1::from_stored_context(&aad(&normalized).to_stored_context().unwrap())
            .expect("stored context");
        assert_eq!(
            stored.canonical_bytes().unwrap(),
            row.canonical_bytes().unwrap()
        );
        assert_ne!(
            aad(raw).canonical_bytes().unwrap(),
            aad("2026-12-18T00:00:00Z").canonical_bytes().unwrap()
        );
    }
}
