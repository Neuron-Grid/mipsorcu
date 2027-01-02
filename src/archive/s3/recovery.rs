//! Narrow AWS general-purpose S3 recovery evidence. This does not change the
//! ordinary upload path. The configured AWS account is independently pinned by
//! the operator; the provider is trusted to implement its documented semantics.
//! No endpoint, owner, opaque version ID or credential is exported to the ledger.

use super::{S3ArchiveBackendConfig, S3ObjectLockMode};
use crate::archive::ArchiveObjectKey;
use reqwest::header::{CONTENT_ENCODING, CONTENT_RANGE, HeaderMap};
use sha3::{Digest, Sha3_256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

pub(crate) const MAX_RECOVERY_PACKAGE_BYTES: usize = 64 * 1024;
const MAX_VERSION_ID_BYTES: usize = 1024;

fn digest_parts(domain: &[u8], parts: &[&[u8]]) -> Option<String> {
    let mut digest = Sha3_256::new();
    digest.update(domain);
    for part in parts {
        digest.update(u32::try_from(part.len()).ok()?.to_be_bytes());
        digest.update(part);
    }
    Some(hex::encode(digest.finalize()))
}

/// Constructed only from an eligible, explicit AWS owner/endpoint configuration.
/// Account ID is retained solely for the signed HTTP request, never serialized.
pub(super) struct AwsRecoveryTarget<'a> {
    destination_binding: String,
    expected_bucket_owner: &'a str,
}

impl<'a> AwsRecoveryTarget<'a> {
    pub(super) fn from_config(
        config: &'a S3ArchiveBackendConfig,
        key: &ArchiveObjectKey,
    ) -> Option<Self> {
        let owner = config.recovery_expected_bucket_owner()?;
        let region = config.region();
        if region.is_empty()
            || region.len() > 32
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !config.forbid_overwrite()
            || config.object_lock_mode() != S3ObjectLockMode::Compliance
        {
            return None;
        }
        let endpoint = config
            .endpoint_url()
            .strip_suffix('/')
            .unwrap_or(config.endpoint_url());
        // Explicit ordinary AWS commercial endpoint profile only. No aliases,
        // access points, accelerate, dualstack, custom ports or HTTP.
        let regional = format!("https://s3.{region}.amazonaws.com");
        if endpoint != regional
            && !(region == "us-east-1" && endpoint == "https://s3.amazonaws.com")
        {
            return None;
        }
        let path_style = [u8::from(config.path_style())];
        let retention = config.retention_days().to_be_bytes();
        let binding = digest_parts(
            b"mipsorcu.archive.aws-recovery-destination.v1\0",
            &[
                endpoint.as_bytes(),
                region.as_bytes(),
                config.bucket().as_bytes(),
                owner.as_bytes(),
                key.as_str().as_bytes(),
                &path_style,
                &retention,
            ],
        )?;
        Some(Self {
            destination_binding: binding,
            expected_bucket_owner: owner,
        })
    }
    #[cfg(unix)]
    pub(super) fn destination_binding(&self) -> Option<[u8; 32]> {
        hex::decode(&self.destination_binding).ok()?.try_into().ok()
    }

    pub(super) fn expected_bucket_owner(&self) -> &str {
        self.expected_bucket_owner
    }
}

/// Exact public hashes/expiry from a successful qualified read, not a PUT
/// response and not permission to issue a new upload. Constructible only by
/// the strict observation adapter in this module's restricted scope.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AwsArchiveRecoveryEvidence {
    #[serde(rename = "archive_destination_binding")]
    destination_binding: String,
    #[serde(rename = "archive_version_binding")]
    version_binding: String,
    #[serde(rename = "archive_package_binding")]
    package_binding: String,
    #[serde(rename = "archive_retain_until")]
    retain_until: String,
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

fn exact_optional_header(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    !headers.contains_key(name) || single_header(headers, name) == Some(expected)
}

impl AwsArchiveRecoveryEvidence {
    /// Call only after the qualified request succeeds with HTTP 200 and the
    /// response URL is exactly the requested AWS URL (no redirects).
    pub(super) fn from_observed_parts(
        target: &AwsRecoveryTarget<'_>,
        headers: &HeaderMap,
        expected: &[u8],
        received: &[u8],
        now: OffsetDateTime,
    ) -> Option<Self> {
        if expected.is_empty()
            || expected.len() > MAX_RECOVERY_PACKAGE_BYTES
            || received != expected
            || headers.contains_key(CONTENT_RANGE)
            || !exact_optional_header(headers, CONTENT_ENCODING.as_str(), "identity")
            || !exact_optional_header(headers, "x-amz-delete-marker", "false")
            || single_header(headers, "x-amz-object-lock-mode") != Some("COMPLIANCE")
        {
            return None;
        }
        let version = single_header(headers, "x-amz-version-id")?;
        if version.is_empty()
            || version.eq_ignore_ascii_case("null")
            || version.contains(',')
            || version.len() > MAX_VERSION_ID_BYTES
            || !version.bytes().all(|b| b.is_ascii_graphic())
        {
            return None;
        }
        let retain = OffsetDateTime::parse(
            single_header(headers, "x-amz-object-lock-retain-until-date")?,
            &Rfc3339,
        )
        .ok()?
        .to_offset(UtcOffset::UTC);
        if retain <= now {
            return None;
        }
        Some(Self {
            destination_binding: target.destination_binding.clone(),
            version_binding: digest_parts(
                b"mipsorcu.archive.aws-recovery-version.v1\0",
                &[version.as_bytes()],
            )?,
            package_binding: digest_parts(
                b"mipsorcu.archive.aws-recovery-package.v1\0",
                &[expected],
            )?,
            retain_until: retain.format(&Rfc3339).ok()?,
        })
    }
    pub(crate) fn is_valid(&self) -> bool {
        let hex = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        hex(&self.destination_binding)
            && hex(&self.version_binding)
            && hex(&self.package_binding)
            && self.retain_time().is_some()
    }
    pub(crate) fn retain_time(&self) -> Option<OffsetDateTime> {
        let time = OffsetDateTime::parse(&self.retain_until, &Rfc3339)
            .ok()?
            .to_offset(UtcOffset::UTC);
        (time.format(&Rfc3339).ok()?.as_str() == self.retain_until).then_some(time)
    }
    /// Require the same current version (not an old-version lookup), same
    /// destination and bytes, and a still-active original compliance interval.
    /// An extension of the retention of that version is permitted, not an
    /// already expired original interval or reduction.
    pub(crate) fn matches_retained_postcondition(
        &self,
        current: &Self,
        db_now: OffsetDateTime,
    ) -> bool {
        self.is_valid()
            && current.is_valid()
            && self.destination_binding == current.destination_binding
            && self.version_binding == current.version_binding
            && self.package_binding == current.package_binding
            && self
                .retain_time()
                .zip(current.retain_time())
                .is_some_and(|(old, new)| db_now < old && old <= new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderName, HeaderValue};
    use time::macros::datetime;
    fn config(endpoint: &str, owner: &str, mode: S3ObjectLockMode) -> S3ArchiveBackendConfig {
        S3ArchiveBackendConfig::new(
            endpoint.into(),
            "ap-northeast-1".into(),
            "archive-test".into(),
            "synthetic-id".into(),
            "synthetic-test-key".into(),
            None,
            mode,
            30,
        )
        .unwrap()
        .with_recovery_expected_bucket_owner(owner)
    }
    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            "x-amz-version-id",
            HeaderValue::from_static("synthetic-version"),
        );
        h.insert(
            "x-amz-object-lock-mode",
            HeaderValue::from_static("COMPLIANCE"),
        );
        h.insert(
            "x-amz-object-lock-retain-until-date",
            HeaderValue::from_static("2027-02-01T00:00:00Z"),
        );
        h
    }
    #[test]
    fn accepts_only_pinned_https_aws_compliance_no_overwrite() {
        let key = ArchiveObjectKey::new("digests/2026-12/digest.json").unwrap();
        for (endpoint, owner, mode) in [
            (
                "http://s3.ap-northeast-1.amazonaws.com",
                "123456789012",
                S3ObjectLockMode::Compliance,
            ),
            (
                "https://s3.ap-northeast-1.amazonaws.com.example.test",
                "123456789012",
                S3ObjectLockMode::Compliance,
            ),
            (
                "https://s3.amazonaws.com",
                "123456789012",
                S3ObjectLockMode::Compliance,
            ),
            (
                "https://s3.ap-northeast-1.amazonaws.com",
                "bad",
                S3ObjectLockMode::Compliance,
            ),
            (
                "https://s3.ap-northeast-1.amazonaws.com",
                "123456789012",
                S3ObjectLockMode::Governance,
            ),
        ] {
            assert!(AwsRecoveryTarget::from_config(&config(endpoint, owner, mode), &key).is_none());
        }
        let c = config(
            "https://s3.ap-northeast-1.amazonaws.com/",
            "123456789012",
            S3ObjectLockMode::Compliance,
        );
        let t = AwsRecoveryTarget::from_config(&c, &key).unwrap();
        assert_eq!(t.expected_bucket_owner(), "123456789012");
        assert!(AwsRecoveryTarget::from_config(&c.with_forbid_overwrite(false), &key).is_none());
    }
    #[test]
    fn requires_unique_exact_version_lock_retention_and_bytes() {
        let key = ArchiveObjectKey::new("digests/2026-12/digest.json").unwrap();
        let c = config(
            "https://s3.ap-northeast-1.amazonaws.com",
            "123456789012",
            S3ObjectLockMode::Compliance,
        );
        let t = AwsRecoveryTarget::from_config(&c, &key).unwrap();
        let now = datetime!(2027-01-01 0:00 UTC);
        let good = headers();
        let proof =
            AwsArchiveRecoveryEvidence::from_observed_parts(&t, &good, b"package", b"package", now)
                .unwrap();
        assert!(proof.matches_retained_postcondition(&proof, now));
        assert!(
            AwsArchiveRecoveryEvidence::from_observed_parts(&t, &good, b"package", b"other", now)
                .is_none()
        );
        for (name, value) in [
            ("x-amz-version-id", "null"),
            ("x-amz-version-id", "v1,v2"),
            ("x-amz-object-lock-mode", "GOVERNANCE"),
            (
                "x-amz-object-lock-retain-until-date",
                "2026-12-31T00:00:00Z",
            ),
            ("content-encoding", "gzip"),
            ("content-range", "bytes 0-1/2"),
            ("x-amz-delete-marker", "true"),
        ] {
            let mut bad = good.clone();
            bad.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
            assert!(
                AwsArchiveRecoveryEvidence::from_observed_parts(
                    &t, &bad, b"package", b"package", now
                )
                .is_none(),
                "{name}"
            );
        }
        for name in [
            "x-amz-version-id",
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
        ] {
            let mut bad = good.clone();
            bad.remove(name);
            assert!(
                AwsArchiveRecoveryEvidence::from_observed_parts(
                    &t, &bad, b"package", b"package", now
                )
                .is_none()
            );
        }
        let mut duplicate = good.clone();
        duplicate.append("x-amz-version-id", HeaderValue::from_static("other"));
        assert!(
            AwsArchiveRecoveryEvidence::from_observed_parts(
                &t, &duplicate, b"package", b"package", now
            )
            .is_none()
        );
        let mut wrong_version = good.clone();
        wrong_version.insert("x-amz-version-id", HeaderValue::from_static("other"));
        let wrong = AwsArchiveRecoveryEvidence::from_observed_parts(
            &t,
            &wrong_version,
            b"package",
            b"package",
            now,
        )
        .unwrap();
        assert!(!proof.matches_retained_postcondition(&wrong, now));
        let other = config(
            "https://s3.ap-northeast-1.amazonaws.com",
            "987654321012",
            S3ObjectLockMode::Compliance,
        );
        let other_target = AwsRecoveryTarget::from_config(&other, &key).unwrap();
        let wrong = AwsArchiveRecoveryEvidence::from_observed_parts(
            &other_target,
            &good,
            b"package",
            b"package",
            now,
        )
        .unwrap();
        assert!(!proof.matches_retained_postcondition(&wrong, now));
        assert!(!proof.matches_retained_postcondition(&proof, datetime!(2027-02-01 0:00 UTC)));
    }
}
