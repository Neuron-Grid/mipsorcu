//! Narrow monthly queue transport. Not connected to a scheduler or enabled by
//! any configuration switch. Its caller must establish a currently live,
//! independently verified fenced lease and verify the signed source digest.
use super::*;
use crate::archive::s3::durable_queue::{ArchivePreparedJournal, ArchiveQueueIdentity};
use crate::archive::{ArchiveExportPackage, ArchiveObjectKey};
use crate::ledger::SignedMonthlyDigest;
use reqwest::{Request, StatusCode};
use std::time::Duration;

/// No retryable mutation errors are exposed. Even Created only authorizes a
/// subsequent read, never a completion acknowledgement.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum QueuePutObservation {
    ReadBackRequired,
    Held,
}

/// Only explicit absence is available to a new, live attempt. Read errors,
/// mismatched bytes and missing retention evidence do not establish absence.
#[derive(Debug)]
pub(crate) enum QueueReadObservation {
    Verified(AwsArchiveRecoveryEvidence),
    Absent,
    RetryReadOnly,
    Held,
}

pub(crate) struct QualifiedArchiveTransfer<'a> {
    config: &'a S3ArchiveBackendConfig,
    key: ArchiveObjectKey,
    target: AwsRecoveryTarget<'a>,
    exact_package: Vec<u8>,
    http: reqwest::Client,
    absent: bool,
    attempted: bool,
    readback_allowed: bool,
}

impl<'a> QualifiedArchiveTransfer<'a> {
    pub fn new(config: &'a S3ArchiveBackendConfig, digest: &SignedMonthlyDigest) -> Option<Self> {
        let key = ArchiveObjectKey::for_monthly_digest(&digest.period).ok()?;
        let target = AwsRecoveryTarget::from_config(config, &key)?;
        let package = ArchiveExportPackage::from_digest(digest)
            .ok()?
            .to_json_bytes()
            .ok()?;
        if package.is_empty() || package.len() > MAX_RECOVERY_PACKAGE_BYTES {
            return None;
        }
        let http = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .build()
            .ok()?;
        Some(Self {
            config,
            key,
            target,
            exact_package: package,
            http,
            absent: false,
            attempted: false,
            readback_allowed: false,
        })
    }

    pub fn destination_binding(&self) -> Option<[u8; 32]> {
        self.target.destination_binding()
    }

    fn request(&self, method: Method, now: OffsetDateTime) -> Option<Request> {
        let client = S3HttpClient {
            config: self.config,
            http: &self.http,
        };
        let (url, host) = client.build_url_and_host(self.key.as_str()).ok()?;
        let canonical_uri = client.canonical_uri(self.key.as_str());
        let amz_date = format_amz_date(now).ok()?;
        let date_stamp = format_date_stamp(now).ok()?;
        let body = if method == Method::PUT {
            self.exact_package.as_slice()
        } else {
            &[]
        };
        let hash = sha2::Sha256::digest(body);
        let mut headers = vec![
            (HEADER_HOST.to_owned(), host),
            (HEADER_X_AMZ_DATE.to_owned(), amz_date.clone()),
            (HEADER_X_AMZ_CONTENT_SHA256.to_owned(), hex::encode(hash)),
            (
                HEADER_X_AMZ_EXPECTED_BUCKET_OWNER.to_owned(),
                self.target.expected_bucket_owner().to_owned(),
            ),
            ("accept-encoding".to_owned(), "identity".to_owned()),
        ];
        if method == Method::PUT {
            headers.extend([
                (
                    HEADER_X_AMZ_SDK_CHECKSUM_ALGORITHM.to_owned(),
                    "SHA256".to_owned(),
                ),
                (
                    HEADER_X_AMZ_CHECKSUM_SHA256.to_owned(),
                    STANDARD.encode(hash),
                ),
                (HEADER_CONTENT_TYPE.to_owned(), CONTENT_TYPE_JSON.to_owned()),
                (
                    HEADER_X_AMZ_OBJECT_LOCK_MODE.to_owned(),
                    "COMPLIANCE".to_owned(),
                ),
                (
                    HEADER_X_AMZ_OBJECT_LOCK_RETAIN_UNTIL_DATE.to_owned(),
                    retain_until_date(now, self.config.retention_days()).ok()?,
                ),
                (HEADER_IF_NONE_MATCH.to_owned(), "*".to_owned()),
            ]);
        }
        if let Some(token) = self.config.session_token() {
            headers.push((
                HEADER_X_AMZ_SECURITY_TOKEN.to_owned(),
                token.expose().to_owned(),
            ));
        }
        let signed = sign(SignRequestInput {
            method: method.as_str(),
            canonical_uri: &canonical_uri,
            canonical_query_string: "",
            headers: &headers,
            payload: body,
            region: self.config.region(),
            access_key_id: self.config.access_key_id(),
            secret_access_key: self.config.secret_access_key().expose(),
            amz_date: &amz_date,
            date_stamp: &date_stamp,
        })
        .ok()?;
        let mut request = self.http.request(method.clone(), url);
        for (name, value) in &headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request = request.header("Authorization", signed.authorization_header);
        if method == Method::PUT {
            request = request.body(body.to_vec());
        }
        request.build().ok()
    }

    /// Bounded GET only, no application or protocol retry. A caller may repeat
    /// pre-attempt read-only checks under the same live lease, but readback can
    /// never clear an attempted mutation.
    pub async fn read(&mut self, now: OffsetDateTime) -> QueueReadObservation {
        self.absent = false;
        if self.attempted && !self.readback_allowed {
            return QueueReadObservation::Held;
        }
        let outcome = self
            .read_once(now)
            .await
            .unwrap_or(QueueReadObservation::Held);
        self.absent = matches!(outcome, QueueReadObservation::Absent) && !self.attempted;
        outcome
    }

    async fn read_once(&self, now: OffsetDateTime) -> Option<QueueReadObservation> {
        let request = self.request(Method::GET, now)?;
        let url = request.url().clone();
        let mut response = match self.http.execute(request).await {
            Ok(response) => response,
            Err(_) => return Some(QueueReadObservation::RetryReadOnly),
        };
        if response.url() != &url {
            return None;
        }
        if response.status() == StatusCode::NOT_FOUND {
            // A delete marker is not a new-object absence qualification.
            const MAX_ERROR: usize = 8192;
            let content_types = response.headers().get_all(reqwest::header::CONTENT_TYPE);
            let mut types = content_types.iter();
            if types.next().and_then(|v| v.to_str().ok()) != Some("application/xml")
                || types.next().is_some()
                || response.headers().contains_key("x-amz-delete-marker")
                || response
                    .headers()
                    .contains_key(reqwest::header::CONTENT_RANGE)
                || response
                    .headers()
                    .contains_key(reqwest::header::CONTENT_ENCODING)
                || response
                    .content_length()
                    .is_some_and(|len| len > MAX_ERROR as u64)
            {
                return None;
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.ok()? {
                if body.len().checked_add(chunk.len())? > MAX_ERROR {
                    return None;
                }
                body.extend_from_slice(&chunk);
            }
            return is_no_such_key(&body, self.key.as_str(), self.config.bucket())
                .then_some(QueueReadObservation::Absent);
        }
        if response.status().is_server_error()
            || matches!(
                response.status(),
                StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
            )
        {
            return Some(QueueReadObservation::RetryReadOnly);
        }
        if response.status() != StatusCode::OK
            || response
                .content_length()
                .is_some_and(|len| len != self.exact_package.len() as u64)
        {
            return None;
        }
        let headers = response.headers().clone();
        let mut body = Vec::with_capacity(self.exact_package.len());
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len().checked_add(chunk.len())? > self.exact_package.len() {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        AwsArchiveRecoveryEvidence::from_observed_parts(
            &self.target,
            &headers,
            &self.exact_package,
            &body,
            now,
        )
        .map(QueueReadObservation::Verified)
    }

    /// Poll the independent live fenced lease check only after the exact
    /// bound intent was synchronized. A second attempt is never available.
    pub async fn put_once(
        &mut self,
        journal: &mut ArchivePreparedJournal,
        identity: &ArchiveQueueIdentity,
        authorize: impl Future<Output = bool>,
    ) -> QueuePutObservation {
        let Some(request) = self
            .prepare_authorized_put(journal, identity, authorize)
            .await
        else {
            return QueuePutObservation::Held;
        };
        let url = request.url().clone();
        let outcome = match self.http.execute(request).await {
            Ok(response) if response.url() == &url => classify_put(response.status()),
            _ => QueuePutObservation::Held,
        };
        self.readback_allowed = outcome == QueuePutObservation::ReadBackRequired;
        outcome
    }

    // Keep the durable authorization boundary independently testable without
    // executing the resulting signed request. Production calls it only above
    // and sends immediately with the same private fixed HTTPS transport.
    async fn prepare_authorized_put(
        &mut self,
        journal: &mut ArchivePreparedJournal,
        identity: &ArchiveQueueIdentity,
        authorize: impl Future<Output = bool>,
    ) -> Option<Request> {
        if !self.absent || self.attempted {
            return None;
        }
        self.attempted = true;
        self.absent = false;
        if self.destination_binding() != Some(identity.destination_binding)
            || journal
                .record_bound_attempt_intent(&self.key, &self.exact_package, identity)
                .is_err()
        {
            return None;
        }
        let check_started = std::time::Instant::now();
        if !authorize.await
            || journal.verify_attempt_intent().is_err()
            || check_started.elapsed() >= Duration::from_secs(30)
        {
            return None;
        }
        self.request(Method::PUT, OffsetDateTime::now_utc())
    }
}

// Narrow ordinary AWS REST error profile; unknown or non-leaf XML is held.
// No XML DTD, entities, nesting, attributes or duplicate fields are evaluated.
fn is_no_such_key(bytes: &[u8], key: &str, bucket: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let text = text.trim();
    let text = text
        .strip_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
        .unwrap_or(text)
        .trim();
    let Some(mut rest) = text
        .strip_prefix("<Error>")
        .and_then(|s| s.strip_suffix("</Error>"))
    else {
        return false;
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut code_matches = false;
    loop {
        rest = rest.trim();
        if rest.is_empty() {
            break;
        }
        let Some((tag, after_tag)) = rest.strip_prefix('<').and_then(|s| s.split_once('>')) else {
            return false;
        };
        if !matches!(
            tag,
            "Code" | "Message" | "Resource" | "Key" | "RequestId" | "HostId"
        ) || !seen.insert(tag)
        {
            return false;
        }
        let close = format!("</{tag}>");
        let Some((value, after_value)) = after_tag.split_once(&close) else {
            return false;
        };
        if value.contains('<') || value.contains('>') {
            return false;
        }
        match tag {
            "Code" => code_matches = value == "NoSuchKey",
            "Key" if value != key => return false,
            "Resource" if value != format!("/{bucket}/{key}") && value != format!("/{key}") => {
                return false;
            }
            _ => {}
        }
        rest = after_value;
    }
    code_matches && seen.contains("RequestId") && seen.contains("Message")
}

fn classify_put(status: StatusCode) -> QueuePutObservation {
    match status {
        StatusCode::OK | StatusCode::PRECONDITION_FAILED => QueuePutObservation::ReadBackRequired,
        _ => QueuePutObservation::Held,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{
        DigestHash, LedgerHash, LedgerSequenceNo, LedgerSignature, LedgerSignatureKeyVersion,
        MonthlyDigestPeriod, build_monthly_digest_canonical_form,
    };
    use crate::types::SourceEventAt;
    use time::macros::datetime;
    fn make_test_digest() -> SignedMonthlyDigest {
        let period = MonthlyDigestPeriod::parse("2026-05").expect("valid period");
        let start_hash = LedgerHash::from_bytes(&[0xaa; 32]).expect("valid hash");
        let end_hash = LedgerHash::from_bytes(&[0xbb; 32]).expect("valid hash");
        let generated_at = SourceEventAt::parse("2026-06-01T00:00:00Z").expect("valid timestamp");
        let key_version = LedgerSignatureKeyVersion::new(1).expect("valid key version");
        let start_seq = LedgerSequenceNo::new(1).expect("valid seq");
        let end_seq = LedgerSequenceNo::new(42).expect("valid seq");

        let canonical_bytes = build_monthly_digest_canonical_form(
            &period,
            start_seq,
            end_seq,
            start_hash,
            end_hash,
            42,
            &generated_at,
            key_version,
        )
        .expect("canonical form must build");

        let digest_hash = DigestHash::from_canonical_bytes(&canonical_bytes);
        let sbc_signature = LedgerSignature::from_bytes(&[0u8; 64]).expect("valid sig");

        SignedMonthlyDigest {
            period,
            start_sequence_no: start_seq,
            end_sequence_no: end_seq,
            start_entry_hash: start_hash,
            end_entry_hash: end_hash,
            entry_count: 42,
            digest_generated_at: generated_at,
            signature_key_version: key_version,
            canonical_bytes,
            digest_hash,
            sbc_signature,
        }
    }

    fn config() -> S3ArchiveBackendConfig {
        S3ArchiveBackendConfig::new(
            "https://s3.ap-northeast-1.amazonaws.com".into(),
            "ap-northeast-1".into(),
            "archive-test".into(),
            "synthetic-id".into(),
            "synthetic-test-key".into(),
            None,
            crate::archive::s3::S3ObjectLockMode::Compliance,
            30,
        )
        .unwrap()
        .with_recovery_expected_bucket_owner("123456789012")
    }

    #[test]
    fn fixed_owner_and_exact_payload_are_signed_on_both_methods() {
        let config = config();
        let digest = make_test_digest();
        let transport = QualifiedArchiveTransfer::new(&config, &digest).unwrap();
        let now = datetime!(2026-06-01 0:00 UTC);
        for method in [Method::GET, Method::PUT] {
            let request = transport.request(method.clone(), now).unwrap();
            assert_eq!(
                request.headers()[HEADER_X_AMZ_EXPECTED_BUCKET_OWNER],
                "123456789012"
            );
            let authorization = request.headers()["Authorization"].to_str().unwrap();
            let signed_headers = authorization
                .split("SignedHeaders=")
                .nth(1)
                .unwrap()
                .split(',')
                .next()
                .unwrap();
            assert!(
                signed_headers
                    .split(';')
                    .any(|name| name == HEADER_X_AMZ_EXPECTED_BUCKET_OWNER)
            );
            assert_eq!(request.headers()["accept-encoding"], "identity");
            assert!(
                request
                    .url()
                    .path()
                    .ends_with("/digests/2026-05/digest.json")
            );
            if method == Method::PUT {
                assert_eq!(request.headers()[HEADER_IF_NONE_MATCH], "*");
                assert_eq!(
                    request.headers()[HEADER_X_AMZ_OBJECT_LOCK_MODE],
                    "COMPLIANCE"
                );
                assert_eq!(
                    request.body().and_then(reqwest::Body::as_bytes),
                    Some(transport.exact_package.as_slice())
                );
            } else {
                assert!(request.body().is_none());
            }
        }
    }

    #[test]
    fn unqualified_target_and_nonterminal_statuses_held() {
        let config = config();
        assert!(
            QualifiedArchiveTransfer::new(
                &config.clone().with_forbid_overwrite(false),
                &make_test_digest()
            )
            .is_none()
        );
        assert!(
            QualifiedArchiveTransfer::new(
                &config.with_recovery_expected_bucket_owner("invalid"),
                &make_test_digest()
            )
            .is_none()
        );
        for status in [200, 412, 201, 301, 403, 404, 408, 409, 429, 500, 503] {
            let actual = classify_put(StatusCode::from_u16(status).unwrap());
            assert_eq!(
                actual,
                if [200, 412].contains(&status) {
                    QueuePutObservation::ReadBackRequired
                } else {
                    QueuePutObservation::Held
                }
            );
        }
    }

    #[tokio::test]
    async fn wrong_journal_and_attempted_hold_never_dispatch()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::archive::s3::durable_queue::ArchiveQueueIdentity;
        use crate::audit::RequestId;
        use std::os::unix::fs::DirBuilderExt;
        let dirname = std::env::temp_dir().join(format!(
            "archive-transport-test-{}",
            RequestId::generate()?.as_canonical_string()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dirname)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Cleanup(dirname.clone());
        let config = config();
        let digest = make_test_digest();
        let mut transfer = QualifiedArchiveTransfer::new(&config, &digest).unwrap();
        let now = datetime!(2026-06-01 0:00 UTC);
        let identity = ArchiveQueueIdentity {
            scheduled_at: now,
            owner_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001")?,
            fencing_token: 1,
            request_id: RequestId::generate()?,
            destination_binding: [2; 32],
        };
        let mut journal =
            ArchivePreparedJournal::prepare(&dirname.canonicalize()?, &identity, &digest).unwrap();
        // Fresh transfer has no successful absence read.
        assert_eq!(
            transfer
                .put_once(&mut journal, &identity, async { false })
                .await,
            QueuePutObservation::Held
        );
        // Synthetic internal absence state only; independently bound destination differs.
        assert_ne!(
            transfer.destination_binding(),
            Some(identity.destination_binding)
        );
        transfer.absent = true;
        assert_eq!(
            transfer
                .put_once(&mut journal, &identity, async { false })
                .await,
            QueuePutObservation::Held
        );
        assert!(transfer.attempted);
        assert!(!transfer.readback_allowed);
        assert!(matches!(
            transfer.read(now).await,
            QueueReadObservation::Held
        ));
        assert_eq!(
            transfer
                .put_once(&mut journal, &identity, async { false })
                .await,
            QueuePutObservation::Held
        );
        Ok(())
    }
    #[test]
    fn explicit_no_such_key_only() {
        let good = br#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>missing</Message><Key>digests/2026-05/digest.json</Key><RequestId>synthetic</RequestId><HostId>x</HostId></Error>"#;
        assert!(is_no_such_key(
            good,
            "digests/2026-05/digest.json",
            "archive-test"
        ));
        for bad in [
            "<Error><Code>NoSuchBucket</Code><Message>missing</Message><RequestId>x</RequestId></Error>",
            "<Error><Code>NoSuchKey</Code><Message>missing</Message><RequestId>x</RequestId><Key>other</Key></Error>",
            "<Error><Code>NoSuchKey</Code><Message>missing</Message><RequestId>x</RequestId><Resource>/other/wrong</Resource></Error>",
            "<Error><Code>NoSuchKey</Code><Code>NoSuchBucket</Code><Message>missing</Message><RequestId>x</RequestId></Error>",
            "<Error><Message><Code>NoSuchKey</Code></Message><RequestId>x</RequestId></Error>",
            "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>",
            "<!DOCTYPE Error><Error><Code>NoSuchKey</Code><Message>missing</Message><RequestId>x</RequestId></Error>",
            "<Error><Code>NoSuchKey</Code><Message>missing</Message><RequestId>x</RequestId></Error>garbage",
        ] {
            assert!(!is_no_such_key(
                bad.as_bytes(),
                "digests/2026-05/digest.json",
                "archive-test"
            ));
        }
    }

    #[tokio::test]
    async fn authorization_observes_durable_intent_then_denies_without_send()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::audit::RequestId;
        use std::os::unix::fs::DirBuilderExt;
        let dirname = std::env::temp_dir().join(format!(
            "archive-transport-gate-test-{}",
            RequestId::generate()?.as_canonical_string()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dirname)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Cleanup(dirname.clone());
        let config = config();
        let digest = make_test_digest();
        let mut transfer = QualifiedArchiveTransfer::new(&config, &digest).unwrap();
        let identity = ArchiveQueueIdentity {
            scheduled_at: datetime!(2026-06-01 0:00 UTC),
            owner_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001")?,
            fencing_token: 1,
            request_id: RequestId::generate()?,
            destination_binding: transfer.destination_binding().unwrap(),
        };
        let path = dirname.join("archive-queue-v2-2026-05.jsonl");
        let mut journal =
            ArchivePreparedJournal::prepare(&dirname.canonicalize()?, &identity, &digest).unwrap();
        transfer.absent = true;
        let observed = std::cell::Cell::new(false);
        let outcome = transfer
            .put_once(&mut journal, &identity, async {
                let contents = std::fs::read_to_string(&path).unwrap();
                let records: Vec<serde_json::Value> = contents
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(records.len(), 2);
                assert_eq!(
                    records[0]["request_id"],
                    identity.request_id.as_canonical_string()
                );
                assert_eq!(records[0]["owner_id"], identity.owner_id.to_string());
                assert_eq!(records[0]["fencing_token"], identity.fencing_token);
                assert_eq!(records[1]["state"], "attempt_intent");
                observed.set(true);
                false
            })
            .await;
        assert!(observed.get());
        assert_eq!(outcome, QueuePutObservation::Held);
        assert!(journal.verify_attempt_intent().is_ok());
        assert!(matches!(
            transfer.read(identity.scheduled_at).await,
            QueueReadObservation::Held
        ));
        let retry = transfer
            .put_once(&mut journal, &identity, async {
                panic!("must not poll a second authorization")
            })
            .await;
        assert_eq!(retry, QueuePutObservation::Held);
        assert!(matches!(
            ArchivePreparedJournal::prepare(&dirname.canonicalize()?, &identity, &digest),
            Err(crate::archive::s3::durable_queue::ArchiveJournalError::AlreadyHeld)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn authorized_exact_durable_intent_prepares_one_put_without_network()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::audit::RequestId;
        use std::os::unix::fs::DirBuilderExt;
        let dirname = std::env::temp_dir().join(format!(
            "archive-transport-positive-test-{}",
            RequestId::generate()?.as_canonical_string()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dirname)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Cleanup(dirname.clone());
        let config = config();
        let digest = make_test_digest();
        let mut transfer = QualifiedArchiveTransfer::new(&config, &digest).unwrap();
        let identity = ArchiveQueueIdentity {
            scheduled_at: datetime!(2026-06-01 0:00 UTC),
            owner_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001")?,
            fencing_token: 1,
            request_id: RequestId::generate()?,
            destination_binding: transfer.destination_binding().unwrap(),
        };
        let path = dirname.join("archive-queue-v2-2026-05.jsonl");
        let mut journal =
            ArchivePreparedJournal::prepare(&dirname.canonicalize()?, &identity, &digest).unwrap();
        // Synthetic NoSuchKey state; never call execute() in this test.
        transfer.absent = true;
        let request = transfer
            .prepare_authorized_put(&mut journal, &identity, async {
                let contents = std::fs::read_to_string(&path).unwrap();
                let records: Vec<serde_json::Value> = contents
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(records.len(), 2);
                assert_eq!(records[1]["state"], "attempt_intent");
                true
            })
            .await
            .expect("durable exact authorized request");
        assert_eq!(request.method(), Method::PUT);
        assert_eq!(
            request.headers()[HEADER_X_AMZ_EXPECTED_BUCKET_OWNER],
            "123456789012"
        );
        assert_eq!(request.headers()[HEADER_IF_NONE_MATCH], "*");
        assert_eq!(
            request.body().and_then(reqwest::Body::as_bytes),
            Some(transfer.exact_package.as_slice())
        );
        assert!(journal.verify_attempt_intent().is_ok());
        assert!(
            transfer
                .prepare_authorized_put(&mut journal, &identity, async {
                    panic!("must not poll second authorization")
                })
                .await
                .is_none()
        );
        // A prepared request is not a successful receipt. No HTTP is sent.
        drop(request);
        assert!(matches!(
            transfer.read(identity.scheduled_at).await,
            QueueReadObservation::Held
        ));
        Ok(())
    }
}
