//! RFC 3161 / 5652 / 5816 / 5035 independent trust boundary.
//! CMS bytes and embedded certificates are untrusted; only operator-configured CA
//! certificates are trust anchors. No TLS trust-store reuse or network lookups.

use std::collections::BTreeSet;
use std::time::Duration;

use cms::cert::{
    CertificateChoices,
    x509::{
        Certificate,
        ext::pkix::{
            BasicConstraints, ExtendedKeyUsage, KeyUsage as CertificateKeyUsage, SubjectAltName,
            SubjectKeyIdentifier, certpolicy::PolicyInformation, name::GeneralName,
        },
        serial_number::SerialNumber,
    },
};
use cms::content_info::CmsVersion;
use cms::signed_data::{SignedAttributes, SignedData, SignerIdentifier};
use der::asn1::OctetString;
use der::oid::ObjectIdentifier;
use der::{Any, Decode, Encode, Sequence};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use sha3::Sha3_256;
use spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert, aws_lc_rs};
use x509_tsp::TstInfo;

use super::service::TimestampingServiceError;

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const OID_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");
const OID_TIMESTAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_SIGNING_CERT_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const OID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

pub(crate) const MAX_TRUST_ANCHORS: usize = 16;
pub(crate) const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
const MAX_EMBEDDED_CERTIFICATES: usize = 16;
const MAX_SIGNED_ATTRIBUTES: usize = 32;

/// Independently provisioned, nonempty set of DER CA certificates.
/// No implicit derivation from received tokens or TLS trust stores.
#[derive(Clone)]
pub struct TsaTrustStore {
    anchors: Vec<CertificateDer<'static>>,
}

impl TsaTrustStore {
    /// Construct exclusively from operator-provided CA certificates, not the token.
    pub fn from_der_certificates(certs: Vec<Vec<u8>>) -> Result<Self, TimestampingServiceError> {
        let invalid = || TimestampingServiceError::InvalidResponse {
            reason: "invalid TSA trust anchor configuration",
        };
        if certs.is_empty() || certs.len() > MAX_TRUST_ANCHORS {
            return Err(invalid());
        }
        let mut anchors = Vec::with_capacity(certs.len());
        for bytes in certs {
            if bytes.len() > MAX_CERTIFICATE_BYTES {
                return Err(invalid());
            }
            let cert = Certificate::from_der(&bytes).map_err(|_| invalid())?;
            if cert.to_der().map_err(|_| invalid())? != bytes
                || !is_ca(&cert).ok_or_else(invalid)?
                || !anchor_extensions_supported(&cert)
                || cert
                    .tbs_certificate
                    .get::<CertificateKeyUsage>()
                    .map_err(|_| invalid())?
                    .is_some_and(|(_, usage)| !usage.key_cert_sign())
                || cert
                    .tbs_certificate
                    .get::<ExtendedKeyUsage>()
                    .map_err(|_| invalid())?
                    .is_some_and(|(_, usage)| !usage.0.contains(&OID_TIMESTAMPING))
            {
                return Err(invalid());
            }
            let der = CertificateDer::from(bytes);
            anchor_from_trusted_cert(&der).map_err(|_| invalid())?;
            if anchors.contains(&der) {
                return Err(invalid());
            }
            anchors.push(der);
        }
        Ok(Self { anchors })
    }

    /// Domain-separated canonical binding of the independent CA set, not an
    /// authority acceptance result. Reordering the same set has no effect.
    pub(crate) fn recovery_binding(&self) -> String {
        let mut anchors: Vec<&[u8]> = self.anchors.iter().map(|a| a.as_ref()).collect();
        anchors.sort_unstable();
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu.timestamping.recovery-trust.v1\0");
        for anchor in anchors {
            // The configured CA size is already bounded to 64 KiB.
            digest.update((anchor.len() as u32).to_be_bytes());
            digest.update(anchor);
        }
        hex::encode(digest.finalize())
    }
}

#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    #[asn1(optional = "true")]
    policies: Option<Vec<PolicyInformation>>,
}

#[derive(Sequence)]
struct EssCertIdV2 {
    #[asn1(optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<EssIssuerSerial>,
}

#[derive(Sequence)]
struct EssIssuerSerial {
    issuer: Vec<GeneralName>,
    serial_number: SerialNumber,
}

fn sha256_identifier() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifier {
        oid: OID_SHA256,
        parameters: None,
    }
}

fn null_or_absent(alg: &AlgorithmIdentifierOwned) -> bool {
    alg.parameters
        .as_ref()
        .is_none_or(|value| *value == Any::null())
}

fn digest(alg: &AlgorithmIdentifierOwned, bytes: &[u8]) -> Option<Vec<u8>> {
    if !null_or_absent(alg) {
        return None;
    }
    match alg.oid {
        OID_SHA256 => Some(Sha256::digest(bytes).to_vec()),
        OID_SHA384 => Some(Sha384::digest(bytes).to_vec()),
        OID_SHA512 => Some(Sha512::digest(bytes).to_vec()),
        OID_SHA3_256 if alg.parameters.is_none() => Some(Sha3_256::digest(bytes).to_vec()),
        _ => None,
    }
}

// Explicit strong algorithm profile. Verify against the certificate SPKI with
// webpki/AWS-LC; do not choose the algorithm from the key alone.
fn signature_algorithms(
    digest_alg: &AlgorithmIdentifierOwned,
    signature_alg: &AlgorithmIdentifierOwned,
) -> Option<&'static [&'static dyn SignatureVerificationAlgorithm]> {
    use aws_lc_rs::*;
    const RSA256: &[&dyn SignatureVerificationAlgorithm] = &[RSA_PKCS1_2048_8192_SHA256];
    const RSA384: &[&dyn SignatureVerificationAlgorithm] = &[RSA_PKCS1_2048_8192_SHA384];
    const RSA512: &[&dyn SignatureVerificationAlgorithm] = &[RSA_PKCS1_2048_8192_SHA512];
    const EC256: &[&dyn SignatureVerificationAlgorithm] =
        &[ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256];
    const EC384: &[&dyn SignatureVerificationAlgorithm] =
        &[ECDSA_P256_SHA384, ECDSA_P384_SHA384, ECDSA_P521_SHA384];
    const EC512: &[&dyn SignatureVerificationAlgorithm] =
        &[ECDSA_P256_SHA512, ECDSA_P384_SHA512, ECDSA_P521_SHA512];

    if !null_or_absent(digest_alg) {
        return None;
    }
    match (digest_alg.oid, signature_alg.oid) {
        (OID_SHA256, OID_RSA | OID_RSA_SHA256) if null_or_absent(signature_alg) => Some(RSA256),
        (OID_SHA384, OID_RSA | OID_RSA_SHA384) if null_or_absent(signature_alg) => Some(RSA384),
        (OID_SHA512, OID_RSA | OID_RSA_SHA512) if null_or_absent(signature_alg) => Some(RSA512),
        (OID_SHA256, OID_ECDSA_SHA256) if signature_alg.parameters.is_none() => Some(EC256),
        (OID_SHA384, OID_ECDSA_SHA384) if signature_alg.parameters.is_none() => Some(EC384),
        (OID_SHA512, OID_ECDSA_SHA512) if signature_alg.parameters.is_none() => Some(EC512),
        _ => None,
    }
}

fn single_attr(attrs: &SignedAttributes, oid: ObjectIdentifier) -> Option<&Any> {
    let mut matches = attrs.iter().filter(|attribute| attribute.oid == oid);
    let attribute = matches.next()?;
    if matches.next().is_some() || attribute.values.len() != 1 {
        return None;
    }
    attribute.values.iter().next()
}

fn unique_extensions(cert: &Certificate) -> bool {
    let mut seen = BTreeSet::new();
    cert.tbs_certificate
        .extensions
        .as_deref()
        .unwrap_or_default()
        .iter()
        .all(|extension| seen.insert(extension.extn_id))
}

fn anchor_extensions_supported(cert: &Certificate) -> bool {
    // webpki trust-anchor extraction intentionally ignores unknown critical
    // extensions. Reject constraints that our trust profile cannot enforce.
    unique_extensions(cert)
        && cert
            .tbs_certificate
            .extensions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .all(|extension| {
                !extension.critical
                    || matches!(
                        extension.extn_id,
                        OID_BASIC_CONSTRAINTS
                            | OID_KEY_USAGE
                            | OID_EXT_KEY_USAGE
                            | OID_NAME_CONSTRAINTS
                    )
            })
}

fn is_ca(cert: &Certificate) -> Option<bool> {
    Some(
        cert.tbs_certificate
            .get::<BasicConstraints>()
            .ok()?
            .is_some_and(|(_, constraints)| constraints.ca),
    )
}

fn valid_at(cert: &Certificate, time: Duration) -> bool {
    let validity = cert.tbs_certificate.validity;
    validity.not_before.to_unix_duration() <= time && time <= validity.not_after.to_unix_duration()
}

fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> Option<bool> {
    let tbs = &cert.tbs_certificate;
    Some(match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == tbs.issuer && id.serial_number == tbs.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs
            .get::<SubjectKeyIdentifier>()
            .ok()?
            .is_some_and(|(_, candidate)| candidate == *id),
    })
}

fn verify_leaf_profile(cert: &Certificate, tst: &TstInfo) -> Option<()> {
    if !unique_extensions(cert) {
        return None;
    }
    let tbs = &cert.tbs_certificate;
    let (critical, eku) = tbs.get::<ExtendedKeyUsage>().ok()??;
    if !critical || eku.0.as_slice() != [OID_TIMESTAMPING] || is_ca(cert)? {
        return None;
    }
    if let Some((_, usage)) = tbs.get::<CertificateKeyUsage>().ok()?
        && (!(usage.digital_signature() || usage.non_repudiation())
            || usage.key_cert_sign()
            || usage.key_encipherment()
            || usage.data_encipherment()
            || usage.key_agreement()
            || usage.crl_sign()
            || usage.encipher_only()
            || usage.decipher_only())
    {
        return None;
    }
    if let Some(name) = &tst.tsa {
        let subject_match =
            matches!(name, GeneralName::DirectoryName(subject) if subject == &tbs.subject);
        let san_match = tbs
            .get::<SubjectAltName>()
            .ok()?
            .is_some_and(|(_, san)| san.0.contains(name));
        if !subject_match && !san_match {
            return None;
        }
    }
    // No extensions were requested; reject extensions outside this profile.
    if tst.extensions.is_some() {
        return None;
    }
    Some(())
}

fn verify_ess(attrs: &SignedAttributes, cert: &Certificate, cert_der: &[u8]) -> Option<()> {
    // RFC 5035: only one signer identifier in this profile. Additional ESS
    // certificate restrictions/policies cannot be ignored. Legacy SHA-1 ESS
    // is intentionally unsupported.
    if attrs
        .iter()
        .any(|attribute| attribute.oid == OID_SIGNING_CERT_V1)
    {
        return None;
    }
    let encoded = single_attr(attrs, OID_SIGNING_CERT_V2)?;
    let ess: SigningCertificateV2 = encoded.decode_as().ok()?;
    if ess.certs.len() != 1 || ess.policies.is_some() {
        return None;
    }
    let id = ess.certs.first()?;
    let default_alg = sha256_identifier();
    // DER DEFAULT must be omitted rather than explicitly encoding its value.
    if id.hash_algorithm.as_ref() == Some(&default_alg) {
        return None;
    }
    if digest(id.hash_algorithm.as_ref().unwrap_or(&default_alg), cert_der)?.as_slice()
        != id.cert_hash.as_bytes()
    {
        return None;
    }
    if let Some(issuer_serial) = &id.issuer_serial {
        let tbs = &cert.tbs_certificate;
        if issuer_serial.serial_number != tbs.serial_number
            || issuer_serial.issuer.as_slice() != [GeneralName::DirectoryName(tbs.issuer.clone())]
        {
            return None;
        }
    }
    Some(())
}

/// Authenticate the exact encapsulated TSTInfo and its designated signer.
/// Returning None covers any absence, ambiguity, unsupported profile, invalid
/// certificate/path or signature. Offline chain validation is at signed genTime;
/// no claim is made about historical revocation without separate evidence.
pub(super) fn verify_signed_tst(
    signed_data: &SignedData,
    tst_der: &[u8],
    tst: &TstInfo,
    trust: &TsaTrustStore,
) -> Option<()> {
    if signed_data.version != CmsVersion::V3
        || signed_data.signer_infos.0.len() != 1
        || signed_data.digest_algorithms.len() != 1
    {
        return None;
    }
    let signer = signed_data.signer_infos.0.iter().next()?;
    let version = match signer.sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => CmsVersion::V1,
        SignerIdentifier::SubjectKeyIdentifier(_) => CmsVersion::V3,
    };
    if signer.version != version
        || signed_data.digest_algorithms.iter().next()? != &signer.digest_alg
        || signer.unsigned_attrs.is_some()
    {
        return None;
    }
    let algorithms = signature_algorithms(&signer.digest_alg, &signer.signature_algorithm)?;
    let attrs = signer.signed_attrs.as_ref()?;
    if attrs.len() > MAX_SIGNED_ATTRIBUTES {
        return None;
    }
    let content_type: ObjectIdentifier = single_attr(attrs, OID_CONTENT_TYPE)?.decode_as().ok()?;
    let message_digest: OctetString = single_attr(attrs, OID_MESSAGE_DIGEST)?.decode_as().ok()?;
    if content_type != OID_TST_INFO
        || digest(&signer.digest_alg, tst_der)?.as_slice() != message_digest.as_bytes()
    {
        return None;
    }

    let certs = &signed_data.certificates.as_ref()?.0;
    if certs.is_empty() || certs.len() > MAX_EMBEDDED_CERTIFICATES {
        return None;
    }
    let mut selected = None;
    let mut intermediate_certs = Vec::new();
    for choice in certs.iter() {
        let CertificateChoices::Certificate(cert) = choice else {
            return None;
        };
        let der = cert.to_der().ok()?;
        if der.len() > MAX_CERTIFICATE_BYTES {
            return None;
        }
        if matches_sid(cert, &signer.sid)? {
            if selected.replace((cert, der)).is_some() {
                return None;
            }
        } else if is_ca(cert)?
            && unique_extensions(cert)
            && cert
                .tbs_certificate
                .get::<CertificateKeyUsage>()
                .ok()?
                .is_some_and(|(_, usage)| usage.key_cert_sign())
        {
            // webpki's X.509 path validation deliberately does not check the
            // KeyUsage bit; restrict usable issuing certificates explicitly.
            intermediate_certs.push(CertificateDer::from(der));
        }
    }
    let (cert, cert_der) = selected?;
    verify_leaf_profile(cert, tst)?;
    verify_ess(attrs, cert, &cert_der)?;
    let time = tst.gen_time.to_unix_duration();

    // The embedded set supplies intermediates only, never trust anchors.
    // webpki deliberately omits anchor certificate validity: enforce it here.
    let anchor_constraints = trust
        .anchors
        .iter()
        .filter_map(|der| {
            let anchor_cert = Certificate::from_der(der.as_ref()).ok()?;
            if !valid_at(&anchor_cert, time) {
                return None;
            }
            let (_, constraints) = anchor_cert
                .tbs_certificate
                .get::<BasicConstraints>()
                .ok()??;
            Some((
                anchor_from_trusted_cert(der).ok()?,
                constraints.path_len_constraint,
            ))
        })
        .collect::<Vec<_>>();
    let anchors = anchor_constraints
        .iter()
        .map(|(anchor, _)| anchor.clone())
        .collect::<Vec<_>>();
    let check_anchor_path = |path: &webpki::VerifiedPath<'_>| {
        // Root pathLen is not part of webpki's TrustAnchor representation.
        // Conservatively count every intermediate, including self-issued ones.
        let count = path.intermediate_certificates().count();
        if anchor_constraints.iter().any(|(anchor, limit)| {
            anchor == path.anchor() && limit.is_some_and(|limit| count > usize::from(limit))
        }) {
            return Err(webpki::Error::PathLenConstraintViolated);
        }
        Ok(())
    };
    let cert_der = CertificateDer::from(cert_der);
    let end = EndEntityCert::try_from(&cert_der).ok()?;
    end.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &intermediate_certs,
        UnixTime::since_unix_epoch(time),
        // The leaf's critical exclusive timeStamping EKU was required above.
        // An intermediate CA may omit EKU; if present it must permit timestamping.
        KeyUsage::required_if_present(OID_TIMESTAMPING.as_bytes()),
        None,
        Some(&check_anchor_path),
    )
    .ok()?;

    // RFC 5652 §5.4: the signature covers canonical DER SET OF attributes,
    // not their [0] IMPLICIT tag. The eContent hash is checked above.
    let signed_attrs_der = attrs.to_der().ok()?;
    algorithms
        .iter()
        .any(|algorithm| {
            end.verify_signature(*algorithm, &signed_attrs_der, signer.signature.as_bytes())
                .is_ok()
        })
        .then_some(())
}
