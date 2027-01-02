//! Fixed membership vocabulary for auxiliary chains.
//!
//! This module does not authorize append operations or persist chain state.
use crate::audit::AuditEventId;
use crate::types::SecretId;

use super::{LedgerEntryType, SignedLedgerEntry};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AuxiliaryChainId {
    Secret(SecretId),
    Audit,
    RestoreIntegrity,
    KeyRotation,
}

impl AuxiliaryChainId {
    pub fn chain_type(&self) -> &'static str {
        match self {
            Self::Secret(_) => "secret",
            Self::Audit => "audit",
            Self::RestoreIntegrity => "restore_integrity",
            Self::KeyRotation => "key_rotation",
        }
    }

    pub fn canonical_id(&self) -> String {
        match self {
            Self::Secret(id) => format!("secret:{}", id.as_canonical_string()),
            _ => self.chain_type().to_owned(),
        }
    }
}

/// Derive the complete participation set in normative order. Global is always
/// present separately; it is not an auxiliary chain.
pub fn auxiliary_membership(
    entry_type: LedgerEntryType,
    target_secret_id: Option<&SecretId>,
    source_event_id: Option<&AuditEventId>,
) -> Vec<AuxiliaryChainId> {
    use LedgerEntryType::*;
    let mut result = Vec::with_capacity(3);
    if let Some(secret_id) = target_secret_id {
        result.push(AuxiliaryChainId::Secret(secret_id.clone()));
    }
    if source_event_id.is_some() {
        result.push(AuxiliaryChainId::Audit);
    }
    match entry_type {
        RestoreTestCompleted
        | IntegrityCheckCompleted
        | LedgerVerified
        | LedgerVerificationFailed => result.push(AuxiliaryChainId::RestoreIntegrity),
        KeyRotationStarted
        | KeyRotationReencrypted
        | KeyRotationCompleted
        | KeyRotationAborted
        | SignatureKeyCreated
        | SignatureKeyActivated
        | SignatureKeyRetired => result.push(AuxiliaryChainId::KeyRotation),
        SecretCreated
        | SecretVersionCreated
        | SecretDecrypted
        | SecretVersionPurged
        | EnvelopeMigrationBatchCompleted
        | AuditFallbackResent
        | MonthlyDigest
        | ArchiveExported
        | DigestTimestamped
        | SchedulerJobCompleted
        | SchedulerJobReconciled
        | IncidentDetected => {}
    }
    result
}

pub fn entry_auxiliary_membership(entry: &SignedLedgerEntry) -> Vec<AuxiliaryChainId> {
    auxiliary_membership(
        entry.entry_type(),
        entry.target_secret_id(),
        entry.source_event_id(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use LedgerEntryType::*;

    #[test]
    fn fixed_purpose_membership_covers_current_entry_types() {
        let cases = [
            (SecretCreated, None),
            (SecretVersionCreated, None),
            (SecretDecrypted, None),
            (SecretVersionPurged, None),
            (
                IntegrityCheckCompleted,
                Some(AuxiliaryChainId::RestoreIntegrity),
            ),
            (
                RestoreTestCompleted,
                Some(AuxiliaryChainId::RestoreIntegrity),
            ),
            (KeyRotationStarted, Some(AuxiliaryChainId::KeyRotation)),
            (KeyRotationReencrypted, Some(AuxiliaryChainId::KeyRotation)),
            (KeyRotationCompleted, Some(AuxiliaryChainId::KeyRotation)),
            (KeyRotationAborted, Some(AuxiliaryChainId::KeyRotation)),
            (EnvelopeMigrationBatchCompleted, None),
            (SignatureKeyCreated, Some(AuxiliaryChainId::KeyRotation)),
            (SignatureKeyActivated, Some(AuxiliaryChainId::KeyRotation)),
            (SignatureKeyRetired, Some(AuxiliaryChainId::KeyRotation)),
            (LedgerVerified, Some(AuxiliaryChainId::RestoreIntegrity)),
            (
                LedgerVerificationFailed,
                Some(AuxiliaryChainId::RestoreIntegrity),
            ),
            (AuditFallbackResent, None),
            (MonthlyDigest, None),
            (ArchiveExported, None),
            (DigestTimestamped, None),
            (SchedulerJobCompleted, None),
            (SchedulerJobReconciled, None),
            (IncidentDetected, None),
        ];
        let secret = SecretId::parse("A1B2C3D4-E5F6-4789-ABCD-0123456789AB").unwrap();
        let event = AuditEventId::parse("11111111-2222-4333-8444-555555555555").unwrap();

        for (entry_type, purpose) in cases {
            for (target, source) in [
                (None, None),
                (Some(&secret), None),
                (None, Some(&event)),
                (Some(&secret), Some(&event)),
            ] {
                let mut expected = Vec::new();
                if target.is_some() {
                    expected.push(AuxiliaryChainId::Secret(secret.clone()));
                }
                if source.is_some() {
                    expected.push(AuxiliaryChainId::Audit);
                }
                expected.extend(purpose.clone());
                assert_eq!(auxiliary_membership(entry_type, target, source), expected);
            }
        }
    }

    #[test]
    fn identifiers_are_canonical_and_distinct() {
        let secret = SecretId::parse("A1B2C3D4-E5F6-4789-ABCD-0123456789AB").unwrap();
        let id = AuxiliaryChainId::Secret(secret);
        assert_eq!(id.chain_type(), "secret");
        assert_eq!(
            id.canonical_id(),
            "secret:a1b2c3d4-e5f6-4789-abcd-0123456789ab"
        );
        for (id, expected) in [
            (AuxiliaryChainId::Audit, "audit"),
            (AuxiliaryChainId::RestoreIntegrity, "restore_integrity"),
            (AuxiliaryChainId::KeyRotation, "key_rotation"),
        ] {
            assert_eq!(id.chain_type(), expected);
            assert_eq!(id.canonical_id(), expected);
        }
    }
}
