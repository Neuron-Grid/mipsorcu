//! Native container/task list observations for uncertain create/start.
//! A successful empty list is not a proof that a dispatch never occurred.
//! A CID file gives a candidate ID, not evidence that containerd created it.

use std::collections::BTreeSet;

use crate::{docker_preflight::docker_intent_labels, supervisor_lock::SupervisorIntent};

const MAX_LIST_BYTES: usize = 128 * 1024;
const MAX_IDS: usize = 100;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NativeContainerId(String);

impl NativeContainerId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn parse(bytes: &[u8]) -> Result<Self, NativeReconcileError> {
        if bytes.len() != 64
            || !bytes
                .iter()
                .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(NativeReconcileError::InvalidIdentity);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| NativeReconcileError::InvalidIdentity)?;
        Ok(Self(text.to_owned()))
    }

    /// nerdctl writes the randomly generated ID before NewContainer, without
    /// newline, atomic creation, or fsync. Parse only the complete exact ID.
    pub fn from_cidfile_bytes(bytes: &[u8]) -> Result<Self, NativeReconcileError> {
        Self::parse(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeReconcileError {
    InvalidIdentity,
    OutputLimit,
    DuplicateID,
    AmbiguousMetadata,
    ConflictingObservations,
    InvalidIntent,
}

/// Parse successful output of the pinned ctr list --quiet commands.
/// The fixed CLI writes one full ID followed by LF per entry. A missing
/// terminal LF, extra tokens, duplicate IDs, or an unexpected ID format is
/// a failed observation, not an empty list.
pub fn parse_ctr_quiet_ids(
    bytes: &[u8],
) -> Result<BTreeSet<NativeContainerId>, NativeReconcileError> {
    if bytes.len() > MAX_LIST_BYTES {
        return Err(NativeReconcileError::OutputLimit);
    }
    if bytes.is_empty() {
        return Ok(BTreeSet::new());
    }
    let body = bytes
        .strip_suffix(b"\n")
        .ok_or(NativeReconcileError::InvalidIdentity)?;
    let mut ids = BTreeSet::new();
    for line in body.split(|&byte| byte == b'\n') {
        let id = NativeContainerId::parse(line)?;
        if !ids.insert(id) {
            return Err(NativeReconcileError::DuplicateID);
        }
        if ids.len() > MAX_IDS {
            return Err(NativeReconcileError::OutputLimit);
        }
    }
    Ok(ids)
}

/// The containerd API combines comma-separated selectors with AND.
/// All keys are fixed and all values are derived from validated intent
/// identifiers, never from an untrusted caller-supplied filter.
pub fn intent_metadata_filter(intent: &SupervisorIntent) -> Result<String, NativeReconcileError> {
    let labels = docker_intent_labels(intent).map_err(|_| NativeReconcileError::InvalidIntent)?;
    Ok(labels
        .iter()
        .map(|(key, value)| format!("labels.\"{key}\"==\"{value}\""))
        .collect::<Vec<_>>()
        .join(","))
}

/// A pair of read-only list results from one pinned namespace and daemon.
/// The transport must establish that fact; this type grants no authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeReconcileLists {
    matching_metadata: BTreeSet<NativeContainerId>,
    tasks: BTreeSet<NativeContainerId>,
}

impl NativeReconcileLists {
    pub fn from_ctr_outputs(metadata: &[u8], tasks: &[u8]) -> Result<Self, NativeReconcileError> {
        let matching_metadata = parse_ctr_quiet_ids(metadata)?;
        if matching_metadata.len() > 1 {
            return Err(NativeReconcileError::AmbiguousMetadata);
        }
        Ok(Self {
            matching_metadata,
            tasks: parse_ctr_quiet_ids(tasks)?,
        })
    }

    /// Compare two successful, independently acquired list observations with
    /// the CID file. Never authorize create replay, start replay, deletion or
    /// process stop from this result.
    pub fn reconcile(
        &self,
        second: &Self,
        cidfile: Option<&NativeContainerId>,
    ) -> Result<NativeCreateObservation, NativeReconcileError> {
        if self != second {
            return Err(NativeReconcileError::ConflictingObservations);
        }
        let metadata = self.matching_metadata.iter().next();
        match (cidfile, metadata) {
            (None, None) => Ok(NativeCreateObservation::NoMatchingMetadataReported),
            (None, Some(id)) => Ok(NativeCreateObservation::UnboundMetadataReported {
                id: id.clone(),
                task_reported: self.tasks.contains(id),
            }),
            (Some(id), None) if !self.tasks.contains(id) => {
                Ok(NativeCreateObservation::CidWithoutMatchingMetadata)
            }
            (Some(id), Some(other)) if id == other => {
                Ok(NativeCreateObservation::BoundCandidateReported {
                    id: id.clone(),
                    task_reported: self.tasks.contains(id),
                })
            }
            _ => Err(NativeReconcileError::ConflictingObservations),
        }
    }
}

/// These observations deliberately do not include "not created", "stopped"
/// or "safe to retry" states. A task reported absent may have existed before.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeCreateObservation {
    NoMatchingMetadataReported,
    CidWithoutMatchingMetadata,
    UnboundMetadataReported {
        id: NativeContainerId,
        task_reported: bool,
    },
    BoundCandidateReported {
        id: NativeContainerId,
        task_reported: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn cid_and_list_ids_must_be_complete_lowercase_and_unique() {
        let id = "a".repeat(64);
        assert!(NativeContainerId::from_cidfile_bytes(id.as_bytes()).is_ok());
        assert!(NativeContainerId::from_cidfile_bytes(format!("{id}\n").as_bytes()).is_err());
        assert!(NativeContainerId::from_cidfile_bytes(b"a").is_err());
        assert_eq!(parse_ctr_quiet_ids(b"").unwrap().len(), 0);
        assert_eq!(
            parse_ctr_quiet_ids(format!("{id}\n").as_bytes())
                .unwrap()
                .len(),
            1
        );
        assert!(parse_ctr_quiet_ids(id.as_bytes()).is_err());
        assert_eq!(
            parse_ctr_quiet_ids(format!("{id}\n{id}\n").as_bytes()),
            Err(NativeReconcileError::DuplicateID)
        );
    }

    #[test]
    fn reconcile_absence_never_resolves_or_replays_an_operation() {
        let id = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
        let line = format!("{}\n", id.as_str());
        let absent = NativeReconcileLists::from_ctr_outputs(b"", b"").unwrap();
        let metadata = NativeReconcileLists::from_ctr_outputs(line.as_bytes(), b"").unwrap();
        let task =
            NativeReconcileLists::from_ctr_outputs(line.as_bytes(), line.as_bytes()).unwrap();
        assert_eq!(
            absent.reconcile(&absent, None),
            Ok(NativeCreateObservation::NoMatchingMetadataReported)
        );
        assert_eq!(
            absent.reconcile(&absent, Some(&id)),
            Ok(NativeCreateObservation::CidWithoutMatchingMetadata)
        );
        assert_eq!(
            metadata.reconcile(&metadata, None),
            Ok(NativeCreateObservation::UnboundMetadataReported {
                id: id.clone(),
                task_reported: false
            })
        );
        assert_eq!(
            metadata.reconcile(&task, Some(&id)),
            Err(NativeReconcileError::ConflictingObservations)
        );
        assert_eq!(
            task.reconcile(&task, Some(&id)),
            Ok(NativeCreateObservation::BoundCandidateReported {
                id: id.clone(),
                task_reported: true
            })
        );
        let wrong = NativeContainerId::from_cidfile_bytes("b".repeat(64).as_bytes()).unwrap();
        assert_eq!(
            task.reconcile(&task, Some(&wrong)),
            Err(NativeReconcileError::ConflictingObservations)
        );
        let orphan_task = NativeReconcileLists::from_ctr_outputs(b"", line.as_bytes()).unwrap();
        assert_eq!(
            orphan_task.reconcile(&orphan_task, Some(&id)),
            Err(NativeReconcileError::ConflictingObservations)
        );
    }

    #[test]
    fn filter_has_all_four_fixed_intent_selectors_in_one_expression() {
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 2,
            fencing_token: 3,
        };
        let filter = intent_metadata_filter(&intent).unwrap();
        let selectors = filter.split(',').collect::<Vec<_>>();
        assert_eq!(selectors.len(), 4);
        assert!(filter.contains("labels.\"io.mipsorcu.supervisor.attempt\"==\"2\""));
        assert!(filter.contains("labels.\"io.mipsorcu.supervisor.fencing-token\"==\"3\""));
        assert!(filter.contains(&format!("==\"{}\"", intent.task_id)));
        assert!(filter.contains(&format!("==\"{}\"", intent.operation_id)));
    }
}
