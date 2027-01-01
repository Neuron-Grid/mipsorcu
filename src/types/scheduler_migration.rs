//! Bounded, canonical scalar workset for successful scheduler envelope
//! migrations. Identifiers refer only to signed ledger/audit receipts, never
//! secret/version rows. No manifest means recovery remains held.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha3::{Digest, Sha3_256};

pub(crate) const MAX_RECOVERY_BATCHES: usize = 20;
const MAX_MANIFEST_BYTES: usize = 6000;
const JOB: &str = "daily_envelope_lazy_migration";
const MANIFEST_HEADER: &str = "mipsorcu-envelope-run-manifest-v1";
const LINK_KEYS: [&str; 5] = [
    "job_name",
    "scheduled_at",
    "scheduler_owner_id",
    "scheduler_generation",
    "migration_batch_ordinal",
];
const REFERENCE_KEYS: [&str; 6] = [
    "migration_batch_count",
    "migration_selected_count",
    "migration_success_count",
    "migration_failure_count",
    "migration_batch_manifest",
    "migration_manifest_sha3",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct MigrationRunIdentity {
    pub(crate) slot: String,
    pub(crate) owner: String,
    pub(crate) generation: i64,
}

impl MigrationRunIdentity {
    pub(crate) fn new(slot: String, owner: String, generation: i64) -> Option<Self> {
        if generation <= 0
            || !super::scheduler_owner_is_canonical(&Value::String(owner.clone()))
            || super::SourceEventAt::parse(&slot).ok()?.as_str() != slot
        {
            return None;
        }
        Some(Self {
            slot,
            owner,
            generation,
        })
    }
    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        if object.get("job_name")?.as_str()? != JOB {
            return None;
        }
        Self::new(
            object.get("scheduled_at")?.as_str()?.to_owned(),
            object.get("scheduler_owner_id")?.as_str()?.to_owned(),
            object.get("scheduler_generation")?.as_i64()?,
        )
    }
    pub(crate) fn insert_batch_link(&self, payload: &mut Value, ordinal: u32) {
        if let Some(object) = payload.as_object_mut() {
            object.extend([
                ("job_name".into(), json!(JOB)),
                ("scheduled_at".into(), json!(self.slot)),
                ("scheduler_owner_id".into(), json!(self.owner)),
                ("scheduler_generation".into(), json!(self.generation)),
                ("migration_batch_ordinal".into(), json!(ordinal)),
            ]);
        }
    }
}

/// Operator/manual and legacy batch records keep their original three fields.
pub(crate) fn scheduler_migration_batch_link_is_valid(object: &Map<String, Value>) -> bool {
    if !LINK_KEYS.iter().any(|k| object.contains_key(*k)) {
        return true;
    }
    MigrationRunIdentity::from_record(object).is_some()
        && object
            .get("migration_batch_ordinal")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0 && n <= u64::from(u32::MAX))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigrationBatchReceipt {
    pub(crate) ordinal: u32,
    pub(crate) sequence_no: i64,
    pub(crate) ledger_entry_id: String,
    pub(crate) entry_hash: String,
    pub(crate) audit_event_id: String,
    pub(crate) request_id: String,
    pub(crate) batch_size: u32,
    pub(crate) success_count: u32,
    pub(crate) failure_count: u32,
}

impl MigrationBatchReceipt {
    fn checked(&self) -> bool {
        self.ordinal > 0
            && self.sequence_no > 0
            && self.batch_size > 0
            && self.batch_size <= 1000
            && self.success_count.checked_add(self.failure_count) == Some(self.batch_size)
            && super::scheduler_archive::exact_lower_hash(&self.entry_hash)
            && [
                &self.ledger_entry_id,
                &self.audit_event_id,
                &self.request_id,
            ]
            .into_iter()
            .all(|id| super::scheduler_owner_is_canonical(&Value::String(id.clone())))
    }
    fn canonical_line(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            self.ordinal,
            self.sequence_no,
            self.ledger_entry_id,
            self.entry_hash,
            self.audit_event_id,
            self.request_id,
            self.batch_size,
            self.success_count,
            self.failure_count
        )
    }
    fn parse_line(line: &str) -> Option<Self> {
        let fields = line.split('|').collect::<Vec<_>>();
        let [
            ordinal,
            seq,
            entry,
            hash,
            audit,
            request,
            batch,
            success,
            failure,
        ] = fields.as_slice()
        else {
            return None;
        };
        let row = Self {
            ordinal: ordinal.parse().ok()?,
            sequence_no: seq.parse().ok()?,
            ledger_entry_id: (*entry).to_owned(),
            entry_hash: (*hash).to_owned(),
            audit_event_id: (*audit).to_owned(),
            request_id: (*request).to_owned(),
            batch_size: batch.parse().ok()?,
            success_count: success.parse().ok()?,
            failure_count: failure.parse().ok()?,
        };
        (row.checked() && row.canonical_line().strip_suffix('\n')? == line).then_some(row)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SchedulerMigrationReference {
    pub(crate) rows: Vec<MigrationBatchReceipt>,
    pub(crate) batch_count: u32,
    pub(crate) selected_count: u64,
    pub(crate) success_count: u64,
    pub(crate) failure_count: u64,
    pub(crate) manifest: String,
    pub(crate) digest: String,
}

impl SchedulerMigrationReference {
    pub(crate) fn from_rows(
        identity: &MigrationRunIdentity,
        rows: Vec<MigrationBatchReceipt>,
        batch_count: u32,
        selected_count: u64,
        success_count: u64,
        failure_count: u64,
    ) -> Option<Self> {
        if rows.len() > MAX_RECOVERY_BATCHES
            || usize::try_from(batch_count).ok()? != rows.len()
            || failure_count != 0
            || selected_count != success_count
        {
            return None;
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut requests = std::collections::BTreeSet::new();
        let mut audits = std::collections::BTreeSet::new();
        let mut sequence = 0;
        let mut count = 0u64;
        let mut manifest = format!(
            "{MANIFEST_HEADER}\n{JOB}|{}|{}|{}|{batch_count}|{selected_count}|{success_count}|{failure_count}\n",
            identity.slot, identity.owner, identity.generation
        );
        for (index, row) in rows.iter().enumerate() {
            if !row.checked()
                || usize::try_from(row.ordinal).ok()? != index + 1
                || row.sequence_no <= sequence
                || row.failure_count != 0
                || !ids.insert(&row.ledger_entry_id)
                || !requests.insert(&row.request_id)
                || !audits.insert(&row.audit_event_id)
            {
                return None;
            }
            sequence = row.sequence_no;
            count = count.checked_add(u64::from(row.batch_size))?;
            manifest.push_str(&row.canonical_line());
        }
        if count != selected_count || manifest.len() > MAX_MANIFEST_BYTES || !manifest.is_ascii() {
            return None;
        }
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu.envelope-migration.recovery-binding.v1\0");
        hash.update(manifest.as_bytes());
        let digest = hex::encode(hash.finalize());
        Some(Self {
            rows,
            batch_count,
            selected_count,
            success_count,
            failure_count,
            manifest,
            digest,
        })
    }

    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        let identity = MigrationRunIdentity::from_record(object)?;
        let manifest = object.get("migration_batch_manifest")?.as_str()?;
        if manifest.len() > MAX_MANIFEST_BYTES || !manifest.is_ascii() || !manifest.ends_with('\n')
        {
            return None;
        }
        let mut lines = manifest.lines();
        if lines.next()? != MANIFEST_HEADER {
            return None;
        }
        let _header = lines.next()?;
        let mut rows = Vec::new();
        for line in lines {
            if rows.len() >= MAX_RECOVERY_BATCHES {
                return None;
            }
            rows.push(MigrationBatchReceipt::parse_line(line)?);
        }
        let reference = Self::from_rows(
            &identity,
            rows,
            u32::try_from(object.get("migration_batch_count")?.as_u64()?).ok()?,
            object.get("migration_selected_count")?.as_u64()?,
            object.get("migration_success_count")?.as_u64()?,
            object.get("migration_failure_count")?.as_u64()?,
        )?;
        (reference.manifest == manifest
            && reference.digest == object.get("migration_manifest_sha3")?.as_str()?)
        .then_some(reference)
    }

    pub(crate) fn insert_into(&self, payload: &mut Value) {
        if let Some(object) = payload.as_object_mut() {
            object.extend([
                ("migration_batch_count".into(), json!(self.batch_count)),
                (
                    "migration_selected_count".into(),
                    json!(self.selected_count),
                ),
                ("migration_success_count".into(), json!(self.success_count)),
                ("migration_failure_count".into(), json!(self.failure_count)),
                ("migration_batch_manifest".into(), json!(self.manifest)),
                ("migration_manifest_sha3".into(), json!(self.digest)),
            ]);
        }
    }
}

pub(crate) fn scheduler_migration_reference_is_valid(
    object: &Map<String, Value>,
    reconciled: bool,
) -> bool {
    let present = REFERENCE_KEYS.iter().any(|k| object.contains_key(*k));
    if object.get("job_name").and_then(Value::as_str) != Some(JOB) {
        return !present;
    }
    if !(present || reconciled || object.contains_key("completion_ack_binding")) {
        return true;
    }
    SchedulerMigrationReference::from_record(object).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> MigrationRunIdentity {
        MigrationRunIdentity::new(
            "2027-01-01T04:00:00Z".into(),
            "11111111-1111-4111-8111-111111111111".into(),
            i64::MAX,
        )
        .unwrap()
    }
    fn receipt(n: u32) -> MigrationBatchReceipt {
        MigrationBatchReceipt {
            ordinal: n,
            sequence_no: i64::MAX - 25 + i64::from(n),
            ledger_entry_id: format!("11111111-1111-4111-8111-{n:012}"),
            entry_hash: "ab".repeat(32),
            audit_event_id: format!("22222222-2222-4222-8222-{n:012}"),
            request_id: format!("33333333-3333-4333-8333-{n:012}"),
            batch_size: 1000,
            success_count: 1000,
            failure_count: 0,
        }
    }
    fn record(reference: &SchedulerMigrationReference) -> Value {
        let identity = identity();
        let mut value = json!({"job_name":JOB,"scheduled_at":identity.slot,"scheduler_owner_id":identity.owner,"scheduler_generation":identity.generation,
            "completion_ack_binding":"cd".repeat(32),"start_audit_event_id":"44444444-4444-4444-8444-444444444444","target_sequence_no":i64::MAX,"reconciled_entry_hash":"ef".repeat(32)});
        reference.insert_into(&mut value);
        value
    }
    #[test]
    fn maximum_manifest_and_legacy_scalar_shape() {
        let reference = SchedulerMigrationReference::from_rows(
            &identity(),
            (1..=20).map(receipt).collect(),
            20,
            20_000,
            20_000,
            0,
        )
        .unwrap();
        let payload = record(&reference);
        let restored =
            SchedulerMigrationReference::from_record(payload.as_object().unwrap()).unwrap();
        assert_eq!(restored, reference);
        assert!(
            crate::ledger::LedgerPayload::new(
                crate::ledger::LedgerEntryType::SchedulerJobReconciled,
                payload.clone()
            )
            .is_ok()
        );
        assert!(
            serde_json::to_vec(&payload).unwrap().len()
                <= crate::ledger::LEDGER_PAYLOAD_MAX_CANONICAL_BYTES
        );
        assert!(
            SchedulerMigrationReference::from_rows(
                &identity(),
                (1..=21).map(receipt).collect(),
                21,
                21_000,
                21_000,
                0
            )
            .is_none()
        );
        let legacy = json!({"batch_size":2,"success_count":2,"failure_count":0});
        assert!(scheduler_migration_batch_link_is_valid(
            legacy.as_object().unwrap()
        ));
        let mut linked = legacy.clone();
        identity().insert_batch_link(&mut linked, 1);
        assert!(
            crate::ledger::LedgerPayload::new(
                crate::ledger::LedgerEntryType::EnvelopeMigrationBatchCompleted,
                linked.clone()
            )
            .is_ok()
        );
        linked
            .as_object_mut()
            .unwrap()
            .remove("migration_batch_ordinal");
        assert!(!scheduler_migration_batch_link_is_valid(
            linked.as_object().unwrap()
        ));
        assert!(
            crate::ledger::LedgerPayload::new(
                crate::ledger::LedgerEntryType::EnvelopeMigrationBatchCompleted,
                legacy
            )
            .is_ok()
        );
    }
    #[test]
    fn manifest_canonicalization_counts_order_and_empty() {
        let reference = SchedulerMigrationReference::from_rows(
            &identity(),
            vec![receipt(1), receipt(2)],
            2,
            2000,
            2000,
            0,
        )
        .unwrap();
        for (key, value) in [
            ("migration_batch_count", json!(1)),
            ("migration_selected_count", json!(1)),
            ("migration_failure_count", json!(1)),
            ("migration_manifest_sha3", json!("ab".repeat(32))),
            (
                "migration_batch_manifest",
                json!(reference.manifest.replace('\n', "\r\n")),
            ),
            (
                "migration_batch_manifest",
                json!(reference.manifest.replace("|1000|1000|0", "|01000|1000|0")),
            ),
            (
                "migration_batch_manifest",
                json!(reference.manifest.trim_end()),
            ),
            ("migration_batch_manifest", json!([reference.manifest])),
        ] {
            let mut record = record(&reference);
            record[key] = value;
            assert!(
                !scheduler_migration_reference_is_valid(record.as_object().unwrap(), true),
                "{key}"
            );
        }
        let mut duplicate = receipt(2);
        duplicate.request_id = receipt(1).request_id;
        assert!(
            SchedulerMigrationReference::from_rows(
                &identity(),
                vec![receipt(1), duplicate],
                2,
                2000,
                2000,
                0
            )
            .is_none()
        );
        assert!(
            SchedulerMigrationReference::from_rows(
                &identity(),
                vec![receipt(2), receipt(1)],
                2,
                2000,
                2000,
                0
            )
            .is_none()
        );
        let empty =
            SchedulerMigrationReference::from_rows(&identity(), vec![], 0, 0, 0, 0).unwrap();
        assert!(scheduler_migration_reference_is_valid(
            record(&empty).as_object().unwrap(),
            true
        ));
        assert!(SchedulerMigrationReference::from_rows(&identity(), vec![], 0, 1, 1, 0).is_none());
        let old = json!({"job_name":JOB});
        assert!(scheduler_migration_reference_is_valid(
            old.as_object().unwrap(),
            false
        ));
        assert!(!scheduler_migration_reference_is_valid(
            old.as_object().unwrap(),
            true
        ));
    }
}
