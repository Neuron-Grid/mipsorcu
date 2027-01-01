//! Exact successful internal restore-test business result. No sample contents,
//! plaintext, current-secret identities or backup availability are asserted.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const KEYS: [&str; 6] = [
    "restore_audit_event_id",
    "restore_ledger_entry_hash",
    "restore_ledger_entry_id",
    "restore_ledger_sequence_no",
    "restore_request_id",
    "restore_sample_count",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SchedulerRestoreReference {
    pub(crate) restore_audit_event_id: String,
    pub(crate) restore_ledger_entry_hash: String,
    pub(crate) restore_ledger_entry_id: String,
    pub(crate) restore_ledger_sequence_no: i64,
    pub(crate) restore_request_id: String,
    pub(crate) restore_sample_count: u32,
}

impl SchedulerRestoreReference {
    pub(crate) fn checked(&self) -> bool {
        self.restore_ledger_sequence_no > 0
            && self.restore_sample_count <= 1000
            && super::scheduler_archive::exact_lower_hash(&self.restore_ledger_entry_hash)
            && [
                &self.restore_audit_event_id,
                &self.restore_ledger_entry_id,
                &self.restore_request_id,
            ]
            .into_iter()
            .all(|id| super::scheduler_owner_is_canonical(&Value::String(id.clone())))
    }

    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        let fields = KEYS
            .into_iter()
            .map(|k| Some((k.to_owned(), object.get(k)?.clone())))
            .collect::<Option<Map<String, Value>>>()?;
        let reference: Self = serde_json::from_value(Value::Object(fields)).ok()?;
        reference.checked().then_some(reference)
    }

    pub(crate) fn insert_into(&self, object: &mut Value) {
        if let Ok(Value::Object(fields)) = serde_json::to_value(self)
            && let Some(target) = object.as_object_mut()
        {
            target.extend(fields);
        }
    }
}

pub(crate) fn scheduler_restore_reference_is_valid(
    object: &Map<String, Value>,
    reconciled: bool,
) -> bool {
    let present = KEYS.iter().any(|key| object.contains_key(*key));
    if object.get("job_name").and_then(Value::as_str) != Some("quarterly_restore_drill_reminder") {
        return !present;
    }
    if !(present || reconciled || object.contains_key("completion_ack_binding")) {
        return true;
    }
    SchedulerRestoreReference::from_record(object).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_restore_reference_or_legacy_without_ack() {
        let old = json!({"job_name":"quarterly_restore_drill_reminder"});
        assert!(scheduler_restore_reference_is_valid(
            old.as_object().unwrap(),
            false
        ));
        assert!(!scheduler_restore_reference_is_valid(
            old.as_object().unwrap(),
            true
        ));
        let mut full = json!({"job_name":"quarterly_restore_drill_reminder","restore_audit_event_id":"11111111-1111-4111-8111-111111111111","restore_ledger_entry_id":"22222222-2222-4222-8222-222222222222","restore_ledger_entry_hash":"af".repeat(32),"restore_ledger_sequence_no":1,"restore_request_id":"33333333-3333-4333-8333-333333333333","restore_sample_count":0});
        assert!(scheduler_restore_reference_is_valid(
            full.as_object().unwrap(),
            true
        ));
        let object = full.as_object_mut().unwrap();
        for k in KEYS {
            let prior = object.remove(k).unwrap();
            assert!(!scheduler_restore_reference_is_valid(object, true), "{k}");
            object.insert(k.into(), prior);
        }
        object.insert("restore_sample_count".into(), json!(1001));
        assert!(!scheduler_restore_reference_is_valid(object, true));
        object.insert("restore_sample_count".into(), json!(1));
        object.insert("job_name".into(), json!("monthly_hash_chain_verify"));
        assert!(!scheduler_restore_reference_is_valid(object, true));
    }
}
