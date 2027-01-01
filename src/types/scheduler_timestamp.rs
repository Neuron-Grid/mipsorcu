//! Run-specific preserved timestamp-token postcondition identity, without raw storage credentials,
//! owner IDs or object VersionId. The signed scheduler record remains scalar.
use super::{SchedulerDigestReference, scheduler_owner_is_canonical};
use crate::archive::{ArchiveObjectKey, s3::recovery::AwsArchiveRecoveryEvidence};
use crate::ledger::MonthlyDigestPeriod;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const BUSINESS_KEYS: [&str; 7] = [
    "timestamp_key",
    "timestamp_token_hash",
    "timestamp_ledger_entry_id",
    "timestamp_ledger_entry_hash",
    "timestamp_ledger_sequence_no",
    "timestamp_audit_event_id",
    "timestamp_request_id",
];
const EVIDENCE_KEYS: [&str; 4] = [
    "timestamp_destination_binding",
    "timestamp_version_binding",
    "timestamp_package_binding",
    "timestamp_retain_until",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TimestampBusinessReference {
    pub(crate) target_year_month: String,
    pub(crate) digest_hash: String,
    pub(crate) timestamp_key: String,
    pub(crate) timestamp_token_hash: String,
    pub(crate) timestamp_ledger_entry_id: String,
    pub(crate) timestamp_ledger_entry_hash: String,
    pub(crate) timestamp_ledger_sequence_no: i64,
    pub(crate) timestamp_audit_event_id: String,
    pub(crate) timestamp_request_id: String,
}

impl TimestampBusinessReference {
    pub(crate) fn checked(&self) -> bool {
        let Ok(period) = MonthlyDigestPeriod::parse(&self.target_year_month) else {
            return false;
        };
        let Ok(key) = ArchiveObjectKey::for_timestamping_token(&period) else {
            return false;
        };
        key.as_str() == self.timestamp_key
            && crate::types::scheduler_archive::exact_lower_hash(&self.digest_hash)
            && crate::types::scheduler_archive::exact_lower_hash(&self.timestamp_token_hash)
            && crate::types::scheduler_archive::exact_lower_hash(&self.timestamp_ledger_entry_hash)
            && self.timestamp_ledger_sequence_no > 0
            && [
                &self.timestamp_ledger_entry_id,
                &self.timestamp_audit_event_id,
                &self.timestamp_request_id,
            ]
            .into_iter()
            .all(|v| scheduler_owner_is_canonical(&Value::String(v.clone())))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SchedulerTimestampReference {
    pub(crate) business: TimestampBusinessReference,
    pub(crate) observation: AwsArchiveRecoveryEvidence,
    pub(crate) trust_binding: String,
}

impl SchedulerTimestampReference {
    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        let collect = |keys: &[&str]| -> Option<Value> {
            keys.iter()
                .map(|k| Some(((*k).to_owned(), object.get(*k)?.clone())))
                .collect::<Option<Map<String, Value>>>()
                .map(Value::Object)
        };
        let mut business = BUSINESS_KEYS.to_vec();
        business.extend(["target_year_month", "digest_hash"]);
        let business: TimestampBusinessReference =
            serde_json::from_value(collect(&business)?).ok()?;
        let observation_fields = collect(&EVIDENCE_KEYS)?;
        let canonical = observation_fields
            .as_object()?
            .iter()
            .map(|(k, v)| (k.replacen("timestamp_", "archive_", 1), v.clone()))
            .collect::<Map<String, Value>>();
        let observation: AwsArchiveRecoveryEvidence =
            serde_json::from_value(Value::Object(canonical)).ok()?;
        let trust_binding = object.get("timestamp_trust_binding")?.as_str()?.to_owned();
        (business.checked()
            && observation.is_valid()
            && crate::types::scheduler_archive::exact_lower_hash(&trust_binding))
        .then_some(Self {
            business,
            observation,
            trust_binding,
        })
    }
    pub(crate) fn insert_into(&self, value: &mut Value) {
        if let Some(target) = value.as_object_mut() {
            if let Ok(Value::Object(fields)) = serde_json::to_value(&self.business) {
                target.extend(fields);
            }
            if let Ok(Value::Object(fields)) = serde_json::to_value(&self.observation) {
                target.extend(
                    fields
                        .into_iter()
                        .map(|(k, v)| (k.replacen("archive_", "timestamp_", 1), v)),
                );
            }
            target.insert(
                "timestamp_trust_binding".into(),
                Value::String(self.trust_binding.clone()),
            );
        }
    }
}

pub(crate) fn scheduler_timestamp_reference_is_valid(
    object: &Map<String, Value>,
    reconciled: bool,
) -> bool {
    let is_timestamp =
        object.get("job_name").and_then(Value::as_str) == Some("monthly_timestamping_obtain");
    let present = BUSINESS_KEYS
        .into_iter()
        .chain(EVIDENCE_KEYS)
        .chain(["timestamp_trust_binding"])
        .any(|k| object.contains_key(k));
    if !is_timestamp {
        return !present;
    }
    if !(present || reconciled || object.contains_key("completion_ack_binding")) {
        return true;
    }
    let Some(timestamp) = SchedulerTimestampReference::from_record(object) else {
        return false;
    };
    let Some(digest) = SchedulerDigestReference::from_record(object) else {
        return false;
    };
    timestamp.business.target_year_month == digest.target_year_month
        && timestamp.business.digest_hash == digest.digest_hash
        && timestamp.business.timestamp_ledger_sequence_no > digest.digest_ledger_sequence_no
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timestamp_reference_is_all_or_nothing_and_bound_to_digest() {
        let old = json!({"job_name":"monthly_timestamping_obtain","target_year_month":"2026-12"});
        assert!(scheduler_timestamp_reference_is_valid(
            old.as_object().unwrap(),
            false
        ));
        assert!(!scheduler_timestamp_reference_is_valid(
            old.as_object().unwrap(),
            true
        ));
        let mut full = json!({"job_name":"monthly_timestamping_obtain","target_year_month":"2026-12","digest_hash":"ab".repeat(32),"digest_ledger_entry_id":"11111111-1111-4111-8111-111111111111","digest_ledger_entry_hash":"cd".repeat(32),"digest_ledger_sequence_no":2,"digest_audit_event_id":"22222222-2222-4222-8222-222222222222","digest_request_id":"33333333-3333-4333-8333-333333333333",
 "timestamp_key":"timestamping/2026-12/token.tsr","timestamp_ledger_entry_id":"44444444-4444-4444-8444-444444444444","timestamp_ledger_entry_hash":"de".repeat(32),"timestamp_ledger_sequence_no":3,"timestamp_audit_event_id":"55555555-5555-4555-8555-555555555555","timestamp_request_id":"66666666-6666-4666-8666-666666666666","timestamp_token_hash":"ca".repeat(32),"timestamp_destination_binding":"ef".repeat(32),"timestamp_version_binding":"ac".repeat(32),"timestamp_package_binding":"bd".repeat(32),"timestamp_retain_until":"2027-02-01T00:00:00Z","timestamp_trust_binding":"de".repeat(32)});
        assert!(scheduler_timestamp_reference_is_valid(
            full.as_object().unwrap(),
            true
        ));
        let reference =
            SchedulerTimestampReference::from_record(full.as_object().unwrap()).unwrap();
        let mut fields = json!({});
        reference.insert_into(&mut fields);
        assert_eq!(
            reference,
            SchedulerTimestampReference::from_record(fields.as_object().unwrap()).unwrap()
        );
        let object = full.as_object_mut().unwrap();
        for key in BUSINESS_KEYS
            .into_iter()
            .chain(EVIDENCE_KEYS)
            .chain(["timestamp_trust_binding"])
        {
            let prior = object.remove(key).unwrap();
            assert!(
                !scheduler_timestamp_reference_is_valid(object, true),
                "{key}"
            );
            object.insert(key.into(), prior);
        }
        for (key, value) in [
            ("timestamp_key", json!("timestamping/2026-11/token.tsr")),
            ("timestamp_ledger_sequence_no", json!(2)),
            ("timestamp_trust_binding", json!("not-a-hash")),
            ("timestamp_token_hash", json!("AB".repeat(32))),
            ("job_name", json!("monthly_archive_upload")),
        ] {
            let prior = object.insert(key.into(), value).unwrap();
            assert!(
                !scheduler_timestamp_reference_is_valid(object, true),
                "{key}"
            );
            object.insert(key.into(), prior);
        }
    }
}
