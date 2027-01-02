//! Run-specific archive postcondition identity, without raw storage credentials,
//! owner IDs or object VersionId. The signed scheduler record remains scalar.
use super::{SchedulerDigestReference, scheduler_owner_is_canonical};
use crate::archive::{ArchiveObjectKey, s3::recovery::AwsArchiveRecoveryEvidence};
use crate::ledger::MonthlyDigestPeriod;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const BUSINESS_KEYS: [&str; 6] = [
    "archive_key",
    "archive_ledger_entry_id",
    "archive_ledger_entry_hash",
    "archive_ledger_sequence_no",
    "archive_audit_event_id",
    "archive_request_id",
];
const EVIDENCE_KEYS: [&str; 4] = [
    "archive_destination_binding",
    "archive_version_binding",
    "archive_package_binding",
    "archive_retain_until",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveBusinessReference {
    pub(crate) target_year_month: String,
    pub(crate) digest_hash: String,
    pub(crate) archive_key: String,
    pub(crate) archive_ledger_entry_id: String,
    pub(crate) archive_ledger_entry_hash: String,
    pub(crate) archive_ledger_sequence_no: i64,
    pub(crate) archive_audit_event_id: String,
    pub(crate) archive_request_id: String,
}

pub(crate) fn exact_lower_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl ArchiveBusinessReference {
    pub(crate) fn checked(&self) -> bool {
        let Ok(period) = MonthlyDigestPeriod::parse(&self.target_year_month) else {
            return false;
        };
        let Ok(key) = ArchiveObjectKey::for_monthly_digest(&period) else {
            return false;
        };
        key.as_str() == self.archive_key
            && exact_lower_hash(&self.digest_hash)
            && exact_lower_hash(&self.archive_ledger_entry_hash)
            && self.archive_ledger_sequence_no > 0
            && [
                &self.archive_ledger_entry_id,
                &self.archive_audit_event_id,
                &self.archive_request_id,
            ]
            .into_iter()
            .all(|v| scheduler_owner_is_canonical(&Value::String(v.clone())))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct SchedulerArchiveReference {
    pub(crate) business: ArchiveBusinessReference,
    pub(crate) observation: AwsArchiveRecoveryEvidence,
}

impl SchedulerArchiveReference {
    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        let collect = |keys: &[&str]| -> Option<Value> {
            keys.iter()
                .map(|k| Some(((*k).to_owned(), object.get(*k)?.clone())))
                .collect::<Option<Map<String, Value>>>()
                .map(Value::Object)
        };
        let mut business = BUSINESS_KEYS.to_vec();
        business.extend(["target_year_month", "digest_hash"]);
        let business: ArchiveBusinessReference =
            serde_json::from_value(collect(&business)?).ok()?;
        let observation: AwsArchiveRecoveryEvidence =
            serde_json::from_value(collect(&EVIDENCE_KEYS)?).ok()?;
        (business.checked() && observation.is_valid()).then_some(Self {
            business,
            observation,
        })
    }
    pub(crate) fn insert_into(&self, value: &mut Value) {
        if let Some(target) = value.as_object_mut() {
            for fields in [
                serde_json::to_value(&self.business),
                serde_json::to_value(&self.observation),
            ] {
                if let Ok(Value::Object(fields)) = fields {
                    target.extend(fields);
                }
            }
        }
    }
}

pub(crate) fn scheduler_archive_reference_is_valid(
    object: &Map<String, Value>,
    reconciled: bool,
) -> bool {
    let is_archive =
        object.get("job_name").and_then(Value::as_str) == Some("monthly_archive_upload");
    let present = BUSINESS_KEYS
        .into_iter()
        .chain(EVIDENCE_KEYS)
        .any(|k| object.contains_key(k));
    if !is_archive {
        return !present;
    }
    if !(present || reconciled || object.contains_key("completion_ack_binding")) {
        return true;
    }
    let Some(archive) = SchedulerArchiveReference::from_record(object) else {
        return false;
    };
    let Some(digest) = SchedulerDigestReference::from_record(object) else {
        return false;
    };
    archive.business.target_year_month == digest.target_year_month
        && archive.business.digest_hash == digest.digest_hash
        && archive.business.archive_ledger_sequence_no > digest.digest_ledger_sequence_no
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn archive_reference_is_all_or_nothing_and_bound_to_digest() {
        let old = json!({"job_name":"monthly_archive_upload","target_year_month":"2026-12"});
        assert!(scheduler_archive_reference_is_valid(
            old.as_object().unwrap(),
            false
        ));
        assert!(!scheduler_archive_reference_is_valid(
            old.as_object().unwrap(),
            true
        ));
        let full = json!({"job_name":"monthly_archive_upload","target_year_month":"2026-12","digest_hash":"ab".repeat(32),"digest_ledger_entry_id":"11111111-1111-4111-8111-111111111111","digest_ledger_entry_hash":"cd".repeat(32),"digest_ledger_sequence_no":2,"digest_audit_event_id":"22222222-2222-4222-8222-222222222222","digest_request_id":"33333333-3333-4333-8333-333333333333",
 "archive_key":"digests/2026-12/digest.json","archive_ledger_entry_id":"44444444-4444-4444-8444-444444444444","archive_ledger_entry_hash":"de".repeat(32),"archive_ledger_sequence_no":3,"archive_audit_event_id":"55555555-5555-4555-8555-555555555555","archive_request_id":"66666666-6666-4666-8666-666666666666","archive_destination_binding":"ef".repeat(32),"archive_version_binding":"ac".repeat(32),"archive_package_binding":"bd".repeat(32),"archive_retain_until":"2027-02-01T00:00:00Z"});
        let object = full.as_object().unwrap();
        assert!(scheduler_archive_reference_is_valid(object, true));
        for key in BUSINESS_KEYS.into_iter().chain(EVIDENCE_KEYS) {
            let mut partial = object.clone();
            partial.remove(key);
            assert!(
                !scheduler_archive_reference_is_valid(&partial, true),
                "{key}"
            );
        }
        for (key, val) in [
            ("archive_key", json!("wrong")),
            ("archive_ledger_sequence_no", json!(1)),
            ("archive_version_binding", json!("xx".repeat(32))),
            ("job_name", json!("monthly_timestamping_obtain")),
        ] {
            let mut wrong = object.clone();
            wrong.insert(key.into(), val);
            assert!(!scheduler_archive_reference_is_valid(&wrong, true), "{key}");
        }
    }
}
