//! Common schema checks for the optional, exact scheduler run identity.
//! Absence is only a legacy record; it is not reconciliation evidence.
use serde_json::{Map, Value};
use uuid::Uuid;

use super::SourceEventAt;

/// Job eligibility is not authorization: every recovery still requires exact
/// run/scope, ACK, signed business postconditions and, where applicable, an
/// independent external observation before any mutation.
pub(crate) fn scheduler_success_recovery_job_allowed(job: &str) -> bool {
    matches!(
        job,
        "monthly_hash_chain_verify"
            | "monthly_signature_verify"
            | "quarterly_signing_key_review_reminder"
            | "quarterly_auditor_privilege_review_reminder"
            | "quarterly_restore_drill_reminder"
            | "daily_envelope_lazy_migration"
            | "monthly_digest_generate"
            | "monthly_archive_upload"
            | "monthly_timestamping_obtain"
    )
}

/// Public metadata identity of the unique signed monthly digest result. This
/// proves the run's result, not that it created an already-existing digest.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SchedulerDigestReference {
    pub(crate) target_year_month: String,
    pub(crate) digest_hash: String,
    pub(crate) digest_ledger_entry_id: String,
    pub(crate) digest_ledger_entry_hash: String,
    pub(crate) digest_ledger_sequence_no: i64,
    pub(crate) digest_audit_event_id: String,
    pub(crate) digest_request_id: String,
}
const DIGEST_REFERENCE_KEYS: [&str; 6] = [
    "digest_hash",
    "digest_ledger_entry_id",
    "digest_ledger_entry_hash",
    "digest_ledger_sequence_no",
    "digest_audit_event_id",
    "digest_request_id",
];
impl SchedulerDigestReference {
    pub(crate) fn checked(&self) -> bool {
        let hex = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        let uuid = |s: &str| Uuid::parse_str(s).is_ok_and(|id| id.hyphenated().to_string() == s);
        crate::ledger::MonthlyDigestPeriod::parse(&self.target_year_month).is_ok()
            && hex(&self.digest_hash)
            && hex(&self.digest_ledger_entry_hash)
            && self.digest_ledger_sequence_no > 0
            && uuid(&self.digest_ledger_entry_id)
            && uuid(&self.digest_audit_event_id)
            && uuid(&self.digest_request_id)
    }
    pub(crate) fn from_record(object: &Map<String, Value>) -> Option<Self> {
        let mut fields = Map::new();
        for key in DIGEST_REFERENCE_KEYS
            .into_iter()
            .chain(["target_year_month"])
        {
            fields.insert(key.into(), object.get(key)?.clone());
        }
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
/// Existing keyless completions remain readable. The complete reference is
/// mandatory whenever a digest ACK or reconciliation is created.
pub(crate) fn scheduler_digest_reference_is_valid(
    object: &Map<String, Value>,
    reconciled: bool,
) -> bool {
    let is_digest = matches!(
        object.get("job_name").and_then(Value::as_str),
        Some("monthly_digest_generate" | "monthly_archive_upload" | "monthly_timestamping_obtain")
    );
    let has_reference = DIGEST_REFERENCE_KEYS
        .iter()
        .any(|key| object.contains_key(*key));
    if !is_digest {
        return !has_reference && (!reconciled || !object.contains_key("target_year_month"));
    }
    if !(has_reference || reconciled || object.contains_key("completion_ack_binding")) {
        return true;
    }
    let Some(reference) = SchedulerDigestReference::from_record(object) else {
        return false;
    };
    let Some(slot) = object
        .get("scheduled_at")
        .and_then(Value::as_str)
        .and_then(|s| SourceEventAt::parse(s).ok())
    else {
        return false;
    };
    let Ok(at) = time::OffsetDateTime::parse(
        slot.as_str(),
        &time::format_description::well_known::Rfc3339,
    ) else {
        return false;
    };
    let date = at.to_offset(time::UtcOffset::UTC).date();
    let Some(previous) = time::Date::from_calendar_date(date.year(), date.month(), 1)
        .ok()
        .and_then(time::Date::previous_day)
    else {
        return false;
    };
    reference.target_year_month
        == format!("{:04}-{:02}", previous.year(), u8::from(previous.month()))
        && scheduler_identity_is_valid(object, false)
        && object.contains_key("scheduler_generation")
}

pub(crate) fn scheduler_owner_is_canonical(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        Uuid::parse_str(text).is_ok_and(|uuid| uuid.hyphenated().to_string() == text)
    })
}

pub(crate) fn scheduler_identity_is_valid(
    object: &Map<String, Value>,
    allow_legacy_slot: bool,
) -> bool {
    let slot = object.get("scheduled_at");
    let owner = object.get("scheduler_owner_id");
    let generation = object.get("scheduler_generation");
    match (slot, owner, generation) {
        (None, None, None) => true,
        (Some(_), None, None) => allow_legacy_slot,
        (Some(slot), Some(owner), Some(generation)) => {
            slot.as_str()
                .is_some_and(|text| SourceEventAt::parse(text).is_ok())
                && scheduler_owner_is_canonical(owner)
                && generation.as_i64().is_some_and(|value| value > 0)
                && object
                    .get("job_name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.trim().is_empty())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn complete() -> Map<String, Value> {
        json!({
            "job_name": "monthly_digest_generate",
            "scheduled_at": "2026-06-01T00:00:00Z",
            "scheduler_owner_id": "11111111-1111-4111-8111-111111111111",
            "scheduler_generation": 71
        })
        .as_object()
        .expect("object")
        .clone()
    }

    #[test]
    fn digest_recovery_reference_is_exact_and_legacy_completion_only() {
        let mut old = complete();
        old.insert("target_year_month".into(), json!("2026-05"));
        assert!(scheduler_digest_reference_is_valid(&old, false));
        assert!(!scheduler_digest_reference_is_valid(&old, true));
        old.insert("completion_ack_binding".into(), json!("ab".repeat(32)));
        assert!(!scheduler_digest_reference_is_valid(&old, false));
        let mut complete = Value::Object(old);
        let reference = SchedulerDigestReference {
            target_year_month: "2026-05".into(),
            digest_hash: "ab".repeat(32),
            digest_ledger_entry_id: "11111111-1111-4111-8111-111111111111".into(),
            digest_ledger_entry_hash: "cd".repeat(32),
            digest_ledger_sequence_no: 12,
            digest_audit_event_id: "22222222-2222-4222-8222-222222222222".into(),
            digest_request_id: "33333333-3333-4333-8333-333333333333".into(),
        };
        reference.insert_into(&mut complete);
        let object = complete.as_object().unwrap();
        assert!(scheduler_digest_reference_is_valid(object, true));
        for k in DIGEST_REFERENCE_KEYS
            .into_iter()
            .chain(["target_year_month"])
        {
            let mut incomplete = object.clone();
            incomplete.remove(k);
            assert!(
                !scheduler_digest_reference_is_valid(&incomplete, true),
                "{k}"
            );
        }
        for (k, v) in [
            ("target_year_month", json!("2026-06")),
            ("digest_hash", json!("AB".repeat(32))),
            ("digest_ledger_sequence_no", json!(0)),
            ("job_name", json!("daily_envelope_lazy_migration")),
        ] {
            let mut wrong = object.clone();
            wrong.insert(k.into(), v);
            assert!(!scheduler_digest_reference_is_valid(&wrong, true), "{k}");
        }
    }

    #[test]
    fn exact_identity_is_all_or_nothing() {
        let complete = complete();
        assert!(scheduler_identity_is_valid(&complete, false));
        for key in [
            "scheduled_at",
            "scheduler_owner_id",
            "scheduler_generation",
            "job_name",
        ] {
            let mut partial = complete.clone();
            partial.remove(key);
            assert!(!scheduler_identity_is_valid(&partial, false));
            assert!(!scheduler_identity_is_valid(&partial, true));
        }
        let mut legacy = complete.clone();
        legacy.remove("scheduler_owner_id");
        legacy.remove("scheduler_generation");
        assert!(scheduler_identity_is_valid(&legacy, true));
        assert!(!scheduler_identity_is_valid(&legacy, false));
        legacy.remove("scheduled_at");
        assert!(scheduler_identity_is_valid(&legacy, false));
    }

    #[test]
    fn rejects_noncanonical_and_out_of_range_identity() {
        for (key, invalid) in [
            (
                "scheduler_owner_id",
                json!("AAAAAAAA-1111-4111-8111-111111111111"),
            ),
            ("scheduler_owner_id", json!("not-a-uuid")),
            ("scheduler_generation", json!(0)),
            ("scheduler_generation", json!(-1)),
            ("scheduler_generation", json!(u64::MAX)),
            ("scheduler_generation", json!(1.5)),
            ("scheduler_generation", json!("71")),
            ("scheduled_at", json!("2026-06-01T00:00:00+00:00")),
            ("scheduled_at", json!("2026-02-30T00:00:00Z")),
            ("job_name", json!("")),
        ] {
            let mut wrong = complete();
            wrong.insert(key.to_owned(), invalid);
            assert!(!scheduler_identity_is_valid(&wrong, true));
        }
    }
}
