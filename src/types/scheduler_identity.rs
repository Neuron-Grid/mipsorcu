//! Common schema checks for the optional, exact scheduler run identity.
//! Absence is only a legacy record; it is not reconciliation evidence.
use serde_json::{Map, Value};
use uuid::Uuid;

use super::SourceEventAt;

/// Only jobs whose successful body has no external or data-mutation side
/// effects may use the scope-backed manual success reconciliation.
pub(crate) fn scheduler_success_recovery_job_allowed(job: &str) -> bool {
    matches!(
        job,
        "monthly_hash_chain_verify"
            | "monthly_signature_verify"
            | "quarterly_signing_key_review_reminder"
            | "quarterly_auditor_privilege_review_reminder"
    )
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
