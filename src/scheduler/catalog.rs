use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ScheduledJobName {
    MonthlyHashChainVerify,
    MonthlySignatureVerify,
    MonthlyDigestGenerate,
    MonthlyArchiveUpload,
    MonthlyTimestampingObtain,
    DailyEnvelopeLazyMigration,
    QuarterlyRestoreDrillReminder,
    QuarterlySigningKeyReviewReminder,
    QuarterlyAuditorPrivilegeReviewReminder,
    SiemBufferFlush,
}

impl ScheduledJobName {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MonthlyHashChainVerify => "monthly_hash_chain_verify",
            Self::MonthlySignatureVerify => "monthly_signature_verify",
            Self::MonthlyDigestGenerate => "monthly_digest_generate",
            Self::MonthlyArchiveUpload => "monthly_archive_upload",
            Self::MonthlyTimestampingObtain => "monthly_timestamping_obtain",
            Self::DailyEnvelopeLazyMigration => "daily_envelope_lazy_migration",
            Self::QuarterlyRestoreDrillReminder => "quarterly_restore_drill_reminder",
            Self::QuarterlySigningKeyReviewReminder => "quarterly_signing_key_review_reminder",
            Self::QuarterlyAuditorPrivilegeReviewReminder => {
                "quarterly_auditor_privilege_review_reminder"
            }
            Self::SiemBufferFlush => "siem_buffer_flush",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScheduledJobSpec {
    pub(crate) name: ScheduledJobName,
    pub(crate) schedule: UtcSchedule,
    pub(crate) catch_up: bool,
    pub(crate) cron: &'static str,
    pub(crate) timeout: Duration,
}

/// Calendar rule for one scheduler slot. All rules are evaluated in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UtcSchedule {
    Monthly { hour: u8, minute: u8 },
    Daily { hour: u8, minute: u8 },
    Quarterly { hour: u8, minute: u8 },
    EveryFiveMinutes,
}

impl UtcSchedule {
    /// Return the latest scheduled slot at or before now.
    pub(crate) fn due_slot(self, now: time::OffsetDateTime) -> Option<time::OffsetDateTime> {
        let now = now.to_offset(time::UtcOffset::UTC);
        match self {
            Self::EveryFiveMinutes => {
                let minute = now.minute() - now.minute() % 5;
                Some(
                    now.replace_minute(minute)
                        .ok()?
                        .replace_second(0)
                        .ok()?
                        .replace_nanosecond(0)
                        .ok()?,
                )
            }
            Self::Monthly { hour, minute } => {
                let (year, month, _) = now.date().to_calendar_date();
                let scheduled = at_utc(
                    time::Date::from_calendar_date(year, month, 1).ok()?,
                    hour,
                    minute,
                )?;
                if now >= scheduled {
                    Some(scheduled)
                } else {
                    let (year, month) = add_months(year, month, -1)?;
                    at_utc(
                        time::Date::from_calendar_date(year, month, 1).ok()?,
                        hour,
                        minute,
                    )
                }
            }
            Self::Daily { hour, minute } => {
                let scheduled = at_utc(now.date(), hour, minute)?;
                if now >= scheduled {
                    Some(scheduled)
                } else {
                    at_utc(now.date().previous_day()?, hour, minute)
                }
            }
            Self::Quarterly { hour, minute } => {
                let (year, month, _) = now.date().to_calendar_date();
                let quarter_month =
                    time::Month::try_from(1 + ((u8::from(month) - 1) / 3) * 3).ok()?;
                let mut candidate = at_utc(
                    time::Date::from_calendar_date(year, quarter_month, 1).ok()?,
                    hour,
                    minute,
                )?;
                if candidate > now {
                    let (year, month) = add_months(year, quarter_month, -3)?;
                    candidate = at_utc(
                        time::Date::from_calendar_date(year, month, 1).ok()?,
                        hour,
                        minute,
                    )?;
                }
                Some(candidate)
            }
        }
    }

    /// Return the first scheduled slot strictly after after.
    #[cfg(test)]
    pub(crate) fn next_slot_after(
        self,
        after: time::OffsetDateTime,
    ) -> Option<time::OffsetDateTime> {
        let after = after.to_offset(time::UtcOffset::UTC);
        let due = self.due_slot(after)?;
        match self {
            Self::EveryFiveMinutes => due.checked_add(time::Duration::minutes(5)),
            Self::Daily { hour, minute } => {
                if due > after {
                    Some(due)
                } else {
                    at_utc(due.date().next_day()?, hour, minute)
                }
            }
            Self::Monthly { hour, minute } => {
                let (year, month, _) = due.date().to_calendar_date();
                let (year, month) = add_months(year, month, 1)?;
                at_utc(
                    time::Date::from_calendar_date(year, month, 1).ok()?,
                    hour,
                    minute,
                )
            }
            Self::Quarterly { hour, minute } => {
                let (year, month, _) = due.date().to_calendar_date();
                let (year, month) = add_months(year, month, 3)?;
                at_utc(
                    time::Date::from_calendar_date(year, month, 1).ok()?,
                    hour,
                    minute,
                )
            }
        }
    }
}

fn at_utc(date: time::Date, hour: u8, minute: u8) -> Option<time::OffsetDateTime> {
    Some(
        time::PrimitiveDateTime::new(date, time::Time::from_hms(hour, minute, 0).ok()?)
            .assume_utc(),
    )
}

fn add_months(year: i32, month: time::Month, delta: i32) -> Option<(i32, time::Month)> {
    let index = year
        .checked_mul(12)?
        .checked_add(month as i32 - 1)?
        .checked_add(delta)?;
    let year = index.div_euclid(12);
    let month = time::Month::try_from((index.rem_euclid(12) + 1) as u8).ok()?;
    Some((year, month))
}

pub(crate) const MONTHLY_JOB_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub(crate) const DAILY_ENVELOPE_MIGRATION_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
pub(crate) const REMINDER_JOB_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub(crate) const SIEM_BUFFER_FLUSH_TIMEOUT: Duration = Duration::from_secs(2 * 60);
pub(crate) const SCHEDULER_LOCK_TTL_SECONDS: u32 = 60 * 60;

pub(crate) const SCHEDULED_JOB_SPECS: &[ScheduledJobSpec] = &[
    ScheduledJobSpec {
        name: ScheduledJobName::MonthlyHashChainVerify,
        schedule: UtcSchedule::Monthly { hour: 2, minute: 0 },
        catch_up: true,
        cron: "0 0 2 1 * *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::MonthlySignatureVerify,
        schedule: UtcSchedule::Monthly {
            hour: 2,
            minute: 30,
        },
        catch_up: true,
        cron: "0 30 2 1 * *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::MonthlyDigestGenerate,
        schedule: UtcSchedule::Monthly { hour: 3, minute: 0 },
        catch_up: false,
        cron: "0 0 3 1 * *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::MonthlyArchiveUpload,
        schedule: UtcSchedule::Monthly {
            hour: 3,
            minute: 30,
        },
        catch_up: false,
        cron: "0 30 3 1 * *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::MonthlyTimestampingObtain,
        schedule: UtcSchedule::Monthly { hour: 4, minute: 0 },
        catch_up: false,
        cron: "0 0 4 1 * *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::DailyEnvelopeLazyMigration,
        schedule: UtcSchedule::Daily { hour: 4, minute: 0 },
        catch_up: false,
        cron: "0 0 4 * * *",
        timeout: DAILY_ENVELOPE_MIGRATION_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::QuarterlyRestoreDrillReminder,
        schedule: UtcSchedule::Quarterly { hour: 5, minute: 0 },
        catch_up: false,
        cron: "0 0 5 1 1,4,7,10 *",
        timeout: MONTHLY_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::QuarterlySigningKeyReviewReminder,
        schedule: UtcSchedule::Quarterly {
            hour: 5,
            minute: 10,
        },
        catch_up: false,
        cron: "0 10 5 1 1,4,7,10 *",
        timeout: REMINDER_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::QuarterlyAuditorPrivilegeReviewReminder,
        schedule: UtcSchedule::Quarterly {
            hour: 5,
            minute: 20,
        },
        catch_up: false,
        cron: "0 20 5 1 1,4,7,10 *",
        timeout: REMINDER_JOB_TIMEOUT,
    },
    ScheduledJobSpec {
        name: ScheduledJobName::SiemBufferFlush,
        schedule: UtcSchedule::EveryFiveMinutes,
        catch_up: false,
        cron: "0 */5 * * * *",
        timeout: SIEM_BUFFER_FLUSH_TIMEOUT,
    },
];

#[cfg(test)]
mod tests {
    use super::{SCHEDULED_JOB_SPECS, ScheduledJobName, UtcSchedule};
    use time::{OffsetDateTime, macros::datetime};

    fn instant(value: OffsetDateTime) -> OffsetDateTime {
        value.to_offset(time::UtcOffset::UTC)
    }

    #[test]
    fn typed_schedule_matches_all_diagnostic_cron_expressions() {
        let expected = [
            (
                ScheduledJobName::MonthlyHashChainVerify,
                "0 0 2 1 * *",
                UtcSchedule::Monthly { hour: 2, minute: 0 },
                true,
            ),
            (
                ScheduledJobName::MonthlySignatureVerify,
                "0 30 2 1 * *",
                UtcSchedule::Monthly {
                    hour: 2,
                    minute: 30,
                },
                true,
            ),
            (
                ScheduledJobName::MonthlyDigestGenerate,
                "0 0 3 1 * *",
                UtcSchedule::Monthly { hour: 3, minute: 0 },
                false,
            ),
            (
                ScheduledJobName::MonthlyArchiveUpload,
                "0 30 3 1 * *",
                UtcSchedule::Monthly {
                    hour: 3,
                    minute: 30,
                },
                false,
            ),
            (
                ScheduledJobName::MonthlyTimestampingObtain,
                "0 0 4 1 * *",
                UtcSchedule::Monthly { hour: 4, minute: 0 },
                false,
            ),
            (
                ScheduledJobName::DailyEnvelopeLazyMigration,
                "0 0 4 * * *",
                UtcSchedule::Daily { hour: 4, minute: 0 },
                false,
            ),
            (
                ScheduledJobName::QuarterlyRestoreDrillReminder,
                "0 0 5 1 1,4,7,10 *",
                UtcSchedule::Quarterly { hour: 5, minute: 0 },
                false,
            ),
            (
                ScheduledJobName::QuarterlySigningKeyReviewReminder,
                "0 10 5 1 1,4,7,10 *",
                UtcSchedule::Quarterly {
                    hour: 5,
                    minute: 10,
                },
                false,
            ),
            (
                ScheduledJobName::QuarterlyAuditorPrivilegeReviewReminder,
                "0 20 5 1 1,4,7,10 *",
                UtcSchedule::Quarterly {
                    hour: 5,
                    minute: 20,
                },
                false,
            ),
            (
                ScheduledJobName::SiemBufferFlush,
                "0 */5 * * * *",
                UtcSchedule::EveryFiveMinutes,
                false,
            ),
        ];
        assert_eq!(SCHEDULED_JOB_SPECS.len(), expected.len());
        for (spec, (name, cron, schedule, catch_up)) in SCHEDULED_JOB_SPECS.iter().zip(expected) {
            assert_eq!(spec.name, name);
            assert_eq!(spec.cron, cron);
            assert_eq!(spec.schedule, schedule);
            assert_eq!(spec.catch_up, catch_up);
        }
    }

    #[test]
    fn daily_schedule_handles_leap_day_and_strict_next_slot() {
        let schedule = UtcSchedule::Daily { hour: 4, minute: 0 };
        assert_eq!(
            schedule.due_slot(datetime!(2024-03-01 3:59 UTC)),
            Some(datetime!(2024-02-29 4:00 UTC)),
        );
        assert_eq!(
            schedule.next_slot_after(datetime!(2024-02-29 4:00 UTC)),
            Some(datetime!(2024-03-01 4:00 UTC)),
        );
        assert_eq!(
            schedule.due_slot(datetime!(2024-02-29 4:00 UTC)),
            Some(datetime!(2024-02-29 4:00 UTC)),
        );
    }

    #[test]
    fn monthly_schedule_crosses_year_boundary_and_february_length() {
        let schedule = UtcSchedule::Monthly { hour: 3, minute: 0 };
        assert_eq!(
            schedule.due_slot(datetime!(2024-02-29 3:00 UTC)),
            Some(datetime!(2024-02-01 3:00 UTC)),
        );
        assert_eq!(
            schedule.next_slot_after(datetime!(2023-12-31 23:59 UTC)),
            Some(datetime!(2024-01-01 3:00 UTC)),
        );
    }

    #[test]
    fn quarterly_schedule_uses_calendar_quarters_at_year_boundary() {
        let schedule = UtcSchedule::Quarterly {
            hour: 5,
            minute: 10,
        };
        assert_eq!(
            schedule.due_slot(datetime!(2024-04-01 5:09 UTC)),
            Some(datetime!(2024-01-01 5:10 UTC)),
        );
        assert_eq!(
            schedule.due_slot(datetime!(2024-04-01 5:10 UTC)),
            Some(datetime!(2024-04-01 5:10 UTC)),
        );
        assert_eq!(
            schedule.next_slot_after(datetime!(2024-10-01 5:10 UTC)),
            Some(datetime!(2025-01-01 5:10 UTC)),
        );
    }

    #[test]
    fn five_minute_schedule_rounds_down_and_advances_strictly() {
        let schedule = UtcSchedule::EveryFiveMinutes;
        assert_eq!(
            schedule.due_slot(datetime!(2024-12-31 23:59:59 UTC)),
            Some(datetime!(2024-12-31 23:55 UTC)),
        );
        assert_eq!(
            schedule.next_slot_after(datetime!(2024-12-31 23:55 UTC)),
            Some(datetime!(2025-01-01 0:00 UTC)),
        );
    }

    #[test]
    fn calendar_slots_are_returned_in_utc_for_offset_inputs() {
        let schedule = UtcSchedule::Daily { hour: 4, minute: 0 };
        let local = datetime!(2024-01-01 13:30 +09:00);
        assert_eq!(
            schedule.due_slot(local),
            Some(datetime!(2024-01-01 4:00 UTC)),
        );
        assert_eq!(
            schedule.next_slot_after(local),
            Some(datetime!(2024-01-02 4:00 UTC)),
        );
        assert_eq!(instant(local).offset(), time::UtcOffset::UTC);
    }
}
