-- Expand successful audit-only scheduler settlement to two quarterly review
-- reminders. Existing reconciliation records without a start ID remain
-- verifiable; new mutations require a signed, exact lifecycle observation.
create function public.scheduler_success_recovery_job_allowed(p_job text)
returns boolean language sql immutable security invoker
set search_path = public, pg_temp
as $$
    select coalesce(p_job in ('monthly_hash_chain_verify','monthly_signature_verify',
        'quarterly_signing_key_review_reminder','quarterly_auditor_privilege_review_reminder'),false);
$$;
revoke execute on function public.scheduler_success_recovery_job_allowed(text)
    from public, anon, authenticated;
grant execute on function public.scheduler_success_recovery_job_allowed(text) to service_role;


create or replace function public.audit_metadata_has_unknown_key_for_action(
    p_action text,
    p_result text,
    p_metadata_json jsonb
)
returns boolean
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
    v_key text;
    v_allowed_keys text[];
    v_violation_summary_keys text[];
begin
    if jsonb_typeof(p_metadata_json) <> 'object' then
        return true;
    end if;

    if p_action in ('encrypt_create', 'encrypt_rotate') and p_result = 'failure' and p_metadata_json ? 'phase' then
        if p_action = 'encrypt_rotate' then
            -- WRITE_PRE_PREPARE_ROTATE_ALLOWED_KEYS_START
            v_allowed_keys := array['phase', 'error_code', 'attempted_secret_id', 'source_event_at'];
            -- WRITE_PRE_PREPARE_ROTATE_ALLOWED_KEYS_END
        else
            -- WRITE_PRE_PREPARE_CREATE_ALLOWED_KEYS_START
            v_allowed_keys := array['phase', 'error_code', 'source_event_at'];
            -- WRITE_PRE_PREPARE_CREATE_ALLOWED_KEYS_END
        end if;
    else
    -- ACTION_ALLOWLIST_START
    case p_action
        when 'encrypt_create', 'encrypt_rotate', 'version_purge' then
            v_allowed_keys := array['version', 'secret_version_id', 'source_event_at'];
        when 'decrypt' then
            if p_result = 'failure' then
                v_allowed_keys := array['attempted_secret_id', 'source_event_at'];
            else
                v_allowed_keys := array['source_event_at'];
            end if;
        when 'integrity_check' then
            v_allowed_keys := array['check_name', 'checked_secret_count', 'checked_secret_version_count', 'checked_audit_event_count', 'duration_ms', 'violation_count', 'violation_summary', 'trigger', 'error_code', 'source_event_at'];
            v_violation_summary_keys := array['current_version_invalid', 'version_invalid', 'retention_exceeded', 'ciphertext_empty', 'encrypted_data_key_empty', 'nonce_length_invalid', 'algorithm_invalid', 'nonce_duplicate', 'aad_keys_invalid', 'aad_row_mismatch', 'created_at_mismatch', 'audit_action_invalid', 'audit_result_invalid', 'audit_metadata_not_object', 'audit_metadata_forbidden_key', 'audit_source_event_at_invalid'];
        when 'restore_test' then
            v_allowed_keys := array['phase', 'sample_count', 'trigger', 'duration_ms', 'error_code', 'failed_version', 'reason', 'source_event_at'];
        when 'auth_failure' then
            v_allowed_keys := array['error_code', 'source_event_at'];
        when 'key_rotation_start' then
            v_allowed_keys := array['old_key_version', 'new_key_version', 'source_event_at'];
        when 'key_rotation_reencrypt' then
            v_allowed_keys := array['old_key_version', 'new_key_version', 'batch_size', 'processed_count', 'remaining_count', 'source_event_at'];
        when 'key_rotation_complete' then
            v_allowed_keys := array['old_key_version', 'new_key_version', 'remaining_count', 'source_event_at'];
        when 'key_rotation_envelope_migrated' then
            v_allowed_keys := array['batch_size', 'success_count', 'failure_count', 'source_event_at'];
        when 'key_rotation_envelope_failed' then
            v_allowed_keys := array['secret_version_id', 'version', 'error_code', 'source_event_at'];
        when 'signature_key_created' then
            v_allowed_keys := array['created_at', 'public_key_fingerprint', 'signature_key_version', 'source_event_at'];
        when 'signature_key_activated' then
            v_allowed_keys := array['activated_at', 'public_key_fingerprint', 'signature_key_version', 'source_event_at'];
        when 'signature_key_retired' then
            v_allowed_keys := array['public_key_fingerprint', 'retired_at', 'signature_key_version', 'source_event_at'];
        when 'monthly_digest_generate' then
            v_allowed_keys := array['error_code', 'target_year_month', 'source_event_at', 'start_sequence_no', 'end_sequence_no', 'entry_count', 'signature_key_version', 'digest_hash'];
        when 'monthly_digest_verify' then
            v_allowed_keys := array['error_code', 'target_year_month', 'verify_result', 'source_event_at'];
        when 'archive_export' then
            v_allowed_keys := array['archive_key', 'digest_hash', 'target_year_month', 'error_code', 'source_event_at'];
        when 'digest_timestamping' then
            v_allowed_keys := array['digest_hash', 'timestamp_token_hash', 'target_year_month', 'error_code', 'source_event_at'];
        when 'siem_forward_failure' then
            v_allowed_keys := array['error_code', 'event_type', 'event_count', 'source_event_at'];
        when 'siem_event_forwarded' then
            v_allowed_keys := array['exporter_kind', 'batch_size', 'source_event_at'];
        when 'siem_event_failed' then
            v_allowed_keys := array['exporter_kind', 'error_code', 'buffered', 'batch_size', 'source_event_at'];
        when 'siem_buffer_flushed' then
            v_allowed_keys := array['flushed_count', 'buffer_remaining_bytes', 'source_event_at'];
        when 'audit_report_generate' then
            v_allowed_keys := array['error_code', 'format', 'period_end', 'period_start', 'source_event_at'];
        when 'audit_ui_read' then
            v_allowed_keys := array['endpoint', 'method', 'resource', 'result_count', 'period_start', 'period_end', 'start_sequence_no', 'end_sequence_no', 'target_year_month', 'error_code', 'source_event_at'];
        when 'scheduler_job' then
            v_allowed_keys := array['duration_ms', 'error_code', 'job_name', 'target_year_month', 'trigger', 'source_event_at'];
        when 'scheduler_job_started' then
            v_allowed_keys := array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'started_at', 'source_event_at'];
        when 'scheduler_job_completed' then
            v_allowed_keys := array['completed_at', 'duration_ms', 'job_name', 'result_summary', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'started_at', 'source_event_at'];
        when 'scheduler_job_reconciled' then
            v_allowed_keys := array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_sequence_no', 'reconciled_entry_hash', 'start_audit_event_id', 'source_event_at'];
        when 'scheduler_job_failed' then
            v_allowed_keys := array['error_code', 'failed_at', 'job_name', 'retry_count', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'started_at', 'source_event_at'];
        when 'scheduler_job_skipped' then
            v_allowed_keys := array['job_name', 'reason', 'skipped_at', 'source_event_at'];
        when 'incident_detected' then
            v_allowed_keys := array['incident_type', 'severity', 'detection_source', 'dedupe_key', 'notification_sink', 'notification_result', 'error_code', 'source_event_at', 'source_event_id', 'target_sequence_no', 'target_year_month'];
        when 'incident_notification_sent' then
            v_allowed_keys := array['incident_id', 'category', 'notifier_kind', 'duration_ms', 'source_event_at'];
        when 'incident_notification_failed' then
            v_allowed_keys := array['incident_id', 'category', 'notifier_kind', 'error_code', 'retry_count', 'source_event_at'];
        when 'incident_notification_suppressed' then
            v_allowed_keys := array['incident_id', 'category', 'reason', 'suppressed_count', 'window_remaining_sec', 'source_event_at'];
        when 'secret_alias_create' then
            v_allowed_keys := array['alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version', 'error_code', 'source_event_at'];
        when 'secret_alias_update' then
            v_allowed_keys := array['old_alias_fingerprint', 'new_alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version', 'error_code', 'source_event_at'];
        when 'secret_alias_delete' then
            v_allowed_keys := array['alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version', 'error_code', 'source_event_at'];
        when 'secret_alias_list' then
            v_allowed_keys := array['result_count', 'error_code', 'source_event_at'];
        else
            return true;
    end case;
    -- ACTION_ALLOWLIST_END
    end if;

    for v_key in select jsonb_object_keys(p_metadata_json)
    loop
        if not (v_key = any(v_allowed_keys)) then
            return true;
        end if;
    end loop;

    if p_action = 'integrity_check'
        and p_metadata_json ? 'violation_summary'
        and jsonb_typeof(p_metadata_json -> 'violation_summary') = 'object'
    then
        for v_key in select jsonb_object_keys(p_metadata_json -> 'violation_summary')
        loop
            if not (v_key = any(v_violation_summary_keys)) then
                return true;
            end if;
        end loop;
    end if;

    return false;
end;
$$;

create or replace function public.audit_metadata_has_invalid_value_for_action_before_1390(
    p_action text,
    p_result text,
    p_metadata_json jsonb
)
returns boolean
language plpgsql
stable
security invoker
set search_path = public, pg_temp
as $$
declare
    v_key text;
    v_value jsonb;
begin
    if jsonb_typeof(p_metadata_json) <> 'object' then
        return true;
    end if;

    if p_action = 'scheduler_job_reconciled' then
        return not coalesce(
            p_result = 'success'
            and p_metadata_json ?& array['job_name','scheduled_at','scheduler_generation','scheduler_owner_id','target_sequence_no','reconciled_entry_hash']
            and public.scheduler_run_identity_is_valid(p_metadata_json,false)
            and public.scheduler_success_recovery_job_allowed(p_metadata_json ->> 'job_name')
            and jsonb_typeof(p_metadata_json -> 'target_sequence_no') = 'number'
            and (p_metadata_json ->> 'target_sequence_no') ~ '^[1-9][0-9]*$'
            and (p_metadata_json ->> 'target_sequence_no')::numeric <= 9223372036854775807
            and (not (p_metadata_json ? 'start_audit_event_id') or (
                jsonb_typeof(p_metadata_json -> 'start_audit_event_id') = 'string'
                and (p_metadata_json ->> 'start_audit_event_id') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
            and jsonb_typeof(p_metadata_json -> 'reconciled_entry_hash') = 'string'
            and (p_metadata_json ->> 'reconciled_entry_hash') ~ '^[0-9a-f]{64}$',
            false
        );
    end if;

    if p_action not in (
        'key_rotation_envelope_migrated',
        'key_rotation_envelope_failed',
        'scheduler_job_started',
        'scheduler_job_completed',
        'scheduler_job_failed',
        'scheduler_job_skipped'
    ) then
        return public.audit_metadata_has_invalid_value_for_action_before_1380(
            p_action,
            p_result,
            p_metadata_json
        );
    end if;

    if p_action = 'key_rotation_envelope_migrated' then
        if p_result <> 'success' then
            return true;
        end if;

        v_value := p_metadata_json -> 'batch_size';
        if jsonb_typeof(v_value) <> 'number'
            or (v_value #>> '{}') !~ '^[0-9]+$'
            or (v_value #>> '{}')::bigint <= 0
        then
            return true;
        end if;

        foreach v_value in array array[p_metadata_json -> 'success_count', p_metadata_json -> 'failure_count']
        loop
            if jsonb_typeof(v_value) <> 'number' or (v_value #>> '{}') !~ '^[0-9]+$' then
                return true;
            end if;
        end loop;

        v_value := p_metadata_json -> 'source_event_at';
        if jsonb_typeof(v_value) <> 'string'
            or not public.audit_metadata_source_event_at_is_valid(
                jsonb_build_object('source_event_at', v_value #>> '{}')
            )
        then
            return true;
        end if;

        return false;
    end if;

    if p_action = 'key_rotation_envelope_failed' then
        if p_result <> 'failure' then
            return true;
        end if;

        v_value := p_metadata_json -> 'secret_version_id';
        if jsonb_typeof(v_value) <> 'string'
            or (v_value #>> '{}') !~ '^[0-9a-fA-F-]{36}$'
        then
            return true;
        end if;

        v_value := p_metadata_json -> 'version';
        if jsonb_typeof(v_value) <> 'number'
            or (v_value #>> '{}') !~ '^[0-9]+$'
            or (v_value #>> '{}')::bigint <= 0
        then
            return true;
        end if;

        v_value := p_metadata_json -> 'error_code';
        if jsonb_typeof(v_value) <> 'string'
            or btrim(v_value #>> '{}') = ''
            or length(v_value #>> '{}') > 64
        then
            return true;
        end if;

        v_value := p_metadata_json -> 'source_event_at';
        if jsonb_typeof(v_value) <> 'string'
            or not public.audit_metadata_source_event_at_is_valid(
                jsonb_build_object('source_event_at', v_value #>> '{}')
            )
        then
            return true;
        end if;

        return false;
    end if;

    if p_action in ('scheduler_job_started', 'scheduler_job_completed', 'scheduler_job_failed')
        and not public.scheduler_run_identity_is_valid(p_metadata_json, p_action = 'scheduler_job_started')
    then
        return true;
    end if;

    if p_action in ('scheduler_job_started', 'scheduler_job_completed', 'scheduler_job_skipped')
        and p_result <> 'success'
    then
        return true;
    end if;

    if p_action = 'scheduler_job_failed' and p_result <> 'failure' then
        return true;
    end if;

    v_value := p_metadata_json -> 'job_name';
    if jsonb_typeof(v_value) <> 'string'
        or btrim(v_value #>> '{}') = ''
        or length(v_value #>> '{}') > 128
    then
        return true;
    end if;

    foreach v_key in array array['source_event_at', 'scheduled_at', 'started_at', 'completed_at', 'failed_at', 'skipped_at']
    loop
        if p_metadata_json ? v_key then
            v_value := p_metadata_json -> v_key;
            if jsonb_typeof(v_value) <> 'string'
                or not public.audit_metadata_source_event_at_is_valid(
                    jsonb_build_object('source_event_at', v_value #>> '{}')
                )
            then
                return true;
            end if;
        end if;
    end loop;

    if p_metadata_json ? 'duration_ms' then
        v_value := p_metadata_json -> 'duration_ms';
        if jsonb_typeof(v_value) <> 'number' or (v_value #>> '{}') !~ '^[0-9]+$' then
            return true;
        end if;
    end if;

    if p_metadata_json ? 'retry_count' then
        v_value := p_metadata_json -> 'retry_count';
        if jsonb_typeof(v_value) <> 'number'
            or (v_value #>> '{}') !~ '^[0-9]+$'
            or (v_value #>> '{}')::bigint <> 0
        then
            return true;
        end if;
    end if;

    if p_metadata_json ? 'error_code' then
        v_value := p_metadata_json -> 'error_code';
        if p_result <> 'failure'
            or jsonb_typeof(v_value) <> 'string'
            or btrim(v_value #>> '{}') = ''
            or length(v_value #>> '{}') > 64
        then
            return true;
        end if;
    end if;

    if p_metadata_json ? 'reason' then
        v_value := p_metadata_json -> 'reason';
        if p_action <> 'scheduler_job_skipped'
            or jsonb_typeof(v_value) <> 'string'
            or (v_value #>> '{}') not in (
                -- SCHEDULER_SKIP_REASON_ALLOWLIST_START
                'lock_not_acquired',
                'missed_slot_not_reconcilable'
                -- SCHEDULER_SKIP_REASON_ALLOWLIST_END
            )
        then
            return true;
        end if;
    end if;

    if p_metadata_json ? 'result_summary'
        and jsonb_typeof(p_metadata_json -> 'result_summary') <> 'object'
    then
        return true;
    end if;

    return false;
exception
    when numeric_value_out_of_range then
        return true;
end;
$$;

create or replace function public.ledger_payload_allowed_keys(p_entry_type text)
returns text[]
language sql
stable
set search_path = public, pg_temp
as $$
    select case p_entry_type
        when 'secret_created' then array['algorithm', 'classification', 'key_version', 'version']::text[]
        when 'secret_version_created' then array['algorithm', 'classification', 'key_version', 'version']::text[]
        when 'secret_decrypted' then array['algorithm', 'key_version', 'version']::text[]
        when 'secret_version_purged' then array['key_version', 'retention_limit', 'version']::text[]
        when 'integrity_check_completed' then array['checked_audit_event_count', 'checked_secret_count', 'checked_secret_version_count', 'duration_ms', 'violation_count']::text[]
        when 'restore_test_completed' then array['duration_ms', 'failure_count', 'sample_count', 'success_count', 'trigger']::text[]
        when 'key_rotation_started' then array['new_key_version', 'old_key_version']::text[]
        when 'key_rotation_reencrypted' then array['batch_size', 'new_key_version', 'old_key_version', 'processed_count', 'remaining_count']::text[]
        when 'key_rotation_completed' then array['new_key_version', 'old_key_version', 'remaining_count']::text[]
        when 'key_rotation_aborted' then array['new_key_version', 'old_key_version', 'reason_code']::text[]
        when 'envelope_migration_batch_completed' then array['batch_size', 'success_count', 'failure_count']::text[]
        when 'signature_key_created' then array['created_at', 'public_key_fingerprint', 'signature_key_version']::text[]
        when 'signature_key_activated' then array['activated_at', 'public_key_fingerprint', 'signature_key_version']::text[]
        when 'signature_key_retired' then array['public_key_fingerprint', 'retired_at', 'signature_key_version']::text[]
        when 'ledger_verified' then array['checked_count', 'duration_ms', 'end_sequence_no', 'start_sequence_no']::text[]
        when 'ledger_verification_failed' then array['end_sequence_no', 'error_code', 'failed_count', 'start_sequence_no']::text[]
        when 'audit_fallback_resent' then array['duration_ms', 'failed_count', 'resent_count']::text[]
        when 'monthly_digest' then array['digest_hash', 'end_sequence_no', 'entry_count', 'sbc_signature', 'start_sequence_no', 'target_year_month']::text[]
        when 'archive_exported' then array['archive_key', 'digest_hash', 'target_year_month']::text[]
        when 'digest_timestamped' then array['digest_hash', 'target_year_month', 'timestamp_token_hash']::text[]
        when 'scheduler_job_reconciled' then array['job_name','reconciled_entry_hash','scheduled_at','scheduler_generation','scheduler_owner_id','start_audit_event_id','target_sequence_no']::text[]
        when 'scheduler_job_completed' then array['duration_ms', 'job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_year_month', 'trigger']::text[]
        when 'incident_detected' then array['dedupe_key', 'detection_source', 'incident_type', 'notification_result', 'notification_sink', 'severity', 'target_sequence_no', 'target_year_month']::text[]
        else null::text[]
    end;
$$;

create or replace function public.ledger_payload_schema_is_valid(
    p_entry_type text,
    p_payload jsonb
)
returns boolean
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
    v_key text;
    v_value jsonb;
    v_text text;
    v_integer bigint;
    v_old_key_version bigint;
    v_new_key_version bigint;
begin
    if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
        return false;
    end if;

    if not public.ledger_entry_type_allowed(p_entry_type) then
        return false;
    end if;

    if public.ledger_payload_has_unknown_key(p_entry_type, p_payload) then
        return false;
    end if;

    if exists (
        select 1
        from jsonb_each(p_payload) as fields(key, value)
        where jsonb_typeof(fields.value) in ('object', 'array')
    ) then
        return false;
    end if;

    if p_entry_type = 'scheduler_job_reconciled' and not coalesce(
        p_payload ?& array['job_name','scheduled_at','scheduler_generation','scheduler_owner_id','target_sequence_no','reconciled_entry_hash']
        and public.scheduler_run_identity_is_valid(p_payload,false)
        and public.scheduler_success_recovery_job_allowed(p_payload ->> 'job_name'), false)
    then
        return false;
    end if;

    if p_entry_type = 'scheduler_job_completed' and (
        not public.scheduler_run_identity_is_valid(p_payload, false)
        or (p_payload ? 'scheduler_generation' and (
            not (p_payload ? 'duration_ms')
            or p_payload ->> 'trigger' is distinct from 'background'
        ))
    ) then
        return false;
    end if;

    if p_entry_type = 'incident_detected'
        and not (
            p_payload ?& array['incident_type', 'severity', 'detection_source', 'dedupe_key', 'notification_sink', 'notification_result']
        )
    then
        return false;
    end if;

    for v_key, v_value in
        select fields.key, fields.value
        from jsonb_each(p_payload) as fields(key, value)
    loop
        if v_key in ('version', 'key_version', 'old_key_version', 'new_key_version', 'retention_limit', 'start_sequence_no', 'end_sequence_no', 'entry_count', 'target_sequence_no', 'signature_key_version', 'scheduler_generation') then
            if jsonb_typeof(v_value) <> 'number' or (v_value #>> '{}') !~ '^[0-9]+$' then
                return false;
            end if;
            v_integer := (v_value #>> '{}')::bigint;
            if v_integer <= 0 then
                return false;
            end if;
            if v_key = 'retention_limit' and v_integer <> 4 then
                return false;
            end if;
        elsif v_key in ('batch_size', 'checked_audit_event_count', 'checked_count', 'checked_secret_count', 'checked_secret_version_count', 'duration_ms', 'entry_count', 'failed_count', 'failure_count', 'processed_count', 'remaining_count', 'resent_count', 'sample_count', 'success_count', 'violation_count') then
            if jsonb_typeof(v_value) <> 'number' or (v_value #>> '{}') !~ '^[0-9]+$' then
                return false;
            end if;
        elsif v_key = 'algorithm' then
            if jsonb_typeof(v_value) <> 'string' or v_value #>> '{}' <> 'xchacha20-poly1305' then
                return false;
            end if;
        elsif v_key = 'classification' then
            if jsonb_typeof(v_value) <> 'string' then
                return false;
            end if;
            v_text := v_value #>> '{}';
            if btrim(v_text) = '' or length(v_text) > 128 then
                return false;
            end if;
        elsif v_key = 'trigger' then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') not in ('background', 'cli', 'startup') then
                return false;
            end if;
        elsif v_key in ('error_code', 'reason_code', 'archive_key', 'job_name', 'detection_source', 'dedupe_key', 'notification_sink') then
            if jsonb_typeof(v_value) <> 'string' then
                return false;
            end if;
            v_text := v_value #>> '{}';
            if btrim(v_text) = '' or length(v_text) > 128 then
                return false;
            end if;
        elsif v_key = 'incident_type' then
            if jsonb_typeof(v_value) <> 'string' or not public.incident_type_allowed(v_value #>> '{}') then
                return false;
            end if;
        elsif v_key = 'severity' then
            if jsonb_typeof(v_value) <> 'string' or not public.incident_severity_allowed(v_value #>> '{}') then
                return false;
            end if;
        elsif v_key = 'notification_result' then
            if jsonb_typeof(v_value) <> 'string' or not public.incident_notification_result_allowed(v_value #>> '{}') then
                return false;
            end if;
        elsif v_key in ('digest_hash', 'timestamp_token_hash', 'public_key_fingerprint', 'reconciled_entry_hash') then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^[0-9a-f]{64}$' then
                return false;
            end if;
        elsif v_key = 'sbc_signature' then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^[0-9a-f]{128}$' then
                return false;
            end if;
        elsif v_key = 'target_year_month' then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^\d{4}-(0[1-9]|1[0-2])$' then
                return false;
            end if;
        elsif v_key in ('scheduler_owner_id','start_audit_event_id') then
            if jsonb_typeof(v_value) <> 'string'
                or (v_value #>> '{}') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            then
                return false;
            end if;
        elsif v_key in ('created_at', 'activated_at', 'retired_at', 'scheduled_at') then
            if jsonb_typeof(v_value) <> 'string'
                or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at', v_value #>> '{}')) then
                return false;
            end if;
        else
            return false;
        end if;
    end loop;

    if p_payload ? 'old_key_version' and p_payload ? 'new_key_version' then
        v_old_key_version := (p_payload ->> 'old_key_version')::bigint;
        v_new_key_version := (p_payload ->> 'new_key_version')::bigint;
        if v_old_key_version = v_new_key_version then
            return false;
        end if;
    end if;

    return true;
exception
    when numeric_value_out_of_range then
        return false;
end;
$$;

-- Read all relevant lifecycle audits for the exact current held run. At
-- most three rows are needed: success is exactly one start + one completion.
-- Any third row (including a failure, duplicate, or legacy start) blocks.
create function public.rpc_scheduler_recovery_lifecycle(
    p_job_name text, p_scheduled_at text, p_owner_id uuid, p_generation bigint
)
returns jsonb language plpgsql stable security definer
set search_path = public, pg_temp
as $$
begin
    if p_job_name is null or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_scheduled_at is null or p_scheduled_at !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z$'
        or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at',p_scheduled_at))
        or p_owner_id is null or p_generation is null or p_generation <= 0
    then raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;
    return (
        select coalesce(jsonb_agg(to_jsonb(candidate) order by candidate.audit_event_id),'[]'::jsonb)
        from (
            select a.id as audit_event_id,a.request_id as audit_request_id,
                a.action as audit_action,a.result as audit_result,a.metadata_json as audit_metadata,
                a.actor_user_id as audit_actor_user_id,a.actor_device_id as audit_actor_device_id,
                a.target_secret_id as audit_target_secret_id,a.key_version as audit_key_version
            from public.audit_events a
            where a.action in ('scheduler_job_started','scheduler_job_completed','scheduler_job_failed')
                and a.metadata_json ->> 'job_name' = p_job_name
                and a.metadata_json ->> 'scheduled_at' = p_scheduled_at
                and exists (
                    select 1 from public.scheduler_job_runs r join public.scheduler_locks lease on lease.job_name=r.job_name
                    where r.job_name=p_job_name and r.last_scheduled_at=p_scheduled_at::timestamptz
                        and r.owner_id=p_owner_id and r.fencing_token=p_generation and r.status='started'
                        and lease.fencing_token>=r.fencing_token
                        and (lease.owner_id is null or lease.expires_at<=statement_timestamp())
                )
            order by a.id limit 3
        ) candidate
    );
end;
$$;
revoke execute on function public.rpc_scheduler_recovery_lifecycle(text,text,uuid,bigint)
    from public, anon, authenticated;
grant execute on function public.rpc_scheduler_recovery_lifecycle(text,text,uuid,bigint) to service_role;


-- This helper is called inside the fenced settlement transaction. The
-- observation is of precisely the start audit ID signed in the new record.
create function public.scheduler_recovery_lifecycle_matches(
    p_job text,p_slot text,p_owner uuid,p_generation bigint,p_start_id uuid,
    p_completion_id uuid,p_completion_request uuid,p_started_at text,p_completed_at text,
    p_observed_at timestamptz
)
returns boolean language plpgsql stable security invoker
set search_path = public, pg_temp
as $$
begin
    if p_start_id is null or p_completion_id is null or p_start_id=p_completion_id
        or p_completion_request is null
        or not coalesce(public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at',p_started_at)),false)
        or not coalesce(public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at',p_completed_at)),false)
    then return false; end if;
    if not (p_slot::timestamptz<=p_started_at::timestamptz
        and p_started_at::timestamptz<=p_completed_at::timestamptz
        and p_completed_at::timestamptz<=p_observed_at)
    then return false; end if;
    return (select count(*) from public.audit_events a
        where a.action in ('scheduler_job_started','scheduler_job_completed','scheduler_job_failed')
            and a.metadata_json->>'job_name'=p_job and a.metadata_json->>'scheduled_at'=p_slot)=2
      and exists(select 1 from public.audit_events a where a.id=p_start_id
           and a.request_id<>p_completion_request and a.action='scheduler_job_started' and a.result='success'
           and a.actor_user_id is null and a.actor_device_id is null and a.target_secret_id is null and a.key_version is null
           and a.metadata_json->>'job_name'=p_job and a.metadata_json->>'scheduled_at'=p_slot
           and a.metadata_json->>'scheduler_owner_id'=p_owner::text
           and a.metadata_json->'scheduler_generation'=to_jsonb(p_generation)
           and a.metadata_json->>'started_at'=p_started_at and a.metadata_json->>'source_event_at'=p_started_at
           and not public.audit_metadata_has_schema_violation_for_action(a.action,a.result,a.metadata_json,true))
      and exists(select 1 from public.audit_events a where a.id=p_completion_id
           and a.request_id=p_completion_request and a.action='scheduler_job_completed' and a.result='success'
           and a.actor_user_id is null and a.actor_device_id is null and a.target_secret_id is null and a.key_version is null
           and a.metadata_json->>'job_name'=p_job and a.metadata_json->>'scheduled_at'=p_slot
           and a.metadata_json->>'scheduler_owner_id'=p_owner::text
           and a.metadata_json->'scheduler_generation'=to_jsonb(p_generation)
           and a.metadata_json->>'started_at'=p_started_at and a.metadata_json->>'completed_at'=p_completed_at
           and a.metadata_json->>'source_event_at'=p_completed_at
           and not public.audit_metadata_has_schema_violation_for_action(a.action,a.result,a.metadata_json,true)
           and (p_job not in ('quarterly_signing_key_review_reminder','quarterly_auditor_privilege_review_reminder')
                or a.metadata_json->'result_summary'=jsonb_build_object('reminder',p_job)));
end;
$$;
revoke execute on function public.scheduler_recovery_lifecycle_matches(text,text,uuid,bigint,uuid,uuid,uuid,text,text,timestamptz)
    from public, anon, authenticated, service_role;


create or replace function public.rpc_scheduler_reconcile_verified(
    p_audit_event_id uuid,
    p_request_id uuid,
    p_actor_user_id uuid default null,
    p_actor_device_id text default null,
    p_action text default null,
    p_target_secret_id uuid default null,
    p_result text default null,
    p_key_version integer default null,
    p_metadata_json jsonb default '{}'::jsonb,
    p_ledger_entry_id uuid default null,
    p_sequence_no bigint default null,
    p_entry_type text default null,
    p_source_event_at text default null,
    p_source_event_id uuid default null,
    p_target_secret_version_id uuid default null,
    p_error_code text default null,
    p_payload jsonb default '{}'::jsonb,
    p_canonicalization_version integer default null,
    p_previous_entry_hash bytea default null,
    p_entry_hash bytea default null,
    p_hash_algorithm text default null,
    p_signature bytea default null,
    p_signature_algorithm text default null,
    p_signature_key_version integer default null
)
returns table (
    ledger_entry_id uuid,
    sequence_no bigint,
    entry_hash bytea,
    chain_last_sequence_no bigint,
    chain_last_entry_hash bytea,
    replayed boolean
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_job text;
    v_slot timestamptz;
    v_owner uuid;
    v_generation bigint;
    v_candidate_sequence bigint;
    v_receipt record;
begin
    if p_action is distinct from 'scheduler_job_reconciled'
        or p_entry_type is distinct from 'scheduler_job_reconciled'
        or p_result is distinct from 'success'
        or p_audit_event_id is null or p_request_id is null
        or p_source_event_id is distinct from p_audit_event_id
        or p_source_event_at is null
        or p_source_event_at is distinct from p_metadata_json ->> 'source_event_at'
        or p_metadata_json - 'source_event_at' is distinct from p_payload
        or p_actor_user_id is not null or p_actor_device_id is not null
        or p_target_secret_id is not null or p_target_secret_version_id is not null
        or p_key_version is not null or p_error_code is not null
        or not (p_payload ? 'start_audit_event_id')
        or not public.ledger_payload_schema_is_valid(p_entry_type,p_payload)
    then raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_job := p_payload ->> 'job_name';
    v_slot := (p_payload ->> 'scheduled_at')::timestamptz;
    v_owner := (p_payload ->> 'scheduler_owner_id')::uuid;
    v_generation := (p_payload ->> 'scheduler_generation')::bigint;
    v_candidate_sequence := (p_payload ->> 'target_sequence_no')::bigint;

    -- Same lock order as fenced acquisition/completion. Check the DB clock
    -- after waiting for the lease row, then lock the exact held run.
    perform 1 from public.scheduler_locks lease where lease.job_name = v_job for update;
    if not found or not exists (
        select 1 from public.scheduler_locks lease where lease.job_name = v_job
        and lease.fencing_token >= v_generation
        and (lease.owner_id is null or lease.expires_at <= clock_timestamp())
    ) then raise exception 'scheduler_recovery_changed' using errcode = '22023';
    end if;
    perform 1 from public.scheduler_job_runs r where r.job_name = v_job and r.last_scheduled_at = v_slot
        and r.owner_id = v_owner and r.fencing_token = v_generation and r.status = 'started' for update;
    if not found then raise exception 'scheduler_recovery_changed' using errcode = '22023'; end if;

    -- Independently re-select the unique prior immutable completion for this
    -- slot, never an arbitrary operator-supplied ledger entry.
    if (select count(*) from public.ledger_entries l where l.entry_type = 'scheduler_job_completed'
        and l.payload ->> 'job_name' = v_job and l.payload ->> 'scheduled_at' = p_payload ->> 'scheduled_at') <> 1
       or not exists (
          select 1 from public.ledger_entries l join public.audit_events a
            on l.source_event_id = a.id and l.request_id = a.request_id
          where l.sequence_no = v_candidate_sequence and l.entry_type = 'scheduler_job_completed'
            and l.result = 'success' and l.error_code is null
            and l.entry_hash = decode(p_payload ->> 'reconciled_entry_hash','hex')
            and l.payload ->> 'job_name' = v_job
            and l.payload -> 'scheduled_at' = p_payload -> 'scheduled_at'
            and l.payload -> 'scheduler_owner_id' = p_payload -> 'scheduler_owner_id'
            and l.payload -> 'scheduler_generation' = p_payload -> 'scheduler_generation'
            and l.payload ->> 'trigger' = 'background'
            and a.action = 'scheduler_job_completed' and a.result = 'success'
            and a.metadata_json -> 'job_name' = p_payload -> 'job_name'
            and a.metadata_json -> 'scheduled_at' = p_payload -> 'scheduled_at'
            and a.metadata_json -> 'scheduler_owner_id' = p_payload -> 'scheduler_owner_id'
            and a.metadata_json -> 'scheduler_generation' = p_payload -> 'scheduler_generation'
            and a.metadata_json -> 'duration_ms' = l.payload -> 'duration_ms'
            and a.metadata_json ->> 'source_event_at' = l.source_event_at
            and not (l.payload ? 'target_year_month')
            and public.scheduler_recovery_lifecycle_matches(
                v_job,p_payload->>'scheduled_at',v_owner,v_generation,
                (p_payload->>'start_audit_event_id')::uuid,a.id,a.request_id,
                a.metadata_json->>'started_at',l.source_event_at,clock_timestamp())
       )
       or exists (select 1 from public.audit_events a where a.id = p_audit_event_id)
       or exists (select 1 from public.ledger_entries l where l.id = p_ledger_entry_id)
    then raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    -- Signature verification and exclusive host-process lock are the trusted
    -- SBC's responsibility; SQL does not possess its private key or host lock.
    -- The append RPC enforces the previously observed head (sequence/hash).
    -- All writes, including the status update, are one transaction.
    -- The generic audit RPC deliberately does not accept this action.
    -- Insert only here, under the same exact guards and table constraints.
    if public.audit_metadata_has_forbidden_key(p_metadata_json)
        or not public.audit_metadata_source_event_at_is_valid(p_metadata_json)
        or public.audit_metadata_has_schema_violation_for_action(p_action,p_result,p_metadata_json,true)
    then raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;
    insert into public.audit_events (
        id, request_id, actor_user_id, actor_device_id, action,
        target_secret_id, result, key_version, metadata_json
    ) values (
        p_audit_event_id, p_request_id, null, null, p_action,
        null, p_result, null, p_metadata_json
    );

    select * into strict v_receipt
    from public.rpc_append_ledger_entry(
        p_ledger_entry_id,
        p_sequence_no,
        p_entry_type,
        p_source_event_at,
        p_request_id,
        p_source_event_id,
        p_target_secret_id,
        p_target_secret_version_id,
        p_actor_user_id,
        p_actor_device_id,
        p_result,
        p_error_code,
        p_payload,
        p_canonicalization_version,
        p_previous_entry_hash,
        p_entry_hash,
        p_hash_algorithm,
        p_signature,
        p_signature_algorithm,
        p_signature_key_version
    );
    if v_receipt.replayed is distinct from false then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;
    update public.scheduler_job_runs r
       set status = 'completed', updated_at = clock_timestamp()
     where r.job_name = v_job and r.last_scheduled_at = v_slot
       and r.owner_id = v_owner and r.fencing_token = v_generation and r.status = 'started';
    if not found then
        raise exception 'scheduler_recovery_changed' using errcode = '22023';
    end if;
    return query select v_receipt.ledger_entry_id, v_receipt.sequence_no,
        v_receipt.entry_hash, v_receipt.chain_last_sequence_no,
        v_receipt.chain_last_entry_hash, v_receipt.replayed;
end;
$$;
