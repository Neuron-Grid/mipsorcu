-- Operator reconciliation for side-effect-free successful verification jobs only.

alter table public.audit_events
    drop constraint if exists audit_events_action_allowed,
    add constraint audit_events_action_allowed check (
        action in (
            'encrypt_create',
            'encrypt_rotate',
            'decrypt',
            'version_purge',
            'integrity_check',
            'restore_test',
            'auth_failure',
            'key_rotation_start',
            'key_rotation_reencrypt',
            'key_rotation_complete',
            'key_rotation_envelope_migrated',
            'key_rotation_envelope_failed',
            'signature_key_created',
            'signature_key_activated',
            'signature_key_retired',
            'monthly_digest_generate',
            'monthly_digest_verify',
            'archive_export',
            'digest_timestamping',
            'siem_forward_failure',
            'siem_event_forwarded',
            'siem_event_failed',
            'siem_buffer_flushed',
            'audit_report_generate',
            'audit_ui_read',
            'scheduler_job',
            'scheduler_job_started',
            'scheduler_job_completed',
            'scheduler_job_reconciled',
            'scheduler_job_failed',
            'scheduler_job_skipped',
            'incident_detected',
            'incident_notification_sent',
            'incident_notification_failed',
            'incident_notification_suppressed',
            'secret_alias_create',
            'secret_alias_update',
            'secret_alias_delete',
            'secret_alias_list'
        )
    );
alter table public.audit_events add constraint audit_events_scheduler_reconciled_success_only check (action <> 'scheduler_job_reconciled' or result = 'success');

create or replace function public.ledger_entry_type_allowed(p_entry_type text)
returns boolean
language sql
stable
set search_path = public, pg_temp
as $$
    select p_entry_type in (
        'secret_created',
        'secret_version_created',
        'secret_decrypted',
        'secret_version_purged',
        'integrity_check_completed',
        'restore_test_completed',
        'key_rotation_started',
        'key_rotation_reencrypted',
        'key_rotation_completed',
        'key_rotation_aborted',
        'envelope_migration_batch_completed',
        'signature_key_created',
        'signature_key_activated',
        'signature_key_retired',
        'ledger_verified',
        'ledger_verification_failed',
        'audit_fallback_resent',
        'monthly_digest',
        'archive_exported',
        'digest_timestamped',
        'scheduler_job_completed',
        'scheduler_job_reconciled',
        'incident_detected'
    );
$$;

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
            v_allowed_keys := array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_sequence_no', 'reconciled_entry_hash', 'source_event_at'];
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

create or replace function public.audit_metadata_has_missing_required_key_for_action(
    p_action text,
    p_result text,
    p_metadata_json jsonb,
    p_require_source_event_at boolean default true
)
returns boolean
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
    v_required_keys text[];
    v_summary_required_keys text[];
begin
    if jsonb_typeof(p_metadata_json) <> 'object' then
        return true;
    end if;

    if p_action in ('encrypt_create', 'encrypt_rotate') and p_result = 'failure' and p_metadata_json ? 'phase' then
        -- WRITE_PRE_PREPARE_REQUIRED_KEYS_START
        v_required_keys := array['phase', 'error_code'];
        -- WRITE_PRE_PREPARE_REQUIRED_KEYS_END
    else
    -- REQUIRED_KEY_START
    case p_action
        when 'encrypt_create', 'encrypt_rotate', 'version_purge' then
            v_required_keys := array['version', 'secret_version_id'];
        when 'decrypt' then
            v_required_keys := array[]::text[];
        when 'integrity_check' then
            v_required_keys := array['check_name', 'checked_secret_count', 'checked_secret_version_count', 'checked_audit_event_count', 'duration_ms', 'violation_count', 'violation_summary', 'trigger'];
            v_summary_required_keys := array['current_version_invalid', 'version_invalid', 'retention_exceeded', 'ciphertext_empty', 'encrypted_data_key_empty', 'nonce_length_invalid', 'algorithm_invalid', 'nonce_duplicate', 'aad_keys_invalid', 'aad_row_mismatch', 'created_at_mismatch', 'audit_action_invalid', 'audit_result_invalid', 'audit_metadata_not_object', 'audit_metadata_forbidden_key', 'audit_source_event_at_invalid'];
        when 'restore_test' then
            v_required_keys := array['phase', 'sample_count', 'trigger', 'duration_ms'];
        when 'auth_failure' then
            v_required_keys := array['error_code'];
        when 'key_rotation_start' then
            v_required_keys := array['old_key_version', 'new_key_version'];
        when 'key_rotation_reencrypt' then
            v_required_keys := array['old_key_version', 'new_key_version', 'batch_size', 'processed_count', 'remaining_count'];
        when 'key_rotation_complete' then
            v_required_keys := array['old_key_version', 'new_key_version', 'remaining_count'];
        when 'key_rotation_envelope_migrated' then
            v_required_keys := array['batch_size', 'success_count', 'failure_count'];
        when 'key_rotation_envelope_failed' then
            v_required_keys := array['secret_version_id', 'version', 'error_code'];
        when 'signature_key_created' then
            v_required_keys := array['signature_key_version', 'public_key_fingerprint', 'created_at'];
        when 'signature_key_activated' then
            v_required_keys := array['signature_key_version', 'public_key_fingerprint', 'activated_at'];
        when 'signature_key_retired' then
            v_required_keys := array['signature_key_version', 'public_key_fingerprint', 'retired_at'];
        when 'monthly_digest_generate' then
            if p_result = 'success' then
                v_required_keys := array['target_year_month', 'start_sequence_no', 'end_sequence_no', 'entry_count', 'signature_key_version', 'digest_hash'];
            else
                v_required_keys := array['target_year_month', 'error_code'];
            end if;
        when 'monthly_digest_verify' then
            if p_result = 'success' then
                v_required_keys := array['target_year_month', 'verify_result'];
            else
                v_required_keys := array['target_year_month', 'verify_result', 'error_code'];
            end if;
        when 'archive_export', 'digest_timestamping' then
            v_required_keys := array['target_year_month'];
        when 'siem_forward_failure' then
            v_required_keys := array['error_code'];
        when 'siem_event_forwarded' then
            v_required_keys := array['exporter_kind', 'batch_size'];
        when 'siem_event_failed' then
            v_required_keys := array['exporter_kind', 'error_code', 'buffered', 'batch_size'];
        when 'siem_buffer_flushed' then
            v_required_keys := array['flushed_count', 'buffer_remaining_bytes'];
        when 'audit_report_generate' then
            v_required_keys := array['format', 'period_end', 'period_start'];
        when 'audit_ui_read' then
            v_required_keys := array['endpoint', 'method', 'resource'];
        when 'scheduler_job' then
            v_required_keys := array['job_name', 'trigger', 'duration_ms'];
        when 'scheduler_job_started' then
            v_required_keys := array['job_name', 'scheduled_at', 'started_at'];
        when 'scheduler_job_completed' then
            v_required_keys := array['job_name', 'started_at', 'completed_at', 'duration_ms', 'result_summary'];
        when 'scheduler_job_reconciled' then
            v_required_keys := array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_sequence_no', 'reconciled_entry_hash'];
        when 'scheduler_job_failed' then
            v_required_keys := array['job_name', 'started_at', 'failed_at', 'error_code', 'retry_count'];
        when 'scheduler_job_skipped' then
            v_required_keys := array['job_name', 'skipped_at', 'reason'];
        when 'incident_detected' then
            v_required_keys := array['incident_type', 'severity', 'detection_source', 'dedupe_key', 'notification_sink', 'notification_result', 'error_code'];
        when 'incident_notification_sent' then
            v_required_keys := array['incident_id', 'category', 'notifier_kind', 'duration_ms'];
        when 'incident_notification_failed' then
            v_required_keys := array['incident_id', 'category', 'notifier_kind', 'error_code', 'retry_count'];
        when 'incident_notification_suppressed' then
            v_required_keys := array['incident_id', 'category', 'reason', 'suppressed_count', 'window_remaining_sec'];
        when 'secret_alias_create' then
            if p_result = 'success' then
                v_required_keys := array['alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version'];
            else
                v_required_keys := array[]::text[];
            end if;
        when 'secret_alias_update' then
            if p_result = 'success' then
                v_required_keys := array['old_alias_fingerprint', 'new_alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version'];
            else
                v_required_keys := array[]::text[];
            end if;
        when 'secret_alias_delete' then
            if p_result = 'success' then
                v_required_keys := array['alias_fingerprint', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version'];
            else
                v_required_keys := array[]::text[];
            end if;
        when 'secret_alias_list' then
            if p_result = 'success' then
                v_required_keys := array['result_count'];
            else
                v_required_keys := array[]::text[];
            end if;
        else
            return true;
    end case;
    -- REQUIRED_KEY_END
    end if;

    if p_require_source_event_at then
        v_required_keys := v_required_keys || array['source_event_at'];
    end if;

    if not (p_metadata_json ?& v_required_keys) then
        return true;
    end if;

    if p_action = 'integrity_check' then
        if jsonb_typeof(p_metadata_json -> 'violation_summary') <> 'object' then
            return true;
        end if;

        if not ((p_metadata_json -> 'violation_summary') ?& v_summary_required_keys) then
            return true;
        end if;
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
            and p_metadata_json ->> 'job_name' in ('monthly_hash_chain_verify','monthly_signature_verify')
            and jsonb_typeof(p_metadata_json -> 'target_sequence_no') = 'number'
            and (p_metadata_json ->> 'target_sequence_no') ~ '^[1-9][0-9]*$'
            and (p_metadata_json ->> 'target_sequence_no')::numeric <= 9223372036854775807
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
        when 'scheduler_job_reconciled' then array['job_name','reconciled_entry_hash','scheduled_at','scheduler_generation','scheduler_owner_id','target_sequence_no']::text[]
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
        and p_payload ->> 'job_name' in ('monthly_hash_chain_verify','monthly_signature_verify'), false)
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
        elsif v_key = 'scheduler_owner_id' then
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

create function public.rpc_scheduler_reconcile_verified(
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


revoke execute on function public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer) from public, anon, authenticated;
grant execute on function public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer) to service_role;



create or replace function public.rpc_integrity_check()
returns table (
    checked_secret_count integer,
    checked_secret_version_count integer,
    checked_audit_event_count integer,
    violation_count integer,
    violation_summary jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_aad_keys constant text[] := array[
        'aad_version',
        'secret_id',
        'version',
        'owner_user_id',
        'classification',
        'created_at'
    ];
    v_audit_actions constant text[] := array[
        -- INTEGRITY_CHECK_AUDIT_ACTIONS_START
        'encrypt_create',
        'encrypt_rotate',
        'decrypt',
        'version_purge',
        'integrity_check',
        'restore_test',
        'auth_failure',
        'key_rotation_start',
        'key_rotation_reencrypt',
        'key_rotation_complete',
        'key_rotation_envelope_migrated',
        'key_rotation_envelope_failed',
        'signature_key_created',
        'signature_key_activated',
        'signature_key_retired',
        'monthly_digest_generate',
        'monthly_digest_verify',
        'archive_export',
        'digest_timestamping',
        'siem_forward_failure',
        'siem_event_forwarded',
        'siem_event_failed',
        'siem_buffer_flushed',
        'audit_report_generate',
        'audit_ui_read',
        'scheduler_job',
        'scheduler_job_started',
        'scheduler_job_completed',
        'scheduler_job_reconciled',
        'scheduler_job_failed',
        'scheduler_job_skipped',
        'incident_detected',
        'incident_notification_sent',
        'incident_notification_failed',
        'incident_notification_suppressed',
        'secret_alias_create',
        'secret_alias_update',
        'secret_alias_delete',
        'secret_alias_list'
        -- INTEGRITY_CHECK_AUDIT_ACTIONS_END
    ];
    v_current_version_invalid integer;
    v_version_invalid integer;
    v_retention_exceeded integer;
    v_ciphertext_empty integer;
    v_encrypted_data_key_empty integer;
    v_nonce_length_invalid integer;
    v_algorithm_invalid integer;
    v_nonce_duplicate integer;
    v_aad_keys_invalid integer;
    v_aad_row_mismatch integer;
    v_created_at_mismatch integer;
    v_audit_action_invalid integer;
    v_audit_result_invalid integer;
    v_audit_metadata_not_object integer;
    v_audit_metadata_forbidden_key integer;
    v_audit_source_event_at_invalid integer;
begin
    -- Base row counts only; do not return row identifiers or secret material.
    select count(*)::integer into checked_secret_count from public.secrets;
    select count(*)::integer into checked_secret_version_count from public.secret_versions;
    select count(*)::integer into checked_audit_event_count from public.audit_events;

    -- secret/current-version invariants.
    select count(*)::integer
    into v_current_version_invalid
    from public.secrets s
    left join public.secret_versions sv
        on sv.id = s.current_version_id
        and sv.secret_id = s.id
    where s.current_version_id is null
        or sv.id is null;

    -- secret_versions storage invariants.
    select count(*)::integer
    into v_version_invalid
    from public.secret_versions sv
    where sv.version <= 0;

    select count(*)::integer
    into v_retention_exceeded
    from (
        select sv.secret_id
        from public.secret_versions sv
        group by sv.secret_id
        having count(*) > 4
    ) retained;

    select count(*)::integer
    into v_ciphertext_empty
    from public.secret_versions sv
    where octet_length(sv.ciphertext) = 0;

    select count(*)::integer
    into v_encrypted_data_key_empty
    from public.secret_versions sv
    where octet_length(sv.encrypted_data_key) = 0;

    select count(*)::integer
    into v_nonce_length_invalid
    from public.secret_versions sv
    where octet_length(sv.nonce_or_iv) <> 24;

    select count(*)::integer
    into v_algorithm_invalid
    from public.secret_versions sv
    where sv.algorithm <> 'xchacha20-poly1305';

    select count(*)::integer
    into v_nonce_duplicate
    from (
        select sv.secret_id, sv.nonce_or_iv
        from public.secret_versions sv
        group by sv.secret_id, sv.nonce_or_iv
        having count(*) > 1
    ) duplicate_nonces;

    -- AAD v1 shape and row-binding invariants.
    select count(*)::integer
    into v_aad_keys_invalid
    from public.secret_versions sv
    where jsonb_typeof(sv.aad_context) is distinct from 'object'
        or not (sv.aad_context ?& v_aad_keys)
        or sv.aad_context - v_aad_keys <> '{}'::jsonb
        or jsonb_typeof(sv.aad_context -> 'aad_version') is distinct from 'number'
        or jsonb_typeof(sv.aad_context -> 'secret_id') is distinct from 'string'
        or jsonb_typeof(sv.aad_context -> 'version') is distinct from 'number'
        or jsonb_typeof(sv.aad_context -> 'owner_user_id') is distinct from 'string'
        or jsonb_typeof(sv.aad_context -> 'classification') is distinct from 'string'
        or jsonb_typeof(sv.aad_context -> 'created_at') is distinct from 'string'
        or sv.aad_context ->> 'aad_version' <> '1';

    select count(*)::integer
    into v_aad_row_mismatch
    from public.secret_versions sv
    inner join public.secrets s
        on s.id = sv.secret_id
    where jsonb_typeof(sv.aad_context) = 'object'
        and sv.aad_context ?& v_aad_keys
        and sv.aad_context - v_aad_keys = '{}'::jsonb
        and (
            sv.aad_context ->> 'secret_id' <> sv.secret_id::text
            or sv.aad_context ->> 'version' <> sv.version::text
            or sv.aad_context ->> 'owner_user_id' <> s.owner_user_id::text
            or sv.aad_context ->> 'owner_user_id' <> sv.created_by_user_id::text
            or sv.aad_context ->> 'classification' <> s.classification
            or sv.aad_context ->> 'classification' <> sv.classification
        );

    select count(*)::integer
    into v_created_at_mismatch
    from public.secret_versions sv
    where jsonb_typeof(sv.aad_context) = 'object'
        and jsonb_typeof(sv.aad_context -> 'created_at') = 'string'
        and not (
            sv.aad_context ->> 'created_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$'
            and case
                when sv.aad_context ->> 'created_at' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$'
                    then (sv.aad_context ->> 'created_at')::timestamptz = sv.created_at
                else false
            end
        );

    -- audit_events shape invariants. The summary remains aggregate-only.
    select count(*)::integer
    into v_audit_action_invalid
    from public.audit_events ae
    where not (ae.action = any(v_audit_actions));

    select count(*)::integer
    into v_audit_result_invalid
    from public.audit_events ae
    where ae.result not in ('success', 'failure');

    select count(*)::integer
    into v_audit_metadata_not_object
    from public.audit_events ae
    where jsonb_typeof(ae.metadata_json) is distinct from 'object';

    select count(*)::integer
    into v_audit_metadata_forbidden_key
    from public.audit_events ae
    where public.audit_metadata_has_forbidden_key(ae.metadata_json);

    select count(*)::integer
    into v_audit_source_event_at_invalid
    from public.audit_events ae
    where jsonb_typeof(ae.metadata_json) = 'object'
        and not public.audit_metadata_source_event_at_is_valid(ae.metadata_json);

    -- Result assembly: fixed keys consumed by Rust audit metadata builders/tests.
    violation_summary := jsonb_build_object(
        'current_version_invalid', v_current_version_invalid,
        'version_invalid', v_version_invalid,
        'retention_exceeded', v_retention_exceeded,
        'ciphertext_empty', v_ciphertext_empty,
        'encrypted_data_key_empty', v_encrypted_data_key_empty,
        'nonce_length_invalid', v_nonce_length_invalid,
        'algorithm_invalid', v_algorithm_invalid,
        'nonce_duplicate', v_nonce_duplicate,
        'aad_keys_invalid', v_aad_keys_invalid,
        'aad_row_mismatch', v_aad_row_mismatch,
        'created_at_mismatch', v_created_at_mismatch,
        'audit_action_invalid', v_audit_action_invalid,
        'audit_result_invalid', v_audit_result_invalid,
        'audit_metadata_not_object', v_audit_metadata_not_object,
        'audit_metadata_forbidden_key', v_audit_metadata_forbidden_key,
        'audit_source_event_at_invalid', v_audit_source_event_at_invalid
    );

    violation_count := v_current_version_invalid
        + v_version_invalid
        + v_retention_exceeded
        + v_ciphertext_empty
        + v_encrypted_data_key_empty
        + v_nonce_length_invalid
        + v_algorithm_invalid
        + v_nonce_duplicate
        + v_aad_keys_invalid
        + v_aad_row_mismatch
        + v_created_at_mismatch
        + v_audit_action_invalid
        + v_audit_result_invalid
        + v_audit_metadata_not_object
        + v_audit_metadata_forbidden_key
        + v_audit_source_event_at_invalid;

    return next;
end;
$$;
