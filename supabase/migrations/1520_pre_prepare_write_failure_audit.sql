-- Phase-dependent audit metadata for failures before a secret version has been prepared.
-- No table changes, no invented version identifiers, no legacy metadata rewrite.
-- Apply this migration before deploying a writer that emits the new phase.
-- Restate latest complete guards; retain parity markers and existing function privileges.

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
            v_allowed_keys := array['job_name', 'scheduled_at', 'started_at', 'source_event_at'];
        when 'scheduler_job_completed' then
            v_allowed_keys := array['completed_at', 'duration_ms', 'job_name', 'result_summary', 'started_at', 'source_event_at'];
        when 'scheduler_job_failed' then
            v_allowed_keys := array['error_code', 'failed_at', 'job_name', 'retry_count', 'started_at', 'source_event_at'];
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

create or replace function public.audit_metadata_has_invalid_value_for_action_before_1330(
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
    v_val jsonb;
begin
    if jsonb_typeof(p_metadata_json) <> 'object' then
        return true;
    end if;

    if p_action in ('encrypt_create', 'encrypt_rotate') and p_result = 'failure' and p_metadata_json ? 'phase' then
        if p_metadata_json ->> 'phase' is distinct from 'pre_prepare'
            or jsonb_typeof(p_metadata_json -> 'phase') is distinct from 'string'
            or jsonb_typeof(p_metadata_json -> 'error_code') is distinct from 'string'
            or (p_metadata_json ->> 'error_code') not in (
                -- WRITE_PRE_PREPARE_ERROR_CODES_START
                'write_authorization_failed', 'write_secret_ref_resolution_failed',
                'write_current_state_fetch_failed', 'write_current_state_rejected',
                'write_retention_snapshot_fetch_failed', 'write_prepare_failed'
                -- WRITE_PRE_PREPARE_ERROR_CODES_END
            )
        then
            return true;
        end if;
        if p_action = 'encrypt_create' and (p_metadata_json ->> 'error_code') not in (
            -- WRITE_PRE_PREPARE_CREATE_ERROR_CODES_START
            'write_authorization_failed', 'write_prepare_failed'
            -- WRITE_PRE_PREPARE_CREATE_ERROR_CODES_END
        ) then
            return true;
        end if;
        if p_metadata_json ? 'attempted_secret_id' and (
            p_action <> 'encrypt_rotate'
            or (p_metadata_json ->> 'error_code') not in (
                -- WRITE_PRE_PREPARE_ATTEMPTED_ERROR_CODES_START
                'write_authorization_failed', 'write_current_state_fetch_failed', 'write_current_state_rejected'
                -- WRITE_PRE_PREPARE_ATTEMPTED_ERROR_CODES_END
            )
            or jsonb_typeof(p_metadata_json -> 'attempted_secret_id') is distinct from 'string'
            or (p_metadata_json ->> 'attempted_secret_id') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        ) then
            return true;
        end if;
        if p_metadata_json ? 'source_event_at'
            and not public.audit_metadata_source_event_at_is_valid(p_metadata_json) then
            return true;
        end if;
        return p_metadata_json ? 'version' or p_metadata_json ? 'secret_version_id';
    end if;

    for v_key, v_val in
        select fields.key, fields.value
        from jsonb_each(p_metadata_json) as fields(key, value)
    loop
        if v_key in ('version', 'old_key_version', 'new_key_version', 'batch_size', 'target_sequence_no', 'start_sequence_no', 'end_sequence_no', 'entry_count', 'signature_key_version', 'alias_fingerprint_key_version', 'alias_fingerprint_schema_version') then
            if jsonb_typeof(v_val) <> 'number' or (v_val #>> '{}') !~ '^[0-9]+$' or (v_val #>> '{}')::bigint <= 0 then
                return true;
            end if;
        elsif v_key in ('checked_secret_count', 'checked_secret_version_count', 'checked_audit_event_count', 'duration_ms', 'violation_count', 'sample_count', 'processed_count', 'remaining_count', 'event_count', 'result_count') then
            if jsonb_typeof(v_val) <> 'number' or (v_val #>> '{}') !~ '^[0-9]+$' then
                return true;
            end if;
        elsif v_key = 'error_code' then
            if p_result <> 'failure' or jsonb_typeof(v_val) <> 'string' or btrim(v_val #>> '{}') = '' or length(v_val #>> '{}') > 64 then
                return true;
            end if;
        elsif v_key in ('source_event_at', 'created_at', 'activated_at', 'retired_at', 'period_start', 'period_end') then
            if jsonb_typeof(v_val) <> 'string' or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at', v_val #>> '{}')) then
                return true;
            end if;
        elsif v_key in ('public_key_fingerprint', 'digest_hash', 'timestamp_token_hash', 'alias_fingerprint', 'old_alias_fingerprint', 'new_alias_fingerprint') then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') !~ '^[0-9a-f]{64}$' then
                return true;
            end if;
        elsif v_key in ('secret_version_id', 'attempted_secret_id') then
            if v_key = 'attempted_secret_id'
                and not (p_action = 'decrypt' and p_result = 'failure') then
                return true;
            end if;
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') !~ '^[0-9a-fA-F-]{36}$' then
                return true;
            end if;
        elsif v_key = 'source_event_id' then
            if p_action <> 'incident_detected' or jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') !~ '^[0-9a-fA-F-]{36}$' then
                return true;
            end if;
        elsif v_key = 'trigger' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') not in ('background', 'cli', 'startup') then
                return true;
            end if;
        elsif v_key in ('job_name', 'event_type', 'detection_source', 'dedupe_key', 'notification_sink') then
            if jsonb_typeof(v_val) <> 'string' or btrim(v_val #>> '{}') = '' or length(v_val #>> '{}') > 128 then
                return true;
            end if;
        elsif v_key in ('endpoint', 'resource') then
            if jsonb_typeof(v_val) <> 'string' or btrim(v_val #>> '{}') = '' or length(v_val #>> '{}') > 128 then
                return true;
            end if;
        elsif v_key = 'method' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') <> 'GET' then
                return true;
            end if;
        elsif v_key = 'target_year_month' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') !~ '^\d{4}-(0[1-9]|1[0-2])$' then
                return true;
            end if;
        elsif v_key = 'verify_result' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') not in ('valid', 'invalid') then
                return true;
            end if;
        elsif v_key = 'format' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') not in ('json', 'markdown') then
                return true;
            end if;
        elsif v_key = 'check_name' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') <> 'mvp_integrity_check' then
                return true;
            end if;
        elsif v_key = 'phase' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') <> 'verify' then
                return true;
            end if;
        elsif v_key = 'reason' then
            if jsonb_typeof(v_val) <> 'string' or (v_val #>> '{}') <> 'no_current_secret_versions' then
                return true;
            end if;
        elsif v_key = 'failed_version' then
            if p_result = 'success' then
                return true;
            end if;
            if v_val <> 'null'::jsonb and (jsonb_typeof(v_val) <> 'number' or (v_val #>> '{}') !~ '^[0-9]+$' or (v_val #>> '{}')::bigint <= 0) then
                return true;
            end if;
        elsif v_key = 'archive_key' then
            if p_result = 'failure' or jsonb_typeof(v_val) <> 'string' or btrim(v_val #>> '{}') = '' or length(v_val #>> '{}') > 256 then
                return true;
            end if;
        elsif v_key = 'incident_type' then
            if jsonb_typeof(v_val) <> 'string' or not public.incident_type_allowed(v_val #>> '{}') then
                return true;
            end if;
        elsif v_key = 'severity' then
            if jsonb_typeof(v_val) <> 'string' or not public.incident_severity_allowed(v_val #>> '{}') then
                return true;
            end if;
        elsif v_key = 'notification_result' then
            if jsonb_typeof(v_val) <> 'string' or not public.incident_notification_result_allowed(v_val #>> '{}') then
                return true;
            end if;
        elsif v_key = 'violation_summary' then
            if jsonb_typeof(v_val) <> 'object' then
                return true;
            end if;
        end if;
    end loop;

    return false;
exception
    when numeric_value_out_of_range then
        return true;
end;
$$;

create or replace function public.rpc_append_audit_event(
    p_audit_event_id uuid,
    p_request_id uuid,
    p_actor_user_id uuid default null,
    p_actor_device_id text default null,
    p_action text default null,
    p_target_secret_id uuid default null,
    p_result text default null,
    p_key_version integer default null,
    p_metadata_json jsonb default '{}'::jsonb
)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_existing_audit_event record;
    v_allowlist_mode text;
begin
    if p_audit_event_id is null
        or p_request_id is null
        or p_action is null
        or p_result is null
        or p_metadata_json is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action not in (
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
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_result not in ('success', 'failure') then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_result = 'success'
        and p_action in ('encrypt_create', 'encrypt_rotate', 'version_purge')
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action in (
        'auth_failure',
        'siem_forward_failure',
        'siem_event_failed',
        'incident_detected',
        'incident_notification_failed',
        'key_rotation_envelope_failed',
        'scheduler_job_failed'
    )
        and p_result <> 'failure'
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action in (
        'key_rotation_envelope_migrated',
        'scheduler_job_started',
        'scheduler_job_completed',
        'scheduler_job_skipped',
        'siem_event_forwarded',
        'siem_buffer_flushed',
        'incident_notification_sent',
        'incident_notification_suppressed'
    )
        and p_result <> 'success'
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action = 'auth_failure'
        and (
            p_actor_user_id is not null
            or p_actor_device_id is not null
            or p_target_secret_id is not null
            or p_key_version is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action in ('signature_key_created', 'signature_key_activated', 'signature_key_retired')
        and (
            p_actor_user_id is not null
            or p_actor_device_id is not null
            or p_target_secret_id is not null
            or p_key_version is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_actor_device_id is not null and btrim(p_actor_device_id) = '' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_key_version is not null and p_key_version <= 0 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if jsonb_typeof(p_metadata_json) <> 'object' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if public.audit_metadata_has_forbidden_key(p_metadata_json)
        or not public.audit_metadata_source_event_at_is_valid(p_metadata_json)
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    -- Explicitly phase-bearing write metadata is a new contract, never legacy warning mode.
    if p_action in ('encrypt_create', 'encrypt_rotate') and p_metadata_json ? 'phase' then
        if p_result <> 'failure'
            or p_key_version is not null
            or public.audit_metadata_has_schema_violation_for_action(p_action, p_result, p_metadata_json, true)
            or (p_action = 'encrypt_create' and p_target_secret_id is not null)
            or (p_action = 'encrypt_rotate' and (
                ((p_metadata_json ->> 'error_code') in (
                    -- WRITE_PRE_PREPARE_RESOLVED_ROTATE_ERROR_CODES_START
                    'write_retention_snapshot_fetch_failed', 'write_prepare_failed'
                    -- WRITE_PRE_PREPARE_RESOLVED_ROTATE_ERROR_CODES_END
                )) <> (p_target_secret_id is not null)
            ))
            or (p_target_secret_id is not null and p_metadata_json ? 'attempted_secret_id')
            or (p_target_secret_id is not null and not exists (
                select 1 from public.secrets s
                where s.id = p_target_secret_id and s.owner_user_id = p_actor_user_id
            ))
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
    end if;

    v_allowlist_mode := public.audit_metadata_allowlist_mode();

    if public.audit_metadata_has_schema_violation_for_action(p_action, p_result, p_metadata_json, true) then
        if v_allowlist_mode = 'strict' then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        else
            raise notice 'audit_metadata_schema_warning: action=%, result=%, schema_violation_present',
                p_action, p_result;
        end if;
    end if;

    insert into public.audit_events (
        id,
        request_id,
        actor_user_id,
        actor_device_id,
        action,
        target_secret_id,
        result,
        key_version,
        metadata_json
    )
    values (
        p_audit_event_id,
        p_request_id,
        p_actor_user_id,
        p_actor_device_id,
        p_action,
        p_target_secret_id,
        p_result,
        p_key_version,
        p_metadata_json
    )
    on conflict (id) do nothing;

    select *
    into v_existing_audit_event
    from public.audit_events ae
    where ae.id = p_audit_event_id;

    if v_existing_audit_event.id is null then
        raise exception 'audit_event_id_conflict' using errcode = '23505';
    end if;

    if v_existing_audit_event.request_id <> p_request_id
        or v_existing_audit_event.actor_user_id is distinct from p_actor_user_id
        or v_existing_audit_event.actor_device_id is distinct from p_actor_device_id
        or v_existing_audit_event.action <> p_action
        or v_existing_audit_event.target_secret_id is distinct from p_target_secret_id
        or v_existing_audit_event.result <> p_result
        or v_existing_audit_event.key_version is distinct from p_key_version
        or v_existing_audit_event.metadata_json <> p_metadata_json
    then
        raise exception 'audit_event_id_conflict' using errcode = '23505';
    end if;

    return p_audit_event_id;
end;
$$;

comment on function public.audit_metadata_has_unknown_key_for_action(text, text, jsonb)
is 'Returns true for a key outside the complete action/result allowlist, including the explicit pre_prepare write failure schema. Keep both base and phase parity markers when restating.';
comment on function public.audit_metadata_has_missing_required_key_for_action(text, text, jsonb, boolean)
is 'Returns true for a missing required key. Explicit pre_prepare write failures require phase and error_code instead of the phase-less version pair; source_event_at remains required when requested.';
comment on function public.audit_metadata_has_invalid_value_for_action_before_1330(text, text, jsonb)
is 'Validates legacy audit metadata values and the explicit pre_prepare write failure vocabulary, including canonical RFC variant v4 attempted_secret_id only at unresolved rotate state/authorization stages.';
