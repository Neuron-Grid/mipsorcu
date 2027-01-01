create or replace function public.scheduler_success_recovery_job_allowed(p_job text)
returns boolean language sql immutable security invoker set search_path=public,pg_temp as $$
 select coalesce(p_job in ('monthly_hash_chain_verify','monthly_signature_verify','quarterly_signing_key_review_reminder','quarterly_auditor_privilege_review_reminder','quarterly_restore_drill_reminder','daily_envelope_lazy_migration','monthly_digest_generate','monthly_archive_upload','monthly_timestamping_obtain'),false);
$$;

-- New optional scheduler-only envelope migration workset. Operator payload
-- and existing signatures are preserved. No secret row identifiers or data
-- contents are exported by recovery. No new cryptographic function in SQL.

create function public.scheduler_migration_batch_link_fields(p jsonb)
returns jsonb language sql immutable set search_path=public,pg_temp as $$
 select coalesce(jsonb_object_agg(key,value),'{}'::jsonb) from jsonb_each(p)
 where key=any(array['job_name','scheduled_at','scheduler_owner_id','scheduler_generation','migration_batch_ordinal']);
$$;
revoke execute on function public.scheduler_migration_batch_link_fields(jsonb) from public,anon,authenticated;
grant execute on function public.scheduler_migration_batch_link_fields(jsonb) to service_role;

create function public.scheduler_migration_batch_link_is_valid(p jsonb)
returns boolean language plpgsql immutable set search_path=public,pg_temp as $$
declare keys text[]:=array['job_name','scheduled_at','scheduler_owner_id','scheduler_generation','migration_batch_ordinal'];
begin
 if not (p ?| keys) then return true; end if;
 if not coalesce(p ?& keys and p->>'job_name'='daily_envelope_lazy_migration'
   and public.scheduler_run_identity_is_valid(p,false)
   and jsonb_typeof(p->'migration_batch_ordinal')='number'
   and p->>'migration_batch_ordinal' ~ '^[1-9][0-9]*$',false) then return false; end if;
 return (p->>'migration_batch_ordinal')::numeric<=4294967295;
end;
$$;
revoke execute on function public.scheduler_migration_batch_link_is_valid(jsonb) from public,anon,authenticated;
grant execute on function public.scheduler_migration_batch_link_is_valid(jsonb) to service_role;

create function public.scheduler_migration_reference_fields(p jsonb)
returns jsonb language sql immutable set search_path=public,pg_temp as $$
 select coalesce(jsonb_object_agg(key,value),'{}'::jsonb) from jsonb_each(p)
 where key=any(array['migration_batch_count','migration_selected_count','migration_success_count','migration_failure_count','migration_batch_manifest','migration_manifest_sha3']);
$$;
revoke execute on function public.scheduler_migration_reference_fields(jsonb) from public,anon,authenticated;
grant execute on function public.scheduler_migration_reference_fields(jsonb) to service_role;

-- Dedicated scalar manifest grammar; the general ledger scalar-only rule is
-- unchanged. SHA3 verification is the trusted SBC's job; the SQL settlement
-- independently compares the complete canonical manifest, not a digest alone.
create function public.scheduler_migration_reference_is_valid(p jsonb,p_reconciled boolean)
returns boolean language plpgsql immutable set search_path=public,pg_temp as $$
declare
 keys text[]:=array['migration_batch_count','migration_selected_count','migration_success_count','migration_failure_count','migration_batch_manifest','migration_manifest_sha3'];
 k text; lines text[]; fields text[]; batch_count integer; idx integer;
 prev_seq bigint:=0; n bigint; total bigint:=0;
 ledger_ids text[]:=array[]::text[]; audit_ids text[]:=array[]::text[]; request_ids text[]:=array[]::text[];
begin
 if p->>'job_name' is distinct from 'daily_envelope_lazy_migration' then return not(p ?| keys); end if;
 if not(p ?| keys or p_reconciled or p ? 'completion_ack_binding') then return true; end if;
 if not coalesce(p ?& keys and p ?& array['scheduled_at','scheduler_owner_id','scheduler_generation']
   and public.scheduler_run_identity_is_valid(p,false),false) then return false; end if;
 foreach k in array array['migration_batch_count','migration_selected_count','migration_success_count','migration_failure_count'] loop
  if not coalesce(jsonb_typeof(p->k)='number' and (p->>k) ~ '^(0|[1-9][0-9]*)$',false) then return false; end if;
 end loop;
 if (p->>'migration_batch_count')::numeric>20 or (p->>'migration_selected_count')::numeric>20000
 or p->'migration_failure_count'<>'0'::jsonb or p->'migration_selected_count'<>p->'migration_success_count' then return false; end if;
 batch_count:=(p->>'migration_batch_count')::integer;
 if not coalesce(jsonb_typeof(p->'migration_manifest_sha3')='string' and (p->>'migration_manifest_sha3') ~ '^[0-9a-f]{64}$'
 and jsonb_typeof(p->'migration_batch_manifest')='string'
 and octet_length(p->>'migration_batch_manifest')<=6000,false) then return false; end if;
 lines:=string_to_array(p->>'migration_batch_manifest',E'\n');
 if array_length(lines,1) is distinct from batch_count+3
 or lines[1] is distinct from 'mipsorcu-envelope-run-manifest-v1'
 or lines[2] is distinct from concat_ws('|',p->>'job_name',p->>'scheduled_at',p->>'scheduler_owner_id',p->>'scheduler_generation',
    p->>'migration_batch_count',p->>'migration_selected_count',p->>'migration_success_count',p->>'migration_failure_count')
 or lines[batch_count+3] is distinct from '' then return false; end if;
 for idx in 1..batch_count loop
  fields:=string_to_array(lines[idx+2],'|');
  if array_length(fields,1) is distinct from 9 or fields[1] is distinct from idx::text
    or not coalesce(fields[2] ~ '^[1-9][0-9]*$' and fields[3] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    and fields[4] ~ '^[0-9a-f]{64}$' and fields[5] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    and fields[6] ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    and fields[7] ~ '^[1-9][0-9]{0,3}$' and fields[8]=fields[7] and fields[9]='0',false) then return false; end if;
  if (fields[2])::numeric>9223372036854775807 or (fields[7])::numeric>1000 then return false; end if;
  n:=fields[2]::bigint;
  if n<=prev_seq or fields[3]=any(ledger_ids) or fields[5]=any(audit_ids) or fields[6]=any(request_ids) then return false; end if;
  prev_seq:=n; total:=total+fields[7]::bigint;
  ledger_ids:=array_append(ledger_ids,fields[3]); audit_ids:=array_append(audit_ids,fields[5]); request_ids:=array_append(request_ids,fields[6]);
 end loop;
 return total=(p->>'migration_selected_count')::bigint;
end;
$$;
revoke execute on function public.scheduler_migration_reference_is_valid(jsonb,boolean) from public,anon,authenticated;
grant execute on function public.scheduler_migration_reference_is_valid(jsonb,boolean) to service_role;

-- A valid empty workset is explicitly {"rows":[]}; SQL NULL denotes absent
-- or contradictory proof. The Rust caller also requires the actual linked
-- run body result and every receipt captured after successful RPC response.
create function public.rpc_scheduler_migration_receipts(p_slot text,p_owner uuid,p_generation bigint)
returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
declare tuple jsonb; n bigint; receipts jsonb;
begin
 if p_slot is null or p_owner is null or p_generation is null or p_generation<=0
 or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at',p_slot)) then raise exception 'invalid_rpc_input' using errcode='22023'; end if;
 tuple:=jsonb_build_object('job_name','daily_envelope_lazy_migration','scheduled_at',p_slot,'scheduler_owner_id',p_owner::text,'scheduler_generation',p_generation);
 select count(*) into n from public.ledger_entries l where l.entry_type='envelope_migration_batch_completed' and l.payload @> tuple;
 if n>20 or (select count(*) from public.audit_events a where a.action='key_rotation_envelope_migrated' and a.metadata_json @> tuple)<>n then return null; end if;
 select coalesce(jsonb_agg(jsonb_build_object(
    'ordinal',l.payload->'migration_batch_ordinal','sequence_no',l.sequence_no,'ledger_entry_id',l.id::text,
    'entry_hash',encode(l.entry_hash,'hex'),'audit_event_id',a.id::text,'request_id',l.request_id::text,
    'batch_size',l.payload->'batch_size','success_count',l.payload->'success_count','failure_count',l.payload->'failure_count')
    order by (l.payload->>'migration_batch_ordinal')::bigint),'[]'::jsonb) into receipts
 from public.ledger_entries l join public.audit_events a on a.id=l.source_event_id and a.request_id=l.request_id
 where l.entry_type='envelope_migration_batch_completed' and l.payload @> tuple
 and public.scheduler_migration_batch_link_is_valid(l.payload)
 and l.result='success' and l.error_code is null and l.actor_user_id is null and l.actor_device_id is null
 and l.target_secret_id is null and l.target_secret_version_id is null
 and l.payload->'failure_count'='0'::jsonb and l.payload->'batch_size'=l.payload->'success_count'
 and (l.payload->>'batch_size')::numeric between 1 and 1000
 and a.action='key_rotation_envelope_migrated' and a.result='success'
 and a.actor_user_id is null and a.actor_device_id is null and a.target_secret_id is null and a.key_version is null
 and a.metadata_json=l.payload||jsonb_build_object('source_event_at',l.source_event_at);
 if jsonb_array_length(receipts)<>n then return null; end if;
 return jsonb_build_object('rows',receipts);
end;
$$;
revoke execute on function public.rpc_scheduler_migration_receipts(text,uuid,bigint) from public,anon,authenticated;
grant execute on function public.rpc_scheduler_migration_receipts(text,uuid,bigint) to service_role;

create function public.scheduler_migration_manifest_matches(p jsonb,p_started text,p_completed text,p_completion_sequence bigint,p_summary jsonb)
returns boolean language plpgsql stable security definer set search_path=public,pg_temp as $$
declare result jsonb; line_text text; cnt bigint; total bigint;
begin
 if not public.scheduler_migration_reference_is_valid(p,true) then return false; end if;
 if not coalesce(jsonb_typeof(p_summary)='object' and jsonb_typeof(p_summary->'max_batches')='number'
    and (p_summary->>'max_batches') ~ '^[1-9][0-9]*$'
    and jsonb_typeof(p_summary->'batch_size')='number' and (p_summary->>'batch_size') ~ '^[1-9][0-9]*$',false) then return false; end if;
 if (p_summary->>'max_batches')::numeric>4294967295 or (p_summary->>'batch_size')::numeric>1000
    or (p->>'migration_batch_count')::numeric>(p_summary->>'max_batches')::numeric then return false; end if;
 result:=public.rpc_scheduler_migration_receipts(p->>'scheduled_at',(p->>'scheduler_owner_id')::uuid,(p->>'scheduler_generation')::bigint);
 if result is null or jsonb_typeof(result->'rows') is distinct from 'array' then return false; end if;
 select count(*),coalesce(sum((r->>'batch_size')::bigint),0),
    coalesce(string_agg(concat_ws('|',r->>'ordinal',r->>'sequence_no',r->>'ledger_entry_id',r->>'entry_hash',r->>'audit_event_id',r->>'request_id',r->>'batch_size',r->>'success_count',r->>'failure_count')||E'\n','' order by (r->>'ordinal')::bigint),'')
 into cnt,total,line_text from jsonb_array_elements(result->'rows') r;
 if cnt<>(p->>'migration_batch_count')::bigint or total<>(p->>'migration_selected_count')::bigint then return false; end if;
 if exists(select 1 from jsonb_array_elements(result->'rows') r
    where (r->>'batch_size')::numeric>(p_summary->>'batch_size')::numeric
       or not exists(select 1 from public.ledger_entries e where e.sequence_no=(r->>'sequence_no')::bigint
        and e.sequence_no<p_completion_sequence and e.source_event_at::timestamptz>=p_started::timestamptz
        and e.source_event_at::timestamptz<=p_completed::timestamptz)) then return false; end if;
 return (p->>'migration_batch_manifest')='mipsorcu-envelope-run-manifest-v1'||E'\n'||
    concat_ws('|',p->>'job_name',p->>'scheduled_at',p->>'scheduler_owner_id',p->>'scheduler_generation',
        p->>'migration_batch_count',p->>'migration_selected_count',p->>'migration_success_count',p->>'migration_failure_count')||E'\n'||line_text;
end;
$$;
revoke execute on function public.scheduler_migration_manifest_matches(jsonb,text,text,bigint,jsonb) from public,anon,authenticated;
grant execute on function public.scheduler_migration_manifest_matches(jsonb,text,text,bigint,jsonb) to service_role;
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
            v_allowed_keys := array['batch_size', 'success_count', 'failure_count', 'job_name', 'scheduled_at', 'scheduler_owner_id', 'scheduler_generation', 'migration_batch_ordinal', 'source_event_at'];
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
            v_allowed_keys := array['migration_batch_count', 'migration_batch_manifest', 'migration_failure_count', 'migration_manifest_sha3', 'migration_selected_count', 'migration_success_count', 'restore_audit_event_id', 'restore_ledger_entry_hash', 'restore_ledger_entry_id', 'restore_ledger_sequence_no', 'restore_request_id', 'restore_sample_count', 'timestamp_audit_event_id', 'timestamp_destination_binding', 'timestamp_key', 'timestamp_ledger_entry_hash', 'timestamp_ledger_entry_id', 'timestamp_ledger_sequence_no', 'timestamp_package_binding', 'timestamp_request_id', 'timestamp_retain_until', 'timestamp_token_hash', 'timestamp_trust_binding', 'timestamp_version_binding', 'archive_audit_event_id', 'archive_destination_binding', 'archive_key', 'archive_ledger_entry_hash', 'archive_ledger_entry_id', 'archive_ledger_sequence_no', 'archive_package_binding', 'archive_request_id', 'archive_retain_until', 'archive_version_binding', 'completion_ack_binding', 'digest_audit_event_id', 'digest_hash', 'digest_ledger_entry_hash', 'digest_ledger_entry_id', 'digest_ledger_sequence_no', 'digest_request_id', 'target_year_month', 'completed_at', 'duration_ms', 'job_name', 'result_summary', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'started_at', 'source_event_at'];
        when 'scheduler_job_reconciled' then
            v_allowed_keys := array['migration_batch_count', 'migration_batch_manifest', 'migration_failure_count', 'migration_manifest_sha3', 'migration_selected_count', 'migration_success_count', 'restore_audit_event_id', 'restore_ledger_entry_hash', 'restore_ledger_entry_id', 'restore_ledger_sequence_no', 'restore_request_id', 'restore_sample_count', 'timestamp_audit_event_id', 'timestamp_destination_binding', 'timestamp_key', 'timestamp_ledger_entry_hash', 'timestamp_ledger_entry_id', 'timestamp_ledger_sequence_no', 'timestamp_package_binding', 'timestamp_request_id', 'timestamp_retain_until', 'timestamp_token_hash', 'timestamp_trust_binding', 'timestamp_version_binding', 'archive_audit_event_id', 'archive_destination_binding', 'archive_key', 'archive_ledger_entry_hash', 'archive_ledger_entry_id', 'archive_ledger_sequence_no', 'archive_package_binding', 'archive_request_id', 'archive_retain_until', 'archive_version_binding', 'completion_ack_binding', 'digest_audit_event_id', 'digest_hash', 'digest_ledger_entry_hash', 'digest_ledger_entry_id', 'digest_ledger_sequence_no', 'digest_request_id', 'target_year_month', 'job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_sequence_no', 'reconciled_entry_hash', 'start_audit_event_id', 'source_event_at'];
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

    if p_metadata_json ? 'completion_ack_binding' and not coalesce(
        p_action in ('scheduler_job_completed','scheduler_job_reconciled')
        and p_metadata_json ?& array['job_name','scheduled_at','scheduler_generation','scheduler_owner_id']
        and public.scheduler_run_identity_is_valid(p_metadata_json,false)
        and public.scheduler_success_recovery_job_allowed(p_metadata_json->>'job_name')
        and jsonb_typeof(p_metadata_json->'completion_ack_binding')='string'
        and (p_metadata_json->>'completion_ack_binding') ~ '^[0-9a-f]{64}$',false)
    then return true; end if;

    if p_action in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_digest_reference_is_valid(p_metadata_json,p_action='scheduler_job_reconciled') then return true; end if;

    if p_action in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_archive_reference_is_valid(p_metadata_json,p_action='scheduler_job_reconciled') then return true; end if;
    if p_action in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_timestamp_reference_is_valid(p_metadata_json,p_action='scheduler_job_reconciled') then return true; end if;
    if p_action in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_restore_reference_is_valid(p_metadata_json,p_action='scheduler_job_reconciled') then return true; end if;
    if p_action in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_migration_reference_is_valid(p_metadata_json,p_action='scheduler_job_reconciled') then return true; end if;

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
        if not public.scheduler_migration_batch_link_is_valid(p_metadata_json) then return true; end if;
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
        when 'envelope_migration_batch_completed' then array['batch_size', 'success_count', 'failure_count', 'job_name', 'scheduled_at', 'scheduler_owner_id', 'scheduler_generation', 'migration_batch_ordinal']::text[]
        when 'signature_key_created' then array['created_at', 'public_key_fingerprint', 'signature_key_version']::text[]
        when 'signature_key_activated' then array['activated_at', 'public_key_fingerprint', 'signature_key_version']::text[]
        when 'signature_key_retired' then array['public_key_fingerprint', 'retired_at', 'signature_key_version']::text[]
        when 'ledger_verified' then array['checked_count', 'duration_ms', 'end_sequence_no', 'start_sequence_no']::text[]
        when 'ledger_verification_failed' then array['end_sequence_no', 'error_code', 'failed_count', 'start_sequence_no']::text[]
        when 'audit_fallback_resent' then array['duration_ms', 'failed_count', 'resent_count']::text[]
        when 'monthly_digest' then array['digest_hash', 'end_sequence_no', 'entry_count', 'sbc_signature', 'start_sequence_no', 'target_year_month']::text[]
        when 'archive_exported' then array['archive_key', 'digest_hash', 'target_year_month']::text[]
        when 'digest_timestamped' then array['digest_hash', 'target_year_month', 'timestamp_token_hash']::text[]
        when 'scheduler_job_reconciled' then array['migration_batch_count', 'migration_batch_manifest', 'migration_failure_count', 'migration_manifest_sha3', 'migration_selected_count', 'migration_success_count', 'restore_audit_event_id', 'restore_ledger_entry_hash', 'restore_ledger_entry_id', 'restore_ledger_sequence_no', 'restore_request_id', 'restore_sample_count', 'timestamp_audit_event_id', 'timestamp_destination_binding', 'timestamp_key', 'timestamp_ledger_entry_hash', 'timestamp_ledger_entry_id', 'timestamp_ledger_sequence_no', 'timestamp_package_binding', 'timestamp_request_id', 'timestamp_retain_until', 'timestamp_token_hash', 'timestamp_trust_binding', 'timestamp_version_binding', 'archive_audit_event_id', 'archive_destination_binding', 'archive_key', 'archive_ledger_entry_hash', 'archive_ledger_entry_id', 'archive_ledger_sequence_no', 'archive_package_binding', 'archive_request_id', 'archive_retain_until', 'archive_version_binding', 'completion_ack_binding','digest_audit_event_id', 'digest_hash', 'digest_ledger_entry_hash', 'digest_ledger_entry_id', 'digest_ledger_sequence_no', 'digest_request_id', 'target_year_month','job_name','reconciled_entry_hash','scheduled_at','scheduler_generation','scheduler_owner_id','start_audit_event_id','target_sequence_no']::text[]
        when 'scheduler_job_completed' then array['migration_batch_count', 'migration_batch_manifest', 'migration_failure_count', 'migration_manifest_sha3', 'migration_selected_count', 'migration_success_count', 'restore_audit_event_id', 'restore_ledger_entry_hash', 'restore_ledger_entry_id', 'restore_ledger_sequence_no', 'restore_request_id', 'restore_sample_count', 'timestamp_audit_event_id', 'timestamp_destination_binding', 'timestamp_key', 'timestamp_ledger_entry_hash', 'timestamp_ledger_entry_id', 'timestamp_ledger_sequence_no', 'timestamp_package_binding', 'timestamp_request_id', 'timestamp_retain_until', 'timestamp_token_hash', 'timestamp_trust_binding', 'timestamp_version_binding', 'archive_audit_event_id', 'archive_destination_binding', 'archive_key', 'archive_ledger_entry_hash', 'archive_ledger_entry_id', 'archive_ledger_sequence_no', 'archive_package_binding', 'archive_request_id', 'archive_retain_until', 'archive_version_binding', 'completion_ack_binding','digest_audit_event_id', 'digest_hash', 'digest_ledger_entry_hash', 'digest_ledger_entry_id', 'digest_ledger_sequence_no', 'digest_request_id', 'duration_ms', 'job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id', 'target_year_month', 'trigger']::text[]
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

    if p_payload ? 'completion_ack_binding' and not coalesce(
        p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled')
        and p_payload ?& array['job_name','scheduled_at','scheduler_generation','scheduler_owner_id']
        and public.scheduler_run_identity_is_valid(p_payload,false)
        and public.scheduler_success_recovery_job_allowed(p_payload->>'job_name'),false)
    then return false; end if;

    if p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_digest_reference_is_valid(p_payload,p_entry_type='scheduler_job_reconciled') then return false; end if;

    if p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_archive_reference_is_valid(p_payload,p_entry_type='scheduler_job_reconciled') then return false; end if;
    if p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_timestamp_reference_is_valid(p_payload,p_entry_type='scheduler_job_reconciled') then return false; end if;
    if p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_restore_reference_is_valid(p_payload,p_entry_type='scheduler_job_reconciled') then return false; end if;
    if p_entry_type in ('scheduler_job_completed','scheduler_job_reconciled') and not public.scheduler_migration_reference_is_valid(p_payload,p_entry_type='scheduler_job_reconciled') then return false; end if;

    if p_entry_type = 'scheduler_job_reconciled' and not coalesce(
        p_payload ?& array['job_name','scheduled_at','scheduler_generation','scheduler_owner_id','target_sequence_no','reconciled_entry_hash']
        and public.scheduler_run_identity_is_valid(p_payload,false)
        and public.scheduler_success_recovery_job_allowed(p_payload ->> 'job_name'), false)
    then
        return false;
    end if;

    if p_entry_type='envelope_migration_batch_completed' and not public.scheduler_migration_batch_link_is_valid(p_payload) then return false; end if;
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
        if v_key in ('version', 'key_version', 'old_key_version', 'new_key_version', 'retention_limit', 'start_sequence_no', 'end_sequence_no', 'entry_count', 'target_sequence_no', 'signature_key_version', 'scheduler_generation', 'digest_ledger_sequence_no','archive_ledger_sequence_no','timestamp_ledger_sequence_no','restore_ledger_sequence_no','migration_batch_ordinal') then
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
        elsif v_key in ('batch_size', 'checked_audit_event_count', 'checked_count', 'checked_secret_count', 'checked_secret_version_count', 'duration_ms', 'entry_count', 'failed_count', 'failure_count', 'processed_count', 'remaining_count', 'resent_count', 'sample_count', 'success_count', 'violation_count','restore_sample_count','migration_batch_count','migration_selected_count','migration_success_count','migration_failure_count') then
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
        elsif v_key in ('error_code', 'reason_code', 'archive_key','timestamp_key', 'job_name', 'detection_source', 'dedupe_key', 'notification_sink') then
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
        elsif v_key in ('digest_hash', 'timestamp_token_hash', 'public_key_fingerprint', 'reconciled_entry_hash', 'completion_ack_binding', 'digest_ledger_entry_hash','archive_ledger_entry_hash','archive_destination_binding','archive_version_binding','archive_package_binding','timestamp_ledger_entry_hash','timestamp_destination_binding','timestamp_version_binding','timestamp_package_binding','timestamp_trust_binding','restore_ledger_entry_hash','migration_manifest_sha3') then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^[0-9a-f]{64}$' then
                return false;
            end if;
        elsif v_key = 'migration_batch_manifest' then
            if jsonb_typeof(v_value)<>'string' or octet_length(v_value #>> '{}')>6000 then return false; end if;
        elsif v_key = 'sbc_signature' then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^[0-9a-f]{128}$' then
                return false;
            end if;
        elsif v_key = 'target_year_month' then
            if jsonb_typeof(v_value) <> 'string' or (v_value #>> '{}') !~ '^\d{4}-(0[1-9]|1[0-2])$' then
                return false;
            end if;
        elsif v_key in ('scheduler_owner_id','start_audit_event_id','digest_ledger_entry_id','digest_audit_event_id','digest_request_id','archive_ledger_entry_id','archive_audit_event_id','archive_request_id','timestamp_ledger_entry_id','timestamp_audit_event_id','timestamp_request_id','restore_request_id','restore_audit_event_id','restore_ledger_entry_id') then
            if jsonb_typeof(v_value) <> 'string'
                or (v_value #>> '{}') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            then
                return false;
            end if;
        elsif v_key in ('created_at', 'activated_at', 'retired_at', 'scheduled_at','archive_retain_until','timestamp_retain_until') then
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
    p_signature_key_version integer default null,
    p_auxiliary_bundle jsonb default null
)
returns table (
    ledger_entry_id uuid,
    sequence_no bigint,
    entry_hash bytea,
    chain_last_sequence_no bigint,
    chain_last_entry_hash bytea,
    replayed boolean,
    auxiliary_receipt jsonb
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
        or not (p_payload ?& array['start_audit_event_id','completion_ack_binding'])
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
    -- Keep the global head fixed throughout the digest result/range observation.
    perform 1 from public.ledger_chain_state where chain_id='global' for update;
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
            and l.payload -> 'completion_ack_binding' = p_payload -> 'completion_ack_binding'
            and a.action = 'scheduler_job_completed' and a.result = 'success'
            and a.metadata_json -> 'job_name' = p_payload -> 'job_name'
            and a.metadata_json -> 'scheduled_at' = p_payload -> 'scheduled_at'
            and a.metadata_json -> 'scheduler_owner_id' = p_payload -> 'scheduler_owner_id'
            and a.metadata_json -> 'scheduler_generation' = p_payload -> 'scheduler_generation'
            and a.metadata_json -> 'duration_ms' = l.payload -> 'duration_ms'
            and a.metadata_json -> 'completion_ack_binding' = l.payload -> 'completion_ack_binding'
            and a.metadata_json ->> 'source_event_at' = l.source_event_at
            and (case when v_job in ('monthly_digest_generate','monthly_archive_upload','monthly_timestamping_obtain') then
                public.scheduler_digest_reference_fields(l.payload)=public.scheduler_digest_reference_fields(p_payload)
                and public.scheduler_digest_reference_fields(a.metadata_json)=public.scheduler_digest_reference_fields(p_payload)
                and (v_job<>'monthly_digest_generate' or a.metadata_json->'result_summary'->'digest_hash'=p_payload->'digest_hash')
                and a.metadata_json->'result_summary'->'target_year_month'=p_payload->'target_year_month'
                and (p_payload->>'digest_ledger_sequence_no')::bigint < l.sequence_no
                and exists(select 1 from public.ledger_entries d where d.sequence_no=(p_payload->>'digest_ledger_sequence_no')::bigint
                    and d.source_event_at::timestamptz <= l.source_event_at::timestamptz)
                and public.rpc_scheduler_monthly_digest_reference(p_payload->>'target_year_month') = jsonb_build_array(public.scheduler_digest_reference_fields(p_payload))
                else not (l.payload ? 'target_year_month') end)
            and (case when v_job='monthly_archive_upload' then
                public.scheduler_archive_reference_fields(l.payload)=public.scheduler_archive_reference_fields(p_payload)
                and public.scheduler_archive_reference_fields(a.metadata_json)=public.scheduler_archive_reference_fields(p_payload)
                and (p_payload->>'archive_ledger_sequence_no')::bigint<l.sequence_no
                and (p_payload->>'archive_retain_until')::timestamptz>clock_timestamp()
                and exists(select 1 from public.ledger_entries e join public.ledger_entries d
                    on d.sequence_no=(p_payload->>'digest_ledger_sequence_no')::bigint
                    where e.sequence_no=(p_payload->>'archive_ledger_sequence_no')::bigint
                    and d.source_event_at::timestamptz<=e.source_event_at::timestamptz
                    and e.source_event_at::timestamptz<=l.source_event_at::timestamptz)
                and public.rpc_scheduler_archive_reference((p_payload->>'archive_request_id')::uuid)=jsonb_build_array(public.scheduler_archive_business_fields(p_payload))
                else true end)
            and (case when v_job='monthly_timestamping_obtain' then
                a.metadata_json->'result_summary'->'timestamp_token_hash'=p_payload->'timestamp_token_hash'
                and public.scheduler_timestamp_reference_fields(l.payload)=public.scheduler_timestamp_reference_fields(p_payload)
                and public.scheduler_timestamp_reference_fields(a.metadata_json)=public.scheduler_timestamp_reference_fields(p_payload)
                and (p_payload->>'timestamp_ledger_sequence_no')::bigint<l.sequence_no
                and (p_payload->>'timestamp_retain_until')::timestamptz>clock_timestamp()
                and exists(select 1 from public.ledger_entries e join public.ledger_entries d
                    on d.sequence_no=(p_payload->>'digest_ledger_sequence_no')::bigint
                    where e.sequence_no=(p_payload->>'timestamp_ledger_sequence_no')::bigint
                    and d.source_event_at::timestamptz<=e.source_event_at::timestamptz
                    and e.source_event_at::timestamptz<=l.source_event_at::timestamptz)
                and public.rpc_scheduler_timestamp_reference((p_payload->>'timestamp_request_id')::uuid)=jsonb_build_array(public.scheduler_timestamp_business_fields(p_payload))
                else true end)
            and (case when v_job='quarterly_restore_drill_reminder' then
                public.scheduler_restore_reference_fields(l.payload)=public.scheduler_restore_reference_fields(p_payload)
                and public.scheduler_restore_reference_fields(a.metadata_json)=public.scheduler_restore_reference_fields(p_payload)
                and (p_payload->>'restore_ledger_sequence_no')::bigint<l.sequence_no
                and exists(select 1 from public.ledger_entries e
                    where e.sequence_no=(p_payload->>'restore_ledger_sequence_no')::bigint
                    and (a.metadata_json->>'started_at')::timestamptz<=e.source_event_at::timestamptz
                    and e.source_event_at::timestamptz<=l.source_event_at::timestamptz)
                and public.rpc_scheduler_restore_reference((p_payload->>'restore_request_id')::uuid)=jsonb_build_array(public.scheduler_restore_reference_fields(p_payload))
                else true end)
            and (case when v_job='daily_envelope_lazy_migration' then
                public.scheduler_migration_reference_fields(l.payload)=public.scheduler_migration_reference_fields(p_payload)
                and public.scheduler_migration_reference_fields(a.metadata_json)=public.scheduler_migration_reference_fields(p_payload)
                and public.scheduler_migration_manifest_matches(p_payload,a.metadata_json->>'started_at',l.source_event_at,l.sequence_no,a.metadata_json->'result_summary')
                else true end)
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
        p_signature_key_version,
        p_auxiliary_bundle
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
        v_receipt.chain_last_entry_hash, v_receipt.replayed, v_receipt.auxiliary_receipt;
end;
$$;
create or replace function public.rpc_apply_envelope_migration_batch(
    p_request_id uuid,
    p_rows jsonb default '[]'::jsonb,
    p_failure_rows jsonb default '[]'::jsonb,
    p_audit_event_id uuid default gen_random_uuid(),
    p_source_event_at text default null,
    p_ledger_entry jsonb default null
)
returns table (
    success_count bigint,
    failure_count bigint,
    remaining_legacy_rows bigint,
    retry_secret_version_ids uuid[],
    ledger_receipt jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_row jsonb;
    v_id uuid;
    v_secret_id uuid;
    v_version integer;
    v_key_version integer;
    v_ciphertext bytea;
    v_nonce_or_iv bytea;
    v_wrapped_dek bytea;
    v_kek_version integer;
    v_error_code text;
    v_failure_metadata jsonb;
    v_batch_metadata jsonb;
    v_expected_payload jsonb;
    v_batch_size bigint;
    v_ledger_source_event_id uuid;
    v_payload jsonb;
    v_receipt record;
    v_link jsonb;
    v_link_tuple jsonb;
    v_link_owner uuid;
    v_link_slot timestamptz;
    v_link_generation bigint;
    v_link_ordinal bigint;
begin
    retry_secret_version_ids := array[]::uuid[];

    if p_request_id is null
        or p_audit_event_id is null
        or p_source_event_at is null
        or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at', p_source_event_at))
        or p_rows is null
        or p_failure_rows is null
        or jsonb_typeof(p_rows) <> 'array'
        or jsonb_typeof(p_failure_rows) <> 'array'
        or jsonb_array_length(p_rows) + jsonb_array_length(p_failure_rows) = 0
        or jsonb_array_length(p_rows) + jsonb_array_length(p_failure_rows) > 1000
        or p_ledger_entry is null
        or jsonb_typeof(p_ledger_entry) <> 'object'
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if public.ledger_payload_has_forbidden_key(p_ledger_entry)
        or exists (
            select 1
            from jsonb_object_keys(p_ledger_entry) as keys(key)
            where keys.key <> all(array[
                'p_ledger_entry_id',
                'p_sequence_no',
                'p_entry_type',
                'p_source_event_at',
                'p_request_id',
                'p_source_event_id',
                'p_target_secret_id',
                'p_target_secret_version_id',
                'p_actor_user_id',
                'p_actor_device_id',
                'p_result',
                'p_error_code',
                'p_payload',
                'p_canonicalization_version',
                'p_previous_entry_hash',
                'p_entry_hash',
                'p_hash_algorithm',
                'p_signature',
                'p_signature_algorithm',
                'p_signature_key_version',
                'p_auxiliary_bundle'
            ])
        )
        or p_ledger_entry ->> 'p_entry_type' is distinct from 'envelope_migration_batch_completed'
        or p_ledger_entry ->> 'p_source_event_at' is distinct from p_source_event_at
        or p_ledger_entry ->> 'p_request_id' is distinct from p_request_id::text
        or p_ledger_entry ->> 'p_result' is distinct from 'success'
        or nullif(p_ledger_entry ->> 'p_error_code', '') is not null
    then
        raise exception 'invalid_ledger_entry' using errcode = '22023';
    end if;

    begin
        v_ledger_source_event_id := nullif(p_ledger_entry ->> 'p_source_event_id', '')::uuid;
    exception
        when invalid_text_representation then
            raise exception 'invalid_ledger_entry' using errcode = '22023';
    end;

    if v_ledger_source_event_id is distinct from p_audit_event_id then
        raise exception 'invalid_ledger_entry' using errcode = '22023';
    end if;

    -- Optional link is validated and the live scheduler lease is locked
    -- before any business mutation. Unlinked operator/legacy payload remains
    -- identical, including grants and auxiliary receipt paths.
    if jsonb_typeof(p_ledger_entry->'p_payload') is distinct from 'object' then raise exception 'invalid_ledger_entry' using errcode='22023'; end if;
    v_link:=public.scheduler_migration_batch_link_fields(p_ledger_entry->'p_payload');
    if not public.scheduler_migration_batch_link_is_valid(p_ledger_entry->'p_payload') then raise exception 'invalid_ledger_entry' using errcode='22023'; end if;
    if v_link<>'{}'::jsonb then
        v_link_tuple:=v_link-'migration_batch_ordinal';
        v_link_owner:=(v_link->>'scheduler_owner_id')::uuid;
        v_link_slot:=(v_link->>'scheduled_at')::timestamptz;
        v_link_generation:=(v_link->>'scheduler_generation')::bigint;
        v_link_ordinal:=(v_link->>'migration_batch_ordinal')::bigint;
        perform 1 from public.scheduler_locks lease where lease.job_name='daily_envelope_lazy_migration' for update;
        if not found or not exists(select 1 from public.scheduler_locks lease where lease.job_name='daily_envelope_lazy_migration'
            and lease.owner_id=v_link_owner and lease.scheduled_at=v_link_slot and lease.fencing_token=v_link_generation and lease.expires_at>clock_timestamp())
        then raise exception 'scheduler_recovery_changed' using errcode='22023'; end if;
        perform 1 from public.scheduler_job_runs r where r.job_name='daily_envelope_lazy_migration' and r.owner_id=v_link_owner
            and r.last_scheduled_at=v_link_slot and r.fencing_token=v_link_generation and r.status='started' for update;
        if not found or (select count(*) from public.audit_events a where a.action='scheduler_job_started' and a.result='success'
            and a.metadata_json @> v_link_tuple and (a.metadata_json->>'started_at')::timestamptz<=p_source_event_at::timestamptz)<>1
            or exists(select 1 from public.audit_events a where a.action in ('scheduler_job_failed','scheduler_job_completed') and a.metadata_json @> v_link_tuple)
            or (select count(*)+1 from public.ledger_entries l where l.entry_type='envelope_migration_batch_completed' and l.payload @> v_link_tuple)<>v_link_ordinal
        then raise exception 'scheduler_recovery_changed' using errcode='22023'; end if;
    end if;

    if exists (
        select 1
        from (
            select item.value ->> 'id' as row_id
            from jsonb_array_elements(p_rows) as item(value)
            union all
            select item.value ->> 'id' as row_id
            from jsonb_array_elements(p_failure_rows) as item(value)
        ) ids
        group by row_id
        having count(*) > 1
    ) then
        raise exception 'duplicate_input_row' using errcode = '23505';
    end if;

    for v_row in select item.value from jsonb_array_elements(p_rows) as item(value)
    loop
        if jsonb_typeof(v_row) <> 'object'
            or not (v_row ?& array['id', 'secret_id', 'version', 'key_version', 'ciphertext', 'nonce_or_iv', 'wrapped_dek', 'dek_wrap_algorithm', 'kek_version'])
            or exists (
                select 1
                from jsonb_object_keys(v_row) as keys(key)
                where keys.key <> all(array['id', 'secret_id', 'version', 'key_version', 'ciphertext', 'nonce_or_iv', 'wrapped_dek', 'dek_wrap_algorithm', 'kek_version'])
            )
            or jsonb_typeof(v_row -> 'id') <> 'string'
            or jsonb_typeof(v_row -> 'secret_id') <> 'string'
            or jsonb_typeof(v_row -> 'version') <> 'number'
            or jsonb_typeof(v_row -> 'key_version') <> 'number'
            or jsonb_typeof(v_row -> 'ciphertext') <> 'string'
            or jsonb_typeof(v_row -> 'nonce_or_iv') <> 'string'
            or jsonb_typeof(v_row -> 'wrapped_dek') <> 'string'
            or jsonb_typeof(v_row -> 'dek_wrap_algorithm') <> 'string'
            or jsonb_typeof(v_row -> 'kek_version') <> 'number'
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;

        if (v_row ->> 'ciphertext') !~ '^\\x([0-9A-Fa-f]{2})+$'
            or (v_row ->> 'nonce_or_iv') !~ '^\\x([0-9A-Fa-f]{2}){24}$'
            or (v_row ->> 'wrapped_dek') !~ '^\\x([0-9A-Fa-f]{2}){25,}$'
        then
            raise exception 'invalid_bytea_encoding' using errcode = '22023';
        end if;

        v_id := (v_row ->> 'id')::uuid;
        v_secret_id := (v_row ->> 'secret_id')::uuid;
        v_version := (v_row ->> 'version')::integer;
        v_key_version := (v_row ->> 'key_version')::integer;
        v_kek_version := (v_row ->> 'kek_version')::integer;
        v_ciphertext := decode(substr(v_row ->> 'ciphertext', 3), 'hex');
        v_nonce_or_iv := decode(substr(v_row ->> 'nonce_or_iv', 3), 'hex');
        v_wrapped_dek := decode(substr(v_row ->> 'wrapped_dek', 3), 'hex');

        if v_secret_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
            raise exception 'invalid_secret_id' using errcode = '22023';
        end if;
        if v_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
            raise exception 'invalid_secret_version_id' using errcode = '22023';
        end if;
        if v_version <= 0 or v_key_version <= 0 or v_kek_version <= 0 then
            raise exception 'invalid_version' using errcode = '22023';
        end if;
        if v_row ->> 'dek_wrap_algorithm' <> 'envvar-xchacha-v2' then
            raise exception 'invalid_dek_wrap_algorithm' using errcode = '22023';
        end if;
        if left(v_row ->> 'ciphertext', 2) <> '\x'
            or left(v_row ->> 'nonce_or_iv', 2) <> '\x'
            or left(v_row ->> 'wrapped_dek', 2) <> '\x'
        then
            raise exception 'invalid_bytea_prefix' using errcode = '22023';
        end if;
        if octet_length(v_ciphertext) = 0
            or octet_length(v_nonce_or_iv) <> 24
            or octet_length(v_wrapped_dek) <= 24
        then
            raise exception 'invalid_bytea_length' using errcode = '22023';
        end if;

        begin
            perform 1
            from public.secret_versions sv
            where sv.id = v_id
                and sv.secret_id = v_secret_id
                and sv.version = v_version
                and sv.key_version = v_key_version
                and (sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1')
            for update nowait;

            if not found then
                raise exception 'envelope_migration_row_conflict' using errcode = '40001';
            end if;

            update public.secret_versions
            set
                ciphertext = v_ciphertext,
                nonce_or_iv = v_nonce_or_iv,
                encrypted_data_key = null,
                wrapped_dek = v_wrapped_dek,
                dek_wrap_algorithm = 'envvar-xchacha-v2',
                kek_version = v_kek_version,
                key_version = v_kek_version
            where id = v_id;

            delete from public.envelope_migration_failures
            where secret_version_id = v_id;

            success_count := coalesce(success_count, 0) + 1;
        exception
            when unique_violation then
                raise exception 'envelope_migration_nonce_reuse' using errcode = '40001';
            when lock_not_available then
                raise exception 'envelope_migration_row_locked' using errcode = '40001';
        end;
    end loop;

    for v_row in select item.value from jsonb_array_elements(p_failure_rows) as item(value)
    loop
        if jsonb_typeof(v_row) <> 'object'
            or not (v_row ?& array['id', 'secret_id', 'version', 'key_version', 'error_code'])
            or exists (
                select 1
                from jsonb_object_keys(v_row) as keys(key)
                where keys.key <> all(array['id', 'secret_id', 'version', 'key_version', 'error_code'])
            )
            or jsonb_typeof(v_row -> 'id') <> 'string'
            or jsonb_typeof(v_row -> 'secret_id') <> 'string'
            or jsonb_typeof(v_row -> 'version') <> 'number'
            or jsonb_typeof(v_row -> 'key_version') <> 'number'
            or jsonb_typeof(v_row -> 'error_code') <> 'string'
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;

        v_id := (v_row ->> 'id')::uuid;
        v_secret_id := (v_row ->> 'secret_id')::uuid;
        v_version := (v_row ->> 'version')::integer;
        v_key_version := (v_row ->> 'key_version')::integer;
        v_error_code := v_row ->> 'error_code';

        if v_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
            raise exception 'invalid_secret_version_id' using errcode = '22023';
        end if;
        if v_secret_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
            raise exception 'invalid_secret_id' using errcode = '22023';
        end if;
        if v_version <= 0 or v_key_version <= 0 then
            raise exception 'invalid_version' using errcode = '22023';
        end if;
        if v_error_code !~ '^[a-z0-9_]{1,64}$' then
            raise exception 'invalid_error_code' using errcode = '22023';
        end if;

        begin
            perform 1
            from public.secret_versions sv
            where sv.id = v_id
                and sv.secret_id = v_secret_id
                and sv.version = v_version
                and sv.key_version = v_key_version
                and (sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1')
            for update nowait;

            if not found then
                raise exception 'envelope_migration_failure_row_conflict' using errcode = '40001';
            end if;

            insert into public.envelope_migration_failures (
                secret_version_id,
                secret_id,
                version,
                key_version,
                error_code
            )
            values (
                v_id,
                v_secret_id,
                v_version,
                v_key_version,
                v_error_code
            )
            on conflict (secret_version_id) do update
            set
                secret_id = excluded.secret_id,
                version = excluded.version,
                key_version = excluded.key_version,
                error_code = excluded.error_code,
                failure_count = case
                    when public.envelope_migration_failures.failure_count < 2147483647
                        then public.envelope_migration_failures.failure_count + 1
                    else public.envelope_migration_failures.failure_count
                end,
                last_failed_at = now();
        exception
            when lock_not_available then
                raise exception 'envelope_migration_failure_row_locked' using errcode = '40001';
        end;

        v_failure_metadata := jsonb_build_object(
            'secret_version_id', v_id::text,
            'version', v_version,
            'error_code', v_error_code,
            'source_event_at', p_source_event_at
        );
        if public.audit_metadata_has_forbidden_key(v_failure_metadata)
            or public.audit_metadata_has_schema_violation_for_action('key_rotation_envelope_failed', 'failure', v_failure_metadata, true)
        then
            raise exception 'invalid_audit_metadata' using errcode = '22023';
        end if;

        insert into public.audit_events (
            id,
            request_id,
            action,
            target_secret_id,
            result,
            key_version,
            metadata_json
        )
        values (
            gen_random_uuid(),
            p_request_id,
            'key_rotation_envelope_failed',
            v_secret_id,
            'failure',
            v_key_version,
            v_failure_metadata
        );
        failure_count := coalesce(failure_count, 0) + 1;
    end loop;

    success_count := coalesce(success_count, 0);
    failure_count := coalesce(failure_count, 0);
    v_batch_size := success_count + failure_count;
    v_expected_payload := jsonb_build_object(
        'batch_size', v_batch_size,
        'success_count', success_count,
        'failure_count', failure_count
    );
    v_expected_payload := v_expected_payload || v_link;
    v_batch_metadata := v_expected_payload || jsonb_build_object('source_event_at', p_source_event_at);
    if public.audit_metadata_has_forbidden_key(v_batch_metadata)
        or public.audit_metadata_has_schema_violation_for_action('key_rotation_envelope_migrated', 'success', v_batch_metadata, true)
    then
        raise exception 'invalid_audit_metadata' using errcode = '22023';
    end if;

    v_payload := p_ledger_entry -> 'p_payload';
    if not public.ledger_payload_is_valid('envelope_migration_batch_completed', v_payload)
        or v_payload is distinct from v_expected_payload
    then
        raise exception 'invalid_ledger_entry' using errcode = '22023';
    end if;

    insert into public.audit_events (
        id,
        request_id,
        action,
        result,
        metadata_json
    )
    values (
        p_audit_event_id,
        p_request_id,
        'key_rotation_envelope_migrated',
        'success',
        v_batch_metadata
    );

    if v_link<>'{}'::jsonb and not exists(select 1 from public.scheduler_locks lease where lease.job_name='daily_envelope_lazy_migration'
        and lease.owner_id=v_link_owner and lease.scheduled_at=v_link_slot and lease.fencing_token=v_link_generation and lease.expires_at>clock_timestamp())
    then raise exception 'scheduler_recovery_changed' using errcode='22023'; end if;
    select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    if v_link<>'{}'::jsonb and not exists(select 1 from public.scheduler_locks lease where lease.job_name='daily_envelope_lazy_migration'
        and lease.owner_id=v_link_owner and lease.scheduled_at=v_link_slot and lease.fencing_token=v_link_generation and lease.expires_at>clock_timestamp())
    then raise exception 'scheduler_recovery_changed' using errcode='22023'; end if;
    ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;

    select count(*)
    into remaining_legacy_rows
    from public.secret_versions sv
    where sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1';

    if v_link<>'{}'::jsonb and not exists(select 1 from public.scheduler_locks lease where lease.job_name='daily_envelope_lazy_migration'
        and lease.owner_id=v_link_owner and lease.scheduled_at=v_link_slot and lease.fencing_token=v_link_generation and lease.expires_at>clock_timestamp())
    then raise exception 'scheduler_recovery_changed' using errcode='22023'; end if;

    return next;
exception
    when invalid_text_representation
        or numeric_value_out_of_range
        or null_value_not_allowed
        or string_data_right_truncation
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
end;
$$;
