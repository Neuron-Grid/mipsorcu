-- Require every action accepted by the atomic audit-and-ledger RPC to use its
-- matching ledger entry type. Keep the established pairs and add the four
-- accepted by ADR-0055.
create or replace function public.rpc_append_audit_event_with_ledger(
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
begin
    if p_audit_event_id is null
        or p_request_id is null
        or p_action is null
        or p_entry_type is null
        or p_result is null
        or p_source_event_id is distinct from p_audit_event_id
        or p_source_event_at is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_source_event_at is distinct from p_metadata_json ->> 'source_event_at' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if not (
        (p_action = 'decrypt' and p_entry_type = 'secret_decrypted')
        or (p_action = 'restore_test' and p_entry_type = 'restore_test_completed')
        or (p_action = 'integrity_check' and p_entry_type = 'integrity_check_completed')
        or (p_action = 'key_rotation_start' and p_entry_type = 'key_rotation_started')
        or (p_action = 'key_rotation_reencrypt' and p_entry_type = 'key_rotation_reencrypted')
        or (p_action = 'key_rotation_complete' and p_entry_type = 'key_rotation_completed')
        or (p_action = 'signature_key_created' and p_entry_type = 'signature_key_created')
        or (p_action = 'signature_key_activated' and p_entry_type = 'signature_key_activated')
        or (p_action = 'signature_key_retired' and p_entry_type = 'signature_key_retired')
        or (p_action = 'scheduler_job' and p_entry_type = 'scheduler_job_completed')
        or (p_action = 'incident_detected' and p_entry_type = 'incident_detected')
        or (
            p_action = 'scheduler_job_completed'
            and p_entry_type = 'scheduler_job_completed'
            and p_result = 'success'
        )
        or (
            p_action = 'monthly_digest_generate'
            and p_entry_type = 'monthly_digest'
            and p_result = 'success'
        )
        or (
            p_action = 'archive_export'
            and p_entry_type = 'archive_exported'
            and p_result = 'success'
        )
        or (
            p_action = 'digest_timestamping'
            and p_entry_type = 'digest_timestamped'
            and p_result = 'success'
        )
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    -- A retry may reuse a verified archived token, but must not replace the
    -- digest or token hash of a previously recorded month.
    if p_action = 'digest_timestamping' and exists (
        select 1 from public.ledger_entries as prior
        where prior.entry_type = 'digest_timestamped'
          and prior.payload ->> 'target_year_month' = p_payload ->> 'target_year_month'
          and (
              prior.payload ->> 'digest_hash' is distinct from p_payload ->> 'digest_hash'
              or prior.payload ->> 'timestamp_token_hash' is distinct from p_payload ->> 'timestamp_token_hash'
          )
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    perform public.rpc_append_audit_event(
        p_audit_event_id,
        p_request_id,
        p_actor_user_id,
        p_actor_device_id,
        p_action,
        p_target_secret_id,
        p_result,
        p_key_version,
        p_metadata_json
    );

    return query
    select *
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
end;
$$;

comment on function public.rpc_append_audit_event_with_ledger(
    uuid, uuid, uuid, text, text, uuid, text, integer, jsonb, uuid, bigint,
    text, text, uuid, uuid, text, jsonb, integer, bytea, bytea, text, bytea,
    text, integer
) is
    'Appends a non-write-path audit event and its signed ledger entry in one transaction. The action-to-entry-type mapping is closed and allowlisted.';
