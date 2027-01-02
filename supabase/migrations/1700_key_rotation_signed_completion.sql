-- ADR 0052: require the audited ledger append on completion, including
-- when auxiliary ledger mode is inactive. The v0.2 operator CLI already
-- supplies every argument. Stop older writers before same-version rollout.
-- Legacy read and envelope migration paths are deliberately unchanged.
-- No migration runs the completion operation or retires a key.

-- Removing defaults requires replacing the full signature, not an overload.
drop function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb);

create function public.rpc_complete_key_rotation(
    p_request_id uuid,
    p_old_key_version integer,
    p_new_key_version integer,
    p_audit_event_id uuid,
    p_source_event_at text,
    p_ledger_entry jsonb
)
returns table (
    remaining_count bigint,
    ledger_receipt jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_remaining_count bigint;
    v_audit_metadata jsonb;
    v_ledger_payload jsonb;
    v_receipt record;
    v_ledger_receipt jsonb;
begin
    if p_request_id is null
        or p_old_key_version is null
        or p_old_key_version <= 0
        or p_new_key_version is null
        or p_new_key_version <= 0
        or p_old_key_version = p_new_key_version
        or p_audit_event_id is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_ledger_entry is null
        or (
            jsonb_typeof(p_ledger_entry) is distinct from 'object'
            or p_source_event_at is null
            or public.ledger_source_event_at_is_valid(p_source_event_at) is not true
            or p_ledger_entry ->> 'p_entry_type' is distinct from 'key_rotation_completed'
            or (p_ledger_entry ->> 'p_request_id')::uuid is distinct from p_request_id
            or (p_ledger_entry ->> 'p_source_event_id')::uuid is distinct from p_audit_event_id
            or p_ledger_entry ->> 'p_source_event_at' is distinct from p_source_event_at
            or p_ledger_entry ->> 'p_result' is distinct from 'success'
            or nullif(p_ledger_entry ->> 'p_target_secret_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_target_secret_version_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_user_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_device_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_error_code', '') is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    -- Operator cutover requires the writers to be quiescent. A busy table
    -- fails closed; the lock only proves stability within this transaction,
    -- not that a future writer cannot introduce another old-key dependency.
    lock table public.secret_versions in share mode nowait;

    -- Reject malformed envelopes across every key version before deciding
    -- whether the old key can be retired. SQL verifies storage shape only,
    -- never plaintext or authenticated ciphertext.
    if exists (
        select 1 from public.secret_versions sv
        where (case
            when sv.dek_wrap_algorithm is null
                or sv.dek_wrap_algorithm = 'legacy-master-key-v1'
            then sv.key_version > 0
                and octet_length(sv.encrypted_data_key) = 73
                and sv.wrapped_dek is null
                and sv.kek_version is null
            when sv.dek_wrap_algorithm = 'envvar-xchacha-v2'
            then sv.key_version > 0
                and sv.kek_version > 0
                and sv.key_version = sv.kek_version
                and sv.encrypted_data_key is null
                and octet_length(sv.wrapped_dek) = 72
            else false
        end) is not true
    ) then
        raise exception 'key_rotation_envelope_inconsistent' using errcode = '23514';
    end if;

    -- All generations count. In particular a failed migration does not
    -- remove the existing legacy row from this dependency count.
    select count(*)::bigint
    into v_remaining_count
    from public.secret_versions sv
    where ((sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1')
        and sv.key_version = p_old_key_version)
        or (sv.dek_wrap_algorithm = 'envvar-xchacha-v2' and sv.kek_version = p_old_key_version);

    if v_remaining_count <> 0 then
        raise exception 'key_rotation_incomplete' using errcode = '23514';
    end if;

    v_ledger_payload := jsonb_build_object(
        'old_key_version',
        p_old_key_version,
        'new_key_version',
        p_new_key_version,
        'remaining_count',
        v_remaining_count
    );

    v_audit_metadata := v_ledger_payload || jsonb_build_object(
        'source_event_at', p_source_event_at
    );
    if p_ledger_entry -> 'p_payload' is distinct from v_ledger_payload then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if public.audit_metadata_has_forbidden_key(v_audit_metadata) then
        raise exception 'invalid_audit_metadata' using errcode = '22023';
    end if;

    insert into public.audit_events (
        id,
        request_id,
        action,
        result,
        key_version,
        metadata_json
    )
    values (
        p_audit_event_id,
        p_request_id,
        'key_rotation_complete',
        'success',
        p_new_key_version,
        v_audit_metadata
    );

    select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    v_ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;

    return query
    select v_remaining_count,v_ledger_receipt;
end;
$$;

revoke all on function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb) to service_role;
comment on function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)
is 'Checks all retained version envelope shapes and old key dependencies, then appends the successful audit and mandatory signed ledger entry in the same transaction. No key is removed.';
