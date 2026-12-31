-- Keep legacy key rotation compatible, while preventing it from modifying a
-- v0.2 row. Count either version field for a conservative global retirement
-- decision, including internally inconsistent pre-existing v0.2 rows.
-- The new v0.2 apply RPC only replaces a matching, authenticated DEK envelope.
-- It never updates the secret payload, nonce, AAD, owner, or version ID.

create or replace function public.rpc_key_rotation_status(p_key_version integer)
returns table (
    key_version integer,
    remaining_count bigint
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    if p_key_version is null or p_key_version <= 0 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return query
    select
        p_key_version,
        count(*)::bigint
    from public.secret_versions sv
    where sv.key_version = p_key_version
        or (sv.dek_wrap_algorithm = 'envvar-xchacha-v2' and sv.kek_version = p_key_version);
end;
$$;

create or replace function public.rpc_list_key_rotation_batch(
    p_old_key_version integer,
    p_limit integer
)
returns table (
    id uuid,
    secret_id uuid,
    version integer,
    encrypted_data_key bytea,
    key_version integer
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    if p_old_key_version is null
        or p_old_key_version <= 0
        or p_limit is null
        or p_limit <= 0
        or p_limit > 1000
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return query
    select
        sv.id,
        sv.secret_id,
        sv.version,
        sv.encrypted_data_key,
        sv.key_version
    from public.secret_versions sv
    where sv.key_version = p_old_key_version
        and (sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1')
    order by sv.secret_id, sv.version, sv.id
    limit p_limit;
end;
$$;

create or replace function public.rpc_apply_key_rotation_batch(
    p_request_id uuid,
    p_old_key_version integer,
    p_new_key_version integer,
    p_rows jsonb,
    p_audit_event_id uuid default gen_random_uuid(),
    p_source_event_at text default null,
    p_ledger_entry jsonb default null
)
returns table (
    processed_count bigint,
    remaining_count bigint
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_batch_size bigint;
    v_processed_count bigint;
    v_remaining_count bigint;
    v_audit_metadata jsonb;
    v_ledger_payload jsonb;
begin
    if p_request_id is null
        or p_old_key_version is null
        or p_old_key_version <= 0
        or p_new_key_version is null
        or p_new_key_version <= 0
        or p_old_key_version = p_new_key_version
        or p_rows is null
        or jsonb_typeof(p_rows) <> 'array'
        or jsonb_array_length(p_rows) = 0
        or jsonb_array_length(p_rows) > 1000
        or p_audit_event_id is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if exists (
        select 1
        from jsonb_array_elements(p_rows) as rows(row_value)
        where jsonb_typeof(rows.row_value) <> 'object'
            or not (
                rows.row_value ?& array[
                    'id',
                    'encrypted_data_key'
                ]
            )
            or rows.row_value - array[
                'id',
                'encrypted_data_key'
            ] <> '{}'::jsonb
            or jsonb_typeof(rows.row_value -> 'id') <> 'string'
            or jsonb_typeof(rows.row_value -> 'encrypted_data_key') <> 'string'
            or rows.row_value ->> 'id' !~ '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
            or rows.row_value ->> 'encrypted_data_key' !~ '^\\x([0-9A-Fa-f]{2}){73}$'
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if exists (
        select 1
        from (
            select lower(rows.row_value ->> 'id') as id
            from jsonb_array_elements(p_rows) as rows(row_value)
            group by lower(rows.row_value ->> 'id')
            having count(*) > 1
        ) duplicate_rows
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_ledger_entry is not null
        and (
            jsonb_typeof(p_ledger_entry) <> 'object'
            or p_source_event_at is null
            or not public.ledger_source_event_at_is_valid(p_source_event_at)
            or p_ledger_entry ->> 'p_entry_type' <> 'key_rotation_reencrypted'
            or (p_ledger_entry ->> 'p_request_id')::uuid is distinct from p_request_id
            or (p_ledger_entry ->> 'p_source_event_id')::uuid is distinct from p_audit_event_id
            or p_ledger_entry ->> 'p_source_event_at' <> p_source_event_at
            or p_ledger_entry ->> 'p_result' <> 'success'
            or nullif(p_ledger_entry ->> 'p_target_secret_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_target_secret_version_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_user_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_device_id', '') is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_batch_size := jsonb_array_length(p_rows)::bigint;

    with rotation_rows as (
        select
            (rows.row_value ->> 'id')::uuid as id,
            decode(substr(rows.row_value ->> 'encrypted_data_key', 3), 'hex') as encrypted_data_key
        from jsonb_array_elements(p_rows) as rows(row_value)
    ),
    updated as (
        update public.secret_versions sv
        set
            encrypted_data_key = rotation_rows.encrypted_data_key,
            key_version = p_new_key_version
        from rotation_rows
        where sv.id = rotation_rows.id
            and sv.key_version = p_old_key_version
            and (sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1')
        returning sv.id
    )
    select count(*)::bigint
    into v_processed_count
    from updated;

    if v_processed_count <> v_batch_size then
        raise exception 'key_rotation_conflict' using errcode = '40001';
    end if;

    select count(*)::bigint
    into v_remaining_count
    from public.secret_versions sv
    where sv.key_version = p_old_key_version
        or (sv.dek_wrap_algorithm = 'envvar-xchacha-v2' and sv.kek_version = p_old_key_version);

    v_ledger_payload := jsonb_build_object(
        'old_key_version',
        p_old_key_version,
        'new_key_version',
        p_new_key_version,
        'batch_size',
        v_batch_size,
        'processed_count',
        v_processed_count,
        'remaining_count',
        v_remaining_count
    );

    v_audit_metadata := v_ledger_payload;
    if p_ledger_entry is not null then
        v_audit_metadata := v_audit_metadata || jsonb_build_object(
            'source_event_at',
            p_source_event_at
        );

        if p_ledger_entry -> 'p_payload' <> v_ledger_payload then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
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
        'key_rotation_reencrypt',
        'success',
        p_new_key_version,
        v_audit_metadata
    );

    if p_ledger_entry is not null then
        perform public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    end if;

    return query
    select
        v_processed_count,
        v_remaining_count;
end;
$$;

create or replace function public.rpc_complete_key_rotation(
    p_request_id uuid,
    p_old_key_version integer,
    p_new_key_version integer,
    p_audit_event_id uuid default gen_random_uuid(),
    p_source_event_at text default null,
    p_ledger_entry jsonb default null
)
returns table (
    remaining_count bigint
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_remaining_count bigint;
    v_audit_metadata jsonb;
    v_ledger_payload jsonb;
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

    if p_ledger_entry is not null
        and (
            jsonb_typeof(p_ledger_entry) <> 'object'
            or p_source_event_at is null
            or not public.ledger_source_event_at_is_valid(p_source_event_at)
            or p_ledger_entry ->> 'p_entry_type' <> 'key_rotation_completed'
            or (p_ledger_entry ->> 'p_request_id')::uuid is distinct from p_request_id
            or (p_ledger_entry ->> 'p_source_event_id')::uuid is distinct from p_audit_event_id
            or p_ledger_entry ->> 'p_source_event_at' <> p_source_event_at
            or p_ledger_entry ->> 'p_result' <> 'success'
            or nullif(p_ledger_entry ->> 'p_target_secret_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_target_secret_version_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_user_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_device_id', '') is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    select count(*)::bigint
    into v_remaining_count
    from public.secret_versions sv
    where sv.key_version = p_old_key_version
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

    v_audit_metadata := v_ledger_payload;
    if p_ledger_entry is not null then
        v_audit_metadata := v_audit_metadata || jsonb_build_object(
            'source_event_at',
            p_source_event_at
        );

        if p_ledger_entry -> 'p_payload' <> v_ledger_payload then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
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

    if p_ledger_entry is not null then
        perform public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    end if;

    return query
    select v_remaining_count;
end;
$$;

create function public.rpc_list_v02_key_rotation_batch(
    p_old_key_version integer,
    p_limit integer
)
returns table (
    id uuid,
    secret_id uuid,
    version integer,
    wrapped_dek bytea,
    dek_wrap_algorithm text,
    key_version integer,
    kek_version integer
)
language plpgsql
security invoker
set search_path = public, pg_temp
as $$
begin
    if p_old_key_version is null or p_old_key_version <= 0
        or p_limit is null or p_limit <= 0 or p_limit > 1000
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return query
    select sv.id, sv.secret_id, sv.version, sv.wrapped_dek,
        sv.dek_wrap_algorithm, sv.key_version, sv.kek_version
    from public.secret_versions sv
    where sv.dek_wrap_algorithm = 'envvar-xchacha-v2'
        and sv.encrypted_data_key is null
        and sv.key_version = p_old_key_version
        and sv.kek_version = p_old_key_version
        and octet_length(sv.wrapped_dek) = 72
    order by sv.secret_id, sv.version, sv.id
    limit p_limit;
end;
$$;

create function public.rpc_apply_v02_key_rotation_batch(
    p_request_id uuid,
    p_old_key_version integer,
    p_new_key_version integer,
    p_rows jsonb,
    p_audit_event_id uuid,
    p_source_event_at text,
    p_ledger_entry jsonb
)
returns table (
    processed_count bigint,
    remaining_count bigint
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_batch_size bigint;
    v_processed_count bigint;
    v_remaining_count bigint;
    v_audit_metadata jsonb;
    v_ledger_payload jsonb;
begin
    if p_request_id is null
        or p_old_key_version is null
        or p_old_key_version <= 0
        or p_new_key_version is null
        or p_new_key_version <= 0
        or p_old_key_version = p_new_key_version
        or p_rows is null
        or jsonb_typeof(p_rows) <> 'array'
        or jsonb_array_length(p_rows) = 0
        or jsonb_array_length(p_rows) > 1000
        or p_audit_event_id is null
        or p_source_event_at is null
        or p_ledger_entry is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if exists (
        select 1
        from jsonb_array_elements(p_rows) as rows(row_value)
        where jsonb_typeof(rows.row_value) <> 'object'
            or not (rows.row_value ?& array['id', 'old_wrapped_dek', 'new_wrapped_dek'])
            or rows.row_value - array['id', 'old_wrapped_dek', 'new_wrapped_dek'] <> '{}'::jsonb
            or jsonb_typeof(rows.row_value -> 'id') <> 'string'
            or jsonb_typeof(rows.row_value -> 'old_wrapped_dek') <> 'string'
            or jsonb_typeof(rows.row_value -> 'new_wrapped_dek') <> 'string'
            or rows.row_value ->> 'id' !~ '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
            or rows.row_value ->> 'old_wrapped_dek' !~ '^\\x([0-9A-Fa-f]{2}){72}$'
            or rows.row_value ->> 'new_wrapped_dek' !~ '^\\x([0-9A-Fa-f]{2}){72}$'
            or lower(rows.row_value ->> 'old_wrapped_dek') = lower(rows.row_value ->> 'new_wrapped_dek')
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if exists (
        select 1
        from (
            select lower(rows.row_value ->> 'id') as id
            from jsonb_array_elements(p_rows) as rows(row_value)
            group by lower(rows.row_value ->> 'id')
            having count(*) > 1
        ) duplicate_rows
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if (
            jsonb_typeof(p_ledger_entry) <> 'object'
            or p_source_event_at is null
            or not public.ledger_source_event_at_is_valid(p_source_event_at)
            or p_ledger_entry ->> 'p_entry_type' is distinct from 'key_rotation_reencrypted'
            or (p_ledger_entry ->> 'p_request_id')::uuid is distinct from p_request_id
            or (p_ledger_entry ->> 'p_source_event_id')::uuid is distinct from p_audit_event_id
            or p_ledger_entry ->> 'p_source_event_at' is distinct from p_source_event_at
            or p_ledger_entry ->> 'p_result' is distinct from 'success'
            or nullif(p_ledger_entry ->> 'p_target_secret_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_target_secret_version_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_user_id', '') is not null
            or nullif(p_ledger_entry ->> 'p_actor_device_id', '') is not null
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_batch_size := jsonb_array_length(p_rows)::bigint;

    with rotation_rows as (
        select (rows.row_value ->> 'id')::uuid as id,
            decode(substr(rows.row_value ->> 'old_wrapped_dek', 3), 'hex') as old_wrapped_dek,
            decode(substr(rows.row_value ->> 'new_wrapped_dek', 3), 'hex') as new_wrapped_dek
        from jsonb_array_elements(p_rows) as rows(row_value)
    ),
    updated as (
        update public.secret_versions sv
        set wrapped_dek = rotation_rows.new_wrapped_dek,
            key_version = p_new_key_version,
            kek_version = p_new_key_version
        from rotation_rows
        where sv.id = rotation_rows.id
            and sv.dek_wrap_algorithm = 'envvar-xchacha-v2'
            and sv.encrypted_data_key is null
            and sv.key_version = p_old_key_version
            and sv.kek_version = p_old_key_version
            and sv.wrapped_dek = rotation_rows.old_wrapped_dek
        returning sv.id
    )
    select count(*)::bigint into v_processed_count from updated;

    if v_processed_count <> v_batch_size then
        raise exception 'key_rotation_conflict' using errcode = '40001';
    end if;

    select count(*)::bigint
    into v_remaining_count
    from public.secret_versions sv
    where sv.key_version = p_old_key_version
        or (sv.dek_wrap_algorithm = 'envvar-xchacha-v2' and sv.kek_version = p_old_key_version);

    v_ledger_payload := jsonb_build_object(
        'old_key_version',
        p_old_key_version,
        'new_key_version',
        p_new_key_version,
        'batch_size',
        v_batch_size,
        'processed_count',
        v_processed_count,
        'remaining_count',
        v_remaining_count
    );

    v_audit_metadata := v_ledger_payload || jsonb_build_object('source_event_at', p_source_event_at);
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
        'key_rotation_reencrypt',
        'success',
        p_new_key_version,
        v_audit_metadata
    );

    perform public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);

    return query
    select
        v_processed_count,
        v_remaining_count;
end;
$$;

comment on function public.rpc_list_v02_key_rotation_batch(integer, integer)
is 'Lists bounded v0.2 DEK envelopes, never plaintext. Inconsistent rows remain counted by the global rotation status.';
comment on function public.rpc_apply_v02_key_rotation_batch(uuid, integer, integer, jsonb, uuid, text, jsonb)
is 'Atomically replaces matching v0.2 DEK envelopes, records audit and mandatory ledger evidence, and returns the global remaining count.';

revoke execute on function public.rpc_list_v02_key_rotation_batch(integer, integer) from public, anon, authenticated;
revoke execute on function public.rpc_apply_v02_key_rotation_batch(uuid, integer, integer, jsonb, uuid, text, jsonb) from public, anon, authenticated;
grant execute on function public.rpc_list_v02_key_rotation_batch(integer, integer) to service_role;
grant execute on function public.rpc_apply_v02_key_rotation_batch(uuid, integer, integer, jsonb, uuid, text, jsonb) to service_role;
