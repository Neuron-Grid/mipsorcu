-- 1650: common append cutover while auxiliary activation remains impossible.
-- Existing global v1 canonicalization and signed payloads are unchanged.
-- The existing 1600 validated CHECK(false) is intentionally NOT removed.
-- Do not apply to production or enable auxiliary mode until independent qualification.


drop function public.rpc_append_audit_event_with_ledger(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer);

drop function public.rpc_create_ledger_signing_public_key_with_ledger(integer,bytea,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer);

drop function public.rpc_activate_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer);

drop function public.rpc_retire_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer);

drop function public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer);

drop function public.rpc_write_secret_version(uuid,text,uuid,uuid,text,text,timestamptz,integer,bytea,bytea,integer,text,bytea,jsonb,uuid,jsonb,bytea,text,integer);

drop function public.rpc_record_incident(uuid,uuid,text,text,text,text,text,text,text,text,jsonb,uuid,bigint,text,integer);

drop function public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb);

drop function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb);

drop function public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb);

drop function public.rpc_apply_envelope_migration_batch(uuid,jsonb,jsonb,uuid,text,jsonb);

drop function public.rpc_append_ledger_entry_from_jsonb(jsonb);

drop function public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb);

alter function public.rpc_append_ledger_entry(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer) rename to ledger_append_global_v1_private;

revoke all on function public.ledger_append_global_v1_private(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer) from public, anon, authenticated, service_role, mipsorcu_auditor;

alter table public.ledger_auxiliary_link_sets
    add column bundle_digest bytea not null,
    add constraint ledger_auxiliary_set_bundle_digest_len check (octet_length(bundle_digest) = 32);

-- Called after existing operation-specific locks, when a formerly optional
-- ledger argument is absent. Same global lock serializes future activation.
create function public.ledger_auxiliary_require_if_active()
returns void
language plpgsql
set search_path = public, pg_temp
as $$
begin
    perform 1 from public.ledger_chain_state where chain_id = 'global' for update;
    if not found then raise exception 'ledger_chain_state_missing' using errcode = '23514'; end if;
    if exists (select 1 from public.ledger_auxiliary_activation) then
        raise exception 'auxiliary_ledger_entry_required' using errcode = '22023';
    end if;
end;
$$;
revoke all on function public.ledger_auxiliary_require_if_active() from public, anon, authenticated, service_role, mipsorcu_auditor;

-- Input envelope is separate from the signed canonical bundle. PostgreSQL
-- checks shape and representation only; SBC verifies the canonical SHA3 digest.
create function public.ledger_auxiliary_envelope_valid(p_envelope jsonb)
returns boolean
language plpgsql immutable
set search_path = pg_catalog, pg_temp
as $$
begin
    if jsonb_typeof(p_envelope) is distinct from 'object' then return false; end if;
    return (select count(*) from jsonb_object_keys(p_envelope)) = 2
        and jsonb_typeof(p_envelope->'bundle') is not distinct from 'object'
        and jsonb_typeof(p_envelope->'bundle_digest') is not distinct from 'string'
        and coalesce(p_envelope->>'bundle_digest' ~ '^[0-9a-f]{64}$', false);
end;
$$;
revoke all on function public.ledger_auxiliary_envelope_valid(jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;

create function public.ledger_auxiliary_receipt_for_entry(p_global_entry_id uuid)
returns jsonb
language plpgsql volatile
set search_path = public, pg_temp
as $$
declare
    saved public.ledger_auxiliary_link_sets%rowtype;
    stored_links jsonb;
begin
    select * into saved from public.ledger_auxiliary_link_sets s
    where s.global_ledger_entry_id = p_global_entry_id;
    if not found then return null; end if;
    select coalesce(jsonb_agg(jsonb_build_object(
        'chain_type',l.chain_type,'chain_id',l.chain_id,
        'chain_sequence_no',l.chain_sequence_no,
        'chain_previous_entry_hash',encode(l.chain_previous_entry_hash,'hex'))
        order by case l.chain_type when 'secret' then 0 when 'audit' then 1 else 2 end),'[]'::jsonb)
    into stored_links
    from public.ledger_auxiliary_links l
    where l.global_ledger_entry_id = p_global_entry_id and l.activation_digest = saved.activation_digest;
    if jsonb_array_length(stored_links) <> saved.link_count then
        raise exception 'auxiliary_receipt_incomplete' using errcode = '23514';
    end if;
    return jsonb_build_object(
        'activation_digest',encode(saved.activation_digest,'hex'),
        'global_ledger_entry_id',saved.global_ledger_entry_id::text,
        'global_sequence_no',saved.global_sequence_no,
        'global_entry_hash',encode(saved.global_entry_hash,'hex'),
        'bundle_digest',encode(saved.bundle_digest,'hex'),
        'signature',encode(saved.signature,'hex'),
        'link_count',saved.link_count,
        'chain_links',stored_links);
end;
$$;
revoke all on function public.ledger_auxiliary_receipt_for_entry(uuid) from public, anon, authenticated, service_role, mipsorcu_auditor;


create or replace function public.ledger_auxiliary_replay_matches(
    p_entry public.ledger_entries,
    p_activation public.ledger_auxiliary_activation,
    p_bundle jsonb
)
returns boolean
language plpgsql
volatile
set search_path = public, pg_temp
as $$
declare
    saved public.ledger_auxiliary_link_sets%rowtype;
    stored_links jsonb;
    original_heads jsonb;
    stored_bundle jsonb;
begin
    select * into saved from public.ledger_auxiliary_link_sets s
    where s.global_ledger_entry_id = p_entry.id;
    if not found
        or saved.global_sequence_no is distinct from p_entry.sequence_no
        or saved.global_entry_hash is distinct from p_entry.entry_hash
        or saved.signature_key_version is distinct from p_entry.signature_key_version
        or saved.activation_digest is distinct from p_activation.activation_digest
        or saved.schema_version <> 1 then
        return false;
    end if;
    select coalesce(jsonb_agg(jsonb_build_object(
        'chain_type',l.chain_type,'chain_id',l.chain_id,
        'chain_sequence_no',l.chain_sequence_no,
        'chain_previous_entry_hash',encode(l.chain_previous_entry_hash,'hex'))
        order by case l.chain_type when 'secret' then 0 when 'audit' then 1 else 2 end), '[]'::jsonb),
        coalesce(jsonb_agg(jsonb_build_object(
        'chain_type',l.chain_type,'chain_id',l.chain_id,
        'last_sequence_no',l.chain_sequence_no-1,
        'last_global_entry_hash',encode(l.chain_previous_entry_hash,'hex'))
        order by case l.chain_type when 'secret' then 0 when 'audit' then 1 else 2 end), '[]'::jsonb)
    into stored_links, original_heads
    from public.ledger_auxiliary_links l
    where l.global_ledger_entry_id = p_entry.id and l.activation_digest = p_activation.activation_digest;
    if saved.link_count <> jsonb_array_length(stored_links) then return false; end if;
    stored_bundle := jsonb_build_object(
        'schema','mipsorcu.ledger.auxiliary.links.v1',
        'activation_digest',encode(saved.activation_digest,'hex'),
        'global_ledger_entry_id',saved.global_ledger_entry_id::text,
        'global_sequence_no',saved.global_sequence_no,
        'global_entry_hash',encode(saved.global_entry_hash,'hex'),
        'signature_key_version',saved.signature_key_version,
        'chain_links',stored_links,'signature',encode(saved.signature,'hex'));
    return public.ledger_auxiliary_envelope_valid(p_bundle)
        and p_bundle->'bundle' is not distinct from stored_bundle
        and p_bundle->>'bundle_digest' is not distinct from encode(saved.bundle_digest,'hex')
        and public.ledger_auxiliary_bundle_is_valid(
            p_bundle->'bundle', p_entry.id, p_entry.sequence_no, p_entry.entry_hash, p_entry.signature_key_version,
            p_entry.entry_type,p_entry.target_secret_id,p_entry.source_event_id,
            p_activation.activation_digest,p_activation.prior_global_sequence_no,original_heads);
end;
$$;

revoke all on function public.ledger_auxiliary_replay_matches(public.ledger_entries,public.ledger_auxiliary_activation,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;


create function public.ledger_append_auxiliary_v2(
    p_ledger_entry_id uuid,
    p_sequence_no bigint,
    p_entry_type text,
    p_source_event_at text,
    p_request_id uuid,
    p_source_event_id uuid,
    p_target_secret_id uuid,
    p_target_secret_version_id uuid,
    p_actor_user_id uuid,
    p_actor_device_id text,
    p_result text,
    p_error_code text,
    p_payload jsonb,
    p_canonicalization_version integer,
    p_previous_entry_hash bytea,
    p_entry_hash bytea,
    p_hash_algorithm text,
    p_signature bytea,
    p_signature_algorithm text,
    p_signature_key_version integer,
    p_auxiliary_bundle jsonb
)
returns table (
    ledger_entry_id uuid, sequence_no bigint, entry_hash bytea,
    chain_last_sequence_no bigint, chain_last_entry_hash bytea, replayed boolean,
    auxiliary_receipt jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_state public.ledger_chain_state%rowtype;
    v_activation public.ledger_auxiliary_activation%rowtype;
    v_existing public.ledger_entries%rowtype;
    v_active boolean;
    v_has_existing boolean;
    v_receipt record;
    v_scope jsonb;
    v_expected_heads jsonb;
    v_item jsonb;
    v_sequence bigint;
    v_previous_hash bytea;
    v_count bigint;
    v_signed_bundle jsonb;
    v_bundle_digest bytea;
    v_auxiliary_receipt jsonb;
begin
    -- Serialize a future activation and every new or replayed append at the
    -- same global lock. The delegated global function takes the same lock.
    select * into v_state from public.ledger_chain_state where chain_id = 'global' for update;
    if not found then raise exception 'ledger_chain_state_missing' using errcode = '23514'; end if;
    select * into v_activation from public.ledger_auxiliary_activation;
    v_active := found;
    select * into v_existing from public.ledger_entries e where e.id = p_ledger_entry_id;
    v_has_existing := found;

    if not v_active then
        if p_auxiliary_bundle is not null then
            raise exception 'auxiliary_ledger_inactive' using errcode = '22023';
        end if;
    else
        if v_activation.prior_global_sequence_no > v_state.last_sequence_no
            or (v_activation.prior_global_sequence_no = 0
                and v_activation.prior_global_entry_hash <> decode(repeat('00',32),'hex'))
            or (v_activation.prior_global_sequence_no > 0 and not exists (
                select 1 from public.ledger_entries e
                where e.sequence_no = v_activation.prior_global_sequence_no
                  and e.entry_hash = v_activation.prior_global_entry_hash))
            or (v_activation.prior_global_sequence_no = v_state.last_sequence_no
                and v_activation.prior_global_entry_hash <> v_state.last_entry_hash) then
            raise exception 'auxiliary_activation_boundary_inconsistent' using errcode = '23514';
        end if;
        if v_has_existing then
            -- Existing row's sequence, not the supplied sequence, determines
            -- whether it predates activation. Old global field equality is
            -- checked below by the existing append function.
            if v_existing.sequence_no <= v_activation.prior_global_sequence_no then
                if p_auxiliary_bundle is not null or exists (
                    select 1 from public.ledger_auxiliary_link_sets s where s.global_ledger_entry_id = v_existing.id
                ) then
                    raise exception 'auxiliary_pre_activation_replay' using errcode = '22023';
                end if;
            elsif not public.ledger_auxiliary_replay_matches(v_existing,v_activation,p_auxiliary_bundle) then
                raise exception 'auxiliary_replay_mismatch' using errcode = '23505';
            end if;
        else
            if not public.ledger_auxiliary_envelope_valid(p_auxiliary_bundle) then
                raise exception 'invalid_auxiliary_bundle' using errcode = '22023';
            end if;
            v_signed_bundle := p_auxiliary_bundle->'bundle';
            v_bundle_digest := decode(p_auxiliary_bundle->>'bundle_digest','hex');
            v_scope := public.ledger_auxiliary_expected_chains(p_entry_type,p_target_secret_id,p_source_event_id);
            v_expected_heads := public.ledger_auxiliary_locked_heads(v_activation.activation_digest,v_scope);
            if not public.ledger_auxiliary_bundle_is_valid(
                v_signed_bundle,p_ledger_entry_id,p_sequence_no,p_entry_hash,p_signature_key_version,
                p_entry_type,p_target_secret_id,p_source_event_id,
                v_activation.activation_digest,v_activation.prior_global_sequence_no,v_expected_heads) then
                raise exception 'invalid_auxiliary_bundle' using errcode = '22023';
            end if;
        end if;
    end if;

    select * into strict v_receipt from public.ledger_append_global_v1_private(
        p_ledger_entry_id,p_sequence_no,p_entry_type,p_source_event_at,p_request_id,p_source_event_id,
        p_target_secret_id,p_target_secret_version_id,p_actor_user_id,p_actor_device_id,p_result,
        p_error_code,p_payload,p_canonicalization_version,p_previous_entry_hash,p_entry_hash,
        p_hash_algorithm,p_signature,p_signature_algorithm,p_signature_key_version
    );

    if v_receipt.ledger_entry_id is distinct from p_ledger_entry_id
        or v_receipt.sequence_no is distinct from p_sequence_no
        or v_receipt.entry_hash is distinct from p_entry_hash
        or v_receipt.replayed is distinct from v_has_existing then
        raise exception 'auxiliary_global_receipt_inconsistent' using errcode = '23514';
    end if;

    if v_active and not v_has_existing then
        -- Global row now exists in this transaction. Store the complete signed
        -- bundle, advance every selected head, then insert its membership node.
        -- No exception is caught here: any error rolls back all changes.
        insert into public.ledger_auxiliary_link_sets(
            global_ledger_entry_id,global_sequence_no,global_entry_hash,activation_digest,
            schema_version,signature_key_version,signature,link_count,bundle_digest
        ) values (
            p_ledger_entry_id,p_sequence_no,p_entry_hash,v_activation.activation_digest,
            1,p_signature_key_version,decode(v_signed_bundle->>'signature','hex'),
            jsonb_array_length(v_signed_bundle->'chain_links'),v_bundle_digest
        );
        for v_item in select value from jsonb_array_elements(v_signed_bundle->'chain_links') loop
            v_sequence := (v_item->>'chain_sequence_no')::bigint;
            v_previous_hash := decode(v_item->>'chain_previous_entry_hash','hex');
            update public.ledger_auxiliary_chain_heads h
            set last_sequence_no = v_sequence,last_global_entry_hash = p_entry_hash
            where h.activation_digest = v_activation.activation_digest
              and h.chain_type = v_item->>'chain_type' and h.chain_id = v_item->>'chain_id'
              and h.last_sequence_no = v_sequence - 1
              and h.last_global_entry_hash = v_previous_hash;
            get diagnostics v_count = row_count;
            if v_count = 0 then
                if v_sequence <> 1 or v_previous_hash <> decode(repeat('00',32),'hex')
                    or exists (
                        select 1 from public.ledger_auxiliary_chain_heads h
                        where h.activation_digest = v_activation.activation_digest
                          and h.chain_type = v_item->>'chain_type' and h.chain_id = v_item->>'chain_id'
                    ) then
                    raise exception 'auxiliary_chain_state_inconsistent' using errcode = '23514';
                end if;
                insert into public.ledger_auxiliary_chain_heads(
                    activation_digest,chain_type,chain_id,last_sequence_no,last_global_entry_hash
                ) values (
                    v_activation.activation_digest,v_item->>'chain_type',v_item->>'chain_id',
                    v_sequence,p_entry_hash
                );
            elsif v_count <> 1 then
                raise exception 'auxiliary_chain_state_inconsistent' using errcode = '23514';
            end if;
            insert into public.ledger_auxiliary_links(
                global_ledger_entry_id,activation_digest,chain_type,chain_id,
                chain_sequence_no,chain_previous_entry_hash
            ) values (
                p_ledger_entry_id,v_activation.activation_digest,v_item->>'chain_type',v_item->>'chain_id',
                v_sequence,v_previous_hash
            );
        end loop;
    end if;
    if v_active and p_sequence_no > v_activation.prior_global_sequence_no then
        v_auxiliary_receipt := public.ledger_auxiliary_receipt_for_entry(p_ledger_entry_id);
        if v_auxiliary_receipt is null then
            raise exception 'auxiliary_receipt_incomplete' using errcode = '23514';
        end if;
    end if;
    return query select v_receipt.ledger_entry_id,v_receipt.sequence_no,v_receipt.entry_hash,
        v_receipt.chain_last_sequence_no,v_receipt.chain_last_entry_hash,v_receipt.replayed,v_auxiliary_receipt;
end;
$$;

revoke all on function public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;


create function public.rpc_append_ledger_entry(
    p_ledger_entry_id uuid,
    p_sequence_no bigint,
    p_entry_type text,
    p_source_event_at text,
    p_request_id uuid,
    p_source_event_id uuid,
    p_target_secret_id uuid,
    p_target_secret_version_id uuid,
    p_actor_user_id uuid,
    p_actor_device_id text,
    p_result text,
    p_error_code text,
    p_payload jsonb,
    p_canonicalization_version integer,
    p_previous_entry_hash bytea,
    p_entry_hash bytea,
    p_hash_algorithm text,
    p_signature bytea,
    p_signature_algorithm text,
    p_signature_key_version integer,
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
language sql security definer
set search_path = public, pg_temp
as $$
    select * from public.ledger_append_auxiliary_v2(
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
$$;

revoke all on function public.rpc_append_ledger_entry(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_append_ledger_entry(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


create function public.rpc_append_ledger_entry_from_jsonb(p_entry jsonb)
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
begin
    if p_entry is null or jsonb_typeof(p_entry) <> 'object' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return query
    select *
    from public.rpc_append_ledger_entry(
        (p_entry ->> 'p_ledger_entry_id')::uuid,
        (p_entry ->> 'p_sequence_no')::bigint,
        p_entry ->> 'p_entry_type',
        p_entry ->> 'p_source_event_at',
        (p_entry ->> 'p_request_id')::uuid,
        nullif(p_entry ->> 'p_source_event_id', '')::uuid,
        nullif(p_entry ->> 'p_target_secret_id', '')::uuid,
        nullif(p_entry ->> 'p_target_secret_version_id', '')::uuid,
        nullif(p_entry ->> 'p_actor_user_id', '')::uuid,
        nullif(p_entry ->> 'p_actor_device_id', ''),
        p_entry ->> 'p_result',
        nullif(p_entry ->> 'p_error_code', ''),
        p_entry -> 'p_payload',
        (p_entry ->> 'p_canonicalization_version')::integer,
        decode(substr(p_entry ->> 'p_previous_entry_hash', 3), 'hex'),
        decode(substr(p_entry ->> 'p_entry_hash', 3), 'hex'),
        p_entry ->> 'p_hash_algorithm',
        decode(substr(p_entry ->> 'p_signature', 3), 'hex'),
        p_entry ->> 'p_signature_algorithm',
        (p_entry ->> 'p_signature_key_version')::integer,
        p_entry -> 'p_auxiliary_bundle'
    );
exception
    when invalid_text_representation
        or invalid_parameter_value
        or numeric_value_out_of_range
        or null_value_not_allowed
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
end;
$$;

revoke all on function public.rpc_append_ledger_entry_from_jsonb(jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_append_ledger_entry_from_jsonb(jsonb) to service_role;


create function public.rpc_append_audit_event_with_ledger(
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

    -- New scheduler evidence has an exact identity in both documents. Old
    -- records can still be read/replayed; partial or mismatched identity can
    -- never become a completion receipt for an exact run.
    if p_entry_type = 'scheduler_job_completed' and (
        p_payload ?| array['scheduled_at', 'scheduler_generation', 'scheduler_owner_id']
        or p_metadata_json ?| array['scheduled_at', 'scheduler_generation', 'scheduler_owner_id']
    ) then
        if p_action <> 'scheduler_job_completed'
            or not (p_payload ?& array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id'])
            or not (p_metadata_json ?& array['job_name', 'scheduled_at', 'scheduler_generation', 'scheduler_owner_id'])
            or not public.scheduler_run_identity_is_valid(p_payload, false)
            or not public.scheduler_run_identity_is_valid(p_metadata_json, false)
            or p_payload -> 'job_name' is distinct from p_metadata_json -> 'job_name'
            or p_payload -> 'scheduled_at' is distinct from p_metadata_json -> 'scheduled_at'
            or p_payload -> 'scheduler_generation' is distinct from p_metadata_json -> 'scheduler_generation'
            or p_payload -> 'scheduler_owner_id' is distinct from p_metadata_json -> 'scheduler_owner_id'
            or p_payload -> 'duration_ms' is distinct from p_metadata_json -> 'duration_ms'
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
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
        p_signature_key_version,
        p_auxiliary_bundle
    );
end;
$$;

revoke all on function public.rpc_append_audit_event_with_ledger(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_append_audit_event_with_ledger(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


create function public.rpc_create_ledger_signing_public_key_with_ledger(
    p_key_version integer,
    p_public_key bytea,
    p_audit_event_id uuid,
    p_request_id uuid,
    p_actor_user_id uuid default null,
    p_actor_device_id text default null,
    p_action text default null,
    p_target_secret_id uuid default null,
    p_result text default null,
    p_key_version_audit integer default null,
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
    v_existing public.ledger_signing_public_keys%rowtype;
    v_fingerprint text;
begin
    if p_key_version is null or p_key_version <= 0
        or p_public_key is null or octet_length(p_public_key) <> 32
        or p_actor_user_id is not null
        or p_actor_device_id is not null
        or p_target_secret_id is not null
        or p_target_secret_version_id is not null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_fingerprint := public.ledger_signing_public_key_fingerprint(p_public_key);

    if not public.signature_key_lifecycle_input_is_valid(
        'signature_key_created',
        'signature_key_created',
        'created_at',
        p_key_version,
        v_fingerprint,
        p_action,
        p_result,
        p_key_version_audit,
        p_metadata_json,
        p_entry_type,
        p_source_event_at,
        p_source_event_id,
        p_audit_event_id,
        p_payload
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    select *
    into v_existing
    from public.ledger_signing_public_keys pk
    where pk.key_version = p_key_version
    for update;

    if found then
        if v_existing.public_key <> p_public_key or v_existing.status <> 'created' then
            raise exception 'ledger_signing_public_key_lifecycle_invalid_transition on ledger_signing_public_keys'
                using errcode = '42501';
        end if;
    else
        insert into public.ledger_signing_public_keys (
            key_version,
            public_key,
            algorithm,
            status,
            created_at
        )
        values (
            p_key_version,
            p_public_key,
            'ed25519',
            'created',
            p_source_event_at::timestamptz
        );
    end if;

    perform public.rpc_append_audit_event(
        p_audit_event_id,
        p_request_id,
        p_actor_user_id,
        p_actor_device_id,
        p_action,
        p_target_secret_id,
        p_result,
        p_key_version_audit,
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
        p_signature_key_version,
        p_auxiliary_bundle
    );
end;
$$;

revoke all on function public.rpc_create_ledger_signing_public_key_with_ledger(integer,bytea,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_create_ledger_signing_public_key_with_ledger(integer,bytea,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


create function public.rpc_activate_ledger_signing_public_key_with_ledger(
    p_key_version integer default null,
    p_audit_event_id uuid default null,
    p_request_id uuid default null,
    p_actor_user_id uuid default null,
    p_actor_device_id text default null,
    p_action text default null,
    p_target_secret_id uuid default null,
    p_result text default null,
    p_key_version_audit integer default null,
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
    v_key_version integer;
    v_row public.ledger_signing_public_keys%rowtype;
    v_fingerprint text;
begin
    v_key_version := coalesce(p_key_version, (p_metadata_json ->> 'signature_key_version')::integer);
    if v_key_version is null or v_key_version <= 0
        or p_actor_user_id is not null
        or p_actor_device_id is not null
        or p_target_secret_id is not null
        or p_target_secret_version_id is not null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    select *
    into v_row
    from public.ledger_signing_public_keys pk
    where pk.key_version = v_key_version
    for update;

    if not found then
        raise exception 'ledger_signing_public_key_not_found' using errcode = '02000';
    end if;
    if v_row.status <> 'created' then
        raise exception 'ledger_signing_public_key_lifecycle_invalid_transition on ledger_signing_public_keys'
            using errcode = '42501';
    end if;

    v_fingerprint := public.ledger_signing_public_key_fingerprint(v_row.public_key);
    if not public.signature_key_lifecycle_input_is_valid(
        'signature_key_activated',
        'signature_key_activated',
        'activated_at',
        v_key_version,
        v_fingerprint,
        p_action,
        p_result,
        p_key_version_audit,
        p_metadata_json,
        p_entry_type,
        p_source_event_at,
        p_source_event_id,
        p_audit_event_id,
        p_payload
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    update public.ledger_signing_public_keys
    set status = 'active',
        activated_at = p_source_event_at::timestamptz
    where key_version = v_key_version;

    perform public.rpc_append_audit_event(
        p_audit_event_id,
        p_request_id,
        p_actor_user_id,
        p_actor_device_id,
        p_action,
        p_target_secret_id,
        p_result,
        p_key_version_audit,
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
        p_signature_key_version,
        p_auxiliary_bundle
    );
end;
$$;

revoke all on function public.rpc_activate_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_activate_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


create function public.rpc_retire_ledger_signing_public_key_with_ledger(
    p_key_version integer default null,
    p_audit_event_id uuid default null,
    p_request_id uuid default null,
    p_actor_user_id uuid default null,
    p_actor_device_id text default null,
    p_action text default null,
    p_target_secret_id uuid default null,
    p_result text default null,
    p_key_version_audit integer default null,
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
    v_key_version integer;
    v_row public.ledger_signing_public_keys%rowtype;
    v_fingerprint text;
begin
    v_key_version := coalesce(p_key_version, (p_metadata_json ->> 'signature_key_version')::integer);
    if v_key_version is null or v_key_version <= 0
        or p_actor_user_id is not null
        or p_actor_device_id is not null
        or p_target_secret_id is not null
        or p_target_secret_version_id is not null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    select *
    into v_row
    from public.ledger_signing_public_keys pk
    where pk.key_version = v_key_version
    for update;

    if not found then
        raise exception 'ledger_signing_public_key_not_found' using errcode = '02000';
    end if;
    if v_row.status <> 'active' then
        raise exception 'ledger_signing_public_key_lifecycle_invalid_transition on ledger_signing_public_keys'
            using errcode = '42501';
    end if;

    v_fingerprint := public.ledger_signing_public_key_fingerprint(v_row.public_key);
    if not public.signature_key_lifecycle_input_is_valid(
        'signature_key_retired',
        'signature_key_retired',
        'retired_at',
        v_key_version,
        v_fingerprint,
        p_action,
        p_result,
        p_key_version_audit,
        p_metadata_json,
        p_entry_type,
        p_source_event_at,
        p_source_event_id,
        p_audit_event_id,
        p_payload
    ) then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    update public.ledger_signing_public_keys
    set status = 'retired',
        retired_at = p_source_event_at::timestamptz
    where key_version = v_key_version;

    perform public.rpc_append_audit_event(
        p_audit_event_id,
        p_request_id,
        p_actor_user_id,
        p_actor_device_id,
        p_action,
        p_target_secret_id,
        p_result,
        p_key_version_audit,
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
        p_signature_key_version,
        p_auxiliary_bundle
    );
end;
$$;

revoke all on function public.rpc_retire_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_retire_ledger_signing_public_key_with_ledger(integer,uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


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
            and (case when v_job='monthly_digest_generate' then
                public.scheduler_digest_reference_fields(l.payload)=public.scheduler_digest_reference_fields(p_payload)
                and public.scheduler_digest_reference_fields(a.metadata_json)=public.scheduler_digest_reference_fields(p_payload)
                and a.metadata_json->'result_summary'->'digest_hash'=p_payload->'digest_hash'
                and a.metadata_json->'result_summary'->'target_year_month'=p_payload->'target_year_month'
                and (p_payload->>'digest_ledger_sequence_no')::bigint < l.sequence_no
                and exists(select 1 from public.ledger_entries d where d.sequence_no=(p_payload->>'digest_ledger_sequence_no')::bigint
                    and d.source_event_at::timestamptz <= l.source_event_at::timestamptz)
                and public.rpc_scheduler_monthly_digest_reference(p_payload->>'target_year_month') = jsonb_build_array(public.scheduler_digest_reference_fields(p_payload))
                else not (l.payload ? 'target_year_month') end)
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

revoke all on function public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) to service_role;


create function public.rpc_write_secret_version(
    p_request_id uuid,
    p_action text,
    p_secret_id uuid,
    p_owner_user_id uuid,
    p_classification text,
    p_created_by_device_id text,
    p_created_at timestamptz,
    p_version integer,
    p_ciphertext bytea,
    p_encrypted_data_key bytea,
    p_key_version integer,
    p_algorithm text,
    p_nonce_or_iv bytea,
    p_aad_context jsonb,
    p_secret_version_id uuid default gen_random_uuid(),
    p_ledger_entries jsonb default null,
    p_wrapped_dek bytea default null,
    p_dek_wrap_algorithm text default null,
    p_kek_version integer default null
)
returns table (
    secret_id uuid,
    secret_version_id uuid,
    version integer,
    purged_version_ids uuid[],
    ledger_receipts jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_current_secret public.secrets%rowtype;
    v_current_version integer;
    v_secret_version_id uuid;
    v_purged_version_ids uuid[] := array[]::uuid[];
    v_purged record;
    v_secret_version_from_aad integer;
    v_aad_created_at timestamptz;
    v_audit_metadata jsonb;
    v_write_ledger_entry jsonb;
    v_purge_ledger_entry jsonb;
    v_receipt record;
    v_receipts jsonb;
    v_purge_ledger_count integer;
    v_constraint_name text;
    v_allowlist_mode text;
    v_is_v02_envelope boolean;
begin
    if p_request_id is null
        or p_action is null
        or p_secret_id is null
        or p_owner_user_id is null
        or p_classification is null
        or p_created_by_device_id is null
        or p_created_at is null
        or p_version is null
        or p_ciphertext is null
        or p_key_version is null
        or p_algorithm is null
        or p_nonce_or_iv is null
        or p_aad_context is null
        or p_secret_version_id is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_action not in ('encrypt_create', 'encrypt_rotate') then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_secret_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_secret_version_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_ledger_entries is not null and jsonb_typeof(p_ledger_entries) <> 'array' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if btrim(p_classification) = '' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if btrim(p_created_by_device_id) = '' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_version <= 0 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if octet_length(p_ciphertext) = 0 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_key_version <= 0 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_dek_wrap_algorithm is not null
        and p_dek_wrap_algorithm not in (
            'legacy-master-key-v1',
            'envvar-xchacha-v2'
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_is_v02_envelope := p_dek_wrap_algorithm = 'envvar-xchacha-v2';

    if v_is_v02_envelope then
        if p_encrypted_data_key is not null
            or p_wrapped_dek is null
            or p_kek_version is null
            or p_kek_version <= 0
            or p_key_version <> p_kek_version
            or octet_length(p_wrapped_dek) not between 60 and 200
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
    else
        if p_encrypted_data_key is null
            or octet_length(p_encrypted_data_key) <> 73
            or p_wrapped_dek is not null
            or p_kek_version is not null
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
    end if;

    if p_algorithm <> 'xchacha20-poly1305' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if octet_length(p_nonce_or_iv) <> 24 then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if jsonb_typeof(p_aad_context) is distinct from 'object' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if not (
        p_aad_context ?& array[
            'aad_version',
            'secret_id',
            'version',
            'owner_user_id',
            'classification',
            'created_at'
        ]
    )
        or p_aad_context - array[
            'aad_version',
            'secret_id',
            'version',
            'owner_user_id',
            'classification',
            'created_at'
        ] <> '{}'::jsonb
    then
        raise exception 'aad_context_mismatch' using errcode = '22023';
    end if;

    if jsonb_typeof(p_aad_context -> 'aad_version') is distinct from 'number'
        or jsonb_typeof(p_aad_context -> 'secret_id') is distinct from 'string'
        or jsonb_typeof(p_aad_context -> 'version') is distinct from 'number'
        or jsonb_typeof(p_aad_context -> 'owner_user_id') is distinct from 'string'
        or jsonb_typeof(p_aad_context -> 'classification') is distinct from 'string'
        or jsonb_typeof(p_aad_context -> 'created_at') is distinct from 'string'
        or p_aad_context ->> 'version' !~ '^[1-9][0-9]*$'
        or p_aad_context ->> 'created_at' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$'
    then
        raise exception 'aad_context_mismatch' using errcode = '22023';
    end if;

    begin
        v_secret_version_from_aad := (p_aad_context ->> 'version')::integer;
        v_aad_created_at := (p_aad_context ->> 'created_at')::timestamptz;
    exception
        when others then
            raise exception 'aad_context_mismatch' using errcode = '22023';
    end;

    if p_aad_context ->> 'aad_version' <> '1'
        or p_aad_context ->> 'secret_id' <> p_secret_id::text
        or v_secret_version_from_aad <> p_version
        or p_aad_context ->> 'owner_user_id' <> p_owner_user_id::text
        or p_aad_context ->> 'classification' <> p_classification
        or v_aad_created_at <> p_created_at
    then
        raise exception 'aad_context_mismatch' using errcode = '22023';
    end if;

    select *
    into v_current_secret
    from public.secrets s
    where s.id = p_secret_id
    for update;

    if not found then
        if p_action <> 'encrypt_create' or p_version <> 1 then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;

        insert into public.secrets (
            id,
            owner_user_id,
            classification,
            created_at,
            updated_at
        )
        values (
            p_secret_id,
            p_owner_user_id,
            p_classification,
            p_created_at,
            now()
        );
    else
        if p_action <> 'encrypt_rotate' then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;

        if v_current_secret.owner_user_id <> p_owner_user_id then
            raise exception 'owner_mismatch' using errcode = '42501';
        end if;

        if v_current_secret.classification <> p_classification then
            raise exception 'classification_immutable' using errcode = '23514';
        end if;

        select sv.version
        into v_current_version
        from public.secret_versions sv
        where sv.secret_id = p_secret_id
            and sv.id = v_current_secret.current_version_id;

        if v_current_version is null then
            raise exception 'db_integrity_violation' using errcode = '23514';
        end if;

        if p_version <> v_current_version + 1 then
            raise exception 'not_next_version' using errcode = '23514';
        end if;
    end if;

    begin
        insert into public.secret_versions (
            id,
            secret_id,
            version,
            ciphertext,
            encrypted_data_key,
            key_version,
            algorithm,
            classification,
            nonce_or_iv,
            aad_context,
            created_by_user_id,
            created_by_device_id,
            created_at,
            wrapped_dek,
            dek_wrap_algorithm,
            kek_version
        )
        values (
            p_secret_version_id,
            p_secret_id,
            p_version,
            p_ciphertext,
            p_encrypted_data_key,
            p_key_version,
            p_algorithm,
            p_classification,
            p_nonce_or_iv,
            p_aad_context,
            p_owner_user_id,
            p_created_by_device_id,
            p_created_at,
            p_wrapped_dek,
            p_dek_wrap_algorithm,
            p_kek_version
        )
        returning id into v_secret_version_id;
    exception
        when unique_violation then
            get stacked diagnostics v_constraint_name = constraint_name;

            if v_constraint_name = 'secret_versions_secret_nonce_unique' then
                raise exception 'nonce_reuse_detected' using errcode = '23505';
            end if;

            raise;
    end;

    update public.secrets
    set current_version_id = v_secret_version_id
    where id = p_secret_id;

    if p_ledger_entries is not null then
        select entries.entry
        into v_write_ledger_entry
        from jsonb_array_elements(p_ledger_entries) as entries(entry)
        where entries.entry ->> 'p_entry_type' = case
            when p_action = 'encrypt_create' then 'secret_created'
            else 'secret_version_created'
        end;

        if not found or (
            select count(*)::integer
            from jsonb_array_elements(p_ledger_entries) as entries(entry)
            where entries.entry ->> 'p_entry_type' in (
                'secret_created',
                'secret_version_created'
            )
        ) <> 1 then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;

        if v_write_ledger_entry ->> 'p_request_id' <> p_request_id::text
            or v_write_ledger_entry ->> 'p_source_event_id' is null
            or v_write_ledger_entry ->> 'p_target_secret_id' <> p_secret_id::text
            or v_write_ledger_entry ->> 'p_target_secret_version_id' <> v_secret_version_id::text
            or v_write_ledger_entry ->> 'p_actor_user_id' <> p_owner_user_id::text
            or v_write_ledger_entry ->> 'p_actor_device_id' <> p_created_by_device_id
            or v_write_ledger_entry ->> 'p_result' <> 'success'
            or v_write_ledger_entry ->> 'p_error_code' is not null
            or v_write_ledger_entry -> 'p_payload' ->> 'classification' <> p_classification
            or v_write_ledger_entry -> 'p_payload' ->> 'algorithm' <> p_algorithm
            or (v_write_ledger_entry -> 'p_payload' ->> 'version')::integer <> p_version
            or (v_write_ledger_entry -> 'p_payload' ->> 'key_version')::integer <> p_key_version
        then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
    end if;

    v_audit_metadata := jsonb_build_object(
        'version',
        p_version,
        'secret_version_id',
        v_secret_version_id
    );

    if v_write_ledger_entry is not null then
        v_audit_metadata := v_audit_metadata || jsonb_build_object(
            'source_event_at',
            v_write_ledger_entry ->> 'p_source_event_at'
        );
    end if;

    if public.audit_metadata_has_forbidden_key(v_audit_metadata)
        or not public.audit_metadata_source_event_at_is_valid(v_audit_metadata)
    then
        raise exception 'invalid_audit_metadata' using errcode = '22023';
    end if;

    -- allowlist / schema validation for internal audit metadata (段階的移行対応)
    v_allowlist_mode := public.audit_metadata_allowlist_mode();

    if public.audit_metadata_has_schema_violation_for_action(p_action, 'success', v_audit_metadata, false) then
        if v_allowlist_mode = 'strict' then
            raise exception 'invalid_audit_metadata' using errcode = '22023';
        else
            raise notice 'audit_metadata_schema_warning: action=%, result=success, schema_violation_present',
                p_action;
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
        coalesce((v_write_ledger_entry ->> 'p_source_event_id')::uuid, gen_random_uuid()),
        p_request_id,
        p_owner_user_id,
        p_created_by_device_id,
        p_action,
        p_secret_id,
        'success',
        p_key_version,
        v_audit_metadata
    );

    if v_write_ledger_entry is not null then
        select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(v_write_ledger_entry);
        if v_receipt.auxiliary_receipt is not null then
            v_receipts := coalesce(v_receipts,'[]'::jsonb) || jsonb_build_array(to_jsonb(v_receipt));
        end if;
    end if;

    for v_purged in
        with deleted as (
        delete from public.secret_versions sv
        using (
            select ranked.id
            from (
                select
                    retained.id,
                    row_number() over (
                        partition by retained.secret_id
                        order by retained.version desc
                    ) as retained_rank
                from public.secret_versions retained
                where retained.secret_id = p_secret_id
            ) ranked
            where ranked.retained_rank > 4
        ) purge_candidates
        where sv.id = purge_candidates.id
        returning sv.id, sv.version, sv.key_version
        )
        select d.* from deleted d order by d.version asc
    loop
        v_purged_version_ids := array_append(v_purged_version_ids, v_purged.id);

        v_purge_ledger_entry := null;
        if p_ledger_entries is not null then
            select entries.entry
            into v_purge_ledger_entry
            from jsonb_array_elements(p_ledger_entries) as entries(entry)
            where entries.entry ->> 'p_entry_type' = 'secret_version_purged'
                and entries.entry ->> 'p_target_secret_version_id' = v_purged.id::text;

            if not found
                or v_purge_ledger_entry ->> 'p_request_id' <> p_request_id::text
                or v_purge_ledger_entry ->> 'p_source_event_id' is null
                or v_purge_ledger_entry ->> 'p_target_secret_id' <> p_secret_id::text
                or v_purge_ledger_entry ->> 'p_actor_user_id' <> p_owner_user_id::text
                or v_purge_ledger_entry ->> 'p_actor_device_id' <> p_created_by_device_id
                or v_purge_ledger_entry ->> 'p_result' <> 'success'
                or v_purge_ledger_entry ->> 'p_error_code' is not null
                or (v_purge_ledger_entry -> 'p_payload' ->> 'version')::integer <> v_purged.version
                or (v_purge_ledger_entry -> 'p_payload' ->> 'key_version')::integer <> v_purged.key_version
                or (v_purge_ledger_entry -> 'p_payload' ->> 'retention_limit')::integer <> 4
            then
                raise exception 'invalid_rpc_input' using errcode = '22023';
            end if;
        end if;

        v_audit_metadata := jsonb_build_object(
            'version',
            v_purged.version,
            'secret_version_id',
            v_purged.id
        );

        if v_purge_ledger_entry is not null then
            v_audit_metadata := v_audit_metadata || jsonb_build_object(
                'source_event_at',
                v_purge_ledger_entry ->> 'p_source_event_at'
            );
        end if;

        if public.audit_metadata_has_forbidden_key(v_audit_metadata)
            or not public.audit_metadata_source_event_at_is_valid(v_audit_metadata)
        then
            raise exception 'invalid_audit_metadata' using errcode = '22023';
        end if;

        -- allowlist / schema validation for purge audit metadata (段階的移行対応)
        if public.audit_metadata_has_schema_violation_for_action('version_purge', 'success', v_audit_metadata, false) then
            if v_allowlist_mode = 'strict' then
                raise exception 'invalid_audit_metadata' using errcode = '22023';
            else
                raise notice 'audit_metadata_schema_warning: action=version_purge, result=success, schema_violation_present';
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
            coalesce((v_purge_ledger_entry ->> 'p_source_event_id')::uuid, gen_random_uuid()),
            p_request_id,
            p_owner_user_id,
            p_created_by_device_id,
            'version_purge',
            p_secret_id,
            'success',
            v_purged.key_version,
            v_audit_metadata
        );

        if v_purge_ledger_entry is not null then
            select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(v_purge_ledger_entry);
        if v_receipt.auxiliary_receipt is not null then
            v_receipts := coalesce(v_receipts,'[]'::jsonb) || jsonb_build_array(to_jsonb(v_receipt));
        end if;
        end if;
    end loop;

    if p_ledger_entries is not null then
        select count(*)::integer
        into v_purge_ledger_count
        from jsonb_array_elements(p_ledger_entries) as entries(entry)
        where entries.entry ->> 'p_entry_type' = 'secret_version_purged';

        if v_purge_ledger_count <> coalesce(array_length(v_purged_version_ids, 1), 0) then
            raise exception 'invalid_rpc_input' using errcode = '22023';
        end if;
    end if;

    if p_ledger_entries is null then
        perform public.ledger_auxiliary_require_if_active();
    elsif v_receipts is not null and jsonb_array_length(v_receipts) <> jsonb_array_length(p_ledger_entries) then
        raise exception 'auxiliary_receipt_incomplete' using errcode = '23514';
    end if;
    return query
    select p_secret_id,v_secret_version_id,p_version,v_purged_version_ids,v_receipts;
end;
$$;

revoke all on function public.rpc_write_secret_version(uuid,text,uuid,uuid,text,text,timestamptz,integer,bytea,bytea,integer,text,bytea,jsonb,uuid,jsonb,bytea,text,integer) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_write_secret_version(uuid,text,uuid,uuid,text,text,timestamptz,integer,bytea,bytea,integer,text,bytea,jsonb,uuid,jsonb,bytea,text,integer) to service_role;


create function public.rpc_record_incident(
    p_audit_event_id uuid,
    p_request_id uuid,
    p_incident_type text,
    p_severity text,
    p_detection_source text,
    p_dedupe_key text,
    p_notification_sink text,
    p_notification_result text,
    p_error_code text,
    p_source_event_at text,
    p_ledger_entry jsonb,
    p_incident_source_event_id uuid default null,
    p_target_sequence_no bigint default null,
    p_target_year_month text default null,
    p_dedupe_window_seconds integer default 3600
)
returns table (
    audit_event_id uuid,
    ledger_entry_id uuid,
    suppressed boolean,
    ledger_receipt jsonb
)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_metadata_json jsonb;
    v_expected_payload jsonb;
    v_ledger_payload jsonb;
    v_ledger_entry_id uuid;
    v_receipt record;
    v_suppressed boolean;
begin
    if p_audit_event_id is null
        or p_request_id is null
        or p_incident_type is null
        or p_severity is null
        or p_detection_source is null
        or p_dedupe_key is null
        or p_notification_sink is null
        or p_notification_result is null
        or p_error_code is null
        or p_source_event_at is null
        or p_ledger_entry is null
        or p_dedupe_window_seconds is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if jsonb_typeof(p_ledger_entry) <> 'object' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if not public.incident_type_allowed(p_incident_type)
        or not public.incident_severity_allowed(p_severity)
        or not public.incident_notification_result_allowed(p_notification_result)
        or not public.audit_metadata_source_event_at_is_valid(
            jsonb_build_object('source_event_at', p_source_event_at)
        )
        or p_target_sequence_no is not null and p_target_sequence_no <= 0
        or p_dedupe_window_seconds < 1
        or p_dedupe_window_seconds > 604800
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if btrim(p_detection_source) = ''
        or length(p_detection_source) > 128
        or btrim(p_dedupe_key) = ''
        or length(p_dedupe_key) > 128
        or btrim(p_notification_sink) = ''
        or length(p_notification_sink) > 128
        or btrim(p_error_code) = ''
        or length(p_error_code) > 64
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if p_target_year_month is not null
        and p_target_year_month !~ '^\d{4}-(0[1-9]|1[0-2])$'
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_metadata_json := jsonb_build_object(
        'incident_type', p_incident_type,
        'severity', p_severity,
        'detection_source', p_detection_source,
        'dedupe_key', p_dedupe_key,
        'notification_sink', p_notification_sink,
        'notification_result', p_notification_result,
        'error_code', p_error_code,
        'source_event_at', p_source_event_at
    );

    v_expected_payload := jsonb_build_object(
        'incident_type', p_incident_type,
        'severity', p_severity,
        'detection_source', p_detection_source,
        'dedupe_key', p_dedupe_key,
        'notification_sink', p_notification_sink,
        'notification_result', p_notification_result
    );

    if p_incident_source_event_id is not null then
        v_metadata_json := v_metadata_json || jsonb_build_object(
            'source_event_id',
            p_incident_source_event_id::text
        );
    end if;

    if p_target_sequence_no is not null then
        v_metadata_json := v_metadata_json || jsonb_build_object(
            'target_sequence_no',
            p_target_sequence_no
        );
        v_expected_payload := v_expected_payload || jsonb_build_object(
            'target_sequence_no',
            p_target_sequence_no
        );
    end if;

    if p_target_year_month is not null then
        v_metadata_json := v_metadata_json || jsonb_build_object(
            'target_year_month',
            p_target_year_month
        );
        v_expected_payload := v_expected_payload || jsonb_build_object(
            'target_year_month',
            p_target_year_month
        );
    end if;

    if public.audit_metadata_has_forbidden_key(v_metadata_json)
        or public.audit_metadata_has_schema_violation_for_action(
            'incident_detected',
            'failure',
            v_metadata_json,
            true
        )
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    v_ledger_payload := p_ledger_entry -> 'p_payload';
    v_ledger_entry_id := (p_ledger_entry ->> 'p_ledger_entry_id')::uuid;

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
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    if v_ledger_entry_id is null
        or coalesce((p_ledger_entry ->> 'p_sequence_no')::bigint <= 0, true)
        or p_ledger_entry ->> 'p_entry_type' is distinct from 'incident_detected'
        or p_ledger_entry ->> 'p_source_event_at' is distinct from p_source_event_at
        or (p_ledger_entry ->> 'p_request_id')::uuid is distinct from p_request_id
        or nullif(p_ledger_entry ->> 'p_source_event_id', '')::uuid is distinct from p_audit_event_id
        or p_ledger_entry ->> 'p_result' is distinct from 'failure'
        or nullif(p_ledger_entry ->> 'p_error_code', '') is distinct from p_error_code
        or v_ledger_payload is distinct from v_expected_payload
        or (p_ledger_entry ->> 'p_canonicalization_version')::integer is distinct from 1
        or octet_length(decode(substr(p_ledger_entry ->> 'p_previous_entry_hash', 3), 'hex')) is distinct from 32
        or octet_length(decode(substr(p_ledger_entry ->> 'p_entry_hash', 3), 'hex')) is distinct from 32
        or p_ledger_entry ->> 'p_hash_algorithm' is distinct from 'sha3-256'
        or octet_length(decode(substr(p_ledger_entry ->> 'p_signature', 3), 'hex')) is distinct from 64
        or p_ledger_entry ->> 'p_signature_algorithm' is distinct from 'ed25519'
        or coalesce((p_ledger_entry ->> 'p_signature_key_version')::integer <= 0, true)
        or not public.ledger_payload_is_valid('incident_detected', v_ledger_payload)
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    perform pg_advisory_xact_lock(hashtextextended(
        'incident_detected:' || p_incident_type || ':' || p_dedupe_key,
        0
    ));

    select exists (
        select 1
        from public.audit_events ae
        where ae.id <> p_audit_event_id
            and ae.action = 'incident_detected'
            and ae.result = 'failure'
            and ae.metadata_json ->> 'incident_type' = p_incident_type
            and ae.metadata_json ->> 'dedupe_key' = p_dedupe_key
            and (ae.metadata_json ->> 'source_event_at')::timestamptz
                >= p_source_event_at::timestamptz - make_interval(secs => p_dedupe_window_seconds)
    )
    into v_suppressed;

    if v_suppressed then
        audit_event_id := p_audit_event_id;
        ledger_entry_id := null;
        suppressed := true;
        ledger_receipt := null;
        return next;
        return;
    end if;

    perform public.rpc_append_audit_event(
        p_audit_event_id,
        p_request_id,
        null,
        null,
        'incident_detected',
        null,
        'failure',
        null,
        v_metadata_json
    );

    select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    v_ledger_entry_id := v_receipt.ledger_entry_id;
    ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;

    audit_event_id := p_audit_event_id;
    ledger_entry_id := v_ledger_entry_id;
    suppressed := false;
    return next;
exception
    when invalid_text_representation
        or invalid_parameter_value
        or numeric_value_out_of_range
        or null_value_not_allowed
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
end;
$$;

revoke all on function public.rpc_record_incident(uuid,uuid,text,text,text,text,text,text,text,text,jsonb,uuid,bigint,text,integer) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_record_incident(uuid,uuid,text,text,text,text,text,text,text,text,jsonb,uuid,bigint,text,integer) to service_role;


create function public.rpc_apply_key_rotation_batch(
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
    remaining_count bigint,
    ledger_receipt jsonb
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
    v_receipt record;
    v_ledger_receipt jsonb;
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
        select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
        v_ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;
    else
        perform public.ledger_auxiliary_require_if_active();
    end if;

    return query
    select
        v_processed_count,
        v_remaining_count,
        v_ledger_receipt;
end;
$$;

revoke all on function public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb) to service_role;


create function public.rpc_complete_key_rotation(
    p_request_id uuid,
    p_old_key_version integer,
    p_new_key_version integer,
    p_audit_event_id uuid default gen_random_uuid(),
    p_source_event_at text default null,
    p_ledger_entry jsonb default null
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
        select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
        v_ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;
    else
        perform public.ledger_auxiliary_require_if_active();
    end if;

    return query
    select v_remaining_count,v_ledger_receipt;
end;
$$;

revoke all on function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb) to service_role;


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
    remaining_count bigint,
    ledger_receipt jsonb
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
    v_receipt record;
    v_ledger_receipt jsonb;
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

    select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
        v_ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;

    return query
    select
        v_processed_count,
        v_remaining_count,
        v_ledger_receipt;
end;
$$;

revoke all on function public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb) to service_role;


create function public.rpc_apply_envelope_migration_batch(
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

    select * into strict v_receipt from public.rpc_append_ledger_entry_from_jsonb(p_ledger_entry);
    ledger_receipt := case when v_receipt.auxiliary_receipt is not null then to_jsonb(v_receipt) end;

    select count(*)
    into remaining_legacy_rows
    from public.secret_versions sv
    where sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm = 'legacy-master-key-v1';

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

revoke all on function public.rpc_apply_envelope_migration_batch(uuid,jsonb,jsonb,uuid,text,jsonb) from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_apply_envelope_migration_batch(uuid,jsonb,jsonb,uuid,text,jsonb) to service_role;
