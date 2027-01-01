-- Shared append candidate, deliberately unreachable from runtime roles.
-- 1600's validated CHECK(false) remains in force. No existing RPC/OID/ACL
-- changes are made here; all writer migrations must be complete before any
-- future activation migration may remove that barrier.

-- Called only after holding the global head row lock. The fixed order also
-- defines the lock order for existing auxiliary heads. Missing heads are
-- treated as genesis only when no membership nodes exist.
create function public.ledger_auxiliary_locked_heads(
    p_activation_digest bytea, p_expected_chains jsonb
)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare
    item jsonb;
    expected_heads jsonb := '[]'::jsonb;
    observed public.ledger_auxiliary_chain_heads%rowtype;
    last_node record;
    has_head boolean;
    has_node boolean;
begin
    if not public.ledger_auxiliary_chain_scope_valid(p_expected_chains)
        or not exists (select 1 from public.ledger_auxiliary_activation a where a.activation_digest = p_activation_digest) then
        raise exception 'invalid_auxiliary_locked_scope' using errcode = '22023';
    end if;
    for item in select value from jsonb_array_elements(p_expected_chains) loop
        select * into observed
        from public.ledger_auxiliary_chain_heads h
        where h.activation_digest = p_activation_digest
          and h.chain_type = item->>'chain_type'
          and h.chain_id = item->>'chain_id'
        for update;
        has_head := found;

        select l.chain_sequence_no, s.global_entry_hash, e.id is not null as global_matches
        into last_node
        from public.ledger_auxiliary_links l
        left join public.ledger_auxiliary_link_sets s
          on s.global_ledger_entry_id = l.global_ledger_entry_id and s.activation_digest = l.activation_digest
        left join public.ledger_entries e
          on e.id = s.global_ledger_entry_id and e.sequence_no = s.global_sequence_no
             and e.entry_hash = s.global_entry_hash and e.signature_key_version = s.signature_key_version
        where l.activation_digest = p_activation_digest
          and l.chain_type = item->>'chain_type'
          and l.chain_id = item->>'chain_id'
        order by l.chain_sequence_no desc
        limit 1;
        has_node := found;

        if not has_head then
            if has_node then raise exception 'auxiliary_chain_state_inconsistent' using errcode = '23514'; end if;
            expected_heads := expected_heads || jsonb_build_array(item || jsonb_build_object(
                'last_sequence_no',0,'last_global_entry_hash',repeat('0',64)));
        else
            if observed.last_sequence_no = 0 then
                if has_node or observed.last_global_entry_hash <> decode(repeat('00',32),'hex') then
                    raise exception 'auxiliary_chain_state_inconsistent' using errcode = '23514';
                end if;
            elsif not has_node or not last_node.global_matches
                or observed.last_sequence_no is distinct from last_node.chain_sequence_no
                or observed.last_global_entry_hash is distinct from last_node.global_entry_hash then
                raise exception 'auxiliary_chain_state_inconsistent' using errcode = '23514';
            end if;
            expected_heads := expected_heads || jsonb_build_array(item || jsonb_build_object(
                'last_sequence_no', observed.last_sequence_no,
                'last_global_entry_hash', encode(observed.last_global_entry_hash,'hex')));
        end if;
    end loop;
    return expected_heads;
end;
$$;

-- Reconstruct a stored bundle and original expected heads for replay, never
-- use the current heads or sign again for an existing global entry.
create function public.ledger_auxiliary_replay_matches(
    p_entry public.ledger_entries,
    p_activation public.ledger_auxiliary_activation,
    p_bundle jsonb
)
returns boolean
language plpgsql
stable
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
    return p_bundle is not distinct from stored_bundle
        and public.ledger_auxiliary_bundle_is_valid(
            p_bundle, p_entry.id, p_entry.sequence_no, p_entry.entry_hash, p_entry.signature_key_version,
            p_entry.entry_type,p_entry.target_secret_id,p_entry.source_event_id,
            p_activation.activation_digest,p_activation.prior_global_sequence_no,original_heads);
end;
$$;

-- The same existing global append implementation remains responsible for all
-- global v1 fields, old idempotency and global sequence/hash conflict markers.
-- A raised error in this function rolls back the complete invocation.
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
    chain_last_sequence_no bigint, chain_last_entry_hash bytea, replayed boolean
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
            v_scope := public.ledger_auxiliary_expected_chains(p_entry_type,p_target_secret_id,p_source_event_id);
            v_expected_heads := public.ledger_auxiliary_locked_heads(v_activation.activation_digest,v_scope);
            if not public.ledger_auxiliary_bundle_is_valid(
                p_auxiliary_bundle,p_ledger_entry_id,p_sequence_no,p_entry_hash,p_signature_key_version,
                p_entry_type,p_target_secret_id,p_source_event_id,
                v_activation.activation_digest,v_activation.prior_global_sequence_no,v_expected_heads) then
                raise exception 'invalid_auxiliary_bundle' using errcode = '22023';
            end if;
        end if;
    end if;

    select * into strict v_receipt from public.rpc_append_ledger_entry(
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
            schema_version,signature_key_version,signature,link_count
        ) values (
            p_ledger_entry_id,p_sequence_no,p_entry_hash,v_activation.activation_digest,
            1,p_signature_key_version,decode(p_auxiliary_bundle->>'signature','hex'),
            jsonb_array_length(p_auxiliary_bundle->'chain_links')
        );
        for v_item in select value from jsonb_array_elements(p_auxiliary_bundle->'chain_links') loop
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
    return query select v_receipt.ledger_entry_id,v_receipt.sequence_no,v_receipt.entry_hash,
        v_receipt.chain_last_sequence_no,v_receipt.chain_last_entry_hash,v_receipt.replayed;
end;
$$;

comment on function public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb) is
    'Private future common append candidate. Global v1 append and auxiliary set/head/node insertion share one transaction. Not callable by runtime roles, inactive barrier remains, active branch not qualified.';

revoke all on function public.ledger_auxiliary_locked_heads(bytea,jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.ledger_auxiliary_replay_matches(public.ledger_entries,public.ledger_auxiliary_activation,jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
