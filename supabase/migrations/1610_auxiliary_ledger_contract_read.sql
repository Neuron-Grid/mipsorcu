-- Inactive auxiliary schema: structure/read contracts only. No activation,
-- write grants, append entrypoint, or changes to existing RPCs.
create function public.ledger_auxiliary_expected_chains(
    p_entry_type text, p_target_secret_id uuid, p_source_event_id uuid
)
returns jsonb
language plpgsql
immutable
set search_path = pg_catalog, pg_temp
as $$
declare
    result jsonb := '[]'::jsonb;
begin
    -- Closed vocabulary matches the exhaustive Rust membership function.
    if p_entry_type is null or p_entry_type not in (
        'secret_created','secret_version_created','secret_decrypted','secret_version_purged',
        'integrity_check_completed','restore_test_completed','key_rotation_started',
        'key_rotation_reencrypted','key_rotation_completed','key_rotation_aborted',
        'envelope_migration_batch_completed','signature_key_created','signature_key_activated',
        'signature_key_retired','ledger_verified','ledger_verification_failed','audit_fallback_resent',
        'monthly_digest','archive_exported','digest_timestamped','scheduler_job_completed',
        'scheduler_job_reconciled','incident_detected'
    ) then
        return null;
    end if;
    if p_target_secret_id is not null then
        if p_target_secret_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
            return null;
        end if;
        result := result || jsonb_build_array(jsonb_build_object(
            'chain_type','secret','chain_id','secret:' || p_target_secret_id::text));
    end if;
    if p_source_event_id is not null then
        result := result || '[{"chain_type":"audit","chain_id":"audit"}]'::jsonb;
    end if;
    if p_entry_type in ('restore_test_completed','integrity_check_completed','ledger_verified','ledger_verification_failed') then
        result := result || '[{"chain_type":"restore_integrity","chain_id":"restore_integrity"}]'::jsonb;
    elsif p_entry_type in ('key_rotation_started','key_rotation_reencrypted','key_rotation_completed',
                          'key_rotation_aborted','signature_key_created','signature_key_activated','signature_key_retired') then
        result := result || '[{"chain_type":"key_rotation","chain_id":"key_rotation"}]'::jsonb;
    end if;
    return result;
end;
$$;

create function public.ledger_auxiliary_chain_scope_valid(p_chains jsonb)
returns boolean
language plpgsql
immutable
set search_path = pg_catalog, pg_temp
as $$
declare
    item jsonb;
    rank integer;
    previous_rank integer := -1;
begin
    if jsonb_typeof(p_chains) is distinct from 'array' then
        return false;
    end if;
    if jsonb_array_length(p_chains) > 3 then
        return false;
    end if;
    for item in select value from jsonb_array_elements(p_chains) loop
        if jsonb_typeof(item) is distinct from 'object' then
            return false;
        end if;
        if (select count(*) from jsonb_object_keys(item)) <> 2
            or jsonb_typeof(item->'chain_type') is distinct from 'string'
            or jsonb_typeof(item->'chain_id') is distinct from 'string' then
            return false;
        end if;
        case item->>'chain_type'
            when 'secret' then
                rank := 0;
                if item->>'chain_id' !~ '^secret:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' then
                    return false;
                end if;
            when 'audit' then
                rank := 1;
                if item->>'chain_id' <> 'audit' then return false; end if;
            when 'restore_integrity' then
                rank := 2;
                if item->>'chain_id' <> 'restore_integrity' then return false; end if;
            when 'key_rotation' then
                rank := 2;
                if item->>'chain_id' <> 'key_rotation' then return false; end if;
            else
                return false;
        end case;
        if rank <= previous_rank then return false; end if;
        previous_rank := rank;
    end loop;
    return true;
end;
$$;

-- Private structural check. p_expected_heads must be obtained by the future
-- common append implementation from locked database state, not client input.
-- jsonb has already normalized object ordering and duplicate object keys;
-- this function checks its semantic structure, not signed canonical bytes.
create function public.ledger_auxiliary_bundle_is_valid(
    p_bundle jsonb,
    p_global_entry_id uuid,
    p_global_sequence_no bigint,
    p_global_entry_hash bytea,
    p_signature_key_version integer,
    p_entry_type text,
    p_target_secret_id uuid,
    p_source_event_id uuid,
    p_activation_digest bytea,
    p_activation_prior_sequence_no bigint,
    p_expected_heads jsonb
)
returns boolean
language plpgsql
immutable
set search_path = pg_catalog, pg_temp
as $$
declare
    expected_chains jsonb;
    item jsonb;
    head jsonb;
    expected jsonb;
    position integer;
    head_sequence numeric;
    link_sequence numeric;
begin
    if p_global_entry_id is null or p_global_sequence_no is null
        or p_activation_prior_sequence_no is null or p_activation_prior_sequence_no < 0
        or p_global_sequence_no <= p_activation_prior_sequence_no
        or p_signature_key_version is null or p_signature_key_version <= 0
        or p_global_entry_id::text !~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
        or octet_length(p_global_entry_hash) is distinct from 32
        or octet_length(p_activation_digest) is distinct from 32
        or jsonb_typeof(p_bundle) is distinct from 'object'
        or jsonb_typeof(p_expected_heads) is distinct from 'array' then
        return false;
    end if;
    expected_chains := public.ledger_auxiliary_expected_chains(p_entry_type, p_target_secret_id, p_source_event_id);
    if expected_chains is null then return false; end if;

    if (select count(*) from jsonb_object_keys(p_bundle)) <> 8
        or p_bundle->'schema' is distinct from to_jsonb('mipsorcu.ledger.auxiliary.links.v1'::text)
        or p_bundle->'activation_digest' is distinct from to_jsonb(encode(p_activation_digest,'hex'))
        or p_bundle->'global_ledger_entry_id' is distinct from to_jsonb(p_global_entry_id::text)
        or p_bundle->'global_sequence_no' is distinct from to_jsonb(p_global_sequence_no)
        or p_bundle->>'global_sequence_no' !~ '^[1-9][0-9]*$'
        or p_bundle->'global_entry_hash' is distinct from to_jsonb(encode(p_global_entry_hash,'hex'))
        or p_bundle->'signature_key_version' is distinct from to_jsonb(p_signature_key_version)
        or p_bundle->>'signature_key_version' !~ '^[1-9][0-9]*$'
        or jsonb_typeof(p_bundle->'signature') is distinct from 'string'
        or p_bundle->>'signature' !~ '^[0-9a-f]{128}$'
        or jsonb_typeof(p_bundle->'chain_links') is distinct from 'array' then
        return false;
    end if;
    if jsonb_array_length(p_bundle->'chain_links') <> jsonb_array_length(expected_chains)
        or jsonb_array_length(p_expected_heads) <> jsonb_array_length(expected_chains) then
        return false;
    end if;

    for position in 0..jsonb_array_length(expected_chains)-1 loop
        expected := expected_chains->position;
        item := p_bundle->'chain_links'->position;
        head := p_expected_heads->position;
        if jsonb_typeof(item) is distinct from 'object' or jsonb_typeof(head) is distinct from 'object' then
            return false;
        end if;
        if (select count(*) from jsonb_object_keys(item)) <> 4
            or (select count(*) from jsonb_object_keys(head)) <> 4
            or item->'chain_type' is distinct from expected->'chain_type'
            or item->'chain_id' is distinct from expected->'chain_id'
            or head->'chain_type' is distinct from expected->'chain_type'
            or head->'chain_id' is distinct from expected->'chain_id'
            or jsonb_typeof(item->'chain_sequence_no') is distinct from 'number'
            or item->>'chain_sequence_no' !~ '^[1-9][0-9]{0,18}$'
            or jsonb_typeof(head->'last_sequence_no') is distinct from 'number'
            or head->>'last_sequence_no' !~ '^(0|[1-9][0-9]{0,18})$'
            or jsonb_typeof(item->'chain_previous_entry_hash') is distinct from 'string'
            or item->>'chain_previous_entry_hash' !~ '^[0-9a-f]{64}$'
            or jsonb_typeof(head->'last_global_entry_hash') is distinct from 'string'
            or head->>'last_global_entry_hash' !~ '^[0-9a-f]{64}$'
            or item->'chain_previous_entry_hash' is distinct from head->'last_global_entry_hash' then
            return false;
        end if;
        head_sequence := (head->>'last_sequence_no')::numeric;
        link_sequence := (item->>'chain_sequence_no')::numeric;
        if link_sequence <> head_sequence + 1
            or link_sequence > (p_global_sequence_no - p_activation_prior_sequence_no)::numeric
            or (head_sequence = 0 and head->>'last_global_entry_hash' <> repeat('0',64)) then
            return false;
        end if;
    end loop;
    return true;
end;
$$;

comment on function public.ledger_auxiliary_bundle_is_valid(jsonb,uuid,bigint,bytea,integer,text,uuid,uuid,bytea,bigint,jsonb) is
    'Private structural and expected-head verifier. No cryptographic verification or authorization. Expected heads must be independently obtained under the future common append lock.';

-- Read-only preparation interface, intentionally not executable by runtime
-- roles in this migration. STABLE gives all reads the same statement snapshot.
create function public.rpc_auxiliary_ledger_head_snapshot(p_chain_ids jsonb)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
    global_head public.ledger_chain_state%rowtype;
    activation public.ledger_auxiliary_activation%rowtype;
    item jsonb;
    head public.ledger_auxiliary_chain_heads%rowtype;
    heads jsonb := '[]'::jsonb;
    activation_document jsonb := 'null'::jsonb;
begin
    if not public.ledger_auxiliary_chain_scope_valid(p_chain_ids) then
        raise exception 'invalid_auxiliary_chain_scope' using errcode = '22023';
    end if;
    select * into strict global_head from public.ledger_chain_state where chain_id = 'global';
    if global_head.last_sequence_no = 0 and global_head.last_entry_hash <> decode(repeat('00',32),'hex') then
        raise exception 'invalid_auxiliary_global_head' using errcode = '22023';
    end if;
    select * into activation from public.ledger_auxiliary_activation;
    if found then
        if activation.prior_global_sequence_no > global_head.last_sequence_no then
            raise exception 'invalid_auxiliary_activation_boundary' using errcode = '22023';
        end if;
        activation_document := jsonb_build_object(
            'schema','mipsorcu.ledger.auxiliary.activation.v1',
            'prior_global_sequence_no',activation.prior_global_sequence_no,
            'prior_global_entry_hash',encode(activation.prior_global_entry_hash,'hex'),
            'signature_key_version',activation.signature_key_version,
            'activation_digest',encode(activation.activation_digest,'hex'),
            'signature',encode(activation.signature,'hex'));
        for item in select value from jsonb_array_elements(p_chain_ids) loop
            select * into head from public.ledger_auxiliary_chain_heads
            where activation_digest = activation.activation_digest
              and chain_type = item->>'chain_type' and chain_id = item->>'chain_id';
            if found then
                if head.last_sequence_no > global_head.last_sequence_no - activation.prior_global_sequence_no then
                    raise exception 'invalid_auxiliary_chain_head' using errcode = '22023';
                end if;
                heads := heads || jsonb_build_array(item || jsonb_build_object(
                    'last_sequence_no',head.last_sequence_no,
                    'last_global_entry_hash',encode(head.last_global_entry_hash,'hex')));
            else
                -- A missing head is explicitly represented as genesis, not an omitted row.
                heads := heads || jsonb_build_array(item || jsonb_build_object(
                    'last_sequence_no',0,'last_global_entry_hash',repeat('0',64)));
            end if;
        end loop;
    end if;
    return jsonb_build_object(
        'global_head',jsonb_build_object('last_sequence_no',global_head.last_sequence_no,
                                        'last_entry_hash',encode(global_head.last_entry_hash,'hex')),
        'requested_chains',p_chain_ids,
        'activation',activation_document,
        'heads',heads);
end;
$$;

revoke all on function public.ledger_auxiliary_expected_chains(text,uuid,uuid)
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.ledger_auxiliary_chain_scope_valid(jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.ledger_auxiliary_bundle_is_valid(jsonb,uuid,bigint,bytea,integer,text,uuid,uuid,bytea,bigint,jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.rpc_auxiliary_ledger_head_snapshot(jsonb)
from public, anon, authenticated, service_role, mipsorcu_auditor;
