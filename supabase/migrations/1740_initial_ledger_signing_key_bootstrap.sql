-- ADR-0054: the initial key, its two audit events and its first two global v1
-- entries commit together. The SBC supplies canonical payload/hash/signature;
-- PostgreSQL independently checks the fixed contract and persists it. This
-- does not introduce SQL cryptographic signature or hash generation.
create function public.ledger_bootstrap_lifecycle_record_is_valid(
    p_record jsonb, p_key_version integer, p_fingerprint text,
    p_action text, p_timestamp_key text, p_sequence bigint, p_previous_hash text
)
returns boolean language plpgsql stable
set search_path = public, pg_temp
as $$
declare
    v_keys text[] := array['p_audit_event_id','p_request_id','p_actor_user_id','p_actor_device_id',
        'p_action','p_target_secret_id','p_result','p_key_version_audit','p_metadata_json',
        'p_ledger_entry_id','p_sequence_no','p_entry_type','p_source_event_at','p_source_event_id',
        'p_target_secret_version_id','p_error_code','p_payload','p_canonicalization_version',
        'p_previous_entry_hash','p_entry_hash','p_hash_algorithm','p_signature',
        'p_signature_algorithm','p_signature_key_version'];
    v_key text;
    v_value text;
    v_payload jsonb;
begin
    if jsonb_typeof(p_record) is distinct from 'object'
        or not (p_record ?& v_keys)
        or (p_record - v_keys) <> '{}'::jsonb then return false; end if;
    foreach v_key in array array['p_actor_user_id','p_actor_device_id','p_target_secret_id',
        'p_target_secret_version_id','p_key_version_audit','p_error_code'] loop
        if p_record->v_key is distinct from 'null'::jsonb then return false; end if;
    end loop;
    foreach v_key in array array['p_audit_event_id','p_request_id','p_ledger_entry_id','p_source_event_id'] loop
        v_value := p_record->>v_key;
        if jsonb_typeof(p_record->v_key) is distinct from 'string'
            or v_value is null or v_value <> v_value::uuid::text then return false; end if;
    end loop;
    if p_record->>'p_source_event_id' is distinct from p_record->>'p_audit_event_id'
        or p_record->'p_action' is distinct from to_jsonb(p_action)
        or p_record->'p_entry_type' is distinct from to_jsonb(p_action)
        or p_record->'p_result' is distinct from '"success"'::jsonb
        or p_record->'p_sequence_no' is distinct from to_jsonb(p_sequence)
        or p_record->'p_canonicalization_version' is distinct from '1'::jsonb
        or p_record->'p_signature_key_version' is distinct from to_jsonb(p_key_version)
        or p_record->'p_hash_algorithm' is distinct from '"sha3-256"'::jsonb
        or p_record->'p_signature_algorithm' is distinct from '"ed25519"'::jsonb
        or p_record->'p_previous_entry_hash' is distinct from to_jsonb(p_previous_hash)
        or jsonb_typeof(p_record->'p_entry_hash') is distinct from 'string'
        or left(p_record->>'p_entry_hash',2) is distinct from chr(92)||'x'
        or not coalesce(substr(p_record->>'p_entry_hash',3) ~ '^[0-9a-f]{64}$',false)
        or jsonb_typeof(p_record->'p_signature') is distinct from 'string'
        or left(p_record->>'p_signature',2) is distinct from chr(92)||'x'
        or not coalesce(substr(p_record->>'p_signature',3) ~ '^[0-9a-f]{128}$',false)
        or jsonb_typeof(p_record->'p_source_event_at') is distinct from 'string'
        or not coalesce(public.audit_metadata_source_event_at_is_valid(
            jsonb_build_object('source_event_at',p_record->>'p_source_event_at')),false)
    then return false; end if;
    -- Compare exact typed values; never canonicalize or generate the signed
    -- payload. Both the supplied audit metadata and payload are persisted.
    v_payload := p_record->'p_payload';
    return coalesce(jsonb_typeof(v_payload)='object'
        and v_payload ?& array['signature_key_version','public_key_fingerprint',p_timestamp_key]
        and (v_payload - array['signature_key_version','public_key_fingerprint',p_timestamp_key])='{}'::jsonb
        and v_payload->'signature_key_version'=to_jsonb(p_key_version)
        and v_payload->'public_key_fingerprint'=to_jsonb(p_fingerprint)
        and v_payload->p_timestamp_key=p_record->'p_source_event_at'
        and p_record->'p_metadata_json'=(v_payload||jsonb_build_object('source_event_at',p_record->'p_source_event_at'))
        and public.ledger_payload_schema_is_valid(p_action,v_payload),false);
exception when invalid_text_representation or numeric_value_out_of_range then
    return false;
end;
$$;
revoke all on function public.ledger_bootstrap_lifecycle_record_is_valid(jsonb,integer,text,text,text,bigint,text)
    from public, anon, authenticated, service_role, mipsorcu_auditor;

create function public.rpc_bootstrap_ledger_signing_public_key_with_ledger(
    p_key_version integer,
    p_public_key bytea,
    p_created jsonb,
    p_activated jsonb
)
returns table(out_key_version integer,out_public_key bytea,
    created_entry jsonb,activated_entry jsonb,replayed boolean)
language plpgsql security definer
set search_path = public, pg_temp
as $$
declare
    v_fingerprint text;
    v_created_at timestamptz;
    v_activated_at timestamptz;
    v_ids uuid[];
    v_existing_count bigint;
    v_audit_count bigint;
    v_replayed boolean;
    v_first record;
    v_second record;
    v_state public.ledger_chain_state%rowtype;
    v_registry public.ledger_signing_public_keys%rowtype;
begin
    if p_key_version is null or p_key_version<=0 or p_public_key is null
        or octet_length(p_public_key)<>32 then
        raise exception 'invalid_rpc_input' using errcode='22023';
    end if;
    v_fingerprint := public.ledger_signing_public_key_fingerprint(p_public_key);
    if not public.ledger_bootstrap_lifecycle_record_is_valid(p_created,p_key_version,v_fingerprint,
        'signature_key_created','created_at',1,chr(92)||'x'||repeat('00',32))
        or not public.ledger_bootstrap_lifecycle_record_is_valid(p_activated,p_key_version,v_fingerprint,
        'signature_key_activated','activated_at',2,p_created->>'p_entry_hash') then
        raise exception 'invalid_rpc_input' using errcode='22023';
    end if;
    v_created_at := (p_created->>'p_source_event_at')::timestamptz;
    v_activated_at := (p_activated->>'p_source_event_at')::timestamptz;
    v_ids := array[(p_created->>'p_audit_event_id')::uuid,(p_activated->>'p_audit_event_id')::uuid,
        (p_created->>'p_ledger_entry_id')::uuid,(p_activated->>'p_ledger_entry_id')::uuid,
        (p_created->>'p_request_id')::uuid,(p_activated->>'p_request_id')::uuid];
    if v_activated_at<v_created_at or (select count(distinct id) from unnest(v_ids) as ids(id))<>6 then
        raise exception 'invalid_rpc_input' using errcode='22023';
    end if;
    -- Same order as the former owner initialization check. The global row
    -- lock also serializes ordinary append and auxiliary activation.
    lock table public.ledger_signing_public_keys, public.ledger_chain_state,
        public.ledger_entries in share row exclusive mode;
    select * into strict v_state from public.ledger_chain_state where chain_id='global' for update;
    select count(*) into v_existing_count from public.ledger_entries where id in (v_ids[3],v_ids[4]);
    select count(*) into v_audit_count from public.audit_events where id in (v_ids[1],v_ids[2]);
    v_replayed := v_existing_count<>0 or v_audit_count<>0;
    if v_replayed then
        -- Exact historical replay comes before the empty-registry predicate.
        -- No missing part is recreated and a retired key is not reactivated.
        if v_existing_count<>2 or v_audit_count<>2 then
            raise exception 'ledger_bootstrap_conflict' using errcode='23505';
        end if;
        select * into v_registry from public.ledger_signing_public_keys k where k.key_version=p_key_version;
        if not found or v_registry.public_key is distinct from p_public_key
            or v_registry.algorithm is distinct from 'ed25519'
            or v_registry.status not in ('active','retired')
            or v_registry.created_at is distinct from v_created_at
            or v_registry.activated_at is distinct from v_activated_at then
            raise exception 'ledger_bootstrap_conflict' using errcode='23505';
        end if;
    else
        if exists(select 1 from public.ledger_signing_public_keys)
            or exists(select 1 from public.ledger_entries)
            or (select count(*) from public.ledger_chain_state)<>1
            or v_state.last_sequence_no<>0 or v_state.last_entry_hash<>decode(repeat('00',32),'hex')
            or exists(select 1 from public.ledger_auxiliary_activation) then
            raise exception 'ledger_bootstrap_not_empty' using errcode='23514';
        end if;
        insert into public.ledger_signing_public_keys(key_version,public_key,algorithm,status,created_at,activated_at)
        values(p_key_version,p_public_key,'ed25519','active',v_created_at,v_activated_at);
    end if;
    -- Existing RPCs enforce all-field equality for replay and ordinary
    -- append/audit constraints. Registering active above is visible only
    -- inside this transaction until both entries and audits commit.
    perform public.rpc_append_audit_event(v_ids[1],v_ids[5],null,null,
        p_created->>'p_action',null,'success',null,p_created->'p_metadata_json');
    select * into strict v_first from public.rpc_append_ledger_entry_from_jsonb(
        p_created - array['p_audit_event_id','p_action','p_key_version_audit','p_metadata_json']);
    perform public.rpc_append_audit_event(v_ids[2],v_ids[6],null,null,
        p_activated->>'p_action',null,'success',null,p_activated->'p_metadata_json');
    select * into strict v_second from public.rpc_append_ledger_entry_from_jsonb(
        p_activated - array['p_audit_event_id','p_action','p_key_version_audit','p_metadata_json']);
    if v_first.replayed is distinct from v_replayed or v_second.replayed is distinct from v_replayed
        or v_first.ledger_entry_id is distinct from v_ids[3] or v_second.ledger_entry_id is distinct from v_ids[4]
        or v_first.sequence_no is distinct from 1::bigint or v_second.sequence_no is distinct from 2::bigint
        or v_first.auxiliary_receipt is not null or v_second.auxiliary_receipt is not null then
        raise exception 'ledger_bootstrap_inconsistent_receipt' using errcode='23514';
    end if;
    return query select p_key_version,p_public_key,to_jsonb(v_first),to_jsonb(v_second),v_replayed;
exception when no_data_found or too_many_rows or invalid_text_representation or
    invalid_datetime_format or datetime_field_overflow or numeric_value_out_of_range then
    raise exception 'invalid_rpc_input' using errcode='22023';
end;
$$;
revoke all on function public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)
    from public, anon, authenticated, service_role, mipsorcu_auditor;
grant execute on function public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)
    to service_role;
comment on function public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)
    is 'ADR-0054 explicit first-key bootstrap: one transaction, two self-signed global v1 records, exact historical replay only.';
