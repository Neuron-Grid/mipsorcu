-- ADR0052: explicit owner retirement only; no migration-time ACL change.
-- Preserve legacy read, write compatibility, and envelope migration.
-- No irreversible singleton, new write constraint, or key deletion.

create function public.rpc_key_rotation_retirement_snapshot(
    p_old_key_version integer,p_new_key_version integer,p_completion_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, pg_temp
as $$
declare
    v_head public.ledger_chain_state%rowtype;
    v_dependencies bigint;
    v_legacy bigint;
    v_failures bigint;
    v_inconsistent bigint;
    v_completion jsonb;
    v_activation text;
    v_other_old_grants bigint;
    v_remaining_grants bigint;
begin
    if p_old_key_version is null or p_old_key_version<=0
       or p_new_key_version is null or p_new_key_version<=0
       or p_old_key_version=p_new_key_version or p_completion_id is null then
        raise exception 'invalid_legacy_retirement_input' using errcode='22023';
    end if;
    select * into strict v_head from public.ledger_chain_state where chain_id='global';
    select count(*) filter(where sv.key_version=p_old_key_version or sv.kek_version=p_old_key_version),
           count(*) filter(where sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm='legacy-master-key-v1'),
           count(*) filter(where (case
                when sv.dek_wrap_algorithm is null or sv.dek_wrap_algorithm='legacy-master-key-v1'
                then sv.key_version>0 and octet_length(sv.encrypted_data_key)=73
                    and sv.wrapped_dek is null and sv.kek_version is null
                when sv.dek_wrap_algorithm='envvar-xchacha-v2'
                then sv.key_version>0 and sv.kek_version>0 and sv.key_version=sv.kek_version
                    and sv.encrypted_data_key is null and octet_length(sv.wrapped_dek)=72
                else false end) is not true)
    into v_dependencies,v_legacy,v_inconsistent from public.secret_versions sv;
    select count(*) into v_failures from public.envelope_migration_failures;
    select encode(activation_digest,'hex') into v_activation from public.ledger_auxiliary_activation;
    -- Bind a caller-selected exact completion, never arbitrarily select a
    -- previous success. The SBC verifies the full independently pinned chain.
    select jsonb_build_object('id',l.id::text,'sequence_no',l.sequence_no,
        'entry_hash',encode(l.entry_hash,'hex'),'request_id',l.request_id::text,
        'source_event_id',l.source_event_id::text)
    into v_completion from public.ledger_entries l
    join public.audit_events a on a.id=l.source_event_id and a.request_id=l.request_id
    where l.id=p_completion_id and l.entry_type='key_rotation_completed'
        and l.result='success' and l.error_code is null
        and l.target_secret_id is null and l.target_secret_version_id is null
        and l.actor_user_id is null and l.actor_device_id is null
        and l.payload=jsonb_build_object('old_key_version',p_old_key_version,
            'new_key_version',p_new_key_version,'remaining_count',0)
        and a.action='key_rotation_complete' and a.result='success'
        and a.key_version=p_new_key_version
        and a.metadata_json=l.payload||jsonb_build_object('source_event_at',l.source_event_at)
        and l.signature_algorithm='ed25519' and octet_length(l.signature)=64
        and l.sequence_no<=v_head.last_sequence_no;
    select count(*) into v_other_old_grants
    from (values('anon'),('authenticated'),('mipsorcu_auditor')) r(role_name)
    cross join (values('public.rpc_list_key_rotation_batch(integer,integer)'),
        ('public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)')) f(signature)
    where has_function_privilege(r.role_name,f.signature,'execute');
    select count(*) into v_remaining_grants from (values
        ('public.rpc_key_rotation_status(integer)'),
        ('public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)'),
        ('public.rpc_list_v02_key_rotation_batch(integer,integer)'),
        ('public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)'),
        ('public.rpc_envelope_migration_status(uuid)'),
        ('public.rpc_list_envelope_migration_batch(integer,uuid,boolean)'),
        ('public.rpc_apply_envelope_migration_batch(uuid,jsonb,jsonb,uuid,text,jsonb)'),
        ('public.rpc_sample_restore_test(integer)')
    ) f(signature) where has_function_privilege('service_role',f.signature,'execute');
    return jsonb_build_object('schema','mipsorcu.key-rotation.retirement-snapshot.v1',
        'global_head',jsonb_build_object('last_sequence_no',v_head.last_sequence_no,
            'last_entry_hash',encode(v_head.last_entry_hash,'hex')),
        'activation_digest',v_activation,'old_key_dependencies',v_dependencies,
        'legacy_rows',v_legacy,'migration_failures',v_failures,'inconsistent_rows',v_inconsistent,
        'completion',v_completion,
        'old_list_execute',has_function_privilege('service_role',
            'public.rpc_list_key_rotation_batch(integer,integer)','execute'),
        'old_apply_execute',has_function_privilege('service_role',
            'public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)','execute'),
        'other_old_execute_count',v_other_old_grants,'remaining_service_grants',v_remaining_grants);
end;
$$;
revoke all on function public.rpc_key_rotation_retirement_snapshot(integer,integer,uuid)
from public,anon,authenticated,service_role,mipsorcu_auditor;
grant execute on function public.rpc_key_rotation_retirement_snapshot(integer,integer,uuid) to service_role;

-- INVOKER and owner-only: runtime callers cannot execute REVOKE. The
-- trusted owner executes the exact independently verified SBC-signed plan.
-- The DB validates current evidence and key/plan representation, not Ed25519.
create function public.ledger_retire_legacy_rewrap(
    p_old_key_version integer,p_new_key_version integer,p_completion_id uuid,
    p_completion_sequence bigint,p_completion_hash bytea,p_expected_head_sequence bigint,
    p_expected_head_hash bytea,p_expected_activation_digest bytea,
    p_deployment_digest bytea,p_plan_digest bytea,p_signature_key_version integer,
    p_public_key bytea,p_signature bytea
)
returns jsonb
language plpgsql
set search_path = pg_catalog, pg_temp
as $$
declare
    v_head public.ledger_chain_state%rowtype;
    v_snapshot jsonb;
    v_after jsonb;
begin
    if p_old_key_version is null or p_old_key_version<=0 or p_new_key_version is null
        or p_new_key_version<=0 or p_old_key_version=p_new_key_version
        or p_completion_id is null or p_completion_sequence is null or p_completion_sequence<=0
        or p_expected_head_sequence is null or p_expected_head_sequence<p_completion_sequence
        or octet_length(p_completion_hash) is distinct from 32
        or octet_length(p_expected_head_hash) is distinct from 32
        or (p_expected_activation_digest is not null and octet_length(p_expected_activation_digest)<>32)
        or octet_length(p_deployment_digest) is distinct from 32
        or octet_length(p_plan_digest) is distinct from 32
        or p_signature_key_version is null or p_signature_key_version<=0
        or octet_length(p_public_key) is distinct from 32
        or octet_length(p_signature) is distinct from 64
        or current_setting('transaction_isolation')<>'read committed' then
        raise exception 'invalid_legacy_retirement_input' using errcode='22023';
    end if;
    -- Stop all old writers/clients before executing the owner plan. These
    -- locks protect the transaction, not future legacy-compatible SQL writes.
    lock table public.secret_versions in share mode nowait;
    lock table public.envelope_migration_failures in share mode nowait;
    select * into strict v_head from public.ledger_chain_state where chain_id='global' for update nowait;
    if v_head.last_sequence_no is distinct from p_expected_head_sequence
        or v_head.last_entry_hash is distinct from p_expected_head_hash
        or not exists(select 1 from public.ledger_entries
            where sequence_no=p_expected_head_sequence and entry_hash=p_expected_head_hash) then
        raise exception 'legacy_retirement_head_changed' using errcode='40001';
    end if;
    if not exists(select 1 from public.ledger_signing_public_keys
        where key_version=p_signature_key_version and algorithm='ed25519'
          and status='active' and public_key=p_public_key) then
        raise exception 'legacy_retirement_key_mismatch' using errcode='22023';
    end if;
    v_snapshot:=public.rpc_key_rotation_retirement_snapshot(p_old_key_version,p_new_key_version,p_completion_id);
    if v_snapshot->>'activation_digest' is distinct from encode(p_expected_activation_digest,'hex')
        or v_snapshot->'completion'->>'id' is distinct from p_completion_id::text
        or (v_snapshot->'completion'->>'sequence_no')::bigint is distinct from p_completion_sequence
        or v_snapshot->'completion'->>'entry_hash' is distinct from encode(p_completion_hash,'hex') then
        raise exception 'legacy_retirement_evidence_changed' using errcode='40001';
    end if;
    if (v_snapshot->>'old_key_dependencies')::bigint is distinct from 0::bigint
        or (v_snapshot->>'legacy_rows')::bigint is distinct from 0::bigint
        or (v_snapshot->>'migration_failures')::bigint is distinct from 0::bigint
        or (v_snapshot->>'inconsistent_rows')::bigint is distinct from 0::bigint then
        raise exception 'legacy_retirement_incomplete' using errcode='23514';
    end if;
    if v_snapshot->'old_list_execute' is distinct from 'true'::jsonb
        or v_snapshot->'old_apply_execute' is distinct from 'true'::jsonb
        or v_snapshot->'other_old_execute_count' is distinct from '0'::jsonb
        or v_snapshot->'remaining_service_grants' is distinct from '8'::jsonb then
        raise exception 'legacy_retirement_acl_changed' using errcode='23514';
    end if;
    revoke execute on function public.rpc_list_key_rotation_batch(integer,integer)
        from public,anon,authenticated,service_role,mipsorcu_auditor;
    revoke execute on function public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)
        from public,anon,authenticated,service_role,mipsorcu_auditor;
    v_after:=public.rpc_key_rotation_retirement_snapshot(p_old_key_version,p_new_key_version,p_completion_id);
    if v_after is distinct from
        (v_snapshot||jsonb_build_object('old_list_execute',false,'old_apply_execute',false)) then
        raise exception 'legacy_retirement_acl_changed' using errcode='23514';
    end if;
    return jsonb_build_object('schema','mipsorcu.key-rotation.retirement-receipt.v1',
        'retired',true,'plan_digest',encode(p_plan_digest,'hex'),'snapshot',v_after);
end;
$$;
revoke all on function public.ledger_retire_legacy_rewrap(integer,integer,uuid,bigint,bytea,bigint,bytea,bytea,bytea,bytea,integer,bytea,bytea)
from public,anon,authenticated,service_role,mipsorcu_auditor;
-- No new owner grant: function owner retains implicit privileges.
