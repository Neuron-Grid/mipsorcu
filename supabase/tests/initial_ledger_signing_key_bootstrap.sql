begin;

\ir _support/common.psql

select no_plan();

-- Synthetic structural evidence only; signing and signature verification belong
-- to the SBC. An intentional duplicate entry hash exercises transaction rollback.
create function test_helpers.bootstrap_record(
    p_sequence bigint,p_suffix text,p_action text,p_time text,
    p_audit uuid,p_ledger uuid,p_request uuid,p_previous text,p_hash text,p_key bytea)
returns jsonb language sql as $$
    select test_helpers.ledger_entry_json(
        p_ledger,p_sequence,p_action,p_time,p_request::text,p_audit::text,
        null,null,null,null,'success',null,
        jsonb_build_object('signature_key_version',1,
            'public_key_fingerprint',public.ledger_signing_public_key_fingerprint(p_key),
            p_suffix,p_time),p_previous,p_hash)
        || jsonb_build_object('p_audit_event_id',p_audit::text,'p_action',p_action,
            'p_key_version_audit',null,'p_metadata_json',
            jsonb_build_object('signature_key_version',1,
                'public_key_fingerprint',public.ledger_signing_public_key_fingerprint(p_key),
                p_suffix,p_time,'source_event_at',p_time));
$$;

create temp table bootstrap_fixture as
select decode(repeat('ab',32),'hex') as key,
    test_helpers.bootstrap_record(1,'created_at','signature_key_created',
        '2026-05-13T00:00:00Z','10000000-0000-4000-8000-000000000001',
        '20000000-0000-4000-8000-000000000001','30000000-0000-4000-8000-000000000001',
        repeat('00',32),repeat('11',32),decode(repeat('ab',32),'hex')) as created,
    test_helpers.bootstrap_record(2,'activated_at','signature_key_activated',
        '2026-05-13T00:01:00Z','10000000-0000-4000-8000-000000000002',
        '20000000-0000-4000-8000-000000000002','30000000-0000-4000-8000-000000000002',
        repeat('11',32),repeat('22',32),decode(repeat('ab',32),'hex')) as activated;

select ok(has_function_privilege('service_role',
    'public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)','execute'),
    'bootstrap is service_role callable');
select ok(not has_function_privilege('authenticated',
    'public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)','execute'),
    'authenticated cannot bootstrap');
select ok(not has_function_privilege('anon',
    'public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)','execute'),
    'anon cannot bootstrap');
select ok(not has_function_privilege('mipsorcu_auditor',
    'public.rpc_bootstrap_ledger_signing_public_key_with_ledger(integer,bytea,jsonb,jsonb)','execute'),
    'auditor cannot bootstrap');
select ok(not has_function_privilege('service_role',
    'public.rpc_register_ledger_signing_public_key(integer,bytea)','execute'),
    'legacy owner helper remains unavailable at runtime');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(2,f.key,f.created,f.activated) r$$,
    '22023','invalid_rpc_input','key version mismatch denied');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,
        f.activated||jsonb_build_object('p_previous_entry_hash',f.created->>'p_previous_entry_hash')) r$$,
    '22023','invalid_rpc_input','wrong second predecessor denied');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,
        f.created||jsonb_build_object('p_auxiliary_bundle',null),f.activated) r$$,
    '22023','invalid_rpc_input','unknown field denied');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,
        f.activated||jsonb_build_object('p_entry_hash',f.created->>'p_entry_hash')) r$$,
    '23505','ledger_entry_hash_conflict','second entry conflict rolls back all writes');
select is((select count(*) from public.ledger_signing_public_keys),0::bigint,'no registry after rollback');
select is((select count(*) from public.ledger_entries),0::bigint,'no ledger after rollback');
select is((select count(*) from public.audit_events where action in ('signature_key_created','signature_key_activated')),
    0::bigint,'no lifecycle audit after rollback');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),0::bigint,
    'head remains genesis');
create temp table first_receipt as select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,f.activated) r;
select is((select replayed from first_receipt),false,'first bootstrap never claims replay');
select is((select status from public.ledger_signing_public_keys where key_version=1),'active','initial key active');
select is((select count(*) from public.ledger_entries),2::bigint,'2 global entries');
select is((select count(*) from public.audit_events where action in ('signature_key_created','signature_key_activated')),
    2::bigint,'2 audit events');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),2::bigint,'head advances twice');
select is((select encode(last_entry_hash,'hex') from public.ledger_chain_state where chain_id='global'),
    repeat('22',32),'head exactly second entry');
select is((select replayed from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,f.activated) r),
    true,'exact replay accepted before empty check');
select is((select count(*) from public.ledger_entries),2::bigint,'replay adds no ledger entries');
select is((select count(*) from public.audit_events where action in ('signature_key_created','signature_key_activated')),
    2::bigint,'replay adds no audit events');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,
        f.created||jsonb_build_object('p_signature',chr(92)||'x'||repeat('bb',64)),f.activated) r$$,
    '23505','ledger_entry_id_conflict','same ID with altered contents rejected');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,
        f.activated||jsonb_build_object('p_ledger_entry_id','20000000-0000-4000-8000-000000000099')) r$$,
    '23505','ledger_bootstrap_conflict','partially present replay rejected');
select is((select count(*) from public.ledger_entries),2::bigint,'rejected replay adds no ledger entries');
select throws_ok($$select r.* from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,
        f.created||jsonb_build_object(
          'p_ledger_entry_id','20000000-0000-4000-8000-000000000011',
          'p_audit_event_id','10000000-0000-4000-8000-000000000011',
          'p_source_event_id','10000000-0000-4000-8000-000000000011',
          'p_request_id','30000000-0000-4000-8000-000000000011'),
        f.activated||jsonb_build_object(
          'p_ledger_entry_id','20000000-0000-4000-8000-000000000012',
          'p_audit_event_id','10000000-0000-4000-8000-000000000012',
          'p_source_event_id','10000000-0000-4000-8000-000000000012',
          'p_request_id','30000000-0000-4000-8000-000000000012')) r$$,
    '23514','ledger_bootstrap_not_empty','fresh IDs cannot reinitialize existing data');
select is((select count(*) from public.ledger_signing_public_keys),1::bigint,
    'fresh bootstrap rejection leaves registry unchanged');
select lives_ok($$select * from public.rpc_append_ledger_entry_from_jsonb(
    test_helpers.ledger_entry_json(
      '20000000-0000-4000-8000-000000000003',3,'audit_fallback_resent',
      '2026-05-13T00:02:00Z','30000000-0000-4000-8000-000000000003',
      null,null,null,null,null,'success',null,
      jsonb_build_object('duration_ms',1,'failed_count',0,'resent_count',1),
      repeat('22',32),repeat('33',32)))$$,
    'ordinary subsequent append preserves bootstrap history');
select is((select replayed from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,f.activated) r),
    true,'same historical request remains replayable after ordinary append');
select is((select (created_entry->>'chain_last_sequence_no')::bigint
    from bootstrap_fixture f cross join lateral
    public.rpc_bootstrap_ledger_signing_public_key_with_ledger(1,f.key,f.created,f.activated) r),
    3::bigint,'replay reports current head rather than moving head backwards');
select is((select count(*) from public.ledger_entries),3::bigint,'historical replay no growth');
select * from finish();
rollback;
