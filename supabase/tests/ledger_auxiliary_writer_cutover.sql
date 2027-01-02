begin;

\ir _support/common.psql

select no_plan();

select is(
    (select count(*)::integer from pg_proc p join pg_namespace n on n.oid=p.pronamespace
     where n.nspname='public' and p.proname in (
         'rpc_append_ledger_entry','rpc_append_ledger_entry_from_jsonb','rpc_append_audit_event_with_ledger',
         'rpc_create_ledger_signing_public_key_with_ledger','rpc_activate_ledger_signing_public_key_with_ledger',
         'rpc_retire_ledger_signing_public_key_with_ledger','rpc_scheduler_reconcile_verified',
         'rpc_write_secret_version','rpc_record_incident','rpc_apply_key_rotation_batch',
         'rpc_complete_key_rotation','rpc_apply_v02_key_rotation_batch','rpc_apply_envelope_migration_batch'
     )),13,'all 12 writer RPCs and JSON helper have exactly one effective signature'
);
select ok(
    not exists (
        select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
        where n.nspname='public' and p.proname in (
            'rpc_append_ledger_entry','rpc_append_ledger_entry_from_jsonb','rpc_append_audit_event_with_ledger',
            'rpc_create_ledger_signing_public_key_with_ledger','rpc_activate_ledger_signing_public_key_with_ledger',
            'rpc_retire_ledger_signing_public_key_with_ledger','rpc_scheduler_reconcile_verified',
            'rpc_write_secret_version','rpc_record_incident','rpc_apply_key_rotation_batch',
            'rpc_complete_key_rotation','rpc_apply_v02_key_rotation_batch','rpc_apply_envelope_migration_batch'
        ) and (has_function_privilege('anon',p.oid,'execute')
               or has_function_privilege('authenticated',p.oid,'execute')
               or has_function_privilege('mipsorcu_auditor',p.oid,'execute')
               or not has_function_privilege('service_role',p.oid,'execute'))
    ),'existing service-role writer ACL retained without additional runtime grants'
);

select ok(to_regprocedure('public.rpc_append_ledger_entry(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer)') is null,
    'old global public signature no longer exists as an overload');
select ok(to_regprocedure('public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer)') is null,
    'old scheduler public signature no longer exists as an overload');

select ok(not exists (
    select 1 from (values ('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) roles(role_name)
    cross join (values
        ('public.ledger_append_global_v1_private(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer)'),
        ('public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb)'),
        ('public.ledger_auxiliary_require_if_active()'),
        ('public.ledger_auxiliary_envelope_valid(jsonb)'),
        ('public.ledger_auxiliary_receipt_for_entry(uuid)')
    ) functions(signature)
    where has_function_privilege(role_name,signature,'execute')
), 'global core and auxiliary mutation helpers remain inaccessible');

select is((select count(*)::integer from public.ledger_auxiliary_activation),0,
    'migration does not automatically activate the auxiliary ledger');

select ok(public.ledger_auxiliary_envelope_valid(jsonb_build_object('bundle','{}'::jsonb,'bundle_digest',repeat('a',64))),
    'exact outer digest envelope shape is valid');
select ok(not public.ledger_auxiliary_envelope_valid(jsonb_build_object('bundle','{}'::jsonb,'bundle_digest',repeat('A',64))),
    'uppercase bundle digest rejected');
select ok(not public.ledger_auxiliary_envelope_valid(jsonb_build_object('bundle','{}'::jsonb,'bundle_digest',repeat('a',64),'extra',1)),
    'unknown envelope field rejected');

select throws_ok(
    $$select * from public.rpc_append_ledger_entry(
       '20000000-0000-4000-8000-000000000001',1,'secret_created','2026-04-08T12:00:01Z',
       '21000000-0000-4000-8000-000000000001','22000000-0000-4000-8000-000000000001',
       '550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440000',
       'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
       '{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}',
       1,decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex'),'sha3-256',
       decode(repeat('aa',64),'hex'),'ed25519',1,'{}')$$,
    '22023','auxiliary_ledger_inactive','new public writer rejects bundle while inactive');
select is((select count(*)::integer from public.ledger_entries),0,'bundle rejection leaves no global entry');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),0::bigint,
    'bundle rejection leaves global genesis head');

-- Existing older-data fixture with five versions (one beyond the retention
-- limit); entirely disposable encrypted-shape rows, no production data.
create temp table multi_initial as
select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000000001','encrypt_create',
    '550e8400-e29b-41d4-a716-446655440000','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:01Z',1,'aa','01');
insert into public.secret_versions(
    id,secret_id,version,ciphertext,encrypted_data_key,key_version,algorithm,classification,
    nonce_or_iv,aad_context,created_by_user_id,created_by_device_id,created_at
)
select ('66000000-0000-4000-8000-'||lpad(v::text,12,'0'))::uuid,
    '550e8400-e29b-41d4-a716-446655440000',v,decode(repeat('aa',32),'hex'),
    decode(repeat('bb',73),'hex'),1,'xchacha20-poly1305','confidential',
    decode(repeat(lpad(to_hex(v),2,'0'),24),'hex'),
    test_helpers.aad_context('550e8400-e29b-41d4-a716-446655440000',v,
        'f47ac10b-58cc-4372-a567-0e02b2c3d479','confidential',
        '2026-04-08T12:00:0'||v::text||'Z'),
    'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1',
    '2026-04-08T12:00:00Z'::timestamptz + make_interval(secs=>v)
from generate_series(5,2,-1) v;
update public.secrets set current_version_id='66000000-0000-4000-8000-000000000005'
where id='550e8400-e29b-41d4-a716-446655440000';

create temp table multi_purge_input as
select jsonb_build_array(
    test_helpers.ledger_entry_json(
      '20000000-0000-4000-8000-000000000001',1,'secret_version_created','2026-04-08T12:00:06Z',
      '00000000-0000-4000-8000-000000000006','22000000-0000-4000-8000-000000000001',
      '550e8400-e29b-41d4-a716-446655440000','66000000-0000-4000-8000-000000000006',
      'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
      '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":6}',
      repeat('00',32),repeat('11',32)),
    test_helpers.ledger_entry_json(
      '20000000-0000-4000-8000-000000000002',2,'secret_version_purged','2026-04-08T12:00:06Z',
      '00000000-0000-4000-8000-000000000006','22000000-0000-4000-8000-000000000002',
      '550e8400-e29b-41d4-a716-446655440000',(select secret_version_id::text from multi_initial),
      'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
      '{"key_version":1,"retention_limit":4,"version":1}',repeat('11',32),repeat('22',32)),
    test_helpers.ledger_entry_json(
      '20000000-0000-4000-8000-000000000003',3,'secret_version_purged','2026-04-08T12:00:06Z',
      '00000000-0000-4000-8000-000000000006','22000000-0000-4000-8000-000000000003',
      '550e8400-e29b-41d4-a716-446655440000','66000000-0000-4000-8000-000000000002',
      'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
      '{"key_version":1,"retention_limit":4,"version":2}',repeat('22',32),repeat('33',32))
) as entries;

create temp table multi_purge_result as
select * from public.rpc_write_secret_version(
    '00000000-0000-4000-8000-000000000006','encrypt_rotate',
    '550e8400-e29b-41d4-a716-446655440000','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    'confidential','sbc-device-1','2026-04-08T12:00:06Z',6,
    decode(repeat('aa',32),'hex'),decode(repeat('bb',73),'hex'),1,'xchacha20-poly1305',
    decode(repeat('06',24),'hex'),
    test_helpers.aad_context('550e8400-e29b-41d4-a716-446655440000',6,
        'f47ac10b-58cc-4372-a567-0e02b2c3d479','confidential','2026-04-08T12:00:06Z'),
    '66000000-0000-4000-8000-000000000006',(select entries from multi_purge_input)
);

select is((select version from multi_purge_result),6,'inactive multi-purge write succeeds using existing argument contract');
select is((select purged_version_ids from multi_purge_result),
    array[(select secret_version_id from multi_initial),'66000000-0000-4000-8000-000000000002'::uuid],
    'purge order agrees with signed version order even for backward inserted older rows');
select is((select array_agg((payload->>'version')::integer order by sequence_no)
    from public.ledger_entries),array[6,1,2],'global batch follows ordered signed entries');
select is((select count(*)::integer from public.secret_versions
    where secret_id='550e8400-e29b-41d4-a716-446655440000'),4,'existing four-generation retention remains');
select ok((select ledger_receipts is null from multi_purge_result),'inactive write receipt remains legacy with null supplemental field');
select is((select count(*)::integer from public.ledger_auxiliary_link_sets),0,'inactive write produces no auxiliary data');

select ok(has_function_privilege('service_role','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('anon','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('authenticated','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('mipsorcu_auditor','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute'),
 'writer snapshot read-only grant is limited to service_role');

select * from finish();
rollback;
