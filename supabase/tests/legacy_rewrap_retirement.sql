begin;
\ir _support/common.psql
select no_plan();

select ok(has_function_privilege('service_role','public.rpc_list_key_rotation_batch(integer,integer)','execute')
    and has_function_privilege('service_role','public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)','execute'),
    'migration alone does not revoke old runtime privileges');
select ok(not exists(select 1 from (values('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) r(role_name)
    where has_function_privilege(r.role_name,
        'public.ledger_retire_legacy_rewrap(integer,integer,uuid,bigint,bytea,bigint,bytea,bytea,bytea,bytea,integer,bytea,bytea)','execute')),
    'only owner may execute retirement');
select ok(has_function_privilege('service_role','public.rpc_key_rotation_retirement_snapshot(integer,integer,uuid)','execute')
    and not exists(select 1 from (values('anon'),('authenticated'),('mipsorcu_auditor')) r(role_name)
    where has_function_privilege(r.role_name,'public.rpc_key_rotation_retirement_snapshot(integer,integer,uuid)','execute')),
    'only existing operator service role gets metadata read RPC');
select lives_ok($$select * from public.rpc_register_ledger_signing_public_key(
    1,decode(repeat('11',32),'hex'))$$,'synthetic signing key registered');

create temp table v02_row as select * from test_helpers.write_secret_version_v02_fixture(
    '00000000-0000-4000-8000-000000001721','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440721','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','01',p_kek_version=>2);
select lives_ok($$select * from public.rpc_complete_key_rotation(
    '00000000-0000-4000-8000-000000001722',1,2,
    '00000000-0000-4000-8000-000000001723','2026-04-08T12:02:00Z',
    test_helpers.key_rotation_completion_entry(
        '00000000-0000-4000-8000-000000001724',1,
        '00000000-0000-4000-8000-000000001722','00000000-0000-4000-8000-000000001723',
        1,2,repeat('00',32),repeat('11',32)))$$,
    'synthetic signed completion established');

-- Test-only structural owner plan; real Ed25519 plan verification belongs
-- to the independently tested SBC CLI and actual isolated qualification.
create function test_helpers.retire_legacy_fixture(
    p_completion_id uuid default '00000000-0000-4000-8000-000000001724',
    p_head_hash text default repeat('11',32),
    p_key text default repeat('11',32)
)
returns jsonb language sql as $$
    select public.ledger_retire_legacy_rewrap(1,2,p_completion_id,
        1,decode(repeat('11',32),'hex'),1,decode(p_head_hash,'hex'),null,
        decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),
        1,decode(p_key,'hex'),decode(repeat('44',64),'hex'));
$$;
set local role service_role;
select is(public.rpc_key_rotation_retirement_snapshot(1,2,
    '00000000-0000-4000-8000-000000001724')->'completion'->>'id',
    '00000000-0000-4000-8000-000000001724','operator reads exact selected completion');
select throws_ok($$select public.ledger_retire_legacy_rewrap(1,2,
    '00000000-0000-4000-8000-000000001724',1,decode(repeat('11',32),'hex'),
    1,decode(repeat('11',32),'hex'),null,decode(repeat('22',32),'hex'),
    decode(repeat('33',32),'hex'),1,decode(repeat('11',32),'hex'),decode(repeat('44',64),'hex'))$$,
    '42501','permission denied for function ledger_retire_legacy_rewrap','runtime cannot execute owner plan');
reset role;
select throws_ok($$select test_helpers.retire_legacy_fixture(p_head_hash=>repeat('99',32))$$,
    '40001','legacy_retirement_head_changed','stale head plan rejects');
select throws_ok($$select test_helpers.retire_legacy_fixture(p_key=>repeat('99',32))$$,
    '22023','legacy_retirement_key_mismatch','wrong active key rejects');
select throws_ok($$select test_helpers.retire_legacy_fixture(
    '00000000-0000-4000-8000-000000001725')$$,
    '40001','legacy_retirement_evidence_changed','unbound completion rejects');

-- A new other-key legacy row can still appear before explicit cutover.
create temp table legacy_row as select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000001726','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440726','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','02',p_key_version=>3);
select is(public.rpc_key_rotation_retirement_snapshot(1,2,
    '00000000-0000-4000-8000-000000001724')->>'old_key_dependencies','0',
    'old key count alone does not establish all-legacy zero');
select throws_ok($$select test_helpers.retire_legacy_fixture()$$,
    '23514','legacy_retirement_incomplete','another-key legacy row prevents qualified retirement');
insert into public.envelope_migration_failures(secret_version_id,secret_id,version,key_version,error_code)
select sv.id,sv.secret_id,sv.version,sv.key_version,'legacy_decrypt_failed'
from public.secret_versions sv join legacy_row r on r.secret_version_id=sv.id;
select is(public.rpc_key_rotation_retirement_snapshot(1,2,
    '00000000-0000-4000-8000-000000001724')->>'migration_failures','1',
    'failed legacy row is represented in retirement counts');
select throws_ok($$select test_helpers.retire_legacy_fixture()$$,
    '23514','legacy_retirement_incomplete','failed migration prevents retirement');
delete from public.envelope_migration_failures where secret_version_id=(select secret_version_id from legacy_row);
update public.secret_versions set dek_wrap_algorithm='envvar-xchacha-v2',encrypted_data_key=null,
    wrapped_dek=decode(repeat('66',72),'hex'),kek_version=3,key_version=3
where id=(select secret_version_id from legacy_row);

update public.secret_versions set key_version=4 where id=(select secret_version_id from legacy_row);
select throws_ok($$select test_helpers.retire_legacy_fixture()$$,
    '23514','legacy_retirement_incomplete','other-version internal inconsistency prevents retirement');
update public.secret_versions set key_version=3 where id=(select secret_version_id from legacy_row);

select ok(has_function_privilege('service_role','public.rpc_list_key_rotation_batch(integer,integer)','execute')
    and has_function_privilege('service_role','public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)','execute'),
    'all rejected owner plans preserve old privileges');

-- Deliberately create a residual grant in the disposable test transaction.
grant execute on function public.rpc_list_key_rotation_batch(integer,integer) to authenticated;
select throws_ok($$select test_helpers.retire_legacy_fixture()$$,
    '23514','legacy_retirement_acl_changed','unexpected pre-existing non-service grant rejects');
revoke execute on function public.rpc_list_key_rotation_batch(integer,integer) from authenticated;

create temp table retired as select test_helpers.retire_legacy_fixture() as receipt;
select is((select receipt->>'retired' from retired),'true','exact owner structural plan retires once');
select is((select receipt->>'plan_digest' from retired),repeat('33',32),'receipt binds plan digest');
select ok(not exists(select 1 from (values('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) r(role_name)
    cross join (values('public.rpc_list_key_rotation_batch(integer,integer)'),
      ('public.rpc_apply_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)')) f(signature)
    where has_function_privilege(r.role_name,f.signature,'execute')),
    'effective runtime grants removed for both exact old RPCs');
select is((select receipt->'snapshot'->>'remaining_service_grants' from retired),'8',
    'all continuing migration/v0.2/restore/rotation grants preserved');
select throws_ok($$select test_helpers.retire_legacy_fixture()$$,
    '23514','legacy_retirement_acl_changed','already retired plans cannot be replayed');

set local role service_role;
select throws_ok($$select * from public.rpc_list_key_rotation_batch(1,10)$$,
    '42501','permission denied for function rpc_list_key_rotation_batch','service-role old list denied');
select throws_ok($$select * from public.rpc_apply_key_rotation_batch(
    '00000000-0000-4000-8000-000000001727',1,2,'[]'::jsonb)$$,
    '42501','permission denied for function rpc_apply_key_rotation_batch','service-role old apply denied');
select lives_ok($$select * from public.rpc_list_v02_key_rotation_batch(2,10)$$,
    'v0.2 list still available');
select lives_ok($$select * from public.rpc_list_envelope_migration_batch(10,null,false)$$,
    'legacy migration list still available');
reset role;

-- Formal minimal contract retains the old SQL write compatibility branch
-- under DB owner trust. Do not mistake ACL retirement for a permanent
-- database constraint guaranteeing that no legacy can ever be introduced.
select lives_ok($$select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000001728','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440728','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','03')$$,'formal DB legacy write compatibility remains');
set local role service_role;
select is((select count(*)::integer from public.rpc_list_envelope_migration_batch(10,null,false)),1,
    'retained migration can see compatible historical legacy row');
reset role;
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),
    1::bigint,'retirement ACL operation does not fabricate ledger history');

select * from finish();
rollback;
