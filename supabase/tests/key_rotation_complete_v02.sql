begin;

\ir _support/common.psql

select no_plan();
select lives_ok($$select * from public.rpc_register_ledger_signing_public_key(
    1,decode(repeat('11',32),'hex'))$$,'synthetic signing key registered');

-- All modifications in this file are rollback-only fixture preparations.
-- The deliberately inconsistent historic rows are not a deployment procedure.
create temp table old_legacy as
select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000001701','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440701','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','01');
create temp table other_legacy as
select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000001702','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440702','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','02',p_key_version=>3);
create temp table other_v02 as
select * from test_helpers.write_secret_version_v02_fixture(
    '00000000-0000-4000-8000-000000001703','encrypt_create',
    '950e8400-e29b-41d4-a716-446655440703','f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z',1,'ab','03',p_kek_version=>2);

insert into public.envelope_migration_failures (
    secret_version_id,secret_id,version,key_version,error_code
)
select sv.id,sv.secret_id,sv.version,sv.key_version,'legacy_decrypt_failed'
from public.secret_versions sv
where sv.id in (select secret_version_id from old_legacy union all
                select secret_version_id from other_legacy);

create temp table completion_entry as
select test_helpers.key_rotation_completion_entry(
    '00000000-0000-4000-8000-000000001704',1,
    '00000000-0000-4000-8000-000000001705','00000000-0000-4000-8000-000000001706',
    1,2,repeat('00',32),repeat('01',32)) as entry;

create function test_helpers.complete_fixture(p_entry jsonb)
returns bigint language sql as $$
    select remaining_count from public.rpc_complete_key_rotation(
        '00000000-0000-4000-8000-000000001705',1,2,
        '00000000-0000-4000-8000-000000001706','2026-04-08T12:02:00Z',p_entry);
$$;

select is((select p.pronargdefaults from pg_proc p
    where p.oid='public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)'::regprocedure),
    0::smallint,'completion has no optional RPC parameters');
select ok(has_function_privilege('service_role',
    'public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)','execute')
  and not has_function_privilege('anon',
    'public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)','execute')
  and not has_function_privilege('authenticated',
    'public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)','execute')
  and not has_function_privilege('mipsorcu_auditor',
    'public.rpc_complete_key_rotation(uuid,integer,integer,uuid,text,jsonb)','execute'),
    'service-role-only completion grant preserved');

select is((select remaining_count from public.rpc_key_rotation_status(1)),1::bigint,
    'failed old-key migration still counts exactly once');
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_incomplete','failed legacy migration cannot permit completion');

-- The completed migration would clear its old row marker; prepare that
-- post-migration state synthetically, without exercising any real key.
delete from public.envelope_migration_failures
where secret_version_id=(select secret_version_id from old_legacy);
update public.secret_versions set dek_wrap_algorithm='envvar-xchacha-v2',
    encrypted_data_key=null,wrapped_dek=decode(repeat('66',72),'hex'),key_version=1,kek_version=1
where id=(select secret_version_id from old_legacy);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_incomplete','old KEK v0.2 dependency rejects completion');
update public.secret_versions set key_version=2,kek_version=2
where id=(select secret_version_id from old_legacy);

-- Other-version inconsistencies cannot be hidden by an old dependency count of zero.
update public.secret_versions set key_version=4
where id=(select secret_version_id from other_v02);
select is((select remaining_count from public.rpc_key_rotation_status(1)),0::bigint,
    'old key count alone does not see another-version inconsistency');
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','other-version key/KEK mismatch rejects');
update public.secret_versions set key_version=2
where id=(select secret_version_id from other_v02);

update public.secret_versions set wrapped_dek=decode(repeat('66',73),'hex')
where id=(select secret_version_id from other_v02);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','unsupported v0.2 wrapped length rejects');
update public.secret_versions set wrapped_dek=decode(repeat('66',72),'hex')
where id=(select secret_version_id from other_v02);

update public.secret_versions set encrypted_data_key=decode(repeat('66',73),'hex')
where id=(select secret_version_id from other_v02);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','mixed envelope fields reject');
update public.secret_versions set encrypted_data_key=null
where id=(select secret_version_id from other_v02);

update public.secret_versions set wrapped_dek=decode(repeat('66',72),'hex'),kek_version=3
where id=(select secret_version_id from other_legacy);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','legacy row with v0.2 fields rejects');
update public.secret_versions set wrapped_dek=null,kek_version=null
where id=(select secret_version_id from other_legacy);

-- Existing constraints prevent several invalid states. Relax those
-- constraints inside this test transaction only to model historical data
-- and verify the complete RPC's independent fail-closed check.
alter table public.secret_versions drop constraint secret_versions_envelope_v02_required;
alter table public.secret_versions drop constraint secret_versions_legacy_encrypted_data_key_required;
alter table public.secret_versions drop constraint secret_versions_dek_wrap_algorithm_check;
update public.secret_versions set wrapped_dek=null
where id=(select secret_version_id from other_v02);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','missing wrapped DEK rejects');
update public.secret_versions set wrapped_dek=decode(repeat('66',72),'hex'),kek_version=null
where id=(select secret_version_id from other_v02);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','missing KEK version rejects');
update public.secret_versions set kek_version=2
where id=(select secret_version_id from other_v02);

update public.secret_versions set encrypted_data_key=null
where id=(select secret_version_id from other_legacy);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','missing legacy encrypted DEK rejects');
update public.secret_versions set encrypted_data_key=decode(repeat('66',73),'hex'),
    dek_wrap_algorithm='unknown-fixture'
where id=(select secret_version_id from other_legacy);
select throws_ok($$select test_helpers.complete_fixture((select entry from completion_entry))$$,
    '23514','key_rotation_envelope_inconsistent','unknown wrap algorithm rejects');
update public.secret_versions set dek_wrap_algorithm='legacy-master-key-v1'
where id=(select secret_version_id from other_legacy);

select throws_ok($$select test_helpers.complete_fixture((select entry - 'p_payload' from completion_entry))$$,
    '22023','invalid_rpc_input','missing signed payload rejects');
select is((select count(*)::integer from public.audit_events
    where request_id='00000000-0000-4000-8000-000000001705'),0,
    'no failed completion adds success audit');
select is((select count(*)::integer from public.ledger_entries),0,
    'no failed completion adds ledger entry');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),
    0::bigint,'no failed completion advances head');

select is((select count(*)::integer from public.envelope_migration_failures),1,
    'another-version failure marker remains present');
select is(test_helpers.complete_fixture((select entry from completion_entry)),0::bigint,
    'valid rows and no old key dependency permit signed completion despite unrelated migration marker');
select is((select count(*)::integer from public.ledger_entries l join public.audit_events a
    on a.id=l.source_event_id where l.request_id='00000000-0000-4000-8000-000000001705'
    and l.entry_type='key_rotation_completed' and a.action='key_rotation_complete'),1,
    'completion commits matching signed ledger and success audit exactly once');
select is((select count(*)::integer from public.envelope_migration_failures),1,
    'completion does not delete another-version migration marker');

select * from finish();
rollback;
