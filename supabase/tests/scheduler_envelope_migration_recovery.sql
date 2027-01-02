begin;
\ir _support/common.psql
select no_plan();

-- Disposable legacy row, opaque synthetic bytes, no real secrets.
create temp table migration_fixture as select * from test_helpers.write_secret_version_fixture(
 '00000000-0000-4000-8000-000000001801','encrypt_create',
 '550e8400-e29b-41d4-a716-446655441801','f47ac10b-58cc-4372-a567-0e02b2c3d479',
 '2026-04-07T12:00:00Z',1,'a1','11');
create temp table migration_linked_request as
select jsonb_build_array(jsonb_build_object('id',sv.id::text,'secret_id',sv.secret_id::text,'version',sv.version,'key_version',sv.key_version,
 'ciphertext','\x'||repeat('c1',32),'nonce_or_iv','\x'||repeat('22',24),'wrapped_dek','\x'||repeat('d1',72),
 'dek_wrap_algorithm','envvar-xchacha-v2','kek_version',1)) as rows,
 test_helpers.ledger_entry_json(
 '20000000-0000-4000-8000-000000001801',1,'envelope_migration_batch_completed','2026-04-08T04:00:01Z',
 '00000000-0000-4000-8000-000000001802','22000000-0000-4000-8000-000000001801',
 '', '', '', '', 'success', '',
 jsonb_build_object('batch_size',1,'success_count',1,'failure_count',0,'job_name','daily_envelope_lazy_migration',
 'scheduled_at','2026-04-08T04:00:00Z','scheduler_owner_id','11111111-1111-4111-8111-111111111111','scheduler_generation',1,'migration_batch_ordinal',1),
 repeat('00',32),repeat('11',32)) as entry
from public.secret_versions sv join migration_fixture f on sv.id=f.secret_version_id;

select throws_ok($$select * from public.rpc_apply_envelope_migration_batch(
 '00000000-0000-4000-8000-000000001802',(select rows from migration_linked_request),'[]'::jsonb,
 '22000000-0000-4000-8000-000000001801','2026-04-08T04:00:01Z',(select entry from migration_linked_request))$$,
 '22023','scheduler_recovery_changed','new linked batch requires claimed live lease');
select ok((public.rpc_acquire_scheduler_lock('daily_envelope_lazy_migration','11111111-1111-4111-8111-111111111111','2026-04-08T04:00:00Z',3600)->>'acquired')::boolean,'synthetic exact run claimed');
select public.rpc_append_audit_event('22000000-0000-4000-8000-000000001800','00000000-0000-4000-8000-000000001800',null,null,'scheduler_job_started',null,'success',null,
 '{"job_name":"daily_envelope_lazy_migration","scheduled_at":"2026-04-08T04:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1,"started_at":"2026-04-08T04:00:00Z","source_event_at":"2026-04-08T04:00:00Z"}');
select throws_ok($$select * from public.rpc_apply_envelope_migration_batch(
 '00000000-0000-4000-8000-000000001802',(select rows from migration_linked_request),'[]'::jsonb,
 '22000000-0000-4000-8000-000000001801','2026-04-08T04:00:01Z',
 (select jsonb_set(entry,'{p_payload,migration_batch_ordinal}','2') from migration_linked_request))$$,
 '22023','scheduler_recovery_changed','skipped ordinal rejected before mutation');
select throws_ok($$select * from public.rpc_apply_envelope_migration_batch(
 '00000000-0000-4000-8000-000000001802',(select rows from migration_linked_request),'[]'::jsonb,
 '22000000-0000-4000-8000-000000001801','2026-04-08T04:00:01Z',
 (select jsonb_set(entry,'{p_payload,scheduler_generation}','2') from migration_linked_request))$$,
 '22023','scheduler_recovery_changed','wrong fence rejected before mutation');
select is((select count(*) from public.ledger_entries),0::bigint,'rejected linked batches add no ledger');
select is((select count(*) from public.secret_versions sv join migration_fixture f on sv.id=f.secret_version_id where sv.encrypted_data_key is not null),1::bigint,'rejected linked batches leave legacy untouched');
select lives_ok($$select * from public.rpc_apply_envelope_migration_batch(
 '00000000-0000-4000-8000-000000001802',(select rows from migration_linked_request),'[]'::jsonb,
 '22000000-0000-4000-8000-000000001801','2026-04-08T04:00:01Z',(select entry from migration_linked_request))$$,
 'exact linked batch atomically commits data/audit/ledger');
select is((select count(*) from public.secret_versions sv join migration_fixture f on sv.id=f.secret_version_id where sv.dek_wrap_algorithm='envvar-xchacha-v2'),1::bigint,'actual synthetic row migrated');
select is((public.rpc_scheduler_migration_receipts('2026-04-08T04:00:00Z','11111111-1111-4111-8111-111111111111',1)->'rows'->0->>'entry_hash'),repeat('11',32),'read-only exact signed receipt');
select is((public.rpc_scheduler_migration_receipts('2026-04-08T04:00:00Z','11111111-1111-4111-8111-111111111111',2)->'rows'),'[]'::jsonb,'explicit empty workset is not automatically successful');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_migration_receipts(text,uuid,bigint)','execute'),'service-role-only exact receipt read');

create function test_helpers.settle_migration_fixture(mode text) returns void language plpgsql as $$
declare
 identity jsonb:='{"job_name":"daily_envelope_lazy_migration","scheduled_at":"2026-04-08T04:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1}'::jsonb;
 start_id uuid:='22000000-0000-4000-8000-000000001800'; completion_id uuid:=gen_random_uuid(); reconciliation_id uuid:=gen_random_uuid();
 completed text:='2026-04-08T04:00:03Z';
 manifest text:='mipsorcu-envelope-run-manifest-v1'||E'\n'||'daily_envelope_lazy_migration|2026-04-08T04:00:00Z|11111111-1111-4111-8111-111111111111|1|1|1|1|0'||E'\n'
    ||'1|1|20000000-0000-4000-8000-000000001801|'||repeat('11',32)||'|22000000-0000-4000-8000-000000001801|00000000-0000-4000-8000-000000001802|1|1|0'||E'\n';
 ref jsonb; payload jsonb; new_payload jsonb;
begin
 if mode='wrong_receipt' then manifest:=replace(manifest,repeat('11',32),repeat('ab',32)); end if;
 ref:=jsonb_build_object('migration_batch_count',1,'migration_selected_count',1,'migration_success_count',1,'migration_failure_count',0,'migration_batch_manifest',manifest,'migration_manifest_sha3',repeat('ba',32));
 payload:=identity||ref||jsonb_build_object('duration_ms',3000,'trigger','background','completion_ack_binding',repeat('98',32));
 if mode='legacy' then payload:=identity||jsonb_build_object('duration_ms',3000,'trigger','background'); end if;
 perform public.rpc_append_audit_event_with_ledger(completion_id,gen_random_uuid(),null,null,'scheduler_job_completed',null,'success',null,
  (payload-'trigger')||jsonb_build_object('started_at','2026-04-08T04:00:00Z','completed_at',completed,'source_event_at',completed,'result_summary',jsonb_build_object('batch_size',10,'max_batches',10)),
  gen_random_uuid(),2,'scheduler_job_completed',completed,completion_id,null,null,payload,1,
  decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
 if not public.rpc_release_scheduler_lock('daily_envelope_lazy_migration','11111111-1111-4111-8111-111111111111',1) then raise exception 'fixture release failed'; end if;
 new_payload:=identity||ref||jsonb_build_object('completion_ack_binding',repeat('98',32),'start_audit_event_id',start_id::text,'target_sequence_no',2,'reconciled_entry_hash',repeat('22',32));
 if mode='missing_manifest' then new_payload:=new_payload-'migration_batch_manifest'; end if;
 if mode='different_hash' then new_payload:=new_payload||jsonb_build_object('migration_manifest_sha3',repeat('cd',32)); end if;
 perform public.rpc_scheduler_reconcile_verified(reconciliation_id,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
  new_payload||jsonb_build_object('source_event_at',completed),gen_random_uuid(),3,'scheduler_job_reconciled',completed,reconciliation_id,null,null,new_payload,1,
  decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
end;
$$;
select throws_ok($$select test_helpers.settle_migration_fixture('wrong_receipt')$$,'22023','invalid_rpc_input','manifest must match independent business receipt');
select throws_ok($$select test_helpers.settle_migration_fixture('missing_manifest')$$,'22023','invalid_rpc_input','partial manifest fails closed');
select throws_ok($$select test_helpers.settle_migration_fixture('different_hash')$$,'22023','invalid_rpc_input','different signed SHA3 binding cannot settle');
select throws_ok($$select test_helpers.settle_migration_fixture('legacy')$$,'22023','invalid_rpc_input','legacy completion without ACK cannot settle');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),1::bigint,'rejected settlements roll back completion and settlement writes');
select lives_ok($$select test_helpers.settle_migration_fixture('success')$$,'matching historical bounded workset closes held run');
select is(public.rpc_scheduler_recovery_snapshot('daily_envelope_lazy_migration')->'run'->>'status','completed','exact held run closed');
select is((select count(*) from public.ledger_entries where entry_type='envelope_migration_batch_completed'),1::bigint,'no migration repeated for settlement');
select is((select count(*) from public.ledger_entries where entry_type='scheduler_job_reconciled'),1::bigint,'exactly one signed reconciliation');
select ok((select public.scheduler_migration_manifest_matches(payload,'2026-04-08T04:00:00Z',source_event_at,sequence_no,'{"batch_size":1,"max_batches":1}'::jsonb)
    from public.ledger_entries where entry_type='scheduler_job_completed'),'actual workset fits exact summary bounds');
select ok((select not public.scheduler_migration_manifest_matches(payload,'2026-04-08T04:00:00Z',source_event_at,sequence_no,'{"batch_size":0,"max_batches":1}'::jsonb)
    from public.ledger_entries where entry_type='scheduler_job_completed'),'invalid batch size cannot authorize settlement');
select ok((select not public.scheduler_migration_manifest_matches(payload,'2026-04-08T04:00:00Z',source_event_at,sequence_no,'{"batch_size":1,"max_batches":0}'::jsonb)
    from public.ledger_entries where entry_type='scheduler_job_completed'),'invalid workset count cap cannot authorize settlement');
select ok((select not public.scheduler_migration_manifest_matches(payload,'2026-04-08T04:00:00Z',source_event_at,sequence_no,'{"batch_size":1}'::jsonb)
    from public.ledger_entries where entry_type='scheduler_job_completed'),'incomplete body summary cannot authorize settlement');


-- Upper-bound canonical grammar and actual JSONB physical size check.
create temp table maximum_manifest as
select jsonb_build_object('job_name','daily_envelope_lazy_migration','scheduled_at','2026-04-08T04:00:00Z',
 'scheduler_owner_id','11111111-1111-4111-8111-111111111111','scheduler_generation',9223372036854775807,
 'completion_ack_binding',repeat('aa',32),'start_audit_event_id','22222222-2222-4222-8222-222222222222',
 'target_sequence_no',9223372036854775807,'reconciled_entry_hash',repeat('bb',32),
 'migration_batch_count',20,'migration_selected_count',20000,'migration_success_count',20000,'migration_failure_count',0,
 'migration_manifest_sha3',repeat('cc',32),
 'migration_batch_manifest','mipsorcu-envelope-run-manifest-v1'||E'\n'||'daily_envelope_lazy_migration|2026-04-08T04:00:00Z|11111111-1111-4111-8111-111111111111|9223372036854775807|20|20000|20000|0'||E'\n'||
 string_agg(concat_ws('|',n::text,(9223372036854775780+n::bigint)::text,
 '11111111-1111-4111-8111-'||lpad(n::text,12,'0'),repeat('ab',32),
 '22222222-2222-4222-8222-'||lpad(n::text,12,'0'),'33333333-3333-4333-8333-'||lpad(n::text,12,'0'),
 '1000','1000','0')||E'\n','' order by n)) as payload from generate_series(1,20) n;
select ok((select public.scheduler_migration_reference_is_valid(payload,true) from maximum_manifest),'maximum valid canonical 20-row manifest');
select ok((select pg_column_size(payload)<=8192 and public.ledger_payload_is_valid('scheduler_job_reconciled',payload) from maximum_manifest),'maximum manifest fits actual JSONB payload contract');
select ok((select not public.scheduler_migration_reference_is_valid(payload||jsonb_build_object('migration_batch_count',21),true) from maximum_manifest),'21 rows exceeds proof qualification');
select * from finish();
rollback;
