begin;
\ir _support/common.psql
select no_plan();

-- Synthetic DB receipt/identity only; Rust independently verifies the signed
-- chain and held process scope. No secret rows or SIEM calls are used.
select * from public.rpc_append_audit_event_with_ledger(
 '22000000-0000-4000-8000-000000000401','00000000-0000-4000-8000-000000000401',null,null,
 'restore_test',null,'success',null,
 '{"phase":"verify","sample_count":2,"trigger":"background","duration_ms":5,"source_event_at":"2026-04-01T05:00:01Z"}',
 '20000000-0000-4000-8000-000000000401',1,'restore_test_completed','2026-04-01T05:00:01Z',
 '22000000-0000-4000-8000-000000000401',null,null,
 '{"sample_count":2,"success_count":2,"failure_count":0,"trigger":"background","duration_ms":5}',1,
 decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
select * from public.rpc_append_audit_event_with_ledger(
 '22000000-0000-4000-8000-000000000402','00000000-0000-4000-8000-000000000402',null,null,
 'restore_test',null,'success',null,
 '{"phase":"verify","sample_count":0,"reason":"no_current_secret_versions","trigger":"background","duration_ms":4,"source_event_at":"2026-04-01T05:00:02Z"}',
 '20000000-0000-4000-8000-000000000402',2,'restore_test_completed','2026-04-01T05:00:02Z',
 '22000000-0000-4000-8000-000000000402',null,null,
 '{"sample_count":0,"success_count":0,"failure_count":0,"trigger":"background","duration_ms":4}',1,
 decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
select is(jsonb_array_length(public.rpc_scheduler_restore_reference('00000000-0000-4000-8000-000000000401')),1,'unique signed business result found');
select is(public.rpc_scheduler_restore_reference('00000000-0000-4000-8000-000000000401')->0->>'restore_sample_count','2','actual sampled count');
select is(public.rpc_scheduler_restore_reference('00000000-0000-4000-8000-000000000402')->0->>'restore_sample_count','0','empty is exact qualified business result, not backup success');
select is(public.rpc_scheduler_restore_reference('00000000-0000-4000-8000-000000000403'),'[]'::jsonb,'unknown request is not proof');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_restore_reference(uuid)','execute'),'service role only');
create function test_helpers.settle_restore_fixture(mode text) returns void language plpgsql as $$
declare
 owner uuid:='11111111-1111-4111-8111-111111111111';
 start_id uuid:=gen_random_uuid(); completion_id uuid:=gen_random_uuid(); reconciliation_id uuid:=gen_random_uuid();
 slot text:='2026-04-01T05:00:00Z'; started text:='2026-04-01T05:00:00Z'; completed text:='2026-04-01T05:00:03Z';
 identity jsonb:=jsonb_build_object('job_name','quarterly_restore_drill_reminder','scheduler_owner_id',owner::text,'scheduler_generation',1,'scheduled_at',slot);
 ref jsonb:=public.rpc_scheduler_restore_reference('00000000-0000-4000-8000-000000000401')->0;
 payload jsonb; new_payload jsonb;
begin
 if mode='too_early' then started:='2026-04-01T05:00:02Z'; end if;
 if not (public.rpc_acquire_scheduler_lock('quarterly_restore_drill_reminder',owner,slot::timestamptz,3600)->>'acquired')::boolean then raise exception 'fixture claim failed'; end if;
 perform public.rpc_append_audit_event(start_id,gen_random_uuid(),null,null,'scheduler_job_started',null,'success',null,
  identity||jsonb_build_object('started_at',started,'source_event_at',started));
 if mode='wrong_business' then ref:=ref||jsonb_build_object('restore_request_id',gen_random_uuid()::text); end if;
 if mode='wrong_count' then ref:=ref||jsonb_build_object('restore_sample_count',1); end if;
 payload:=identity||ref||jsonb_build_object('duration_ms',3000,'trigger','background','completion_ack_binding',repeat('98',32));
 if mode='legacy' then payload:=identity||jsonb_build_object('duration_ms',3000,'trigger','background'); end if;
 perform public.rpc_append_audit_event_with_ledger(completion_id,gen_random_uuid(),null,null,'scheduler_job_completed',null,'success',null,
  (payload-'trigger')||jsonb_build_object('started_at',started,'completed_at',completed,'source_event_at',completed,'result_summary',jsonb_build_object('reminder','quarterly_restore_drill_reminder')),
  gen_random_uuid(),3,'scheduler_job_completed',completed,completion_id,null,null,payload,1,
  decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
 if not public.rpc_release_scheduler_lock('quarterly_restore_drill_reminder',owner,1) then raise exception 'fixture release failed'; end if;
 new_payload:=identity||ref||jsonb_build_object('completion_ack_binding',repeat('98',32),'start_audit_event_id',start_id::text,'target_sequence_no',3,'reconciled_entry_hash',repeat('33',32));
 if mode='wrong_hash' then new_payload:=new_payload||jsonb_build_object('restore_ledger_entry_hash',repeat('ab',32)); end if;
 if mode='missing_reference' then new_payload:=new_payload-'restore_sample_count'; end if;
 perform public.rpc_scheduler_reconcile_verified(reconciliation_id,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
  new_payload||jsonb_build_object('source_event_at',completed),gen_random_uuid(),4,'scheduler_job_reconciled',completed,reconciliation_id,null,null,new_payload,1,
  decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
end;
$$;
select throws_ok($$select test_helpers.settle_restore_fixture('wrong_business')$$,'22023','invalid_rpc_input','wrong business request cannot settle');
select throws_ok($$select test_helpers.settle_restore_fixture('wrong_count')$$,'22023','invalid_rpc_input','different sample count cannot settle');
select throws_ok($$select test_helpers.settle_restore_fixture('too_early')$$,'22023','invalid_rpc_input','business result preceding start cannot settle');
select throws_ok($$select test_helpers.settle_restore_fixture('wrong_hash')$$,'22023','invalid_rpc_input','different signed result hash cannot settle');
select throws_ok($$select test_helpers.settle_restore_fixture('missing_reference')$$,'22023','invalid_rpc_input','partial result reference cannot settle');
select throws_ok($$select test_helpers.settle_restore_fixture('legacy')$$,'22023','invalid_rpc_input','old completion without ACK cannot settle');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),2::bigint,'rejected settlements leave chain unchanged');
select lives_ok($$select test_helpers.settle_restore_fixture('success')$$,'exact audited local restore-test result settles held run');
select is(public.rpc_scheduler_recovery_snapshot('quarterly_restore_drill_reminder')->'run'->>'status','completed','same held slot closed');
select is((select count(*) from public.ledger_entries where entry_type='restore_test_completed'),2::bigint,'no new sample-decrypt business result');
select is((select count(*) from public.ledger_entries where entry_type='scheduler_job_reconciled'),1::bigint,'one signed reconciliation');
select * from finish();
rollback;
