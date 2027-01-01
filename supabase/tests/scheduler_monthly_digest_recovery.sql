begin;
\ir _support/common.psql
select no_plan();

-- Disposable postcondition in a closed prior month and the actual business
-- audit/ledger pairing. Signatures are synthetic in pgTAP; Rust verifies them.
select * from public.rpc_append_audit_event_with_ledger(
 '22000000-0000-4000-8000-000000000301','00000000-0000-4000-8000-000000000301',null,null,
 'integrity_check',null,'success',null,
 '{"checked_secret_count":0,"checked_secret_version_count":0,"checked_audit_event_count":0,"violation_count":0,"duration_ms":9,"source_event_at":"2026-03-31T12:00:00Z"}',
 '20000000-0000-4000-8000-000000000301',1,'integrity_check_completed','2026-03-31T12:00:00Z',
 '22000000-0000-4000-8000-000000000301',null,null,
 '{"checked_secret_count":0,"checked_secret_version_count":0,"checked_audit_event_count":0,"violation_count":0,"duration_ms":9}',1,
 decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
select * from public.rpc_append_audit_event_with_ledger(
 '22000000-0000-4000-8000-000000000302','00000000-0000-4000-8000-000000000302',null,null,
 'monthly_digest_generate',null,'success',null,
 jsonb_build_object('target_year_month','2026-03','digest_hash',repeat('a',64),'start_sequence_no',1,'end_sequence_no',1,'entry_count',1,'signature_key_version',1,'source_event_at','2026-04-01T01:00:00Z'),
 '20000000-0000-4000-8000-000000000302',2,'monthly_digest','2026-04-01T01:00:00Z',
 '22000000-0000-4000-8000-000000000302',null,null,
 jsonb_build_object('target_year_month','2026-03','digest_hash',repeat('a',64),'start_sequence_no',1,'end_sequence_no',1,'entry_count',1,'sbc_signature',repeat('b',128)),1,
 decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
select is(jsonb_array_length(public.rpc_scheduler_monthly_digest_reference('2026-03')),1,'unique business reference observed');
select is(public.rpc_scheduler_monthly_digest_reference('2026-03')->0->>'digest_ledger_entry_id','20000000-0000-4000-8000-000000000302','exact business identity');
select is(public.rpc_scheduler_monthly_digest_reference('2026-02'),'[]'::jsonb,'missing month is not proof');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_monthly_digest_reference(text)','execute'),'reference service role only');

create function test_helpers.settle_digest_fixture(mode text) returns void language plpgsql as $$
declare
 owner uuid:='11111111-1111-4111-8111-111111111111';
 start_id uuid:=gen_random_uuid(); completion_id uuid:=gen_random_uuid(); reconciliation_id uuid:=gen_random_uuid();
 slot text:='2026-04-01T03:00:00Z'; started text:='2026-04-01T03:00:01Z'; completed text:='2026-04-01T03:00:02Z';
 identity jsonb:=jsonb_build_object('job_name','monthly_digest_generate','scheduler_owner_id',owner::text,'scheduler_generation',1,'scheduled_at',slot);
 ref jsonb:=public.rpc_scheduler_monthly_digest_reference('2026-03')->0;
 payload jsonb; new_payload jsonb;
begin
 if not (public.rpc_acquire_scheduler_lock('monthly_digest_generate',owner,slot::timestamptz,3600)->>'acquired')::boolean then raise exception 'fixture claim failed'; end if;
 perform public.rpc_append_audit_event(start_id,gen_random_uuid(),null,null,'scheduler_job_started',null,'success',null,
  identity||jsonb_build_object('started_at',started,'source_event_at',started));
 if mode='wrong_identity' then ref:=ref||jsonb_build_object('digest_request_id',gen_random_uuid()::text); end if;
 if mode='wrong_hash' then ref:=ref||jsonb_build_object('digest_hash',repeat('9',64)); end if;
 if mode='wrong_month' then ref:=ref||jsonb_build_object('target_year_month','2026-02'); end if;
 payload:=identity||ref||jsonb_build_object('duration_ms',1000,'trigger','background','completion_ack_binding',repeat('98',32));
 if mode='legacy' then payload:=identity||jsonb_build_object('duration_ms',1000,'trigger','background','target_year_month','2026-03'); end if;
 perform public.rpc_append_audit_event_with_ledger(completion_id,gen_random_uuid(),null,null,'scheduler_job_completed',null,'success',null,
  (payload-'trigger')||jsonb_build_object('started_at',started,'completed_at',completed,'source_event_at',completed,'result_summary',jsonb_build_object('target_year_month','2026-03','digest_hash',ref->>'digest_hash')),
  gen_random_uuid(),3,'scheduler_job_completed',completed,completion_id,null,null,payload,1,
  decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
 if not public.rpc_release_scheduler_lock('monthly_digest_generate',owner,1) then raise exception 'fixture release failed'; end if;
 new_payload:=identity||ref||jsonb_build_object('completion_ack_binding',repeat('98',32),'start_audit_event_id',start_id::text,'target_sequence_no',3,'reconciled_entry_hash',repeat('33',32));
 if mode='missing_reference' then new_payload:=new_payload-'digest_ledger_entry_hash'; end if;
 perform public.rpc_scheduler_reconcile_verified(reconciliation_id,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
  new_payload||jsonb_build_object('source_event_at',completed),gen_random_uuid(),4,'scheduler_job_reconciled',completed,reconciliation_id,null,null,new_payload,1,
  decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
end;
$$;
select throws_ok($$select test_helpers.settle_digest_fixture('wrong_identity')$$,'22023','invalid_rpc_input','wrong business request cannot settle');
select throws_ok($$select test_helpers.settle_digest_fixture('wrong_hash')$$,'22023','invalid_rpc_input','wrong digest hash cannot settle');
select throws_ok($$select test_helpers.settle_digest_fixture('wrong_month')$$,'22023','invalid_rpc_input','wrong target month cannot settle');
select throws_ok($$select test_helpers.settle_digest_fixture('missing_reference')$$,'22023','invalid_rpc_input','partial reference cannot settle');
select throws_ok($$select test_helpers.settle_digest_fixture('legacy')$$,'22023','invalid_rpc_input','legacy completion without ACK cannot settle');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),2::bigint,'all rejected transactions retain prior head');
select lives_ok($$select test_helpers.settle_digest_fixture('success')$$,'existing signed target month can satisfy verified completion');
select is(public.rpc_scheduler_recovery_snapshot('monthly_digest_generate')->'run'->>'status','completed','exact slot closed');
select is((select count(*) from public.ledger_entries where entry_type='monthly_digest'),1::bigint,'existing monthly digest not regenerated');
select is((select count(*) from public.ledger_entries where entry_type='scheduler_job_reconciled'),1::bigint,'exact one signed settlement appended');
select * from finish();
rollback;
