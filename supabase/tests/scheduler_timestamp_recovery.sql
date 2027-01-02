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

select * from public.rpc_append_audit_event_with_ledger(
 '22000000-0000-4000-8000-000000000303','00000000-0000-4000-8000-000000000303',null,null,
 'digest_timestamping',null,'success',null,
 jsonb_build_object('target_year_month','2026-03','digest_hash',repeat('a',64),'timestamp_token_hash',repeat('dd',32),'source_event_at','2026-04-01T03:30:01Z'),
 '20000000-0000-4000-8000-000000000303',3,'digest_timestamped','2026-04-01T03:30:01Z',
 '22000000-0000-4000-8000-000000000303',null,null,
 jsonb_build_object('target_year_month','2026-03','digest_hash',repeat('a',64),'timestamp_token_hash',repeat('dd',32)),1,
 decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
select is(jsonb_array_length(public.rpc_scheduler_timestamp_reference('00000000-0000-4000-8000-000000000303')),1,'unique exact business timestamp reference');
select is(public.rpc_scheduler_timestamp_reference('00000000-0000-4000-8000-000000000303')->0->>'timestamp_ledger_entry_id','20000000-0000-4000-8000-000000000303','exact business ledger identity');
select is(public.rpc_scheduler_timestamp_reference('00000000-0000-4000-8000-000000000304'),'[]'::jsonb,'missing business request is not proof');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_timestamp_reference(uuid)','execute'),'business proof service role only');

create function test_helpers.settle_timestamp_fixture(mode text) returns void language plpgsql as $$
declare
 owner uuid:='11111111-1111-4111-8111-111111111111';
 start_id uuid:=gen_random_uuid(); completion_id uuid:=gen_random_uuid(); reconciliation_id uuid:=gen_random_uuid();
 slot text:='2026-04-01T03:30:00Z'; started text:='2026-04-01T03:30:00Z'; completed text:='2026-04-01T03:30:02Z';
 identity jsonb:=jsonb_build_object('job_name','monthly_timestamping_obtain','scheduler_owner_id',owner::text,'scheduler_generation',1,'scheduled_at',slot);
 ref jsonb:=(public.rpc_scheduler_monthly_digest_reference('2026-03')->0)||(public.rpc_scheduler_timestamp_reference('00000000-0000-4000-8000-000000000303')->0)
  ||jsonb_build_object('timestamp_destination_binding',repeat('ab',32),'timestamp_version_binding',repeat('bc',32),'timestamp_package_binding',repeat('cd',32),'timestamp_retain_until','2099-01-01T00:00:00Z','timestamp_trust_binding',repeat('de',32));
 payload jsonb; new_payload jsonb;
begin
 if not (public.rpc_acquire_scheduler_lock('monthly_timestamping_obtain',owner,slot::timestamptz,3600)->>'acquired')::boolean then raise exception 'fixture claim failed'; end if;
 perform public.rpc_append_audit_event(start_id,gen_random_uuid(),null,null,'scheduler_job_started',null,'success',null,
  identity||jsonb_build_object('started_at',started,'source_event_at',started));
 if mode='wrong_business' then ref:=ref||jsonb_build_object('timestamp_request_id',gen_random_uuid()::text); end if;
 if mode='wrong_key' then ref:=ref||jsonb_build_object('timestamp_key','timestamping/2026-02/token.tsr'); end if;
 if mode='expired' then ref:=ref||jsonb_build_object('timestamp_retain_until','2026-05-01T00:00:00Z'); end if;
 payload:=identity||ref||jsonb_build_object('duration_ms',2000,'trigger','background','completion_ack_binding',repeat('98',32));
 if mode='legacy' then payload:=identity||jsonb_build_object('duration_ms',2000,'trigger','background','target_year_month','2026-03'); end if;
 perform public.rpc_append_audit_event_with_ledger(completion_id,gen_random_uuid(),null,null,'scheduler_job_completed',null,'success',null,
  (payload-'trigger')||jsonb_build_object('started_at',started,'completed_at',completed,'source_event_at',completed,'result_summary',jsonb_build_object('target_year_month','2026-03','timestamp_token_hash',repeat('dd',32))),
  gen_random_uuid(),4,'scheduler_job_completed',completed,completion_id,null,null,payload,1,
  decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
 if not public.rpc_release_scheduler_lock('monthly_timestamping_obtain',owner,1) then raise exception 'fixture release failed'; end if;
 new_payload:=identity||ref||jsonb_build_object('completion_ack_binding',repeat('98',32),'start_audit_event_id',start_id::text,'target_sequence_no',4,'reconciled_entry_hash',repeat('44',32));
 if mode='wrong_version' then new_payload:=new_payload||jsonb_build_object('timestamp_version_binding',repeat('ef',32)); end if;
 if mode='wrong_destination' then new_payload:=new_payload||jsonb_build_object('timestamp_destination_binding',repeat('de',32)); end if;
 if mode='wrong_trust' then new_payload:=new_payload||jsonb_build_object('timestamp_trust_binding',repeat('ab',32)); end if;
 if mode='wrong_token' then new_payload:=new_payload||jsonb_build_object('timestamp_token_hash',repeat('ab',32)); end if;
 if mode='missing_reference' then new_payload:=new_payload-'timestamp_package_binding'; end if;
 perform public.rpc_scheduler_reconcile_verified(reconciliation_id,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
  new_payload||jsonb_build_object('source_event_at',completed),gen_random_uuid(),5,'scheduler_job_reconciled',completed,reconciliation_id,null,null,new_payload,1,
  decode(repeat('44',32),'hex'),decode(repeat('55',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1);
end;
$$;
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_business')$$,'22023','invalid_rpc_input','wrong business request cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_key')$$,'22023','invalid_rpc_input','wrong deterministic key cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('expired')$$,'22023','invalid_rpc_input','expired original retention cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_version')$$,'22023','invalid_rpc_input','different signed version binding cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_destination')$$,'22023','invalid_rpc_input','different signed destination binding cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_trust')$$,'22023','invalid_rpc_input','different signed TSA trust binding cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('wrong_token')$$,'22023','invalid_rpc_input','different signed token hash cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('missing_reference')$$,'22023','invalid_rpc_input','partial external reference cannot settle');
select throws_ok($$select test_helpers.settle_timestamp_fixture('legacy')$$,'22023','invalid_rpc_input','legacy completion without ACK cannot settle');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),3::bigint,'rejected mutations retain preceding head');
select lives_ok($$select test_helpers.settle_timestamp_fixture('success')$$,'exact existing timestamp reference can close held run after trusted SBC proof');
select is(public.rpc_scheduler_recovery_snapshot('monthly_timestamping_obtain')->'run'->>'status','completed','exact held timestamp slot closed');
select is((select count(*) from public.ledger_entries where entry_type='digest_timestamped'),1::bigint,'no new timestamp business send or receipt');
select is((select count(*) from public.ledger_entries where entry_type='scheduler_job_reconciled'),1::bigint,'exactly one signed reconciliation');
select * from finish();
rollback;
