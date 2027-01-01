begin;
\ir _support/common.psql
select no_plan();
select is((select count(*)::integer from public.ledger_auxiliary_activation),0,'1690 migration does not activate');
select ok(not exists(select 1 from (values('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) r(role_name)
  where has_function_privilege(r.role_name,'public.ledger_activate_auxiliary(integer,bigint,bytea,bytea,integer,bytea,bytea)','execute')),'no runtime, user or auditor activation grant');
select ok(not exists(select 1 from (values('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) r(role_name)
  where has_table_privilege(r.role_name,'public.ledger_auxiliary_activation','insert')),'no direct activation inserts by runtime roles');
insert into public.ledger_signing_public_keys(key_version,public_key,algorithm,status,activated_at)
values(1,decode(repeat('ab',32),'hex'),'ed25519','active','2026-04-08T12:00:00Z');
set local role service_role;
select throws_ok($$select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '42501','permission denied for function ledger_activate_auxiliary','writer cannot execute activation even with well-shaped plan');
select is(public.rpc_auxiliary_ledger_head_snapshot('[]')->'activation','null'::jsonb,'writer read grant does not activate');
reset role;
select throws_ok($$select public.ledger_activate_auxiliary(2,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '22023','invalid_auxiliary_activation_plan','wrong schema rejected');
select throws_ok($$select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',62),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '22023','invalid_auxiliary_activation_plan','wrong digest size rejected');
select throws_ok($$select public.ledger_activate_auxiliary(1,1,decode(repeat('1',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '40001','auxiliary_activation_head_changed','stale or invented head rejected');
select throws_ok($$select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ac',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '22023','auxiliary_activation_key_mismatch','registered key mismatch rejected');
select throws_ok($$select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),2,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '22023','auxiliary_activation_key_mismatch','unknown key version rejected');
select is((select count(*)::integer from public.ledger_auxiliary_activation),0,'all rejected plans leave no activation');
-- Owner executes exact synthetic structural plan, not actual cryptographic E2E.
create temp table owner_activation_receipt as select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex')) as receipt;
select is((select count(*)::integer from public.ledger_auxiliary_activation),1,'explicit owner activation occurs once');
select is((select receipt->>'activation_digest' from owner_activation_receipt),repeat('c',64),'exact digest receipt');
select is((select receipt->>'signature' from owner_activation_receipt),repeat('ee',64),'exact signature receipt');
select throws_ok($$select public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'))$$,
 '23505','auxiliary_activation_not_empty','even exact replay activation refused');
set local role service_role;
select is(public.rpc_auxiliary_ledger_head_snapshot('[{"chain_type":"audit","chain_id":"audit"}]')->'activation'->>'activation_digest',repeat('c',64),'writer sees actual active signed pin evidence');
select is(public.rpc_auxiliary_ledger_head_snapshot('[{"chain_type":"audit","chain_id":"audit"}]')->'heads'->0->>'last_sequence_no','0','missing chain explicitly genesis after activation');
select throws_ok($$select * from public.rpc_append_ledger_entry('20000000-0000-4000-8000-000000000001',1,'secret_created','2026-04-08T12:00:00Z','21000000-0000-4000-8000-000000000001','22000000-0000-4000-8000-000000000001','550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440000','f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,'{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}',1,decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1)$$,
 '22023','invalid_auxiliary_bundle','legacy writer fails closed after owner activation');
reset role;
select is((select count(*)::integer from public.ledger_entries),0,'rejected old writer left global empty');
select is((select count(*)::integer from public.ledger_auxiliary_link_sets),0,'activation itself creates no synthetic history');
select * from finish();
rollback;
