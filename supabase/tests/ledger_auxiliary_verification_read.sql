begin;
\ir _support/common.psql
select no_plan();
select ok(not exists(select 1 from (values('anon'),('authenticated')) r(role_name)
 cross join (values('public.rpc_auxiliary_verification_summary()'),
 ('public.rpc_auxiliary_verification_sets(bigint,bigint)'),('public.rpc_auxiliary_verification_heads(text,integer)')) f(signature)
 where has_function_privilege(r.role_name,f.signature,'execute')),'read-only verification RPCs not public or ordinary authenticated');
select ok(not exists(select 1 from (values('service_role'),('mipsorcu_auditor')) r(role_name)
 cross join (values('public.rpc_auxiliary_verification_summary()'),
 ('public.rpc_auxiliary_verification_sets(bigint,bigint)'),('public.rpc_auxiliary_verification_heads(text,integer)')) f(signature)
 where not has_function_privilege(r.role_name,f.signature,'execute')),'same roles as existing global verification export');
select ok(has_function_privilege('service_role','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute') and not has_function_privilege('mipsorcu_auditor','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute'),'writer snapshot separate from auditor read');
select is((select count(*)::integer from public.ledger_auxiliary_activation),0,'no automatic activation');
set local role mipsorcu_auditor;
select is(public.rpc_auxiliary_verification_summary()->'activation','null'::jsonb,'inactive activation explicit null');
select is(public.rpc_auxiliary_verification_sets(1,64),'[]'::jsonb,'inactive sets empty');
select is(public.rpc_auxiliary_verification_heads(null,64),'[]'::jsonb,'inactive heads empty');
select throws_ok($$select public.rpc_auxiliary_verification_sets(1,65)$$,'22023','invalid_rpc_input','sets page exceeds maximum');
select throws_ok($$select public.rpc_auxiliary_verification_sets(0,1)$$,'22023','invalid_rpc_input','sets invalid start');
select throws_ok($$select public.rpc_auxiliary_verification_sets(2,1)$$,'22023','invalid_rpc_input','sets reversed range');
select throws_ok($$select public.rpc_auxiliary_verification_heads('unknown',64)$$,'22023','invalid_rpc_input','invalid keyset cursor');
select throws_ok($$select public.rpc_auxiliary_verification_heads(null,65)$$,'22023','invalid_rpc_input','head page exceeds maximum');
reset role;
-- Isolated structural fixture only, rolled back along with read assertions.
do $$ begin
    insert into public.ledger_signing_public_keys(key_version,public_key,algorithm,status,activated_at) values(1,decode(repeat('ab',32),'hex'),'ed25519','active','2026-04-08T12:00:00Z');
    perform public.ledger_activate_auxiliary(1,0,decode(repeat('0',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ab',32),'hex'),decode(repeat('ee',64),'hex'));
end $$;
insert into public.ledger_auxiliary_chain_heads(activation_digest,chain_type,chain_id,last_sequence_no,last_global_entry_hash)
values(decode(repeat('c',64),'hex'),'secret','secret:550e8400-e29b-41d4-a716-446655440000',1,decode(repeat('1',64),'hex')),
      (decode(repeat('c',64),'hex'),'audit','audit',1,decode(repeat('1',64),'hex'));
insert into public.ledger_auxiliary_link_sets(global_ledger_entry_id,global_sequence_no,global_entry_hash,activation_digest,schema_version,signature_key_version,signature,link_count,bundle_digest)
values('20000000-0000-4000-8000-000000000001',1,decode(repeat('1',64),'hex'),decode(repeat('c',64),'hex'),1,1,decode(repeat('d',128),'hex'),2,decode(repeat('a',64),'hex')),
('20000000-0000-4000-8000-000000000002',2,decode(repeat('2',64),'hex'),decode(repeat('c',64),'hex'),1,1,decode(repeat('e',128),'hex'),0,decode(repeat('b',64),'hex'));
insert into public.ledger_auxiliary_links(global_ledger_entry_id,activation_digest,chain_type,chain_id,chain_sequence_no,chain_previous_entry_hash)
values('20000000-0000-4000-8000-000000000001',decode(repeat('c',64),'hex'),'audit','audit',1,decode(repeat('0',64),'hex')),
('20000000-0000-4000-8000-000000000001',decode(repeat('c',64),'hex'),'secret','secret:550e8400-e29b-41d4-a716-446655440000',1,decode(repeat('0',64),'hex'));
set local role mipsorcu_auditor;
select is(public.rpc_auxiliary_verification_summary()->>'set_count','2','summary counts every set even if independent global cross-check will reject fixture');
select is(public.rpc_auxiliary_verification_summary()->>'link_count','2','summary counts every link');
select is(public.rpc_auxiliary_verification_summary()->>'head_count','2','summary counts every head');
select is((public.rpc_auxiliary_verification_sets(1,2)->0->'chain_links'->0->>'chain_type'),'secret','membership order exact not insertion order');
select is((public.rpc_auxiliary_verification_sets(1,2)->1->'chain_links'),'[]'::jsonb,'empty set explicit');
select is((public.rpc_auxiliary_verification_sets(2,2)->0->>'global_sequence_no'),'2','range page exact');
select is((public.rpc_auxiliary_verification_heads(null,1)->0->>'chain_id'),'audit','first canonical-keyset page');
select is((public.rpc_auxiliary_verification_heads('audit',1)->0->>'chain_id'),'secret:550e8400-e29b-41d4-a716-446655440000','second page');
select is(public.rpc_auxiliary_verification_heads('secret:550e8400-e29b-41d4-a716-446655440000',64),'[]'::jsonb,'exhaustion explicit');
reset role;
select * from finish();
rollback;
