begin;
\ir _support/common.psql
select no_plan();

-- Disposable transaction-only structural control. This does not authorize
-- runtime activation or exercise Ed25519: hashes/signatures are synthetic
-- shapes. The product migration barrier is verified before this fixture
-- removes it, and the very same transaction is rolled back at the end.
select is((select count(*)::integer from pg_constraint
  where conrelid='public.ledger_auxiliary_activation'::regclass
    and conname='ledger_auxiliary_activation_not_enabled' and convalidated
    and pg_get_constraintdef(oid)='CHECK (false)'),1,'test starts from blocked activation');

create function test_helpers.active_entry(p_n integer,p_prev text,p_hash text,p_aux jsonb default null)
returns table(ledger_entry_id uuid,sequence_no bigint,entry_hash bytea,
 chain_last_sequence_no bigint,chain_last_entry_hash bytea,replayed boolean,auxiliary_receipt jsonb)
language sql as $$
 select * from public.rpc_append_ledger_entry(
   ('20000000-0000-4000-8000-'||lpad(p_n::text,12,'0'))::uuid,p_n,'secret_created',
   '2026-04-08T12:00:00Z','21000000-0000-4000-8000-000000000001',
   ('22000000-0000-4000-8000-'||lpad(p_n::text,12,'0'))::uuid,
   '550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440000',
   'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
   '{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}',
   1,decode(p_prev,'hex'),decode(p_hash,'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1,p_aux);
$$;
create function test_helpers.active_bundle(p_n integer,p_hash text,p_link_seq integer,p_link_prev text)
returns jsonb language sql immutable as $$
 select jsonb_build_object('bundle_digest',repeat(lpad(to_hex(p_n),2,'0'),32),
   'bundle',jsonb_build_object('schema','mipsorcu.ledger.auxiliary.links.v1',
     'activation_digest',repeat('c',64),'global_ledger_entry_id',
       '20000000-0000-4000-8000-'||lpad(p_n::text,12,'0'),
     'global_sequence_no',p_n,'global_entry_hash',p_hash,'signature_key_version',1,
     'signature',repeat('d',128),'chain_links',jsonb_build_array(
       jsonb_build_object('chain_type','secret','chain_id','secret:550e8400-e29b-41d4-a716-446655440000',
          'chain_sequence_no',p_link_seq,'chain_previous_entry_hash',p_link_prev),
       jsonb_build_object('chain_type','audit','chain_id','audit','chain_sequence_no',p_link_seq,
          'chain_previous_entry_hash',p_link_prev))));
$$;
create temp table old_global as select * from test_helpers.active_entry(1,repeat('0',64),repeat('1',64));
select ok((select auxiliary_receipt is null from old_global),'preactivation global-only receipt');

alter table public.ledger_auxiliary_activation drop constraint ledger_auxiliary_activation_not_enabled;
insert into public.ledger_auxiliary_activation(schema_version,prior_global_sequence_no,prior_global_entry_hash,
 activation_digest,signature_key_version,signature)
values(1,1,decode(repeat('1',64),'hex'),decode(repeat('c',64),'hex'),1,decode(repeat('ee',64),'hex'));

select throws_ok($$select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64))$$,
 '22023','invalid_auxiliary_bundle','missing active bundle fails before append');
select throws_ok($$select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64),
 jsonb_set(test_helpers.active_bundle(2,repeat('2',64),1,repeat('0',64)), '{bundle,chain_links}', '[]'))$$,
 '22023','invalid_auxiliary_bundle','incomplete membership fails before append');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),1::bigint,
 'both rejected writes leave preactivation head unchanged');
select is((select count(*)::integer from public.ledger_auxiliary_link_sets),0,'rejected writes leave no auxiliary sets');

create temp table active_first as select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64),
 test_helpers.active_bundle(2,repeat('2',64),1,repeat('0',64)));
select is((select auxiliary_receipt->>'global_sequence_no' from active_first),'2','receipt bound to global entry sequence');
select is((select auxiliary_receipt->>'bundle_digest' from active_first),repeat('02',32),'exact supplied bundle digest retained');
select is((select auxiliary_receipt->'chain_links' from active_first),
 test_helpers.active_bundle(2,repeat('2',64),1,repeat('0',64))->'bundle'->'chain_links','exact ordered receipt links');
select is((select count(*)::integer from public.ledger_auxiliary_chain_heads where last_sequence_no=1
 and last_global_entry_hash=decode(repeat('2',64),'hex')),2,'both membership heads updated atomically');
select is((select count(*)::integer from public.ledger_auxiliary_links),2,'first active entry has two links');

select throws_ok($$select * from test_helpers.active_entry(3,repeat('2',64),repeat('3',64),
 test_helpers.active_bundle(3,repeat('3',64),1,repeat('0',64)))$$,
 '22023','invalid_auxiliary_bundle','stale auxiliary head rejected');
select is((select count(*)::integer from public.ledger_entries),2,'rejected stale link leaves global count unchanged');
select is((select count(*)::integer from public.ledger_auxiliary_links),2,'rejected stale link leaves auxiliary count unchanged');

create temp table active_second as select * from test_helpers.active_entry(3,repeat('2',64),repeat('3',64),
 test_helpers.active_bundle(3,repeat('3',64),2,repeat('2',64)));
select is((select auxiliary_receipt->'chain_links' from active_second),
 test_helpers.active_bundle(3,repeat('3',64),2,repeat('2',64))->'bundle'->'chain_links','second receipt binds next heads');
select is((select count(*)::integer from public.ledger_auxiliary_chain_heads where last_sequence_no=2
 and last_global_entry_hash=decode(repeat('3',64),'hex')),2,'both heads advanced to second active entry');

create temp table active_replay as select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64),
 test_helpers.active_bundle(2,repeat('2',64),1,repeat('0',64)));
select ok((select replayed from active_replay),'exact active replay accepted');
select is((select chain_last_sequence_no from active_replay),3::bigint,'old exact replay carries current global head');
select is((select auxiliary_receipt from active_replay),(select auxiliary_receipt from active_first),'old exact replay retains original auxiliary receipt');
select throws_ok($$select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64),
 jsonb_set(test_helpers.active_bundle(2,repeat('2',64),1,repeat('0',64)), '{bundle_digest}',to_jsonb(repeat('a',64))))$$,
 '23505','auxiliary_replay_mismatch','changed bundle digest cannot replay');
select throws_ok($$select * from test_helpers.active_entry(2,repeat('1',64),repeat('2',64))$$,
 '23505','auxiliary_replay_mismatch','active replay cannot omit original bundle');
create temp table old_replay as select * from test_helpers.active_entry(1,repeat('0',64),repeat('1',64));
select ok((select replayed and auxiliary_receipt is null from old_replay),'preactivation history remains legacy replay');
select throws_ok($$select * from test_helpers.active_entry(1,repeat('0',64),repeat('1',64),
 test_helpers.active_bundle(1,repeat('1',64),1,repeat('0',64)))$$,
 '22023','auxiliary_pre_activation_replay','preactivation history cannot be backfilled');
select is((select count(*)::integer from public.ledger_entries),3,'replay and rejection never append extra global rows');
select is((select count(*)::integer from public.ledger_auxiliary_link_sets),2,'only postactivation entries have link sets');
select is((select count(*)::integer from public.ledger_auxiliary_links),4,'only valid postactivation links retained');
select * from finish();
rollback;
