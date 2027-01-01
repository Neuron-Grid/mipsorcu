begin;

\ir _support/common.psql

select no_plan();

-- No new externally callable mutation path or live activation.
select ok(not exists (
    select 1 from (values ('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) roles(role_name)
    cross join (values
        ('public.ledger_auxiliary_locked_heads(bytea,jsonb)'),
        ('public.ledger_auxiliary_replay_matches(public.ledger_entries,public.ledger_auxiliary_activation,jsonb)'),
        ('public.ledger_append_auxiliary_v2(uuid,bigint,text,text,uuid,uuid,uuid,uuid,uuid,text,text,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb)')
    ) functions(signature)
    where has_function_privilege(role_name,signature,'execute')
), 'all new mutation/lock/replay helpers are private');

select is(
    (select count(*)::integer from pg_constraint
     where conrelid = 'public.ledger_auxiliary_activation'::regclass
       and conname = 'ledger_auxiliary_activation_not_enabled'
       and convalidated and pg_get_constraintdef(oid) = 'CHECK (false)'),
    1, 'validated inactive barrier is retained'
);

-- Use a fixed synthetic SQL shape. The existing global RPC is intentionally
-- a structural, not Ed25519 cryptographic, check.
create function test_helpers.private_aux_append(
    p_id uuid, p_seq bigint, p_previous bytea, p_hash bytea,
    p_aux jsonb, p_payload jsonb default '{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}'
)
returns table (
    ledger_entry_id uuid,sequence_no bigint,entry_hash bytea,
    chain_last_sequence_no bigint,chain_last_entry_hash bytea,replayed boolean,auxiliary_receipt jsonb
)
language sql as $$
    select * from public.ledger_append_auxiliary_v2(
        p_id,p_seq,'secret_created','2026-04-08T12:00:00Z',
        '21000000-0000-4000-8000-000000000001','22000000-0000-4000-8000-000000000001',
        '550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440000',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,p_payload,
        1,p_previous,p_hash,'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1,p_aux
    );
$$;

select throws_ok(
    $$select * from test_helpers.private_aux_append(
        '20000000-0000-4000-8000-000000000001',1,decode(repeat('00',32),'hex'),
        decode(repeat('11',32),'hex'),'{}')$$,
    '22023','auxiliary_ledger_inactive','inactive private append rejects a supplied auxiliary bundle'
);

select throws_ok(
    $$select * from test_helpers.private_aux_append(
        '20000000-0000-4000-8000-000000000001',1,decode(repeat('00',32),'hex'),
        decode(repeat('11',32),'hex'),'null')$$,
    '22023','auxiliary_ledger_inactive','inactive append requires SQL NULL, not a JSON null bundle'
);

select is((select count(*)::integer from public.ledger_entries),0,
    'rejected inactive bundle has no global side effect');

select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),0::bigint,
    'rejected inactive bundle leaves global genesis head unchanged');

create temp table private_aux_first as select * from test_helpers.private_aux_append(
    '20000000-0000-4000-8000-000000000001',1,decode(repeat('00',32),'hex'),decode(repeat('11',32),'hex'),null);

select is((select count(*)::integer from private_aux_first),1,'inactive SQL NULL appends exactly one global receipt');
select is((select replayed from private_aux_first),false,'new inactive receipt is not replay');
select ok((select auxiliary_receipt is null from private_aux_first),'new inactive private receipt has no supplementary record');
select is((select chain_last_sequence_no from private_aux_first),1::bigint,'inactive receipt retains global chain head sequence');
select is((select encode(chain_last_entry_hash,'hex') from private_aux_first),repeat('11',32),'inactive receipt retains global chain head hash');

select throws_ok(
    $$select * from test_helpers.private_aux_append(
        '20000000-0000-4000-8000-000000000002',3,decode(repeat('11',32),'hex'),
        decode(repeat('22',32),'hex'),null)$$,
    '40001','ledger_sequence_mismatch','existing global sequence conflict is preserved');

select throws_ok(
    $$select * from test_helpers.private_aux_append(
        '20000000-0000-4000-8000-000000000002',2,decode(repeat('33',32),'hex'),
        decode(repeat('22',32),'hex'),null)$$,
    '40001','ledger_previous_hash_mismatch','existing global previous hash conflict is preserved');

-- Use the existing publicly granted writer independently; its signature and
-- grant remain unchanged and the inactive schema acquires no auxiliary rows.
set local role service_role;
select is((select count(*)::integer from public.rpc_append_ledger_entry(
    '20000000-0000-4000-8000-000000000002',2,'secret_version_created','2026-04-08T12:01:00Z',
    '21000000-0000-4000-8000-000000000002','22000000-0000-4000-8000-000000000002',
    '550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440001',
    'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
    '{"classification":"confidential","version":2,"key_version":1,"algorithm":"xchacha20-poly1305"}'::jsonb,
    1,decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),'sha3-256',decode(repeat('bb',64),'hex'),'ed25519',1
)),1,'service_role retains the existing global writer');

select throws_ok(
    $$select public.ledger_auxiliary_locked_heads(decode(repeat('00',32),'hex'),'[]')$$,
    '42501','permission denied for function ledger_auxiliary_locked_heads','service role cannot call private lock helper');

select throws_ok(
    $$select * from public.ledger_append_auxiliary_v2(
        '20000000-0000-4000-8000-000000000003',3,'secret_created','2026-04-08T12:00:00Z',
        '21000000-0000-4000-8000-000000000001','22000000-0000-4000-8000-000000000001',
        '550e8400-e29b-41d4-a716-446655440000','560e8400-e29b-41d4-a716-446655440000',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479','sbc-device-1','success',null,
        '{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}',
        1,decode(repeat('22',32),'hex'),decode(repeat('33',32),'hex'),'sha3-256',
        decode(repeat('aa',64),'hex'),'ed25519',1,null)$$,
    '42501','permission denied for function ledger_append_auxiliary_v2',
    'service role cannot call private candidate even with a well-shaped NULL bundle');
reset role;

create temp table private_aux_replay as select * from test_helpers.private_aux_append(
    '20000000-0000-4000-8000-000000000001',1,decode(repeat('00',32),'hex'),
    decode(repeat('11',32),'hex'),null);
select is((select replayed from private_aux_replay),true,'exact inactive replay stays idempotent');
select is((select sequence_no from private_aux_replay),1::bigint,'replay retains original sequence');
select is((select chain_last_sequence_no from private_aux_replay),2::bigint,'replay retains newer global head evidence');
select is((select encode(chain_last_entry_hash,'hex') from private_aux_replay),repeat('22',32),'replay retains newer global head hash evidence');

select throws_ok(
    $$select * from test_helpers.private_aux_append(
        '20000000-0000-4000-8000-000000000001',1,decode(repeat('00',32),'hex'),
        decode(repeat('11',32),'hex'),null,
        '{"classification":"confidential","version":2,"key_version":1,"algorithm":"xchacha20-poly1305"}')$$,
    '23505','ledger_entry_id_conflict','existing global exact replay mismatch is preserved');

select is((select count(*)::integer from public.ledger_entries),2,'rejected branches and replay do not insert extra global entries');
select is((select last_sequence_no from public.ledger_chain_state where chain_id='global'),2::bigint,'replay and rejected branches leave global head unchanged');
select is((select sum(n)::bigint from (
    select count(*) n from public.ledger_auxiliary_activation
    union all select count(*) from public.ledger_auxiliary_chain_heads
    union all select count(*) from public.ledger_auxiliary_link_sets
    union all select count(*) from public.ledger_auxiliary_links) counts),0::bigint,
    'all auxiliary state remains empty; no automatic activation');

select * from finish();
rollback;
