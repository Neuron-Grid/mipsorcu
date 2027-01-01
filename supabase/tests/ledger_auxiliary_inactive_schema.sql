begin;

\ir _support/common.psql

select no_plan();

select is(
    (select count(*)::integer from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public'
       and c.relname in ('ledger_auxiliary_activation', 'ledger_auxiliary_chain_heads',
                         'ledger_auxiliary_link_sets', 'ledger_auxiliary_links')
       and c.relkind = 'r' and c.relrowsecurity and c.relforcerowsecurity),
    4, 'all auxiliary tables exist with forced RLS'
);

select is(
    (select count(*)::integer from pg_policies
     where schemaname = 'public'
       and tablename in ('ledger_auxiliary_activation', 'ledger_auxiliary_chain_heads',
                        'ledger_auxiliary_link_sets', 'ledger_auxiliary_links')
       and permissive = 'RESTRICTIVE' and cmd = 'ALL'
       and qual = 'false' and with_check = 'false'),
    4, 'all auxiliary tables have restrictive deny-all policies'
);

select ok(
    not exists (
        select 1
        from (values ('anon'), ('authenticated'), ('service_role'), ('mipsorcu_auditor')) as roles(role_name)
        cross join (values ('ledger_auxiliary_activation'), ('ledger_auxiliary_chain_heads'),
                           ('ledger_auxiliary_link_sets'), ('ledger_auxiliary_links')) as tables(table_name)
        cross join (values ('select'), ('insert'), ('update'), ('delete'), ('truncate'),
                           ('references'), ('trigger')) as privileges(privilege_name)
        where has_table_privilege(role_name, 'public.' || table_name, privilege_name)
    ), 'all runtime roles lack direct privileges on auxiliary tables'
);

select ok(
    not exists (
        select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace
        cross join lateral aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        where n.nspname = 'public'
          and c.relname in ('ledger_auxiliary_activation', 'ledger_auxiliary_chain_heads',
                            'ledger_auxiliary_link_sets', 'ledger_auxiliary_links')
          and a.grantee = 0
    ), 'PUBLIC has no auxiliary table privilege'
);

select ok(
    not exists (
        select 1 from (values ('anon'), ('authenticated'), ('service_role'), ('mipsorcu_auditor')) as roles(role_name)
        where has_function_privilege(role_name, 'public.ledger_auxiliary_immutable()', 'execute')
    ), 'runtime roles cannot directly execute the immutable trigger function'
);

select is(
    (select count(*)::integer from pg_trigger
     where tgrelid in ('public.ledger_auxiliary_activation'::regclass,
                       'public.ledger_auxiliary_chain_heads'::regclass,
                       'public.ledger_auxiliary_link_sets'::regclass,
                       'public.ledger_auxiliary_links'::regclass)
       and not tgisinternal and tgenabled = 'O'
       and tgfoid = 'public.ledger_auxiliary_immutable()'::regprocedure),
    8, 'all eight lifecycle mutation guards are enabled'
);

select is(
    (select count(*)::integer from pg_constraint
     where conrelid = 'public.ledger_auxiliary_activation'::regclass
       and conname = 'ledger_auxiliary_activation_not_enabled'
       and contype = 'c' and convalidated and pg_get_constraintdef(oid) = 'CHECK (false)'),
    1, 'validated activation barrier requires a future explicit migration'
);

select is(
    (select count(*)::integer from pg_constraint
     where conrelid in ('public.ledger_auxiliary_chain_heads'::regclass,
                        'public.ledger_auxiliary_link_sets'::regclass,
                        'public.ledger_auxiliary_links'::regclass)
       and contype = 'f' and confrelid in ('public.ledger_auxiliary_activation'::regclass,
                                           'public.ledger_auxiliary_chain_heads'::regclass,
                                           'public.ledger_auxiliary_link_sets'::regclass)),
    4, 'all new foreign keys point only to auxiliary activation and state'
);

select ok(
    not exists (
        select 1 from pg_constraint
        where conrelid in ('public.ledger_auxiliary_activation'::regclass,
                           'public.ledger_auxiliary_chain_heads'::regclass,
                           'public.ledger_auxiliary_link_sets'::regclass,
                           'public.ledger_auxiliary_links'::regclass)
          and contype = 'f'
          and confrelid not in ('public.ledger_auxiliary_activation'::regclass,
                                'public.ledger_auxiliary_chain_heads'::regclass,
                                'public.ledger_auxiliary_link_sets'::regclass,
                                'public.ledger_auxiliary_links'::regclass)
    ), 'no new foreign key changes existing global or secret table behavior'
);

select throws_ok(
    $$insert into public.ledger_auxiliary_activation (
        schema_version, prior_global_sequence_no, prior_global_entry_hash, activation_digest,
        signature_key_version, signature
      ) values (1, 0, decode(repeat('00',32),'hex'), decode(repeat('11',32),'hex'),
                1, decode(repeat('22',64),'hex'))$$,
    '23514', 'new row for relation "ledger_auxiliary_activation" violates check constraint "ledger_auxiliary_activation_not_enabled"',
    'even a well-shaped activation cannot be inserted before integration'
);

select throws_ok(
    $$insert into public.ledger_auxiliary_chain_heads (
        activation_digest, chain_type, chain_id, last_sequence_no, last_global_entry_hash
      ) values (decode(repeat('11',32),'hex'), 'purpose', 'audit', 0, decode(repeat('00',32),'hex'))$$,
    '23514', 'new row for relation "ledger_auxiliary_chain_heads" violates check constraint "ledger_auxiliary_chain_head_identity"',
    'chain type outside fixed vocabulary fails'
);

select throws_ok(
    $$insert into public.ledger_auxiliary_chain_heads (
        activation_digest, chain_type, chain_id, last_sequence_no, last_global_entry_hash
      ) values (decode(repeat('11',32),'hex'), 'secret', 'secret:550E8400-E29B-41D4-A716-446655440000',
                0, decode(repeat('00',32),'hex'))$$,
    '23514', 'new row for relation "ledger_auxiliary_chain_heads" violates check constraint "ledger_auxiliary_chain_head_identity"',
    'noncanonical uppercase secret UUID fails'
);

select throws_ok(
    $$insert into public.ledger_auxiliary_chain_heads (
        activation_digest, chain_type, chain_id, last_sequence_no, last_global_entry_hash
      ) values (decode(repeat('11',32),'hex'), 'audit', 'audit', 0, decode(repeat('22',32),'hex'))$$,
    '23514', 'new row for relation "ledger_auxiliary_chain_heads" violates check constraint "ledger_auxiliary_chain_head_genesis"',
    'a nonzero genesis hash fails'
);

select throws_ok(
    $$truncate public.ledger_auxiliary_links$$,
    '42501', 'ledger_auxiliary_immutable',
    'even an empty auxiliary node table cannot be truncated'
);

set local role service_role;
select throws_ok(
    $$select * from public.ledger_auxiliary_activation$$,
    '42501', 'permission denied for table ledger_auxiliary_activation',
    'service role cannot read inactive activation directly'
);
select throws_ok(
    $$delete from public.ledger_auxiliary_link_sets$$,
    '42501', 'permission denied for table ledger_auxiliary_link_sets',
    'service role cannot directly mutate auxiliary storage'
);
reset role;

-- Compatibility: the existing global append API remains unchanged while the
-- schema is deliberately inactive. These are synthetic SQL shape fixtures,
-- not an actual SBC signature-verification test.
create temp table auxiliary_schema_global_append as
select * from public.rpc_append_ledger_entry(
    '20000000-0000-4000-8000-000000000001',
    1, 'secret_created', '2026-04-08T12:00:00Z',
    '21000000-0000-4000-8000-000000000001',
    '22000000-0000-4000-8000-000000000001',
    '550e8400-e29b-41d4-a716-446655440000',
    '560e8400-e29b-41d4-a716-446655440000',
    'f47ac10b-58cc-4372-a567-0e02b2c3d479', 'sbc-device-1', 'success', null,
    '{"classification":"confidential","version":1,"key_version":1,"algorithm":"xchacha20-poly1305"}'::jsonb,
    1, decode(repeat('00',32),'hex'), decode(repeat('11',32),'hex'),
    'sha3-256', decode(repeat('aa',64),'hex'), 'ed25519', 1
);

select is(
    (select count(*)::integer from auxiliary_schema_global_append where not replayed),
    1, 'existing global writer appends while the auxiliary schema is inactive'
);

select is(
    (select last_sequence_no from public.ledger_chain_state where chain_id = 'global'),
    1::bigint, 'existing global head advances normally'
);

select is(
    (select encode(last_entry_hash,'hex') from public.ledger_chain_state where chain_id = 'global'),
    repeat('11',32), 'existing global hash remains unchanged by the new schema'
);

select is(
    (select sum(n)::bigint from (
        select count(*) as n from public.ledger_auxiliary_activation
        union all select count(*) from public.ledger_auxiliary_chain_heads
        union all select count(*) from public.ledger_auxiliary_link_sets
        union all select count(*) from public.ledger_auxiliary_links
    ) counts),
    0::bigint, 'no auxiliary data or activation is created by an ordinary global append'
);

select is(test_helpers.try_truncate_ledger_entries(), 'ledger_entries_immutable',
    'existing global immutability trigger still has its original error');

select * from finish();
rollback;
