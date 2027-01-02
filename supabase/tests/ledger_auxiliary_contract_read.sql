begin;

\ir _support/common.psql

select no_plan();

-- Independent parity table: every existing entry type and all four optional
-- UUID-presence combinations; no expected value comes from the implementation.
with cases(entry_type,purpose) as (values
    ('secret_created',null),('secret_version_created',null),('secret_decrypted',null),
    ('secret_version_purged',null),('integrity_check_completed','restore_integrity'),
    ('restore_test_completed','restore_integrity'),('key_rotation_started','key_rotation'),
    ('key_rotation_reencrypted','key_rotation'),('key_rotation_completed','key_rotation'),
    ('key_rotation_aborted','key_rotation'),('envelope_migration_batch_completed',null),
    ('signature_key_created','key_rotation'),('signature_key_activated','key_rotation'),
    ('signature_key_retired','key_rotation'),('ledger_verified','restore_integrity'),
    ('ledger_verification_failed','restore_integrity'),('audit_fallback_resent',null),
    ('monthly_digest',null),('archive_exported',null),('digest_timestamped',null),
    ('scheduler_job_completed',null),('scheduler_job_reconciled',null),('incident_detected',null)
), flags(has_secret,has_source) as (values (false,false),(false,true),(true,false),(true,true))
select is(
    public.ledger_auxiliary_expected_chains(
        entry_type,
        case when has_secret then '550e8400-e29b-41d4-a716-446655440000'::uuid end,
        case when has_source then '22000000-0000-4000-8000-000000000001'::uuid end
    ),
    (case when has_secret then '[{"chain_type":"secret","chain_id":"secret:550e8400-e29b-41d4-a716-446655440000"}]'::jsonb else '[]'::jsonb end)
    || (case when has_source then '[{"chain_type":"audit","chain_id":"audit"}]'::jsonb else '[]'::jsonb end)
    || (case when purpose is not null then jsonb_build_array(jsonb_build_object('chain_type',purpose,'chain_id',purpose)) else '[]'::jsonb end),
    format('fixed membership: %s target=%s source=%s',entry_type,has_secret,has_source)
) from cases cross join flags;

select is(public.ledger_auxiliary_expected_chains('unknown',null,null), null::jsonb,
    'unknown entry types are rejected instead of silently treated as empty membership');
select is(public.ledger_auxiliary_expected_chains('secret_created','550e8400-e29b-41d4-0716-446655440000',null), null::jsonb,
    'invalid UUID variant is rejected in the auxiliary contract');

select ok(public.ledger_auxiliary_chain_scope_valid('[]'), 'empty scope is represented explicitly');
select ok(public.ledger_auxiliary_chain_scope_valid(
    '[{"chain_type":"secret","chain_id":"secret:550e8400-e29b-41d4-a716-446655440000"},{"chain_type":"audit","chain_id":"audit"},{"chain_type":"key_rotation","chain_id":"key_rotation"}]'),
    'canonical three-member scope is valid');
select ok(not public.ledger_auxiliary_chain_scope_valid('[{"chain_type":"audit","chain_id":"audit"},{"chain_type":"audit","chain_id":"audit"}]'),
    'duplicate scope is rejected');
select ok(not public.ledger_auxiliary_chain_scope_valid('[{"chain_type":"key_rotation","chain_id":"key_rotation"},{"chain_type":"restore_integrity","chain_id":"restore_integrity"}]'),
    'both purpose scopes cannot be silently accepted');
select ok(not public.ledger_auxiliary_chain_scope_valid('[{"chain_type":"audit","chain_id":"audit","extra":true}]'),
    'unknown scope member key is rejected');
select ok(not public.ledger_auxiliary_chain_scope_valid('[{"chain_type":"secret","chain_id":"secret:550E8400-E29B-41D4-A716-446655440000"}]'),
    'noncanonical scope UUID is rejected');
select ok(not public.ledger_auxiliary_chain_scope_valid(null), 'null scope is rejected');

-- Fixed synthetic structural data; no actual key or SBC signature is used
-- and SQL is not claimed to verify the signature cryptographically.
create temp table auxiliary_contract_fixture as
select jsonb_build_object(
    'schema','mipsorcu.ledger.auxiliary.links.v1',
    'activation_digest',repeat('c',64),
    'global_ledger_entry_id','20000000-0000-4000-8000-000000000001',
    'global_sequence_no',9,
    'global_entry_hash',repeat('b',64),
    'signature_key_version',1,
    'chain_links',jsonb_build_array(
        jsonb_build_object('chain_type','secret','chain_id','secret:550e8400-e29b-41d4-a716-446655440000',
            'chain_sequence_no',1,'chain_previous_entry_hash',repeat('0',64)),
        jsonb_build_object('chain_type','audit','chain_id','audit',
            'chain_sequence_no',2,'chain_previous_entry_hash',repeat('a',64)),
        jsonb_build_object('chain_type','key_rotation','chain_id','key_rotation',
            'chain_sequence_no',1,'chain_previous_entry_hash',repeat('0',64))
    ),
    'signature',repeat('d',128)) as bundle,
    jsonb_build_array(
        jsonb_build_object('chain_type','secret','chain_id','secret:550e8400-e29b-41d4-a716-446655440000',
            'last_sequence_no',0,'last_global_entry_hash',repeat('0',64)),
        jsonb_build_object('chain_type','audit','chain_id','audit',
            'last_sequence_no',1,'last_global_entry_hash',repeat('a',64)),
        jsonb_build_object('chain_type','key_rotation','chain_id','key_rotation',
            'last_sequence_no',0,'last_global_entry_hash',repeat('0',64))
    ) as heads;

create function test_helpers.auxiliary_bundle_valid(p_bundle jsonb, p_heads jsonb, p_prior bigint default 5)
returns boolean language sql as $$
    select public.ledger_auxiliary_bundle_is_valid(
        p_bundle, '20000000-0000-4000-8000-000000000001', 9, decode(repeat('bb',32),'hex'),
        1, 'key_rotation_reencrypted', '550e8400-e29b-41d4-a716-446655440000',
        '22000000-0000-4000-8000-000000000001', decode(repeat('cc',32),'hex'), p_prior, p_heads);
$$;

select ok(test_helpers.auxiliary_bundle_valid(bundle,heads),
    'exact ordered membership and independently supplied heads pass structural validation')
from auxiliary_contract_fixture;

select ok(public.ledger_auxiliary_bundle_is_valid(
    bundle || '{"chain_links":[]}'::jsonb,
    '20000000-0000-4000-8000-000000000001',9,decode(repeat('bb',32),'hex'),
    1,'audit_fallback_resent',null,null,decode(repeat('cc',32),'hex'),5,'[]'),
    'explicitly signed empty membership is structurally valid')
from auxiliary_contract_fixture;

select ok(not test_helpers.auxiliary_bundle_valid(bad,heads), label)
from auxiliary_contract_fixture f
cross join lateral (values
    ('unknown top-level field',f.bundle || '{"unknown":true}'),
    ('missing explicit signature',f.bundle - 'signature'),
    ('wrong schema',f.bundle || '{"schema":"mipsorcu.ledger.auxiliary.links.v2"}'),
    ('wrong activation digest',f.bundle || jsonb_build_object('activation_digest',repeat('e',64))),
    ('wrong global id',f.bundle || '{"global_ledger_entry_id":"20000000-0000-4000-8000-000000000002"}'),
    ('wrong global sequence',f.bundle || '{"global_sequence_no":10}'),
    ('noninteger global sequence wire',f.bundle || '{"global_sequence_no":9.0}'),
    ('wrong global hash',f.bundle || jsonb_build_object('global_entry_hash',repeat('e',64))),
    ('wrong key version',f.bundle || '{"signature_key_version":2}'),
    ('invalid signature shape',f.bundle || jsonb_build_object('signature',repeat('d',127))),
    ('noncanonical uppercase signature',f.bundle || jsonb_build_object('signature',repeat('D',128))),
    ('missing membership',jsonb_set(f.bundle,'{chain_links}',(f.bundle->'chain_links') - 1)),
    ('duplicate membership',jsonb_set(f.bundle,'{chain_links,1}',f.bundle->'chain_links'->0)),
    ('unexpected membership',jsonb_set(f.bundle,'{chain_links,1,chain_id}','"restore_integrity"')),
    ('reordered memberships',jsonb_set(f.bundle,'{chain_links}',jsonb_build_array(f.bundle->'chain_links'->1,f.bundle->'chain_links'->0,f.bundle->'chain_links'->2))),
    ('extra membership',jsonb_set(f.bundle,'{chain_links}',(f.bundle->'chain_links') || jsonb_build_array(f.bundle->'chain_links'->0))),
    ('unknown link field',jsonb_set(f.bundle,'{chain_links,0}',(f.bundle->'chain_links'->0) || '{"extra":1}')),
    ('link sequence gap',jsonb_set(f.bundle,'{chain_links,1,chain_sequence_no}','3')),
    ('noninteger link sequence wire',jsonb_set(f.bundle,'{chain_links,0,chain_sequence_no}','1.0')),
    ('link sequence overflow',jsonb_set(f.bundle,'{chain_links,0,chain_sequence_no}','9223372036854775808')),
    ('wrong previous hash',jsonb_set(f.bundle,'{chain_links,1,chain_previous_entry_hash}',to_jsonb(repeat('e',64))))
) as cases(label,bad);

select ok(not test_helpers.auxiliary_bundle_valid(bundle, bad), label)
from auxiliary_contract_fixture f
cross join lateral (values
    ('missing observed head',f.heads - 1),
    ('foreign observed head',jsonb_set(f.heads,'{1,chain_id}','"key_rotation"')),
    ('duplicate observed head',jsonb_set(f.heads,'{1}',f.heads->0)),
    ('contradictory observed head sequence',jsonb_set(f.heads,'{1,last_sequence_no}','2')),
    ('contradictory observed head hash',jsonb_set(f.heads,'{1,last_global_entry_hash}',to_jsonb(repeat('e',64))))
) as cases(label,bad);

select ok(not test_helpers.auxiliary_bundle_valid(bundle,heads,9),
    'entry at activation boundary is not eligible for new auxiliary records')
from auxiliary_contract_fixture;

select ok(not test_helpers.auxiliary_bundle_valid(bundle,heads,10),
    'entry before activation boundary is rejected')
from auxiliary_contract_fixture;

select is(
    public.rpc_auxiliary_ledger_head_snapshot('[{"chain_type":"audit","chain_id":"audit"}]'),
    jsonb_build_object(
        'global_head',jsonb_build_object('last_sequence_no',0,'last_entry_hash',repeat('0',64)),
        'requested_chains','[{"chain_type":"audit","chain_id":"audit"}]'::jsonb,
        'activation','null'::jsonb,'heads','[]'::jsonb),
    'inactive read is a single exact observation and does not issue activation or heads'
);

select throws_ok(
    $$select public.rpc_auxiliary_ledger_head_snapshot('[{"chain_type":"audit","chain_id":"audit"},{"chain_type":"audit","chain_id":"audit"}]')$$,
    '22023','invalid_auxiliary_chain_scope','duplicate head read scope is rejected'
);

select ok(not exists (
    select 1 from (values ('anon'),('authenticated'),('service_role'),('mipsorcu_auditor')) roles(role_name)
    cross join (values
        ('public.ledger_auxiliary_expected_chains(text,uuid,uuid)'),
        ('public.ledger_auxiliary_chain_scope_valid(jsonb)'),
        ('public.ledger_auxiliary_bundle_is_valid(jsonb,uuid,bigint,bytea,integer,text,uuid,uuid,bytea,bigint,jsonb)')
    ) functions(signature)
    where has_function_privilege(role_name,signature,'execute')
), 'private validators are not executable by runtime roles');

select ok(has_function_privilege('service_role','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('anon','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('authenticated','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute')
 and not has_function_privilege('mipsorcu_auditor','public.rpc_auxiliary_ledger_head_snapshot(jsonb)','execute'),
 'writer snapshot read-only grant is limited to service_role');

select * from finish();
rollback;
