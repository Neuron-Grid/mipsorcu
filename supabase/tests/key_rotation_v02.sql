begin;

\ir _support/common.psql

select no_plan();

select lives_ok($$select * from public.rpc_register_ledger_signing_public_key(1, decode(repeat('11', 32), 'hex'))$$,
    'test signing key is active');

create temp table v02_fixture as
select * from test_helpers.write_secret_version_v02_fixture(
    '00000000-0000-4000-8000-000000001501', 'encrypt_create',
    '950e8400-e29b-41d4-a716-446655440001', 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z', 1, 'ab', '01');
create temp table legacy_fixture as
select * from test_helpers.write_secret_version_fixture(
    '00000000-0000-4000-8000-000000001502', 'encrypt_create',
    '950e8400-e29b-41d4-a716-446655440002', 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
    '2026-04-08T12:00:00Z', 1, 'ab', '02');
create temp table v02_before as
select sv.* from public.secret_versions sv join v02_fixture f on f.secret_version_id = sv.id;

select is((select count(*)::integer from public.rpc_list_key_rotation_batch(1, 10)), 1,
    'legacy batch excludes v0.2 rows');
select is((select count(*)::integer from public.rpc_list_v02_key_rotation_batch(1, 10)), 1,
    'v0.2 batch excludes legacy rows');
select is((select remaining_count from public.rpc_key_rotation_status(1)), 2::bigint,
    'global remaining count includes both formats');
select ok(has_function_privilege('service_role', 'public.rpc_list_v02_key_rotation_batch(integer,integer)', 'EXECUTE'),
    'service role can list v0.2 batch');
select ok(has_function_privilege('service_role', 'public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)', 'EXECUTE'),
    'service role can apply v0.2 batch');
select ok(not has_function_privilege('authenticated', 'public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)', 'EXECUTE')
    and not has_function_privilege('anon', 'public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)', 'EXECUTE')
    and not has_function_privilege('mipsorcu_auditor', 'public.rpc_apply_v02_key_rotation_batch(uuid,integer,integer,jsonb,uuid,text,jsonb)', 'EXECUTE'),
    'v0.2 mutation unavailable outside the service role');
select ok(not has_function_privilege('authenticated', 'public.rpc_list_v02_key_rotation_batch(integer,integer)', 'EXECUTE')
    and not has_function_privilege('anon', 'public.rpc_list_v02_key_rotation_batch(integer,integer)', 'EXECUTE')
    and not has_function_privilege('mipsorcu_auditor', 'public.rpc_list_v02_key_rotation_batch(integer,integer)', 'EXECUTE'),
    'v0.2 list is service-role scoped');

create temp table v02_request as
select jsonb_build_array(jsonb_build_object('id', id,
    'old_wrapped_dek', '\x' || encode(wrapped_dek, 'hex'),
    'new_wrapped_dek', '\x' || repeat('dd', 72))) as rows,
    test_helpers.ledger_entry_json(
        '00000000-0000-4000-8000-000000001503', 1, 'key_rotation_reencrypted',
        '2026-04-08T12:01:00Z', '00000000-0000-4000-8000-000000001504',
        '00000000-0000-4000-8000-000000001505', null, null, null, null, 'success', null,
        jsonb_build_object('old_key_version', 1, 'new_key_version', 2,
            'batch_size', 1, 'processed_count', 1, 'remaining_count', 1),
        repeat('00', 32), repeat('01', 32)) as ledger_entry
from v02_before;

select throws_ok($$select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2, (select rows from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z', null)$$,
    '22023', 'invalid_rpc_input', 'missing ledger is rejected');
select throws_ok($$select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2,
    (select jsonb_set(rows, '{0,old_wrapped_dek}', to_jsonb('\x' || repeat('ee', 72))) from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z', (select ledger_entry from v02_request))$$,
    '40001', 'key_rotation_conflict', 'nonmatching original envelope is rejected');
select throws_ok($$select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2, (select rows || rows from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z', (select ledger_entry from v02_request))$$,
    '22023', 'invalid_rpc_input', 'duplicate version IDs are rejected');
select throws_ok($$select * from public.rpc_apply_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2,
    (select jsonb_build_array(jsonb_build_object('id', id, 'encrypted_data_key', '\x' || repeat('aa', 73))) from v02_before))$$,
    '40001', 'key_rotation_conflict', 'legacy path rejects v0.2 rows');
select throws_ok($$select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2, (select rows from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z',
    (select jsonb_set(ledger_entry, '{p_payload,remaining_count}', '0') from v02_request))$$,
    '22023', 'invalid_rpc_input', 'wrong signed count rolls back the update');
select is((select sv.wrapped_dek from public.secret_versions sv join v02_before b on b.id=sv.id),
    (select wrapped_dek from v02_before), 'failed requests leave the original envelope intact');
select is((select count(*)::bigint from public.ledger_entries), 0::bigint, 'failed requests add no ledger rows');
select is((select count(*)::bigint from public.audit_events where request_id='00000000-0000-4000-8000-000000001504'),
    0::bigint, 'failed requests add no audit rows');

grant select on v02_request to service_role;
create temp table v02_result (processed_count bigint, remaining_count bigint, ledger_receipt jsonb);
grant insert on v02_result to service_role;
set local role service_role;
insert into v02_result select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2, (select rows from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z', (select ledger_entry from v02_request));
reset role;
select ok((select ledger_receipt is null from v02_result), 'inactive v0.2 rotation returns no auxiliary ledger receipt');
select is((select processed_count from v02_result), 1::bigint, 'one v0.2 row processed');
select is((select remaining_count from v02_result), 1::bigint, 'legacy row remains under old key');
select ok((select (sv.key_version, sv.kek_version) = (2,2) and sv.encrypted_data_key is null
    and sv.wrapped_dek=decode(repeat('dd',72),'hex')
    and sv.ciphertext=b.ciphertext and sv.nonce_or_iv=b.nonce_or_iv and sv.aad_context=b.aad_context
    and sv.secret_id=b.secret_id and sv.version=b.version and sv.created_at=b.created_at
    from public.secret_versions sv join v02_before b on sv.id=b.id),
    'only wrapping fields change; payload and identity unchanged');
select is((select count(*)::bigint from public.ledger_entries where request_id='00000000-0000-4000-8000-000000001504'),
    1::bigint, 'successful batch adds exactly one ledger row');
select is((select count(*)::bigint from public.audit_events where request_id='00000000-0000-4000-8000-000000001504'),
    1::bigint, 'successful batch adds exactly one audit row');
select throws_ok($$select * from public.rpc_apply_v02_key_rotation_batch(
    '00000000-0000-4000-8000-000000001504', 1, 2, (select rows from v02_request),
    '00000000-0000-4000-8000-000000001505', '2026-04-08T12:01:00Z', (select ledger_entry from v02_request))$$,
    '40001', 'key_rotation_conflict', 'old envelope cannot be applied twice');
select throws_ok($$select * from public.rpc_complete_key_rotation(
    '00000000-0000-4000-8000-000000001506',1,2,
    '00000000-0000-4000-8000-000000001516','2026-04-08T12:02:00Z',
    test_helpers.key_rotation_completion_entry(
        '00000000-0000-4000-8000-000000001526',2,
        '00000000-0000-4000-8000-000000001506','00000000-0000-4000-8000-000000001516',
        1,2,repeat('01',32),repeat('02',32)))$$,
    '23514', 'key_rotation_incomplete', 'remaining legacy rows prevent retirement');

-- Synthetic historical inconsistency: the wrapper's KEK field must also count.
update public.secret_versions sv set kek_version=1 from v02_before b where sv.id=b.id;
select is((select remaining_count from public.rpc_key_rotation_status(1)), 2::bigint,
    'a mismatched historical v0.2 row remains counted under its KEK version');
select is((select count(*)::bigint from public.rpc_list_v02_key_rotation_batch(1,10)), 0::bigint,
    'an inconsistent v0.2 row is not offered for rewrap');

select * from finish();
rollback;
