begin;

\ir _support/common.psql

select no_plan();

create function test_helpers.write_with_ledger(
    p_request_id uuid,
    p_action text,
    p_secret_id uuid,
    p_secret_version_id uuid,
    p_version integer,
    p_ciphertext_byte text,
    p_nonce_byte text,
    p_ledger_entries jsonb
)
returns table (
    secret_id uuid,
    secret_version_id uuid,
    version integer,
    purged_version_ids uuid[]
)
language sql
as $$
    select r.secret_id,r.secret_version_id,r.version,r.purged_version_ids
    from public.rpc_write_secret_version(
        p_request_id,
        p_action,
        p_secret_id,
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'confidential',
        'sbc-device-1',
        ('2026-04-08T12:00:00Z'::timestamptz + make_interval(secs => p_version)),
        p_version,
        decode(repeat(p_ciphertext_byte, 32), 'hex'),
        decode(repeat('bb', 73), 'hex'),
        1,
        'xchacha20-poly1305',
        decode(repeat(p_nonce_byte, 24), 'hex'),
        test_helpers.aad_context(
            p_secret_id,
            p_version,
            'f47ac10b-58cc-4372-a567-0e02b2c3d479',
            'confidential',
            to_char(
                '2026-04-08T12:00:00Z'::timestamptz + make_interval(secs => p_version),
                'YYYY-MM-DD"T"HH24:MI:SS"Z"'
            )
        ),
        p_secret_version_id,
        p_ledger_entries
    ) as r;
$$;

create temp table create_result as
select *
from test_helpers.write_with_ledger(
    '00000000-0000-4000-8000-000000000101',
    'encrypt_create',
    '550e8400-e29b-41d4-a716-446655440000',
    '66000000-0000-4000-8000-000000000001',
    1,
    'a1',
    '01',
    jsonb_build_array(test_helpers.ledger_entry_json(
        '20000000-0000-4000-8000-000000000101',
        1,
        'secret_created',
        '2026-04-08T12:00:01Z',
        '00000000-0000-4000-8000-000000000101',
        '22000000-0000-4000-8000-000000000101',
        '550e8400-e29b-41d4-a716-446655440000',
        '66000000-0000-4000-8000-000000000001',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'sbc-device-1',
        'success',
        null,
        '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":1}'::jsonb,
        repeat('00', 32),
        repeat('11', 32)
    ))
);

select is(
    (select count(*)::integer from public.audit_events where action = 'encrypt_create'),
    1,
    'secret create appends authoritative audit event'
);

select is(
    (select count(*)::integer from public.ledger_entries where entry_type = 'secret_created'),
    1,
    'secret create appends secret_created ledger entry'
);

select *
from test_helpers.write_with_ledger(
    '00000000-0000-4000-8000-000000000102',
    'encrypt_rotate',
    '550e8400-e29b-41d4-a716-446655440000',
    '66000000-0000-4000-8000-000000000002',
    2,
    'a2',
    '02',
    jsonb_build_array(test_helpers.ledger_entry_json(
        '20000000-0000-4000-8000-000000000102',
        2,
        'secret_version_created',
        '2026-04-08T12:00:02Z',
        '00000000-0000-4000-8000-000000000102',
        '22000000-0000-4000-8000-000000000102',
        '550e8400-e29b-41d4-a716-446655440000',
        '66000000-0000-4000-8000-000000000002',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'sbc-device-1',
        'success',
        null,
        '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":2}'::jsonb,
        repeat('11', 32),
        repeat('22', 32)
    ))
);

select is(
    (select count(*)::integer from public.ledger_entries where entry_type = 'secret_version_created'),
    1,
    'secret rotation appends secret_version_created ledger entry'
);

select *
from test_helpers.write_with_ledger(
    '00000000-0000-4000-8000-000000000103',
    'encrypt_rotate',
    '550e8400-e29b-41d4-a716-446655440000',
    '66000000-0000-4000-8000-000000000003',
    3,
    'a3',
    '03',
    jsonb_build_array(test_helpers.ledger_entry_json(
        '20000000-0000-4000-8000-000000000103',
        3,
        'secret_version_created',
        '2026-04-08T12:00:03Z',
        '00000000-0000-4000-8000-000000000103',
        '22000000-0000-4000-8000-000000000103',
        '550e8400-e29b-41d4-a716-446655440000',
        '66000000-0000-4000-8000-000000000003',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'sbc-device-1',
        'success',
        null,
        '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":3}'::jsonb,
        repeat('22', 32),
        repeat('33', 32)
    ))
);

select *
from test_helpers.write_with_ledger(
    '00000000-0000-4000-8000-000000000104',
    'encrypt_rotate',
    '550e8400-e29b-41d4-a716-446655440000',
    '66000000-0000-4000-8000-000000000004',
    4,
    'a4',
    '04',
    jsonb_build_array(test_helpers.ledger_entry_json(
        '20000000-0000-4000-8000-000000000104',
        4,
        'secret_version_created',
        '2026-04-08T12:00:04Z',
        '00000000-0000-4000-8000-000000000104',
        '22000000-0000-4000-8000-000000000104',
        '550e8400-e29b-41d4-a716-446655440000',
        '66000000-0000-4000-8000-000000000004',
        'f47ac10b-58cc-4372-a567-0e02b2c3d479',
        'sbc-device-1',
        'success',
        null,
        '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":4}'::jsonb,
        repeat('33', 32),
        repeat('44', 32)
    ))
);

create temp table fifth_result as
select *
from test_helpers.write_with_ledger(
    '00000000-0000-4000-8000-000000000105',
    'encrypt_rotate',
    '550e8400-e29b-41d4-a716-446655440000',
    '66000000-0000-4000-8000-000000000005',
    5,
    'a5',
    '05',
    jsonb_build_array(
        test_helpers.ledger_entry_json(
            '20000000-0000-4000-8000-000000000105',
            5,
            'secret_version_created',
            '2026-04-08T12:00:05Z',
            '00000000-0000-4000-8000-000000000105',
            '22000000-0000-4000-8000-000000000105',
            '550e8400-e29b-41d4-a716-446655440000',
            '66000000-0000-4000-8000-000000000005',
            'f47ac10b-58cc-4372-a567-0e02b2c3d479',
            'sbc-device-1',
            'success',
            null,
            '{"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":5}'::jsonb,
            repeat('44', 32),
            repeat('55', 32)
        ),
        test_helpers.ledger_entry_json(
            '20000000-0000-4000-8000-000000000106',
            6,
            'secret_version_purged',
            '2026-04-08T12:00:06Z',
            '00000000-0000-4000-8000-000000000105',
            '22000000-0000-4000-8000-000000000106',
            '550e8400-e29b-41d4-a716-446655440000',
            '66000000-0000-4000-8000-000000000001',
            'f47ac10b-58cc-4372-a567-0e02b2c3d479',
            'sbc-device-1',
            'success',
            null,
            '{"key_version":1,"retention_limit":4,"version":1}'::jsonb,
            repeat('55', 32),
            repeat('66', 32)
        )
    )
);

select is(
    (select array_length(purged_version_ids, 1) from fifth_result),
    1,
    'fifth version purges one old version'
);

select is(
    (select count(*)::integer from public.ledger_entries where entry_type = 'secret_version_purged'),
    1,
    'purge appends secret_version_purged ledger entry'
);

select is(
    (select last_sequence_no from public.ledger_chain_state where chain_id = 'global'),
    6::bigint,
    'write path ledger entries advance the global hash chain'
);

select *
from public.rpc_append_audit_event_with_ledger(
    '22000000-0000-4000-8000-000000000201',
    '00000000-0000-4000-8000-000000000201',
    null,
    null,
    'restore_test',
    null,
    'success',
    null,
    '{"sample_count":3,"success_count":3,"failure_count":0,"duration_ms":12,"trigger":"cli","source_event_at":"2026-04-08T12:00:07Z"}'::jsonb,
    '20000000-0000-4000-8000-000000000201',
    7,
    'restore_test_completed',
    '2026-04-08T12:00:07Z',
    '22000000-0000-4000-8000-000000000201',
    null,
    null,
    '{"sample_count":3,"success_count":3,"failure_count":0,"duration_ms":12,"trigger":"cli"}'::jsonb,
    1,
    decode(repeat('66', 32), 'hex'),
    decode(repeat('77', 32), 'hex'),
    'sha3-256',
    decode(repeat('aa', 64), 'hex'),
    'ed25519',
    1
);

select is(
    (select count(*)::integer from public.ledger_entries where entry_type = 'restore_test_completed'),
    1,
    'restore test completion appends restore_test_completed ledger entry'
);

select *
from public.rpc_append_audit_event_with_ledger(
    '22000000-0000-4000-8000-000000000202',
    '00000000-0000-4000-8000-000000000202',
    null,
    null,
    'integrity_check',
    null,
    'success',
    null,
    '{"checked_secret_count":1,"checked_secret_version_count":4,"checked_audit_event_count":7,"violation_count":0,"duration_ms":9,"source_event_at":"2026-04-08T12:00:08Z"}'::jsonb,
    '20000000-0000-4000-8000-000000000202',
    8,
    'integrity_check_completed',
    '2026-04-08T12:00:08Z',
    '22000000-0000-4000-8000-000000000202',
    null,
    null,
    '{"checked_secret_count":1,"checked_secret_version_count":4,"checked_audit_event_count":7,"violation_count":0,"duration_ms":9}'::jsonb,
    1,
    decode(repeat('77', 32), 'hex'),
    decode(repeat('88', 32), 'hex'),
    'sha3-256',
    decode(repeat('aa', 64), 'hex'),
    'ed25519',
    1
);

select is(
    (select count(*)::integer from public.ledger_entries where entry_type = 'integrity_check_completed'),
    1,
    'integrity check completion appends integrity_check_completed ledger entry'
);

select is(
    (
        select count(*)::integer
        from public.ledger_entries
        where public.ledger_payload_has_forbidden_key(payload)
    ),
    0,
    'use-case ledger payloads do not contain forbidden keys'
);

select is(
    to_regclass('public.secret_nonce_ledger'),
    null,
    'nonce complete-history table is not introduced'
);

select throws_like(
    $$
        select *
        from public.rpc_append_audit_event_with_ledger(
            '22000000-0000-4000-8000-000000000203',
            '00000000-0000-4000-8000-000000000203',
            null, null, 'monthly_digest_generate', null, 'success', null,
            '{"digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","end_sequence_no":8,"entry_count":1,"signature_key_version":1,"start_sequence_no":8,"target_year_month":"2026-04","source_event_at":"2026-04-08T12:00:09Z"}'::jsonb,
            '20000000-0000-4000-8000-000000000203', 9, 'archive_exported',
            '2026-04-08T12:00:09Z',
            '22000000-0000-4000-8000-000000000203', null, null,
            '{"archive_key":"monthly-digests/2026-04.json","digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_year_month":"2026-04"}'::jsonb,
            1, decode(repeat('88', 32), 'hex'), decode(repeat('99', 32), 'hex'),
            'sha3-256', decode(repeat('aa', 64), 'hex'), 'ed25519', 1
        )
    $$,
    '%invalid_rpc_input%',
    'atomic audit ledger RPC rejects a digest action paired with archive entry type'
);

select throws_like(
    $$
        select *
        from public.rpc_append_audit_event_with_ledger(
            '22000000-0000-4000-8000-000000000204',
            '00000000-0000-4000-8000-000000000204',
            null, null, 'archive_export', null, 'success', null,
            '{"archive_key":"monthly-digests/2026-04.json","digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_year_month":"2026-04","source_event_at":"2026-04-08T12:00:10Z"}'::jsonb,
            '20000000-0000-4000-8000-000000000204', 9, 'archive_exported',
            '2026-04-08T12:00:10Z',
            '22000000-0000-4000-8000-000000000205', null, null,
            '{"archive_key":"monthly-digests/2026-04.json","digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_year_month":"2026-04"}'::jsonb,
            1, decode(repeat('88', 32), 'hex'), decode(repeat('99', 32), 'hex'),
            'sha3-256', decode(repeat('aa', 64), 'hex'), 'ed25519', 1
        )
    $$,
    '%invalid_rpc_input%',
    'atomic audit ledger RPC rejects a source event id that differs from the audit id'
);

select throws_like(
    $$
        select *
        from public.rpc_append_audit_event_with_ledger(
            '22000000-0000-4000-8000-000000000206',
            '00000000-0000-4000-8000-000000000206',
            null, null, 'archive_export', null, 'success', null,
            '{"archive_key":"monthly-digests/2026-04.json","digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_year_month":"2026-04","source_event_at":"2026-04-08T12:00:11Z"}'::jsonb,
            '20000000-0000-4000-8000-000000000206', 9, 'archive_exported',
            '2026-04-08T12:00:10Z',
            '22000000-0000-4000-8000-000000000206', null, null,
            '{"archive_key":"monthly-digests/2026-04.json","digest_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","target_year_month":"2026-04"}'::jsonb,
            1, decode(repeat('88', 32), 'hex'), decode(repeat('99', 32), 'hex'),
            'sha3-256', decode(repeat('aa', 64), 'hex'), 'ed25519', 1
        )
    $$,
    '%invalid_rpc_input%',
    'atomic audit ledger RPC rejects a source event time that differs from audit metadata'
);

-- Exercise each new pair through the live RPC, including rollback of the
-- audit insert when the ledger rejects a stale sequence.
create function test_helpers.append_operational(
    seq integer, action_name text, kind text, metadata jsonb, payload jsonb
) returns void language plpgsql as $$
declare
    event_id uuid := gen_random_uuid();
    event_time text := '2026-04-08T12:01:00Z';
begin
    perform public.rpc_append_audit_event_with_ledger(
        event_id, gen_random_uuid(), null, null, action_name, null, 'success', null,
        metadata || jsonb_build_object('source_event_at', event_time),
        gen_random_uuid(), seq, kind, event_time, event_id, null, null, payload,
        1, decode(repeat(to_hex(17 * (seq - 1)), 32), 'hex'),
        decode(repeat(to_hex(17 * seq), 32), 'hex'),
        'sha3-256', decode(repeat('aa', 64), 'hex'), 'ed25519', 1
    );
end;
$$;

select throws_like(
    $$select test_helpers.append_operational(10, 'archive_export', 'archive_exported',
        '{"target_year_month":"2026-04"}',
        jsonb_build_object('target_year_month', '2026-04', 'archive_key', 'digests/2026-04/digest.json', 'digest_hash', repeat('a', 64)))$$,
    '%sequence%', 'stale ledger head rejects the entire operation'
);
select is((select count(*) from public.audit_events where action = 'archive_export'), 0::bigint,
    'rejected ledger operation left no archive success audit');

select test_helpers.append_operational(9, 'scheduler_job_completed', 'scheduler_job_completed',
    '{"job_name":"monthly_digest_generate","started_at":"2026-04-08T12:00:59Z","completed_at":"2026-04-08T12:01:00Z","duration_ms":1000,"result_summary":{}}',
    '{"job_name":"monthly_digest_generate","duration_ms":1000,"trigger":"background"}');

select test_helpers.append_operational(10, 'monthly_digest_generate', 'monthly_digest',
    jsonb_build_object('target_year_month', '2026-04', 'digest_hash', repeat('a', 64),
        'end_sequence_no', 8, 'start_sequence_no', 1, 'entry_count', 8, 'signature_key_version', 1),
    jsonb_build_object('target_year_month', '2026-04', 'digest_hash', repeat('a', 64),
        'end_sequence_no', 8, 'start_sequence_no', 1, 'entry_count', 8, 'sbc_signature', repeat('b', 128)));

select test_helpers.append_operational(11, 'archive_export', 'archive_exported',
    '{"target_year_month":"2026-04"}',
    jsonb_build_object('target_year_month', '2026-04', 'archive_key', 'digests/2026-04/digest.json',
        'digest_hash', repeat('a', 64)));

select test_helpers.append_operational(12, 'digest_timestamping', 'digest_timestamped',
    '{"target_year_month":"2026-04"}',
    jsonb_build_object('target_year_month', '2026-04', 'timestamp_token_hash', repeat('b', 64),
        'digest_hash', repeat('a', 64)));

select is((select count(*) from public.ledger_entries l join public.audit_events a
    on l.source_event_id = a.id and l.request_id = a.request_id
    where l.sequence_no between 9 and 12 and a.result = 'success'), 4::bigint,
    'each operational success is bound to its own audit event and request');

select throws_ok(
    $$select test_helpers.append_operational(13, 'digest_timestamping', 'digest_timestamped',
        '{"target_year_month":"2026-04"}',
        jsonb_build_object('target_year_month', '2026-04', 'timestamp_token_hash', repeat('c', 64),
            'digest_hash', repeat('a', 64)))$$,
    '22023', 'invalid_rpc_input', 'an existing token hash cannot be replaced'
);
select is((select count(*) from public.audit_events where action = 'digest_timestamping'),
    1::bigint, 'token conflict did not leave a second success audit');


-- Exact new scheduler run evidence. All mismatches must roll back atomically.
create function test_helpers.append_bound_scheduler(
    p_metadata_override jsonb,
    p_payload_override jsonb
)
returns void
language plpgsql
as $$
begin
    perform test_helpers.append_operational(
        13, 'scheduler_job_completed', 'scheduler_job_completed',
        '{"job_name":"monthly_digest_generate","started_at":"2026-04-08T12:00:59Z","completed_at":"2026-04-08T12:01:00Z","duration_ms":1000,"result_summary":{},"scheduled_at":"2026-04-08T12:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":71}'::jsonb || p_metadata_override,
        '{"job_name":"monthly_digest_generate","duration_ms":1000,"trigger":"background","scheduled_at":"2026-04-08T12:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":71}'::jsonb || p_payload_override
    );
end;
$$;
select throws_ok($$select test_helpers.append_bound_scheduler('{}','{"scheduler_generation":72}')$$,
    '22023', 'invalid_rpc_input', 'mismatching completion generation rejected');
select throws_ok($$select test_helpers.append_bound_scheduler('{}','{"scheduled_at":"2026-04-08T12:01:00Z"}')$$,
    '22023', 'invalid_rpc_input', 'mismatching completion slot rejected');
select throws_ok($$select test_helpers.append_bound_scheduler('{}','{"scheduler_owner_id":"22222222-2222-4222-8222-222222222222"}')$$,
    '22023', 'invalid_rpc_input', 'mismatching completion owner rejected');
select throws_ok($$select test_helpers.append_bound_scheduler('{}','{"duration_ms":1001}')$$,
    '22023', 'invalid_rpc_input', 'mismatching completion summary duration rejected');
select throws_ok($$select test_helpers.append_bound_scheduler('{}','{"job_name":"monthly_archive_upload"}')$$,
    '22023', 'invalid_rpc_input', 'mismatching completion job rejected');
select is((select count(*) from public.audit_events where action = 'scheduler_job_completed'), 1::bigint,
    'rejected identities did not append a success audit');
select lives_ok($$select test_helpers.append_bound_scheduler('{}','{}')$$,
    'matching exact identity appends both documents');
select ok(exists(
    select 1 from public.ledger_entries l join public.audit_events a
      on l.source_event_id = a.id and l.request_id = a.request_id
    where l.entry_type = 'scheduler_job_completed'
      and l.payload ->> 'scheduler_generation' = '71'
      and l.payload -> 'scheduled_at' = a.metadata_json -> 'scheduled_at'
      and l.payload -> 'scheduler_owner_id' = a.metadata_json -> 'scheduler_owner_id'
    ), 'successful signed payload and audit carry exact matching identity');

-- Read-only recovery candidates bind lookup to the actual held run.
select is(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','11111111-1111-4111-8111-111111111111',1),
    '[]'::jsonb,'no current held run means no candidate');
select is(public.rpc_acquire_scheduler_lock(
    'monthly_digest_generate','11111111-1111-4111-8111-111111111111','2026-04-08T12:00:00Z',3600
    )->>'acquired','true','claim a fixture slot');
select is(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','11111111-1111-4111-8111-111111111111',1),
    '[]'::jsonb,'active lease not a recovery candidate');
select ok(public.rpc_release_scheduler_lock(
    'monthly_digest_generate','11111111-1111-4111-8111-111111111111',1),'release fixture lease');
select is(jsonb_array_length(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','11111111-1111-4111-8111-111111111111',1)),
    1,'enumerate by slot even when the candidate generation disagrees');
select is(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','11111111-1111-4111-8111-111111111111',71)
    ,'[]'::jsonb,'caller cannot select a different run generation');
select is(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','22222222-2222-4222-8222-222222222222',1)
    ,'[]'::jsonb,'caller cannot select a different owner');
select test_helpers.append_operational(14, 'scheduler_job_completed','scheduler_job_completed',
    '{"job_name":"monthly_digest_generate","started_at":"2026-04-08T12:00:59Z","completed_at":"2026-04-08T12:01:00Z","duration_ms":1000,"result_summary":{},"scheduled_at":"2026-04-08T12:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1}',
    '{"job_name":"monthly_digest_generate","duration_ms":1000,"trigger":"background","scheduled_at":"2026-04-08T12:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1}');
select is(jsonb_array_length(public.rpc_scheduler_recovery_completion_candidates(
    'monthly_digest_generate','2026-04-08T12:00:00Z','11111111-1111-4111-8111-111111111111',1)),
    2,'conflicting completion rows remain visible for independent refusal');
select is(public.rpc_scheduler_recovery_snapshot('monthly_digest_generate')->'run'->>'status',
    'started','lookup cannot settle the held run');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint)','execute'),
    'no authenticated recovery evidence RPC grant');
select ok(not has_function_privilege('anon','public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint)','execute'),
    'no anonymous recovery evidence RPC grant');
select ok(has_function_privilege('service_role','public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint)','execute'),
    'service role may read candidates');

-- Structural DB transaction tests: real cryptographic and host-scope
-- validation is independently covered by the Rust recovery fixture.
select is(public.rpc_acquire_scheduler_lock(
    'monthly_hash_chain_verify','11111111-1111-4111-8111-111111111111','2026-04-01T02:00:00Z',3600
    )->>'acquired','true','claim verification fixture slot');
select public.rpc_append_audit_event(
    '33333333-3333-4333-8333-333333333333','44444444-4444-4444-8444-444444444444',
    null,null,'scheduler_job_started',null,'success',null,
    '{"job_name":"monthly_hash_chain_verify","scheduled_at":"2026-04-01T02:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1,"started_at":"2026-04-08T12:00:59Z","source_event_at":"2026-04-08T12:00:59Z"}');
select test_helpers.append_operational(15,'scheduler_job_completed','scheduler_job_completed',
    '{"completion_ack_binding":"9696969696969696969696969696969696969696969696969696969696969696","job_name":"monthly_hash_chain_verify","started_at":"2026-04-08T12:00:59Z","completed_at":"2026-04-08T12:01:00Z","duration_ms":1000,"result_summary":{},"scheduled_at":"2026-04-01T02:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1}',
    '{"completion_ack_binding":"9696969696969696969696969696969696969696969696969696969696969696","job_name":"monthly_hash_chain_verify","duration_ms":1000,"trigger":"background","scheduled_at":"2026-04-01T02:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1}');

create function test_helpers.settle_scheduler(p_override jsonb, p_previous bytea, p_include_start boolean default true, p_include_ack boolean default true) returns void language plpgsql as $$
declare
    e uuid := gen_random_uuid();
    payload jsonb := jsonb_build_object(
        'job_name','monthly_hash_chain_verify','scheduled_at','2026-04-01T02:00:00Z',
        'scheduler_owner_id','11111111-1111-4111-8111-111111111111','scheduler_generation',1,
        'target_sequence_no',15,'reconciled_entry_hash',repeat('ff',32),
        'start_audit_event_id','33333333-3333-4333-8333-333333333333',
        'completion_ack_binding',repeat('96',32)
    ) || p_override;
begin
    if not p_include_start then payload := payload - 'start_audit_event_id'; end if;
    if not p_include_ack then payload := payload - 'completion_ack_binding'; end if;
    perform public.rpc_scheduler_reconcile_verified(
        e,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
        payload || jsonb_build_object('source_event_at','2026-04-08T12:02:00Z'),
        gen_random_uuid(),16,'scheduler_job_reconciled','2026-04-08T12:02:00Z',e,null,null,payload,
        1,p_previous,decode(repeat('ab',32),'hex'),'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1
    );
end;
$$;
select throws_ok($$select test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'))$$,
    '22023','scheduler_recovery_changed','cannot settle an active lease');
select ok(public.rpc_release_scheduler_lock('monthly_hash_chain_verify','11111111-1111-4111-8111-111111111111',1),
    'release verification fixture lease');
select is(jsonb_array_length(public.rpc_scheduler_recovery_lifecycle(
    'monthly_hash_chain_verify','2026-04-01T02:00:00Z','11111111-1111-4111-8111-111111111111',1)),
    2,'independent lifecycle observation returns start and completion');
select throws_ok($$select test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'),false)$$,
    '22023','invalid_rpc_input','legacy writer cannot create new reconciliation without start ID');
select throws_ok($$select test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'),true,false)$$,
    '22023','invalid_rpc_input','old writer without signed ACK binding cannot settle');
select throws_ok($$select test_helpers.settle_scheduler(jsonb_build_object('completion_ack_binding',repeat('97',32)),decode(repeat('ff',32),'hex'))$$,
    '22023','invalid_rpc_input','different signed ACK binding cannot settle');
select throws_ok($$select test_helpers.settle_scheduler('{"start_audit_event_id":"55555555-5555-4555-8555-555555555555"}',decode(repeat('ff',32),'hex'))$$,
    '22023','invalid_rpc_input','different start audit ID is rejected');
create function test_helpers.settle_conflicting_lifecycle(p_action text) returns void language plpgsql as $$
declare
    metadata jsonb := '{"job_name":"monthly_hash_chain_verify","scheduled_at":"2026-04-01T02:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1,"started_at":"2026-04-08T12:00:59Z"}';
begin
    if p_action='scheduler_job_started' then
        perform public.rpc_append_audit_event(gen_random_uuid(),gen_random_uuid(),null,null,p_action,null,'success',null,
            metadata || '{"source_event_at":"2026-04-08T12:00:59Z"}'::jsonb);
    else
        perform public.rpc_append_audit_event(gen_random_uuid(),gen_random_uuid(),null,null,p_action,null,'failure',null,
            metadata || '{"failed_at":"2026-04-08T12:01:01Z","error_code":"scheduler_job_timeout","retry_count":0,"source_event_at":"2026-04-08T12:01:01Z"}'::jsonb);
    end if;
    perform test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'));
end;
$$;
select throws_ok($$select test_helpers.settle_conflicting_lifecycle('scheduler_job_started')$$,
    '22023','invalid_rpc_input','duplicate start audit blocks settlement');
select throws_ok($$select test_helpers.settle_conflicting_lifecycle('scheduler_job_failed')$$,
    '22023','invalid_rpc_input','contradictory same-slot failure audit blocks settlement');
select throws_ok($$select test_helpers.settle_scheduler('{"scheduler_generation":2}',decode(repeat('ff',32),'hex'))$$,
    '22023','scheduler_recovery_changed','cannot substitute held generation');
select throws_ok($$select test_helpers.settle_scheduler('{"job_name":"monthly_archive_upload"}',decode(repeat('ff',32),'hex'))$$,
    '22023','invalid_rpc_input','unsupported job stays held');
select throws_ok($$select test_helpers.settle_scheduler(jsonb_build_object('reconciled_entry_hash',repeat('00',32)),decode(repeat('ff',32),'hex'))$$,
    '22023','invalid_rpc_input','cannot substitute verified prior hash');
select throws_like($$select test_helpers.settle_scheduler('{}',decode(repeat('00',32),'hex'))$$,
    '%hash%','stale observed head aborts settlement');
select is((select count(*) from public.audit_events where action = 'scheduler_job_reconciled'),0::bigint,
    'failed settlement rolls back audit append');
select is(public.rpc_scheduler_recovery_snapshot('monthly_hash_chain_verify')->'run'->>'status','started',
    'failed settlement does not clear held state');
select lives_ok($$select test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'))$$,
    'exact unique completion settles with one audit and ledger append');
select is(public.rpc_scheduler_recovery_snapshot('monthly_hash_chain_verify')->'run'->>'status','completed',
    'atomic settlement closes the exact held run');
select is((select count(*) from public.audit_events where action='scheduler_job_reconciled'),1::bigint,
    'exactly one reconciliation audit');
select is((select count(*) from public.ledger_entries where entry_type='scheduler_job_reconciled' and sequence_no=16),1::bigint,
    'exactly one reconciliation signed ledger row');
select throws_ok($$select test_helpers.settle_scheduler('{}',decode(repeat('ff',32),'hex'))$$,
    '22023','scheduler_recovery_changed','settlement is never replayed');
select is(public.rpc_acquire_scheduler_lock(
    'monthly_hash_chain_verify','11111111-1111-4111-8111-111111111111','2026-04-01T02:00:00Z',3600
    )->>'acquired','false','old slot never reexecutes');
select is(public.rpc_acquire_scheduler_lock(
    'monthly_hash_chain_verify','22222222-2222-4222-8222-222222222222','2026-05-01T02:00:00Z',3600
    )->>'acquired','true','later slot can be claimed after audit settlement');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_reconcile_verified(uuid,uuid,uuid,text,text,uuid,text,integer,jsonb,uuid,bigint,text,text,uuid,uuid,text,jsonb,integer,bytea,bytea,text,bytea,text,integer,jsonb)','execute'),
    'user role cannot settle');
select ok(not has_table_privilege('service_role','public.scheduler_job_runs','update'),
    'service role cannot directly update scheduler run');

-- The two additional side-effect-free quarterly reminders are success-only.
-- Their exact start/complete audit and prior ledger hash are independently
-- correlated by the transaction; old scope owners remain blocked in Rust.
create function test_helpers.settle_review_fixture(p_job text,p_slot text,p_mode text)
returns void language plpgsql as $$
declare
    owner uuid := gen_random_uuid();
    start_id uuid := gen_random_uuid();
    completion_id uuid := gen_random_uuid();
    reconciliation_id uuid := gen_random_uuid();
    metadata jsonb := jsonb_build_object('job_name',p_job,'scheduled_at',p_slot,
        'scheduler_owner_id',owner::text,'scheduler_generation',1);
    started_at text := to_char((p_slot::timestamptz at time zone 'UTC') + interval '1 second','YYYY-MM-DD"T"HH24:MI:SS"Z"');
    completed_at text := to_char((p_slot::timestamptz at time zone 'UTC') + interval '2 seconds','YYYY-MM-DD"T"HH24:MI:SS"Z"');
    old_head record;
    candidate_hash bytea := decode(repeat(case when p_job='quarterly_signing_key_review_reminder' then '12' else '13' end,32),'hex');
    new_payload jsonb;
begin
    if not (public.rpc_acquire_scheduler_lock(p_job,owner,p_slot::timestamptz,3600)->>'acquired')::boolean then
        raise exception 'fixture claim failed';
    end if;
    if p_mode<>'missing_start' then
        perform public.rpc_append_audit_event(start_id,gen_random_uuid(),null,null,'scheduler_job_started',null,'success',null,
            metadata || jsonb_build_object('started_at',started_at,'source_event_at',started_at));
    end if;
    select last_sequence_no,last_entry_hash into strict old_head from public.ledger_chain_state where chain_id='global';
    perform public.rpc_append_audit_event_with_ledger(
        completion_id,gen_random_uuid(),null,null,'scheduler_job_completed',null,'success',null,
        metadata||jsonb_build_object('started_at',started_at,'completed_at',completed_at,'source_event_at',completed_at,
           'duration_ms',1000,'completion_ack_binding',repeat('98',32),'result_summary',jsonb_build_object('reminder',case when p_mode='wrong_summary' then 'other' else p_job end)),
        gen_random_uuid(),old_head.last_sequence_no+1,'scheduler_job_completed',completed_at,completion_id,null,null,
        metadata||jsonb_build_object('duration_ms',1000,'trigger','background','completion_ack_binding',repeat('98',32)),
        1,old_head.last_entry_hash,candidate_hash,'sha3-256',decode(repeat('aa',64),'hex'),'ed25519',1
    );
    if not public.rpc_release_scheduler_lock(p_job,owner,1) then raise exception 'fixture release failed'; end if;
    new_payload:=metadata||jsonb_build_object('start_audit_event_id',start_id::text,
        'target_sequence_no',old_head.last_sequence_no+1,'reconciled_entry_hash',encode(candidate_hash,'hex'),
        'completion_ack_binding',repeat('98',32));
    perform public.rpc_scheduler_reconcile_verified(
        reconciliation_id,gen_random_uuid(),null,null,'scheduler_job_reconciled',null,'success',null,
        new_payload||jsonb_build_object('source_event_at',completed_at),
        gen_random_uuid(),old_head.last_sequence_no+2,'scheduler_job_reconciled',completed_at,reconciliation_id,null,null,new_payload,
        1,candidate_hash,decode(repeat(case when p_job='quarterly_signing_key_review_reminder' then '34' else '56' end,32),'hex'),
        'sha3-256',decode(repeat('bb',64),'hex'),'ed25519',1
    );
end;
$$;
select throws_ok($$select test_helpers.settle_review_fixture('quarterly_signing_key_review_reminder','2026-04-01T05:10:00Z','missing_start')$$,
    '22023','invalid_rpc_input','missing review-start audit cannot settle');
select throws_ok($$select test_helpers.settle_review_fixture('quarterly_auditor_privilege_review_reminder','2026-04-01T05:20:00Z','wrong_summary')$$,
    '22023','invalid_rpc_input','wrong review reminder summary cannot settle');
select lives_ok($$select test_helpers.settle_review_fixture('quarterly_signing_key_review_reminder','2026-04-01T05:10:00Z','success')$$,
    'exact signing-key review success may be reconciled');
select lives_ok($$select test_helpers.settle_review_fixture('quarterly_auditor_privilege_review_reminder','2026-04-01T05:20:00Z','success')$$,
    'exact auditor-privilege review success may be reconciled');
select is((select count(*) from public.scheduler_job_runs where job_name in
    ('quarterly_signing_key_review_reminder','quarterly_auditor_privilege_review_reminder') and status='completed'),
    2::bigint,'both audit-only review slots closed atomically');
select ok(not has_function_privilege('authenticated','public.rpc_scheduler_recovery_lifecycle(text,text,uuid,bigint)','execute'),
    'unprivileged role cannot read scheduler lifecycle');
select ok(not has_function_privilege('service_role','public.scheduler_recovery_lifecycle_matches(text,text,uuid,bigint,uuid,uuid,uuid,text,text,timestamptz)','execute'),
    'internal lifecycle matcher is not a REST capability');

select * from finish();

rollback;
