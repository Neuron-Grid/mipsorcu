begin;
\ir _support/common.psql
select no_plan();

select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'run',
    'null'::jsonb,
    'an absent run is explicit null'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'lease',
    'null'::jsonb,
    'an absent lease is explicit null'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_archive_upload', '00000000-0000-4000-8000-000000000001',
        transaction_timestamp() - interval '5 seconds', 3600
    )->>'acquired', 'true', 'fixture claims slot'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'run'->>'status',
    'started', 'snapshot observes started slot'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'run'->>'fencing_token',
    '1', 'snapshot binds original generation'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'lease'->>'owner_id',
    '00000000-0000-4000-8000-000000000001', 'snapshot observes current lease owner'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->>'observed_at',
    to_jsonb(statement_timestamp()) #>> '{}', 'snapshot uses DB statement timestamp'
);

select ok(
    public.rpc_release_scheduler_lock(
        'monthly_archive_upload', '00000000-0000-4000-8000-000000000001', 1
    ), 'fixture releases original lease'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'lease'->'owner_id',
    'null'::jsonb, 'released owner is explicit null'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'run'->>'status',
    'started', 'observation does not clear ambiguous state'
);
select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_archive_upload', '00000000-0000-4000-8000-000000000002',
        transaction_timestamp() - interval '1 second', 3600
    )->>'acquired', 'false', 'observation does not unblock newer slot'
);
select is(
    public.rpc_scheduler_recovery_snapshot('monthly_archive_upload')->'run'->>'fencing_token',
    '1', 'newer refused lease does not change original run generation'
);

select ok(
    has_function_privilege('service_role', 'public.rpc_scheduler_recovery_snapshot(text)', 'execute'),
    'operator service role may read'
);
select ok(
    not has_function_privilege('anon', 'public.rpc_scheduler_recovery_snapshot(text)', 'execute'),
    'anon cannot read'
);
select ok(
    not has_function_privilege('authenticated', 'public.rpc_scheduler_recovery_snapshot(text)', 'execute'),
    'authenticated cannot read'
);
select ok(
    not has_table_privilege('service_role', 'public.scheduler_job_runs', 'select'),
    'no direct table grant'
);
select throws_ok(
    $$select public.rpc_scheduler_recovery_snapshot('')$$,
    '22023', 'invalid_rpc_input', 'invalid job rejected'
);

select * from finish();
rollback;
