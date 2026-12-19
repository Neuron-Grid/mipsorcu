begin;

\ir _support/common.psql

select no_plan();

select ok(
    to_regclass('public.scheduler_locks') is not null,
    'scheduler_locks table exists'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        transaction_timestamp() - interval '2 seconds',
        3600
    ) ->> 'acquired',
    'true',
    'first owner claims an unstarted UTC slot'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        transaction_timestamp() - interval '2 seconds',
        3600
    ) ->> 'acquired',
    'false',
    'active lease prevents a second owner from claiming'
);

select is(
    public.rpc_renew_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        1,
        3600
    ),
    false,
    'wrong owner cannot renew a lease'
);

select is(
    public.rpc_renew_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        1,
        3600
    ),
    true,
    'current owner and fencing token can renew'
);

select is(
    public.rpc_complete_scheduler_run(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        2,
        transaction_timestamp() - interval '2 seconds'
    ),
    false,
    'stale fencing token cannot complete a slot'
);

select is(
    public.rpc_complete_scheduler_run(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        1,
        transaction_timestamp() - interval '2 seconds'
    ),
    true,
    'current owner completes the claimed slot'
);

select is(
    public.rpc_release_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        1
    ),
    false,
    'wrong owner cannot release a lease'
);

select is(
    public.rpc_release_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        1
    ),
    true,
    'current owner releases without deleting the fencing counter'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        transaction_timestamp() - interval '2 seconds',
        3600
    ) ->> 'acquired',
    'false',
    'completed slot cannot be replayed after release or restart'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        transaction_timestamp() - interval '1 second',
        3600
    ) ->> 'fencing_token',
    '3',
    'newer slot receives a monotonically increasing fencing token'
);

select is(
    public.rpc_release_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000001',
        1
    ),
    false,
    'stale owner cannot release a later lease'
);

select is(
    public.rpc_complete_scheduler_run(
        'monthly_hash_chain_verify', '00000000-0000-4000-8000-000000000002',
        2, transaction_timestamp() - interval '1 second', 'failed'
    ), false, 'a stale fence cannot settle a failed verification'
);

select is(
    public.rpc_complete_scheduler_run(
        'monthly_hash_chain_verify', '00000000-0000-4000-8000-000000000002',
        3, transaction_timestamp() - interval '1 second', 'failed'
    ), true, 'current owner can settle a finished verification as failed'
);

select is(
    public.rpc_release_scheduler_lock(
        'monthly_hash_chain_verify',
        '00000000-0000-4000-8000-000000000002',
        3
    ),
    true,
    'new owner can release its own lease'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify', '00000000-0000-4000-8000-000000000003',
        transaction_timestamp() - interval '1 second', 3600
    ) ->> 'acquired', 'false', 'a failed verification cannot be replayed for the same slot'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'monthly_hash_chain_verify', '00000000-0000-4000-8000-000000000003',
        transaction_timestamp(), 3600
    ) ->> 'acquired', 'true', 'a settled failure permits the next verification slot'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'siem_buffer_flush',
        '00000000-0000-4000-8000-000000000003',
        transaction_timestamp() - interval '1 minute',
        3600
    ) ->> 'acquired',
    'true',
    'uninterrupted jobs can claim a different job slot'
);

select throws_ok(
    $$select public.rpc_complete_scheduler_run(
        'siem_buffer_flush', '00000000-0000-4000-8000-000000000003',
        1, transaction_timestamp() - interval '1 minute', 'failed'
    )$$, '22023', 'invalid_rpc_input', 'an external delivery cannot be settled as failed'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'siem_buffer_flush',
        '00000000-0000-4000-8000-000000000004',
        transaction_timestamp() - interval '2 minutes',
        3600
    ) ->> 'acquired',
    'false',
    'older slots cannot move a persisted scheduler slot backwards'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'ambiguous_job',
        '00000000-0000-4000-8000-000000000005',
        transaction_timestamp() - interval '5 minutes',
        3600
    ) ->> 'acquired',
    'true',
    'new job slot starts in persistent run state'
);

select is(
    public.rpc_release_scheduler_lock(
        'ambiguous_job',
        '00000000-0000-4000-8000-000000000005',
        1
    ),
    true,
    'lease release leaves an interrupted run marked started'
);

select is(
    public.rpc_acquire_scheduler_lock(
        'ambiguous_job',
        '00000000-0000-4000-8000-000000000006',
        transaction_timestamp() - interval '4 minutes',
        3600
    ) ->> 'acquired',
    'false',
    'new slot stays blocked while prior side effects are ambiguous'
);

select throws_ok(
    $$select public.rpc_acquire_scheduler_lock('', '00000000-0000-4000-8000-000000000001', transaction_timestamp(), 3600)$$,
    '22023',
    'invalid_rpc_input',
    'acquire rejects blank job name'
);

select throws_ok(
    $$select public.rpc_acquire_scheduler_lock('invalid-job-name', '00000000-0000-4000-8000-000000000001', transaction_timestamp(), 3600)$$,
    '22023',
    'invalid_rpc_input',
    'acquire rejects invalid job name characters'
);

select throws_ok(
    $$select public.rpc_acquire_scheduler_lock('invalid_ttl', '00000000-0000-4000-8000-000000000001', transaction_timestamp(), 0)$$,
    '22023',
    'invalid_rpc_input',
    'acquire rejects zero TTL'
);

select throws_ok(
    $$select public.rpc_release_scheduler_lock('invalid-job-name', '00000000-0000-4000-8000-000000000001', 1)$$,
    '22023',
    'invalid_rpc_input',
    'release rejects invalid job name characters'
);

select is(
    has_table_privilege('anon', 'public.scheduler_locks', 'select'),
    false,
    'anon has no direct scheduler_locks select'
);

select is(
    has_table_privilege('authenticated', 'public.scheduler_locks', 'select'),
    false,
    'authenticated has no direct scheduler_locks select'
);

select is(
    has_table_privilege('service_role', 'public.scheduler_locks', 'select'),
    false,
    'service_role has no direct scheduler_locks select'
);

select is(
    has_table_privilege('service_role', 'public.scheduler_job_runs', 'select'),
    false,
    'service_role has no direct scheduler_job_runs select'
);

select is(
    has_function_privilege(
        'service_role',
        'public.rpc_acquire_scheduler_lock(text, uuid, timestamptz, integer)',
        'execute'
    ),
    true,
    'service_role can execute acquire scheduler lock RPC'
);

select is(
    has_function_privilege(
        'anon',
        'public.rpc_acquire_scheduler_lock(text, uuid, timestamptz, integer)',
        'execute'
    ),
    false,
    'anon cannot execute acquire scheduler lock RPC'
);

select is(
    has_function_privilege(
        'authenticated',
        'public.rpc_release_scheduler_lock(text, uuid, bigint)',
        'execute'
    ),
    false,
    'authenticated cannot execute release scheduler lock RPC'
);

select *
from finish();

rollback;
