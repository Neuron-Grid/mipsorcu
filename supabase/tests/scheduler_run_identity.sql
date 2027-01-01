begin;
\ir _support/common.psql
select plan(12);

select ok(public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":71}', false),
    'exact run identity accepted');
select ok(not public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_generation":71}', false),
    'partial identity rejected');
select ok(not public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"AAAAAAAA-1111-4111-8111-111111111111","scheduler_generation":71}', false),
    'noncanonical owner rejected');
select ok(not public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":9223372036854775808}', false),
    'generation that cannot be represented as bigint rejected');
select ok(not public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":0}', false),
    'zero generation rejected');
select ok(public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z"}', true),
    'legacy start slot accepted without asserting run identity');
select ok(not public.scheduler_run_identity_is_valid('{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z"}', false),
    'slot alone is not new completion evidence');
select ok(public.ledger_payload_is_valid(
    'scheduler_job_completed',
    '{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":71,"duration_ms":12,"trigger":"background"}'
), 'ledger guard accepts bound completion payload');
select ok(not public.ledger_payload_is_valid(
    'scheduler_job_completed',
    '{"job_name":"monthly_digest_generate","scheduled_at":"2026-06-01T00:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":71,"duration_ms":12,"trigger":"cli"}'
), 'bound scheduler payload must be a background completion');
select ok(public.ledger_payload_is_valid(
    'scheduler_job_completed', '{"job_name":"monthly_digest_generate","duration_ms":12,"trigger":"background"}'
), 'legacy completion payload unchanged');
select ok(not has_function_privilege('authenticated', 'public.scheduler_run_identity_is_valid(jsonb,boolean)', 'execute'),
    'no authenticated grant to helper');
select ok(not has_function_privilege('service_role', 'public.scheduler_run_identity_is_valid(jsonb,boolean)', 'execute'),
    'no service role REST grant to internal helper');
select * from finish();
rollback;
