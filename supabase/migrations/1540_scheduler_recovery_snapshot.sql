-- Operator-only observation. This does not renew, release, settle or authorize a run.
-- One statement snapshot binds the persisted run and lease to the DB observation time.
create function public.rpc_scheduler_recovery_snapshot(p_job_name text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
begin
    if p_job_name is null or p_job_name !~ '^[a-z0-9_]{1,128}$' then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return (
        select jsonb_build_object(
            'job_name', p_job_name,
            'observed_at', statement_timestamp(),
            'run', case when r.job_name is not null then jsonb_build_object(
                'scheduled_at', r.last_scheduled_at,
                'status', r.status,
                'owner_id', r.owner_id,
                'fencing_token', r.fencing_token,
                'updated_at', r.updated_at
            ) end,
            'lease', case when l.job_name is not null then jsonb_build_object(
                'scheduled_at', l.scheduled_at,
                'owner_id', l.owner_id,
                'fencing_token', l.fencing_token,
                'acquired_at', l.acquired_at,
                'expires_at', l.expires_at
            ) end
        )
        from (select p_job_name as job_name) requested
        left join public.scheduler_job_runs r using (job_name)
        left join public.scheduler_locks l using (job_name)
    );
end;
$$;

revoke execute on function public.rpc_scheduler_recovery_snapshot(text) from public, anon, authenticated;
grant execute on function public.rpc_scheduler_recovery_snapshot(text) to service_role;

comment on function public.rpc_scheduler_recovery_snapshot(text) is
    'Read-only operator recovery observation. An expired or released lease does not prove a stopped process or reconciled side effects.';
