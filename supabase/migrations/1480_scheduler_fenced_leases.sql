-- Section 1480: owner-bound scheduler leases and persistent scheduled slots.

alter table public.scheduler_locks
    add column owner_id uuid,
    add column fencing_token bigint not null default 0,
    add column scheduled_at timestamptz;

comment on column public.scheduler_locks.owner_id is
    'Random process-local owner identity required for renew and release.';
comment on column public.scheduler_locks.fencing_token is
    'Monotonically increasing lease generation retained across release.';
comment on column public.scheduler_locks.scheduled_at is
    'UTC schedule slot currently claimed by this lease.';

create table public.scheduler_job_runs (
    job_name text primary key,
    last_scheduled_at timestamptz not null,
    status text not null,
    owner_id uuid not null,
    fencing_token bigint not null,
    updated_at timestamptz not null,
    constraint scheduler_job_runs_job_name_valid check (
        job_name ~ '^[a-z0-9_]{1,128}$'
    ),
    constraint scheduler_job_runs_status_valid check (
        status in ('started', 'completed')
    ),
    constraint scheduler_job_runs_fencing_token_positive check (
        fencing_token > 0
    )
);

comment on table public.scheduler_job_runs is
    'Persistent latest claimed UTC slot per job. An interrupted started slot stays ambiguous and cannot be replayed.';

alter table public.scheduler_job_runs enable row level security;
alter table public.scheduler_job_runs force row level security;
create policy scheduler_job_runs_deny_all
on public.scheduler_job_runs as restrictive for all
using (false) with check (false);
revoke all on table public.scheduler_job_runs from public, anon, authenticated, service_role;

drop function public.rpc_acquire_scheduler_lock(text, integer);
drop function public.rpc_release_scheduler_lock(text);

create function public.rpc_acquire_scheduler_lock(
    p_job_name text,
    p_owner_id uuid,
    p_scheduled_at timestamptz,
    p_ttl_seconds integer default 3600
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := statement_timestamp();
    v_fencing_token bigint;
    v_last_scheduled_at timestamptz;
    v_last_status text;
    v_claimed boolean := false;
begin
    if p_job_name is null
        or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_owner_id is null
        or p_scheduled_at is null
        or not isfinite(p_scheduled_at)
        or p_scheduled_at > v_now
        or p_ttl_seconds is null
        or p_ttl_seconds <= 0
        or p_ttl_seconds > 3600
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    insert into public.scheduler_locks (
        job_name, acquired_at, expires_at, owner_id, fencing_token, scheduled_at
    )
    values (
        p_job_name, v_now, v_now + make_interval(secs => p_ttl_seconds),
        p_owner_id, 1, p_scheduled_at
    )
    on conflict (job_name) do update
        set acquired_at = excluded.acquired_at,
            expires_at = excluded.expires_at,
            owner_id = excluded.owner_id,
            fencing_token = public.scheduler_locks.fencing_token + 1,
            scheduled_at = excluded.scheduled_at
        where public.scheduler_locks.expires_at <= v_now
    returning fencing_token into v_fencing_token;

    if v_fencing_token is null then
        return jsonb_build_object('acquired', false, 'fencing_token', null);
    end if;

    select last_scheduled_at, status into v_last_scheduled_at, v_last_status
    from public.scheduler_job_runs
    where job_name = p_job_name
    for update;

    if v_last_status is not null
        and (v_last_status <> 'completed' or p_scheduled_at <= v_last_scheduled_at)
    then
        update public.scheduler_locks
        set expires_at = greatest(acquired_at + interval '1 microsecond', v_now), owner_id = null
        where job_name = p_job_name
            and owner_id = p_owner_id
            and fencing_token = v_fencing_token;
        return jsonb_build_object('acquired', false, 'fencing_token', null);
    end if;

    insert into public.scheduler_job_runs (
        job_name, last_scheduled_at, status, owner_id, fencing_token, updated_at
    )
    values (p_job_name, p_scheduled_at, 'started', p_owner_id, v_fencing_token, v_now)
    on conflict (job_name) do update
        set last_scheduled_at = excluded.last_scheduled_at,
            status = 'started',
            owner_id = excluded.owner_id,
            fencing_token = excluded.fencing_token,
            updated_at = excluded.updated_at
        where public.scheduler_job_runs.last_scheduled_at < excluded.last_scheduled_at
    returning true into v_claimed;

    if not coalesce(v_claimed, false) then
        update public.scheduler_locks
        set expires_at = greatest(acquired_at + interval '1 microsecond', v_now), owner_id = null
        where job_name = p_job_name
            and owner_id = p_owner_id
            and fencing_token = v_fencing_token;
        return jsonb_build_object('acquired', false, 'fencing_token', null);
    end if;

    return jsonb_build_object('acquired', true, 'fencing_token', v_fencing_token);
end;
$$;

comment on function public.rpc_acquire_scheduler_lock(text, uuid, timestamptz, integer) is
    'Claims a newer UTC slot and owner-fenced TTL lease atomically. Previously started slots are never replayed.';

create function public.rpc_renew_scheduler_lock(
    p_job_name text,
    p_owner_id uuid,
    p_fencing_token bigint,
    p_ttl_seconds integer default 3600
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := statement_timestamp();
begin
    if p_job_name is null
        or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_owner_id is null
        or p_fencing_token is null
        or p_fencing_token <= 0
        or p_ttl_seconds is null
        or p_ttl_seconds <= 0
        or p_ttl_seconds > 3600
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    update public.scheduler_locks
    set expires_at = v_now + make_interval(secs => p_ttl_seconds)
    where job_name = p_job_name
        and owner_id = p_owner_id
        and fencing_token = p_fencing_token
        and expires_at > v_now;

    return found;
end;
$$;

create function public.rpc_complete_scheduler_run(
    p_job_name text,
    p_owner_id uuid,
    p_fencing_token bigint,
    p_scheduled_at timestamptz
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := statement_timestamp();
begin
    if p_job_name is null
        or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_owner_id is null
        or p_fencing_token is null
        or p_fencing_token <= 0
        or p_scheduled_at is null
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    -- Serialize completion with lease renewal, release and acquisition.
    perform 1 from public.scheduler_locks
    where job_name = p_job_name and owner_id = p_owner_id
        and fencing_token = p_fencing_token and scheduled_at = p_scheduled_at
    for update;
    if not found then
        return false;
    end if;
    v_now := clock_timestamp();

    update public.scheduler_job_runs run
    set status = 'completed', updated_at = v_now
    where run.job_name = p_job_name
        and run.last_scheduled_at = p_scheduled_at
        and run.status = 'started'
        and run.owner_id = p_owner_id
        and run.fencing_token = p_fencing_token
        and exists (
            select 1 from public.scheduler_locks lease
            where lease.job_name = p_job_name
                and lease.owner_id = p_owner_id
                and lease.fencing_token = p_fencing_token
                and lease.expires_at > v_now
        );

    return found;
end;
$$;

create function public.rpc_release_scheduler_lock(
    p_job_name text,
    p_owner_id uuid,
    p_fencing_token bigint
)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_now timestamptz := statement_timestamp();
begin
    if p_job_name is null
        or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_owner_id is null
        or p_fencing_token is null
        or p_fencing_token <= 0
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    update public.scheduler_locks
    set expires_at = greatest(acquired_at + interval '1 microsecond', v_now), owner_id = null
    where job_name = p_job_name
        and owner_id = p_owner_id
        and fencing_token = p_fencing_token
        and expires_at > v_now;

    return found;
end;
$$;

revoke execute on function public.rpc_acquire_scheduler_lock(text, uuid, timestamptz, integer) from public, anon, authenticated;
revoke execute on function public.rpc_renew_scheduler_lock(text, uuid, bigint, integer) from public, anon, authenticated;
revoke execute on function public.rpc_complete_scheduler_run(text, uuid, bigint, timestamptz) from public, anon, authenticated;
revoke execute on function public.rpc_release_scheduler_lock(text, uuid, bigint) from public, anon, authenticated;
grant execute on function public.rpc_acquire_scheduler_lock(text, uuid, timestamptz, integer) to service_role;
grant execute on function public.rpc_renew_scheduler_lock(text, uuid, bigint, integer) to service_role;
grant execute on function public.rpc_complete_scheduler_run(text, uuid, bigint, timestamptz) to service_role;
grant execute on function public.rpc_release_scheduler_lock(text, uuid, bigint) to service_role;
