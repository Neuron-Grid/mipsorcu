-- Read-only evidence enumeration. No scheduler run is settled here.
-- Enumerate by job and canonical UTC slot, not supplied ledger ID or hash.
-- Return up to two rows so a duplicate or conflicting completion cannot
-- be mistaken for a unique result. The SBC independently checks signatures.
create function public.rpc_scheduler_recovery_completion_candidates(
    p_job_name text,
    p_scheduled_at text,
    p_owner_id uuid,
    p_generation bigint
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
begin
    if p_job_name is null
        or p_job_name !~ '^[a-z0-9_]{1,128}$'
        or p_scheduled_at is null
        or p_scheduled_at !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z$'
        or not public.audit_metadata_source_event_at_is_valid(jsonb_build_object('source_event_at', p_scheduled_at))
        or p_owner_id is null
        or p_generation is null
        or p_generation <= 0
    then
        raise exception 'invalid_rpc_input' using errcode = '22023';
    end if;

    return (
        select coalesce(jsonb_agg(to_jsonb(candidate) order by candidate.sequence_no), '[]'::jsonb)
        from (
            select l.sequence_no, l.id as ledger_entry_id, l.entry_hash,
                   a.id as audit_event_id, a.request_id as audit_request_id,
                   a.action as audit_action, a.result as audit_result, a.metadata_json as audit_metadata,
                   a.actor_user_id as audit_actor_user_id,
                   a.actor_device_id as audit_actor_device_id,
                   a.target_secret_id as audit_target_secret_id,
                   a.key_version as audit_key_version
            from public.ledger_entries l
            left join public.audit_events a on l.source_event_id = a.id
            where l.entry_type = 'scheduler_job_completed'
                and l.payload ->> 'job_name' = p_job_name
                and l.payload ->> 'scheduled_at' = p_scheduled_at
                and exists (
                    select 1
                    from public.scheduler_job_runs r
                    join public.scheduler_locks lease on lease.job_name = r.job_name
                    where r.job_name = p_job_name
                        and r.last_scheduled_at = p_scheduled_at::timestamptz
                        and r.owner_id = p_owner_id
                        and r.fencing_token = p_generation
                        and r.status = 'started'
                        and lease.fencing_token >= r.fencing_token
                        and (lease.owner_id is null or lease.expires_at <= statement_timestamp())
                )
            order by l.sequence_no
            limit 2
        ) candidate
    );
end;
$$;
revoke execute on function public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint)
    from public, anon, authenticated;
grant execute on function public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint)
    to service_role;
comment on function public.rpc_scheduler_recovery_completion_candidates(text,text,uuid,bigint) is
    'Read-only diagnostic candidates for the current held run. No record absence or presence is proof of a stopped process or external effects.';
