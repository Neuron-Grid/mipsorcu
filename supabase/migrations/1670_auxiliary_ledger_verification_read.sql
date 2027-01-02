-- Read-only auditor material. No activation operation or grants to the
-- existing writer snapshot/private mutation helpers are added here.
create function public.rpc_auxiliary_verification_summary()
returns jsonb
language sql stable security definer
set search_path = public, pg_temp
as $$
    select jsonb_build_object(
      'global_head',(select jsonb_build_object('last_sequence_no',g.last_sequence_no,
          'last_entry_hash',encode(g.last_entry_hash,'hex'))
          from public.ledger_chain_state g where g.chain_id='global'),
      'activation',(select jsonb_build_object('schema','mipsorcu.ledger.auxiliary.activation.v1',
          'prior_global_sequence_no',a.prior_global_sequence_no,
          'prior_global_entry_hash',encode(a.prior_global_entry_hash,'hex'),
          'signature_key_version',a.signature_key_version,
          'activation_digest',encode(a.activation_digest,'hex'),'signature',encode(a.signature,'hex'))
          from public.ledger_auxiliary_activation a),
      'set_count',(select count(*) from public.ledger_auxiliary_link_sets),
      'link_count',(select count(*) from public.ledger_auxiliary_links),
      'head_count',(select count(*) from public.ledger_auxiliary_chain_heads));
$$;
revoke all on function public.rpc_auxiliary_verification_summary() from public,anon,authenticated,service_role,mipsorcu_auditor;
grant execute on function public.rpc_auxiliary_verification_summary() to service_role,mipsorcu_auditor;

create function public.rpc_auxiliary_verification_sets(p_start_sequence_no bigint,p_end_sequence_no bigint)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare result jsonb;
begin
    if p_start_sequence_no is null or p_end_sequence_no is null or p_start_sequence_no <= 0
      or p_end_sequence_no < p_start_sequence_no or p_end_sequence_no-p_start_sequence_no >= 64 then
        raise exception 'invalid_rpc_input' using errcode='22023';
    end if;
    -- Enumerate stored sets themselves: no joining away an orphan/mismatched
    -- global ID. Empty membership is explicit, not a missing set.
    select coalesce(jsonb_agg(jsonb_build_object(
      'global_ledger_entry_id',s.global_ledger_entry_id::text,'global_sequence_no',s.global_sequence_no,
      'global_entry_hash',encode(s.global_entry_hash,'hex'),'activation_digest',encode(s.activation_digest,'hex'),
      'schema_version',s.schema_version,'signature_key_version',s.signature_key_version,
      'signature',encode(s.signature,'hex'),'link_count',s.link_count,'bundle_digest',encode(s.bundle_digest,'hex'),
      'chain_links',(select coalesce(jsonb_agg(jsonb_build_object('chain_type',l.chain_type,'chain_id',l.chain_id,
          'chain_sequence_no',l.chain_sequence_no,'chain_previous_entry_hash',encode(l.chain_previous_entry_hash,'hex'))
          order by case l.chain_type when 'secret' then 0 when 'audit' then 1 else 2 end),'[]'::jsonb)
          from public.ledger_auxiliary_links l where l.global_ledger_entry_id = s.global_ledger_entry_id
          and l.activation_digest=s.activation_digest)) order by s.global_sequence_no),'[]'::jsonb)
    into result from public.ledger_auxiliary_link_sets s
    where s.global_sequence_no between p_start_sequence_no and p_end_sequence_no;
    return result;
end;
$$;
revoke all on function public.rpc_auxiliary_verification_sets(bigint,bigint) from public,anon,authenticated,service_role,mipsorcu_auditor;
grant execute on function public.rpc_auxiliary_verification_sets(bigint,bigint) to service_role,mipsorcu_auditor;

create function public.rpc_auxiliary_verification_heads(p_after_chain_id text,p_limit integer)
returns jsonb
language plpgsql stable security definer
set search_path = public, pg_temp
as $$
declare result jsonb;
begin
    if p_limit is null or p_limit<1 or p_limit>64
      or (p_after_chain_id is not null and not (p_after_chain_id in ('audit','restore_integrity','key_rotation')
       or p_after_chain_id ~ '^secret:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')) then
      raise exception 'invalid_rpc_input' using errcode='22023';
    end if;
    select coalesce(jsonb_agg(jsonb_build_object('activation_digest',encode(h.activation_digest,'hex'),
      'chain_type',h.chain_type,'chain_id',h.chain_id,'last_sequence_no',h.last_sequence_no,
      'last_global_entry_hash',encode(h.last_global_entry_hash,'hex')) order by h.chain_id collate "C"),'[]'::jsonb)
    into result from (select * from public.ledger_auxiliary_chain_heads where p_after_chain_id is null
        or chain_id collate "C" > p_after_chain_id collate "C" order by chain_id collate "C" limit p_limit) h;
    return result;
end;
$$;
revoke all on function public.rpc_auxiliary_verification_heads(text,integer) from public,anon,authenticated,service_role,mipsorcu_auditor;
grant execute on function public.rpc_auxiliary_verification_heads(text,integer) to service_role,mipsorcu_auditor;
