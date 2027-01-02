-- Explicit owner-only activation. Applying this migration DOES NOT insert an
-- activation row. Existing writers remain inactive until the separately
-- verified SBC-signed operator plan is executed by the existing DB owner.
-- No application/auditor role receives activation or table mutation grants.
alter table public.ledger_auxiliary_activation drop constraint ledger_auxiliary_activation_not_enabled;

create function public.ledger_activate_auxiliary(
    p_schema_version integer,p_prior_global_sequence_no bigint,p_prior_global_entry_hash bytea,
    p_activation_digest bytea,p_signature_key_version integer,p_public_key bytea,p_signature bytea
)
returns jsonb
language plpgsql
set search_path = public, pg_temp
as $$
declare current_head public.ledger_chain_state%rowtype;
begin
    if p_schema_version is distinct from 1 or p_prior_global_sequence_no is null
      or p_prior_global_sequence_no<0 or octet_length(p_prior_global_entry_hash) is distinct from 32
      or (p_prior_global_sequence_no=0 and p_prior_global_entry_hash<>decode(repeat('00',32),'hex'))
      or octet_length(p_activation_digest) is distinct from 32
      or p_signature_key_version is null or p_signature_key_version<=0
      or octet_length(p_public_key) is distinct from 32 or octet_length(p_signature) is distinct from 64 then
        raise exception 'invalid_auxiliary_activation_plan' using errcode='22023';
    end if;
    -- The same lock serializes every global append. Old writers cannot commit
    -- a global-only append after the activation boundary.
    select * into current_head from public.ledger_chain_state where chain_id='global' for update;
    if not found then raise exception 'ledger_chain_state_missing' using errcode='23514'; end if;
    if exists(select 1 from public.ledger_auxiliary_activation)
       or exists(select 1 from public.ledger_auxiliary_chain_heads)
       or exists(select 1 from public.ledger_auxiliary_link_sets)
       or exists(select 1 from public.ledger_auxiliary_links) then
        raise exception 'auxiliary_activation_not_empty' using errcode='23505';
    end if;
    if current_head.last_sequence_no is distinct from p_prior_global_sequence_no
       or current_head.last_entry_hash is distinct from p_prior_global_entry_hash
       or (p_prior_global_sequence_no>0 and not exists(select 1 from public.ledger_entries
           where sequence_no=p_prior_global_sequence_no and entry_hash=p_prior_global_entry_hash)) then
        raise exception 'auxiliary_activation_head_changed' using errcode='40001';
    end if;
    if not exists(select 1 from public.ledger_signing_public_keys where key_version=p_signature_key_version
       and algorithm='ed25519' and status='active' and public_key=p_public_key) then
        raise exception 'auxiliary_activation_key_mismatch' using errcode='22023';
    end if;
    -- SBC verifies the cryptographic signature and canonical digest before
    -- emitting the plan. The trusted DB owner executes those exact bytes;
    -- PostgreSQL only independently checks structure, boundary, key and emptiness.
    insert into public.ledger_auxiliary_activation(schema_version,prior_global_sequence_no,
      prior_global_entry_hash,activation_digest,signature_key_version,signature)
    values(p_schema_version,p_prior_global_sequence_no,p_prior_global_entry_hash,p_activation_digest,p_signature_key_version,p_signature);
    return jsonb_build_object('schema','mipsorcu.ledger.auxiliary.activation.v1',
      'prior_global_sequence_no',p_prior_global_sequence_no,'prior_global_entry_hash',encode(p_prior_global_entry_hash,'hex'),
      'activation_digest',encode(p_activation_digest,'hex'),'signature_key_version',p_signature_key_version,
      'signature',encode(p_signature,'hex'));
end;
$$;
revoke all on function public.ledger_activate_auxiliary(integer,bigint,bytea,bytea,integer,bytea,bytea)
from public,anon,authenticated,service_role,mipsorcu_auditor;
-- Deliberately no grant: only the existing function owner/DB administrator.
-- Service role may read current writer snapshot but cannot mutate activation.
grant execute on function public.rpc_auxiliary_ledger_head_snapshot(jsonb) to service_role;
