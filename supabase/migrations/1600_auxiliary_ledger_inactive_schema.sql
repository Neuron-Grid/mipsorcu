-- 独立補助署名チェーンの非活性保存基盤。既存global v1台帳の定義・RPC・権限を変更しない。
-- 全writerと共通append境界を実装・検証した後の別migrationでのみ活性化を可能にする。
create table public.ledger_auxiliary_activation (
    singleton boolean primary key default true,
    schema_version integer not null,
    prior_global_sequence_no bigint not null,
    prior_global_entry_hash bytea not null,
    activation_digest bytea not null unique,
    signature_key_version integer not null,
    signature bytea not null,
    constraint ledger_auxiliary_activation_singleton check (singleton),
    constraint ledger_auxiliary_activation_schema_v1 check (schema_version = 1),
    constraint ledger_auxiliary_activation_seq_nonnegative check (prior_global_sequence_no >= 0),
    constraint ledger_auxiliary_activation_prior_hash_len check (octet_length(prior_global_entry_hash) = 32),
    constraint ledger_auxiliary_activation_genesis check (
        prior_global_sequence_no <> 0 or prior_global_entry_hash = decode(repeat('00', 32), 'hex')
    ),
    constraint ledger_auxiliary_activation_digest_len check (octet_length(activation_digest) = 32),
    constraint ledger_auxiliary_activation_key_version check (signature_key_version > 0),
    constraint ledger_auxiliary_activation_signature_len check (octet_length(signature) = 64),
    -- This is a deliberate, validated barrier, not an operational activation switch.
    constraint ledger_auxiliary_activation_not_enabled check (false)
);

comment on table public.ledger_auxiliary_activation is
    'Inactive singleton for a future independently pinned SBC-signed activation boundary. No inserts are permitted until the separate all-writer migration removes the activation barrier.';

create table public.ledger_auxiliary_chain_heads (
    activation_digest bytea not null references public.ledger_auxiliary_activation(activation_digest),
    chain_type text not null,
    chain_id text not null,
    last_sequence_no bigint not null,
    last_global_entry_hash bytea not null,
    primary key (activation_digest, chain_type, chain_id),
    constraint ledger_auxiliary_chain_head_identity check (
        (chain_type = 'secret' and chain_id ~ '^secret:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
        or (chain_type in ('audit', 'restore_integrity', 'key_rotation') and chain_id = chain_type)
    ),
    constraint ledger_auxiliary_chain_head_seq_nonnegative check (last_sequence_no >= 0),
    constraint ledger_auxiliary_chain_head_hash_len check (octet_length(last_global_entry_hash) = 32),
    constraint ledger_auxiliary_chain_head_genesis check (
        last_sequence_no <> 0 or last_global_entry_hash = decode(repeat('00', 32), 'hex')
    )
);

comment on table public.ledger_auxiliary_chain_heads is
    'Reserved state for independently sequenced auxiliary chains. Future updates are limited to the common atomic global append boundary. No direct DML is granted.';

create table public.ledger_auxiliary_link_sets (
    global_ledger_entry_id uuid primary key,
    global_sequence_no bigint not null unique,
    global_entry_hash bytea not null,
    activation_digest bytea not null references public.ledger_auxiliary_activation(activation_digest),
    schema_version integer not null,
    signature_key_version integer not null,
    signature bytea not null,
    link_count integer not null,
    unique (global_ledger_entry_id, activation_digest),
    constraint ledger_auxiliary_set_global_id check (
        global_ledger_entry_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    ),
    constraint ledger_auxiliary_set_schema_v1 check (schema_version = 1),
    constraint ledger_auxiliary_set_seq_positive check (global_sequence_no > 0),
    constraint ledger_auxiliary_set_hash_len check (octet_length(global_entry_hash) = 32),
    constraint ledger_auxiliary_set_key_version check (signature_key_version > 0),
    constraint ledger_auxiliary_set_signature_len check (octet_length(signature) = 64),
    constraint ledger_auxiliary_set_count check (link_count between 0 and 3)
);

comment on table public.ledger_auxiliary_link_sets is
    'One independent SBC-signed complete membership set per post-activation global entry, including empty sets. Existing global signatures and table constraints remain unchanged. Global id is a snapshot; future common append must check all global field correspondence and complete membership.';

create table public.ledger_auxiliary_links (
    global_ledger_entry_id uuid not null,
    activation_digest bytea not null,
    chain_type text not null,
    chain_id text not null,
    chain_sequence_no bigint not null,
    chain_previous_entry_hash bytea not null,
    primary key (activation_digest, chain_type, chain_id, chain_sequence_no),
    unique (global_ledger_entry_id, chain_type, chain_id),
    foreign key (global_ledger_entry_id, activation_digest)
        references public.ledger_auxiliary_link_sets(global_ledger_entry_id, activation_digest),
    foreign key (activation_digest, chain_type, chain_id)
        references public.ledger_auxiliary_chain_heads(activation_digest, chain_type, chain_id),
    constraint ledger_auxiliary_link_seq_positive check (chain_sequence_no > 0),
    constraint ledger_auxiliary_link_previous_hash_len check (octet_length(chain_previous_entry_hash) = 32),
    constraint ledger_auxiliary_link_genesis check (
        chain_sequence_no <> 1 or chain_previous_entry_hash = decode(repeat('00', 32), 'hex')
    )
);

comment on table public.ledger_auxiliary_links is
    'Append-only auxiliary chain membership nodes. Previous hash references the preceding node global entry hash, not an unsigned independently derived chain hash.';

create function public.ledger_auxiliary_immutable()
returns trigger
language plpgsql
set search_path = pg_catalog, pg_temp
as $$
begin
    raise exception 'ledger_auxiliary_immutable' using errcode = '42501';
end;
$$;

-- Closed tables: no grants, no application callers, no activation or append RPC.
-- The trigger does not authorize writes; it only rejects mutation of immutable rows.
create trigger ledger_auxiliary_activation_no_update_delete
before update or delete on public.ledger_auxiliary_activation
for each row execute function public.ledger_auxiliary_immutable();
create trigger ledger_auxiliary_activation_no_truncate
before truncate on public.ledger_auxiliary_activation
for each statement execute function public.ledger_auxiliary_immutable();

create trigger ledger_auxiliary_chain_heads_no_delete
before delete on public.ledger_auxiliary_chain_heads
for each row execute function public.ledger_auxiliary_immutable();
create trigger ledger_auxiliary_chain_heads_no_truncate
before truncate on public.ledger_auxiliary_chain_heads
for each statement execute function public.ledger_auxiliary_immutable();

create trigger ledger_auxiliary_link_sets_no_update_delete
before update or delete on public.ledger_auxiliary_link_sets
for each row execute function public.ledger_auxiliary_immutable();
create trigger ledger_auxiliary_link_sets_no_truncate
before truncate on public.ledger_auxiliary_link_sets
for each statement execute function public.ledger_auxiliary_immutable();

create trigger ledger_auxiliary_links_no_update_delete
before update or delete on public.ledger_auxiliary_links
for each row execute function public.ledger_auxiliary_immutable();
create trigger ledger_auxiliary_links_no_truncate
before truncate on public.ledger_auxiliary_links
for each statement execute function public.ledger_auxiliary_immutable();

alter table public.ledger_auxiliary_activation enable row level security;
alter table public.ledger_auxiliary_activation force row level security;
create policy ledger_auxiliary_activation_deny_all on public.ledger_auxiliary_activation
    as restrictive for all to public using (false) with check (false);

alter table public.ledger_auxiliary_chain_heads enable row level security;
alter table public.ledger_auxiliary_chain_heads force row level security;
create policy ledger_auxiliary_chain_heads_deny_all on public.ledger_auxiliary_chain_heads
    as restrictive for all to public using (false) with check (false);

alter table public.ledger_auxiliary_link_sets enable row level security;
alter table public.ledger_auxiliary_link_sets force row level security;
create policy ledger_auxiliary_link_sets_deny_all on public.ledger_auxiliary_link_sets
    as restrictive for all to public using (false) with check (false);

alter table public.ledger_auxiliary_links enable row level security;
alter table public.ledger_auxiliary_links force row level security;
create policy ledger_auxiliary_links_deny_all on public.ledger_auxiliary_links
    as restrictive for all to public using (false) with check (false);

revoke all on public.ledger_auxiliary_activation, public.ledger_auxiliary_chain_heads,
    public.ledger_auxiliary_link_sets, public.ledger_auxiliary_links
from public, anon, authenticated, service_role, mipsorcu_auditor;
revoke all on function public.ledger_auxiliary_immutable()
from public, anon, authenticated, service_role, mipsorcu_auditor;
