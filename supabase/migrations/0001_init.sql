-- D3Dr0p schema.
--
-- No content is readable here. Each table holds only:
--   * random-looking row ids (uuid) that mean nothing on their own,
--   * "*_ix" columns: HMAC-SHA256 blind indexes keyed by the station master key,
--   * "sealed": XChaCha20-Poly1305 ciphertext of the actual record,
--   * "rev": a revision counter used for atomic compare-and-swap.
-- The master key lives in the Edge Function's secret store, never in Postgres,
-- so the database cannot read its own contents. Messages and message
-- ciphertexts are never sent to the server at all.
-- What a copy of this database does show: how many operatives, links and
-- drops exist, and which opaque row ids are linked to which.

create table public.operatives (
  id uuid primary key,
  codename_ix text not null unique,
  sealed text not null
);

create table public.invites (
  id uuid primary key,
  code_ix text not null unique,
  owner uuid not null references public.operatives (id) on delete cascade,
  sealed text not null
);
create index invites_owner_idx on public.invites (owner);

create table public.channels (
  a uuid not null references public.operatives (id) on delete cascade,
  b uuid not null references public.operatives (id) on delete cascade,
  sealed text not null, -- proof the station created this link; a forged row fails to decrypt
  primary key (a, b),
  check (a < b)
);
create index channels_b_idx on public.channels (b);

create table public.drops (
  id_ix text primary key,
  sender uuid not null references public.operatives (id) on delete cascade,
  recipient uuid not null references public.operatives (id) on delete cascade,
  rev integer not null default 0,
  sealed text not null
);
create index drops_sender_idx on public.drops (sender);
create index drops_recipient_idx on public.drops (recipient);

-- One row per recent sign-in attempt that was not (or not yet) proven good,
-- used to slow down cover-key guessing. Removed after 15 minutes.
create table public.strikes (
  id uuid primary key,
  key_ix text not null,
  sealed text not null
);
create index strikes_key_idx on public.strikes (key_ix);

-- Only the Edge Function (service role) may touch these tables: RLS is on with
-- no policies, and the public API roles have no grants.
alter table public.operatives enable row level security;
alter table public.invites enable row level security;
alter table public.channels enable row level security;
alter table public.drops enable row level security;
alter table public.strikes enable row level security;
revoke all on public.operatives, public.invites, public.channels, public.drops, public.strikes from anon, authenticated;
