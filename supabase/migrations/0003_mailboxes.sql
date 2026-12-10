-- Messages are filed under anonymous mailboxes, not under accounts (see
-- "mailboxes" in core/crypto.js): a row in `drops` no longer says who sent it
-- or who it is for. Applied BEFORE the server that uses it is deployed: the
-- server it replaces keeps working against this schema until then.

alter table public.drops alter column sender drop not null;
alter table public.drops alter column recipient drop not null;
-- keyed index of the mailbox's address (sealed rows are bound to it)
alter table public.drops add column box text;
create index drops_box_idx on public.drops (box);

-- An account's contact list: one block encrypted on its owner's device (and
-- sealed again by the vault), always the same size. `rev` is a revision counter.
create table public.books (
  id uuid primary key references public.operatives (id) on delete cascade,
  rev integer not null default 0,
  sealed text not null
);

-- Small sealed notes filed under a keyed index: stamps that have been used,
-- and how many stamps an account has taken in a period.
create table public.marks (
  ix text primary key,
  sealed text not null
);

-- The host's request log keeps every request's address, query string
-- included. Lookups by mailbox, by message and by note therefore go through
-- these functions, which take the value in the request body: the log then
-- holds nothing that two accounts' requests have in common. Only the
-- server's own key may call them.
create function public.drops_in_boxes(boxes text[]) returns setof public.drops
  language sql stable security invoker set search_path = ''
  as $$ select * from public.drops where box = any(boxes) $$;
create function public.remove_drops_in_box(box text) returns void
  language sql volatile security invoker set search_path = ''
  as $$ delete from public.drops d where d.box = remove_drops_in_box.box $$;
create function public.drop_by_index(ix text) returns setof public.drops
  language sql stable security invoker set search_path = ''
  as $$ select * from public.drops where id_ix = ix $$;
-- (one conditional update or delete: only if the row is still at the revision the caller read)
create function public.cas_drop(ix text, was integer, sealed text) returns setof public.drops
  language sql volatile security invoker set search_path = ''
  as $$ update public.drops d set sealed = cas_drop.sealed, rev = d.rev + 1 where d.id_ix = ix and d.rev = was returning d.* $$;
create function public.remove_drop(ix text, was integer) returns setof public.drops
  language sql volatile security invoker set search_path = ''
  as $$ delete from public.drops d where d.id_ix = ix and d.rev = was returning d.* $$;
create function public.mark_by_index(ix text) returns setof public.marks
  language sql stable security invoker set search_path = ''
  as $$ select * from public.marks m where m.ix = mark_by_index.ix $$;
create function public.cas_mark(ix text, expected text, sealed text) returns setof public.marks
  language sql volatile security invoker set search_path = ''
  as $$ update public.marks m set sealed = cas_mark.sealed where m.ix = cas_mark.ix and m.sealed = expected returning m.* $$;
create function public.remove_mark(ix text) returns void
  language sql volatile security invoker set search_path = ''
  as $$ delete from public.marks m where m.ix = remove_mark.ix $$;
revoke all on function
  public.drops_in_boxes(text[]), public.remove_drops_in_box(text), public.drop_by_index(text), public.cas_drop(text, integer, text),
  public.remove_drop(text, integer), public.mark_by_index(text), public.cas_mark(text, text, text), public.remove_mark(text)
  from public, anon, authenticated;
grant execute on function
  public.drops_in_boxes(text[]), public.remove_drops_in_box(text), public.drop_by_index(text), public.cas_drop(text, integer, text),
  public.remove_drop(text, integer), public.mark_by_index(text), public.cas_mark(text, text, text), public.remove_mark(text)
  to service_role;

alter table public.books enable row level security;
alter table public.marks enable row level security;
revoke all on public.books, public.marks from anon, authenticated;

notify pgrst, 'reload schema';
