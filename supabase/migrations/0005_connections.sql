-- Who is connected with whom moves off the server (see "connections" in
-- core/crypto.js). Applied BEFORE the server that uses it is deployed: the
-- server it replaces keeps working against this schema until then.

-- Keyed index of an account's card: the address its public keys are handed
-- out under. Null for an account that has not picked one yet.
alter table public.operatives add column card_ix text;
create unique index operatives_card_ix_key on public.operatives (card_ix);

-- As in 0003: a device asks for all its contacts' cards, or all its
-- invitations, in one request, so neither goes into a request's address
-- (which the host logs). Only the server's own key may call these.
create function public.operatives_by_cards(ixs text[]) returns setof public.operatives
  language sql stable security invoker set search_path = ''
  as $$ select * from public.operatives o where o.card_ix = any(operatives_by_cards.ixs) $$;
create function public.marks_by_indexes(ixs text[]) returns setof public.marks
  language sql stable security invoker set search_path = ''
  as $$ select * from public.marks m where m.ix = any(marks_by_indexes.ixs) $$;
-- The clean-up removes a note that has run out only if it is still the note
-- it read: another request may have filed a new one under the same index in
-- that moment.
create function public.remove_mark_if(ix text, expected text) returns void
  language sql volatile security invoker set search_path = ''
  as $$ delete from public.marks m where m.ix = remove_mark_if.ix and m.sealed = remove_mark_if.expected $$;
revoke all on function public.operatives_by_cards(text[]), public.marks_by_indexes(text[]), public.remove_mark_if(text, text) from public, anon, authenticated;
grant execute on function public.operatives_by_cards(text[]), public.marks_by_indexes(text[]), public.remove_mark_if(text, text) to service_role;

-- The functions of 0003 named their arguments without saying whose they are.
-- Same behaviour, spelled out (a later column of the same name cannot change
-- what they do). Who may call them stays as it was.
create or replace function public.drops_in_boxes(boxes text[]) returns setof public.drops
  language sql stable security invoker set search_path = ''
  as $$ select * from public.drops d where d.box = any(drops_in_boxes.boxes) $$;
create or replace function public.drop_by_index(ix text) returns setof public.drops
  language sql stable security invoker set search_path = ''
  as $$ select * from public.drops d where d.id_ix = drop_by_index.ix $$;
create or replace function public.cas_drop(ix text, was integer, sealed text) returns setof public.drops
  language sql volatile security invoker set search_path = ''
  as $$ update public.drops d set sealed = cas_drop.sealed, rev = d.rev + 1 where d.id_ix = cas_drop.ix and d.rev = cas_drop.was returning d.* $$;
create or replace function public.remove_drop(ix text, was integer) returns setof public.drops
  language sql volatile security invoker set search_path = ''
  as $$ delete from public.drops d where d.id_ix = remove_drop.ix and d.rev = remove_drop.was returning d.* $$;
create or replace function public.cas_mark(ix text, expected text, sealed text) returns setof public.marks
  language sql volatile security invoker set search_path = ''
  as $$ update public.marks m set sealed = cas_mark.sealed where m.ix = cas_mark.ix and m.sealed = cas_mark.expected returning m.* $$;

notify pgrst, 'reload schema';
