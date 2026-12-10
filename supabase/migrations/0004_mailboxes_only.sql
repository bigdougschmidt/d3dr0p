-- Applied AFTER the server that files messages under mailboxes is deployed.
-- Messages still filed under accounts (unread at the changeover) are deleted,
-- and with them the columns that said who wrote to whom.

delete from public.drops where box is null;
drop index if exists public.drops_sender_idx;
drop index if exists public.drops_recipient_idx;
alter table public.drops drop column sender;
alter table public.drops drop column recipient;
alter table public.drops alter column box set not null;
