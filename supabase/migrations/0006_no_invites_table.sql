-- Applied AFTER the server of 0005 is live. Invitations are notes now (in
-- `marks`, under the keyed index of their code) and say nothing about who
-- made them; the table that listed them by owner goes.
drop table public.invites;

notify pgrst, 'reload schema';
