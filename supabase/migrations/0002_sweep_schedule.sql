-- Deadlines are encrypted, so the database cannot enforce them itself. Instead
-- it pokes the Edge Function once a minute; the function decrypts, destroys
-- every key fragment that is due and deletes receipts older than 24 hours.
-- The endpoint takes no input, returns nothing sensitive and is idempotent.
create extension if not exists pg_cron;
create extension if not exists pg_net;

select cron.schedule(
  'd3-sweep',
  '* * * * *',
  $$select net.http_post(
      url := 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/api/v1/sweep',
      headers := '{"content-type":"application/json"}'::jsonb,
      body := '{}'::jsonb,
      timeout_milliseconds := 8000
    )$$
);
