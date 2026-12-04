// Entry point for the Supabase Edge Function. `npm run build` bundles this
// into supabase/functions/api/index.ts: one self-contained file, no imports.
import { createHandler } from './handler.js';
import { createSupabaseBackend } from './backend-supabase.js';

const env = Deno.env.toObject();
const handler = createHandler({
  backend: createSupabaseBackend({ url: env.SUPABASE_URL, serviceKey: env.SUPABASE_SERVICE_ROLE_KEY }),
  masterSecret: env.D3_MASTER_KEY, // encrypts everything stored; never leaves the function
  founderInvite: env.D3_FOUNDER_INVITE, // one-time invitation for the first operative
  transport: env.D3_TRANSPORT || 'manual',
  env,
});

Deno.serve(handler);
