// Vercel Function: every request to /api/v1/... comes through here (see
// vercel.json) and is handed on to the API by server/relay.js, which explains
// what this is for.
//
// It runs on the Node.js runtime on purpose. On Vercel's Edge runtime every
// outgoing request is given a `forwarded` header with the caller's internet
// address in it, whatever the code asks for (seen on a trial deployment,
// 2026-12-09): the one thing this function exists to keep from the API. The
// Node.js runtime adds none of the caller's headers and not their address. It
// does add Vercel's own number for the request (`x-vercel-id`), which names
// the region the function ran in and may also name the Vercel entry point the
// caller came in through (not ruled out by the trial; the README says so).
// The function runs in one fixed region (vercel.json), so the address a
// request arrives from says nothing about where it came from.
import { createRelay } from '../server/relay.js';

export default { fetch: createRelay({ upstream: 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/api/v1' }) };
