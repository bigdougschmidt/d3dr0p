// Vercel Edge Function: every request to /api/v1/... comes through here (see
// vercel.json) and is handed on to the API by server/relay.js, which explains
// what this is for.
import { createRelay } from '../server/relay.js';

// One fixed region (the one next to the API): left to itself the function
// runs wherever is nearest to each caller, and the API would see roughly
// where in the world a request came from.
export const config = { runtime: 'edge', regions: ['iad1'] };

export default createRelay({ upstream: 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/api/v1' });
