// TRIAL ONLY: Node.js runtime, platform headers set by hand on fetch.
export default {
  async fetch() {
    const res = await fetch('https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1/health', {
      headers: { 'x-vercel-id': 'none', 'x-invocation-id': 'none', 'user-agent': 'relay', accept: 'application/json', 'accept-language': 'en' },
    });
    return new Response(await res.arrayBuffer(), { status: res.status, headers: { 'content-type': 'application/json' } });
  },
};
