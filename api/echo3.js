// TRIAL ONLY: Edge runtime, with the headers the platform adds set by hand.
export const config = { runtime: 'edge', regions: ['iad1'] };

export default async function handler() {
  const res = await fetch('https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1/health', {
    headers: { forwarded: 'for=unknown', 'x-forwarded-for': 'unknown', 'user-agent': 'relay', 'x-vercel-id': 'none', 'x-middleware-subrequest': 'none' },
  });
  return new Response(await res.arrayBuffer(), { status: res.status, headers: { 'content-type': 'application/json' } });
}
