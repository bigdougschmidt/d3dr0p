// The relay: the part of D3Dr0p that runs on the site's own host (Vercel),
// in front of the API (Supabase). It exists so that the two halves of "who
// is asking for what" never meet in one place:
//
//   - the relay sees the caller's internet address, but every request is
//     wrapped for the API server (core/crypto.js, "sealed requests"), so it
//     cannot read which account or mailbox a request is about, or the answer;
//   - the API server reads the request, but the relay hands it on as a new
//     request of its own that carries nothing of the caller: no address, no
//     cookies, no browser details. Only the headers listed below go through.
//     (What the host's own runtime adds on the way out is not in this file's
//     hands: see api/relay.js for what was found and chosen.)
//
// No imports, no state, no logging: it must stay small enough to read whole.

/** The only request headers handed on. (The x-d3 ones are for pages opened before requests were wrapped.) */
const PASS = ['content-type', 'x-d3-codename', 'x-d3-ts', 'x-d3-nonce', 'x-d3-sig', 'x-d3-ticket'];
const ROUTE_RE = /^[a-z]{2,16}(\/[a-z-]{2,16}){0,2}$/;
const MAX_BYTES = 24 * 1024; // a wrapped request is at most about 20 KiB
const UPSTREAM_WAIT_MS = 20 * 1000;

const answer = (status, body, type = 'application/json; charset=utf-8') => new Response(body, {
  status,
  headers: { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
});
const refuse = (status, error, message) => answer(status, JSON.stringify({ error, message }));

/**
 * `upstream`: where the API lives, up to and including "/v1".
 * `fetchImpl`: how to reach it (tests and the local server pass the handler itself).
 * Returns (Request) => Response for requests to /api/v1/<route>.
 */
export function createRelay({ upstream, fetchImpl = (...a) => globalThis.fetch(...a) }) {
  return async function relay(req) {
    try {
      const url = new URL(req.url);
      // (the route is in the address itself; if the host's rewrite replaced the address, it is in ?r=)
      const at = url.pathname.lastIndexOf('/v1/');
      const route = at === -1 ? (url.searchParams.get('r') ?? '') : url.pathname.slice(at + 4);
      if (!ROUTE_RE.test(route)) return refuse(404, 'no_route', 'Unknown endpoint.');
      if (req.method !== 'POST' && !(req.method === 'GET' && route === 'health')) return refuse(405, 'method_not_allowed', 'Use POST.');
      const headers = {};
      for (const name of PASS) {
        const value = req.headers.get(name);
        if (value !== null && value.length <= 200) headers[name] = value;
      }
      let body;
      if (req.method === 'POST') {
        if (Number(req.headers.get('content-length') ?? 0) > MAX_BYTES) return refuse(413, 'too_large', 'Request body too large.');
        body = new Uint8Array(await req.arrayBuffer());
        if (body.length > MAX_BYTES) return refuse(413, 'too_large', 'Request body too large.');
      }
      const stop = new AbortController();
      const timer = setTimeout(() => stop.abort(), UPSTREAM_WAIT_MS);
      try {
        const res = await fetchImpl(`${upstream}/${route}`, { method: req.method, headers, body, redirect: 'manual', signal: stop.signal });
        // (the API never redirects: an answer that does is not the API's)
        if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') throw new Error('redirected');
        // The whole answer is read here and handed back as it is: its status, its kind and its bytes, nothing else of it.
        return answer(res.status, await res.arrayBuffer(), res.headers.get('content-type') ?? 'application/json; charset=utf-8');
      } finally { clearTimeout(timer); }
    } catch {
      return refuse(502, 'relay_failed', 'The server could not be reached. Try again in a moment.');
    }
  };
}
