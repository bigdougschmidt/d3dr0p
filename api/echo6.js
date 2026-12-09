// TRIAL ONLY: Node.js runtime; the relay itself, handed a POST like the app's, pointed at the header echo.
import { createRelay } from '../server/relay.js';

const relay = createRelay({ upstream: 'https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1' });

export default {
  async fetch(request) {
    // (what a browser would send to /api/v1/sealed, with the caller's own headers on it)
    return relay(new Request(new URL('/api/v1/sealed', request.url), {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', cookie: 'a=b', 'x-forwarded-for': '203.0.113.7', 'user-agent': 'SomeBrowser/1.0' },
      body: new Uint8Array(1072),
    }));
  },
};
