// Local server: serves the built web app with the same headers and rewrites
// as production (read from vercel.json) and runs the API on the memory store.
// Usage: node server/dev-server.js [port]   (prints a one-time founder invitation)
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHandler } from './handler.js';
import { createMemoryBackend } from './backend-memory.js';
import { createRelay } from './relay.js';
import { randomToken } from '../core/crypto.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'dist');
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.txt': 'text/plain; charset=utf-8',
  '.png': 'image/png', '.webmanifest': 'application/manifest+json',
};

export async function startDevServer({ port = 0, now, masterSecret = randomToken(32) } = {}) {
  const backend = createMemoryBackend();
  const founderInvite = randomToken(18);
  const handler = createHandler({ backend, masterSecret, founderInvite, now });
  // As in production, requests reach the API through the relay, which hands on nothing of the caller.
  const relay = createRelay({ upstream: 'http://api.internal/v1', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const vercel = JSON.parse(readFileSync(path.join(root, 'vercel.json'), 'utf8'));
  const globalHeaders = Object.fromEntries(
    (vercel.headers ?? []).filter((h) => h.source === '/(.*)').flatMap((h) => h.headers.map((x) => [x.key, x.value])),
  );

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host}`);
      if (url.pathname.startsWith('/api/')) {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const request = new Request(url, {
          method: req.method,
          headers: req.headers,
          body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks),
        });
        const out = await relay(request);
        res.writeHead(out.status, Object.fromEntries(out.headers));
        res.end(Buffer.from(await out.arrayBuffer()));
        return;
      }
      let file = path.join(dist, path.normalize(url.pathname));
      if (!file.startsWith(dist)) { res.writeHead(403).end(); return; }
      if (url.pathname.endsWith('/')) file = path.join(file, 'index.html');
      else if (!path.extname(file) && existsSync(`${file}.html`)) file = `${file}.html`; // cleanUrls
      if (!existsSync(file)) { res.writeHead(404, globalHeaders).end('not found'); return; }
      res.writeHead(200, { ...globalHeaders, 'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream' });
      res.end(await readFile(file));
    } catch (e) {
      res.writeHead(500).end(String(e));
    }
  });
  await new Promise((r) => server.listen(port, '127.0.0.1', r));
  // "localhost", not the bare address: passkeys only work on a named site.
  return { server, backend, founderInvite, url: `http://localhost:${server.address().port}` };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { url, founderInvite } = await startDevServer({ port: Number(process.argv[2] ?? 8787) });
  console.log(`D3Dr0p dev station at ${url}`);
  console.log(`Founder invitation: ${url}/#join=${founderInvite}`);
}
