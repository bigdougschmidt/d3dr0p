// TRIAL ONLY: Node.js runtime, the request made with node:https instead of fetch.
import https from 'node:https';

const ask = (url, { method = 'GET', headers = {}, body } = {}) => new Promise((resolve, reject) => {
  const req = https.request(url, { method, headers, agent: false }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => resolve({ status: res.statusCode, type: res.headers['content-type'], bytes: Buffer.concat(chunks) }));
    res.on('error', reject);
  });
  req.on('error', reject);
  req.end(body);
});

export default {
  async fetch(request) {
    const post = new URL(request.url).searchParams.get('post');
    const res = await ask('https://oimwabxttqbbxvsujssd.supabase.co/functions/v1/echo-trial/v1/health', post
      ? { method: 'POST', headers: { 'content-type': 'application/octet-stream', 'content-length': '4' }, body: Buffer.from([1, 2, 3, 4]) }
      : {});
    return new Response(res.bytes, { status: res.status, headers: { 'content-type': 'application/json' } });
  },
};
