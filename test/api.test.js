// Protocol tests: run the real handler + client + crypto against the memory
// store (default) or a deployed station (D3_TEST_URL + D3_TEST_ADMIN_INVITE).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHandler } from '../server/handler.js';
import { createMemoryBackend } from '../server/backend-memory.js';
import { createVault } from '../server/vault.js';
import { createClient, ApiError } from '../core/client.js';
import {
  deriveIdentity, deriveIdentityFromPasskey, pinProblem, signRotation, randomBytes, randomToken, parseEnvelope, openDrop,
  signRequest, b64u, publicIdentity,
} from '../core/crypto.js';

const remote = process.env.D3_TEST_URL;
let clock = Date.now();
const tick = (ms) => { clock += ms; };
const backend = createMemoryBackend();
const masterSecret = randomToken(32);
const founderInvite = randomToken(18);
const vault = createVault(masterSecret);
const handler = createHandler({ backend, masterSecret, founderInvite, now: () => clock });
const storedDrop = (dropId) => {
  const row = backend._tables.drops.get(vault.index('drop', dropId));
  return row ? vault.open('drop', row.id_ix, row.sealed, `${row.sender}|${row.recipient}`) : null;
};
const station = vault.index('station', 'id').slice(0, 16);
/** Send a hand-built signed request straight to the handler. */
const raw = (identity, route, body = '{}', { ts = String(clock), nonce = randomToken(12), sig, signedRoute = route, signedBody = body, signedStation = station } = {}) =>
  handler(new Request(`http://station.test/api/v1${route}`, {
    method: 'POST', body,
    headers: {
      'x-d3-codename': identity.codename, 'x-d3-ts': ts, 'x-d3-nonce': nonce,
      'x-d3-sig': sig ?? signRequest(identity, { station: signedStation, route: signedRoute, ts, nonce, body: signedBody }),
    },
  }));
const client = remote
  ? createClient({ baseUrl: remote })
  : createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
if (!remote) {
  // keep the client's clock in step with the fake server clock
  const realNow = Date.now;
  Date.now = () => clock;
  test.after(() => { Date.now = realNow; });
}

const suffix = remote ? `-${randomToken(4).toLowerCase().replace(/[^a-z0-9]/g, 'x')}` : '-zulu-nine';
const names = { chief: `chief${suffix}`, asset: `asset${suffix}`, bot: `bot${suffix}`, mole: `mole${suffix}` };
const phrase = (who) => `https://en.wikipedia.org/wiki/Dead_drop#${who}-considerations-and-tradecraft`;
const rejects = (p, status, code) => assert.rejects(p, (e) => {
  assert.ok(e instanceof ApiError, `expected ApiError, got ${e}`);
  assert.equal(e.status, status);
  if (code) assert.equal(e.code, code);
  return true;
});

let chief, asset, bot, adminInvite;

test('setup: station chief enrols with the bootstrap invitation', async () => {
  adminInvite = remote ? process.env.D3_TEST_ADMIN_INVITE : founderInvite;
  chief = await deriveIdentity(names.chief, phrase('chief'));
  if (adminInvite) {
    const res = await client.enroll(chief, { invite: adminInvite });
    assert.equal(res.role, 'admin');
  }
  const me = await client.whoami(chief);
  assert.equal(me.role, 'admin');
  assert.equal(me.transport, 'manual');
});

test('identity is deterministic and passphrase rules are enforced', async () => {
  const again = await deriveIdentity(names.chief.toUpperCase(), `  ${phrase('chief')} `);
  assert.deepEqual(again.sigPub, chief.sigPub);
  assert.deepEqual(again.encPub, chief.encPub);
  await assert.rejects(deriveIdentity('x', phrase('a')), /username/);
  await assert.rejects(deriveIdentity('okname', 'short'), /at least 40/);
});

test('invitations: single use, admin only, bad codes rejected', async () => {
  asset = await deriveIdentity(names.asset, phrase('asset'));
  await rejects(client.enroll(asset, { invite: 'not-a-real-invite-code-0000' }), 403, 'invalid_invite');
  if (adminInvite) await rejects(client.enroll(asset, { invite: adminInvite }), 403, 'invalid_invite');
  const inv = await client.createInvite(chief, { kind: 'human', label: 'asset' });
  assert.equal((await client.listInvites(chief)).invites.length >= 1, true);
  assert.equal((await client.enroll(asset, { invite: inv.code })).role, 'operative');
  const mole = await deriveIdentity(names.mole, phrase('mole'));
  await rejects(client.enroll(mole, { invite: inv.code }), 403, 'invalid_invite');
  await rejects(client.createInvite(asset, {}), 403, 'forbidden');
  const imposter = await deriveIdentity(names.asset, phrase('imposter'));
  const inv2 = await client.createInvite(chief, { kind: 'agent' });
  await rejects(client.enroll(imposter, { invite: inv2.code }), 409, 'codename_taken');
  // the failed attempt must not have spent the invitation
  bot = await deriveIdentity(names.bot, phrase('bot'));
  assert.equal((await client.enroll(bot, { invite: inv2.code, kind: 'agent' })).kind, 'agent');
});

test('authentication: wrong cover key, unknown codename, stale and tampered requests', async () => {
  const wrong = await deriveIdentity(names.asset, phrase('wrong'));
  await rejects(client.whoami(wrong), 401, 'unauthorized');
  const ghost = await deriveIdentity(names.mole, phrase('mole'));
  await rejects(client.whoami(ghost), 401, 'unauthorized');
  if (!remote) {
    assert.equal((await raw(asset, '/whoami')).status, 200);
    assert.equal((await raw(asset, '/whoami', '{}', { ts: String(clock - 5 * 60e3) })).status, 401, 'stale');
    assert.equal((await raw(asset, '/whoami', '{}', { ts: String(clock + 60e3) })).status, 401, 'from the future');
    assert.equal((await raw(asset, '/receipts', '{}', { signedRoute: '/whoami' })).status, 401, 'signature is bound to the route');
    assert.equal((await raw(asset, '/whoami', '{"x":1}', { signedBody: '{}' })).status, 401, 'signature is bound to the body');
    assert.equal((await raw(asset, '/whoami', '{}', { signedStation: 'some-other-station' })).status, 401, 'signature is bound to this station');
    // an identical request cannot be used twice
    const ts = String(clock); const nonce = randomToken(12);
    assert.equal((await raw(asset, '/whoami', '{}', { ts, nonce })).status, 200);
    const again = await raw(asset, '/whoami', '{}', { ts, nonce });
    assert.equal(again.status, 401);
    assert.equal((await again.json()).error, 'replayed');
  }
});

test('contacts: invitees are linked to the chief, not to each other', async () => {
  const c = await client.whoami(chief);
  assert.deepEqual(c.contacts.map((x) => x.codename).filter((n) => [names.asset, names.bot].includes(n)).sort(), [names.asset, names.bot].sort());
  const a = await client.whoami(asset);
  assert.deepEqual(a.contacts.map((x) => x.codename), [names.chief]);
  await rejects(client.makeDrop(asset, { to: names.bot, plaintext: 'psst' }), 404, 'no_such_contact');
  await rejects(client.call(asset, '/drops/create', { to: names.bot }), 404, 'no_such_contact');
  // seals are computed by the client from the keys it will actually use
  assert.equal(a.contacts[0].enc_pub, publicIdentity(chief).enc_pub);
  assert.equal(a.contacts[0].fingerprint, c.fingerprint);
  assert.match(c.fingerprint, /^([0-9A-F]{4} ){3}[0-9A-F]{4}$/);
});

test('full drop: seal, carry by hand, reveal, burn, receipt, shred', async () => {
  const secret = 'The package is under the third bench. Bring umbrellas ☂ — two of them.';
  const made = await client.makeDrop(chief, { to: names.asset, plaintext: secret, ttlSeconds: 3600 });
  assert.match(made.envelope, /^D3D1\.[0-9A-Z]{10}\.[A-Za-z0-9_-]+$/);
  assert.ok(!made.envelope.includes('bench'));
  assert.ok(made.envelope.length < secret.length * 2 + 160, 'envelope stays text-message sized');

  let r = (await client.receipts(chief)).sent.find((d) => d.drop_id === made.dropId);
  assert.equal(r.status, 'live');
  assert.equal(r.opened_at, null);
  assert.equal((await client.whoami(asset)).inbound_live >= 1, true);

  // only the addressee can fetch the fragment
  await rejects(client.revealDrop(bot, made.envelope), 404, 'not_found');
  await rejects(client.burnDrop(bot, made.dropId), 404);

  // mangled the way a text thread might: line breaks and a prefix
  const pasted = `Fwd: ${made.envelope.slice(0, 40)}\n ${made.envelope.slice(40)}  `;
  const got = await client.revealDrop(asset, pasted);
  assert.equal(got.plaintext, secret);
  assert.equal(got.from, names.chief);
  assert.equal(got.fingerprint, made.fingerprint);

  r = (await client.receipts(chief)).sent.find((d) => d.drop_id === made.dropId);
  assert.equal(r.status, 'retrieved');
  assert.ok(r.opened_at);
  assert.equal(got.sentAt, r.created_at, 'the reader is told when it was sent');

  const burn = await client.burnDrop(asset, made.dropId);
  assert.equal(burn.burn_method, 'burned_by_recipient');
  const again = await client.burnDrop(asset, made.dropId);
  assert.equal(again.burned_at, burn.burned_at, 'burn is idempotent');

  // after the burn the same text and the right cover key are useless
  await rejects(client.revealDrop(asset, made.envelope), 410, 'burned');

  r = (await client.receipts(chief)).sent.find((d) => d.drop_id === made.dropId);
  assert.equal(r.status, 'burned');
  assert.equal(r.burn_method, 'burned_by_recipient');
  assert.equal(r.fingerprint, made.fingerprint);

  await rejects(client.shredReceipt(asset, made.dropId), 404);
  assert.equal((await client.shredReceipt(chief, made.dropId)).shredded, true);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.drop_id === made.dropId), false);
  if (!remote) assert.equal(backend._tables.drops.size, 0, 'no record remains');
});

test('reply travels the other way; agent kind works the same', async () => {
  const reply = await client.makeDrop(asset, { to: names.chief, plaintext: 'Understood. Umbrellas acquired.' });
  assert.equal((await client.revealDrop(chief, reply.envelope)).plaintext, 'Understood. Umbrellas acquired.');
  await client.burnDrop(chief, reply.dropId);
  const toBot = await client.makeDrop(chief, { to: names.bot, plaintext: 'status?' });
  assert.equal((await client.revealDrop(bot, toBot.envelope)).plaintext, 'status?');
  await client.burnDrop(bot, toBot.dropId);
});

test('tampering and misdelivery are detected', async () => {
  const made = await client.makeDrop(chief, { to: names.asset, plaintext: 'do not alter' });
  const flipped = made.envelope.slice(0, -3) + (made.envelope.at(-3) === 'A' ? 'B' : 'A') + made.envelope.slice(-2);
  await assert.rejects(client.revealDrop(asset, flipped), /would not open/);
  await assert.rejects(client.revealDrop(asset, made.envelope.slice(0, 60)), /does not look like|incomplete/);
  // a forged sender key fails authentication even with the right fragment
  if (!remote) {
    const frag = storedDrop(made.dropId).fragment;
    const env = parseEnvelope(made.envelope);
    const realSender = { codename: chief.codename, enc_pub: b64u(chief.encPub) };
    assert.equal(openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: realSender }), 'do not alter');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: { codename: chief.codename, enc_pub: b64u(bot.encPub) } }), /would not open/, 'wrong sender key');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: { ...realSender, codename: bot.codename } }), /would not open/, 'wrong sender name');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: b64u(new Uint8Array(32)), recipient: asset, sender: realSender }), /would not open/, 'useless without the fragment');
  }
  assert.equal((await client.revealDrop(asset, made.envelope)).plaintext, 'do not alter');
  await client.burnDrop(asset, made.dropId);
});

test('sender recall destroys an unread drop', async () => {
  const made = await client.makeDrop(chief, { to: names.asset, plaintext: 'abort' });
  await rejects(client.recallDrop(asset, made.dropId), 404);
  await rejects(client.shredReceipt(chief, made.dropId), 409, 'not_burned');
  assert.equal((await client.recallDrop(chief, made.dropId)).burn_method, 'recalled_by_sender');
  await rejects(client.revealDrop(asset, made.envelope), 410, 'burned');
});

test('input validation', async () => {
  await rejects(client.makeDrop(chief, { to: names.asset, plaintext: 'x', ttlSeconds: 5 }), 400);
  await rejects(client.call(chief, '/drops/open', { drop_id: 'nope' }), 400);
  await rejects(client.call(chief, '/nope', {}), 404);
  await rejects(client.relay(chief, 'AAAAAAAAAA', 'D3D1.x'), 501, 'manual_transport');
});

test('deadlines: unread drops expire, opened drops auto-burn, receipts vanish', { skip: remote && 'needs the fake clock' }, async () => {
  const a = await client.makeDrop(chief, { to: names.asset, plaintext: 'too late', ttlSeconds: 600 });
  tick(601e3);
  await rejects(client.revealDrop(asset, a.envelope), 410, 'burned');
  let r = (await client.receipts(chief)).sent.find((d) => d.drop_id === a.dropId);
  assert.equal(r.burn_method, 'expired_unread');
  assert.equal(storedDrop(a.dropId).fragment, null);

  const b = await client.makeDrop(chief, { to: names.asset, plaintext: 'read me twice, quickly' });
  assert.equal((await client.revealDrop(asset, b.envelope)).plaintext, 'read me twice, quickly');
  tick(5 * 60e3);
  assert.equal((await client.revealDrop(asset, b.envelope)).plaintext, 'read me twice, quickly', 'retry allowed inside the burn window');
  tick(5 * 60e3 + 1000);
  await rejects(client.revealDrop(asset, b.envelope), 410, 'burned');
  r = (await client.receipts(chief)).sent.find((d) => d.drop_id === b.dropId);
  assert.equal(r.burn_method, 'auto_burn_timer');

  tick(24 * 3600e3 + 1000);
  const left = (await client.receipts(chief)).sent;
  assert.equal(left.some((d) => [a.dropId, b.dropId].includes(d.drop_id)), false, 'burn receipts are purged after 24h');
});

test('database holds only ciphertext and keyed indexes', { skip: remote && 'inspects the local backend' }, async () => {
  const live = await client.makeDrop(chief, { to: names.asset, plaintext: 'still out there' });
  await client.createInvite(chief, { kind: 'human', label: 'sleeper-cell' });
  const t = backend._tables;
  assert.ok(t.operatives.size >= 3 && t.drops.size >= 1 && t.invites.size >= 1);
  // every stored value, without the column names
  const dump = [...t.operatives.values(), ...t.invites.values(), ...t.drops.values()]
    .concat([...t.channels.values()], [...t.strikes.values()])
    .flatMap((row) => Object.values(row)).join(' ');
  const frag = storedDrop(live.dropId).fragment;
  const me = await client.whoami(asset);
  const secrets = [
    ...Object.values(names), live.dropId, frag, live.fingerprint, 'sleeper-cell', 'admin', 'operative', 'human',
    b64u(chief.encPub), b64u(chief.sigPub), b64u(asset.encPub), me.contacts[0].enc_pub, 'linked',
    'expires_at', 'fragment', new Date(clock).toISOString().slice(0, 10), founderInvite, masterSecret,
  ];
  for (const s of secrets) assert.equal(dump.includes(s), false, `database dump leaks ${s}`);
  for (const row of [...t.operatives.values(), ...t.invites.values(), ...t.drops.values(), ...t.channels.values()]) {
    assert.match(row.sealed, /^v1\.[A-Za-z0-9_-]{60,}$/);
    for (const [k, v] of Object.entries(row)) {
      if (k.endsWith('_ix')) assert.match(v, /^[A-Za-z0-9_-]{43}$/);
    }
  }
  // a sealed record moved to another row, or opened with another key, is rejected
  const [d1] = [...t.drops.values()];
  const bind = `${d1.sender}|${d1.recipient}`;
  assert.ok(vault.open('drop', d1.id_ix, d1.sealed, bind));
  assert.throws(() => vault.open('drop', 'some-other-row', d1.sealed, bind));
  assert.throws(() => vault.open('drop', d1.id_ix, d1.sealed, `${d1.recipient}|${d1.sender}`));
  assert.throws(() => createVault(randomToken(32)).open('drop', d1.id_ix, d1.sealed, bind));
  // ciphertext length does not depend on a drop's state
  const lengths = new Set([...t.drops.values()].map((d) => d.sealed.length));
  assert.equal(lengths.size, 1, 'live, read and burned drops are indistinguishable by size');
  await client.recallDrop(chief, live.dropId);
});

test('founder invitation works exactly once; station refuses to run without a master key', { skip: remote && 'local only' }, async () => {
  const late = await deriveIdentity(`late${suffix}`, phrase('late'));
  await rejects(client.enroll(late, { invite: founderInvite }), 403, 'invalid_invite');
  const bare = createHandler({ backend: createMemoryBackend(), masterSecret: 'too-short', founderInvite });
  const res = await bare(new Request('http://station.test/api/v1/whoami', { method: 'POST', body: '{}' }));
  assert.equal(res.status, 503);
  const health = await (await bare(new Request('http://station.test/api/v1/health'))).json();
  assert.equal(health.ok, false);
  // the founder row id is not guessable
  assert.equal(backend._tables.operatives.has('00000000-0000-4000-8000-000000000001'), false);
});

test('scheduled sweep destroys due fragments with nobody logged in', { skip: remote && 'needs the fake clock' }, async () => {
  const d = await client.makeDrop(chief, { to: names.asset, plaintext: 'tick tock', ttlSeconds: 300 });
  assert.ok(storedDrop(d.dropId).fragment);
  tick(301e3);
  const res = await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.equal(res.status, 200);
  const after = storedDrop(d.dropId);
  assert.equal(after.fragment, null);
  assert.equal(after.burn_method, 'expired_unread');
  tick(24 * 3600e3 + 20e3);
  await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.equal(storedDrop(d.dropId), null);
  assert.equal(backend._tables.invites.size, 1);
  tick(7 * 24 * 3600e3);
  await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.equal(backend._tables.invites.size, 0, 'expired invitations are purged');
});

test('strangers learn nothing about codenames; degenerate keys are refused', { skip: remote && 'local only' }, async () => {
  const snoop = await deriveIdentity(names.chief, phrase('snoop'));
  await rejects(client.enroll(snoop, { invite: 'guess-guess-guess-guess-1234' }), 403, 'invalid_invite');
  const fresh = await deriveIdentity(`fresh${suffix}`, phrase('fresh'));
  await rejects(client.enroll(fresh, { invite: 'guess-guess-guess-guess-1234' }), 403, 'invalid_invite');
  // small-order signing key: its "signature" would verify for anyone
  const inv = await client.createInvite(chief, {});
  const smallOrder = b64u(Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 1 : 0)));
  const body = JSON.stringify({ invite: inv.code, codename: 'ghost', enc_pub: b64u(fresh.encPub), sig_pub: smallOrder });
  const forged = b64u(Uint8Array.from({ length: 64 }, (_, i) => (i === 0 ? 1 : 0)));
  const res = await raw({ codename: 'ghost' }, '/enroll', body, { sig: forged });
  assert.equal(res.status, 400);
  const lowOrderEnc = JSON.stringify({ invite: inv.code, codename: fresh.codename, enc_pub: b64u(new Uint8Array(32)), sig_pub: b64u(fresh.sigPub) });
  assert.equal((await raw(fresh, '/enroll', lowOrderEnc)).status, 400);
  assert.equal((await client.revokeInvite(chief, inv.id)).revoked, true);
  assert.equal((await client.revokeInvite(chief, inv.id)).revoked, false, 'revoke reports the truth');
  await rejects(client.enroll(fresh, { invite: inv.code }), 403, 'invalid_invite');
});

test('cover-key guessing is limited per codename, even in a parallel burst', { skip: remote && 'needs the fake clock' }, async () => {
  const guesser = await deriveIdentity(names.bot, phrase('guess'));
  const strikes = backend._tables.strikes;
  const live = () => [...strikes.values()].filter((r) => r.key_ix === vault.index('strike', names.bot)).length;
  // good requests leave nothing behind, and the client queues parallel calls so they all pass
  const many = await Promise.all(Array.from({ length: 25 }, () => client.whoami(bot)));
  assert.ok(many.every((m) => m.codename === names.bot));
  assert.equal(live(), 0);
  // a failed refund is retried instead of leaving a strike behind
  const realRemove = backend.removeStrike;
  let failures = 1;
  backend.removeStrike = async (id) => { if (failures-- > 0) throw new Error('database hiccup'); return realRemove(id); };
  await client.whoami(bot);
  backend.removeStrike = realRemove;
  assert.equal(live(), 0);
  // 300 keys at once, one of them the right one: at most ten can be evaluated,
  // and every refusal looks the same
  const burst = await Promise.all(Array.from({ length: 300 }, (_, i) => raw(i === 150 ? bot : guesser, '/whoami')));
  for (const res of burst) {
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'unauthorized');
  }
  assert.ok(live() <= 10, 'a burst cannot buy more than ten strikes');
  for (let i = 0; i < 12; i++) await rejects(client.whoami(guesser), 401, 'unauthorized');
  assert.equal(live(), 10, 'exactly ten strikes on file once the limit is reached');
  // while locked, the right key is refused too, indistinguishably
  await rejects(client.whoami(bot), 401, 'unauthorized');
  await rejects(client.whoami(guesser), 401, 'unauthorized');
  assert.equal(live(), 10, 'refused requests do not pile up');
  assert.equal((await client.whoami(chief)).codename, names.chief, 'other operatives are unaffected');
  // an unknown codename behaves the same and cannot grow the table without bound
  const nobody = await deriveIdentity(`nobody${suffix}`, phrase('nobody'));
  const before = strikes.size;
  const ghosts = await Promise.all(Array.from({ length: 40 }, () => raw(nobody, '/whoami')));
  for (const res of ghosts) assert.equal(res.status, 401);
  for (let i = 0; i < 12; i++) assert.equal((await raw(nobody, '/whoami')).status, 401);
  assert.equal(strikes.size - before, 10, 'unknown codenames are capped as well');
  tick(15 * 60e3 + 1000);
  assert.equal((await client.whoami(bot)).codename, names.bot);
  assert.equal(live(), 0, 'old strikes are cleared');
  await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.equal(strikes.size, 0, 'the sweep removes expired strikes');
});

test('parallel drops cannot exceed the per-sender caps; oversized bodies are cut off', { skip: remote && 'local only' }, async () => {
  const count = () => [...backend._tables.drops.values()].length;
  const start = count();
  const results = await Promise.allSettled(Array.from({ length: 80 }, () => client.makeDrop(chief, { to: names.asset, plaintext: 'flood' })));
  const made = results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
  const mineLive = (await client.receipts(chief)).sent.filter((d) => d.status === 'live').length;
  assert.ok(mineLive <= 20, `live drops capped (got ${mineLive})`);
  assert.ok(count() - start <= 20);
  for (const d of made) await client.recallDrop(chief, d.dropId);
  for (const d of (await client.receipts(chief)).sent) if (d.status === 'burned') await client.shredReceipt(chief, d.drop_id);
  // a long message is refused before a drop is reserved
  const n = count();
  await assert.rejects(client.makeDrop(chief, { to: names.asset, plaintext: '密'.repeat(1000) }), /too long/);
  assert.equal(count(), n, 'no orphan drop');
  // a streamed body with no content-length is abandoned once it passes the limit
  const big = new ReadableStream({
    pull(c) { c.enqueue(new Uint8Array(8192).fill(97)); },
  });
  const res = await handler(new Request('http://station.test/api/v1/whoami', { method: 'POST', body: big, duplex: 'half' }));
  assert.equal(res.status, 413);
});

test('a database writer without the master key cannot re-aim or forge records', { skip: remote && 'local only' }, async () => {
  const d = await client.makeDrop(chief, { to: names.asset, plaintext: 'for asset only' });
  const row = backend._tables.drops.get(vault.index('drop', d.dropId));
  const botId = (await backend.operativeByIndex(vault.index('codename', names.bot))).id;
  const assetId = row.recipient;
  row.recipient = botId; // re-aim the drop at another operative
  await rejects(client.revealDrop(bot, d.envelope), 500);
  row.recipient = assetId;
  // forge a contact link between two operatives who were never introduced
  await backend.insertChannel(assetId, botId, 'v1.forged');
  assert.deepEqual((await client.whoami(asset)).contacts.map((c) => c.codename), [names.chief]);
  await rejects(client.call(asset, '/drops/create', { to: names.bot }), 404, 'no_such_contact');
  backend._tables.channels.delete([assetId, botId].sort().join('|'));
  // hang the code of one invitation on another (to enlist with a code you hold under someone else's invitation)
  const [mine, theirs] = [await client.createInvite(chief), await client.createInvite(chief, { kind: 'agent' })];
  const rows = backend._tables.invites;
  [rows.get(mine.id).code_ix, rows.get(theirs.id).code_ix] = [rows.get(theirs.id).code_ix, rows.get(mine.id).code_ix];
  await rejects(client.enroll(await deriveIdentity(`swap${suffix}`, phrase('swap')), { invite: mine.code }), 403, 'invalid_invite');
  // and a row the station cannot read is dropped, not allowed to jam its owner's screens
  assert.equal((await client.listInvites(chief)).invites.length, 0);
  assert.equal(rows.size, 0);
  const keep = await client.createInvite(chief);
  await client.revokeInvite(chief, keep.id);
  assert.equal((await client.revealDrop(asset, d.envelope)).plaintext, 'for asset only');
  await client.burnDrop(asset, d.dropId);
});

test('ledger cap bounds how many rows one operative can create', { skip: remote && 'local only' }, async () => {
  let made = 0;
  await assert.rejects(async () => {
    for (let i = 0; i < 80; i++) {
      const d = await client.makeDrop(asset, { to: names.chief, plaintext: 'spam' });
      await client.recallDrop(asset, d.dropId);
      made++;
    }
  }, (e) => e.status === 429);
  assert.ok(made <= 60, `stopped after ${made}`);
  for (const r of (await client.receipts(asset)).sent) await client.shredReceipt(asset, r.drop_id);
});

test('passkey identity: PIN rules, and keys that need both the passkey secret and the PIN', async () => {
  for (const weak of ['123456', '654321', '000000', '121212', '123123', '12345', '12ab56']) assert.ok(pinProblem(weak), weak);
  assert.equal(pinProblem('482913'), null);
  const secret = randomBytes(32);
  const a = await deriveIdentityFromPasskey('Night-Owl', secret, '482913');
  const again = await deriveIdentityFromPasskey('night-owl', secret, '48 29 13');
  assert.deepEqual(a.sigPub, again.sigPub, 'same passkey and PIN give the same keys');
  assert.notDeepEqual(a.sigPub, (await deriveIdentityFromPasskey('night-owl', secret, '482914')).sigPub, 'another PIN gives other keys');
  assert.notDeepEqual(a.sigPub, (await deriveIdentityFromPasskey('night-owl', randomBytes(32), '482913')).sigPub, 'another passkey gives other keys');
  await assert.rejects(deriveIdentityFromPasskey('night-owl', secret.slice(0, 16), '482913'));
  await assert.rejects(deriveIdentityFromPasskey('night-owl', secret, '111111'));
});

test('key rotation: old key signs, new key proves itself, packages in flight are destroyed', { skip: remote && 'local only' }, async () => {
  const toAsset = await client.makeDrop(chief, { to: names.asset, plaintext: 'sealed for the old keys' });
  const fromAsset = await client.makeDrop(asset, { to: names.chief, plaintext: 'also for the old keys' });
  const staleContacts = (await client.whoami(chief)).contacts;
  const oldSeal = staleContacts.find((c) => c.codename === names.asset).fingerprint;
  const next = await deriveIdentityFromPasskey(names.asset, randomBytes(32), '482913');
  const ts = String(clock);
  const body = (o) => JSON.stringify({ ...publicIdentity(next), ts, proof: signRotation(next, { station, ts }), ...o });
  // only the owner can rotate, and only to a key they hold
  const impostor = await deriveIdentityFromPasskey(names.asset, randomBytes(32), '482913');
  assert.equal((await raw(asset, '/identity/rotate', body({ proof: signRotation(impostor, { station, ts }) }))).status, 400, 'proof by another key');
  assert.equal((await raw(asset, '/identity/rotate', body({ proof: signRotation(next, { station: 'other-station-id', ts }) }))).status, 400, 'proof for another station');
  assert.equal((await raw(asset, '/identity/rotate', body({ ts: String(clock - 5 * 60e3) }))).status, 400, 'stale proof');
  assert.equal((await raw(asset, '/identity/rotate', body({ enc_pub: b64u(new Uint8Array(32)) }))).status, 400, 'degenerate key');
  assert.equal((await raw(asset, '/identity/rotate', JSON.stringify({ ...publicIdentity(asset), ts, proof: signRotation(asset, { station, ts }) }))).status, 400, 'same keys');
  assert.equal((await raw(chief, '/identity/rotate', body())).status, 400, 'proof is bound to the codename');
  assert.equal((await raw(next, '/identity/rotate', body())).status, 401, 'the new key cannot authorise its own rotation');
  assert.equal((await client.whoami(asset)).codename, names.asset, 'nothing changed so far');
  // the real thing
  const res = await client.rotateKeys(asset, next);
  assert.deepEqual(res, { codename: names.asset, rotated: true, destroyed: 2 });
  await rejects(client.whoami(asset), 401, 'unauthorized');
  await rejects(client.rotateKeys(asset, next), 401, 'unauthorized');
  const me = await client.whoami(next);
  assert.equal(me.codename, names.asset);
  assert.equal(me.contacts[0].codename, names.chief, 'contacts survive');
  // both packages are ash, and say why
  assert.equal(storedDrop(toAsset.dropId).fragment, null);
  await rejects(client.revealDrop(next, toAsset.envelope), 410, 'burned');
  const receipts = (await client.receipts(chief)).sent.find((d) => d.drop_id === toAsset.dropId);
  assert.equal(receipts.burn_method, 'keys_changed');
  assert.equal(storedDrop(fromAsset.dropId).burn_method, 'keys_changed');
  // a sender still holding the old key is stopped before making an unreadable package
  const before = backend._tables.drops.size;
  await rejects(client.makeDrop(chief, { to: names.asset, plaintext: 'to a stale key', contacts: staleContacts }), 409, 'stale_contact');
  assert.equal(backend._tables.drops.size, before);
  const fresh = (await client.whoami(chief)).contacts;
  assert.notEqual(fresh.find((c) => c.codename === names.asset).fingerprint, oldSeal, 'the seal changes with the keys');
  const d = await client.makeDrop(chief, { to: names.asset, plaintext: 'for the new keys', contacts: fresh });
  assert.equal((await client.revealDrop(next, d.envelope)).plaintext, 'for the new keys');
  await client.burnDrop(next, d.dropId);
  for (const r of (await client.receipts(chief)).sent) await client.shredReceipt(chief, r.drop_id);
  for (const r of (await client.receipts(next)).sent) await client.shredReceipt(next, r.drop_id);
  asset = next;
});

test('key rotation races: one of two rivals wins; a drop slipped in under the old key does not survive', { skip: remote && 'local only' }, async () => {
  const second = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  // two key changes at once: exactly one takes, and the loser's keys open nothing
  const b = await deriveIdentityFromPasskey(names.asset, randomBytes(32), '730164');
  const c = await deriveIdentityFromPasskey(names.asset, randomBytes(32), '915273');
  const [c1, c2] = [second(), second()];
  await c1.health(); await c2.health();
  const settled = await Promise.allSettled([c1.rotateKeys(asset, b), c2.rotateKeys(asset, c)]);
  assert.deepEqual(settled.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  const lost = settled.find((r) => r.status === 'rejected').reason;
  assert.equal(lost.status, 409);
  assert.equal(lost.code, 'conflict');
  const winner = settled[0].status === 'fulfilled' ? b : c;
  const loser = winner === b ? c : b;
  assert.equal((await client.whoami(winner)).codename, names.asset);
  await rejects(client.whoami(loser), 401, 'unauthorized');
  const old = asset; // someone still holds the keys that have just been replaced...
  asset = winner;

  // ...and has a drop on its way in while the owner changes keys again. The
  // request passed its signature check before the change; its row lands after.
  tick(16 * 60e3); // the failed sign-in above has aged out
  const contacts = (await client.whoami(asset)).contacts;
  const realInsert = backend.insertDrop;
  let release; let arrived;
  const gate = new Promise((r) => { release = r; });
  const atInsert = new Promise((r) => { arrived = r; });
  backend.insertDrop = async (row) => { arrived(); await gate; return realInsert.call(backend, row); };
  const slipped = second().makeDrop(asset, { to: names.chief, plaintext: 'wire the money', contacts });
  await atInsert;
  backend.insertDrop = realInsert;
  const next = await deriveIdentityFromPasskey(names.asset, randomBytes(32), '264801');
  const before = backend._tables.drops.size;
  assert.equal((await second().rotateKeys(asset, next)).destroyed, 0);
  release();
  await rejects(slipped, 401, 'unauthorized');
  assert.equal(backend._tables.drops.size, before, 'the late drop was removed again');
  void old;
  asset = next;

  // the same on the other side: the recipient changes keys while a drop for them is being filed
  const chiefContacts = (await client.whoami(chief)).contacts;
  backend.insertDrop = async (row) => { backend.insertDrop = realInsert; await client.rotateKeys(asset, winner); asset = winner; return realInsert.call(backend, row); };
  await rejects(second().makeDrop(chief, { to: names.asset, plaintext: 'sealed for keys that just went', contacts: chiefContacts }), 409, 'stale_contact');
  assert.equal(backend._tables.drops.size, before);
  tick(16 * 60e3);
});

test('the chief can retire an operative; everything about them is removed', { skip: remote && 'local only' }, async () => {
  await client.makeDrop(chief, { to: names.bot, plaintext: 'last orders' });
  await rejects(client.retireOperative(asset, names.bot), 403, 'forbidden');
  await rejects(client.retireOperative(chief, names.chief), 404);
  assert.equal((await client.retireOperative(chief, names.bot)).retired, names.bot);
  await rejects(client.whoami(bot), 401, 'unauthorized');
  assert.equal((await client.whoami(chief)).contacts.some((c) => c.codename === names.bot), false);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.to === names.bot), false);
});

test('handlers: commissioned by the chief, they recruit a circle of their own and take it with them', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = (name, pin = '482913') => deriveIdentityFromPasskey(name, randomBytes(32), pin);
  const inv = await client.createInvite(chief, { grant: 'handler', kind: 'agent', label: 'pair one' });
  assert.equal(inv.grant, 'handler');
  assert.equal(inv.kind, 'human', 'a handler is always a person');
  const hawk = await pk('hawk-zulu');
  assert.deepEqual(await client.enroll(hawk, { invite: inv.code }), { codename: 'hawk-zulu', role: 'handler', kind: 'human' });

  // the chief sees the handler on the roster, but there is no messaging tie in either direction
  const hawkView = await client.whoami(hawk);
  assert.deepEqual(hawkView.contacts, []);
  assert.deepEqual(hawkView.circle, { max: 3, used: 0 });
  assert.equal(hawkView.members, undefined);
  const chiefView = await client.whoami(chief);
  assert.ok(chiefView.members.some((m) => m.codename === 'hawk-zulu'));
  assert.ok(!chiefView.contacts.some((c) => c.codename === 'hawk-zulu'));
  assert.equal((await raw(chief, '/drops/create', JSON.stringify({ to: 'hawk-zulu', ttl_seconds: 3600 }))).status, 404);
  assert.equal((await raw(hawk, '/drops/create', JSON.stringify({ to: names.chief, ttl_seconds: 3600 }))).status, 404);

  // a handler recruits contacts, not more handlers; the circle holds three, open invitations included
  await rejects(client.createInvite(hawk, { grant: 'handler' }), 403, 'forbidden');
  const [i1, i2, i3] = [await client.createInvite(hawk), await client.createInvite(hawk, { kind: 'agent' }), await client.createInvite(hawk)];
  assert.equal(i1.grant, 'contact');
  await rejects(client.createInvite(hawk), 429, 'circle_full');
  assert.equal((await client.whoami(hawk)).circle.used, 3);
  // firing requests side by side does not beat the limit
  await client.revokeInvite(hawk, i3.id);
  const burst = await Promise.allSettled(Array.from({ length: 6 }, () => fresh().createInvite(hawk)));
  assert.ok(burst.filter((r) => r.status === 'fulfilled').length <= 1);
  assert.ok((await client.listInvites(hawk)).invites.length <= 3);
  for (const i of (await client.listInvites(hawk)).invites) if (i.id !== i1.id && i.id !== i2.id) await client.revokeInvite(hawk, i.id);
  tick(16 * 60e3);

  const wren = await pk('wren-zulu');
  assert.deepEqual(await client.enroll(wren, { invite: i1.code }), { codename: 'wren-zulu', role: 'operative', kind: 'human' });
  assert.deepEqual((await client.whoami(wren)).contacts.map((c) => c.codename), ['hawk-zulu']);
  assert.deepEqual((await client.whoami(hawk)).contacts.map((c) => c.codename), ['wren-zulu']);
  assert.ok(!(await client.whoami(chief)).members.some((m) => m.codename === 'wren-zulu'), 'the chief does not see a handler\'s circle');
  const d = await client.makeDrop(hawk, { to: 'wren-zulu', plaintext: 'our own channel' });
  assert.equal((await client.revealDrop(wren, d.envelope)).plaintext, 'our own channel');
  await client.burnDrop(wren, d.dropId);

  // who may retire whom
  await rejects(client.createInvite(wren), 403, 'forbidden');
  await rejects(client.retireOperative(wren, 'hawk-zulu'), 403, 'forbidden');
  await rejects(client.retireOperative(chief, 'wren-zulu'), 404, 'no_such_contact');
  await rejects(client.retireOperative(hawk, names.chief), 404, 'no_such_contact');
  const other = await client.createInvite(chief, { grant: 'handler' });
  const kite = await pk('kite-zulu');
  await client.enroll(kite, { invite: other.code });
  await rejects(client.retireOperative(kite, 'wren-zulu'), 404, 'no_such_contact');
  await rejects(client.retireOperative(kite, 'hawk-zulu'), 404, 'no_such_contact');
  // a handler retires their own contact, which frees the place
  const bot2 = await deriveIdentity('lark-zulu', phrase('lark'));
  assert.equal((await client.enroll(bot2, { invite: i2.code })).kind, 'agent');
  assert.equal((await client.whoami(hawk)).circle.used, 2);
  assert.deepEqual(await client.retireOperative(hawk, 'lark-zulu'), { retired: 'lark-zulu', also: 0 });
  assert.equal((await client.whoami(hawk)).circle.used, 1);

  // an invitation is not a way to sweep the station for codenames: ten "taken" answers, then it plays dead for a while
  const probeInvite = await client.createInvite(hawk);
  for (let i = 0; i < 10; i++) await rejects(client.enroll(await pk(i % 2 ? names.chief : 'kite-zulu'), { invite: probeInvite.code }), 409, 'codename_taken');
  await rejects(client.enroll(await pk(names.chief), { invite: probeInvite.code }), 403, 'invalid_invite');
  await rejects(client.enroll(await pk('free-zulu'), { invite: probeInvite.code }), 403, 'invalid_invite');
  // minting a fresh invitation does not reset the count
  await client.revokeInvite(hawk, probeInvite.id);
  const again = await client.createInvite(hawk);
  await rejects(client.enroll(await pk(names.chief), { invite: again.code }), 403, 'invalid_invite');
  await client.revokeInvite(hawk, again.id);
  tick(16 * 60e3);
  const later = await client.createInvite(hawk);
  await rejects(client.enroll(await pk(names.chief), { invite: later.code }), 409, 'codename_taken');
  await client.revokeInvite(hawk, later.id);
  tick(16 * 60e3);

  // a retirement that fails half way can be run again, and the handler is locked out from its first step
  const spare = await client.createInvite(hawk);
  const realRemove = backend.removeOperative;
  backend.removeOperative = async () => { backend.removeOperative = realRemove; throw new Error('database hiccup'); };
  await rejects(client.retireOperative(chief, 'hawk-zulu'), 500);
  await rejects(client.whoami(hawk), 401, 'unauthorized');
  assert.ok((await client.whoami(chief)).members.some((m) => m.codename === 'hawk-zulu'), 'still on the roster, to be retired again');
  // (a recruit arriving in the middle of it does not stay)
  await rejects(client.enroll(await pk('late-zulu'), { invite: spare.code }), 403, 'invalid_invite');
  assert.equal((await client.whoami(wren)).codename, 'wren-zulu', 'the circle is still there until the retirement is finished');
  tick(16 * 60e3);

  // the chief retires the handler: the handler, their circle and their open invitations all go
  assert.deepEqual(await client.retireOperative(chief, 'hawk-zulu'), { retired: 'hawk-zulu', also: 1 });
  await rejects(client.whoami(hawk), 401, 'unauthorized');
  await rejects(client.whoami(wren), 401, 'unauthorized');
  assert.equal(backend._tables.invites.size, 0, 'the handler\'s open invitations went with them');
  assert.ok(!(await client.whoami(chief)).members.some((m) => m.codename === 'hawk-zulu'));
  assert.equal((await client.whoami(kite)).codename, 'kite-zulu', 'other handlers are untouched');
  assert.deepEqual(await client.retireOperative(chief, 'kite-zulu'), { retired: 'kite-zulu', also: 0 });
  // nothing readable was added to the database along the way
  for (const table of Object.values(backend._tables)) {
    for (const row of table.values()) assert.ok(!/zulu|handler|sponsor|grant/.test(JSON.stringify(row)));
  }
  tick(16 * 60e3);
});
