// Protocol tests: run the real handler + client + crypto against the memory
// store (default) or a deployed station (D3_TEST_URL + D3_TEST_ADMIN_INVITE).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHandler } from '../server/handler.js';
import { createMemoryBackend } from '../server/backend-memory.js';
import { createVault } from '../server/vault.js';
import { createRelay } from '../server/relay.js';
import { createSupabaseBackend } from '../server/backend-supabase.js';
import { createClient, sealedTransport, ApiError } from '../core/client.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import {
  deriveIdentity, deriveIdentityFromPasskeyAndStation, copyIdentity, wipeIdentity, pinProblem, signRotation, randomBytes, randomToken, parseEnvelope, openDrop, sealDrop,
  signRequest, b64u, unb64u, publicIdentity, relaySeal, relayOpen, relayPublic, MIN_ENVELOPE_BODY, MAX_ENVELOPE_BODY, isSoundKemPub, isSoundEncPub, isSoundSigPub, keyFingerprint,
  GENERATION, boxKeys, newTie, sealTie, newBookKey, unwrapBookKey, openBook, stampBlind, stampFinish, tieMark,
} from '../core/crypto.js';

/** An identity with random keys of all three kinds, made without the slow hash. */
const freshKeys = (name) => {
  const [encPriv, sigPriv] = [randomBytes(32), randomBytes(32)];
  const kem = ml_kem1024.keygen();
  return {
    codename: String(name).toLowerCase(), encPriv, sigPriv, kemPriv: kem.secretKey,
    encPub: x25519.getPublicKey(encPriv), sigPub: ed25519.getPublicKey(sigPriv), kemPub: kem.publicKey,
  };
};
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
  return row ? vault.open('drop', row.id_ix, row.sealed, `box|${row.box}`) : null;
};
/** Change what is stored for a message, the way only someone with the master key could. */
const rewriteDrop = (dropId, change) => {
  const row = backend._tables.drops.get(vault.index('drop', dropId));
  const bind = `box|${row.box}`;
  row.sealed = vault.seal('drop', row.id_ix, change(vault.open('drop', row.id_ix, row.sealed, bind)), bind, 6400);
};
const storedOperative = (id) => {
  const row = backend._tables.operatives.get(id);
  try { return row ? vault.open('operative', id, row.sealed) : null; } catch { return null; }
};
const idOf = (name) => [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === name);
/** Take test accounts straight out of the store, with everything that refers to them: nobody can remove another person's account through the API. */
const purge = async (...who) => { for (const name of who) { const id = idOf(name); if (id) await backend.removeOperative(id); } };
const station = vault.index('station', 'id').slice(0, 16);
/**
 * The first of these words that shows in what is stored, if any. A short
 * word is looked for the way it would stand in a record that was stored
 * unsealed: next to a quote, or as the end of a value. Sealed text is long
 * and random, and would sooner or later spell any short word by chance; it
 * never holds a quote.
 */
const leaked = (words) => {
  const values = Object.values(backend._tables).flatMap((t) => [...t.values()]).flatMap((row) => Object.values(row)).map(String);
  return words.find((w) => values.some((v) => v.includes(`"${w}`) || v.includes(`${w}"`) || v.endsWith(w)));
};
// Tests that stand between a client and the server (to lose an answer, to
// listen in) do so above the wrapping: what they pass on still travels the
// way every request does, wrapped for the server.
const overWire = sealedTransport({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
/** Send a hand-built signed request to the server (wrapped, as every request is). */
const raw = (identity, route, body = '{}', { ts = String(clock), nonce = randomToken(12), sig, signedRoute = route, signedBody = body, signedStation = station, header = 'x-d3-codename', as = identity.codename } = {}) =>
  overWire(`http://station.test/api/v1${route}`, {
    method: 'POST', body,
    headers: {
      'content-type': 'application/json', [header]: as, 'x-d3-ts': ts, 'x-d3-nonce': nonce,
      'x-d3-sig': sig ?? signRequest(identity, { station: signedStation, route: signedRoute, ts, nonce, body: signedBody }),
    },
  });
const client = remote
  ? createClient({ baseUrl: remote })
  : createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
/** The secrets an account shares with its contacts, read the way its own client reads them: out of its contact list. */
const bookOf = async (identity) => {
  const me = await client.call(identity, '/whoami', { gen: GENERATION });
  if (!me.book) return { ties: {} };
  return openBook(unwrapBookKey(identity, me.book_key), identity.codename, me.book.blob);
};
const tiesOf = async (identity) => (await bookOf(identity)).ties;
/** The mailbox for messages from one account to another (worked out from the sender's contact list; the reader's gives the same). */
const boxFrom = async (from, to, holder = from) => boxKeys((await tiesOf(holder))[(holder === from ? to : from).codename], from.codename, to.codename);
/** A hand-built request signed with a mailbox's key. */
const boxRaw = (box, route, payload = {}, opts = {}) => raw(box, route, JSON.stringify(payload), { ...opts, header: 'x-d3-box', as: box.box });
/** The same, read the way the client reads an answer: a refusal throws. */
const boxAsk = async (box, route, payload, opts) => {
  const res = await boxRaw(box, route, payload, opts);
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data;
};
/** What is in some mailboxes, asked the way the client asks: one signature each. */
const boxList = async (...boxes) => {
  const ts = String(clock); const nonce = randomToken(12);
  const names = boxes.map((b) => b.box);
  const fields = { station, route: '/box/list', ts, nonce, body: names.join('\n') };
  const res = await overWire('http://station.test/api/v1/box/list', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ts, nonce, boxes: names, sigs: boxes.map((b) => signRequest(b, fields)) }),
  });
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data.boxes;
};
/** A list of mailboxes to close along with a request the account signs, made the way the client makes it. */
const closeList = (route, boxes, what = 'close\n') => {
  const ts = String(clock); const nonce = randomToken(12);
  const names = boxes.map((b) => b.box);
  const fields = { station, route, ts, nonce, body: `${what}${names.join('\n')}` };
  return { ts, nonce, boxes: names, sigs: boxes.map((b) => signRequest(b, fields)) };
};
/** Close mailboxes on their own, the way the client does: signed by each, for a stamp. */
const boxClear = async (boxes, how, stamp) => {
  const res = await overWire('http://station.test/api/v1/box/clear', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...closeList('/box/clear', boxes, `${how}\n`), how, ...(stamp ? { stamp } : {}) }),
  });
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data;
};
/** One stamp for an account, collected and checked the way the client does it. */
const stampFor = async (identity) => {
  const published = (await client.health()).stamps;
  const hidden = stampBlind(1);
  const answer = await client.call(identity, '/stamps/issue', { blinded: hidden.blinded });
  return stampFinish(hidden.state, published.period, published.key, answer)[0];
};
/** Start a message by hand in the mailbox from one account to another. */
const reserveBy = async (from, to, extra = {}) => boxAsk(await boxFrom(from, to), '/box/create', { stamp: await stampFor(from), ...extra });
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

test('invitations: single use, people only, bad codes rejected', async () => {
  asset = await deriveIdentity(names.asset, phrase('asset'));
  await rejects(client.enroll(asset, { invite: 'not-a-real-invite-code-0000' }), 403, 'invalid_invite');
  if (adminInvite) await rejects(client.enroll(asset, { invite: adminInvite }), 403, 'invalid_invite');
  const inv = await client.createInvite(chief, { kind: 'human', label: 'asset' });
  assert.equal((await client.listInvites(chief)).invites.length >= 1, true);
  assert.equal((await client.enroll(asset, { invite: inv.code })).role, 'operative');
  const mole = await deriveIdentity(names.mole, phrase('mole'));
  await rejects(client.enroll(mole, { invite: inv.code }), 403, 'invalid_invite');
  const imposter = await deriveIdentity(names.asset, phrase('imposter'));
  const inv2 = await client.createInvite(chief, { kind: 'agent' });
  await rejects(client.enroll(imposter, { invite: inv2.code }), 409, 'codename_taken');
  // the failed attempt must not have spent the invitation
  bot = await deriveIdentity(names.bot, phrase('bot'));
  assert.equal((await client.enroll(bot, { invite: inv2.code, kind: 'agent' })).kind, 'agent');
  // people can invite; AI agents cannot
  await rejects(client.createInvite(bot, {}), 403, 'forbidden');
  await rejects(client.removeContact(bot, names.chief), 403, 'forbidden');
  assert.equal((await client.whoami(bot)).can_invite, false);
  assert.equal((await client.whoami(asset)).can_invite, true);
});

test('authentication: wrong cover key, unknown codename, stale and tampered requests', async () => {
  const wrong = await deriveIdentity(names.asset, phrase('wrong'));
  await rejects(client.whoami(wrong), 401, 'unauthorized');
  const ghost = await deriveIdentity(names.mole, phrase('mole'));
  await rejects(client.whoami(ghost), 401, 'unauthorized');
  if (!remote) {
    assert.equal((await raw(asset, '/account/ping')).status, 200);
    assert.equal((await raw(asset, '/account/ping', '{}', { ts: String(clock - 5 * 60e3) })).status, 401, 'stale');
    assert.equal((await raw(asset, '/account/ping', '{}', { ts: String(clock + 60e3) })).status, 401, 'from the future');
    assert.equal((await raw(asset, '/invites/list', '{}', { signedRoute: '/account/ping' })).status, 401, 'signature is bound to the route');
    assert.equal((await raw(asset, '/account/ping', '{"x":1}', { signedBody: '{}' })).status, 401, 'signature is bound to the body');
    assert.equal((await raw(asset, '/account/ping', '{}', { signedStation: 'some-other-station' })).status, 401, 'signature is bound to this station');
    // an identical request cannot be used twice
    const ts = String(clock); const nonce = randomToken(12);
    assert.equal((await raw(asset, '/account/ping', '{}', { ts, nonce })).status, 200);
    const again = await raw(asset, '/account/ping', '{}', { ts, nonce });
    assert.equal(again.status, 401);
    assert.equal((await again.json()).error, 'replayed');
    // ... nor in another spelling of the same signature (the same bytes, other spare bits at the end)
    const ts2 = String(clock); const nonce2 = randomToken(12);
    const sig = signRequest(asset, { station, route: '/account/ping', ts: ts2, nonce: nonce2, body: '{}' });
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const respelled = `${sig.slice(0, -1)}${ALPHABET[ALPHABET.indexOf(sig.at(-1)) ^ 1]}`;
    assert.deepEqual(unb64u(respelled), unb64u(sig));
    assert.equal((await raw(asset, '/account/ping', '{}', { ts: ts2, nonce: nonce2, sig: respelled })).status, 401, 'refused before it is used');
    assert.equal((await raw(asset, '/account/ping', '{}', { ts: ts2, nonce: nonce2, sig })).status, 200);
    assert.equal((await raw(asset, '/account/ping', '{}', { ts: ts2, nonce: nonce2, sig: respelled })).status, 401);
  }
});

test('contacts: invitees are linked to the chief, not to each other', async () => {
  const c = await client.whoami(chief);
  assert.deepEqual(c.contacts.map((x) => x.codename).filter((n) => [names.asset, names.bot].includes(n)).sort(), [names.asset, names.bot].sort());
  const a = await client.whoami(asset);
  assert.deepEqual(a.contacts.map((x) => x.codename), [names.chief]);
  await rejects(client.sendDrop(asset, { to: names.bot, plaintext: 'psst' }), 404, 'no_such_contact');
  // seals are computed by the client from the keys it will actually use
  assert.equal(a.contacts[0].enc_pub, publicIdentity(chief).enc_pub);
  assert.equal(a.contacts[0].fingerprint, c.fingerprint);
  assert.match(c.fingerprint, /^([0-9A-F]{4} ){3}[0-9A-F]{4}$/);
});

test('full drop: seal, hand in, find it waiting, reveal, burn, receipt, shred', async () => {
  const secret = 'The package is under the third bench. Bring umbrellas ☂ — two of them.';
  const made = await client.sendDrop(chief, { to: names.asset, plaintext: secret, ttlSeconds: 3600 });
  assert.equal(made.envelope, undefined, 'the encrypted message goes to the station; nothing is left to carry');
  if (!remote) {
    const body = storedDrop(made.dropId).body;
    assert.match(body, new RegExp(`^D3D2\\.${made.dropId}\\.[A-Za-z0-9_-]+$`));
    assert.ok(!body.includes('bench'));
  }
  // it is on the reader's list, with the id that opens it; nobody else's
  const listed = (await client.whoami(asset)).waiting.find((w) => w.drop_id === made.dropId);
  assert.equal(listed.from, names.chief);
  assert.equal(listed.opened, false);
  assert.equal(listed.expires_at, made.expiresAt);
  assert.equal((await client.whoami(bot)).waiting.some((w) => w.drop_id === made.dropId), false);
  assert.equal((await client.whoami(chief)).waiting.some((w) => w.drop_id === made.dropId), false);

  let r = (await client.receipts(chief)).sent.find((d) => d.drop_id === made.dropId);
  assert.equal(r.status, 'live');
  assert.equal(r.opened_at, null);
  assert.equal((await client.whoami(asset)).inbound_live >= 1, true);

  // only the addressee can fetch the fragment
  await rejects(client.readDrop(bot, made.dropId), 404, 'not_found');
  await rejects(client.burnDrop(bot, made.dropId), 404);

  const got = await client.readDrop(asset, made.dropId);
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

  // after the burn nothing of the message is left on the station, and the right keys open nothing
  if (!remote) assert.deepEqual([storedDrop(made.dropId).body, storedDrop(made.dropId).fragment], [null, null]);
  assert.equal((await client.whoami(asset)).waiting.some((w) => w.drop_id === made.dropId), false);
  await rejects(client.readDrop(asset, made.dropId), 410, 'burned');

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
  const reply = await client.sendDrop(asset, { to: names.chief, plaintext: 'Understood. Umbrellas acquired.' });
  assert.equal((await client.readDrop(chief, reply.dropId)).plaintext, 'Understood. Umbrellas acquired.');
  await client.burnDrop(chief, reply.dropId);
  const toBot = await client.sendDrop(chief, { to: names.bot, plaintext: 'status?' });
  assert.equal((await client.readDrop(bot, toBot.dropId)).plaintext, 'status?');
  await client.burnDrop(bot, toBot.dropId);
});

test('tampering and misdelivery are detected', async () => {
  const made = await client.sendDrop(chief, { to: names.asset, plaintext: 'do not alter' });
  if (!remote) {
    // whoever holds the database and the master key can change what is stored; the reader's device notices
    const { body, fragment } = storedDrop(made.dropId);
    const flipped = body.slice(0, -3) + (body.at(-3) === 'A' ? 'B' : 'A') + body.slice(-2);
    rewriteDrop(made.dropId, (d) => ({ ...d, body: flipped }));
    // (said in a way a program can act on: it is open on the server, will never be readable, and can only be deleted)
    await assert.rejects(client.readDrop(asset, made.dropId), (e) => e.unreadable === true && e.dropId === made.dropId && /would not open/.test(e.message));
    // a one-time key that is no key at all gets the same plain sentence, not the library's own words
    rewriteDrop(made.dropId, (d) => ({ ...d, body: `D3D2.${made.dropId}.${b64u(new Uint8Array(32 + 1568 + 64))}` }));
    await assert.rejects(client.readDrop(asset, made.dropId), /^Error: The message would not open\. It was damaged on the way/);
    // the post-quantum part alone changed (one bit of it): the message does not open, and the answer is the same sentence
    const parts = unb64u(body.split('.')[2]);
    parts[32 + 700] ^= 1;
    rewriteDrop(made.dropId, (d) => ({ ...d, body: `D3D2.${made.dropId}.${b64u(parts)}` }));
    await assert.rejects(client.readDrop(asset, made.dropId), /^Error: The message would not open\. It was damaged on the way/);
    // a message in the format from before post-quantum keys is not a message any more
    rewriteDrop(made.dropId, (d) => ({ ...d, body: `D3D1.${made.dropId}.${b64u(new Uint8Array(32 + 64))}` }));
    await assert.rejects(client.readDrop(asset, made.dropId), /not a whole D3Dr0p message/);
    rewriteDrop(made.dropId, (d) => ({ ...d, body: body.slice(0, 60) }));
    await assert.rejects(client.readDrop(asset, made.dropId), /not a whole D3Dr0p message/);
    rewriteDrop(made.dropId, (d) => ({ ...d, body: ` ${body}` }));
    await assert.rejects(client.readDrop(asset, made.dropId), /not a whole D3Dr0p message/);
    // another message from the same sender to the same reader, put in its place
    const other = await client.sendDrop(chief, { to: names.asset, plaintext: 'a different one' });
    const otherStored = storedDrop(other.dropId);
    rewriteDrop(made.dropId, (d) => ({ ...d, body: otherStored.body }));
    await assert.rejects(client.readDrop(asset, made.dropId), /different one than was asked for/);
    rewriteDrop(made.dropId, (d) => ({ ...d, body: otherStored.body.replace(other.dropId, made.dropId), fragment: otherStored.fragment }));
    await assert.rejects(client.readDrop(asset, made.dropId), /would not open/);
    await client.recallDrop(chief, other.dropId);
    rewriteDrop(made.dropId, (d) => ({ ...d, body, fragment }));
    // a forged sender key fails authentication even with the right fragment
    const frag = storedDrop(made.dropId).fragment;
    const env = parseEnvelope(body);
    const realSender = { codename: chief.codename, enc_pub: b64u(chief.encPub) };
    assert.equal(openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: realSender }), 'do not alter');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: { codename: chief.codename, enc_pub: b64u(bot.encPub) } }), /would not open/, 'wrong sender key');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: frag, recipient: asset, sender: { ...realSender, codename: bot.codename } }), /would not open/, 'wrong sender name');
    assert.throws(() => openDrop({ envelope: env, fragmentB64: b64u(new Uint8Array(32)), recipient: asset, sender: realSender }), /would not open/, 'useless without the fragment');
  }
  assert.equal((await client.readDrop(asset, made.dropId)).plaintext, 'do not alter');
  await client.burnDrop(asset, made.dropId);
});

test('sender recall destroys an unread drop', async () => {
  const made = await client.sendDrop(chief, { to: names.asset, plaintext: 'abort' });
  await rejects(client.recallDrop(asset, made.dropId), 404);
  await rejects(client.shredReceipt(chief, made.dropId), 409, 'not_burned');
  assert.equal((await client.recallDrop(chief, made.dropId)).burn_method, 'recalled_by_sender');
  await rejects(client.readDrop(asset, made.dropId), 410, 'burned');
});

test('input validation', async () => {
  await rejects(client.sendDrop(chief, { to: names.asset, plaintext: 'x', ttlSeconds: 5 }), 400);
  const box = await boxFrom(chief, asset);
  await rejects(boxAsk(box, '/box/open', { drop_id: 'nope' }), 400);
  await rejects(boxAsk(box, '/box/create', { stamp: 'not-a-stamp' }), 403, 'bad_stamp');
  await rejects(boxClear([box], 'everything', await stampFor(chief)), 400);
  await rejects(client.call(chief, '/nope', {}), 404);
  await rejects(client.call(chief, '/drops/peek', { drop_id: 'AAAAAAAAAA' }), 404);
  // the routes from before mailboxes are gone: a page that still asks for them is told to reload
  for (const old of ['/drops/create', '/drops/deposit', '/drops/open', '/drops/burn', '/drops/recall', '/receipts', '/receipts/shred', '/transport/send']) {
    await rejects(client.call(chief, old, { to: names.asset, drop_id: 'AAAAAAAAAA' }), 409, 'needs_update');
  }
});

test('a message is handed in once, by its sender, and is not there to read until it is', async () => {
  const contacts = (await client.whoami(chief)).contacts;
  const to = contacts.find((c) => c.codename === names.asset);
  // by hand, the way the client does it: requests signed with the key of the mailbox the two share for this direction
  const box = await boxFrom(chief, asset);
  const reserve = () => reserveBy(chief, asset);
  const sealFor = (drop, plaintext) => sealDrop({ plaintext, dropId: drop.drop_id, fragmentB64: drop.fragment, sender: chief, recipient: to });
  const drop = await reserve();
  const envelope = sealFor(drop, 'handed in by hand');
  // reserved but not handed in: not on the reader's list, not there to open, and no clock starts
  let view = await client.whoami(asset);
  assert.equal(view.waiting.some((w) => w.drop_id === drop.drop_id), false);
  const before = view.inbound_live;
  await rejects(client.readDrop(asset, drop.drop_id), 404, 'not_found');
  if (!remote) assert.equal(storedDrop(drop.drop_id).opened_at, null);
  // only through the mailbox it was started in; same answer from another mailbox (the one for the other direction, one shared with someone else) and for a message that does not exist
  await rejects(boxAsk(await boxFrom(asset, chief), '/box/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  await rejects(boxAsk(await boxFrom(chief, bot), '/box/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  // ... and not with an account's signature, nor with no signature at all
  assert.equal((await raw(chief, '/box/deposit', JSON.stringify({ drop_id: drop.drop_id, envelope }))).status, 401);
  assert.equal((await raw(box, '/box/deposit', JSON.stringify({ drop_id: drop.drop_id, envelope }), { header: 'x-d3-box', as: box.box, sig: 'A'.repeat(86) })).status, 401);
  const noSuch = drop.drop_id.slice(0, -1) + (drop.drop_id.endsWith('A') ? 'B' : 'A');
  await rejects(boxAsk(box, '/box/deposit', { drop_id: noSuch, envelope: envelope.replace(drop.drop_id, noSuch) }), 404, 'not_found');
  // only something shaped like this message's own encrypted text
  const body = envelope.split('.')[2];
  const bad = [
    undefined, 7, '', envelope.slice(0, 40), `${envelope}=`, `${envelope} `, `x${envelope}`, envelope.replace(drop.drop_id, noSuch),
    `D3D2.${drop.drop_id}.${'A'.repeat(MIN_ENVELOPE_BODY - 1)}`, `D3D2.${drop.drop_id}.${'A'.repeat(MAX_ENVELOPE_BODY + 1)}`, `D3D3.${drop.drop_id}.${body}`, `d3d2.${drop.drop_id}.${body}`, `D3D2.${drop.drop_id}.${body.slice(0, -1)}.`,
    { toString: () => envelope }, [envelope],
  ];
  for (const e of bad) await rejects(boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope: e }), 400, 'bad_request');
  // (the kind from before post-quantum keys is not a message any more)
  for (const e of [`D3D1.${drop.drop_id}.${'A'.repeat(107)}`, `D3D1.${drop.drop_id}.${body}`]) await rejects(boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope: e }), 400, 'bad_request');
  await rejects(boxAsk(box, '/box/deposit', { drop_id: '../x', envelope }), 400);
  if (!remote) assert.equal(storedDrop(drop.drop_id).body, null);
  // handed in: now it waits
  assert.equal((await boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope })).stored, true);
  view = await client.whoami(asset);
  assert.equal(view.inbound_live, before + 1);
  assert.equal(view.waiting.some((w) => w.drop_id === drop.drop_id), true);
  // again with the same text is the same answer (a retry); with another text it is refused, read or unread
  assert.equal((await boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope })).stored, true);
  const swapped = sealFor(drop, 'something else entirely');
  await rejects(boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope: swapped }), 409, 'already_stored');
  assert.equal((await client.readDrop(asset, drop.drop_id)).plaintext, 'handed in by hand');
  await rejects(boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope: swapped }), 409, 'already_stored');
  await client.burnDrop(asset, drop.drop_id);
  // nothing goes into a deleted one
  await rejects(boxAsk(box, '/box/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  if (!remote) assert.equal(storedDrop(drop.drop_id).body, null);
  // the largest message fits, and one that was never handed in is taken back
  const longest = await client.sendDrop(chief, { to: names.asset, plaintext: 'é'.repeat(1000) });
  assert.equal((await client.readDrop(asset, longest.dropId)).plaintext, 'é'.repeat(1000));
  await client.burnDrop(asset, longest.dropId);
  const failing = createClient({
    baseUrl: 'http://station.test',
    transport: (url, init) => (String(url).endsWith('/box/deposit') ? Promise.reject(new TypeError('offline')) : overWire(url, init)),
  });
  if (!remote) {
    const rowsBefore = new Set(backend._tables.drops.keys());
    await assert.rejects(failing.sendDrop(chief, { to: names.asset, plaintext: 'lost on the way', contacts }), /offline/);
    const left = [...backend._tables.drops.keys()].filter((k) => !rowsBefore.has(k));
    assert.equal(left.length, 1);
    const stub = vault.open('drop', left[0], backend._tables.drops.get(left[0]).sealed, `box|${backend._tables.drops.get(left[0]).box}`);
    assert.equal(stub.burn_method, 'recalled_by_sender');
    assert.equal(stub.body, null);

    // The server never answers the request that starts a send (the worker
    // that took it was being replaced, say). The client gives up waiting and
    // asks once more; the message goes, and nothing else is held up.
    const silentOnce = (route, times = 1) => {
      let left = times;
      return createClient({
        baseUrl: 'http://station.test',
        timeoutMs: 80,
        transport: (url, init) => (String(url).endsWith(route) && left-- > 0 ? new Promise(() => {}) : overWire(url, init)),
      });
    };
    const afterSilence = await silentOnce('/box/create').sendDrop(chief, { to: names.asset, plaintext: 'after a silence', contacts });
    assert.equal((await client.readDrop(asset, afterSilence.dropId)).plaintext, 'after a silence');
    await client.burnDrop(asset, afterSilence.dropId);
    const handedInTwice = await silentOnce('/box/deposit').sendDrop(chief, { to: names.asset, plaintext: 'silence at the hand-in', contacts });
    assert.equal((await client.readDrop(asset, handedInTwice.dropId)).plaintext, 'silence at the hand-in');
    await client.burnDrop(asset, handedInTwice.dropId);
    // silence both times: the send fails like a lost connection instead of waiting for good
    const dropsBefore = backend._tables.drops.size;
    await assert.rejects(silentOnce('/box/create', 2).sendDrop(chief, { to: names.asset, plaintext: 'never leaves', contacts }), TypeError);
    assert.equal(backend._tables.drops.size, dropsBefore);
    // any request that gets no answer fails in time, and the next one in line still goes
    const mute = silentOnce('/invites/list');
    const stuck = mute.call(chief, '/invites/list').then(() => 'answered', (e) => e.constructor.name);
    const next = mute.whoami(chief);
    assert.equal(await stuck, 'TypeError');
    assert.equal((await next).codename, names.chief);

    // A message that was started and never handed in (the answer to its first
    // step was lost, say) is removed after five minutes: not listed, not
    // counted against the sender, and nothing can be put into it any more.
    const sentIds = async () => (await client.receipts(chief)).sent.map((d) => d.drop_id);
    const empty = await reserve();
    const inTime = await client.sendDrop(chief, { to: names.asset, plaintext: 'handed in at once', contacts });
    assert.ok((await sentIds()).includes(empty.drop_id));
    tick(5 * 60e3 + 1000);
    assert.deepEqual((await sentIds()).filter((id) => [empty.drop_id, inTime.dropId].includes(id)), [inTime.dropId]);
    assert.equal(backend._tables.drops.has(vault.index('drop', empty.drop_id)), false);
    await rejects(boxAsk(box, '/box/deposit', { drop_id: empty.drop_id, envelope: sealFor(empty, 'too late') }), 404, 'not_found');
    await rejects(boxAsk(box, '/box/recall', { drop_id: empty.drop_id }), 404, 'not_found');
    assert.equal((await client.readDrop(asset, inTime.dropId)).plaintext, 'handed in at once');
    await client.burnDrop(asset, inTime.dropId);

    // The answer to the hand-in is lost, though the message arrived. Asked
    // again (the same text is the same answer), and the message is sent.
    const through = (after) => createClient({
      baseUrl: 'http://station.test',
      transport: async (url, init) => {
        const res = await overWire(url, init);
        await after(String(url), init);
        return res;
      },
    });
    let lose = 1;
    const kept = await through(async (url) => {
      if (url.endsWith('/box/deposit') && lose-- > 0) throw new TypeError('answer lost');
    }).sendDrop(chief, { to: names.asset, plaintext: 'second try', contacts });
    assert.equal((await client.readDrop(asset, kept.dropId)).plaintext, 'second try');
    await client.burnDrop(asset, kept.dropId);
    // Lost both times, and its reader opens it before it can be taken back: it was sent, and the sender is not told otherwise.
    let seen = null;
    const read = await through(async (url, init) => {
      if (!url.endsWith('/box/deposit')) return;
      seen ??= (await client.readDrop(asset, JSON.parse(init.body).drop_id)).plaintext;
      throw new TypeError('answer lost');
    }).sendDrop(chief, { to: names.asset, plaintext: 'read in the meantime', contacts });
    assert.equal(seen, 'read in the meantime');
    assert.equal((await client.receipts(chief)).sent.find((d) => d.drop_id === read.dropId).opened_at !== null, true);
    // Lost, and the connection is gone for the taking back too: nobody knows, and the sender is told exactly that.
    const cutOff = createClient({
      baseUrl: 'http://station.test',
      transport: async (url, init) => {
        if (String(url).endsWith('/box/recall')) throw new TypeError('offline');
        const res = await overWire(url, init);
        if (String(url).endsWith('/box/deposit')) throw new TypeError('answer lost');
        return res;
      },
    });
    await assert.rejects(cutOff.sendDrop(chief, { to: names.asset, plaintext: 'who knows', contacts }), /not certain whether the message went/);
    const unsure = (await client.whoami(asset)).waiting.at(-1);
    assert.equal((await client.readDrop(asset, unsure.drop_id)).plaintext, 'who knows');
    await client.burnDrop(asset, unsure.drop_id);
  }
});

test('deadlines: unread drops expire, opened drops auto-burn, receipts vanish', { skip: remote && 'needs the fake clock' }, async () => {
  const a = await client.sendDrop(chief, { to: names.asset, plaintext: 'too late', ttlSeconds: 600 });
  tick(601e3);
  await rejects(client.readDrop(asset, a.dropId), 410, 'burned');
  let r = (await client.receipts(chief)).sent.find((d) => d.drop_id === a.dropId);
  assert.equal(r.burn_method, 'expired_unread');
  assert.equal(storedDrop(a.dropId).fragment, null);

  const b = await client.sendDrop(chief, { to: names.asset, plaintext: 'read me twice, quickly' });
  assert.equal((await client.readDrop(asset, b.dropId)).plaintext, 'read me twice, quickly');
  tick(5 * 60e3);
  assert.equal((await client.readDrop(asset, b.dropId)).plaintext, 'read me twice, quickly', 'retry allowed inside the burn window');
  tick(5 * 60e3 + 1000);
  await rejects(client.readDrop(asset, b.dropId), 410, 'burned');
  r = (await client.receipts(chief)).sent.find((d) => d.drop_id === b.dropId);
  assert.equal(r.burn_method, 'auto_burn_timer');

  tick(24 * 3600e3 + 1000);
  const left = (await client.receipts(chief)).sent;
  assert.equal(left.some((d) => [a.dropId, b.dropId].includes(d.drop_id)), false, 'burn receipts are purged after 24h');
});

test('database holds only ciphertext and keyed indexes', { skip: remote && 'inspects the local backend' }, async () => {
  const live = await client.sendDrop(chief, { to: names.asset, plaintext: 'still out there' });
  await client.createInvite(chief, { kind: 'human', label: 'sleeper-cell' });
  const t = backend._tables;
  assert.ok(t.operatives.size >= 3 && t.drops.size >= 1 && t.invites.size >= 1);
  // every stored value, without the column names
  assert.ok(t.books.size >= 2 && t.marks.size >= 2, 'contact lists, and the notes about stamps, are on file');
  const dump = [...t.operatives.values(), ...t.invites.values(), ...t.drops.values()]
    .concat([...t.channels.values()], [...t.strikes.values()], [...t.books.values()], [...t.marks.values()])
    .flatMap((row) => Object.values(row)).join(' ');
  // what the two share, and the mailboxes made from it, in both directions
  const tie = (await tiesOf(chief))[names.asset];
  assert.equal((await tiesOf(asset))[names.chief], tie, 'both hold the same secret');
  const mailboxes = [await boxFrom(chief, asset), await boxFrom(asset, chief)];
  assert.deepEqual(await boxFrom(chief, asset, asset), mailboxes[0], 'and make the same mailbox from it');
  const frag = storedDrop(live.dropId).fragment;
  const me = await client.whoami(asset);
  const secrets = [
    ...Object.values(names), live.dropId, frag, live.fingerprint, 'sleeper-cell',
    b64u(chief.encPub), b64u(chief.sigPub), b64u(asset.encPub), me.contacts[0].enc_pub,
    tie, mailboxes[0].box, mailboxes[1].box, b64u(mailboxes[0].sigPriv),
    new Date(clock).toISOString().slice(0, 10), founderInvite, masterSecret,
  ];
  for (const s of secrets) assert.equal(dump.includes(s), false, `database dump leaks ${s}`);
  // (field names and short values, as they would stand in a record stored unsealed)
  assert.equal(leaked(['admin', 'operative', 'human', 'linked', 'ties', 'until', 'expires_at', 'fragment', 'handover', 'book_key']), undefined);
  for (const row of [...t.operatives.values(), ...t.invites.values(), ...t.drops.values(), ...t.channels.values(), ...t.books.values(), ...t.marks.values()]) {
    assert.match(row.sealed, /^v1\.[A-Za-z0-9_-]{60,}$/);
    for (const [k, v] of Object.entries(row)) {
      if (k.endsWith('_ix') || k === 'ix' || k === 'box') assert.match(v, /^[A-Za-z0-9_-]{43}$/);
    }
  }
  // A message's row says which mailbox it is in, as a keyed index, and nothing
  // about either account: no row id, name or key of anyone.
  const accountIds = [...t.operatives.keys()];
  for (const row of t.drops.values()) {
    assert.deepEqual(Object.keys(row).sort(), ['box', 'id_ix', 'rev', 'sealed']);
    assert.equal(accountIds.some((id) => Object.values(row).includes(id)), false);
  }
  assert.equal(t.drops.get(vault.index('drop', live.dropId)).box, vault.index('box', mailboxes[0].box));
  // ... and what is sealed inside names nobody either
  assert.deepEqual(Object.keys(storedDrop(live.dropId)).sort(), ['body', 'burn_deadline', 'burn_method', 'burned_at', 'created_at', 'expires_at', 'fingerprint', 'fragment', 'id', 'opened_at']);
  // the notes about stamps: one size, whatever they say
  assert.equal(new Set([...t.marks.values()].map((m) => m.sealed.length)).size, 1);
  // a contact list: one size however many contacts, and not readable with the master key
  assert.equal(new Set([...t.books.values()].map((b) => b.sealed.length)).size, 1);
  for (const [id, row] of t.books) {
    const { blob } = vault.open('book', id, row.sealed, String(row.rev));
    assert.match(blob, /^[A-Za-z0-9_-]+$/);
    assert.equal(blob.includes(tie), false);
  }
  // a sealed record moved to another row, or opened with another key, is rejected
  const [d1] = [...t.drops.values()];
  const bind = `box|${d1.box}`;
  assert.ok(vault.open('drop', d1.id_ix, d1.sealed, bind));
  assert.throws(() => vault.open('drop', 'some-other-row', d1.sealed, bind));
  assert.throws(() => vault.open('drop', d1.id_ix, d1.sealed, `box|${vault.index('box', mailboxes[1].box)}`));
  assert.throws(() => createVault(randomToken(32)).open('drop', d1.id_ix, d1.sealed, bind));
  // the encrypted message itself is in there, sealed again like everything else
  const body = storedDrop(live.dropId).body;
  assert.match(body, /^D3D2\./);
  assert.equal(dump.includes(body.split('.')[2].slice(0, 24)), false, 'database dump leaks the encrypted message');
  // ciphertext length does not depend on a drop's state or on how much was written:
  // a short one, the longest one, one reserved and not handed in, one being read, one deleted
  const long = await client.sendDrop(chief, { to: names.asset, plaintext: '密'.repeat(666) });
  const reserved = await reserveBy(chief, asset);
  const read = await client.sendDrop(chief, { to: names.asset, plaintext: 'x' });
  await client.readDrop(asset, read.dropId);
  const gone = await client.sendDrop(chief, { to: names.asset, plaintext: 'y'.repeat(900) });
  await client.recallDrop(chief, gone.dropId);
  assert.deepEqual([storedDrop(reserved.drop_id).body, storedDrop(gone.dropId).body], [null, null]);
  const lengths = new Set([...t.drops.values()].map((d) => d.sealed.length));
  assert.equal(lengths.size, 1, 'waiting, reserved, read and deleted messages, long or short, are indistinguishable by size');
  for (const id of [long.dropId, reserved.drop_id]) await client.recallDrop(chief, id);
  await client.burnDrop(asset, read.dropId);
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
  const d = await client.sendDrop(chief, { to: names.asset, plaintext: 'tick tock', ttlSeconds: 300 });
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
  assert.equal(backend._tables.invites.size, 0, 'an invitation lasts a day: the ones made earlier went with this sweep');
  await client.createInvite(chief);
  assert.equal(backend._tables.invites.size, 1);
  tick(24 * 3600e3 + 20e3);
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
  const results = await Promise.allSettled(Array.from({ length: 80 }, () => client.sendDrop(chief, { to: names.asset, plaintext: 'flood' })));
  const made = results.filter((r) => r.status === 'fulfilled').map((r) => r.value);
  const mineLive = (await client.receipts(chief)).sent.filter((d) => d.status === 'live').length;
  assert.ok(mineLive <= 20, `live drops capped (got ${mineLive})`);
  assert.ok(count() - start <= 20);
  for (const d of made) await client.recallDrop(chief, d.dropId);
  for (const d of (await client.receipts(chief)).sent) if (d.status === 'burned') await client.shredReceipt(chief, d.drop_id);
  // a long message is refused before a drop is reserved
  const n = count();
  await assert.rejects(client.sendDrop(chief, { to: names.asset, plaintext: '密'.repeat(1000) }), /too long/);
  assert.equal(count(), n, 'no orphan drop');
  // a streamed body with no content-length is abandoned once it passes the limit
  const big = new ReadableStream({
    pull(c) { c.enqueue(new Uint8Array(8192).fill(97)); },
  });
  const res = await handler(new Request('http://station.test/api/v1/sealed', { method: 'POST', body: big, duplex: 'half', headers: { 'content-type': 'application/octet-stream' } }));
  assert.equal(res.status, 413);
});

test('a database writer without the master key cannot re-aim or forge records', { skip: remote && 'local only' }, async () => {
  const d = await client.sendDrop(chief, { to: names.asset, plaintext: 'for asset only' });
  const row = backend._tables.drops.get(vault.index('drop', d.dropId));
  const [botId, assetId] = [idOf(names.bot), idOf(names.asset)];
  // move the message into another mailbox (a writer can copy that column from a row that is already in it)
  const forBot = await client.sendDrop(chief, { to: names.bot, plaintext: 'for the bot' });
  const [own, other] = [row.box, backend._tables.drops.get(vault.index('drop', forBot.dropId)).box];
  assert.notEqual(own, other);
  row.box = other;
  // it does not open there (what is sealed says which mailbox it belongs to), and it is in nobody's way
  await rejects(client.readDrop(bot, d.dropId), 404, 'not_found');
  assert.equal((await client.whoami(bot)).waiting.some((w) => w.drop_id === d.dropId), false);
  await rejects(boxAsk(await boxFrom(chief, bot), '/box/open', { drop_id: d.dropId, format: 'D3D2' }), 500);
  row.box = own;
  await client.recallDrop(chief, forBot.dropId);
  // forge a contact link between two operatives who were never introduced
  await backend.insertChannel(assetId, botId, 'v1.forged');
  assert.deepEqual((await client.whoami(asset)).contacts.map((c) => c.codename), [names.chief]);
  await rejects(client.sendDrop(asset, { to: names.bot, plaintext: 'psst' }), 404, 'no_such_contact');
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
  assert.equal((await client.readDrop(asset, d.dropId)).plaintext, 'for asset only');
  await client.burnDrop(asset, d.dropId);
});

test('ledger cap bounds how many rows one operative can create', { skip: remote && 'local only' }, async () => {
  let made = 0;
  await assert.rejects(async () => {
    for (let i = 0; i < 80; i++) {
      const d = await client.sendDrop(asset, { to: names.chief, plaintext: 'spam' });
      await client.recallDrop(asset, d.dropId);
      made++;
    }
  }, (e) => e.status === 429);
  assert.ok(made <= 60, `stopped after ${made}`);
  for (const r of (await client.receipts(asset)).sent) await client.shredReceipt(asset, r.drop_id);
});

test('passkey identity: PIN rules, and keys that need both the passkey secret and the PIN', async () => {
  for (const weak of ['123456', '654321', '000000', '121212', '123123', '12345', 'abcdef', 'zyxwvu', 'aaaaaa', 'ab-12cd', 'abcabc', 'abababab', 'pin with $', 'a'.repeat(13)]) assert.ok(pinProblem(weak), weak);
  for (const fine of ['482913', '12ab56', 'Rx7k2Qp9', 'aB3 dE6', 'ABCDEf123456']) assert.equal(pinProblem(fine), null, fine);
  // (the server's part in making the keys, `hardened`, is tested further down: here it is a fixed stand-in)
  const secret = randomBytes(32);
  const hardened = randomBytes(64);
  const make = (name, sec, pin, hard = hardened) => deriveIdentityFromPasskeyAndStation(name, sec, pin, hard);
  const a = await make('Night-Owl', secret, '482913');
  const again = await make('night-owl', secret, '48 29 13');
  assert.deepEqual([a.sigPub, a.encPub, a.kemPub], [again.sigPub, again.encPub, again.kemPub], 'same passkey, PIN and server answer give the same keys, all three');
  for (const [what, other] of [
    ['another PIN', await make('night-owl', secret, '482914')],
    ['another passkey', await make('night-owl', randomBytes(32), '482913')],
    ['another answer from the server', await make('night-owl', secret, '482913', randomBytes(64))],
  ]) {
    assert.notDeepEqual(a.sigPub, other.sigPub, `${what} gives other keys`);
    assert.notDeepEqual(a.kemPub, other.kemPub, `${what} gives another post-quantum key`);
  }
  await assert.rejects(make('night-owl', secret.slice(0, 16), '482913'));
  await assert.rejects(make('night-owl', secret, '111111'));
  await assert.rejects(make('night-owl', secret, '482913', randomBytes(32)));
});

test('key rotation: old key signs, new key proves itself, packages in flight are destroyed', { skip: remote && 'local only' }, async () => {
  const toAsset = await client.sendDrop(chief, { to: names.asset, plaintext: 'sealed for the old keys' });
  const fromAsset = await client.sendDrop(asset, { to: names.chief, plaintext: 'also for the old keys' });
  const staleContacts = (await client.whoami(chief)).contacts;
  const oldSeal = staleContacts.find((c) => c.codename === names.asset).fingerprint;
  const next = freshKeys(names.asset);
  const ts = String(clock);
  const bookKey = newBookKey(next).wrapped; // (the new keys come with a new key for the contact list)
  const body = (o) => JSON.stringify({ ...publicIdentity(next), ts, proof: signRotation(next, { station, ts }), book_key: bookKey, ...o });
  const [oldTie, oldBoxes] = [(await tiesOf(asset))[names.chief], [await boxFrom(chief, asset), await boxFrom(asset, chief)]];
  // only the owner can rotate, and only to a key they hold
  const impostor = freshKeys(names.asset);
  assert.equal((await raw(asset, '/identity/rotate', body({ proof: signRotation(impostor, { station, ts }) }))).status, 400, 'proof by another key');
  assert.equal((await raw(asset, '/identity/rotate', body({ proof: signRotation(next, { station: 'other-station-id', ts }) }))).status, 400, 'proof for another station');
  assert.equal((await raw(asset, '/identity/rotate', body({ ts: String(clock - 5 * 60e3) }))).status, 400, 'stale proof');
  assert.equal((await raw(asset, '/identity/rotate', body({ enc_pub: b64u(new Uint8Array(32)) }))).status, 400, 'degenerate key');
  assert.equal((await raw(asset, '/identity/rotate', JSON.stringify({ ...publicIdentity(asset), ts, proof: signRotation(asset, { station, ts }), book_key: bookKey }))).status, 400, 'same keys');
  const noList = await raw(asset, '/identity/rotate', body({ book_key: undefined }));
  assert.deepEqual([noList.status, (await noList.json()).error], [400, 'needs_update'], 'a key change comes with the key of the contact list');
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
  const receipts = (await client.receipts(chief)).sent.find((d) => d.drop_id === toAsset.dropId);
  assert.equal(receipts.burn_method, 'keys_changed');
  assert.equal(storedDrop(fromAsset.dropId).burn_method, 'keys_changed');
  // The contact list has a new key and every contact a new secret: whoever
  // held the old keys held the old list, and with it both mailboxes.
  const newTie = (await tiesOf(next))[names.chief];
  assert.notEqual(newTie, oldTie);
  assert.deepEqual(me.waiting, []);
  await rejects(client.readDrop(next, toAsset.dropId), 404, 'not_found');
  // A sender who has not looked since still has the old keys and the old
  // mailbox. That mailbox is closed, so they are stopped before making a
  // message nobody could open, and told to look at their contacts again.
  const before = backend._tables.drops.size;
  await rejects(client.sendDrop(chief, { to: names.asset, plaintext: 'to a stale key', contacts: staleContacts }), 409, 'stale_contact');
  assert.ok(backend._tables.drops.size <= before);
  for (const box of oldBoxes) await rejects(boxAsk(box, '/box/create', { stamp: await stampFor(chief) }), 410, 'box_closed');
  // That look took the new secret over. Nothing in the old mailboxes can be
  // opened any more (the key change destroyed it); the records of how those
  // messages ended stay for a day, so that their sender is told, and closing
  // the mailboxes again would cost a stamp for nothing.
  assert.deepEqual([storedDrop(fromAsset.dropId).burn_method, storedDrop(fromAsset.dropId).body, storedDrop(fromAsset.dropId).fragment], ['keys_changed', null, null]);
  assert.deepEqual([storedDrop(toAsset.dropId).burn_method, storedDrop(toAsset.dropId).body, storedDrop(toAsset.dropId).fragment], ['keys_changed', null, null]);
  assert.equal((await client.receipts(chief)).sent.find((d) => d.drop_id === toAsset.dropId)?.burn_method, 'keys_changed', 'the sender still sees how the message ended');
  const kept = (await bookOf(chief)).was;
  assert.deepEqual(kept.map((w) => w.slice(0, 2)), [[names.asset, oldTie]], 'the replaced secret is remembered, in the encrypted contact list only');
  assert.ok(kept[0][2] > clock + 24 * 3600e3 && kept[0][2] <= clock + 25 * 3600e3);
  // the sender's look (the refusal made them look) took the new secret over, along with the new keys
  const fresh = (await client.whoami(chief)).contacts;
  assert.notEqual(fresh.find((c) => c.codename === names.asset).fingerprint, oldSeal, 'the seal changes with the keys');
  assert.equal((await tiesOf(chief))[names.asset], newTie);
  // what the server holds for the two of them says nothing of the secret but a mark to tell it by, and is locked for the reader
  const held = (await client.call(chief, '/whoami', { gen: GENERATION })).contacts.find((c) => c.codename === names.asset).handover;
  assert.deepEqual([held.from, held.mark], [names.asset, tieMark(newTie)]);
  assert.equal(held.sealed.includes(newTie), false);
  // the old mailboxes still answer to the old secret (a mailbox is only a key); nothing can be put in them
  const [oldOut, oldIn] = await boxList(...oldBoxes);
  assert.ok(oldOut.some((d) => d.drop_id === toAsset.dropId) && [...oldOut, ...oldIn].every((d) => d.status === 'burned'), 'only records of how messages ended');
  // a day on, the sender's next look forgets the old secret and removes what was left
  tick(25 * 3600e3 + 60e3);
  await client.whoami(chief);
  assert.equal((await bookOf(chief)).was, undefined);
  assert.equal(storedDrop(toAsset.dropId), null);
  assert.deepEqual(await boxList(...oldBoxes), [[], []]);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.drop_id === toAsset.dropId), false);
  const d = await client.sendDrop(chief, { to: names.asset, plaintext: 'for the new keys', contacts: fresh });
  assert.equal((await client.readDrop(next, d.dropId)).plaintext, 'for the new keys');
  await client.burnDrop(next, d.dropId);
  for (const r of (await client.receipts(chief)).sent) await client.shredReceipt(chief, r.drop_id);
  for (const r of (await client.receipts(next)).sent) await client.shredReceipt(next, r.drop_id);
  asset = next;
});

test('key rotation races: one of two rivals wins; a drop slipped in under the old key does not survive', { skip: remote && 'local only' }, async () => {
  const second = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  // two key changes at once: exactly one takes, and the loser's keys open nothing
  const b = freshKeys(names.asset);
  const c = freshKeys(names.asset);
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

  // ...and has a message on its way in while the owner changes keys again.
  // The server cannot tell whose message that is (it is signed with the
  // mailbox's key, not the account's). But the key change closes the mailbox,
  // and a message started while that happens does not stay behind.
  tick(16 * 60e3); // the failed sign-in above has aged out
  const late = second();
  const contacts = (await late.whoami(asset)).contacts;
  const realInsert = backend.insertDrop;
  let release; let arrived;
  const gate = new Promise((r) => { release = r; });
  const atInsert = new Promise((r) => { arrived = r; });
  backend.insertDrop = async (row) => { arrived(); await gate; return realInsert.call(backend, row); };
  const slipped = late.sendDrop(asset, { to: names.chief, plaintext: 'wire the money', contacts });
  await atInsert;
  backend.insertDrop = realInsert;
  const next = freshKeys(names.asset);
  const before = backend._tables.drops.size;
  assert.equal((await second().rotateKeys(asset, next)).destroyed, 0);
  release();
  // (refused as the mailbox is closed; the keys that were replaced then learn nothing more: no list, no stamps)
  await rejects(slipped, 401, 'unauthorized');
  assert.equal(backend._tables.drops.size, before, 'the late message was removed again');
  await rejects(late.call(asset, '/stamps/issue', { blinded: stampBlind(1).blinded }), 401, 'unauthorized');
  // ... and the stamps and the mailbox they still hold are of no use
  const oldBox = await (async () => { try { return await late.sendDrop(asset, { to: names.chief, plaintext: 'again', contacts }); } catch (e) { return e; } })();
  assert.ok(oldBox instanceof ApiError && oldBox.status === 401);
  assert.equal(backend._tables.drops.size, before);
  tick(16 * 60e3);
  void old;
  asset = next;

  // the same on the other side: the reader changes keys while a message for them is being filed
  const sender = second();
  const chiefContacts = (await sender.whoami(chief)).contacts;
  backend.insertDrop = async (row) => { backend.insertDrop = realInsert; await client.rotateKeys(asset, winner); asset = winner; return realInsert.call(backend, row); };
  await rejects(sender.sendDrop(chief, { to: names.asset, plaintext: 'sealed for keys that just went', contacts: chiefContacts }), 409, 'stale_contact');
  assert.equal(backend._tables.drops.size, before);
  // with the new keys in hand it goes, into the new mailbox
  const again = await sender.sendDrop(chief, { to: names.asset, plaintext: 'sealed for the new keys' });
  assert.equal((await client.readDrop(asset, again.dropId)).plaintext, 'sealed for the new keys');
  await client.burnDrop(asset, again.dropId);
  await sender.shredReceipt(chief, again.dropId);
  tick(16 * 60e3);
});

test('deleting the connection with an AI agent deletes the agent; everything about it is removed', { skip: remote && 'local only' }, async () => {
  await client.sendDrop(chief, { to: names.bot, plaintext: 'last orders' });
  await rejects(client.removeContact(asset, names.bot), 404, 'no_such_contact');
  await rejects(client.removeContact(chief, names.chief), 404);
  await rejects(client.removeContact(chief, 'nobody-here'), 404, 'no_such_contact');
  await rejects(client.call(chief, '/operatives/retire', { codename: names.asset }), 404, 'no_route'); // nobody removes another person's account
  assert.deepEqual(await client.removeContact(chief, names.bot), { removed: names.bot, account_deleted: true });
  await rejects(client.whoami(bot), 401, 'unauthorized');
  assert.equal(idOf(names.bot), undefined);
  assert.equal((await client.whoami(chief)).contacts.some((c) => c.codename === names.bot), false);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.to === names.bot), false);
});

test('handlers: commissioned by the chief, they recruit a circle of their own and take it with them', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = async (name) => freshKeys(name);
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
  await rejects(client.sendDrop(chief, { to: 'hawk-zulu', plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.sendDrop(hawk, { to: names.chief, plaintext: 'x' }), 404, 'no_such_contact');
  assert.equal((await tiesOf(chief))['hawk-zulu'], undefined, 'no mailbox between two accounts that are not connected');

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
  const d = await client.sendDrop(hawk, { to: 'wren-zulu', plaintext: 'our own channel' });
  assert.equal((await client.readDrop(wren, d.dropId)).plaintext, 'our own channel');
  await client.burnDrop(wren, d.dropId);

  // a connection is deleted only by one of the two it connects: never a contact's contact, never the admin over an organizer's circle
  await rejects(client.removeContact(chief, 'wren-zulu'), 404, 'no_such_contact');
  await rejects(client.removeContact(hawk, names.chief), 404, 'no_such_contact');
  const other = await client.createInvite(chief, { grant: 'handler' });
  const kite = await pk('kite-zulu');
  await client.enroll(kite, { invite: other.code });
  await rejects(client.removeContact(kite, 'wren-zulu'), 404, 'no_such_contact');
  await rejects(client.removeContact(kite, 'hawk-zulu'), 404, 'no_such_contact');
  // an organizer deletes an AI agent they set up, which frees the place
  const bot2 = await deriveIdentity('lark-zulu', phrase('lark'));
  assert.equal((await client.enroll(bot2, { invite: i2.code })).kind, 'agent');
  assert.equal((await client.whoami(hawk)).circle.used, 2);
  await rejects(client.removeContact(bot2, 'hawk-zulu'), 403, 'forbidden');
  await rejects(client.call(bot2, '/account/deactivate'), 403, 'forbidden');
  assert.deepEqual(await client.removeContact(hawk, 'lark-zulu'), { removed: 'lark-zulu', account_deleted: true });
  await rejects(client.whoami(bot2), 401, 'unauthorized');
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

  // the admin takes an organizer off their list: the organizer's account, contacts and invitations are untouched
  const spare = await client.createInvite(hawk);
  assert.deepEqual(await client.removeContact(chief, 'hawk-zulu'), { removed: 'hawk-zulu', account_deleted: false });
  assert.ok(!(await client.whoami(chief)).members.some((m) => m.codename === 'hawk-zulu'));
  assert.ok((await client.whoami(chief)).members.some((m) => m.codename === 'kite-zulu'), 'other organizers are untouched');
  const hawkNow = await client.whoami(hawk);
  assert.deepEqual([hawkNow.role, hawkNow.can_invite, hawkNow.contacts.map((c) => c.codename)], ['handler', true, ['wren-zulu']]);
  assert.deepEqual((await client.whoami(wren)).contacts.map((c) => c.codename), ['hawk-zulu']);
  assert.equal((await client.enroll(await pk('late-zulu'), { invite: spare.code })).role, 'operative', 'and their open invitation still works');
  await rejects(client.removeContact(chief, 'hawk-zulu'), 404, 'no_such_contact');
  await purge('hawk-zulu', 'wren-zulu', 'late-zulu', 'kite-zulu');
  assert.equal(backend._tables.invites.size, 0);
  // nothing readable was added to the database along the way
  assert.equal(leaked(['zulu', 'handler', 'sponsor', 'grant']), undefined);
  tick(16 * 60e3);
});

test('everyone can invite: chains of contacts, who has a message waiting, and a deleted connection leaves everyone else alone', { skip: remote && 'local only' }, async () => {
  const pk = async (name) => freshKeys(name);
  const join = async (inviter, name, opts) => {
    const who = await pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    return who;
  };
  const namesOf = async (who) => (await client.whoami(who)).contacts.map((c) => c.codename);

  // the chief invites ada; ada, a plain contact, invites people of her own
  const ada = await join(chief, 'ada-zulu');
  await rejects(client.createInvite(ada, { grant: 'handler' }), 403, 'forbidden');
  const ben = await join(ada, 'ben-zulu');
  const cy = await join(ada, 'cy-zulu', { kind: 'agent' });
  const open = await client.createInvite(ada);
  await rejects(client.createInvite(ada), 429, 'circle_full');
  const adaView = await client.whoami(ada);
  assert.deepEqual(adaView.circle, { max: 3, used: 3 });
  assert.equal(adaView.can_invite, true);
  assert.deepEqual(adaView.contacts.map((c) => [c.codename, c.invited_by_me]), [['ben-zulu', true], [names.chief, false], ['cy-zulu', true]]);
  assert.equal((await client.whoami(chief)).contacts.find((c) => c.codename === 'ada-zulu').invited_by_me, true);
  assert.equal((await client.whoami(chief)).circle, undefined, 'the admin has no limit');
  await client.revokeInvite(ada, open.id);

  // each tie is between two people only: nobody reaches a contact's other contacts
  assert.deepEqual(await namesOf(ben), ['ada-zulu']);
  assert.ok(!(await namesOf(chief)).includes('ben-zulu'));
  await rejects(client.sendDrop(ben, { to: names.chief, plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.sendDrop(ben, { to: 'cy-zulu', plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.createInvite(cy), 403, 'forbidden');

  // nobody deletes a connection they are not part of, and an AI agent deletes none
  await rejects(client.removeContact(chief, 'ben-zulu'), 404, 'no_such_contact');
  await rejects(client.removeContact(ben, 'cy-zulu'), 404, 'no_such_contact');
  await rejects(client.removeContact(cy, 'ada-zulu'), 403, 'forbidden');

  // who has something waiting for ada, oldest first, without handing out anything that opens it
  const fromBen = await client.sendDrop(ben, { to: 'ada-zulu', plaintext: 'ben here' });
  tick(1000);
  const fromChief = await client.sendDrop(chief, { to: 'ada-zulu', plaintext: 'chief here' });
  let view = await client.whoami(ada);
  assert.deepEqual(view.waiting.map((w) => [w.drop_id, w.from, w.opened]), [[fromBen.dropId, 'ben-zulu', false], [fromChief.dropId, names.chief, false]]);
  assert.equal(view.waiting[0].sent_at, storedDrop(fromBen.dropId).created_at);
  assert.equal(view.inbound_live, 2);
  // the list says who, when and which; nothing that opens a message, and nothing of what it says
  assert.deepEqual(Object.keys(view.waiting[0]).sort(), ['drop_id', 'expires_at', 'from', 'opened', 'sent_at']);
  assert.ok(!JSON.stringify(view).includes(storedDrop(fromBen.dropId).fragment) && !JSON.stringify(view).includes('D3D2.'));
  assert.equal(storedDrop(fromBen.dropId).opened_at, null, 'looking at the list opens nothing and starts no timer');
  assert.deepEqual((await client.whoami(ben)).waiting, []);
  // not for anyone else, the sender included; same answer as a message that does not exist
  await rejects(client.readDrop(chief, fromBen.dropId), 404, 'not_found');
  await rejects(client.readDrop(ben, fromBen.dropId), 404, 'not_found');
  const noSuch = fromBen.dropId.slice(0, -1) + (fromBen.dropId.endsWith('A') ? 'B' : 'A');
  await rejects(client.readDrop(ada, noSuch), 404, 'not_found');
  assert.equal(storedDrop(fromBen.dropId).opened_at, null);

  assert.equal((await client.readDrop(ada, fromBen.dropId)).plaintext, 'ben here');
  view = await client.whoami(ada);
  assert.deepEqual(view.waiting.map((w) => [w.from, w.opened]), [['ben-zulu', true], [names.chief, false]]);
  assert.equal(view.waiting[0].burn_deadline, storedDrop(fromBen.dropId).burn_deadline);
  await client.burnDrop(ada, fromBen.dropId);
  assert.deepEqual((await client.whoami(ada)).waiting.map((w) => w.from), [names.chief]);
  // a message that ran out of time is no longer waiting
  tick(25 * 3600e3);
  assert.deepEqual((await client.whoami(ada)).waiting, []);
  await rejects(client.readDrop(ada, fromChief.dropId), 410, 'burned');

  // invitations stop five deep
  const dee = await join(ben, 'dee-zulu');
  const eli = await join(dee, 'eli-zulu');
  const fay = await join(eli, 'fay-zulu');
  assert.equal((await client.whoami(eli)).can_invite, true);
  const fayView = await client.whoami(fay);
  assert.equal(fayView.can_invite, false);
  assert.equal(fayView.circle, undefined);
  await rejects(client.createInvite(fay), 403, 'forbidden');
  // an invitation made in time does not outlive the rule: eli's invitee would be six deep only if eli were
  const spare = await client.createInvite(eli);

  // ties made before the inviter was recorded still say who invited whom: the member is the invited one
  const tie = [...backend._tables.channels.values()].find((row) => {
    const ends = [storedOperative(row.a)?.codename, storedOperative(row.b)?.codename];
    return ends.includes('ada-zulu') && ends.includes(names.chief);
  });
  assert.ok(tie, 'found the tie between the chief and ada');
  assert.ok(vault.open('channel', [tie.a, tie.b].sort().join('|'), tie.sealed).by, 'new ties record the inviter');
  tie.sealed = vault.seal('channel', [tie.a, tie.b].sort().join('|'), { linked: true });
  assert.equal((await client.whoami(chief)).contacts.find((c) => c.codename === 'ada-zulu').invited_by_me, true);
  assert.equal((await client.whoami(ada)).contacts.find((c) => c.codename === names.chief).invited_by_me, false);

  // The admin deletes the connection with ada. That is all that goes: ada's
  // account, everyone she invited, everyone they invited, their ties, their
  // messages and their open invitations stay exactly as they were.
  const toAda = await client.sendDrop(chief, { to: 'ada-zulu', plaintext: 'for ada, unread' });
  const fromAda = await client.sendDrop(ada, { to: names.chief, plaintext: 'for the chief, unread' });
  const benToAda = await client.sendDrop(ben, { to: 'ada-zulu', plaintext: 'still here afterwards' });
  const accounts = backend._tables.operatives.size;
  const ties = backend._tables.channels.size;
  assert.deepEqual(await client.removeContact(chief, 'ada-zulu'), { removed: 'ada-zulu', account_deleted: false });
  assert.equal(backend._tables.operatives.size, accounts, 'no account was deleted');
  assert.equal(backend._tables.channels.size, ties - 1, 'one tie went, and only that one');
  assert.ok(!(await namesOf(chief)).includes('ada-zulu'));
  assert.deepEqual(await namesOf(ada), ['ben-zulu', 'cy-zulu']);
  assert.deepEqual(await namesOf(ben), ['ada-zulu', 'dee-zulu']);
  for (const who of [ada, ben, cy, dee, eli, fay]) assert.equal((await client.whoami(who)).codename, who.codename);
  // every message between the two is gone, read or not; nobody else's is
  assert.deepEqual([storedDrop(toAda.dropId), storedDrop(fromAda.dropId)], [null, null]);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.drop_id === toAda.dropId), false);
  await rejects(client.readDrop(ada, toAda.dropId), 404, 'not_found');
  assert.deepEqual((await client.whoami(ada)).waiting.map((w) => w.drop_id), [benToAda.dropId]);
  assert.equal((await client.readDrop(ada, benToAda.dropId)).plaintext, 'still here afterwards');
  await client.burnDrop(ada, benToAda.dropId);
  // neither can write to the other, and it cannot be done twice
  await rejects(client.sendDrop(chief, { to: 'ada-zulu', plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.sendDrop(ada, { to: names.chief, plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.removeContact(chief, 'ada-zulu'), 404, 'no_such_contact');
  await rejects(client.removeContact(ada, names.chief), 404, 'no_such_contact');
  // ada still invites, her agent still works, and an invitation made before still brings someone in
  assert.equal((await client.whoami(ada)).can_invite, true);
  const d = await client.sendDrop(ada, { to: 'cy-zulu', plaintext: 'agent, are you there' });
  assert.equal((await client.readDrop(cy, d.dropId)).plaintext, 'agent, are you there');
  await client.burnDrop(cy, d.dropId);
  assert.equal((await client.enroll(await pk('late-zulu'), { invite: spare.code })).role, 'operative');
  assert.deepEqual(await namesOf(eli), ['dee-zulu', 'fay-zulu', 'late-zulu']);
  // the one who was invited may delete the connection just as well
  assert.deepEqual(await client.removeContact(dee, 'ben-zulu'), { removed: 'ben-zulu', account_deleted: false });
  assert.deepEqual(await namesOf(ben), ['ada-zulu']);
  assert.deepEqual(await namesOf(dee), ['eli-zulu']);
  assert.equal((await client.whoami(ben)).circle.used, 0, 'which gives the inviter the place back');

  await purge('ada-zulu', 'ben-zulu', 'cy-zulu', 'dee-zulu', 'eli-zulu', 'fay-zulu', 'late-zulu');
  assert.equal(backend._tables.invites.size, 0);
  assert.ok(![...backend._tables.operatives.values()].some((row) => /-zulu$/.test(storedOperative(row.id)?.codename ?? '') && !Object.values(names).includes(storedOperative(row.id).codename)));
  assert.equal(leaked(['zulu', 'retired', 'depth', 'linked']), undefined);
  tick(16 * 60e3);
});

test('a client never signs with keys that have been wiped', async () => {
  let sent = 0;
  const counting = createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => { sent++; return handler(new Request(url, init)); } });
  const gone = await deriveIdentity(names.chief, phrase('chief'));
  if (!remote) assert.equal((await counting.whoami(gone)).role, 'admin');
  await counting.health();
  const before = sent;
  wipeIdentity(gone);
  await assert.rejects(counting.whoami(gone), /Signed out/);
  await assert.rejects(counting.receipts(gone), /Signed out/);
  assert.equal(sent, before, 'nothing went to the server');
  if (!remote) assert.equal((await client.whoami(chief)).role, 'admin', 'and nothing was counted against the account');
});

test('an enrolment that is undone removes that one account; whoever joined under it or connected with it meanwhile stays', { skip: remote && 'local only' }, async () => {
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = freshKeys;
  const join = async (inviter, name) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    return who;
  };
  const idOf = (name) => [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === name);
  // pat has two invitees and one open invitation: three of three places
  const pat = await join(chief, 'pat-zulu');
  await join(pat, 'pal1-zulu');
  await join(pat, 'pal2-zulu');
  const inv = await client.createInvite(pat);
  // eve joins with it; her request stalls just before her tie to pat is written
  const realInsert = backend.insertChannel;
  let reached; let release;
  const atTie = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.insertChannel = async (...args) => { backend.insertChannel = realInsert; reached(); await held; return realInsert(...args); };
  const eve = pk('eve-zulu');
  const joining = fresh().enroll(eve, { invite: inv.code }).then(() => 'joined', (e) => e.code);
  await atTie;
  // meanwhile pat takes the place the spent invitation freed, and eve, whose account already exists, brings in fay
  // and is joined by gus, an account that has been there a while and has a contact and an AI agent of its own
  const gus = await join(chief, 'gus-zulu');
  const gal = await join(gus, 'gal-zulu');
  const gusBot = pk('gusbot-zulu');
  await client.enroll(gusBot, { invite: (await client.createInvite(gus, { kind: 'agent' })).code });
  await fresh().createInvite(pat);
  const fay = pk('fay-zulu');
  await fresh().enroll(fay, { invite: (await fresh().createInvite(eve)).code });
  assert.equal((await fresh().whoami(fay)).codename, 'fay-zulu');
  await fresh().acceptInvite(gus, (await fresh().createInvite(eve)).code);
  const namesOf = async (who) => (await fresh().whoami(who)).contacts.map((c) => c.codename).sort();
  assert.deepEqual(await namesOf(gus), [names.chief, 'eve-zulu', 'gal-zulu', 'gusbot-zulu']);
  release();
  assert.equal(await joining, 'invalid_invite', 'pat is over three places, so eve does not stay');
  assert.equal(idOf('eve-zulu'), undefined);
  await rejects(client.whoami(eve), 401, 'unauthorized');
  // ...and nobody else goes with her: nobody's account is deleted by what happens to another
  assert.deepEqual(await namesOf(fay), [], 'fay keeps her account, and finds new contacts by invitation');
  assert.equal((await fresh().whoami(fay)).can_invite, true);
  assert.deepEqual(await namesOf(gus), [names.chief, 'gal-zulu', 'gusbot-zulu']);
  assert.deepEqual(await namesOf(gal), ['gus-zulu']);
  assert.deepEqual(await namesOf(gusBot), ['gus-zulu']);
  assert.ok([...backend._tables.channels.values()].every((c) => backend._tables.operatives.has(c.a) && backend._tables.operatives.has(c.b)));
  tick(16 * 60e3);
  await purge('pat-zulu', 'pal1-zulu', 'pal2-zulu', 'fay-zulu', 'gus-zulu', 'gal-zulu', 'gusbot-zulu');
  assert.equal(backend._tables.invites.size, 0);
  tick(16 * 60e3);
});

test('server-checked PIN: the station takes part in making the keys, counts every try, and gives one back only to the right keys', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const pinList = (kind, name) => [...backend._tables.strikes.values()].filter((r) => r.key_ix === vault.index(kind, name)).length;
  // the list everyone but the account's own device is counted on: one of a fixed few, shared by real and made-up usernames alike
  const sharedNo = (name) => String(unb64u(vault.index('strike-pin-other', name))[0] % 256);
  const sharedList = (name) => pinList('strike-pin-decoy', sharedNo(name));
  const evalRaw = async (body, headers = { 'content-type': 'application/json' }) => {
    const res = await overWire('http://station.test/api/v1/pin/eval', { method: 'POST', body: JSON.stringify(body), headers });
    return { status: res.status, ...(await res.json()) };
  };
  const refused = async (p) => { try { await p; } catch (e) { return e; } throw new Error('expected a refusal'); };
  const secret = randomBytes(32);
  const pin = 'Rx7k2Qp9';
  const name = 'vera-vera-vera-vera-zulu'; // as long as a username gets

  // setting up: the station answers for the invitation, before the account exists, and charges nothing
  const inv = await client.createInvite(chief);
  const strikes = backend._tables.strikes.size;
  const first = await client.passkeyIdentity({ codename: name, invite: inv.code }, secret, pin);
  assert.equal(first.ticket, null);
  assert.equal(first.known, false);
  assert.equal(backend._tables.strikes.size, strikes);
  assert.deepEqual(await client.enroll(first.identity, { invite: inv.code, tag: first.tag, epoch: first.epoch }), { codename: name, role: 'operative', kind: 'human' });

  // signing in: the same passkey and PIN give the same keys, now by username, and the try comes back
  const again = await client.passkeyIdentity({ codename: name }, secret, pin);
  assert.deepEqual(again.identity.sigPub, first.identity.sigPub);
  assert.deepEqual(again.identity.encPub, first.identity.encPub);
  assert.equal(again.known, true);
  assert.equal(pinList('strike-pin', name), 1, 'the try is on file until the keys prove right');
  assert.equal((await client.whoami(again.identity, { ticket: again.ticket })).codename, name);
  assert.equal(pinList('strike-pin', name), 0);
  // the keys depend on every ingredient
  const other = async (target, sec, p) => (await client.passkeyIdentity(target, sec, p)).identity.sigPub;
  assert.notDeepEqual(await other({ codename: name }, secret, 'Rx7k2Qp8'), first.identity.sigPub, 'another PIN');
  assert.notDeepEqual(await other({ codename: name }, secret, 'rx7k2qp9'), first.identity.sigPub, 'capitals count');
  assert.notDeepEqual(await other({ codename: name }, randomBytes(32), pin), first.identity.sigPub, 'another passkey');
  assert.notDeepEqual(await other({ codename: name, invite: inv.code }, secret, pin), first.identity.sigPub, 'a spent invitation no longer answers for the account');
  assert.notDeepEqual(await other({ codename: names.chief, invite: founderInvite }, secret, pin), await other({ codename: names.chief }, secret, pin),
    'the founder invitation does not answer for the admin once there is one');
  tick(16 * 60e3);

  // a stranger learns nothing: an unknown username, another passkey and the real thing all get the same kind of answer
  const probe = async (body) => {
    let seen;
    const spy = createClient({ baseUrl: 'http://station.test', transport: async (url, init) => { const res = await overWire(url, init); if (String(url).endsWith('/pin/eval')) seen = { status: res.status, body: await res.clone().json() }; return res; } });
    await spy.passkeyIdentity(body.target, body.secret, pin);
    return seen;
  };
  const real = await probe({ target: { codename: name }, secret });
  const wrongDevice = await probe({ target: { codename: name }, secret: randomBytes(32) });
  const nobody = await probe({ target: { codename: 'nobody-here-zulu' }, secret });
  const badInvite = await probe({ target: { codename: name, invite: 'not-a-real-invite-code-0000' }, secret });
  assert.deepEqual(Object.keys(real.body).sort(), ['evaluated', 'known', 'ticket']);
  for (const seen of [wrongDevice, nobody]) {
    assert.equal(seen.status, 200);
    assert.deepEqual(Object.keys(seen.body).sort(), ['evaluated', 'ticket']);
    assert.match(seen.body.evaluated, /^[A-Za-z0-9_-]{43}$/);
    assert.match(seen.body.ticket, /^[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
  }
  assert.deepEqual(Object.keys(badInvite.body), ['evaluated']);
  // malformed requests are refused before anything is counted
  const onFile = backend._tables.strikes.size;
  for (const body of [{}, { codename: name, tag: first.tag }, { codename: name, tag: 'short', blinded: real.body.evaluated },
    { codename: name, tag: first.tag, blinded: 'A'.repeat(43) }, { codename: name, tag: first.tag, blinded: `${'_'.repeat(42)}8` },
    { codename: 'x', tag: first.tag, blinded: real.body.evaluated }, { invite: 'short', tag: first.tag, blinded: real.body.evaluated }]) {
    assert.equal((await evalRaw(body)).status, 400, JSON.stringify(body));
  }
  // and so is anything a page on another site could make a visitor's browser send without asking first
  const fine = { codename: name, tag: first.tag, blinded: real.body.evaluated }; // (any proper group element will do)
  // (every request comes wrapped, as a kind of request a page cannot make a visitor send to another site; one that is not wrapped is not looked at)
  for (const headers of [{}, { 'content-type': 'text/plain' }, { 'content-type': 'application/x-www-form-urlencoded' }, { 'content-type': 'application/json' }]) {
    const plain = await handler(new Request('http://station.test/api/v1/pin/eval', { method: 'POST', body: JSON.stringify(fine), headers }));
    assert.deepEqual([plain.status, (await plain.json()).error], [409, 'needs_update']);
  }
  assert.equal(backend._tables.strikes.size, onFile);
  assert.equal((await evalRaw(fine)).status, 200);
  assert.equal(backend._tables.strikes.size, onFile + 1);
  tick(16 * 60e3);

  // counting. Strangers who know the username use up a shared list, not the device's
  const stranger = randomBytes(32);
  const deviceTries = pinList('strike-pin', name);
  for (let i = 0; i < 10; i++) await client.passkeyIdentity({ codename: name }, stranger, pin);
  const full = await refused(client.passkeyIdentity({ codename: name }, stranger, pin));
  assert.deepEqual([full.status, full.code, full.data.known], [429, 'too_many', undefined]);
  assert.equal(sharedList(name), 10, 'a refused try is not kept');
  assert.equal(pinList('strike-pin', name), deviceTries, "the device's own list is untouched");
  // that list is the same one made-up usernames are counted on, so being refused says nothing about whether a username exists
  let madeUp = 0;
  while (sharedNo(`nobody-${madeUp}-zulu`) !== sharedNo(name)) madeUp++;
  let elsewhere = 0;
  while (sharedNo(`nobody-${elsewhere}-zulu`) === sharedNo(name)) elsewhere++;
  await rejects(client.passkeyIdentity({ codename: `nobody-${madeUp}-zulu` }, stranger, pin), 429, 'too_many');
  await client.passkeyIdentity({ codename: `nobody-${elsewhere}-zulu` }, stranger, pin);
  // and what a stranger is told for a real username belongs to no account
  assert.equal((await evalRaw({ codename: name, tag: 'A'.repeat(43), blinded: real.body.evaluated })).status, 429);
  const still = await client.passkeyIdentity({ codename: name }, secret, pin);
  assert.equal(still.known, true);
  // a ticket is good only for the account it was issued for, and only with a good signature
  await client.whoami(chief, { ticket: still.ticket });
  await rejects(client.whoami(await deriveIdentity(name, phrase('wrong')), { ticket: still.ticket }), 401, 'unauthorized');
  assert.equal(pinList('strike-pin', name), 1);
  await client.whoami(still.identity, { ticket: `${crypto.randomUUID()}.${'A'.repeat(43)}` });
  await client.whoami(still.identity, { ticket: still.ticket.replace(/.$/, (c) => (c === 'A' ? 'B' : 'A')) });
  assert.equal(pinList('strike-pin', name), 1);
  await client.whoami(still.identity, { ticket: still.ticket });
  assert.equal(pinList('strike-pin', name), 0);
  // ten wrong PINs on the right device, and the eleventh try is refused whatever it is
  for (let i = 0; i < 10; i++) await client.passkeyIdentity({ codename: name }, secret, `Wrong${i}pin`);
  const out = await refused(client.passkeyIdentity({ codename: name }, secret, pin));
  assert.deepEqual([out.status, out.code, out.data.known], [429, 'too_many', true], 'the device is told these are its own tries, so the app does not go on to try anything else');
  assert.equal(pinList('strike-pin', name), 10);
  // asking with a signature, for the keys in force, does not get round the count
  const veraId = [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === name);
  const inForce = { tag: first.tag, epoch: storedOperative(veraId).pin.slice(22), blinded: real.body.evaluated };
  assert.equal(inForce.epoch, first.epoch);
  await rejects(client.call(still.identity, '/pin/eval-own', inForce), 429, 'too_many');
  assert.equal(pinList('strike-pin', name), 10);
  tick(16 * 60e3);
  const back = await client.passkeyIdentity({ codename: name }, secret, pin);
  await client.whoami(back.identity, { ticket: back.ticket });

  // an account with keys of another kind (a passphrase) is not known to the station this way, until it moves over
  const oldSecret = randomBytes(32);
  const old = freshKeys('olga-zulu');
  await client.enroll(old, { invite: (await client.createInvite(chief)).code });
  const before = await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, '482913');
  assert.equal(before.known, false);
  await rejects(client.whoami(before.identity), 401, 'unauthorized');
  // moving over is asked for with the keys in force, so strangers who know the username cannot stand in the way
  for (let i = 0; i < 10; i++) await client.passkeyIdentity({ codename: 'olga-zulu' }, stranger, pin).catch(() => {});
  await rejects(client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga4829x'), 429, 'too_many');
  const filled = backend._tables.strikes.size;
  // (someone who already had the old keys and the passkey secret asks ahead, for the PIN the owner is about to choose)
  const ahead = await client.passkeyIdentity({ as: old }, oldSecret, 'Olga4829x');
  const moved = await client.passkeyIdentity({ as: old }, oldSecret, 'Olga4829x');
  assert.deepEqual([moved.ticket, moved.known], [null, false], 'no keys are made from these answers yet: nothing to guess, nothing counted');
  assert.match(moved.epoch, /^[A-Za-z0-9_-]{16}$/);
  assert.notEqual(ahead.epoch, moved.epoch);
  assert.notDeepEqual(ahead.identity.sigPub, moved.identity.sigPub, 'answers collected ahead of a key change do not fit the keys it makes, even for the right PIN');
  assert.equal(backend._tables.strikes.size, filled);
  await rejects(client.passkeyIdentity({ as: await deriveIdentity('olga-zulu', phrase('wrong')) }, oldSecret, 'Olga4829x'), 401, 'unauthorized');
  for (const body of [{ tag: moved.tag, epoch: moved.epoch, blinded: 'A'.repeat(43) }, { tag: moved.tag, blinded: before.tag }, { tag: moved.tag, epoch: 'short', blinded: before.tag }]) {
    await rejects(client.call(old, '/pin/eval-own', body), 400);
  }
  await rejects(client.call(old, '/identity/rotate', { ...publicIdentity(moved.identity), tag: moved.tag }), 400);
  assert.equal((await client.rotateKeys(old, moved.identity, { tag: moved.tag, epoch: moved.epoch })).rotated, true);
  tick(16 * 60e3);
  const after = await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga4829x');
  assert.equal(after.known, true);
  assert.deepEqual(after.identity.sigPub, moved.identity.sigPub);
  assert.equal((await client.whoami(after.identity, { ticket: after.ticket })).codename, 'olga-zulu');
  await rejects(client.whoami(old), 401, 'unauthorized');
  await rejects(client.call(after.identity, '/identity/rotate', { tag: 'not a tag' }), 400);
  // changing the PIN: prove the one in force (a counted try, given back with the signed request that follows), then new keys with an epoch of their own
  const proof = await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga4829x');
  assert.equal(pinList('strike-pin', 'olga-zulu'), 1);
  const stash = await client.passkeyIdentity({ as: proof.identity }, oldSecret, 'Olga9999y'); // (collected by someone else holding today's keys)
  const next = await client.passkeyIdentity({ as: proof.identity, ticket: proof.ticket }, oldSecret, 'Olga9999y');
  assert.deepEqual([next.ticket, next.known], [null, false]);
  assert.equal(pinList('strike-pin', 'olga-zulu'), 0);
  await client.rotateKeys(proof.identity, next.identity, { tag: next.tag, epoch: next.epoch });
  // (new keys never reuse the value the keys in force were made with)
  const reuse = await deriveIdentity('olga-zulu', phrase('reuse'));
  await rejects(client.rotateKeys(next.identity, reuse, { tag: next.tag, epoch: next.epoch }), 400, 'bad_request');
  const signedIn = await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga9999y');
  assert.equal(signedIn.known, true);
  assert.deepEqual(signedIn.identity.sigPub, next.identity.sigPub);
  assert.notDeepEqual(stash.identity.sigPub, next.identity.sigPub);
  await client.whoami(signedIn.identity, { ticket: signedIn.ticket });
  // the old PIN's keys cannot be made again, with or without a signature
  assert.notDeepEqual((await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga4829x')).identity.sigPub, moved.identity.sigPub);
  tick(16 * 60e3);
  after.identity = next.identity;
  // a key change that arrives while the account is being removed is refused, and the trimmed record stays as it is
  const olgaId = [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === 'olga-zulu');
  const olgaRow = backend._tables.operatives.get(olgaId);
  const { codename: oc, kind: ok, role: orole, depth: od, enc_pub: oe, sig_pub: os, kem_pub: okem } = storedOperative(olgaId);
  const live = olgaRow.sealed;
  const lookUp = backend.operativesByIds;
  backend.operativesByIds = async (ids) => {
    if (ids.length === 1 && ids[0] === olgaId) { // removal gets in between the signature check and the key change
      backend.operativesByIds = lookUp;
      olgaRow.sealed = vault.seal('operative', olgaId, { codename: oc, kind: ok, role: 'retired', retired_from: orole, depth: od, enc_pub: oe, sig_pub: os, kem_pub: okem }, '', 3072);
    }
    return lookUp.call(backend, ids);
  };
  const late = await client.passkeyIdentity({ as: after.identity }, oldSecret, 'Olga7777z');
  const trimmed = await refused(client.rotateKeys(after.identity, late.identity, { tag: late.tag, epoch: late.epoch }));
  backend.operativesByIds = lookUp;
  assert.deepEqual([trimmed.status, trimmed.code], [401, 'unauthorized']);
  assert.equal(storedOperative(olgaId).role, 'retired');
  assert.equal(storedOperative(olgaId).pin, undefined);
  assert.equal(olgaRow.sealed.length, live.length);
  olgaRow.sealed = live;
  tick(16 * 60e3);
  // keys of another kind (a passphrase) take the mark away again
  const plain = await deriveIdentity('olga-zulu', phrase('olga'));
  await client.rotateKeys(after.identity, plain);
  assert.equal((await client.passkeyIdentity({ codename: 'olga-zulu' }, oldSecret, 'Olga9999y')).known, false);
  tick(16 * 60e3);

  // every account record still seals to the same length, and nothing readable was stored
  assert.equal(new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length)).size, 1);
  const dump = Object.values(backend._tables).flatMap((t) => [...t.values()]).flatMap((row) => Object.values(row)).join(' ');
  for (const leak of [first.tag, moved.tag, pin]) assert.equal(dump.includes(leak), false, `database dump leaks ${leak}`);
  assert.equal(leaked(['zulu']), undefined);

  // removing the account ends the station's part for good: a new account under the same name starts afresh
  await purge(name);
  const gone = await client.passkeyIdentity({ codename: name }, secret, pin);
  assert.equal(gone.known, false);
  assert.notDeepEqual(gone.identity.sigPub, first.identity.sigPub);
  const inv2 = await client.createInvite(chief);
  const reborn = await client.passkeyIdentity({ codename: name, invite: inv2.code }, secret, pin);
  assert.notDeepEqual(reborn.identity.sigPub, first.identity.sigPub, 'same name, passkey and PIN, but the old keys cannot be made again');
  await client.revokeInvite(chief, inv2.id);
  await purge('olga-zulu');
  tick(16 * 60e3);
});

test('an invitation hint stays with the inviter, and an invitation that expires gives its place back', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  // the hint: cleaned up, kept with the invitation, then with the tie it makes
  const accents = 'é'.repeat(40);
  const inv = await client.createInvite(chief, { label: `  gymnasium\u0000 buddy ☕ ${'x'.repeat(60)}` });
  assert.equal(inv.label, `gymnasium  buddy ☕ ${'x'.repeat(21)}`, 'control characters out, 40 characters at most');
  assert.equal((await client.listInvites(chief)).invites.find((i) => i.id === inv.id).label, inv.label);
  const hana = await deriveIdentity('hana-zulu', phrase('hana'));
  await client.enroll(hana, { invite: inv.code });
  const seenByChief = (await client.whoami(chief)).contacts.find((c) => c.codename === 'hana-zulu');
  assert.equal(seenByChief.hint, inv.label);
  // the invited person is never shown it, and gets none for the person who invited them
  const hanaSees = await client.whoami(hana);
  assert.equal(JSON.stringify(hanaSees).includes('gymnasium'), false);
  assert.equal(hanaSees.contacts.find((c) => c.codename === names.chief).hint, undefined);
  // an organizer's hint is shown to the admin the same way
  const org = await client.createInvite(chief, { grant: 'handler', label: accents });
  const olaf = await deriveIdentity('olaf-zulu', phrase('olaf'));
  await client.enroll(olaf, { invite: org.code });
  assert.equal((await client.whoami(chief)).members.find((m) => m.codename === 'olaf-zulu').hint, accents);
  assert.equal(JSON.stringify(await client.whoami(olaf)).includes('é'), false);
  // a hint made of half characters, or cut through one, is tidied rather than stored as it came
  const lone = await client.createInvite(chief, { label: '\ud83d'.repeat(40) });
  assert.equal(lone.label, null);
  const cut = await client.createInvite(chief, { label: `${'a'.repeat(39)}😀` });
  assert.equal(cut.label, 'a'.repeat(39), 'never cut through the middle of a character');
  const wide = await client.createInvite(chief, { label: '好'.repeat(60) });
  assert.equal(wide.label, '好'.repeat(40));
  assert.equal(new Set([...backend._tables.invites.values()].map((row) => row.sealed.length)).size, 1);
  for (const i of [lone, cut, wide]) await client.revokeInvite(chief, i.id);
  // no hint asked for, none kept
  const plain = await client.createInvite(hana);
  const ivy = await deriveIdentity('ivy-zulu', phrase('ivy'));
  await client.enroll(ivy, { invite: plain.code });
  assert.equal('hint' in (await client.whoami(hana)).contacts.find((c) => c.codename === 'ivy-zulu'), false);
  // stored like everything else: unreadable, and no longer for having accents or emoji in it
  assert.equal(new Set([...backend._tables.channels.values()].map((row) => row.sealed.length)).size, 1);
  const dump = Object.values(backend._tables).flatMap((t) => [...t.values()]).flatMap((row) => Object.values(row)).join(' ');
  // (words long enough not to turn up by chance in thousands of characters of sealed text)
  for (const leak of ['gymnasium', 'buddy ☕', 'ééé']) assert.equal(dump.includes(leak), false, `database dump leaks ${leak}`);

  // places: three in all, open invitations included
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 1 });
  await client.createInvite(hana, { label: 'never used' });
  await client.createInvite(hana);
  await rejects(client.createInvite(hana), 429, 'circle_full');
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 3 });
  // an invitation can be asked about by whoever holds its code, before they fill in anything
  const openOne = (await client.listInvites(hana)).invites[0];
  const never = await client.createInvite(chief);
  const asked = await client.checkInvite(never.code);
  assert.deepEqual(asked, { valid: true, expires_at: never.expires_at });
  assert.equal(Date.parse(never.expires_at) - clock, 24 * 3600e3, 'an invitation lasts a day');
  const rowsBefore = JSON.stringify(Object.values(backend._tables).map((t) => [...t.values()]));
  await rejects(client.checkInvite(inv.code), 403, 'invalid_invite'); // used
  await rejects(client.checkInvite(founderInvite), 403, 'invalid_invite'); // the station has its admin
  await rejects(client.checkInvite(randomToken(18)), 403, 'invalid_invite'); // made up
  await rejects(client.checkInvite('short'), 403, 'invalid_invite');
  await rejects(client.checkInvite(openOne.id), 403, 'invalid_invite'); // an invitation's id is not its code
  await client.checkInvite(never.code);
  assert.equal(JSON.stringify(Object.values(backend._tables).map((t) => [...t.values()])), rowsBefore, 'asking counts nothing and changes nothing');
  const plainPost = await handler(new Request('http://station.test/api/v1/invites/check', { method: 'POST', body: JSON.stringify({ invite: never.code }) }));
  assert.equal(plainPost.status, 409, 'not looked at unless it comes wrapped: not from a page on another site');
  await client.revokeInvite(chief, never.id);
  await rejects(client.checkInvite(never.code), 403, 'invalid_invite'); // cancelled
  // a day on, the two unused invitations have expired: their places are free again and they are gone from the database
  const lastMinute = await client.createInvite(chief);
  tick(24 * 3600e3 - 60e3);
  assert.equal((await client.checkInvite(lastMinute.code)).valid, true);
  tick(2 * 60e3);
  await rejects(client.checkInvite(lastMinute.code), 403, 'invalid_invite'); // expired
  await rejects(client.enroll(await deriveIdentity('late-zulu', phrase('late')), { invite: lastMinute.code }), 403, 'invalid_invite');
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 1 });
  assert.deepEqual((await client.listInvites(hana)).invites, []);
  assert.equal([...backend._tables.invites.values()].filter((row) => row.owner === [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === 'hana-zulu')).length, 0);
  const again = await client.createInvite(hana);
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 2 });
  await client.revokeInvite(hana, again.id);
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 1 }, 'a cancelled one gives its place back at once');

  await purge('hana-zulu', 'ivy-zulu', 'olaf-zulu');
});

test('two accounts connect again with an invitation, and only an invitation for a person does that', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const pk = freshKeys;
  const join = async (inviter, name, opts) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    return who;
  };
  const namesOf = async (who) => (await client.whoami(who)).contacts.map((c) => c.codename);
  const una = await join(chief, 'una-zulu');
  const vic = await join(una, 'vic-zulu');
  const agent = await join(una, 'vex-zulu', { kind: 'agent' });
  const organizer = await join(chief, 'wim-zulu', { grant: 'handler' });
  await client.removeContact(vic, 'una-zulu');
  assert.deepEqual(await namesOf(vic), []);
  assert.equal((await client.whoami(vic)).can_invite, true, 'an account with no contacts is still an account');

  // either may invite the other; the one who opens it is told who it is from before anything changes
  const inv = await client.createInvite(vic, { label: 'una again' });
  assert.deepEqual(await client.openInvite(una, inv.code), { from: 'vic-zulu', expires_at: inv.expires_at });
  assert.deepEqual(await namesOf(una), [names.chief, 'vex-zulu']);
  assert.equal((await client.listInvites(vic)).invites.length, 1, 'looking spends nothing');
  // not the one who made it, not an AI agent, not without the right keys
  await rejects(client.openInvite(vic, inv.code), 409, 'own_invite');
  await rejects(client.acceptInvite(vic, inv.code), 409, 'own_invite');
  await rejects(client.openInvite(agent, inv.code), 403, 'forbidden');
  await rejects(client.acceptInvite(agent, inv.code), 403, 'forbidden');
  await rejects(client.acceptInvite(una, 'not-a-real-invite-code-0000'), 403, 'invalid_invite');
  await rejects(client.acceptInvite(una, founderInvite), 403, 'invalid_invite');
  assert.equal((await raw(una, '/invites/accept', JSON.stringify({ invite: inv.code }), { sig: 'A'.repeat(86) })).status, 401);

  assert.deepEqual(await client.acceptInvite(una, inv.code), { connected: 'vic-zulu' });
  assert.deepEqual(await namesOf(una), [names.chief, 'vex-zulu', 'vic-zulu']);
  const vicView = await client.whoami(vic);
  assert.deepEqual(vicView.contacts.map((c) => [c.codename, c.invited_by_me, c.hint]), [['una-zulu', true, 'una again']]);
  assert.equal((await client.whoami(una)).contacts.find((c) => c.codename === 'vic-zulu').invited_by_me, false, 'this time vic invited una');
  assert.deepEqual(vicView.circle, { max: 3, used: 1 }, 'the invitation became a place taken');
  // spent like any invitation: nobody else gets in with it, as a new account or an old one
  await rejects(client.acceptInvite(organizer, inv.code), 403, 'invalid_invite');
  await rejects(client.enroll(pk('xan-zulu'), { invite: inv.code }), 403, 'invalid_invite');
  await rejects(client.checkInvite(inv.code), 403, 'invalid_invite');
  // and they can write to each other again
  const d = await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'back in touch' });
  assert.equal((await client.readDrop(vic, d.dropId)).plaintext, 'back in touch');
  await client.burnDrop(vic, d.dropId);

  // already connected: refused, and the invitation is not spent on it
  const twice = await client.createInvite(vic);
  await rejects(client.acceptInvite(una, twice.code), 409, 'already_connected');
  await rejects(client.openInvite(una, twice.code), 409, 'already_connected');
  assert.equal((await client.checkInvite(twice.code)).valid, true);
  await client.revokeInvite(vic, twice.id);
  // an invitation that sets up an AI agent or an organizer makes a new account, never a connection to an old one
  const forAgent = await client.createInvite(una, { kind: 'agent' });
  const forOrganizer = await client.createInvite(chief, { grant: 'handler' });
  await rejects(client.acceptInvite(vic, forAgent.code), 409, 'wrong_invite');
  await rejects(client.acceptInvite(vic, forOrganizer.code), 409, 'wrong_invite');
  assert.equal((await client.whoami(vic)).role, 'operative');
  // the admin and an organizer the admin appointed are already tied, though not as contacts
  const fromAdmin = await client.createInvite(chief);
  await rejects(client.acceptInvite(organizer, fromAdmin.code), 409, 'already_connected');
  for (const i of [forOrganizer, fromAdmin]) await client.revokeInvite(chief, i.id);
  // an organizer connects with a plain account like anyone else, and the number of places still holds
  const byOrganizer = await client.createInvite(organizer);
  assert.deepEqual(await client.acceptInvite(vic, byOrganizer.code), { connected: 'wim-zulu' });
  assert.deepEqual(await namesOf(organizer), ['vic-zulu']);
  await client.createInvite(organizer);
  await client.createInvite(organizer);
  await rejects(client.createInvite(organizer), 429, 'circle_full');
  // an invitation that has expired connects nobody
  const stale = await client.createInvite(una);
  tick(24 * 3600e3 + 1000);
  await rejects(client.acceptInvite(organizer, stale.code), 403, 'invalid_invite');

  // a connection deleted while a message is on its way: the message does not survive it
  const realInsert = backend.insertDrop;
  let reached; let release;
  const atInsert = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.insertDrop = async (row) => { backend.insertDrop = realInsert; reached(); await held; return realInsert(row); };
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const sending = fresh().sendDrop(una, { to: 'vic-zulu', plaintext: 'on its way' }).then(() => 'sent', (e) => e.code);
  await atInsert;
  const before = backend._tables.drops.size;
  await fresh().removeContact(vic, 'una-zulu');
  release();
  // (deleting the connection closed the mailbox; the sender's device looked again and found the contact gone)
  assert.equal(await sending, 'no_such_contact');
  assert.equal(backend._tables.drops.size, before, 'nothing was left behind between two accounts that are no longer connected');

  // The mailboxes are closed and emptied by the server in the same step as
  // the connection goes: a device that is cut off right after its request
  // (the page was closed at that moment, say) leaves nothing behind.
  let cut = false;
  const cutOff = () => createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      if (cut) throw new TypeError('offline');
      const res = await overWire(url, init);
      return res;
    },
  });
  await client.acceptInvite(vic, (await client.createInvite(una)).code);
  const strand = await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'left behind' });
  assert.equal((await client.whoami(vic)).waiting.length, 1);
  const [unaOut, unaIn] = [await boxFrom(una, vic), await boxFrom(vic, una, una)];
  const leaving = cutOff();
  await leaving.whoami(una);
  const realRemove = backend.removeChannel;
  backend.removeChannel = async (...args) => { const done = await realRemove(...args); cut = true; return done; };
  await leaving.removeContact(una, 'vic-zulu').catch(() => {});
  backend.removeChannel = realRemove;
  cut = false;
  await rejects(client.removeContact(una, 'vic-zulu'), 404, 'no_such_contact');
  assert.equal(backend._tables.drops.size, before, 'emptied in the same step');
  for (const box of [unaOut, unaIn]) await rejects(boxAsk(box, '/box/create', { stamp: await stampFor(una) }), 410, 'box_closed');
  assert.equal((await client.whoami(vic)).waiting.length, 0);
  await rejects(client.readDrop(vic, strand.dropId), 404, 'not_found');
  // Only someone who holds a mailbox can have it closed along with their own request: one made up, or signed for another request, is refused and nothing changes
  await client.acceptInvite(vic, (await client.createInvite(una)).code);
  await client.whoami(una); await client.whoami(vic);
  const live = await boxFrom(una, vic);
  const stranger = boxKeys(newTie(), 'una-zulu', 'vic-zulu');
  const forged = { ...closeList('/contacts/remove', [live]), sigs: closeList('/contacts/remove', [stranger]).sigs };
  assert.equal((await raw(una, '/contacts/remove', JSON.stringify({ codename: 'vic-zulu', close: forged }))).status, 401, 'a signature by another key');
  assert.equal((await raw(una, '/contacts/remove', JSON.stringify({ codename: 'vic-zulu', close: closeList('/account/deactivate', [live]) }))).status, 401, 'a list signed for another request');
  assert.equal((await raw(una, '/contacts/remove', JSON.stringify({ codename: 'vic-zulu', close: { ...closeList('/contacts/remove', [live]), ts: String(clock - 5 * 60e3) } }))).status, 401, 'an old list');
  assert.ok((await namesOf(una)).includes('vic-zulu'), 'a refused request deleted nothing');
  await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'still open' }).then((d) => client.recallDrop(una, d.dropId)).then(() => client.receipts(una)).then((r) => Promise.all(r.sent.map((d) => client.shredReceipt(una, d.drop_id))));
  await client.removeContact(una, 'vic-zulu');
  // ...and nothing that comes back when the two connect again: a new connection has a new secret and new mailboxes
  await client.acceptInvite(vic, (await client.createInvite(una)).code);
  const older = await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'older still' });
  const firstTie = (await tiesOf(una))['vic-zulu'];
  // (a deletion that names no mailboxes, as from a device that could not read its contact list, leaves the cleaning to the next look)
  assert.equal((await client.whoami(vic)).waiting.length, 1);
  await client.call(vic, '/contacts/remove', { codename: 'una-zulu' });
  await client.acceptInvite(una, (await client.createInvite(vic)).code);
  assert.equal(backend._tables.drops.size, before + 1);
  assert.equal((await client.whoami(vic)).waiting.length, 0, 'a new connection starts with nothing waiting');
  assert.equal(backend._tables.drops.size, before);
  await rejects(client.readDrop(vic, older.dropId), 404, 'not_found');
  await client.whoami(una);
  assert.notEqual((await tiesOf(una))['vic-zulu'], firstTie);
  assert.equal((await tiesOf(una))['vic-zulu'], (await tiesOf(vic))['una-zulu']);
  // a message across a tie that stands still opens
  const kept = await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'una again' });
  assert.equal((await client.readDrop(vic, kept.dropId)).plaintext, 'una again');
  await client.burnDrop(vic, kept.dropId);

  await purge('una-zulu', 'vic-zulu', 'vex-zulu', 'wim-zulu');
  assert.equal(backend._tables.invites.size, 0);
  assert.equal(leaked(['zulu', 'linked', 'una again']), undefined);
  tick(16 * 60e3);
});

test('deactivating an account takes it off every list and touches nobody else; the same person can reactivate it', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = freshKeys;
  const join = async (inviter, name, opts) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    return who;
  };
  const namesOf = async (who) => (await client.whoami(who)).contacts.map((c) => c.codename);
  // the longest username there is, so the record is as long as records get
  const mid = 'mid'.padEnd(24, '-zulu');
  const top = await join(chief, 'top-zulu');
  const middle = await join(top, mid);
  const low = await join(middle, 'low-zulu');
  const lower = await join(low, 'lower-zulu');
  const helper = await join(middle, 'helper-zulu', { kind: 'agent' });
  const lowHelper = await join(low, 'lowbot-zulu', { kind: 'agent' });
  const open = await client.createInvite(middle);
  const lowOpen = await client.createInvite(low);
  const toMid = await client.sendDrop(top, { to: mid, plaintext: 'to the middle' });
  const fromMid = await client.sendDrop(middle, { to: 'low-zulu', plaintext: 'from the middle' });
  const apart = await client.sendDrop(low, { to: 'lower-zulu', plaintext: 'nothing to do with the middle' });
  const accounts = backend._tables.operatives.size;

  // (the device that deactivates empties the mailboxes it shares: the server cannot tell which those are)
  assert.deepEqual(await client.deactivate(middle), { codename: mid, deactivated: true });
  assert.deepEqual([storedDrop(toMid.dropId), storedDrop(fromMid.dropId)], [null, null]);
  // gone from every list it was on, with its messages, its open invitation and the AI agent it set up
  assert.deepEqual(await namesOf(top), [names.chief]);
  assert.deepEqual(await namesOf(low), ['lowbot-zulu', 'lower-zulu']);
  assert.deepEqual([storedDrop(toMid.dropId), storedDrop(fromMid.dropId)], [null, null]);
  assert.equal((await client.receipts(top)).sent.length, 0);
  assert.deepEqual((await client.whoami(low)).waiting, []);
  await rejects(client.enroll(pk('late-zulu'), { invite: open.code }), 403, 'invalid_invite');
  await rejects(client.acceptInvite(top, open.code), 403, 'invalid_invite');
  await rejects(client.whoami(helper), 401, 'unauthorized');
  assert.equal(idOf('helper-zulu'), undefined);
  assert.equal(backend._tables.operatives.size, accounts - 1, 'the agent it set up is the only account deleted');
  // nobody else lost anything: the people it invited, the people they invited, their agents, messages and invitations
  for (const who of [top, low, lower, lowHelper]) assert.equal((await client.whoami(who)).codename, who.codename);
  assert.equal((await client.whoami(low)).can_invite, true);
  assert.equal((await client.checkInvite(lowOpen.code)).valid, true);
  assert.equal((await client.readDrop(lower, apart.dropId)).plaintext, 'nothing to do with the middle');
  await client.burnDrop(lower, apart.dropId);
  const viaAgent = await client.sendDrop(low, { to: 'lowbot-zulu', plaintext: 'agent of someone else' });
  assert.equal((await client.readDrop(lowHelper, viaAgent.dropId)).plaintext, 'agent of someone else');
  await client.burnDrop(lowHelper, viaAgent.dropId);
  // nobody can write to it, look it up or connect with it
  await rejects(client.sendDrop(top, { to: mid, plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.removeContact(top, mid), 404, 'no_such_contact');

  // the account itself is told it is deactivated, by the right keys only, and may do nothing else
  assert.deepEqual(Object.keys(await client.call(middle, '/whoami', { gen: GENERATION })).sort(), ['codename', 'deactivated', 'kind', 'server_time']);
  const dormantView = await client.whoami(middle);
  assert.deepEqual([dormantView.deactivated, dormantView.contacts, dormantView.waiting], [true, [], []]);
  for (const [route, body] of [['/invites/create', {}], ['/invites/list', {}], ['/stamps/issue', {}], ['/book/put', {}], ['/book/key', {}], ['/contacts/handover', { to: 'top-zulu' }],
    ['/contacts/remove', { codename: 'top-zulu' }], ['/invites/accept', { invite: lowOpen.code }], ['/invites/open', { invite: lowOpen.code }], ['/pin/eval-own', {}]]) {
    await rejects(client.call(middle, route, body), 403, 'deactivated');
  }
  const spare = pk('spare-zulu');
  await rejects(client.rotateKeys(middle, spare), 403, 'deactivated');
  const wrongKeys = { ...pk(mid) };
  await rejects(client.whoami(wrongKeys), 401, 'unauthorized'); // a stranger cannot tell a deactivated account from none
  await rejects(client.call(wrongKeys, '/account/reactivate'), 401, 'unauthorized');
  tick(16 * 60e3);
  // the username stays taken
  await rejects(client.enroll(pk(mid), { invite: (await client.createInvite(top)).code }), 409, 'codename_taken');
  // in the database it is a row like any other
  assert.equal(storedOperative(idOf(mid)).off, true);
  assert.equal(new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length)).size, 1, 'a deactivated account seals to the same length as any other');
  assert.equal(leaked(['zulu', 'deactivated', 'off']), undefined);
  // asking again changes nothing
  assert.deepEqual(await client.deactivate(middle), { codename: mid, deactivated: true });

  // reactivating: the same keys, the same username, and nobody on the list until someone sends an invitation
  assert.deepEqual(await client.call(middle, '/account/reactivate'), { codename: mid, reactivated: true });
  const back = await client.whoami(middle);
  assert.deepEqual([back.deactivated, back.contacts, back.waiting, back.can_invite], [undefined, [], [], true]);
  assert.deepEqual(back.circle, { max: 3, used: 0 });
  assert.equal(storedOperative(idOf(mid)).off, undefined);
  assert.deepEqual(await namesOf(top), [names.chief], 'earlier connections do not come back by themselves');
  assert.deepEqual(await client.call(middle, '/account/reactivate'), { codename: mid, reactivated: true });
  assert.deepEqual(await client.acceptInvite(middle, lowOpen.code), { connected: 'low-zulu' });
  assert.deepEqual(await namesOf(middle), ['low-zulu']);
  const hello = await client.sendDrop(middle, { to: 'low-zulu', plaintext: 'back again' });
  assert.equal((await client.readDrop(low, hello.dropId)).plaintext, 'back again');
  await client.burnDrop(low, hello.dropId);

  // someone joining, or connecting, with its invitation just as it deactivates does not end up tied to it
  const racing = await client.createInvite(middle);
  const realInsert = backend.insertChannel;
  let reached; let release;
  const atTie = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.insertChannel = async (...args) => { backend.insertChannel = realInsert; reached(); await held; return realInsert(...args); };
  const joining = fresh().enroll(pk('racer-zulu'), { invite: racing.code }).then(() => 'joined', (e) => e.code);
  await atTie;
  await fresh().deactivate(middle);
  release();
  assert.equal(await joining, 'invalid_invite');
  assert.equal(idOf('racer-zulu'), undefined);
  await client.call(middle, '/account/reactivate');
  const racing2 = await client.createInvite(middle);
  let reached2; let release2;
  const atTie2 = new Promise((r) => { reached2 = r; });
  const held2 = new Promise((r) => { release2 = r; });
  backend.insertChannel = async (...args) => { backend.insertChannel = realInsert; reached2(); await held2; return realInsert(...args); };
  const connecting = fresh().acceptInvite(top, racing2.code).then(() => 'connected', (e) => e.code);
  await atTie2;
  await fresh().deactivate(middle);
  release2();
  assert.equal(await connecting, 'invalid_invite');
  assert.deepEqual(await namesOf(top), [names.chief]);
  assert.equal([...backend._tables.channels.values()].filter((c) => [c.a, c.b].includes(idOf(mid))).length, 0, 'a deactivated account is tied to nobody');

  // a deactivation that fails half way leaves the account deactivated; asking again, or coming back, finishes it
  await client.call(middle, '/account/reactivate');
  await client.acceptInvite(middle, (await client.createInvite(top)).code);
  // (its record is made to look like one from before: two more fields that nothing reads. The mark must not make it seal any longer.)
  const midRow = backend._tables.operatives.get(idOf(mid));
  const { id: _midId, ...midRecord } = { ...storedOperative(idOf(mid)) };
  midRow.sealed = vault.seal('operative', idOf(mid), { ...midRecord, phone_e164: null, created_at: '2026-11-01T10:00:00.000Z' });
  const leftover = await client.sendDrop(middle, { to: 'top-zulu', plaintext: 'from an account about to go' });
  const realClear = backend.removeChannelsOf;
  backend.removeChannelsOf = async () => { backend.removeChannelsOf = realClear; throw new Error('database hiccup'); };
  await rejects(client.deactivate(middle), 500);
  assert.equal((await client.whoami(middle)).deactivated, true);
  assert.equal(new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length)).size, 1, 'an older record seals to the same length when deactivated');
  // (the device emptied its mailboxes although the deactivation reported a failure: the account was off every list by then)
  assert.equal(storedDrop(leftover.dropId), null);
  await rejects(client.readDrop(top, leftover.dropId), 404, 'not_found');
  assert.deepEqual(await namesOf(top), [names.chief], 'already off every list, even with its tie still on file');
  await rejects(client.sendDrop(top, { to: mid, plaintext: 'x' }), 404, 'no_such_contact');
  await client.call(middle, '/account/reactivate');
  assert.deepEqual(await namesOf(middle), [], 'what the failed deactivation left behind did not come back with the account');
  assert.deepEqual(await namesOf(top), [names.chief]);

  await purge('top-zulu', mid, 'low-zulu', 'lower-zulu', 'lowbot-zulu');
  assert.equal(backend._tables.invites.size, 0);
  tick(16 * 60e3);

  // the admin can deactivate too: every other account carries on, and the admin comes back as the admin
  const organizer = await join(chief, 'org-zulu', { grant: 'handler' });
  const member = await join(organizer, 'member-zulu');
  const everyone = backend._tables.operatives.size;
  await client.deactivate(chief);
  assert.equal(backend._tables.operatives.size, everyone);
  assert.deepEqual(await namesOf(organizer), ['member-zulu']);
  assert.deepEqual(await namesOf(member), ['org-zulu']);
  assert.equal((await client.whoami(organizer)).can_invite, true);
  await rejects(client.enroll(pk('usurper-zulu'), { invite: founderInvite }), 403, 'invalid_invite');
  await client.call(chief, '/account/reactivate');
  const chiefBack = await client.whoami(chief);
  assert.deepEqual([chiefBack.role, chiefBack.contacts, chiefBack.members], ['admin', [], []]);
  await purge('org-zulu', 'member-zulu');
});

test('mailboxes close in the same step as what ends them, closing on its own costs a stamp, and a closed mailbox between two who are still connected mends itself', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const rowsBefore = new Set(backend._tables.drops.keys());
  const join = async (inviter, name) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    return who;
  };
  const post = async (route, payload) => {
    const res = await overWire(`http://station.test/api/v1${route}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
    return [res.status, (await res.json()).error];
  };
  let ada = await join(chief, 'ada-zulu');
  const bea = await join(ada, 'bea-zulu');
  const cy = await join(ada, 'cy-zulu');
  for (const who of [ada, bea, cy, ada]) await client.whoami(who);
  const closed = async (box, by) => rejects(boxAsk(box, '/box/create', { stamp: await stampFor(by) }), 410, 'box_closed');

  // --- closing on its own: anyone can make up a mailbox, so it costs a stamp, and only an account gets stamps
  const madeUp = [boxKeys(newTie(), 'x-zulu', 'y-zulu'), boxKeys(newTie(), 'x-zulu', 'y-zulu')];
  let notes = backend._tables.marks.size;
  await rejects(boxClear(madeUp, 'gone'), 403, 'bad_stamp');
  await rejects(boxClear(madeUp, 'gone', 'not-a-stamp'), 403, 'bad_stamp');
  assert.equal(backend._tables.marks.size, notes, 'a stranger leaves nothing behind');
  const stamp = await stampFor(bea);
  notes = backend._tables.marks.size;
  // (each mailbox signs the list itself; a signature by another, or made for another request, does not count)
  const good = closeList('/box/clear', madeUp, 'gone\n');
  assert.deepEqual(await post('/box/clear', { ...good, sigs: [good.sigs[1], good.sigs[0]], how: 'gone', stamp }), [401, 'unauthorized']);
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/list', madeUp, ''), how: 'gone', stamp }), [401, 'unauthorized']);
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/clear', madeUp, 'keys_changed\n'), how: 'gone', stamp }), [401, 'unauthorized']);
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/clear', [...madeUp, madeUp[0]], 'gone\n'), how: 'gone', stamp }), [400, 'bad_request']);
  assert.equal(backend._tables.marks.size, notes, 'a refused request used no stamp and closed nothing');
  assert.deepEqual(await boxClear(madeUp, 'gone', stamp), { cleared: true });
  assert.equal(backend._tables.marks.size, notes + 3, 'one note for each mailbox, and one for the stamp');
  await rejects(boxClear([boxKeys(newTie(), 'x-zulu', 'y-zulu')], 'gone', stamp), 403, 'bad_stamp');
  // a request about several mailboxes is answered once
  const look = closeList('/box/list', madeUp, '');
  assert.equal((await post('/box/list', look))[0], 200);
  assert.deepEqual(await post('/box/list', look), [401, 'replayed']);
  assert.equal(new Set([...backend._tables.marks.values()].map((row) => row.sealed.length)).size, 1);

  // --- a key change closes the old mailboxes in the same step: a device cut off the moment the server has the new keys leaves none open
  const toAda = await client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'for the old keys' });
  const staleContacts = (await client.whoami(bea)).contacts;
  const oldBoxes = [await boxFrom(bea, ada), await boxFrom(ada, bea), await boxFrom(cy, ada), await boxFrom(ada, cy)];
  let cut = false;
  const cutOff = createClient({ baseUrl: 'http://station.test', transport: async (url, init) => { if (cut) throw new TypeError('offline'); return overWire(url, init); } });
  await cutOff.whoami(ada);
  let next = freshKeys('ada-zulu');
  const realUpdate = backend.updateOperative;
  backend.updateOperative = async (...args) => { const done = await realUpdate(...args); backend.updateOperative = realUpdate; cut = true; return done; };
  assert.deepEqual(await cutOff.rotateKeys(ada, next), { codename: 'ada-zulu', rotated: true, destroyed: 1 });
  cut = false;
  for (const box of oldBoxes) await closed(box, bea);
  assert.deepEqual([storedDrop(toAda.dropId).burn_method, storedDrop(toAda.dropId).body], ['keys_changed', null]);
  // (whoever kept the old keys and the old list can still list the old mailbox, and finds nothing to open in it)
  await rejects(boxAsk(oldBoxes[0], '/box/open', { drop_id: toAda.dropId, format: 'D3D2' }), 410, 'burned');
  await rejects(client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'to keys that are gone', contacts: staleContacts }), 409, 'stale_contact');
  ada = next;
  // the first look with the new keys leaves every contact a new secret; then both can write again
  await client.whoami(ada);
  const again = await client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'for the new keys' });
  assert.equal((await client.readDrop(ada, again.dropId)).plaintext, 'for the new keys');
  await client.burnDrop(ada, again.dropId);

  // --- a key change that does not know every secret a contact has left is refused, and the device looks again first
  next = freshKeys('ada-zulu');
  const ts = String(clock);
  const rotation = (o) => JSON.stringify({ ...publicIdentity(next), ts, proof: signRotation(next, { station, ts }), book_key: newBookKey(next).wrapped, ...o });
  const none = await raw(ada, '/identity/rotate', rotation({ ties: [] }));
  assert.deepEqual([none.status, (await none.json()).error], [409, 'ties_changed']);
  assert.equal((await raw(ada, '/identity/rotate', rotation({ ties: 'all' }))).status, 400);
  assert.equal((await client.whoami(ada)).codename, 'ada-zulu', 'nothing changed');
  // (for a minute after such a refusal nobody can leave this account another secret, so its next try goes through)
  const adaSeenByCy = (await client.whoami(cy)).contacts.find((c) => c.codename === 'ada-zulu');
  const held = newTie();
  const leave = () => client.call(cy, '/contacts/handover', { to: 'ada-zulu', mark: tieMark(held), sealed: sealTie(held, cy, adaSeenByCy), over: tieMark(tiesOfCy['ada-zulu']) });
  const tiesOfCy = await tiesOf(cy);
  await rejects(leave(), 409, 'conflict');
  tick(61e3);
  // (a contact leaves a new secret between this device's look and its request: the request is refused, the device takes the new secret over, and the mailboxes made from it are closed with the rest)
  await client.whoami(cy);
  const late = newTie();
  let slipped = false;
  const slow = createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      if (String(url).endsWith('/identity/rotate') && !slipped) {
        slipped = true;
        const adaAsSeen = (await client.whoami(cy)).contacts.find((c) => c.codename === 'ada-zulu');
        await client.call(cy, '/contacts/handover', { to: 'ada-zulu', mark: tieMark(late), sealed: sealTie(late, cy, adaAsSeen), over: tieMark((await tiesOf(cy))['ada-zulu']) });
      }
      return overWire(url, init);
    },
  });
  assert.equal((await slow.rotateKeys(ada, next)).rotated, true);
  assert.equal(slipped, true);
  ada = next;
  tick(61e3);
  await closed(boxKeys(late, 'cy-zulu', 'ada-zulu'), cy);
  await closed(boxKeys(late, 'ada-zulu', 'cy-zulu'), cy);
  for (const who of [ada, bea, cy, ada]) await client.whoami(who);
  assert.equal((await tiesOf(ada))['cy-zulu'], (await tiesOf(cy))['ada-zulu']);
  assert.notEqual((await tiesOf(cy))['ada-zulu'], late);

  // --- a mailbox closed between two who are still connected, with the same keys: the next message makes a new secret and goes through
  const before = (await tiesOf(ada))['bea-zulu'];
  await boxClear([await boxFrom(ada, bea)], 'gone', await stampFor(bea));
  const mended = await client.sendDrop(ada, { to: 'bea-zulu', plaintext: 'through a new mailbox' });
  assert.notEqual((await tiesOf(ada))['bea-zulu'], before);
  assert.equal((await client.readDrop(bea, mended.dropId)).plaintext, 'through a new mailbox');
  await client.burnDrop(bea, mended.dropId);
  assert.equal((await tiesOf(bea))['ada-zulu'], (await tiesOf(ada))['bea-zulu']);
  assert.deepEqual((await bookOf(ada)).was.map((w) => w[0]), ['bea-zulu'], 'the replaced one is remembered for a day');

  // --- one contact replacing the shared secret over and over pushes out only their own remembered mailbox, nobody else's
  for (let i = 0; i < 5; i++) {
    await boxClear([await boxFrom(cy, ada)], 'gone', await stampFor(cy));
    const d = await client.sendDrop(cy, { to: 'ada-zulu', plaintext: `round ${i}` });
    await client.whoami(ada);
    await client.recallDrop(cy, d.dropId);
  }
  assert.deepEqual((await bookOf(ada)).was.map((w) => w[0]).sort(), ['bea-zulu', 'cy-zulu']);
  assert.equal((await tiesOf(ada))['cy-zulu'], (await tiesOf(cy))['ada-zulu']);
  // ... and only a few times a day: each replacement makes the other side's device do work, so one side of a connection gets six
  const adaNow = (await client.whoami(cy)).contacts.find((c) => c.codename === 'ada-zulu');
  const seventh = newTie();
  await rejects(client.call(cy, '/contacts/handover', { to: 'ada-zulu', mark: tieMark(seventh), sealed: sealTie(seventh, cy, adaNow), over: tieMark((await tiesOf(cy))['ada-zulu']) }), 429, 'too_many');
  // (the other side has its own count)
  const fromAda = newTie();
  const cyNow = (await client.whoami(ada)).contacts.find((c) => c.codename === 'cy-zulu');
  assert.equal((await client.call(ada, '/contacts/handover', { to: 'cy-zulu', mark: tieMark(fromAda), sealed: sealTie(fromAda, ada, cyNow), over: tieMark((await tiesOf(ada))['cy-zulu']) })).stored, true);
  // what that cost the one on the receiving end: nothing, where the old mailboxes held nothing unread
  const spentBefore = backend._tables.marks.size;
  await client.whoami(cy);
  assert.equal(backend._tables.marks.size, spentBefore, 'taking over a new secret closes nothing and uses no stamp when nothing unread is left behind');

  // --- closing along with an account's own request: as many mailboxes as the account shares, a few times a day, however they are made up
  const invented = (n) => Array.from({ length: n }, () => boxKeys(newTie(), 'x-zulu', 'y-zulu'));
  const deactivateWith = async (n) => {
    const res = await raw(bea, '/account/deactivate', JSON.stringify({ close: closeList('/account/deactivate', invented(n)) }));
    return [res.status, (await res.json()).error];
  };
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/clear', invented(9), 'gone\n'), how: 'gone', stamp: await stampFor(bea) }), [400, 'bad_request'], 'one stamp closes a few mailboxes, not a hundred');
  const notesBefore = backend._tables.marks.size;
  assert.deepEqual(await deactivateWith(11), [400, 'bad_request'], 'bea has one contact: ten mailboxes at most');
  assert.equal(backend._tables.marks.size, notesBefore);
  assert.equal((await deactivateWith(10))[0], 200);
  assert.deepEqual(await deactivateWith(9), [400, 'bad_request'], 'and with no contacts left, eight');
  const rounds = [];
  for (let i = 0; i < 8; i++) rounds.push((await deactivateWith(8))[0]);
  assert.deepEqual(rounds, [200, 200, 200, 200, 429, 429, 429, 429], 'six rounds a day in all');
  assert.ok(backend._tables.marks.size - notesBefore <= 10 + 4 * 8 + 1);

  await purge('ada-zulu', 'bea-zulu', 'cy-zulu');
  for (const key of [...backend._tables.drops.keys()]) if (!rowsBefore.has(key)) backend._tables.drops.delete(key);
  assert.equal(leaked(['zulu', 'for the new keys', 'closed']), undefined);
  tick(16 * 60e3);
});

test('the database host is never sent a mailbox in a request address, which it logs', async () => {
  const seen = [];
  const db = createSupabaseBackend({
    url: 'https://db.test',
    serviceKey: 'k',
    fetchImpl: async (url, init) => {
      seen.push({ url: String(url), method: init.method, body: init.body ?? '' });
      // (one row, then an empty page: the lookup asks until a page comes back empty)
      const rows = String(url).includes('offset=0') ? [{ id_ix: 'row-one', box: 'BOX-ONE', rev: 0, sealed: 's' }] : [];
      return new Response(JSON.stringify(init.method === 'POST' && String(url).includes('/rpc/drops_in_boxes') ? rows : []), { status: 200 });
    },
  });
  const boxes = Array.from({ length: 45 }, (_, i) => `BOX-${i}-${randomToken(8)}`);
  assert.equal((await db.dropsByBoxes(boxes)).length, 2, 'asked in portions, each to the last page');
  await db.removeDropsOfBox(boxes[0]);
  await db.insertDrop({ id_ix: 'row-two', box: boxes[1], rev: 0, sealed: 's' });
  // (nor a message's index or a note's: the same value asked for by two accounts would connect them there)
  const names = ['DROP-INDEX-ONE', 'NOTE-INDEX-ONE'];
  await db.getDrop(names[0]); await db.casDrop(names[0], 0, 's2'); await db.removeDrop(names[0], 1);
  await db.insertMark({ ix: names[1], sealed: 's' }); await db.getMark(names[1]); await db.updateMark(names[1], 's3', 's'); await db.removeMark(names[1]);
  assert.ok(seen.length >= 13);
  for (const call of seen) {
    for (const value of [...boxes, ...names]) assert.equal(call.url.includes(value), false, `a mailbox, message or note in ${call.url.split('?')[0]}`);
    assert.equal(/[?&](box|id_ix|ix)=/.test(call.url), false);
  }
  assert.ok(seen.some((call) => call.body.includes(boxes[0])), 'it goes in the body, which is not logged');
});

test('post-quantum: every message needs both locks, older accounts get their key once, and a swapped key shows', { skip: remote && 'local only' }, async () => {
  const pk = freshKeys;
  const join = async (inviter, name, opts) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    return who;
  };
  const pub = (who) => publicIdentity(who);

  // the third key comes from the same passphrase, and the first two are what they always were
  const made = await deriveIdentity('pq-zulu', phrase('pq'));
  const before = await scryptAsync(new TextEncoder().encode(phrase('pq')), new TextEncoder().encode('d3dr0p/v1/identity/pq-zulu'), { N: 2 ** 16, r: 8, p: 1, dkLen: 64 });
  assert.deepEqual(made.encPriv, before.slice(0, 32), 'the encryption key did not change when the third key was added');
  assert.deepEqual(made.sigPriv, before.slice(32, 64), 'nor did the signing key');
  assert.deepEqual([made.kemPub.length, made.kemPriv.length], [1568, 3168], 'ML-KEM-1024');
  assert.deepEqual((await deriveIdentity('pq-zulu', phrase('pq'))).kemPub, made.kemPub, 'the same passphrase gives the same post-quantum key');
  assert.notDeepEqual((await deriveIdentity('pq-zulu', phrase('qp'))).kemPub, made.kemPub);
  const gone = await deriveIdentity('pq-zulu', phrase('pq'));
  wipeIdentity(gone);
  assert.ok(gone.kemPriv.every((b) => b === 0), 'wiping clears the post-quantum private key too');

  // what counts as a post-quantum public key
  const good = b64u(made.kemPub);
  assert.equal(isSoundKemPub(good), true);
  const outOfRange = Uint8Array.from(made.kemPub); outOfRange.fill(0xff, 0, 3); // a number above the modulus
  for (const bad of [undefined, null, 7, '', good.slice(0, -1), `${good}A`, `${good.slice(0, -1)}=`, b64u(outOfRange), b64u(made.kemPub.slice(0, 1184)), [good], { toString: () => good }]) {
    assert.equal(isSoundKemPub(bad), false, String(bad).slice(0, 20));
  }

  // a message opens only with both of the reader's private keys: either one alone is not enough
  const [ann, ben] = [pk('ann-zulu'), pk('ben-zulu')];
  const frag = b64u(randomBytes(32));
  const env = sealDrop({ plaintext: 'both locks', dropId: 'ABCDEFGHJK', fragmentB64: frag, sender: ann, recipient: pub(ben) });
  assert.equal(openDrop({ envelope: env, fragmentB64: frag, recipient: ben, sender: pub(ann) }), 'both locks');
  const other = pk('ben-zulu');
  const open = (recipient) => openDrop({ envelope: env, fragmentB64: frag, recipient, sender: pub(ann) });
  assert.throws(() => open({ ...ben, kemPriv: other.kemPriv, kemPub: other.kemPub }), /would not open/, 'the right X25519 key with another post-quantum key');
  assert.throws(() => open({ ...ben, kemPriv: other.kemPriv }), /would not open/);
  assert.throws(() => open({ ...ben, kemPub: other.kemPub }), /would not open/, 'the key is tied to the reader\'s post-quantum public key as well');
  assert.throws(() => open({ ...ben, encPriv: other.encPriv, encPub: other.encPub }), /would not open/, 'the right post-quantum key with another X25519 key');
  const { kemCt } = parseEnvelope(env);
  assert.equal(kemCt.length, 1568);
  // the post-quantum part of one message does not fit another, even between the same two people
  const env2 = sealDrop({ plaintext: 'both locks', dropId: 'ABCDEFGHJK', fragmentB64: frag, sender: ann, recipient: pub(ben) });
  const [a1, a2] = [unb64u(env.split('.')[2]), unb64u(env2.split('.')[2])];
  const mixed = `D3D2.ABCDEFGHJK.${b64u(new Uint8Array([...a1.slice(0, 32), ...a2.slice(32, 1600), ...a1.slice(1600)]))}`;
  assert.throws(() => openDrop({ envelope: mixed, fragmentB64: frag, recipient: ben, sender: pub(ann) }), /would not open/);
  // nobody can be written to without one
  assert.throws(() => sealDrop({ plaintext: 'x', dropId: 'ABCDEFGHJK', fragmentB64: frag, sender: ann, recipient: { ...pub(ben), kem_pub: null } }), /no post-quantum key on file/);
  assert.throws(() => sealDrop({ plaintext: 'x', dropId: 'ABCDEFGHJK', fragmentB64: frag, sender: ann, recipient: { ...pub(ben), kem_pub: b64u(outOfRange) } }), /no post-quantum key on file/);

  // the security code covers all three keys
  const three = keyFingerprint(pub(ann).enc_pub, pub(ann).sig_pub, pub(ann).kem_pub);
  assert.notEqual(three, keyFingerprint(pub(ann).enc_pub, pub(ann).sig_pub));
  assert.notEqual(three, keyFingerprint(pub(ann).enc_pub, pub(ann).sig_pub, pub(ben).kem_pub));

  // signing up and changing keys take all three
  const inv = await client.createInvite(chief);
  const newbie = pk('pia-zulu');
  const { kem_pub: _k, ...twoKeys } = pub(newbie);
  await rejects(client.call(newbie, '/enroll', { invite: inv.code, ...twoKeys }), 400, 'needs_update');
  await rejects(client.call(newbie, '/enroll', { invite: inv.code, ...twoKeys, kem_pub: b64u(outOfRange) }), 400, 'needs_update');
  await client.enroll(newbie, { invite: inv.code });
  assert.equal((await client.whoami(newbie)).kem_pub, pub(newbie).kem_pub);
  assert.equal((await client.whoami(chief)).contacts.find((c) => c.codename === 'pia-zulu').fingerprint, keyFingerprint(pub(newbie).enc_pub, pub(newbie).sig_pub, pub(newbie).kem_pub));
  const next = pk('pia-zulu');
  const ts = String(clock);
  const proof = signRotation(next, { station, ts });
  const book_key = newBookKey(next).wrapped;
  await rejects(client.call(newbie, '/identity/rotate', { ...pub(next), kem_pub: undefined, ts, proof, book_key }), 400, 'needs_update');
  await rejects(client.call(newbie, '/identity/rotate', { ...pub(next), kem_pub: pub(ann).kem_pub, ts, proof, book_key }), 400, 'bad_proof'); // (the proof covers the post-quantum key)
  await rejects(client.call(newbie, '/identity/rotate', { ...pub(next), kem_pub: pub(newbie).kem_pub, ts, proof: signRotation({ ...next, kemPub: newbie.kemPub }, { station, ts }), book_key }), 400, 'bad_request'); // (new keys means all three)
  assert.equal((await client.rotateKeys(newbie, next)).rotated, true);
  assert.equal(storedOperative(idOf('pia-zulu')).kem_pub, pub(next).kem_pub);

  // an account from before: on file with two keys, as every account was
  const old = await join(chief, 'odo-zulu');
  const peer = await join(old, 'pol-zulu');
  const asBefore = () => {
    const id = idOf('odo-zulu');
    const { id: _id, kem_pub: _kem, ...record } = { ...storedOperative(id) };
    backend._tables.operatives.get(id).sealed = vault.seal('operative', id, record);
  };
  asBefore();
  // nobody can write to it, and it can write to nobody, until it has looked in once
  const seen = (await client.whoami(peer)).contacts.find((c) => c.codename === 'odo-zulu');
  assert.equal(seen.kem_pub, null);
  assert.equal(seen.fingerprint, keyFingerprint(pub(old).enc_pub, pub(old).sig_pub), 'its code is the one it had');
  const drops = backend._tables.drops.size;
  await rejects(client.sendDrop(peer, { to: 'odo-zulu', plaintext: 'not yet' }), 409, 'contact_needs_update');
  await rejects(client.sendDrop(peer, { to: 'odo-zulu', plaintext: 'not yet', contacts: [seen] }), 409, 'contact_needs_update');
  assert.equal(backend._tables.drops.size, drops, 'nothing was reserved for any of them');
  // (nor is there a mailbox yet: the secret two contacts share is handed over locked for both kinds of key)
  assert.equal((await tiesOf(peer))['odo-zulu'], undefined);
  // only the account itself can put a key on file, and only a real one
  await rejects(client.call(old, '/identity/kem', {}), 400, 'bad_request');
  await rejects(client.call(old, '/identity/kem', { kem_pub: b64u(outOfRange) }), 400, 'bad_request');
  await rejects(client.call({ ...pk('odo-zulu') }, '/identity/kem', { kem_pub: pub(old).kem_pub }), 401, 'unauthorized');
  tick(16 * 60e3);
  assert.equal(storedOperative(idOf('odo-zulu')).kem_pub, undefined);
  // looking in does it, once (nothing can be waiting: there was no mailbox to leave it in)
  const me = await client.whoami(old);
  assert.equal(me.kem_pub, pub(old).kem_pub);
  assert.equal(me.fingerprint, keyFingerprint(pub(old).enc_pub, pub(old).sig_pub, pub(old).kem_pub));
  assert.deepEqual(me.waiting, []);
  assert.equal(storedOperative(idOf('odo-zulu')).kem_pub, pub(old).kem_pub);
  assert.equal(new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length)).size, 1, 'every account row is one length again');
  assert.deepEqual(await client.call(old, '/identity/kem', { kem_pub: pub(old).kem_pub }), { codename: 'odo-zulu', stored: true });
  await rejects(client.call(old, '/identity/kem', { kem_pub: pub(ann).kem_pub }), 409, 'conflict'); // (it changes only with the other keys)
  assert.equal(storedOperative(idOf('odo-zulu')).kem_pub, pub(old).kem_pub);
  // and now messages go both ways
  const back = await client.sendDrop(peer, { to: 'odo-zulu', plaintext: 'now it works' });
  assert.equal((await client.readDrop(old, back.dropId)).plaintext, 'now it works');
  await client.burnDrop(old, back.dropId);
  assert.match(storedDrop((await client.sendDrop(old, { to: 'pol-zulu', plaintext: 'and back' })).dropId).body, /^D3D2\.[0-9A-Z]{10}\.[A-Za-z0-9_-]{2198,}$/);

  // two devices of an older account looking in at the same moment: one key goes on file, both end up fine
  asBefore();
  const both = await Promise.allSettled([createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) }).whoami(old), client.whoami(old)]);
  assert.deepEqual(both.map((r) => r.status), ['fulfilled', 'fulfilled']);
  assert.equal((await client.whoami(old)).kem_pub, pub(old).kem_pub);

  // the server holds another post-quantum key for an account than its device makes: the device says so and goes no further
  const id = idOf('odo-zulu');
  const { id: _id2, ...record } = { ...storedOperative(id) };
  backend._tables.operatives.get(id).sealed = vault.seal('operative', id, { ...record, kem_pub: pub(ann).kem_pub }, '', 3072);
  await rejects(client.whoami(old), 409, 'key_mismatch');
  // its contacts see a different security code for it than it shows itself: that is how the two of them would notice
  assert.notEqual((await client.whoami(peer)).contacts.find((c) => c.codename === 'odo-zulu').fingerprint, me.fingerprint);
  await purge('odo-zulu', 'pol-zulu', 'pia-zulu');
});

test('a copy of the keys can be wiped without touching the keys it was copied from', async () => {
  const me = await deriveIdentity('copy-cat', 'a passphrase that is long enough to pass, forty');
  const before = [me.encPriv, me.sigPriv, me.kemPriv].map((k) => b64u(k));
  const copy = copyIdentity(me);
  assert.deepEqual([copy.encPriv, copy.sigPriv, copy.kemPriv].map((k) => b64u(k)), before);
  wipeIdentity(copy);
  assert.equal(copy.wiped, true);
  assert.ok([copy.encPriv, copy.sigPriv, copy.kemPriv].every((k) => k.every((x) => x === 0)));
  // every private key the wipe reaches is the copy's own
  assert.deepEqual([me.encPriv, me.sigPriv, me.kemPriv].map((k) => b64u(k)), before);
  assert.notEqual(me.wiped, true);
  for (const [k, v] of Object.entries(me)) {
    if (k.endsWith('Priv')) assert.notEqual(copy[k], v, `${k} is shared with the copy`);
  }
});

test('the list in hand decides who a message is locked for, an out-of-date page opens nothing, and a key has one spelling', { skip: remote && 'local only' }, async () => {
  const [ria, rob] = [freshKeys('ria-zulu'), freshKeys('rob-zulu')];
  await client.enroll(ria, { invite: (await client.createInvite(chief)).code });
  await client.enroll(rob, { invite: (await client.createInvite(ria)).code });
  const listed = (await client.whoami(ria)).contacts.find((c) => c.codename === 'rob-zulu');

  // A caller that passes its own list (an agent that checked it against pinned
  // security codes, the app with the codes it showed) gets exactly those keys
  // or a refusal: never keys fetched behind its back.
  const drops = backend._tables.drops.size;
  await rejects(client.sendDrop(ria, { to: 'rob-zulu', plaintext: 'x', contacts: [{ ...listed, kem_pub: null }] }), 409, 'contact_needs_update');
  assert.equal(backend._tables.drops.size, drops, 'and nothing was reserved');

  // A page or agent file that says nothing about what it can read, or names
  // an older kind of message: the server opens nothing for it, so no timer
  // starts and nothing is marked read.
  const sent = await client.sendDrop(ria, { to: 'rob-zulu', plaintext: 'for an up-to-date app' });
  const box = await boxFrom(ria, rob);
  await rejects(boxAsk(box, '/box/open', { drop_id: sent.dropId }), 409, 'needs_update');
  await rejects(boxAsk(box, '/box/open', { drop_id: sent.dropId, format: 'D3D1' }), 409, 'needs_update');
  assert.equal(storedDrop(sent.dropId).opened_at ?? null, null);
  assert.equal((await client.receipts(ria)).sent.find((r) => r.drop_id === sent.dropId).status, 'live');
  // (and it tells nobody else anything: from another mailbox the message is not there, whatever is said about formats)
  await rejects(boxAsk(await boxFrom(rob, ria, ria), '/box/open', { drop_id: sent.dropId }), 404, 'not_found');
  // ... a page from before mailboxes does not get that far: every way it knows to ask is gone
  await rejects(client.call(rob, '/drops/open', { drop_id: sent.dropId }), 409, 'needs_update');
  await rejects(client.call(rob, '/whoami'), 409, 'needs_update');
  assert.equal(storedDrop(sent.dropId).opened_at ?? null, null);
  assert.equal((await client.readDrop(rob, sent.dropId)).plaintext, 'for an up-to-date app');
  await client.burnDrop(rob, sent.dropId);

  // Keys are compared as text, so each has exactly one spelling: the same
  // bytes written with other spare bits at the end are not a key.
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const respell = (key) => `${key.slice(0, -1)}${ALPHABET[ALPHABET.indexOf(key.at(-1)) ^ 1]}`;
  const mine = publicIdentity(ria);
  for (const [key, sound] of [[mine.kem_pub, isSoundKemPub], [mine.enc_pub, isSoundEncPub], [mine.sig_pub, isSoundSigPub]]) {
    assert.equal(sound(key), true);
    assert.deepEqual(unb64u(respell(key)), unb64u(key), 'the same bytes');
    assert.equal(sound(respell(key)), false);
  }
  await purge('ria-zulu', 'rob-zulu');
});

test('the relay hands on nothing of the caller, and cannot read what it hands on', { skip: remote && 'local only' }, async () => {
  // what the API receives from the relay, whatever the caller sent to the relay
  const got = [];
  const relay = createRelay({
    upstream: 'http://api.internal/v1',
    fetchImpl: async (url, init) => { got.push({ url, method: init.method, headers: { ...init.headers }, bytes: init.body?.length ?? 0 }); return handler(new Request(url, init)); },
  });
  const viaRelay = (url, init) => relay(new Request(url, {
    ...init,
    headers: {
      ...init?.headers,
      'x-forwarded-for': '203.0.113.7', 'x-real-ip': '203.0.113.7', forwarded: 'for=203.0.113.7', 'cf-connecting-ip': '203.0.113.7',
      cookie: 'session=abc', authorization: 'Bearer abc', 'user-agent': 'SomeBrowser/1.0', referer: 'https://example.com/a', origin: 'https://example.com',
      'accept-language': 'nl-NL', 'x-vercel-ip-city': 'Utrecht',
    },
  }));
  const through = createClient({ baseUrl: 'http://site.test', fetchImpl: viaRelay });
  const [rae, ron] = [freshKeys('rae-zulu'), freshKeys('ron-zulu')];
  await through.enroll(rae, { invite: (await client.createInvite(chief)).code });
  await through.enroll(ron, { invite: (await through.createInvite(rae)).code });
  assert.equal((await through.whoami(rae)).codename, 'rae-zulu');
  const sent = await through.sendDrop(rae, { to: 'ron-zulu', plaintext: 'through the relay' });
  assert.equal((await through.readDrop(ron, sent.dropId)).plaintext, 'through the relay');
  await through.burnDrop(ron, sent.dropId);
  await purge('rae-zulu', 'ron-zulu');
  assert.ok(got.length >= 6);
  for (const seen of got) {
    assert.ok(Object.keys(seen.headers).every((h) => h === 'content-type'), JSON.stringify(seen.headers));
    assert.ok(!JSON.stringify(seen).includes('203.0.113.7'));
  }
  // every request after the first looks the same from where the relay stands: one address, no names, a whole number of kilobytes
  const wrapped = got.filter((g) => g.method === 'POST');
  assert.deepEqual([...new Set(wrapped.map((g) => g.url))], ['http://api.internal/v1/sealed']);
  assert.deepEqual([...new Set(wrapped.map((g) => Object.keys(g.headers).join()))], ['content-type']);
  assert.ok(wrapped.every((g) => (g.bytes - 48) % 1024 === 0), 'padded');
  // (the one thing asked in the open: the server's public details, the same for everybody, once at the start and again when stamps are collected)
  assert.deepEqual([...new Set(got.filter((g) => g.method === 'GET').map((g) => g.url))], ['http://api.internal/v1/health']);
  assert.ok(got.filter((g) => g.method === 'GET').length <= 3);

  // what the relay refuses by itself
  const ask = (path, init) => relay(new Request(`http://site.test${path}`, init));
  for (const path of ['/api/v1/', '/api/v1/../x', '/api/v1/sealed/../../other', '/api/v1/SEALED', '/api/v2/sealed', '/api/v1/a/b/c/d', '/api/relay?r=https://example.com', '/api/relay?r=%2e%2e/x', `/api/v1/${'a'.repeat(17)}`]) {
    assert.equal((await ask(path, { method: 'POST', body: '{}' })).status, 404, path);
  }
  const before = got.length;
  assert.equal((await ask('/api/v1/sealed', { method: 'GET' })).status, 405);
  assert.equal((await ask('/api/v1/sealed', { method: 'PUT', body: 'x' })).status, 405);
  assert.equal((await ask('/api/v1/sealed', { method: 'POST', body: new Uint8Array(24 * 1024 + 1) })).status, 413);
  assert.equal(got.length, before, 'none of those reached the API');
  assert.equal((await ask('/api/relay?r=health', { method: 'GET' })).status, 200, 'the route as the host passes it after its rewrite');
  // the API being away is said plainly
  const down = createRelay({ upstream: 'http://api.internal/v1', fetchImpl: async () => { throw new TypeError('fetch failed'); } });
  const res = await down(new Request('http://site.test/api/v1/health'));
  assert.deepEqual([res.status, (await res.json()).error], [502, 'relay_failed']);

  // the wrapping itself
  const priv = randomBytes(32);
  const pub = relayPublic(priv);
  const one = relaySeal(pub, { route: '/whoami', headers: { 'x-d3-ts': '1' }, body: '{"a":1}' });
  const two = relaySeal(pub, { route: '/whoami', headers: { 'x-d3-ts': '1' }, body: '{"a":1}' });
  assert.notDeepEqual(one.packet.slice(0, 32), two.packet.slice(0, 32), 'a new one-time key for every request');
  const opened = relayOpen(priv, one.packet);
  assert.deepEqual([opened.route, opened.headers, opened.body], ['/whoami', { 'x-d3-ts': '1' }, '{"a":1}']);
  const back = opened.seal(401, '{"error":"unauthorized"}');
  assert.deepEqual(one.open(back), { status: 401, text: '{"error":"unauthorized"}' });
  assert.throws(() => two.open(back), 'an answer opens only for the request it answers');
  // The same request answered twice (a relay can send it on twice): the two
  // answers are locked differently, so laying one over the other shows nothing.
  const again = relayOpen(priv, one.packet).seal(401, '{"error":"unauthorized"}');
  assert.notDeepEqual(again, back);
  assert.notDeepEqual(again.slice(0, 12), back.slice(0, 12), 'a new nonce for every answer');
  const overlay = again.slice(12, 60).map((byte, i) => byte ^ back[12 + i]);
  assert.ok(overlay.some((byte) => byte !== 0), 'the same answer twice does not come out as the same bytes');
  assert.deepEqual(one.open(again), { status: 401, text: '{"error":"unauthorized"}' });
  assert.throws(() => one.open(back.slice(0, 20)));
  // (nothing that could not be put in an HTTP header gets through as one)
  const sealWith = (headers) => relaySeal(pub, { route: '/whoami', headers }).packet;
  for (const headers of [{ 'x-d3-ts': 'a\nb' }, { 'x-d3-ts': 'caf\u00e9' }, { 'x-d3-ts': 'x'.repeat(201) }, { 'X-D3-Ts': '1' }, { 'x-d3-ts': 1 }]) {
    assert.throws(() => relayOpen(priv, sealWith(headers)), JSON.stringify(headers));
  }
  assert.throws(() => relayOpen(randomBytes(32), one.packet), 'and a request only for the server it was wrapped for');
  const bent = Uint8Array.from(one.packet); bent[40] ^= 1;
  assert.throws(() => relayOpen(priv, bent));
  assert.throws(() => relayOpen(priv, one.packet.slice(0, -1)));
  assert.throws(() => relaySeal(b64u(new Uint8Array(32)), { route: '/whoami' }), 'a key that is no key');
  assert.throws(() => relaySeal(b64u(randomBytes(31)), { route: '/whoami' }));

  // what the server does with a wrapped request that is not right
  const post = (body, type = 'application/octet-stream') => handler(new Request('http://station.test/api/v1/sealed', { method: 'POST', headers: { 'content-type': type }, body }));
  for (const body of [new Uint8Array(0), randomBytes(1072), bent, relaySeal(relayPublic(randomBytes(32)), { route: '/whoami' }).packet]) {
    const refused = await post(body);
    assert.deepEqual([refused.status, (await refused.json()).error], [400, 'bad_seal']);
  }
  assert.equal((await post(new Uint8Array(24 * 1024 + 1))).status, 413);
  const health = await (await handler(new Request('http://station.test/api/v1/health'))).json();
  // Only as the kind of request another website cannot make its visitors' browsers send.
  for (const type of ['text/plain', 'application/json', 'application/x-www-form-urlencoded', 'multipart/form-data', '']) {
    const refused = await post(relaySeal(health.relay, { route: '/whoami' }).packet, type);
    assert.deepEqual([refused.status, (await refused.json()).error, type], [415, 'unsupported_media_type', type]);
  }
  // The same wrapped request is answered once.
  const twice = relaySeal(health.relay, { route: '/invites/check', body: '{"invite":"nothing-like-an-invite"}' });
  const first = await post(twice.packet);
  assert.equal(twice.open(new Uint8Array(await first.arrayBuffer())).status, 403);
  const second = await post(twice.packet);
  assert.deepEqual([second.status, (await second.json()).error], [409, 'seal_used']);
  const inside = async (request) => {
    const sealed = relaySeal(health.relay, request);
    const res = await post(sealed.packet);
    assert.equal(res.status, 200, 'the status of the answer is inside, where the relay cannot see it');
    return sealed.open(new Uint8Array(await res.arrayBuffer()));
  };
  // (a request cannot be wrapped twice, and only routes for requests can be reached this way)
  for (const route of ['/sealed', '/health', '/sweep', '/nope', '', '__proto__', 'constructor', '/whoami/../enroll']) {
    assert.deepEqual([(await inside({ route })).status, route], [404, route]);
  }
  assert.equal((await inside({ route: '/whoami' })).status, 401, 'a request with no signature is refused as always');
  assert.equal((await inside({ route: '/whoami', body: 'x'.repeat(20 * 1024 + 1) })).status, 413);

  // What comes back unwrapped is never taken for the server's answer.
  const plain = (status, data, type = 'application/json') => new Response(data === null ? null : JSON.stringify(data), { status, headers: type ? { 'content-type': type } : {} });
  const direct = (url, init) => handler(new Request(url, init));
  const lying = (answer) => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => (init?.method === 'POST' ? answer() : direct(url, init)) });
  for (const answer of [
    () => plain(200, { codename: 'chief', contacts: [], waiting: [] }),
    () => plain(200, { stored: true }),
    () => plain(201, { drop_id: '0123456789', fragment: 'x' }),
    () => plain(401, { error: 'unauthorized', message: 'Unknown account or wrong credentials.' }),
    () => plain(404, { error: 'not_found', message: 'gone' }),
    () => plain(204, null, ''),
    () => new Response('<html>hello</html>', { status: 200, headers: { 'content-type': 'text/html' } }),
    () => new Response(randomBytes(1052), { status: 200, headers: { 'content-type': 'application/octet-stream' } }), // wrapped, but not by the server
  ]) {
    await assert.rejects(lying(answer).whoami(chief), (e) => !(e instanceof ApiError) || (e.status === 502 && e.code === 'relay_failed'));
  }
  // The key requests are wrapped for: learned from the site, unless the caller already has it.
  const impostor = relayPublic(randomBytes(32));
  let posted = 0;
  const swapping = async (url, init) => {
    if (String(url).endsWith('/health')) return plain(200, { ...health, relay: impostor });
    posted++;
    return direct(url, init);
  };
  await assert.rejects(createClient({ baseUrl: 'http://station.test', fetchImpl: swapping }).whoami(chief), 'a key that is not the server\'s gets no answer');
  assert.equal((await createClient({ baseUrl: 'http://station.test', fetchImpl: swapping, relayKey: health.relay }).whoami(chief)).codename, chief.codename, 'a caller that already has the key never takes another');
  // (and is not talked into asking for one by a made-up refusal)
  posted = 0;
  const nagging = async (url, init) => {
    if (String(url).endsWith('/health')) return plain(200, { ...health, relay: impostor });
    posted++;
    return plain(400, { error: 'bad_seal', message: 'This request was not wrapped for this server.' });
  };
  await assert.rejects(createClient({ baseUrl: 'http://station.test', fetchImpl: nagging, relayKey: health.relay }).whoami(chief), (e) => e.code === 'relay_failed');
  assert.equal(posted, 1, 'sent once, wrapped for the key it was given');
  // an API that answers with a redirect is not the API
  const redirected = createRelay({ upstream: 'http://api.internal/v1', fetchImpl: async () => new Response(null, { status: 302, headers: { location: 'https://example.com/' } }) });
  assert.equal((await redirected(new Request('http://site.test/api/v1/health'))).status, 502);
});
