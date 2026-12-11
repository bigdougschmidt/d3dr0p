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
  deriveIdentity, deriveIdentityFromPasskeyAndStation, copyIdentity, wipeIdentity, pinProblem, pinTag, pinBlind, pinFinalize, signRotation, randomBytes, randomToken, parseEnvelope, openDrop, sealDrop,
  signRequest, b64u, unb64u, publicIdentity, relaySeal, relayOpen, relayPublic, MIN_ENVELOPE_BODY, MAX_ENVELOPE_BODY, isSoundKemPub, isSoundEncPub, isSoundSigPub, keyFingerprint,
  GENERATION, boxKeys, newTie, sealTie, openTie, newBookKey, wrapBookKey, unwrapBookKey, openBook, sealBook, stampBlind, stampFinish, tieMark,
  newCard, newInvite, inviteParts, inviteRefund, inviteMade, inviteGone, sealHello, openHello, pairMark, meetKeys, PROTOCOL, utf8,
} from '../core/crypto.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';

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
  if (!me.book) return { contacts: {} };
  return openBook(unwrapBookKey(identity, me.book_key), identity.codename, me.book.blob);
};
/** An account's card, as the server tells the account itself. */
const cardOf = async (identity) => (await client.call(identity, '/whoami', { gen: GENERATION })).card;
/** A request nobody signs (wrapped, as every request is), read the way the client reads an answer. */
const ask = async (route, payload = {}) => {
  const res = await overWire(`http://station.test/api/v1${route}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data;
};
/** Every note on file, opened the way only someone with the master key could: `{ ix, record, text }`. */
const openedMarks = () => [...backend._tables.marks.values()].map((row) => {
  let record = null;
  try { record = vault.open('mark', row.ix, row.sealed); } catch { /* not one this station sealed */ }
  return { ix: row.ix, record, text: JSON.stringify(record), size: row.sealed.length };
}).filter((n) => n.record);
/**
 * What stays for a day under the code of an invitation that was taken off
 * the books: that the code is taken, and what a request to close it is
 * checked against. Nothing of the invitation: no hello, no kind, no time it
 * was made or used, nothing its user's account follows from. It is the same
 * size as every other note. (Asserts all of that for a note that says it is
 * one; resolves to whether it is one.)
 */
const soundShut = (n, big = Math.max(...openedMarks().map((m) => m.size))) => {
  if (n.record.shut !== true) return false;
  // (one a new account joined with says so and stays: the place is counted whenever its inviter comes to close it)
  const joined = n.record.joined === true;
  assert.deepEqual(Object.keys(n.record).sort(), ['check', 'closed', ...(joined ? ['joined'] : []), 'refund', 'shut', 'until']);
  assert.ok(n.record.closed === true && /^[A-Za-z0-9_-]{43}$/.test(n.record.refund) && /^[A-Za-z0-9_-]{22}$/.test(n.record.check));
  assert.ok(Number.isInteger(n.record.until) && (joined ? n.record.until === Date.UTC(2100, 0, 1) : n.record.until <= clock + 24 * 3600e3), 'kept for a day, no longer (for good if someone joined)');
  assert.equal(n.size, big);
  return true;
};
const notesWithRefund = () => {
  const all = openedMarks();
  const big = Math.max(0, ...all.map((m) => m.size));
  return all.filter((n) => typeof n.record.refund === 'string').map((n) => ({ ...n, shut: soundShut(n, big) }));
};
/** The invitations on file (their notes). What is left under the code of one that was closed is not one: see `shutNotes`. */
const inviteNotes = () => notesWithRefund().filter((n) => !n.shut);
/** The codes held closed on file: what is left of invitations that were taken off the books less than a day ago (or not swept yet). */
const shutNotes = () => notesWithRefund().filter((n) => n.shut);
/** Whatever is on file under an invitation's code, or null. */
const inviteNote = (link) => openedMarks().find((n) => n.ix === vault.index('invite', inviteParts(link).code))?.record ?? null;
/** Whether an invitation's code is held closed on file, with nothing of the invitation left under it. */
const shutAt = (link) => { const n = openedMarks().find((m) => m.ix === vault.index('invite', inviteParts(link).code)); return Boolean(n) && soundShut(n); };
/**
 * While `during` runs, the database fails whenever the station rewrites this
 * account's count of invitations; and, with `codes`, the notes under those
 * invitation codes too (as if the station stopped right there: what it had
 * filed stays as it was).
 */
const countsStuck = async (name, during, codes = [], how = 'fail') => {
  const [real, stuck] = [backend.updateMark, [vault.index('invite-count', idOf(name) ?? name), ...codes.map((c) => vault.index('invite', c))]];
  backend.updateMark = async (at, ...rest) => {
    if (!stuck.includes(at)) return real.call(backend, at, ...rest);
    if (how === 'lose') return false; // (as if another request had written there a moment before, every time)
    throw new Error('database hiccup');
  };
  try { return await during(); } finally { backend.updateMark = real; }
};
/** From here until what it resolves to is called, every database request takes a moment of its own: requests sent together cross each other. */
const jittery = () => {
  const real = {};
  for (const [k, f] of Object.entries(backend)) {
    if (typeof f !== 'function') continue;
    real[k] = f;
    backend[k] = async (...a) => { await new Promise((r) => { setTimeout(r, Math.random() * 3); }); return f.apply(backend, a); };
  }
  return () => { Object.assign(backend, real); };
};
/** What an invitation's note keeps of the value its inviter's count goes by (it is in no count). */
const madeCheck = (keep) => vault.index('invite-check', inviteMade(keep)).slice(0, 22);
/** An account's count of invitations, as the station keeps it. */
const countsOf = (name) => openedMarks().find((n) => n.ix === vault.index('invite-count', idOf(name)))?.record ?? null;
/**
 * With the master key in hand: nothing on file says whose a note is. No
 * note (an invitation, the hello left with it, a count of invitations, a
 * meeting place, a closed mailbox) is filed under, or holds, the row id,
 * username, card or a public key of any account; and no account's record
 * holds the index or the code of a note. `codes`: invitation codes to look
 * for as well. Returns how many notes of each sort were looked at.
 */
const notesNameNobody = (codes = []) => {
  const accounts = [...backend._tables.operatives.keys()].map((id) => ({ id, record: storedOperative(id) })).filter((a) => a.record);
  const people = accounts.flatMap((a) => [a.id, a.record.codename, a.record.card, a.record.enc_pub, a.record.sig_pub, a.record.kem_pub]).filter(Boolean);
  const notes = openedMarks();
  for (const row of backend._tables.marks.values()) assert.deepEqual(Object.keys(row).sort(), ['ix', 'sealed']);
  for (const n of notes) for (const p of people) assert.equal(n.ix === p || n.text.includes(p), false, `a note names ${p}`);
  const where = [...notes.map((n) => n.ix), ...codes, ...codes.map((c) => vault.index('invite', c))];
  for (const a of accounts) {
    const text = JSON.stringify(a.record);
    for (const w of where) assert.equal(text.includes(w), false, `the record of ${a.record.codename} leads to a note`);
  }
  // A count of invitations is kept until one and the same moment, whoever's it
  // is and whenever it was written, and holds no other time: one near the
  // time an invitation was made would say whose that invitation is.
  const times = (v) => (typeof v === 'number' ? (v > 1e11 ? [v] : []) : typeof v === 'string' ? (/^\d{4}-\d\d-\d\dT/.test(v) ? [Date.parse(v)] : []) : v && typeof v === 'object' ? Object.values(v).flatMap(times) : []);
  const madeAt = notes.filter((n) => typeof n.record.refund === 'string' && !soundShut(n)).map((n) => Date.parse(n.record.created_at));
  // What an invitation's note holds of its inviter's values is in no count, and no count's entry is in any note.
  const entries = notes.filter((x) => Number.isInteger(x.record.places)).flatMap((x) => [...x.record.made, ...x.record.gone].map((m) => m.replace(/^m:/, '')));
  for (const n of notes.filter((x) => typeof x.record.refund === 'string')) {
    for (const m of entries) assert.equal(n.ix === m || n.text.includes(m), false, 'an invitation holds what a count holds');
  }
  for (const n of notes.filter((x) => Number.isInteger(x.record.places))) {
    assert.equal(n.record.until, Date.UTC(2100, 0, 1));
    for (const t of times(n.record)) assert.ok(Math.abs(t - clock) > 24 * 3600e3 && madeAt.every((m) => Math.abs(t - m) > 24 * 3600e3), 'a count holds a time near that of an invitation');
  }
  const sort = (test) => notes.filter((n) => test(n.record)).length;
  return { invitations: sort((r) => typeof r.refund === 'string'), hellos: sort((r) => typeof r.used?.hello === 'string'), places: sort((r) => typeof r.mark === 'string'), counts: sort((r) => Number.isInteger(r.places)) };
};
/** What stands in an account's count for one of its invitations: it follows from what the device said (`made`) and from that very invitation. */
const countedAs = (keep, code) => vault.index('invite-counted', `${inviteMade(keep)}\n${vault.index('invite', code)}`).slice(0, 22);
/** What an account's count remembers of an AI agent it deleted (by the agent's row id). */
const agentGone = (id) => vault.index('agent-gone', id).slice(0, 22);
const tiesOf = async (identity) => Object.fromEntries(Object.entries((await bookOf(identity)).contacts ?? {}).filter(([, c]) => c.t).map(([name, c]) => [name, c.t]));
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
const boxList = async (...boxes) => (await boxLook(...boxes)).boxes;
/** The same, with how each was closed, if it was: `{ boxes, closed }`. */
const boxLook = async (...boxes) => {
  const ts = String(clock); const nonce = randomToken(12);
  const names = boxes.map((b) => b.box);
  const fields = { station, route: '/box/list', ts, nonce, body: names.join('\n') };
  const res = await overWire('http://station.test/api/v1/box/list', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ts, nonce, boxes: names, sigs: boxes.map((b) => signRequest(b, fields)) }),
  });
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data;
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
/** The meeting place of two accounts, for the keys both have now. */
const meetOf = (me, other) => meetKeys(me, publicIdentity(other));
/** What is waiting at some meeting places, asked the way the client asks: one signature each. */
const meetGet = async (...meets) => {
  const res = await overWire('http://station.test/api/v1/meet/get', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(closeList('/meet/get', meets, 'meet\n')),
  });
  const data = await res.json();
  if (!res.ok) throw new ApiError(res.status, data.error, data.message, data);
  return data.places;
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
    assert.equal((await raw(asset, '/stamps/issue', '{}', { signedRoute: '/account/ping' })).status, 401, 'signature is bound to the route');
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
    const mute = silentOnce('/account/ping');
    const stuck = mute.call(chief, '/account/ping').then(() => 'answered', (e) => e.constructor.name);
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
  const inv = await client.createInvite(chief, { kind: 'human', label: 'sleeper-cell' });
  // ... and next to that open invitation: one that was cancelled (its code
  // stays taken for a day), and one the station could not finish making
  const cancelled = await client.createInvite(chief, { label: 'second-thoughts' });
  const keeps = Object.fromEntries((await bookOf(chief)).invites.map((i) => [i.l, i.k]));
  assert.deepEqual(await client.revokeInvite(chief, cancelled.id), { revoked: true });
  const draft = newInvite(await cardOf(chief));
  await countsStuck(names.chief, () => rejects(client.call(chief, '/invites/create', { code: inviteParts(draft.link).code, refund: draft.refund, made: draft.made, kind: 'human', grant: 'contact' }), 500), [inviteParts(draft.link).code]);
  const t = backend._tables;
  assert.ok(t.operatives.size >= 3 && t.drops.size >= 1);
  assert.equal(t.invites, undefined, 'there is no table of invitations any more');
  assert.equal(t.channels.size, 0, 'and nothing is written to the table of connections');
  // every stored value, without the column names
  assert.ok(t.books.size >= 2 && t.marks.size >= 2, 'contact lists, and the notes, are on file');
  const rows = [...t.operatives.values(), ...t.drops.values(), ...t.channels.values(), ...t.strikes.values(), ...t.books.values(), ...t.marks.values()];
  const dump = rows.flatMap((row) => Object.values(row)).join(' ');
  // what the two share, and the mailboxes made from it, in both directions
  const tie = (await tiesOf(chief))[names.asset];
  assert.equal((await tiesOf(asset))[names.chief], tie, 'both hold the same secret');
  const mailboxes = [await boxFrom(chief, asset), await boxFrom(asset, chief)];
  assert.deepEqual(await boxFrom(chief, asset, asset), mailboxes[0], 'and make the same mailbox from it');
  const frag = storedDrop(live.dropId).fragment;
  const me = await client.whoami(asset);
  const cards = [await cardOf(chief), await cardOf(asset), await cardOf(bot)];
  const code = inviteParts(inv.code).code;
  const secrets = [
    ...Object.values(names), live.dropId, frag, live.fingerprint, 'sleeper-cell',
    b64u(chief.encPub), b64u(chief.sigPub), b64u(asset.encPub), me.contacts[0].enc_pub,
    tie, mailboxes[0].box, mailboxes[1].box, b64u(mailboxes[0].sigPriv),
    ...cards, inv.code, inv.code.slice(0, 24), code, cancelled.code, cancelled.id, draft.link, inviteParts(draft.link).code,
    // (what an inviter's device keeps of an invitation, and the two values it tells the station)
    ...[keeps[inv.code], keeps[cancelled.code], draft.keep].flatMap((k) => [k, inviteRefund(k), inviteMade(k)]),
    new Date(clock).toISOString().slice(0, 10), founderInvite, masterSecret,
  ];
  assert.ok(keeps[inv.code] && keeps[cancelled.code]);
  for (const s of secrets) assert.equal(dump.includes(s), false, `database dump leaks ${s}`);
  // (field names and short values, as they would stand in a record stored unsealed)
  assert.equal(leaked(['admin', 'operative', 'human', 'linked', 'ties', 'until', 'expires_at', 'fragment', 'handover', 'book_key', 'refund', 'salt', 'places', 'made', 'hello', 'card', 'owner', 'check', 'pending', 'shut', 'closed']), undefined);
  for (const row of rows.filter((r) => !t.strikes.has(r.id))) {
    assert.match(row.sealed, /^v1\.[A-Za-z0-9_-]{60,}$/);
    for (const [k, v] of Object.entries(row)) {
      if (k.endsWith('_ix') || k === 'ix' || k === 'box') assert.match(v, /^[A-Za-z0-9_-]{43}$/);
    }
  }
  // An account's row: a random id, the keyed indexes of its username and its card, and one sealed record.
  for (const row of t.operatives.values()) assert.deepEqual(Object.keys(row).sort(), ['card_ix', 'codename_ix', 'id', 'sealed']);
  assert.equal(t.operatives.get(idOf(names.asset)).card_ix, vault.index('card', cards[1]));
  assert.equal(new Set([...t.operatives.values()].map((o) => o.sealed.length)).size, 1, 'every account record is one size');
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
  // The notes: a row is a keyed index and one sealed record, and names no account.
  for (const row of t.marks.values()) {
    assert.deepEqual(Object.keys(row).sort(), ['ix', 'sealed']);
    assert.equal(accountIds.includes(row.ix), false);
  }
  // Opened with the master key, no note says who it belongs to or whom it
  // connects: no account's row id, username, card or key is in any of them.
  const people = [...accountIds, ...Object.values(names), ...cards, b64u(chief.encPub), b64u(chief.sigPub), b64u(asset.encPub), b64u(asset.sigPub)];
  const notes = openedMarks();
  for (const { text } of notes) for (const p of people) assert.equal(text.includes(p), false, `a note names ${p}`);
  // An invitation: what kind of account it makes, how deep, when it runs
  // out, and two values that mean something only with what its inviter's
  // device keeps. Nothing about who made it.
  const note = notes.find((n) => n.ix === vault.index('invite', code)).record;
  assert.deepEqual(Object.keys(note).sort(), ['check', 'created_at', 'depth', 'expires_at', 'grant', 'kind', 'refund', 'salt', 'until']);
  assert.deepEqual([note.kind, note.grant, note.depth], ['human', 'contact', 1]);
  // (`refund` and `check`: what a request to close it has to fit. Each
  // follows from what the inviter's device keeps, which is in no record;
  // the value the device told the station for its count is not kept at all.)
  assert.deepEqual([note.refund, note.check], [inviteRefund(keeps[inv.code]), madeCheck(keeps[inv.code])]);
  for (const k of [keeps[inv.code], keeps[cancelled.code], draft.keep]) {
    for (const n of notes) assert.equal(n.text.includes(k) || n.text.includes(inviteMade(k)), false, 'a note holds what only the device has');
  }
  // One the station did not finish making is the same note, marked as not open yet ...
  const half = notes.find((n) => n.ix === vault.index('invite', inviteParts(draft.link).code)).record;
  assert.deepEqual(Object.keys(half).sort(), ['check', 'created_at', 'depth', 'expires_at', 'grant', 'kind', 'pending', 'refund', 'salt', 'until']);
  assert.deepEqual([half.pending, half.refund, half.check], [true, draft.refund, madeCheck(draft.keep)]);
  // ... and one that was closed leaves, for a day, only that its code is
  // taken: nothing of the invitation, and the same size as any note.
  const closed = notes.find((n) => n.ix === vault.index('invite', cancelled.id));
  assert.equal(soundShut(closed), true);
  assert.deepEqual(closed.record, { refund: inviteRefund(keeps[cancelled.code]), check: madeCheck(keeps[cancelled.code]), closed: true, shut: true, until: clock + 24 * 3600e3 });
  assert.deepEqual([shutNotes().some((n) => n.ix === closed.ix), inviteNotes().some((n) => n.ix === closed.ix)], [true, false]);
  // The inviter's own count holds nothing the invitation could be found by:
  // not its code, its index, or the value filed with it.
  const counts = notes.find((n) => n.ix === vault.index('invite-count', idOf(names.chief))).record;
  assert.deepEqual(Object.keys(counts).sort(), ['gone', 'made', 'places', 'until']);
  assert.ok(counts.made.length >= 1);
  for (const m of counts.made) {
    assert.match(m, /^[A-Za-z0-9_-]{22}$/);
    assert.equal(notes.some((n) => n.ix === m || (n.record.refund !== undefined && (n.text.includes(m)))), false, 'the count leads to no invitation on file');
  }
  // (it counts the open one; the cancelled one is off it, and the unfinished one never got on it)
  assert.deepEqual([counts.made.includes(countedAs(keeps[inv.code], code)), counts.made.includes(countedAs(keeps[cancelled.code], cancelled.id)), counts.made.includes(countedAs(draft.keep, inviteParts(draft.link).code))], [true, false, false]);
  for (const n of notes.filter((x) => typeof x.record.refund === 'string')) {
    for (const held of [n.ix, n.record.refund, n.record.check]) assert.equal(JSON.stringify(counts).includes(held), false, 'the count holds what an invitation is found by');
  }
  assert.equal(JSON.stringify(counts).includes(code) || JSON.stringify(counts).includes(cancelled.id), false);
  notesNameNobody([code, cancelled.id, inviteParts(draft.link).code]);
  // Notes come in two sizes and no more: the small ones (a stamp that was
  // used, a closed mailbox, a day's count), and one size for every
  // invitation, count of invitations and meeting place, whatever is in it.
  const big = notes.filter((n) => n.record.refund !== undefined || n.record.places !== undefined || n.record.mark !== undefined);
  assert.ok(big.length >= 3);
  assert.equal(new Set(big.map((n) => n.size)).size, 1);
  assert.ok(new Set(notes.map((n) => n.size)).size <= 2);
  // a contact list: one size however many contacts, and not readable with the master key
  assert.equal(new Set([...t.books.values()].map((b) => b.sealed.length)).size, 1);
  for (const [id, row] of t.books) {
    const { blob } = vault.open('book', id, row.sealed, String(row.rev));
    assert.match(blob, /^[A-Za-z0-9_-]+$/);
    assert.equal(blob.includes(tie), false);
    for (const p of people) assert.equal(blob.includes(p), false);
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
  // (the unfinished invitation is closed by whoever has what its device kept, like any other)
  const before = countsOf(names.chief);
  const { used: taken, ...shut } = await client.call(chief, '/invites/close', { code: inviteParts(draft.link).code, keep: draft.keep });
  assert.deepEqual([shut, taken, countsOf(names.chief)], [{ closed: true, joined: false }, before.places + before.made.filter((m) => !m.startsWith('m:')).length, before]);
  assert.equal(shutAt(draft.link), true);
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
  const sweep = () => handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.equal((await sweep()).status, 200);
  const after = storedDrop(d.dropId);
  assert.equal(after.fragment, null);
  assert.equal(after.burn_method, 'expired_unread');
  tick(24 * 3600e3 + 20e3);
  await sweep();
  assert.equal(storedDrop(d.dropId), null);
  // An invitation can be used for a day. After that it waits for its
  // inviter's device, which takes it off the books and gets its place back;
  // one nobody comes for is swept away in the end.
  await client.whoami(chief); // (the ones made earlier ran out with that day: this look closes them)
  assert.equal(inviteNotes().length, 0);
  const inv = await client.createInvite(chief);
  assert.equal(inviteNotes().length, 1);
  tick(24 * 3600e3 + 20e3);
  await sweep();
  assert.equal(inviteNotes().length, 1, 'not swept yet: its inviter has not been told');
  await rejects(client.checkInvite(inv.code), 403, 'invalid_invite');
  assert.deepEqual((await client.listInvites(chief)).invites, []);
  assert.equal(inviteNotes().length, 0, 'the look closed it');
  assert.deepEqual(countsOf(names.chief).made, []);
  // (its code stays taken for a day, with nothing of the invitation under it; the sweep after that day removes that too)
  assert.equal(shutAt(inv.code), true);
  assert.equal(inviteNote(inv.code).until, clock + 24 * 3600e3);
  tick(24 * 3600e3 - 60e3);
  await sweep();
  assert.equal(shutAt(inv.code), true);
  tick(61e3);
  await sweep();
  assert.deepEqual([inviteNote(inv.code), shutNotes().filter((n) => !n.record.joined).length], [null, 0], 'swept');
  // nobody comes for this one: its note waits for its inviter however long that takes (while it is
  // there, nobody who was sent the link can file its code as their own and leave the inviter's place taken)
  const lost = await client.createInvite(asset);
  assert.equal(countsOf(names.asset).made.length, 1);
  const realNow = clock;
  tick(91 * 24 * 3600e3 + 40e3);
  await sweep();
  assert.equal(inviteNotes().length, 1, 'not swept');
  await rejects(client.checkInvite(lost.code), 403, 'invalid_invite');
  const squat = newInvite(b64u(randomBytes(16)));
  await rejects(client.call(chief, '/invites/create', { code: inviteParts(lost.code).code, refund: squat.refund, made: squat.made }), 409, 'conflict');
  // ... and its place comes back the next time its inviter looks in
  assert.equal((await client.whoami(asset)).circle.used, 0);
  assert.deepEqual(countsOf(names.asset).made, []);
  assert.deepEqual([inviteNotes().length, shutAt(lost.code)], [0, true]);
  await rejects(client.checkInvite(lost.code), 403, 'invalid_invite');
  assert.ok(clock > realNow);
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
  // forge an old record of a connection between two accounts who were never introduced
  await backend.insertChannel(assetId, botId, 'v1.forged');
  assert.deepEqual((await client.whoami(asset)).contacts.map((c) => c.codename), [names.chief]);
  await rejects(client.sendDrop(asset, { to: names.bot, plaintext: 'psst' }), 404, 'no_such_contact');
  backend._tables.channels.delete([assetId, botId].sort().join('|'));
  // hang what one invitation says on another (to make an account of another kind with a link you hold)
  const [mine, theirs] = [await client.createInvite(chief), await client.createInvite(chief, { kind: 'agent' })];
  const notes = backend._tables.marks;
  const [a, b] = [mine, theirs].map((i) => notes.get(vault.index('invite', inviteParts(i.code).code)));
  [a.sealed, b.sealed] = [b.sealed, a.sealed];
  await rejects(client.checkInvite(mine.code), 403, 'invalid_invite');
  await rejects(client.enroll(await deriveIdentity(`swap${suffix}`, phrase('swap')), { invite: mine.code }), 403, 'invalid_invite');
  // an account's card index pointed at another account's row: the card leads nowhere, not to the wrong keys
  const [chiefCard, assetRow, chiefRow] = [await cardOf(chief), backend._tables.operatives.get(assetId), backend._tables.operatives.get(idOf(names.chief))];
  [assetRow.card_ix, chiefRow.card_ix] = [chiefRow.card_ix, assetRow.card_ix];
  assert.deepEqual((await ask('/cards', { cards: [chiefCard] })).cards, [null]);
  [assetRow.card_ix, chiefRow.card_ix] = [chiefRow.card_ix, assetRow.card_ix];
  assert.equal((await ask('/cards', { cards: [chiefCard] })).cards[0].codename, names.chief);
  // and a note the station cannot read is not allowed to jam its owner's screens or its count:
  // the inviter's device closes it like one that ran out (its code is held closed for a day, over what was there)
  assert.equal((await client.listInvites(chief)).invites.length, 0);
  assert.deepEqual(countsOf(names.chief).made, []);
  assert.deepEqual([shutAt(mine.code), shutAt(theirs.code)], [true, true]);
  // ... and one nobody closes is dropped by the sweep
  const [c] = [await client.createInvite(asset)].map((i) => notes.get(vault.index('invite', inviteParts(i.code).code)));
  c.sealed = a.sealed;
  tick(61e3); // (the clean-up runs at most once in a while)
  await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  assert.deepEqual([notes.has(a.ix), notes.has(b.ix), notes.has(c.ix)], [true, true, false]);
  assert.equal((await client.whoami(asset)).circle.used, 0);
  assert.deepEqual(countsOf(names.asset).made, []);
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
  const bookKey = newBookKey(next).wrapped; // (a key change comes with the key of the contact list, locked for the new keys)
  const listBefore = await bookOf(asset);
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
  // The contact list is the same list, its key locked again for the new
  // keys. Every contact gets a new secret: whoever held the old keys held
  // the list, and with it both mailboxes.
  const listAfter = await bookOf(next);
  assert.deepEqual(Object.keys(listAfter.contacts), Object.keys(listBefore.contacts));
  assert.equal(listAfter.contacts[names.chief].c, listBefore.contacts[names.chief].c, 'who the contact is stays');
  assert.equal(listAfter.contacts[names.chief].c, await cardOf(chief));
  assert.throws(() => unwrapBookKey(asset, (storedOperative(idOf(names.asset))).book_key), 'the key on file opens for the new keys only');
  const newTie = (await tiesOf(next))[names.chief];
  assert.notEqual(newTie, oldTie);
  // The new secret waits at the place only the two can work out from the
  // keys both have now: a mark to tell it by, and the secret locked for the
  // other side. The old keys lead somewhere else.
  const [place] = await meetGet(meetOf(next, chief));
  assert.equal(place.mark, tieMark(newTie));
  assert.equal(place.sealed.includes(newTie), false);
  assert.equal(openTie(place.sealed, chief, publicIdentity(next)), newTie);
  assert.deepEqual(await meetGet(meetOf(chief, next)), [place], 'either of the two finds it');
  assert.deepEqual(await meetGet(meetOf(asset, chief)), [null], 'the place the old keys lead to is empty');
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
  // (the server's answer to an account lists no contacts and nothing they left)
  const answer = await client.call(chief, '/whoami', { gen: GENERATION });
  assert.deepEqual([answer.contacts, answer.legacy, answer.waiting], [undefined, undefined, undefined]);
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
  const sent = await client.sendDrop(chief, { to: names.bot, plaintext: 'last orders' });
  await rejects(client.removeContact(asset, names.bot), 404, 'no_such_contact');
  await rejects(client.removeContact(chief, names.chief), 404);
  await rejects(client.removeContact(chief, 'nobody-here'), 404, 'no_such_contact');
  await rejects(client.call(chief, '/operatives/retire', { codename: names.asset }), 404, 'no_route'); // nobody removes another person's account
  await rejects(client.call(chief, '/contacts/remove', { codename: names.bot }), 409, 'needs_update'); // (how it was asked before 2026-12-11)

  // An AI agent cannot delete its connection. Its app refuses; and if
  // something else holding its keys closes the mailboxes as "deleted" all
  // the same, whoever set the agent up keeps it (they alone can delete it)
  // and the two agree on a new secret.
  await rejects(client.removeContact(bot, names.chief), 403, 'forbidden');
  await rejects(client.call(bot, '/agents/remove', { codename: names.chief, keep: b64u(randomBytes(16)) }), 403, 'forbidden');
  await rejects(client.call(bot, '/legacy/done', { gone: [names.chief] }), 403, 'forbidden');
  const first = [await boxFrom(chief, bot), await boxFrom(bot, chief)];
  const firstTie = (await tiesOf(chief))[names.bot];
  await boxClear(first, 'gone', await stampFor(bot));
  assert.equal(storedDrop(sent.dropId), null, 'what was in them went with them');
  assert.ok((await client.whoami(chief)).contacts.some((c) => c.codename === names.bot), 'still a contact of whoever set it up');
  const secondTie = (await tiesOf(chief))[names.bot];
  assert.notEqual(secondTie, firstTie);
  assert.deepEqual((await client.whoami(bot)).contacts.map((c) => c.codename), [names.chief]);
  assert.equal((await tiesOf(bot))[names.chief], secondTie, 'the agent took the new secret from their meeting place');
  const again = await client.sendDrop(chief, { to: names.bot, plaintext: 'new orders' });
  assert.deepEqual((await client.whoami(bot)).waiting.map((w) => w.drop_id), [again.dropId]);

  // Deleting it takes what only the device that made its invitation has
  // (`keep`, in that account's own contact list). The agent's record holds
  // what that is checked against, and nothing else about who set it up.
  const keep = (await bookOf(chief)).contacts[names.bot].k;
  assert.match(keep, /^[A-Za-z0-9_-]{22}$/);
  const botId = idOf(names.bot);
  assert.equal(storedOperative(botId).owner, inviteRefund(keep));
  assert.equal(storedOperative(idOf(names.asset)).owner, undefined, 'a person has no such thing');
  const before = JSON.stringify(countsOf(names.chief));
  const refusals = [];
  const refused = async (who, payload) => {
    try { await client.call(who, '/agents/remove', payload); assert.fail('deleted'); } catch (e) {
      assert.ok(e instanceof ApiError, String(e));
      refusals.push([e.status, e.code, e.message]);
    }
  };
  await refused(asset, { codename: names.bot, keep: b64u(randomBytes(16)) }); // someone else's agent
  await refused(asset, { codename: names.bot, keep: (await bookOf(asset)).contacts[names.chief].k ?? b64u(randomBytes(16)) });
  await refused(chief, { codename: names.bot, keep: b64u(randomBytes(16)) }); // its own, without what proves it
  await refused(chief, { codename: names.asset, keep }); // a person
  await refused(chief, { codename: names.chief, keep }); // itself
  await refused(chief, { codename: 'nobody-here', keep }); // nobody
  await refused(chief, { codename: 'Not A Name!', keep });
  // A request that is refused closes nothing: the mailboxes it names (each
  // proved with its own key) stay open, and what waits in them stays.
  const shared = [await boxFrom(chief, bot), await boxFrom(bot, chief, chief)];
  const others = [boxKeys(newTie(), 'x-zulu', 'y-zulu'), boxKeys(newTie(), 'y-zulu', 'x-zulu')];
  await refused(chief, { codename: names.bot, keep: b64u(randomBytes(16)), close: closeList('/agents/remove', shared) });
  await refused(asset, { codename: names.bot, keep: b64u(randomBytes(16)), close: closeList('/agents/remove', others) });
  await refused(chief, { codename: names.asset, keep, close: closeList('/agents/remove', others) });
  assert.deepEqual((await boxLook(...shared, ...others)).closed, [null, null, null, null]);
  assert.deepEqual((await client.whoami(bot)).waiting.map((w) => w.drop_id), [again.dropId]);
  assert.deepEqual(refusals, refusals.map(() => [404, 'no_such_contact', 'You have no AI agent with that username.']), 'one answer for all of them');
  await rejects(client.call(chief, '/agents/remove', { codename: names.bot }), 400, 'bad_request');
  await rejects(client.call(chief, '/agents/remove', { codename: names.bot, keep: 'short' }), 400, 'bad_request');
  assert.equal(idOf(names.bot), botId, 'nothing was deleted');
  assert.equal(JSON.stringify(countsOf(names.chief)), before, 'and nothing counted');

  // the real thing: the account, its contact list and the mailboxes the two share, in one step
  const boxes = [await boxFrom(chief, bot), await boxFrom(bot, chief)];
  assert.deepEqual((await boxLook(...boxes)).closed, [null, null]);
  assert.ok(backend._tables.books.has(botId));
  assert.deepEqual(await client.removeContact(chief, names.bot), { removed: names.bot, account_deleted: true });
  await rejects(client.whoami(bot), 401, 'unauthorized');
  assert.equal(idOf(names.bot), undefined);
  assert.equal(backend._tables.operatives.has(botId), false);
  assert.equal(backend._tables.books.has(botId), false, 'its contact list went with it');
  assert.deepEqual((await boxLook(...boxes)).closed, ['gone', 'gone'], 'closed in the same step');
  assert.equal(storedDrop(again.dropId), null);
  for (const box of boxes) await rejects(boxAsk(box, '/box/create', { stamp: await stampFor(chief) }), 410, 'box_closed');
  assert.equal((await client.whoami(chief)).contacts.some((c) => c.codename === names.bot), false);
  assert.equal((await bookOf(chief)).contacts[names.bot], undefined);
  assert.equal((await client.receipts(chief)).sent.some((d) => d.to === names.bot), false);
  // counted once, as a value only that device can connect with the agent; asked again, nothing more happens
  const counts = countsOf(names.chief);
  assert.deepEqual(counts.gone, [agentGone(botId)]);
  assert.equal(JSON.stringify(counts).includes(keep) || JSON.stringify(counts).includes(inviteRefund(keep)) || JSON.stringify(counts).includes(botId), false);
  await rejects(client.call(chief, '/agents/remove', { codename: names.bot, keep }), 404, 'no_such_contact');
  assert.deepEqual(countsOf(names.chief).gone, counts.gone);
  await rejects(client.removeContact(chief, names.bot), 404, 'no_such_contact');
  for (const r of (await client.receipts(chief)).sent) await client.shredReceipt(chief, r.drop_id).catch(() => {});
});

test('handlers: commissioned by the chief, they recruit a circle of their own and take it with them', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = async (name) => freshKeys(name);
  const inv = await client.createInvite(chief, { grant: 'handler', kind: 'agent', label: 'pair one' });
  assert.equal(inv.grant, 'handler');
  assert.equal(inv.kind, 'human', 'a handler is always a person');
  assert.deepEqual([inviteNote(inv.code).kind, inviteNote(inv.code).grant], ['human', 'handler']);
  const hawk = await pk('hawk-zulu');
  assert.deepEqual(await client.enroll(hawk, { invite: inv.code }), { codename: 'hawk-zulu', role: 'handler', kind: 'human', book: true });

  // the chief sees the handler on the roster, but there is no messaging tie in either direction
  const hawkView = await client.whoami(hawk);
  assert.deepEqual(hawkView.contacts, []);
  assert.deepEqual(hawkView.circle, { max: 3, used: 0 });
  assert.equal(hawkView.members, undefined);
  assert.deepEqual((await bookOf(hawk)).contacts, {}, 'an organizer starts with an empty list');
  const chiefView = await client.whoami(chief);
  assert.deepEqual(chiefView.members.find((m) => m.codename === 'hawk-zulu'), { codename: 'hawk-zulu', hint: 'pair one' });
  assert.ok(!chiefView.contacts.some((c) => c.codename === 'hawk-zulu'));
  await rejects(client.sendDrop(chief, { to: 'hawk-zulu', plaintext: 'x' }), 404, 'no_such_contact');
  await rejects(client.sendDrop(hawk, { to: names.chief, plaintext: 'x' }), 404, 'no_such_contact');
  assert.equal((await tiesOf(chief))['hawk-zulu'], undefined, 'no mailbox between two accounts that are not connected');
  // (who the admin appointed is in the admin's own list, with the card their keys are found by; the server holds no such list)
  assert.deepEqual((await bookOf(chief)).members.map((m) => [m.n, m.h, m.c]), [['hawk-zulu', 'pair one', await cardOf(hawk)]]);
  assert.equal(shutAt(inv.code), true, 'collected, and off the books');
  // an invitation for an organizer makes a new account and nothing else
  const forOrganizer = await client.createInvite(chief, { grant: 'handler' });
  await rejects(client.acceptInvite(asset, forOrganizer.code), 409, 'wrong_invite');
  await rejects(ask('/invites/use', { invite: inviteParts(forOrganizer.code).code, hello: sealHello(forOrganizer.code, asset, await cardOf(asset), newTie(), publicIdentity(chief)) }), 403, 'wrong_invite');
  assert.equal(inviteNote(forOrganizer.code).used, undefined, 'not used up by that');
  await client.revokeInvite(chief, forOrganizer.id);

  // a handler recruits contacts, not more handlers; the circle holds three, open invitations included
  await rejects(client.createInvite(hawk, { grant: 'handler' }), 403, 'forbidden');
  assert.deepEqual((await client.listInvites(hawk)).invites, [], 'a refused invitation is not left on the list');
  const [i1, i2, i3] = [await client.createInvite(hawk), await client.createInvite(hawk, { kind: 'agent' }), await client.createInvite(hawk)];
  assert.equal(i1.grant, 'contact');
  assert.deepEqual([i1.only, i2.only, i3.only], [undefined, undefined, undefined]);
  // (with no place left, nothing that makes a new account: see the test of invitations for people who have one)
  await rejects(client.createInvite(hawk, { kind: 'agent' }), 429, 'circle_full');
  assert.equal((await client.whoami(hawk)).circle.used, 3);
  // firing requests side by side does not beat the limit
  await client.revokeInvite(hawk, i3.id);
  assert.equal((await client.whoami(hawk)).circle.used, 2);
  const burst = await Promise.allSettled(Array.from({ length: 6 }, () => fresh().createInvite(hawk, { kind: 'agent' })));
  assert.ok(burst.filter((r) => r.status === 'fulfilled').length <= 1);
  assert.ok((await client.whoami(hawk)).circle.used <= 3);
  assert.ok(countsOf('hawk-zulu').made.length <= 3);
  assert.ok((await client.listInvites(hawk)).invites.length <= 3);
  for (const i of (await client.listInvites(hawk)).invites) if (i.id !== i1.id && i.id !== i2.id) await client.revokeInvite(hawk, i.id);
  assert.equal(countsOf('hawk-zulu').made.length, 2, 'what the server counts is what the device lists');
  tick(16 * 60e3);

  const wren = await pk('wren-zulu');
  assert.deepEqual(await client.enroll(wren, { invite: i1.code }), { codename: 'wren-zulu', role: 'operative', kind: 'human', book: true });
  assert.deepEqual((await client.whoami(wren)).contacts.map((c) => c.codename), ['hawk-zulu']);
  assert.deepEqual((await client.whoami(hawk)).contacts.map((c) => c.codename), ['wren-zulu']);
  assert.ok(!(await client.whoami(chief)).members.some((m) => m.codename === 'wren-zulu'), 'the chief does not see a handler\'s circle');
  const d = await client.sendDrop(hawk, { to: 'wren-zulu', plaintext: 'our own channel' });
  assert.equal((await client.readDrop(wren, d.dropId)).plaintext, 'our own channel');
  await client.burnDrop(wren, d.dropId);
  // the place is taken by the account that joined now, not by an open invitation
  assert.deepEqual([countsOf('hawk-zulu').places, countsOf('hawk-zulu').made.length], [1, 1]);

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
  // An agent's invitation cannot be used by an account that exists, and somebody
  // else's proof does not delete the agent: not the admin's, not another organizer's.
  const keep = (await bookOf(hawk)).contacts['lark-zulu'].k;
  await rejects(client.call(kite, '/agents/remove', { codename: 'lark-zulu', keep: b64u(randomBytes(16)) }), 404, 'no_such_contact');
  await rejects(client.call(chief, '/agents/remove', { codename: 'lark-zulu', keep: b64u(randomBytes(16)) }), 404, 'no_such_contact');
  // A deletion that fails half way is finished by asking again, and gives one place back, not two.
  const realRemove = backend.removeOperative;
  let failures = 1;
  const larkId = idOf('lark-zulu');
  backend.removeOperative = async (id) => { if (failures-- > 0) throw new Error('database hiccup'); return realRemove.call(backend, id); };
  await assert.rejects(client.removeContact(hawk, 'lark-zulu'));
  backend.removeOperative = realRemove;
  assert.equal(storedOperative(idOf('lark-zulu')).role, 'retired');
  await rejects(client.whoami(bot2), 401, 'unauthorized');
  assert.deepEqual(countsOf('hawk-zulu').gone, [agentGone(larkId)]);
  // (its owner's device still lists the agent, sees at the next look that nobody is behind its card, and asks once more)
  assert.equal((await bookOf(hawk)).contacts['lark-zulu']?.k, keep);
  assert.deepEqual((await client.whoami(hawk)).contacts.map((c) => c.codename), ['wren-zulu']);
  assert.equal([...backend._tables.operatives.keys()].some((id) => storedOperative(id)?.codename === 'lark-zulu'), false, 'the deletion was finished');
  assert.equal((await bookOf(hawk)).contacts['lark-zulu'], undefined);
  await rejects(client.removeContact(hawk, 'lark-zulu'), 404, 'no_such_contact');
  assert.equal((await client.whoami(hawk)).circle.used, 1);
  assert.deepEqual([countsOf('hawk-zulu').places, countsOf('hawk-zulu').gone], [1, [agentGone(larkId)]]);
  await rejects(client.call(hawk, '/agents/remove', { codename: 'lark-zulu', keep }), 404, 'no_such_contact');
  assert.equal(countsOf('hawk-zulu').places, 1, 'asked again: nothing more comes back');

  // an invitation is not a way to sweep the station for codenames: ten "taken" answers, then it plays dead for a while
  const probeInvite = await client.createInvite(hawk);
  for (let i = 0; i < 10; i++) await rejects(client.enroll(await pk(i % 2 ? names.chief : 'kite-zulu'), { invite: probeInvite.code }), 409, 'codename_taken');
  await rejects(client.enroll(await pk(names.chief), { invite: probeInvite.code }), 403, 'invalid_invite');
  await rejects(client.enroll(await pk('free-zulu'), { invite: probeInvite.code }), 403, 'invalid_invite');
  assert.equal(inviteNote(probeInvite.code).used, undefined, 'and it is not used up by any of that');
  tick(16 * 60e3);
  await rejects(client.enroll(await pk(names.chief), { invite: probeInvite.code }), 409, 'codename_taken');
  await client.revokeInvite(hawk, probeInvite.id);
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
  await client.whoami(hawk); // (collects the hello, and with it the note)
  await purge('hawk-zulu', 'wren-zulu', 'late-zulu', 'kite-zulu');
  await client.whoami(chief);
  assert.deepEqual((await client.whoami(chief)).members, [], 'an organizer whose account is gone leaves the admin\'s list');
  assert.equal(inviteNotes().length, 0);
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
  await rejects(client.createInvite(ada, { kind: 'agent' }), 429, 'circle_full');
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

  // Who invited whom is in the two contact lists and nowhere else: the
  // server wrote no record of any of these connections, and what it keeps
  // for each account says how deep it is and nothing about who brought it in.
  assert.equal(backend._tables.channels.size, 0);
  assert.equal((await bookOf(chief)).contacts['ada-zulu'].m, 1);
  assert.equal((await bookOf(ada)).contacts[names.chief].m, undefined);
  assert.equal((await client.whoami(ada)).contacts.find((c) => c.codename === names.chief).invited_by_me, false);
  assert.deepEqual([chief, ada, ben, dee, eli, fay].map((who) => storedOperative(idOf(who.codename)).depth), [0, 1, 2, 3, 4, 5]);
  for (const who of [ada, ben, cy, fay]) {
    assert.deepEqual(Object.keys(storedOperative(idOf(who.codename))).sort(), [...(who === cy ? ['owner'] : []), 'book_key', 'card', 'codename', 'depth', 'enc_pub', 'kem_pub', 'kind', 'role', 'sig_pub'].sort());
  }

  // The admin deletes the connection with ada. That is all that goes: ada's
  // account, everyone she invited, everyone they invited, their ties, their
  // messages and their open invitations stay exactly as they were.
  const toAda = await client.sendDrop(chief, { to: 'ada-zulu', plaintext: 'for ada, unread' });
  const fromAda = await client.sendDrop(ada, { to: names.chief, plaintext: 'for the chief, unread' });
  const benToAda = await client.sendDrop(ben, { to: 'ada-zulu', plaintext: 'still here afterwards' });
  const accounts = backend._tables.operatives.size;
  const shared = [await boxFrom(chief, ada), await boxFrom(ada, chief)];
  const adaBoxes = [await boxFrom(ada, ben), await boxFrom(ben, ada), await boxFrom(ada, cy), await boxFrom(cy, ada)];
  const adaCounts = JSON.stringify(countsOf('ada-zulu'));
  assert.deepEqual(await client.removeContact(chief, 'ada-zulu'), { removed: 'ada-zulu', account_deleted: false });
  assert.equal(backend._tables.operatives.size, accounts, 'no account was deleted');
  assert.ok(!(await namesOf(chief)).includes('ada-zulu'));
  // The server was asked to close and empty two mailboxes, by whoever holds
  // their keys: that is all it learns of it, and how ada's device finds out.
  assert.deepEqual((await boxLook(...shared)).closed, ['gone', 'gone']);
  assert.deepEqual((await boxLook(...adaBoxes)).closed, [null, null, null, null], 'nobody else\'s mailbox was touched');
  assert.ok((await bookOf(ada)).contacts[names.chief].t, 'ada\'s list has not heard yet');
  assert.deepEqual(await namesOf(ada), ['ben-zulu', 'cy-zulu']);
  assert.equal((await bookOf(ada)).contacts[names.chief], undefined, 'her next look took the chief off her list');
  assert.equal(JSON.stringify(countsOf('ada-zulu')), adaCounts);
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
  // (the server is not told that a connection was deleted: the account ben brought in still counts as one of his three)
  assert.equal((await client.whoami(ben)).circle.used, 1);

  for (const who of [ada, ben, dee, eli]) await client.whoami(who); // (each collects what is left of its invitations)
  await purge('ada-zulu', 'ben-zulu', 'cy-zulu', 'dee-zulu', 'eli-zulu', 'fay-zulu', 'late-zulu');
  assert.equal(inviteNotes().length, 0);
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

test('an invitation on the server is a note that names nobody: counted, asked about, used once, and closed only with what its inviter kept', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = freshKeys;
  const join = async (inviter, name) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    await client.whoami(inviter);
    return who;
  };
  const pat = await join(chief, 'pat-zulu');
  const gus = await join(chief, 'gus-zulu');
  const [patCard, gusCard, chiefCard] = [await cardOf(pat), await cardOf(gus), await cardOf(chief)];
  // An invitation made by hand, the way the app makes one: the link and `keep` stay on the device.
  const mk = (card) => { const inv = newInvite(card); return { ...inv, code: inviteParts(inv.link).code }; };
  const file = (who, inv, extra = {}) => client.call(who, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made, ...extra });
  const close = (who, inv, keep = inv.keep, extra = {}) => client.call(who, '/invites/close', { code: inv.code, keep, ...extra });
  const counted = (inv) => countedAs(inv.keep, inv.code);
  const COUNTS_UNTIL = Date.UTC(2100, 0, 1);
  const look = async (...invs) => (await ask('/invites/look', { codes: invs.map((i) => i.code) })).invites;
  const hello = (inv, who, card, tie, inviter) => sealHello(inv.link, who, card, tie, publicIdentity(inviter));
  /** Every note on file, as stored: to see that a request wrote nothing. */
  const onFile = () => JSON.stringify([...backend._tables.marks.values()]);
  assert.deepEqual(countsOf('pat-zulu'), { places: 0, made: [], gone: [], until: COUNTS_UNTIL });

  // ---- made ----
  const a = mk(patCard);
  const filed = await file(pat, a);
  assert.deepEqual(filed, { kind: 'human', grant: 'contact', expires_at: new Date(clock + 24 * 3600e3).toISOString() });
  // What is counted follows from what the device said and from this very
  // invitation, and is neither: the count does not lead to the invitation.
  assert.deepEqual(countsOf('pat-zulu').made, [counted(a)]);
  assert.match(counted(a), /^[A-Za-z0-9_-]{22}$/);
  for (const s of [a.made, a.refund, a.code, vault.index('invite', a.code), a.keep]) assert.equal(JSON.stringify(countsOf('pat-zulu')).includes(s), false);
  // the same request sent again (its answer was lost, say): the same answer, and counted once
  assert.deepEqual(await file(pat, a), filed);
  assert.deepEqual(countsOf('pat-zulu').made, [counted(a)]);
  assert.equal(inviteNotes().filter((n) => n.record.refund === a.refund).length, 1);
  // a code that is on file already cannot be filed by someone else, and their try leaves nothing counted
  const squat = { ...mk(gusCard), code: a.code };
  await rejects(file(gus, squat), 409, 'conflict');
  assert.deepEqual(countsOf('gus-zulu').made, []);
  assert.equal(inviteNote(a.link).refund, a.refund);
  let before = onFile();
  for (const bad of [{ code: 'short' }, { refund: 'x' }, { made: a.refund }, { made: undefined }]) {
    await rejects(client.call(pat, '/invites/create', { code: mk(patCard).code, refund: a.refund, made: a.made, ...bad }), 400, 'bad_request');
  }
  assert.deepEqual(countsOf('pat-zulu').made, [counted(a)], 'a malformed request counts nothing');
  assert.equal(onFile(), before, 'and writes nothing');

  // ---- asked about: by whoever holds its code, without saying who they are ----
  assert.deepEqual(await client.checkInvite(a.link), { valid: true, ...filed });
  assert.deepEqual(await look(a, mk(patCard)), [{ ...filed, state: 'open' }, null]);
  for (const codes of [[], [a.code, a.code], ['short'], Array.from({ length: 21 }, () => mk(patCard).code), 'x']) await rejects(ask('/invites/look', { codes }), 400, 'bad_request');

  // ---- closed: only with what the device that made it kept ----
  const sameNotes = () => JSON.stringify(inviteNotes());
  const notesBefore = sameNotes();
  assert.deepEqual(await close(pat, a, b64u(randomBytes(16))), { closed: false, used: 1 });
  assert.deepEqual(await close(gus, a, b64u(randomBytes(16))), { closed: false, used: 0 });
  await rejects(client.call(pat, '/invites/close', { code: a.code }), 400, 'bad_request');
  await rejects(client.call(pat, '/invites/close', { code: 'short', keep: a.keep }), 400, 'bad_request');
  assert.equal(sameNotes(), notesBefore, 'nothing changed');
  assert.deepEqual(countsOf('pat-zulu').made, [counted(a)]);

  // ---- used by an account that exists: once ----
  const forAgent = mk(patCard);
  await file(pat, forAgent, { kind: 'agent' });
  const tie = newTie();
  const h1 = hello(a, gus, gusCard, tie, pat);
  await rejects(ask('/invites/use', { invite: forAgent.code, hello: hello(forAgent, gus, gusCard, newTie(), pat) }), 403, 'wrong_invite');
  assert.equal(inviteNote(forAgent.link).used, undefined);
  await rejects(ask('/invites/use', { invite: a.code, hello: 'not a hello' }), 400, 'bad_request');
  await rejects(ask('/invites/use', { invite: mk(patCard).code, hello: h1 }), 403, 'invalid_invite');
  await rejects(ask('/invites/use', { invite: a.link, hello: h1 }), 403, 'invalid_invite'); // (the link is never what the server is asked about)
  assert.deepEqual(await ask('/invites/use', { invite: a.code, hello: h1 }), { used: true });
  assert.deepEqual(await ask('/invites/use', { invite: a.code, hello: h1 }), { used: true }, 'sent twice: the same answer');
  await rejects(ask('/invites/use', { invite: a.code, hello: hello(a, chief, chiefCard, newTie(), pat) }), 403, 'invalid_invite');
  await rejects(client.enroll(pk('nope-zulu'), { invite: a.link }), 403, 'invalid_invite');
  await rejects(client.checkInvite(a.link), 403, 'invalid_invite');
  // its inviter's device is shown the hello; only it can read who left it and the secret in it
  const [seen] = await look(a);
  assert.deepEqual(seen, { ...filed, state: 'used', how: 'accept', at: new Date(clock).toISOString(), hello: h1 });
  const who = openHello(a.link, seen.hello);
  assert.deepEqual([who.codename, who.card], ['gus-zulu', gusCard]);
  assert.equal(openTie(who.sealed, pat, publicIdentity(gus), who.bound), tie);
  assert.throws(() => openTie(who.sealed, pat, publicIdentity(gus)), 'the secret in a hello opens only as part of that hello');
  assert.throws(() => openHello(forAgent.link, seen.hello), 'not with another invitation\'s link');
  // (what is on file for it holds neither name, card or key of the two)
  const used = JSON.stringify(inviteNote(a.link));
  for (const s of ['gus-zulu', 'pat-zulu', gusCard, patCard, tie, b64u(gus.encPub), b64u(pat.encPub), idOf('gus-zulu'), idOf('pat-zulu'), a.keep, a.made]) assert.equal(used.includes(s), false, s);
  // no account joined with it: closing it gives the place back, once
  assert.equal((await client.whoami(pat)).circle.used, 2);
  assert.deepEqual(await close(gus, a, b64u(randomBytes(16))), { closed: false, used: 0 });
  // The hello in it is the only copy there is. Until its inviter's device
  // says it has taken it in, the invitation is not removed: cancelling in
  // the moment it was used must not lose whoever used it.
  const usedNote = JSON.stringify(inviteNote(a.link));
  const tooLate = await close(pat, a).catch((e) => e);
  assert.deepEqual([tooLate.status, tooLate.code, tooLate.message], [409, 'invite_used', 'That invitation has just been used. Look at your contacts again.']);
  for (const collected of [false, 1, 'true', null]) await rejects(close(pat, a, a.keep, { collected }), 409, 'invite_used');
  assert.equal(JSON.stringify(inviteNote(a.link)), usedNote);
  assert.deepEqual((await look(a))[0].hello, h1);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [0, [counted(a), counted(forAgent)]]);
  assert.deepEqual(await close(gus, a, b64u(randomBytes(16)), { collected: true }), { closed: false, used: 0 }, 'saying so is no use without what its inviter kept');
  assert.equal(JSON.stringify(inviteNote(a.link)), usedNote);
  assert.deepEqual(await close(pat, a, a.keep, { collected: true }), { closed: true, joined: false, used: 1 });
  assert.deepEqual(await close(pat, a, a.keep, { collected: true }), { closed: false, used: 1 });
  assert.equal(shutAt(a.link), true);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [0, [counted(forAgent)]]);
  await rejects(ask('/invites/use', { invite: a.code, hello: h1 }), 403, 'invalid_invite');
  assert.deepEqual(await close(pat, forAgent), { closed: true, joined: false, used: 0 });

  // ---- used by a new account: the place stays taken ----
  const b = mk(patCard);
  await file(pat, b);
  const pal = pk('pal-zulu');
  assert.deepEqual(await client.enroll(pal, { invite: b.link }), { codename: 'pal-zulu', role: 'operative', kind: 'human', book: true });
  const [joined] = await look(b);
  assert.deepEqual([joined.state, joined.how], ['used', 'enroll']);
  assert.equal(openHello(b.link, joined.hello).codename, 'pal-zulu');
  assert.deepEqual((await client.whoami(pat)).circle, { max: 3, used: 1 });
  await rejects(close(pat, b), 409, 'invite_used');
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [0, [counted(b)]]);
  assert.deepEqual(await close(pat, b, b.keep, { collected: true }), { closed: true, joined: true, used: 1 });
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, []]);
  assert.deepEqual(await close(pat, b, b.keep, { collected: true }), { closed: false, used: 1 }, 'asked again: counted once');
  assert.equal(countsOf('pat-zulu').places, 1);

  // ---- an enrolment that fails after the invitation was used up: nobody joined, and the place comes back ----
  const c = mk(patCard);
  await file(pat, c);
  const realInsert = backend.insertOperative;
  backend.insertOperative = async () => { backend.insertOperative = realInsert; throw new Error('database hiccup'); };
  await assert.rejects(client.enroll(pk('lost-zulu'), { invite: c.link }));
  backend.insertOperative = realInsert;
  assert.equal(idOf('lost-zulu'), undefined);
  assert.deepEqual(Object.keys(inviteNote(c.link).used).sort(), ['at', 'how']);
  const [failed] = await look(c);
  assert.deepEqual([failed.state, failed.how, failed.hello], ['used', 'failed', undefined]);
  // (it stays spent: giving it out again here could bring a cancelled one back to life)
  await rejects(client.enroll(pk('lost-zulu'), { invite: c.link }), 403, 'invalid_invite');
  await rejects(client.checkInvite(c.link), 403, 'invalid_invite');
  assert.deepEqual(await close(pat, c), { closed: true, joined: false, used: 1 });
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, []]);

  // ---- one that ran out ----
  const d = mk(patCard);
  await file(pat, d);
  tick(24 * 3600e3 + 1000);
  assert.equal((await look(d))[0].state, 'expired');
  await rejects(client.checkInvite(d.link), 403, 'invalid_invite');
  await rejects(ask('/invites/use', { invite: d.code, hello: hello(d, gus, gusCard, newTie(), pat) }), 403, 'invalid_invite');
  await rejects(client.enroll(pk('late-zulu'), { invite: d.link }), 403, 'invalid_invite');
  assert.equal((await client.whoami(pat)).circle.used, 2, 'counted until its inviter\'s device has heard');
  assert.deepEqual(await close(pat, d), { closed: true, joined: false, used: 1 });

  // ---- what is counted stands for one invitation, and for no other ----
  // Closing takes an entry off the count only for the very code it names:
  // the right `keep` with another code frees nothing. (Otherwise: make an
  // invitation, "close" it under a code nothing is filed under, let someone
  // join with it, and again, without end.)
  const e = mk(patCard);
  await file(pat, e);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, [counted(e)]]);
  const nowhere = mk(patCard);
  before = onFile();
  assert.deepEqual(await close(pat, nowhere, e.keep), { closed: false, used: 2 });
  assert.deepEqual(await close(pat, nowhere, e.keep, { collected: true }), { closed: false, used: 2 });
  assert.deepEqual(await close(pat, nowhere), { closed: false, used: 2 });
  assert.equal(onFile(), before, 'closing what is not on file and was not counted writes nothing');
  const ofGus = mk(gusCard);
  await file(gus, ofGus);
  assert.deepEqual(await close(pat, ofGus, e.keep), { closed: false, used: 2 }, 'nor with the code of somebody else\'s');
  assert.deepEqual(countsOf('pat-zulu').made, [counted(e)]);
  assert.equal((await client.checkInvite(e.link)).valid, true, 'the invitation is as live as it was, and still counts');
  assert.equal(inviteNote(ofGus.link).refund, ofGus.refund);
  const f = mk(patCard);
  await file(pat, f);
  await close(pat, nowhere, f.keep);
  before = onFile();
  const noPlace = mk(patCard);
  await rejects(file(pat, noPlace, { kind: 'agent' }), 429, 'circle_full');
  assert.equal(onFile(), before, 'refused for want of a place: nothing is written, not even under its code');
  assert.deepEqual((await client.whoami(pat)).circle, { max: 3, used: 3 });
  // An invitation that is no longer on file (it ran out long ago and was
  // swept away) is taken off the count by naming it, and only it.
  // Its code is closed on file first, for a day: what comes off a count
  // is never the count of something that can still be used.
  await backend.removeMark(vault.index('invite', f.code));
  assert.deepEqual(await close(pat, e, f.keep), { closed: false, used: 3 });
  assert.equal(inviteNote(f.link), null);
  assert.deepEqual(await close(pat, f), { closed: false, used: 2 });
  assert.deepEqual(countsOf('pat-zulu').made, [counted(e)]);
  assert.equal(shutAt(f.link), true);
  assert.deepEqual(inviteNote(f.link), { refund: f.refund, check: madeCheck(f.keep), closed: true, shut: true, until: clock + 24 * 3600e3 });
  assert.deepEqual(await close(pat, f), { closed: false, used: 2 }, 'asked again: nothing more');
  await rejects(client.checkInvite(f.link), 403, 'invalid_invite');
  assert.deepEqual(await close(pat, e), { closed: true, joined: false, used: 1 });
  await close(gus, ofGus);
  // One value from the device does not stand for many invitations: sent
  // again with a new code each time, every one is an invitation of its own,
  // counted, and the eleventh is refused like any eleventh.
  const base = mk(patCard);
  const copies = [];
  for (let n = 0; n < 10; n++) {
    copies.push({ ...base, code: mk(patCard).code });
    const made = await client.call(pat, '/invites/create', { code: copies[n].code, refund: base.refund, made: base.made });
    assert.equal(made.only, n < 2 ? undefined : 'member', 'two places were left; the rest can only connect with accounts that exist');
  }
  assert.deepEqual(countsOf('pat-zulu').made, copies.map((c, n) => `${n < 2 ? '' : 'm:'}${countedAs(base.keep, c.code)}`));
  assert.equal(new Set(countsOf('pat-zulu').made).size, 10);
  assert.equal(inviteNotes().filter((n) => n.record.refund === base.refund).length, 10);
  await rejects(client.call(pat, '/invites/create', { code: mk(patCard).code, refund: base.refund, made: base.made }), 429, 'too_many');
  await rejects(client.call(pat, '/invites/create', { code: mk(patCard).code, refund: base.refund, made: base.made, kind: 'agent' }), 429, 'too_many');
  assert.deepEqual((await client.whoami(pat)).circle, { max: 3, used: 3 });
  for (const c of copies) assert.equal((await close(pat, c)).closed, true);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, []]);

  // ---- so many a day, however many are cancelled in between ----
  // (each invitation lets its holder ask ten times whether a username is taken)
  tick(24 * 3600e3);
  const today = [];
  for (let n = 0; n < 30; n++) {
    today.push(mk(patCard));
    await file(pat, today[n]);
    await file(pat, today[n]); // (the same one sent twice is one invitation)
    assert.equal((await close(pat, today[n])).closed, true);
  }
  const over = mk(patCard);
  before = onFile();
  const refused = await file(pat, over).catch((err) => err);
  assert.deepEqual([refused.status, refused.code, refused.message], [429, 'too_many', 'This account has made as many invitations as it can in one day. Try again tomorrow.']);
  assert.equal(inviteNote(over.link), null);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, []], 'nothing is counted for it');
  assert.equal(onFile(), before, 'and nothing written');
  assert.deepEqual((await client.whoami(pat)).circle, { max: 3, used: 1 });
  await rejects(client.createInvite(pat), 429, 'too_many');
  const gusOwn = mk(gusCard);
  assert.equal((await file(gus, gusOwn)).kind, 'human', 'each account has its own day');
  tick(24 * 3600e3);
  before = onFile();
  assert.equal((await close(pat, over)).closed, false);
  assert.equal(onFile(), before);
  const nextDay = mk(patCard);
  await file(pat, nextDay);
  assert.equal((await close(pat, nextDay)).closed, true);

  // ---- nothing in a count says when it was last written ----
  // Invitations were made and closed on several days by now. A count is
  // kept "until" one and the same moment for every account, always: a
  // time in it would say when its account last made or closed one, and so
  // which invitation on file is whose.
  const still = mk(gusCard);
  await file(gus, still);
  const countNotes = openedMarks().filter((n) => Number.isInteger(n.record.places));
  assert.ok(countNotes.length >= 3);
  for (const n of countNotes) assert.deepEqual([Object.keys(n.record).sort(), n.record.until], [['gone', 'made', 'places', 'until'], COUNTS_UNTIL]);
  assert.ok(notesNameNobody().invitations >= 2);
  await close(gus, still);

  // ---- an AI agent deleted before its invitation was closed: once both are done, no place is taken ----
  assert.deepEqual([countsOf('gus-zulu').places, countsOf('gus-zulu').made.length], [0, 1]);
  const forBot = mk(gusCard);
  await file(gus, forBot, { kind: 'agent' });
  await client.enroll(pk('tin-zulu'), { invite: forBot.link });
  const tinId = idOf('tin-zulu');
  assert.deepEqual(await client.call(gus, '/agents/remove', { codename: 'tin-zulu', keep: forBot.keep }), { removed: 'tin-zulu', account_deleted: true });
  assert.deepEqual([countsOf('gus-zulu').places, countsOf('gus-zulu').gone], [-1, [agentGone(tinId)]], 'below nothing for a moment: its invitation still stands in the count');
  assert.equal((await client.whoami(gus)).circle.used, 1, '(the other invitation gus has out)');
  await rejects(close(gus, forBot), 409, 'invite_used');
  assert.deepEqual(await close(gus, forBot, forBot.keep, { collected: true }), { closed: true, joined: true, used: 1 });
  assert.equal(countsOf('gus-zulu').places, 0, 'the agent is gone and so is its invitation: the two meet at nothing');
  assert.deepEqual(await close(gus, gusOwn), { closed: true, joined: false, used: 0 });

  // ---- how many: three places for new accounts, ten invitations out at a time ----
  const out = [mk(patCard), mk(patCard)];
  for (const i of out) assert.equal((await file(pat, i)).only, undefined);
  await rejects(file(pat, mk(patCard), { kind: 'agent' }), 429, 'circle_full');
  // (with no place left, an invitation can still be made for someone who already has an account: see the next test)
  for (let i = 0; i < 8; i++) { out.push(mk(patCard)); assert.equal((await file(pat, out.at(-1))).only, 'member'); }
  assert.equal(countsOf('pat-zulu').made.length, 10);
  const eleventh = mk(patCard);
  before = onFile();
  await rejects(file(pat, eleventh), 429, 'too_many');
  assert.equal(inviteNote(eleventh.link), null);
  assert.equal(onFile(), before, 'refused: nothing is written');
  assert.deepEqual((await client.whoami(pat)).circle, { max: 3, used: 3 });
  for (const i of out) assert.equal((await close(pat, i)).closed, true);
  assert.deepEqual([countsOf('pat-zulu').places, countsOf('pat-zulu').made], [1, []]);
  // the admin has no limit on places, and the same ten at a time
  await client.whoami(chief);
  const mine = [];
  while (countsOf(names.chief).made.length < 10) { mine.push(mk(chiefCard)); await file(chief, mine.at(-1), mine.length % 2 ? {} : { kind: 'agent' }); }
  assert.ok(mine.length >= 4);
  await rejects(file(chief, mk(chiefCard)), 429, 'too_many');
  for (const i of mine) await close(chief, i);

  // ---- a new account's row: from the invitation and a value filed with it, different every time the code is filed ----
  const twice = mk(chiefCard);
  await file(chief, twice);
  const one = pk('one-zulu');
  await client.enroll(one, { invite: twice.link });
  const firstId = idOf('one-zulu');
  const salt = inviteNote(twice.link).salt;
  assert.deepEqual([(await close(chief, twice, twice.keep, { collected: true })).closed, (await close(chief, twice, twice.keep, { collected: true })).closed], [true, false]);
  // (the code of one that was closed stays taken for a day, for its inviter as for anyone:
  // nothing can be made under it, and trying counts nothing)
  const second = b64u(randomBytes(16));
  const again = () => client.call(chief, '/invites/create', { code: twice.code, refund: inviteRefund(second), made: inviteMade(second) });
  const chiefCounts = JSON.stringify(countsOf(names.chief));
  await rejects(again(), 409, 'conflict');
  await rejects(file(chief, twice), 409, 'conflict');
  await rejects(file(pat, { ...mk(patCard), code: twice.code }), 409, 'conflict');
  assert.deepEqual([JSON.stringify(countsOf(names.chief)), countsOf('pat-zulu').made, shutAt(twice.link)], [chiefCounts, [], true]);
  tick(24 * 3600e3 - 60e3);
  await rejects(again(), 409, 'conflict');
  await rejects(client.checkInvite(twice.link), 403, 'invalid_invite');
  tick(61e3);
  // (a code that a new account joined with stays taken for good: it says that someone joined, so that
  // the place is counted whoever closes first, and nobody can sign up with a link that was used)
  await handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  await rejects(again(), 409, 'conflict');
  assert.deepEqual(inviteNote(twice.link), { refund: twice.refund, check: madeCheck(twice.keep), closed: true, shut: true, joined: true, until: inviteNote(twice.link).until });
  assert.ok(inviteNote(twice.link).until > clock + 19 * 365 * 24 * 3600e3);
  // one that nobody joined with can be filed again after its day, as a new invitation in every respect
  const thrice = mk(chiefCard);
  await file(chief, thrice);
  const salt3 = inviteNote(thrice.link).salt;
  assert.equal((await close(chief, thrice)).closed, true);
  const third = () => client.call(chief, '/invites/create', { code: thrice.code, refund: inviteRefund(second), made: inviteMade(second) });
  tick(24 * 3600e3 - 60e3);
  await rejects(third(), 409, 'conflict');
  tick(61e3);
  await third();
  assert.ok(inviteNote(thrice.link).salt !== salt3 && inviteNote(thrice.link).salt !== salt);
  const two = pk('two-zulu');
  await client.enroll(two, { invite: thrice.link });
  assert.notEqual(idOf('two-zulu'), firstId);
  assert.equal((await client.whoami(one)).codename, 'one-zulu', 'the first account is untouched');
  assert.equal((await client.whoami(two)).codename, 'two-zulu');
  await client.call(chief, '/invites/close', { code: thrice.code, keep: second, collected: true });
  assert.equal(JSON.stringify(countsOf(names.chief)).includes(firstId), false);

  // ---- two at once: exactly one gets in ----
  const race = await client.createInvite(chief);
  const [r1, r2] = [pk('race1-zulu'), pk('race2-zulu')];
  const both = await Promise.allSettled([fresh().enroll(r1, { invite: race.code }), fresh().enroll(r2, { invite: race.code })]);
  assert.deepEqual(both.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  assert.equal(both.find((r) => r.status === 'rejected').reason.code, 'invalid_invite');
  assert.equal([idOf('race1-zulu'), idOf('race2-zulu')].filter(Boolean).length, 1);
  const winner = idOf('race1-zulu') ? 'race1-zulu' : 'race2-zulu';
  assert.ok((await client.whoami(chief)).contacts.some((x) => x.codename === winner));
  // a new account and one that exists, at once
  const mixed = await client.createInvite(chief, { label: 'whoever is first' });
  const r3 = pk('race3-zulu');
  const pair = await Promise.allSettled([fresh().enroll(r3, { invite: mixed.code }), fresh().acceptInvite(pal, mixed.code)]);
  assert.deepEqual(pair.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  assert.equal(pair.find((r) => r.status === 'rejected').reason.code, 'invalid_invite');
  const got = (await client.whoami(chief)).contacts.filter((x) => x.hint === 'whoever is first').map((x) => x.codename);
  assert.deepEqual(got, [pair[0].status === 'fulfilled' ? 'race3-zulu' : 'pal-zulu']);
  assert.equal(Boolean(idOf('race3-zulu')), pair[0].status === 'fulfilled');
  assert.equal((await client.whoami(pal)).contacts.some((x) => x.codename === names.chief), pair[1].status === 'fulfilled', 'the one that lost made no connection');
  // an invitation cancelled while someone is signing up with it: they do not get in
  const pulled = await client.createInvite(chief);
  const realUpdate = backend.updateMark;
  const pulledIx = vault.index('invite', inviteParts(pulled.code).code);
  backend.updateMark = async (ix, ...rest) => {
    if (ix === pulledIx) { backend.updateMark = realUpdate; await fresh().revokeInvite(chief, pulled.id); }
    return realUpdate.call(backend, ix, ...rest);
  };
  await rejects(client.enroll(pk('pulled-zulu'), { invite: pulled.code }), 403, 'invalid_invite');
  backend.updateMark = realUpdate;
  assert.equal(idOf('pulled-zulu'), undefined);
  assert.equal(shutAt(pulled.code), true);

  // ---- signing up by hand ----
  const open = mk(chiefCard);
  await file(chief, open);
  const rawEnroll = async (fields) => {
    const who = pk('raw-zulu');
    const res = await raw(who, '/enroll', JSON.stringify({ ...publicIdentity(who), book_key: newBookKey(who).wrapped, ...fields }));
    return [res.status, (await res.json()).error];
  };
  const goodHello = hello(open, pk('raw-zulu'), newCard(), newTie(), chief);
  assert.deepEqual(await rawEnroll({ invite: open.code }), [400, 'needs_update'], 'an app from before 2026-12-11 is told to reload');
  assert.deepEqual(await rawEnroll({ invite: open.code, hello: goodHello }), [400, 'needs_update']);
  assert.deepEqual(await rawEnroll({ invite: open.code, card: newCard() }), [403, 'invalid_invite'], 'no hello: whatever was sent is not an invitation of this station\'s');
  assert.deepEqual(await rawEnroll({ invite: founderInvite, card: newCard() }), [403, 'invalid_invite']);
  assert.deepEqual(await rawEnroll({ invite: open.code, card: newCard(), hello: 'hello!' }), [400, 'bad_request']);
  assert.deepEqual(await rawEnroll({ invite: open.code, card: newCard(), hello: goodHello.slice(0, -2) }), [400, 'bad_request']);
  assert.deepEqual(await rawEnroll({ invite: mk(chiefCard).code, card: newCard(), hello: goodHello }), [403, 'invalid_invite']);
  assert.deepEqual(await rawEnroll({ invite: open.link, card: newCard(), hello: goodHello }), [403, 'invalid_invite'], 'the link itself is never what the server knows');
  assert.deepEqual(await rawEnroll({ invite: open.code, card: chiefCard, hello: goodHello }), [409, 'conflict'], 'a card that is somebody\'s already');
  assert.equal(idOf('raw-zulu'), undefined);
  // (that last try used the invitation up, and said so for its inviter)
  assert.equal(inviteNote(open.link).used.how, 'failed');
  assert.equal((await close(chief, open)).joined, false);

  tick(16 * 60e3);
  for (const who2 of [pat, gus, chief]) await client.whoami(who2);
  await purge('pat-zulu', 'gus-zulu', 'pal-zulu', 'one-zulu', 'two-zulu', 'race1-zulu', 'race2-zulu', 'race3-zulu');
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
  assert.equal(leaked(['zulu', 'refund', 'salt', 'hello', 'enroll', 'accept', 'failed']), undefined);
  tick(16 * 60e3);
});

test('an invitation that can be used is on its inviter\'s count, whatever is asked and in whatever order: three new accounts stay three', { skip: remote && 'local only' }, async () => {
  tick(24 * 3600e3); // (another day: the admin makes at most thirty invitations in one, like everyone)
  const pk = freshKeys;
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const join = async (inviter, name) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    await client.whoami(inviter);
    return who;
  };
  const cardsOf = {};
  const member = async (name) => { const who = await join(chief, name); cardsOf[name] = await cardOf(who); return who; };
  const mk = (card) => { const inv = newInvite(card); return { ...inv, code: inviteParts(inv.link).code }; };
  const file = (who, inv, extra = {}) => client.call(who, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made, ...extra });
  const close = (who, inv, keep = inv.keep, extra = {}) => client.call(who, '/invites/close', { code: inv.code, keep, ...extra });
  const counted = (inv) => countedAs(inv.keep, inv.code);
  const look = async (...invs) => (await ask('/invites/look', { codes: invs.map((i) => i.code) })).invites;
  const usable = (inv) => client.checkInvite(inv.link).then((r) => r.valid === true, () => false);
  const statusOf = async (who, route, payload) => (await raw(who, route, JSON.stringify(payload))).status;
  const sweep = () => handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  /** Every note on file, as stored: to see that a request wrote nothing. */
  const onFile = () => JSON.stringify([...backend._tables.marks.values()]);
  /** The places an account has in use, as the station works it out from its count. */
  const taken = (name) => { const c = countsOf(name); return Math.max(0, c.places + c.made.filter((m) => !m.startsWith('m:')).length); };
  const amy = await member('amy-zulu');
  const ben = await member('ben-zulu');
  const [amyCard, benCard] = [cardsOf['amy-zulu'], cardsOf['ben-zulu']];
  const byHand = []; // (codes whose notes this test takes away itself at the end: nobody can close them)

  // ---- the two values a device tells the station belong together ----
  // An invitation is counted under one (`made`) and closed with the other
  // (`refund`). Told from two different devices' worth of secrets, the
  // invitation would be closed with one, uncounted with the other, and
  // whoever joined with it would take no place. Such an invitation can be
  // made and used, and closed by nobody: it stays counted.
  for (let n = 0; n < 3; n++) {
    const inv = mk(amyCard);
    const other = b64u(randomBytes(16));
    const made = await client.call(amy, '/invites/create', { code: inv.code, refund: inv.refund, made: inviteMade(other), ...(n === 1 ? { kind: 'agent' } : {}) });
    assert.equal(made.only, undefined);
    assert.deepEqual([inviteNote(inv.link).refund, inviteNote(inv.link).check], [inv.refund, madeCheck(other)]);
    assert.deepEqual(countsOf('amy-zulu').made.at(-1), countedAs(other, inv.code));
    await client.enroll(pk(`mix${n}-zulu`), { invite: inv.link });
    const before = onFile();
    for (const keep of [inv.keep, other]) {
      for (const extra of [{}, { collected: true }]) assert.deepEqual(await close(amy, inv, keep, extra), { closed: false, used: n + 1 });
    }
    assert.equal(onFile(), before, 'neither of the two closes it, and nothing is written');
    assert.equal(inviteNote(inv.link).used.how, 'enroll');
    byHand.push(inv.code);
  }
  assert.deepEqual((await client.whoami(amy)).circle, { max: 3, used: 3 });
  assert.deepEqual([countsOf('amy-zulu').places, countsOf('amy-zulu').made.length], [0, 3]);
  // ... so three is three: the next one makes no account
  await rejects(file(amy, mk(amyCard), { kind: 'agent' }), 429, 'circle_full');
  const fourth = mk(amyCard);
  const fourthOther = b64u(randomBytes(16));
  assert.equal((await client.call(amy, '/invites/create', { code: fourth.code, refund: fourth.refund, made: inviteMade(fourthOther) })).only, 'member');
  await rejects(client.enroll(pk('mix3-zulu'), { invite: fourth.link }), 403, 'wrong_invite');
  assert.equal(idOf('mix3-zulu'), undefined);
  assert.deepEqual([0, 1, 2].map((n) => Boolean(idOf(`mix${n}-zulu`))), [true, true, true]);
  // One of these that nobody used is counted until it has run out and
  // been swept away; then the value it was counted under takes it off, with
  // its code closed first.
  for (const keep of [fourth.keep, fourthOther]) assert.deepEqual(await close(amy, fourth, keep), { closed: false, used: 3 });
  assert.equal(await usable(fourth), true);
  assert.equal(countsOf('amy-zulu').made.at(-1), `m:${countedAs(fourthOther, fourth.code)}`);
  await backend.removeMark(vault.index('invite', fourth.code));
  assert.deepEqual(await close(amy, fourth, fourth.keep), { closed: false, used: 3 });
  assert.equal(inviteNote(fourth.link), null, 'not counted under this one: nothing is written');
  assert.deepEqual(await close(amy, fourth, fourthOther), { closed: false, used: 3 });
  assert.deepEqual([countsOf('amy-zulu').made.length, shutAt(fourth.link), await usable(fourth)], [3, true, false]);

  // ---- a code that is taken: asking again with other values changes no count ----
  // (Otherwise: make an invitation, ask again for the same code with
  // another value, be refused, and have the refusal take the first one off
  // the count while it stays on file, open.)
  let benJoined = 0;
  for (let n = 0; n < 5; n++) {
    const inv = mk(benCard);
    const filed = await file(ben, inv);
    const [counts, note, alt] = [JSON.stringify(countsOf('ben-zulu')), JSON.stringify(inviteNote(inv.link)), b64u(randomBytes(16))];
    assert.ok(countsOf('ben-zulu').made.includes(`${filed.only ? 'm:' : ''}${counted(inv)}`));
    await rejects(client.call(ben, '/invites/create', { code: inv.code, refund: inviteRefund(alt), made: inv.made }), 409, 'conflict');
    await rejects(client.call(ben, '/invites/create', { code: inv.code, refund: inv.refund, made: inviteMade(alt) }), 409, 'conflict');
    await rejects(client.call(ben, '/invites/create', { code: inv.code, refund: inviteRefund(alt), made: inviteMade(alt) }), 409, 'conflict');
    await rejects(client.call(amy, '/invites/create', { code: inv.code, refund: inviteRefund(alt), made: inv.made }), 409, 'conflict');
    assert.deepEqual([JSON.stringify(countsOf('ben-zulu')), JSON.stringify(inviteNote(inv.link))], [counts, note], 'the first is on file and counted as it was');
    for (const entry of [countedAs(alt, inv.code), `m:${countedAs(alt, inv.code)}`]) assert.equal(countsOf('ben-zulu').made.includes(entry) || countsOf('amy-zulu').made.includes(entry), false, 'and nothing is counted for the others');
    assert.deepEqual(await file(ben, inv), filed, '(the very same request again is answered as before)');
    assert.equal(JSON.stringify(countsOf('ben-zulu')), counts);
    // the first invitation still works, and takes its place
    assert.equal(await usable(inv), true);
    const name = `bee${n}-zulu`;
    if (n < 3) {
      await client.enroll(pk(name), { invite: inv.link });
      benJoined += 1;
      assert.deepEqual(await close(ben, inv, inv.keep, { collected: true }), { closed: true, joined: true, used: benJoined });
    } else {
      assert.equal(filed.only, 'member');
      await rejects(client.enroll(pk(name), { invite: inv.link }), 403, 'wrong_invite');
      assert.deepEqual(await close(ben, inv), { closed: true, joined: false, used: 3 });
    }
    assert.deepEqual([Boolean(idOf(name)), countsOf('ben-zulu').places, countsOf('ben-zulu').made, shutAt(inv.link)], [n < 3, benJoined, [], true]);
  }
  assert.deepEqual((await client.whoami(ben)).circle, { max: 3, used: 3 });

  // ---- an invitation the station has not finished making cannot be used ----
  // It is filed first, as a draft, and opened only once it is counted.
  const cat = await member('cat-zulu');
  const catCard = cardsOf['cat-zulu'];
  const first = mk(catCard);
  await file(cat, first);
  assert.deepEqual(await close(cat, first), { closed: true, joined: false, used: 0 });
  const [secret, epoch] = [randomBytes(32), b64u(randomBytes(12))];
  // (the server's part in a PIN, as given for an invitation: only one that is open gets the answer for the account it will make)
  const pinFor = async (inv) => {
    const hidden = pinBlind('Rx7k2Qp9');
    return b64u(pinFinalize(hidden, (await ask('/pin/eval', { invite: inv.code, epoch, tag: pinTag(secret), blinded: hidden.blinded })).evaluated));
  };
  const dead = async (inv, inviter) => {
    await rejects(client.checkInvite(inv.link), 403, 'invalid_invite');
    assert.deepEqual(await look(inv), [null]);
    await rejects(client.enroll(pk('ghost-zulu'), { invite: inv.link }), 403, 'invalid_invite');
    assert.equal(idOf('ghost-zulu'), undefined);
    await rejects(ask('/invites/use', { invite: inv.code, hello: sealHello(inv.link, ben, benCard, newTie(), publicIdentity(inviter)) }), 403, 'invalid_invite');
    await rejects(fresh().acceptInvite(ben, inv.link), 403, 'invalid_invite');
  };
  // (the station stops between filing it and counting it)
  const draft = mk(catCard);
  await countsStuck('cat-zulu', () => rejects(file(cat, draft), 500), [draft.code]);
  assert.deepEqual([inviteNote(draft.link).pending, inviteNote(draft.link).closed, countsOf('cat-zulu').made], [true, undefined, []]);
  await dead(draft, cat);
  const pinOfDraft = await pinFor(draft);
  // someone else's request for the same code does not get it, and leaves it as it is
  const draftNote = JSON.stringify(inviteNote(draft.link));
  await rejects(client.call(cat, '/invites/create', { code: draft.code, refund: mk(catCard).refund, made: draft.made }), 409, 'conflict');
  await rejects(file(ben, { ...mk(benCard), code: draft.code }), 409, 'conflict');
  assert.deepEqual([JSON.stringify(inviteNote(draft.link)), countsOf('cat-zulu').made], [draftNote, []]);
  // the device asks again (it got no proper answer): now it is counted, and open
  const finished = await file(cat, draft);
  assert.deepEqual(finished, { kind: 'human', grant: 'contact', expires_at: inviteNote(draft.link).expires_at });
  assert.deepEqual([inviteNote(draft.link).pending, countsOf('cat-zulu').made, await usable(draft)], [undefined, [counted(draft)], true]);
  assert.notEqual(await pinFor(draft), pinOfDraft);
  assert.deepEqual(await close(cat, draft), { closed: true, joined: false, used: 0 });
  assert.equal(await pinFor(draft), pinOfDraft, 'unfinished or cancelled, the answer for it is the one a dead invitation gets');
  // (the station stops between counting it and opening it: counted, and still not to be used)
  const counted2 = mk(catCard);
  await countsStuck('nobody-zulu', () => rejects(file(cat, counted2), 500), [counted2.code]);
  assert.deepEqual([inviteNote(counted2.link).pending, countsOf('cat-zulu').made], [true, [counted(counted2)]]);
  await dead(counted2, cat);
  assert.equal((await client.whoami(cat)).circle.used, 1);
  // its inviter's device closes it like any other: it never got an answer, so the invitation is in its list
  assert.deepEqual(await close(cat, counted2, b64u(randomBytes(16))), { closed: false, used: 1 });
  assert.deepEqual(await close(cat, counted2), { closed: true, joined: false, used: 0 });
  assert.deepEqual([shutAt(counted2.link), countsOf('cat-zulu').made], [true, []]);
  await dead(counted2, cat);

  // ---- a request that fails after the draft was filed: the draft is closed, and nothing stays counted ----
  // the count could not be written
  const lost = mk(catCard);
  await countsStuck('cat-zulu', () => rejects(file(cat, lost), 500));
  assert.deepEqual([shutAt(lost.link), countsOf('cat-zulu').made], [true, []]);
  // every try to write the count lost to another request
  const busy = mk(catCard);
  await countsStuck('cat-zulu', () => rejects(file(cat, busy), 503, 'busy'), [], 'lose');
  assert.deepEqual([shutAt(busy.link), countsOf('cat-zulu').made], [true, []]);
  for (const inv of [lost, busy]) {
    await dead(inv, cat);
    await rejects(file(cat, inv), 409, 'conflict'); // (its code is taken for a day; the app makes a new one)
  }
  assert.deepEqual(countsOf('cat-zulu').made, []);
  // cancelled from another device in the moment it was being opened
  const pulled = mk(catCard);
  const [realUpdate, pulledIx] = [backend.updateMark, vault.index('invite', pulled.code)];
  let cancelled = null;
  backend.updateMark = async (ix, ...rest) => {
    if (ix === pulledIx) { backend.updateMark = realUpdate; cancelled = await fresh().call(cat, '/invites/close', { code: pulled.code, keep: pulled.keep }); }
    return realUpdate.call(backend, ix, ...rest);
  };
  await rejects(file(cat, pulled), 409, 'conflict').finally(() => { backend.updateMark = realUpdate; });
  assert.deepEqual([cancelled, shutAt(pulled.link), countsOf('cat-zulu').made], [{ closed: true, joined: false, used: 0 }, true, []]);
  await dead(pulled, cat);
  // the same request four times at once: one invitation, counted once, and every answer the same
  let calm = jittery();
  const quad = mk(catCard);
  const four = await Promise.all([0, 1, 2, 3].map(async () => {
    const res = await raw(cat, '/invites/create', JSON.stringify({ code: quad.code, refund: quad.refund, made: quad.made }));
    return [res.status, await res.json()];
  })).finally(calm);
  assert.deepEqual(four, Array.from({ length: 4 }, () => [201, { kind: 'human', grant: 'contact', expires_at: inviteNote(quad.link).expires_at }]));
  assert.deepEqual([countsOf('cat-zulu').made, await usable(quad), inviteNote(quad.link).pending], [[counted(quad)], true, undefined]);
  // (one of the two opens it in the moment the other was about to: the other finds it open, and leaves it so)
  assert.deepEqual(await close(cat, quad), { closed: true, joined: false, used: 0 });
  const twin = mk(catCard);
  const twinIx = vault.index('invite', twin.code);
  let other = null;
  backend.updateMark = async (ix, ...rest) => {
    if (ix === twinIx) { backend.updateMark = realUpdate; other = await fresh().call(cat, '/invites/create', { code: twin.code, refund: twin.refund, made: twin.made }); }
    return realUpdate.call(backend, ix, ...rest);
  };
  const mine = await file(cat, twin).finally(() => { backend.updateMark = realUpdate; });
  assert.deepEqual([mine, other], [other, { kind: 'human', grant: 'contact', expires_at: inviteNote(twin.link).expires_at }]);
  assert.deepEqual([countsOf('cat-zulu').made, await usable(twin), inviteNote(twin.link).pending], [[counted(twin)], true, undefined]);
  // Six requests at once for the one place that is left: one gets it. The
  // others were filed as drafts before the count said no; each is closed,
  // and counted for nothing.
  assert.deepEqual(await close(cat, twin), { closed: true, joined: false, used: 0 });
  tick(24 * 3600e3); // (another day: thirty invitations in one, and what follows is refused for other reasons)
  for (let n = 0; n < 2; n++) await file(cat, mk(catCard));
  assert.equal(taken('cat-zulu'), 2);
  const six = Array.from({ length: 6 }, () => mk(catCard));
  calm = jittery();
  let answers = await Promise.all(six.map((inv) => statusOf(cat, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made, kind: 'agent' }))).finally(calm);
  assert.deepEqual([...answers].sort(), [201, 429, 429, 429, 429, 429]);
  assert.deepEqual([taken('cat-zulu'), countsOf('cat-zulu').made.length], [3, 3]);
  for (const [n, inv] of six.entries()) {
    const won = answers[n] === 201;
    assert.deepEqual([await usable(inv), countsOf('cat-zulu').made.includes(counted(inv))], [won, won]);
    // (one refused before its draft was filed left nothing; one refused after it left its code closed)
    if (!won) { assert.ok(inviteNote(inv.link) === null || shutAt(inv.link)); await dead(inv, cat); }
  }
  // ... and for the tenth invitation an account may have out
  for (let n = 0; n < 6; n++) assert.equal((await file(cat, mk(catCard))).only, 'member');
  assert.equal(countsOf('cat-zulu').made.length, 9);
  const five = Array.from({ length: 5 }, () => mk(catCard));
  calm = jittery();
  answers = await Promise.all(five.map((inv) => statusOf(cat, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made }))).finally(calm);
  assert.deepEqual([...answers].sort(), [201, 429, 429, 429, 429]);
  assert.deepEqual([taken('cat-zulu'), countsOf('cat-zulu').made.length], [3, 10]);
  for (const [n, inv] of five.entries()) {
    const won = answers[n] === 201;
    assert.deepEqual([await usable(inv), countsOf('cat-zulu').made.includes(`m:${counted(inv)}`)], [won, won]);
    if (!won) assert.ok(inviteNote(inv.link) === null || shutAt(inv.link));
  }
  assert.equal(inviteNotes().filter((n) => n.record.pending).length, 0, 'no draft is left behind');

  // ---- a closed code stays closed for a day ----
  const again = mk(amyCard);
  const dan = await member('dan-zulu');
  await file(dan, again);
  assert.deepEqual(await close(dan, again), { closed: true, joined: false, used: 0 });
  await rejects(file(dan, again), 409, 'conflict');
  await rejects(file(amy, again), 409, 'conflict');
  tick(24 * 3600e3 - 60e3);
  await sweep();
  assert.equal(shutAt(again.link), true);
  await rejects(file(dan, again), 409, 'conflict');
  assert.deepEqual(countsOf('dan-zulu').made, []);
  tick(61e3);
  await sweep();
  assert.equal(inviteNote(again.link), null, 'swept');
  assert.equal((await file(dan, again)).kind, 'human');
  assert.deepEqual([countsOf('dan-zulu').made, await usable(again)], [[counted(again)], true]);
  assert.deepEqual(await close(dan, again), { closed: true, joined: false, used: 0 });

  // ---- a close that stopped half way is finished by asking again ----
  // Closed on file first, then off the count: stopped in between, the
  // invitation is dead and still counted, never the other way round.
  const half = mk(cardsOf['dan-zulu']);
  await file(dan, half);
  await countsStuck('dan-zulu', () => rejects(close(dan, half), 500));
  assert.deepEqual([inviteNote(half.link).closed, inviteNote(half.link).shut, countsOf('dan-zulu').made], [true, undefined, [counted(half)]]);
  await dead(half, dan);
  assert.equal((await client.whoami(dan)).circle.used, 1);
  await rejects(file(dan, half), 409, 'conflict');
  assert.deepEqual(countsOf('dan-zulu').made, [counted(half)], '(asking for it again does not take it off the count either)');
  assert.deepEqual(await close(dan, half), { closed: true, joined: false, used: 0 });
  assert.deepEqual([shutAt(half.link), countsOf('dan-zulu').made], [true, []]);
  // the same for one that is no longer on file (it ran out and was swept away)
  const stale = mk(cardsOf['dan-zulu']);
  await file(dan, stale);
  await backend.removeMark(vault.index('invite', stale.code));
  await countsStuck('dan-zulu', () => rejects(close(dan, stale), 500));
  assert.deepEqual([shutAt(stale.link), countsOf('dan-zulu').made], [true, [counted(stale)]]);
  await rejects(file(dan, stale), 409, 'conflict');
  assert.deepEqual(await close(dan, stale), { closed: false, used: 0 });
  assert.deepEqual([shutAt(stale.link), countsOf('dan-zulu').made], [true, []]);
  // and with someone who joined: the place is taken once, however often the close is asked
  const withJoin = mk(cardsOf['dan-zulu']);
  await file(dan, withJoin);
  await client.enroll(pk('dee-zulu'), { invite: withJoin.link });
  await countsStuck('dan-zulu', () => rejects(close(dan, withJoin, withJoin.keep, { collected: true }), 500));
  assert.deepEqual([inviteNote(withJoin.link).closed, inviteNote(withJoin.link).shut, countsOf('dan-zulu').places, countsOf('dan-zulu').made], [true, undefined, 0, [counted(withJoin)]]);
  assert.deepEqual(await look(withJoin), [null]);
  assert.deepEqual(await close(dan, withJoin, withJoin.keep, { collected: true }), { closed: true, joined: true, used: 1 });
  assert.deepEqual(await close(dan, withJoin, withJoin.keep, { collected: true }), { closed: false, used: 1 });
  assert.deepEqual([shutAt(withJoin.link), countsOf('dan-zulu').places, countsOf('dan-zulu').made], [true, 1, []]);

  // ---- someone signs up while their invitation is being cancelled ----
  // (after the station has read it as open, before it has marked it closed)
  const tight = mk(cardsOf['dan-zulu']);
  await file(dan, tight);
  const tightIx = vault.index('invite', tight.code);
  backend.updateMark = async (ix, ...rest) => {
    if (ix === tightIx) { backend.updateMark = realUpdate; await fresh().enroll(pk('dot-zulu'), { invite: tight.link }); }
    return realUpdate.call(backend, ix, ...rest);
  };
  await rejects(close(dan, tight), 409, 'invite_used').finally(() => { backend.updateMark = realUpdate; });
  assert.ok(idOf('dot-zulu'), 'they got in');
  assert.deepEqual([inviteNote(tight.link).used.how, countsOf('dan-zulu').places, countsOf('dan-zulu').made], ['enroll', 1, [counted(tight)]], 'and their place is counted');
  assert.deepEqual((await client.whoami(dan)).circle, { max: 3, used: 2 });
  assert.deepEqual(await close(dan, tight, tight.keep, { collected: true }), { closed: true, joined: true, used: 2 });

  // ---- everything at once, over and over ----
  // For one code: the same invitation asked for three times, closed twice
  // by its inviter (once saying it was collected) and once by someone
  // without what the inviter kept, two people signing up with it and one
  // account using it. For `tom`, also the two requests that name the same
  // code with other values. After every round: an invitation that can be
  // used is on the count; whoever got in took a place, once; and nobody
  // has brought in more than three.
  const storm = async (who, name, hostile, rounds, joinedNames = []) => {
    const devices = [fresh(), fresh()];
    for (const d of devices) await d.health();
    for (let r = 0; r < rounds; r++) {
      if (r % 5 === 4) tick(24 * 3600e3); // (thirty invitations a day)
      const inv = mk(cardsOf[name]);
      const alt = b64u(randomBytes(16));
      const entries = [counted(inv), countedAs(alt, inv.code)].flatMap((e) => [e, `m:${e}`]);
      const was = countsOf(name) ?? { places: 0, made: [] };
      const enrollers = [`${name.slice(0, 3)}${r}a-zulu`, `${name.slice(0, 3)}${r}b-zulu`];
      const later = (f, from = 0, to = 12) => new Promise((res) => { setTimeout(res, from + Math.random() * (to - from)); }).then(f);
      const body = { code: inv.code, refund: inv.refund, made: inv.made };
      const still = jittery();
      // (the closes and the people come at any moment, from before the invitation is open to well after)
      const [got] = await Promise.all([
        Promise.all(enrollers.map((n, i) => later(() => devices[i].enroll(pk(n), { invite: inv.link }).then(() => true, () => false), 30, 170))),
        ...[0, 1, 2].map(() => later(() => statusOf(who, '/invites/create', body))),
        later(() => statusOf(who, '/invites/close', { code: inv.code, keep: inv.keep }), 0, 300),
        later(() => statusOf(who, '/invites/close', { code: inv.code, keep: inv.keep, collected: true }), 0, 300),
        later(() => statusOf(who, '/invites/close', { code: inv.code, keep: alt, collected: true }), 0, 300),
        later(() => ask('/invites/use', { invite: inv.code, hello: sealHello(inv.link, ben, benCard, newTie(), publicIdentity(who)) }).then(() => 'used', () => null), 30, 250),
        ...(hostile ? [
          later(() => statusOf(who, '/invites/create', { ...body, refund: inviteRefund(alt) })),
          later(() => statusOf(who, '/invites/create', { ...body, made: inviteMade(alt) })),
        ] : []),
      ]).finally(still);
      const got1 = enrollers.filter((n) => idOf(n));
      assert.deepEqual(got.filter(Boolean).length, got1.length);
      assert.ok(got1.length <= 1, 'one invitation, one account');
      joinedNames.push(...got1);
      const [now, note] = [countsOf(name) ?? { places: 0, made: [] }, inviteNote(inv.link)];
      const entry = now.made.find((m) => entries.includes(m));
      // (1) what can be used is counted
      if (await usable(inv)) assert.ok(entry, `round ${r}: an open invitation that is not on the count`);
      // (2) whoever joined took a place: the invitation still stands in the count, or the place does
      if (got1.length) assert.ok(note && (note.shut || note.used?.how === 'enroll'), `round ${r}`);
      assert.equal(now.places, was.places + (got1.length && !(entry && !entry.startsWith('m:')) ? 1 : 0), `round ${r}: places`);
      assert.ok(now.places + now.made.filter((m) => !m.startsWith('m:')).length >= joinedNames.length, `round ${r}: fewer places taken than accounts that joined`);
      assert.ok(joinedNames.length <= 3, `round ${r}: more than three got in`);
      // (3) an entry comes off the count only while its code is held closed
      if (!entry && note) assert.ok(note.shut || note.closed, `round ${r}: off the count, and not closed on file`);
      // its inviter's device collects and closes
      const done = await close(who, inv, inv.keep, { collected: true });
      const after = countsOf(name) ?? { places: 0, made: [] };
      if (inviteNote(inv.link) && !shutAt(inv.link)) {
        // One of the two requests with other values got there first: it is the
        // invitation on file, nobody can close it, and it stays counted.
        assert.ok(hostile && after.made.some((m) => entries.includes(m)) && done.closed === false, `round ${r}: left open and uncounted`);
        byHand.push(inv.code);
      } else {
        assert.equal(await usable(inv), false);
        assert.deepEqual([after.made.some((m) => entries.includes(m)), after.places], [false, was.places + got1.length], `round ${r}: after closing`);
      }
    }
    return joinedNames;
  };
  const [sam, tom] = [await member('sam-zulu'), await member('tom-zulu')];
  // (sam has brought in two already: every round is about the one place that is left)
  const viaSam = [];
  for (const name of ['sam1-zulu', 'sam2-zulu']) {
    const inv = mk(cardsOf['sam-zulu']);
    await file(sam, inv);
    await client.enroll(pk(name), { invite: inv.link });
    await close(sam, inv, inv.keep, { collected: true });
    viaSam.push(name);
  }
  await storm(sam, 'sam-zulu', false, 12, viaSam);
  assert.deepEqual([(await client.whoami(sam)).circle, countsOf('sam-zulu').made, countsOf('sam-zulu').places], [{ max: 3, used: viaSam.length }, [], viaSam.length]);
  assert.ok(viaSam.length <= 3 && viaSam.every((n) => idOf(n)));
  const viaTom = await storm(tom, 'tom-zulu', true, 12);
  assert.ok(viaTom.length <= 3 && taken('tom-zulu') >= viaTom.length);
  assert.ok((await client.whoami(tom)).circle.used >= viaTom.length);
  // the admin, who has no limit on places: counted all the same
  tick(24 * 3600e3);
  await client.whoami(chief);
  const placesBefore = countsOf(names.chief).places;
  const stormAdmin = async () => {
    const got = [];
    for (let r = 0; r < 6; r++) {
      const inv = mk(await cardOf(chief));
      const still = jittery();
      const name = `adm${r}-zulu`;
      await Promise.all([
        ...[0, 1].map(() => statusOf(chief, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made })),
        new Promise((res) => { setTimeout(res, 6); }).then(() => fresh().enroll(pk(name), { invite: inv.link })).catch(() => null),
        new Promise((res) => { setTimeout(res, 3 + Math.random() * 10); }).then(() => statusOf(chief, '/invites/close', { code: inv.code, keep: inv.keep })),
      ]).finally(still);
      if (idOf(name)) got.push(name);
      if (await usable(inv)) assert.ok(countsOf(names.chief).made.includes(counted(inv)));
      await close(chief, inv, inv.keep, { collected: true });
      assert.deepEqual([countsOf(names.chief).made.includes(counted(inv)), countsOf(names.chief).places, await usable(inv)], [false, placesBefore + got.length, false]);
    }
    return got;
  };
  const viaChief = await stormAdmin();

  // (what nobody can close is taken away by hand, with the accounts of this test)
  for (const name of ['amy-zulu', 'cat-zulu', 'dan-zulu', 'tom-zulu']) {
    const who = { 'amy-zulu': amy, 'cat-zulu': cat, 'dan-zulu': dan, 'tom-zulu': tom }[name];
    assert.equal((await client.whoami(who)).codename, name);
  }
  for (const code of byHand) await backend.removeMark(vault.index('invite', code));
  for (const n of inviteNotes()) await backend.removeMark(n.ix);
  notesNameNobody();
  await purge('amy-zulu', 'ben-zulu', 'cat-zulu', 'dan-zulu', 'sam-zulu', 'tom-zulu', 'mix0-zulu', 'mix1-zulu', 'mix2-zulu', 'bee0-zulu', 'bee1-zulu', 'bee2-zulu', 'dee-zulu', 'dot-zulu', ...viaSam, ...viaTom, ...viaChief);
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
  assert.equal(leaked(['zulu', 'refund', 'check', 'pending', 'shut', 'closed', 'salt', 'hello']), undefined);
  tick(24 * 3600e3 + 16 * 60e3);
  await sweep();
  assert.equal(shutNotes().filter((n) => !n.record.joined).length, 0, 'a day later the closed codes are gone too (but for those someone joined with)');
});

test('everyone who joins takes one place: whoever closes the invitation first, whenever an AI agent is deleted, and whatever the clean-up crosses', { skip: remote && 'local only' }, async () => {
  tick(24 * 3600e3); // (another day: the admin makes at most thirty invitations in one, like everyone)
  const pk = freshKeys;
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const mk = (card) => { const inv = newInvite(card); return { ...inv, code: inviteParts(inv.link).code }; };
  const file = (who, inv, extra = {}) => client.call(who, '/invites/create', { code: inv.code, refund: inv.refund, made: inv.made, ...extra });
  const close = (who, inv, extra = {}) => client.call(who, '/invites/close', { code: inv.code, keep: inv.keep, ...extra });
  const sweep = () => handler(new Request('http://station.test/api/v1/sweep', { method: 'POST' }));
  const taken = (name) => { const c = countsOf(name); return Math.max(0, c.places + c.made.filter((m) => !m.startsWith('m:')).length); };
  const member = async (name) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(chief)).code });
    await client.whoami(chief);
    return [who, await cardOf(who)];
  };
  const [eve, eveCard] = await member('eve-zulu');
  const [fay, fayCard] = await member('fay-zulu');

  // ---- an AI agent deleted first, its invitation closed by a deactivation afterwards ----
  // (the deactivation used to take the invitation off the count without
  // counting that someone had joined: with the place the deletion had given
  // back, every round left one place more than there is)
  for (let n = 0; n < 3; n++) {
    const inv = mk(eveCard);
    await file(eve, inv, { kind: 'agent' });
    await client.enroll(pk(`cbot${n}-zulu`), { invite: inv.link });
    assert.equal(taken('eve-zulu'), 1);
    assert.equal((await client.call(eve, '/agents/remove', { codename: `cbot${n}-zulu`, keep: inv.keep })).account_deleted, true);
    assert.deepEqual([countsOf('eve-zulu').places, taken('eve-zulu')], [-1, 0], 'for a moment: its invitation is not closed yet');
    await client.call(eve, '/account/deactivate', { invites: [{ code: inv.code, keep: inv.keep }] });
    await client.call(eve, '/account/reactivate', {});
    assert.deepEqual([countsOf('eve-zulu').places, countsOf('eve-zulu').made, countsOf('eve-zulu').gone.length], [0, [], n + 1]);
    assert.deepEqual([shutAt(inv.link), inviteNote(inv.link).joined], [true, true]);
  }
  for (let n = 0; n < 3; n++) {
    const inv = mk(eveCard);
    assert.equal((await file(eve, inv)).only, undefined);
    await client.enroll(pk(`cper${n}-zulu`), { invite: inv.link });
    assert.equal((await close(eve, inv, { collected: true })).used, n + 1);
  }
  const fourth = mk(eveCard);
  assert.equal((await file(eve, fourth)).only, 'member', 'three joined: no place left');
  await rejects(file(eve, mk(eveCard), { kind: 'agent' }), 429, 'circle_full');
  await close(eve, fourth);

  // ---- another account that has the inviter's `keep` closes first ----
  // (nothing is on that account's count, so nothing is counted there; the
  // note keeps saying that someone joined, for good, and the place is
  // counted when the inviter closes, at once or much later)
  const eveCounts = JSON.stringify(countsOf('eve-zulu'));
  const d1 = mk(fayCard);
  await file(fay, d1);
  await client.enroll(pk('dper0-zulu'), { invite: d1.link });
  assert.deepEqual(await close(eve, d1, { collected: true }), { closed: true, joined: true, used: 3 });
  assert.equal(JSON.stringify(countsOf('eve-zulu')), eveCounts);
  assert.deepEqual([shutAt(d1.link), inviteNote(d1.link).joined, taken('fay-zulu')], [true, true, 1]);
  assert.deepEqual(await close(fay, d1, { collected: true }), { closed: false, used: 1 });
  assert.deepEqual([countsOf('fay-zulu').places, countsOf('fay-zulu').made], [1, []]);
  assert.deepEqual(await close(fay, d1, { collected: true }), { closed: false, used: 1 }, 'asked again: counted once');
  const d2 = mk(fayCard);
  await file(fay, d2);
  await client.enroll(pk('dper1-zulu'), { invite: d2.link });
  assert.equal((await close(eve, d2, { collected: true })).joined, true);
  tick(24 * 3600e3 + 60e3);
  await sweep();
  assert.deepEqual([shutAt(d2.link), inviteNote(d2.link).joined], [true, true], 'not swept');
  assert.deepEqual(await close(fay, d2), { closed: false, used: 2 });
  assert.deepEqual([countsOf('fay-zulu').places, countsOf('fay-zulu').made], [2, []]);
  // one nobody joined with: its place comes back, at once or after the sweep
  const d3 = mk(fayCard);
  await file(fay, d3);
  assert.deepEqual(await close(eve, d3), { closed: true, joined: false, used: 3 });
  assert.equal(taken('fay-zulu'), 3);
  tick(24 * 3600e3 + 60e3);
  await sweep();
  assert.equal(inviteNote(d3.link), null);
  assert.deepEqual(await close(fay, d3), { closed: false, used: 2 });
  assert.deepEqual([countsOf('fay-zulu').places, countsOf('fay-zulu').made, shutAt(d3.link)], [2, [], true]);

  // ---- an AI agent signs up in the very moment its owner deactivates ----
  // (its invitation is marked used, its account not on file yet: the place
  // is counted all the same, and its owner can still delete it)
  const g = mk(fayCard);
  await file(fay, g, { kind: 'agent' });
  const insert = backend.insertOperative;
  let reached; let release;
  const atInsert = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.insertOperative = async (row) => { reached(); await held; return insert.call(backend, row); };
  const signing = fresh().enroll(pk('gbot-zulu'), { invite: g.link });
  await atInsert;
  backend.insertOperative = insert;
  await client.call(fay, '/account/deactivate', { invites: [{ code: g.code, keep: g.keep }] });
  release();
  await signing;
  await client.call(fay, '/account/reactivate', {});
  assert.ok(idOf('gbot-zulu'), 'the agent got in');
  assert.deepEqual([countsOf('fay-zulu').places, countsOf('fay-zulu').made, taken('fay-zulu')], [3, [], 3], 'and is counted');
  assert.equal((await client.call(fay, '/agents/remove', { codename: 'gbot-zulu', keep: g.keep })).account_deleted, true);
  assert.deepEqual([idOf('gbot-zulu'), countsOf('fay-zulu').places], [undefined, 2]);
  // (seen by the deactivation: deleted with it, and the place it took comes back once)
  const g2 = mk(fayCard);
  await file(fay, g2, { kind: 'agent' });
  await client.enroll(pk('gbot2-zulu'), { invite: g2.link });
  const goneBefore = countsOf('fay-zulu').gone.length;
  await client.call(fay, '/account/deactivate', { invites: [{ code: g2.code, keep: g2.keep }] });
  await client.call(fay, '/account/reactivate', {});
  assert.deepEqual([idOf('gbot2-zulu'), countsOf('fay-zulu').places, countsOf('fay-zulu').made, countsOf('fay-zulu').gone.length], [undefined, 2, [], goneBefore + 1]);
  await rejects(client.call(fay, '/agents/remove', { codename: 'gbot2-zulu', keep: g2.keep }), 404);
  assert.equal(countsOf('fay-zulu').places, 2);

  // ---- two accounts that both have an agent's `keep` delete it at the same moment ----
  // (one agent, one place back: its record is claimed for whoever got there
  // first, and the other is told there is no such agent of theirs)
  tick(24 * 3600e3);
  for (let n = 0; n < 6; n++) {
    const [owner, ownerName, ownerCard] = taken('fay-zulu') < 3 ? [fay, 'fay-zulu', fayCard] : [eve, 'eve-zulu', eveCard];
    const inv = mk(ownerCard);
    await file(owner, inv, { kind: 'agent' });
    await client.enroll(pk(`ebot${n}-zulu`), { invite: inv.link });
    assert.equal((await close(owner, inv, { collected: true })).joined, true);
    const sum = () => countsOf('eve-zulu').places + countsOf('fay-zulu').places;
    const before = sum();
    const calm = n % 2 ? jittery() : () => {};
    const answers = await Promise.all([eve, fay].map((who) => raw(who, '/agents/remove', JSON.stringify({ codename: `ebot${n}-zulu`, keep: inv.keep })).then((r) => r.status))).finally(calm);
    assert.deepEqual([...answers].sort(), [200, 404], `round ${n}`);
    assert.deepEqual([idOf(`ebot${n}-zulu`), sum()], [undefined, before - 1], `round ${n}: one place back, not two (${ownerName})`);
    // (asked again by either: nothing more)
    for (const who of [eve, fay]) await rejects(client.call(who, '/agents/remove', { codename: `ebot${n}-zulu`, keep: inv.keep }), 404);
    assert.equal(sum(), before - 1);
  }
  assert.ok(countsOf('eve-zulu').places >= 0 && countsOf('fay-zulu').places >= 0 && countsOf('eve-zulu').places + countsOf('fay-zulu').places === 5);
  // (whichever of the two has a place left makes the next one)
  const [sw, swName, swCard] = taken('fay-zulu') < 3 ? [fay, 'fay-zulu', fayCard] : [eve, 'eve-zulu', eveCard];
  assert.equal(taken(swName), 2);

  // ---- the clean-up removes only the note it read ----
  // (a code that has been closed for its day can be filed again; if that
  // happens while the clean-up is on its way to the old note, the new
  // invitation, and whoever joined with it, must not go with it)
  const s1 = mk(swCard);
  await file(sw, s1);
  assert.equal((await close(sw, s1)).closed, true);
  tick(24 * 3600e3 + 60e3);
  const all = backend.allMarks;
  let crossed = false;
  backend.allMarks = async () => {
    const rows = await all.call(backend);
    if (!crossed) {
      crossed = true;
      await file(sw, s1);
      await fresh().enroll(pk('sper-zulu'), { invite: s1.link });
    }
    return rows;
  };
  await sweep();
  backend.allMarks = all;
  assert.ok(crossed && idOf('sper-zulu'));
  assert.equal(inviteNote(s1.link)?.used?.how, 'enroll', 'still on file');
  assert.deepEqual(await close(sw, s1, { collected: true }), { closed: true, joined: true, used: 3 });
  assert.deepEqual([countsOf(swName).places, countsOf(swName).made], [3, []]);
  await backend.removeMark(vault.index('invite', s1.code), 'not what is there');
  assert.equal(shutAt(s1.link), true);

  notesNameNobody();
  await purge('eve-zulu', 'fay-zulu', 'cper0-zulu', 'cper1-zulu', 'cper2-zulu', 'dper0-zulu', 'dper1-zulu', 'sper-zulu');
  await client.whoami(chief);
});

test('with no place left, an account can still invite someone who already has an account', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = freshKeys;
  const join = async (inviter, name) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    await client.whoami(inviter);
    return who;
  };
  const refusal = async (p) => { try { await p; } catch (e) { return [e.status, e.code, e.message]; } throw new Error('expected a refusal'); };
  const mia = await join(chief, 'mia-zulu');
  const ned = await join(chief, 'ned-zulu');
  await join(mia, 'kid-zulu');
  const [o1, o2] = [await client.createInvite(mia), await client.createInvite(mia, { kind: 'agent' })];
  assert.deepEqual([o1.only, o2.only], [undefined, undefined]);
  assert.deepEqual((await client.whoami(mia)).circle, { max: 3, used: 3 }, 'one who joined and two invitations out');

  // nothing that makes a new account any more ...
  assert.deepEqual(await refusal(client.createInvite(mia, { kind: 'agent' })),
    [429, 'circle_full', 'This account has brought in 3 new people or AI agents, which is all one account can. It can still invite someone who already has an account.']);
  await rejects(client.createInvite(mia, { grant: 'handler' }), 403, 'forbidden');
  // ... but an invitation for a person is made all the same: it connects two accounts, and takes no place
  const m = await client.createInvite(mia, { label: 'ned from work' });
  assert.deepEqual([m.kind, m.grant, m.only], ['human', 'contact', 'member']);
  assert.deepEqual((await client.whoami(mia)).circle, { max: 3, used: 3 });
  const entry = (await bookOf(mia)).invites.find((i) => i.l === m.code);
  assert.equal(entry.o, 1, 'the device keeps that with the invitation');
  assert.equal((await bookOf(mia)).invites.filter((i) => i.o === 1).length, 1);
  assert.deepEqual(countsOf('mia-zulu').made.filter((x) => x.startsWith('m:')), [`m:${countedAs(entry.k, m.id)}`]);
  assert.equal(countsOf('mia-zulu').made.length, 3);
  assert.deepEqual([inviteNote(m.code).only, inviteNote(o1.code).only], ['member', undefined]);
  for (const c of [client, fresh()]) {
    const listed = (await c.listInvites(mia)).invites;
    assert.deepEqual(listed.map((i) => [i.id, i.only]).sort(), [[m.id, 'member'], [o1.id, undefined], [o2.id, undefined]].sort());
  }
  // whoever opens the link is told what it is for
  assert.deepEqual(await client.checkInvite(m.code), { valid: true, kind: 'human', grant: 'contact', expires_at: m.expires_at, only: 'member' });
  assert.equal((await client.checkInvite(o1.code)).only, undefined);
  assert.deepEqual((await ask('/invites/look', { codes: [m.id, o1.id] })).invites.map((i) => [i.state, i.only]), [['open', 'member'], ['open', undefined]]);
  assert.deepEqual(await client.openInvite(ned, m.code), { from: 'mia-zulu', expires_at: m.expires_at });

  // Signing up with it is refused, saying why. It is not used up by that, and
  // nothing is counted: it cannot tell anyone which usernames are taken.
  const strikes = backend._tables.strikes.size;
  for (let i = 0; i < 12; i++) {
    assert.deepEqual(await refusal(client.enroll(pk(i % 2 ? 'new-zulu' : names.chief), { invite: m.code })),
      [403, 'wrong_invite', 'That invitation is for someone who already has an account. Sign in to connect.']);
  }
  assert.equal(backend._tables.strikes.size, strikes);
  assert.equal(inviteNote(m.code).used, undefined);
  assert.equal(idOf('new-zulu'), undefined);
  assert.equal((await client.checkInvite(m.code)).valid, true);
  // The server's part in a PIN is given for an invitation that will make an
  // account. For this one the answer is the one a dead invitation gets.
  const [secret, epoch] = [randomBytes(32), b64u(randomBytes(12))];
  const hardenedFor = async (code) => {
    const hidden = pinBlind('Rx7k2Qp9');
    const answer = await ask('/pin/eval', { invite: code, epoch, tag: pinTag(secret), blinded: hidden.blinded });
    return b64u(pinFinalize(hidden, answer.evaluated));
  };
  const [memberOpen, plainOpen] = [await hardenedFor(m.id), await hardenedFor(o1.id)];
  assert.equal(await hardenedFor(o1.id), plainOpen, '(the same question gets the same answer)');

  // used by an account that exists, it connects the two
  assert.deepEqual(await client.acceptInvite(ned, m.code), { connected: 'mia-zulu' });
  const view = await client.whoami(mia);
  assert.deepEqual(view.contacts.filter((c) => c.codename === 'ned-zulu').map((c) => [c.invited_by_me, c.hint]), [[true, 'ned from work']]);
  assert.deepEqual(view.circle, { max: 3, used: 3 });
  assert.deepEqual([countsOf('mia-zulu').places, countsOf('mia-zulu').made.length, countsOf('mia-zulu').made.some((x) => x.startsWith('m:'))], [1, 2, false]);
  assert.equal(shutAt(m.code), true);
  const d = await client.sendDrop(mia, { to: 'ned-zulu', plaintext: 'no place needed' });
  assert.equal((await client.readDrop(ned, d.dropId)).plaintext, 'no place needed');
  await client.burnDrop(ned, d.dropId);
  assert.equal(await hardenedFor(m.id), memberOpen, 'open or gone, the answer for it was the same');
  // with a place free again, the next invitation is an ordinary one
  await client.revokeInvite(mia, o1.id);
  assert.notEqual(await hardenedFor(o1.id), plainOpen, '(an ordinary invitation answers for its account only while it is open)');
  assert.equal((await client.whoami(mia)).circle.used, 2);
  const o3 = await client.createInvite(mia);
  assert.equal(o3.only, undefined);
  assert.equal((await client.whoami(mia)).circle.used, 3);

  // by hand: sent twice, it is counted once and answered the same
  const miaCard = await cardOf(mia);
  const byHand = newInvite(miaCard);
  const code = inviteParts(byHand.link).code;
  const filed = await client.call(mia, '/invites/create', { code, refund: byHand.refund, made: byHand.made });
  assert.equal(filed.only, 'member');
  assert.deepEqual(await client.call(mia, '/invites/create', { code, refund: byHand.refund, made: byHand.made }), filed);
  assert.deepEqual(countsOf('mia-zulu').made.filter((x) => x.includes(countedAs(byHand.keep, code))), [`m:${countedAs(byHand.keep, code)}`]);
  // a code that is somebody else's: refused, and nothing stays counted under either spelling
  const theirs = await client.createInvite(chief);
  const squat = newInvite(miaCard);
  await rejects(client.call(mia, '/invites/create', { code: inviteParts(theirs.code).code, refund: squat.refund, made: squat.made }), 409, 'conflict');
  assert.equal(countsOf('mia-zulu').made.some((x) => x.includes(countedAs(squat.keep, inviteParts(theirs.code).code))), false);
  assert.equal(countsOf('mia-zulu').made.length, 3);
  await client.revokeInvite(chief, theirs.id);
  // Closed, it comes off the count. It never turns into a place taken,
  // whatever its note is made to say by someone who can write the database
  // with the master key in hand.
  const ix = vault.index('invite', code);
  const row = backend._tables.marks.get(ix);
  row.sealed = vault.seal('mark', ix, { ...vault.open('mark', ix, row.sealed), used: { how: 'enroll', hello: 'x', at: new Date(clock).toISOString() } });
  assert.deepEqual(await client.call(mia, '/invites/close', { code, keep: byHand.keep, collected: true }), { closed: true, joined: true, used: 3 });
  assert.deepEqual([countsOf('mia-zulu').places, countsOf('mia-zulu').made.some((x) => x.includes(countedAs(byHand.keep, code)))], [1, false]);
  // cancelled from the app, the same
  const m2 = await client.createInvite(mia);
  assert.equal(m2.only, 'member');
  assert.deepEqual(await client.revokeInvite(mia, m2.id), { revoked: true });
  assert.deepEqual([countsOf('mia-zulu').places, countsOf('mia-zulu').made.length, (await client.whoami(mia)).circle.used], [1, 2, 3]);
  // one that runs out unused is reclaimed like any other
  const m3 = await client.createInvite(mia);
  assert.equal(m3.only, 'member');
  tick(24 * 3600e3 + 1000);
  assert.deepEqual((await client.listInvites(mia)).invites, []);
  assert.deepEqual([countsOf('mia-zulu').places, countsOf('mia-zulu').made, (await client.whoami(mia)).circle.used], [1, [], 1]);
  // the admin has no limit on places, and so never makes one of these
  const adminInvite2 = await client.createInvite(chief);
  assert.equal(adminInvite2.only, undefined);
  await client.revokeInvite(chief, adminInvite2.id);

  await purge('mia-zulu', 'ned-zulu', 'kid-zulu');
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
  assert.equal(leaked(['zulu', 'member', 'only']), undefined);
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
  assert.deepEqual(await client.enroll(first.identity, { invite: inv.code, tag: first.tag, epoch: first.epoch }), { codename: name, role: 'operative', kind: 'human', book: true });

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
  // The hint never leaves the device: it is in the inviter's own contact list,
  // with the invitation and then with the contact, and in no note on the server.
  const hints = (await bookOf(chief)).invites.map((i) => i.h);
  assert.ok(hints.includes(cut.label) && hints.includes(wide.label) && hints.includes(undefined));
  assert.equal((await bookOf(chief)).contacts['hana-zulu'].h, inv.label);
  for (const i of [lone, cut, wide]) assert.deepEqual(Object.keys(inviteNote(i.code)).sort(), ['check', 'created_at', 'depth', 'expires_at', 'grant', 'kind', 'refund', 'salt', 'until']);
  for (const { text } of openedMarks()) for (const word of ['gymnasium', '好', 'aaaa', 'é']) assert.equal(text.includes(word), false);
  for (const i of [lone, cut, wide]) await client.revokeInvite(chief, i.id);
  // no hint asked for, none kept
  const plain = await client.createInvite(hana);
  const ivy = await deriveIdentity('ivy-zulu', phrase('ivy'));
  await client.enroll(ivy, { invite: plain.code });
  assert.equal('hint' in (await client.whoami(hana)).contacts.find((c) => c.codename === 'ivy-zulu'), false);
  // stored like everything else: unreadable, and no longer for having accents or emoji in it
  assert.equal(new Set([...backend._tables.books.values()].map((row) => row.sealed.length)).size, 1);
  const dump = Object.values(backend._tables).flatMap((t) => [...t.values()]).flatMap((row) => Object.values(row)).join(' ');
  // (words long enough not to turn up by chance in thousands of characters of sealed text)
  for (const leak of ['gymnasium', 'buddy ☕', 'ééé']) assert.equal(dump.includes(leak), false, `database dump leaks ${leak}`);

  // places: three in all, open invitations included
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 1 });
  await client.createInvite(hana, { label: 'never used' });
  await client.createInvite(hana);
  await rejects(client.createInvite(hana, { kind: 'agent' }), 429, 'circle_full');
  assert.deepEqual((await client.whoami(hana)).circle, { max: 3, used: 3 });
  // an invitation can be asked about by whoever holds its code, before they fill in anything
  const openOne = (await client.listInvites(hana)).invites[0];
  const never = await client.createInvite(chief);
  const asked = await client.checkInvite(never.code);
  assert.deepEqual(asked, { valid: true, kind: 'human', grant: 'contact', expires_at: never.expires_at });
  assert.deepEqual(await client.checkInvite(inviteParts(never.code).code), asked, 'the server knows it by a code that follows from the link, never by the link');
  assert.equal(Date.parse(never.expires_at) - clock, 24 * 3600e3, 'an invitation lasts a day');
  const rowsBefore = JSON.stringify(Object.values(backend._tables).map((t) => [...t.values()]));
  await rejects(client.checkInvite(inv.code), 403, 'invalid_invite'); // used
  await rejects(client.checkInvite(founderInvite), 403, 'invalid_invite'); // the station has its admin
  await rejects(client.checkInvite(randomToken(18)), 403, 'invalid_invite'); // made up
  await rejects(client.checkInvite('short'), 403, 'invalid_invite');
  await rejects(client.checkInvite(never.code.slice(0, 24)), 403, 'invalid_invite'); // part of a link is not its code
  assert.equal((await client.checkInvite(openOne.id)).valid, true);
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
  assert.deepEqual([countsOf('hana-zulu').places, countsOf('hana-zulu').made], [1, []]);
  await client.whoami(chief); // (the admin's own, which ran out with them)
  assert.equal(inviteNotes().length, 0, 'and they are off the books');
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
    await client.whoami(inviter);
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
  await rejects(client.call(una, '/invites/accept', { invite: inv.code }), 409, 'needs_update'); // (how it was asked before 2026-12-11)
  // The server is not told which account uses an invitation: the request is
  // not signed, and carries the code and a hello only its inviter can read.
  const unaRow = JSON.stringify(storedOperative(idOf('una-zulu')));

  assert.deepEqual(await client.acceptInvite(una, inv.code), { connected: 'vic-zulu' });
  assert.deepEqual(await namesOf(una), [names.chief, 'vex-zulu', 'vic-zulu']);
  const vicView = await client.whoami(vic);
  assert.deepEqual(vicView.contacts.map((c) => [c.codename, c.invited_by_me, c.hint]), [['una-zulu', true, 'una again']]);
  assert.equal((await client.whoami(una)).contacts.find((c) => c.codename === 'vic-zulu').invited_by_me, false, 'this time vic invited una');
  assert.deepEqual(vicView.circle, { max: 3, used: 0 }, 'no new account joined, so no place is taken');
  assert.deepEqual([countsOf('vic-zulu').places, countsOf('vic-zulu').made], [0, []]);
  assert.equal(JSON.stringify(storedOperative(idOf('una-zulu'))), unaRow, 'nothing about it is on either account');
  assert.equal(shutAt(inv.code), true, 'collected, and off the books');
  // on both lists, with the card each one's keys are found by, and the same secret
  assert.equal((await bookOf(una)).contacts['vic-zulu'].c, await cardOf(vic));
  assert.equal((await bookOf(vic)).contacts['una-zulu'].c, await cardOf(una));
  assert.equal((await tiesOf(una))['vic-zulu'], (await tiesOf(vic))['una-zulu']);
  assert.equal((await bookOf(una)).pending, undefined, 'nothing left half done');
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
  // The admin and an organizer the admin appointed are no contacts. They can
  // become contacts like any two accounts, by an invitation one of them uses;
  // deleting that connection leaves the organizer on the admin's list.
  const fromAdmin = await client.createInvite(chief);
  assert.deepEqual(await client.acceptInvite(organizer, fromAdmin.code), { connected: names.chief });
  let adminView = await client.whoami(chief);
  assert.ok(adminView.contacts.some((c) => c.codename === 'wim-zulu') && adminView.members.some((m) => m.codename === 'wim-zulu'));
  await client.removeContact(organizer, names.chief);
  adminView = await client.whoami(chief);
  assert.ok(!adminView.contacts.some((c) => c.codename === 'wim-zulu') && adminView.members.some((m) => m.codename === 'wim-zulu'));
  // ... whichever of the two deletes it
  assert.deepEqual(await client.acceptInvite(organizer, (await client.createInvite(chief)).code), { connected: names.chief });
  assert.ok((await client.whoami(chief)).contacts.some((c) => c.codename === 'wim-zulu'));
  assert.deepEqual(await client.removeContact(chief, 'wim-zulu'), { removed: 'wim-zulu', account_deleted: false });
  adminView = await client.whoami(chief);
  assert.ok(!adminView.contacts.some((c) => c.codename === 'wim-zulu') && adminView.members.some((m) => m.codename === 'wim-zulu'), 'the connection is deleted, and the organizer is an organizer still');
  assert.equal((await bookOf(chief)).members.filter((m) => m.n === 'wim-zulu').length, 1);
  assert.ok(!(await client.whoami(organizer)).contacts.some((c) => c.codename === names.chief));
  await client.revokeInvite(chief, forOrganizer.id);
  // an organizer connects with a plain account like anyone else; that takes none of the organizer's places
  const byOrganizer = await client.createInvite(organizer);
  assert.deepEqual(await client.acceptInvite(vic, byOrganizer.code), { connected: 'wim-zulu' });
  assert.deepEqual(await namesOf(organizer), ['vic-zulu']);
  assert.deepEqual((await client.whoami(organizer)).circle, { max: 3, used: 0 });
  for (let i = 0; i < 3; i++) await client.createInvite(organizer);
  await rejects(client.createInvite(organizer, { kind: 'agent' }), 429, 'circle_full');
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
  // (cut off as soon as the server has emptied the two mailboxes: the device never gets to save its list)
  const realRemove = backend.removeDropsOfBox;
  let emptied = 0;
  backend.removeDropsOfBox = async (...args) => { const done = await realRemove.apply(backend, args); if (++emptied === 2) cut = true; return done; };
  await assert.rejects(leaving.removeContact(una, 'vic-zulu'));
  backend.removeDropsOfBox = realRemove;
  assert.equal(emptied, 2);
  cut = false;
  assert.ok((await bookOf(una)).contacts['vic-zulu'], 'the list on file still names the contact');
  // (the next look, from any device, sees the closed mailboxes and takes the contact off the list)
  await rejects(client.removeContact(una, 'vic-zulu'), 404, 'no_such_contact');
  assert.ok(!(await namesOf(una)).includes('vic-zulu'));
  assert.equal((await bookOf(una)).contacts['vic-zulu'], undefined);
  assert.equal(backend._tables.drops.size, before, 'emptied in the same step');
  for (const box of [unaOut, unaIn]) await rejects(boxAsk(box, '/box/create', { stamp: await stampFor(una) }), 410, 'box_closed');
  assert.equal((await client.whoami(vic)).waiting.length, 0);
  await rejects(client.readDrop(vic, strand.dropId), 404, 'not_found');
  // Only someone who holds a mailbox can have it closed along with their own request: one made up, or signed for another request, is refused and nothing changes
  await client.acceptInvite(vic, (await client.createInvite(una)).code);
  await client.whoami(una); await client.whoami(vic);
  const live = await boxFrom(una, vic);
  const stranger = boxKeys(newTie(), 'una-zulu', 'vic-zulu');
  const keep = b64u(randomBytes(16));
  const forged = { ...closeList('/agents/remove', [live]), sigs: closeList('/agents/remove', [stranger]).sigs };
  assert.equal((await raw(una, '/agents/remove', JSON.stringify({ codename: 'vex-zulu', keep, close: forged }))).status, 401, 'a signature by another key');
  assert.equal((await raw(una, '/agents/remove', JSON.stringify({ codename: 'vex-zulu', keep, close: closeList('/account/deactivate', [live]) }))).status, 401, 'a list signed for another request');
  assert.equal((await raw(una, '/agents/remove', JSON.stringify({ codename: 'vex-zulu', keep, close: { ...closeList('/agents/remove', [live]), ts: String(clock - 5 * 60e3) } }))).status, 401, 'an old list');
  const clear = async (list, how = 'gone') => (await overWire('http://station.test/api/v1/box/clear', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...list, how, stamp: await stampFor(una) }),
  })).status;
  assert.equal(await clear({ ...closeList('/box/clear', [live], 'gone\n'), sigs: closeList('/box/clear', [stranger], 'gone\n').sigs }), 401);
  assert.equal(await clear(closeList('/account/deactivate', [live])), 401);
  assert.equal(await clear(closeList('/box/clear', [live], 'keys_changed\n')), 401, 'signed for closing it another way');
  assert.equal(await clear({ ...closeList('/box/clear', [live], 'gone\n'), ts: String(clock - 5 * 60e3) }), 401);
  assert.deepEqual((await boxLook(live)).closed, [null]);
  assert.ok((await namesOf(una)).includes('vic-zulu') && (await namesOf(una)).includes('vex-zulu'), 'a refused request deleted nothing');
  await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'still open' }).then((d) => client.recallDrop(una, d.dropId)).then(() => client.receipts(una)).then((r) => Promise.all(r.sent.map((d) => client.shredReceipt(una, d.drop_id))));
  await client.removeContact(una, 'vic-zulu');
  // ...and nothing that comes back when the two connect again: a new connection has a new secret and new mailboxes
  await client.acceptInvite(vic, (await client.createInvite(una)).code);
  const older = await client.sendDrop(una, { to: 'vic-zulu', plaintext: 'older still' });
  const firstTie = (await tiesOf(una))['vic-zulu'];
  assert.equal((await client.whoami(vic)).waiting.length, 1);
  assert.equal(backend._tables.drops.size, before + 1);
  await client.removeContact(vic, 'una-zulu');
  assert.equal(backend._tables.drops.size, before);
  // (una's device has not looked since: using the invitation, it first finds the old connection deleted)
  await client.acceptInvite(una, (await client.createInvite(vic)).code);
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

  // The other way round: the one whose list still names the old connection
  // is the inviter, and the hello that comes back replaces it.
  await client.removeContact(vic, 'una-zulu');
  const back = await client.createInvite(una, { label: 'vic, third time' });
  const oldTie = (await tiesOf(una))['vic-zulu'];
  await client.acceptInvite(vic, back.code);
  assert.deepEqual((await client.whoami(una)).contacts.filter((c) => c.codename === 'vic-zulu').map((c) => [c.invited_by_me, c.hint]), [[true, 'vic, third time']]);
  assert.notEqual((await tiesOf(una))['vic-zulu'], oldTie);
  assert.equal((await tiesOf(una))['vic-zulu'], (await tiesOf(vic))['una-zulu']);
  const last = await client.sendDrop(vic, { to: 'una-zulu', plaintext: 'and back again' });
  assert.equal((await client.readDrop(una, last.dropId)).plaintext, 'and back again');
  await client.burnDrop(una, last.dropId);

  for (const who of [una, vic, organizer, chief]) await client.whoami(who);
  await purge('una-zulu', 'vic-zulu', 'vex-zulu', 'wim-zulu');
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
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
    await client.whoami(inviter);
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
  const [midId, midCard] = [idOf(mid), await cardOf(middle)];
  const shared = [await boxFrom(top, middle), await boxFrom(middle, top), await boxFrom(middle, low), await boxFrom(low, middle), await boxFrom(middle, helper), await boxFrom(helper, middle)];
  const others = [await boxFrom(low, lower), await boxFrom(lower, low), await boxFrom(low, lowHelper), await boxFrom(top, chief)];
  assert.deepEqual([countsOf(mid).places, countsOf(mid).made.length], [2, 1]);
  assert.ok(backend._tables.books.has(midId));

  // The server has no list of what an account is connected with, so the
  // request names it: the mailboxes it shares (each proved with its own
  // key), its open invitations and the AI agents it set up (each with what
  // only the device that made the invitation has). All of it is dealt with
  // in that one step, and its contact list is deleted.
  assert.deepEqual(await client.deactivate(middle), { codename: mid, deactivated: true });
  assert.deepEqual([storedDrop(toMid.dropId), storedDrop(fromMid.dropId)], [null, null]);
  assert.deepEqual((await boxLook(...shared)).closed, shared.map(() => 'gone'));
  assert.deepEqual((await boxLook(...others)).closed, others.map(() => null), 'nobody else\'s mailbox is touched');
  assert.equal(shutAt(open.code), true);
  assert.equal(idOf('helper-zulu'), undefined);
  assert.equal(backend._tables.books.has(midId), false, 'its contact list is deleted');
  assert.deepEqual([countsOf(mid).places, countsOf(mid).made.length, countsOf(mid).gone.length], [1, 0, 1]);
  // whoever looks its card up is told it is off, and nothing else: that is how its contacts' devices drop it
  assert.deepEqual((await ask('/cards', { cards: [midCard] })).cards, [{ codename: mid, kind: 'human', off: true }]);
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
  for (const route of ['/invites/create', '/invites/close', '/agents/remove', '/stamps/issue', '/book/put', '/book/key', '/card/set', '/legacy/done', '/identity/kem', '/identity/rotate', '/pin/eval-own']) {
    await rejects(client.call(middle, route, {}), 403, 'deactivated');
  }
  assert.equal(backend._tables.books.has(midId), false);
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
  // (the account it brought in still counts as one of its three; the AI agent that went with it does not)
  assert.deepEqual(back.circle, { max: 3, used: 1 });
  assert.deepEqual((await ask('/cards', { cards: [midCard] })).cards.map((c) => [c.codename, c.off, c.enc_pub]), [[mid, undefined, b64u(middle.encPub)]]);
  assert.deepEqual((await bookOf(middle)).contacts, {});
  assert.equal(storedOperative(idOf(mid)).off, undefined);
  assert.deepEqual(await namesOf(top), [names.chief], 'earlier connections do not come back by themselves');
  assert.deepEqual(await client.call(middle, '/account/reactivate'), { codename: mid, reactivated: true });
  assert.deepEqual(await client.acceptInvite(middle, lowOpen.code), { connected: 'low-zulu' });
  assert.deepEqual(await namesOf(middle), ['low-zulu']);
  const hello = await client.sendDrop(middle, { to: 'low-zulu', plaintext: 'back again' });
  assert.equal((await client.readDrop(low, hello.dropId)).plaintext, 'back again');
  await client.burnDrop(low, hello.dropId);

  // Someone signing up with its invitation just as it deactivates: whichever
  // gets to the invitation first wins. If that is the newcomer, their account
  // stays (nobody's account goes because of what another does) and has no
  // contact; if not, they do not get in.
  const racing = await client.createInvite(middle);
  const realInsert = backend.insertOperative;
  let reached; let release;
  const atInsert = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.insertOperative = async (...args) => { backend.insertOperative = realInsert; reached(); await held; return realInsert.apply(backend, args); };
  const racer = pk('racer-zulu');
  const joining = fresh().enroll(racer, { invite: racing.code }).then(() => 'joined', (e) => e.code);
  await atInsert;
  await fresh().deactivate(middle);
  release();
  assert.equal(await joining, 'joined');
  assert.equal(shutAt(racing.code), true, 'the invitation went with the deactivation, used or not');
  assert.deepEqual(await namesOf(racer), []);
  assert.equal(countsOf(mid).places, 2, 'and the account that joined is counted');
  await client.call(middle, '/account/reactivate');
  const racing1 = await client.createInvite(middle);
  const racingIx = (inv) => vault.index('invite', inviteParts(inv.code).code);
  const realUpdate = backend.updateMark;
  backend.updateMark = async (ix, ...rest) => {
    if (ix === racingIx(racing1)) { backend.updateMark = realUpdate; await fresh().deactivate(middle); }
    return realUpdate.call(backend, ix, ...rest);
  };
  await rejects(fresh().enroll(pk('racer2-zulu'), { invite: racing1.code }), 403, 'invalid_invite');
  backend.updateMark = realUpdate;
  assert.equal(idOf('racer2-zulu'), undefined);
  // the same for an account that exists and connects with it
  await client.call(middle, '/account/reactivate');
  const racing2 = await client.createInvite(middle);
  backend.updateMark = async (ix, ...rest) => {
    if (ix === racingIx(racing2)) { backend.updateMark = realUpdate; await fresh().deactivate(middle); }
    return realUpdate.call(backend, ix, ...rest);
  };
  await rejects(fresh().acceptInvite(top, racing2.code), 403, 'invalid_invite');
  backend.updateMark = realUpdate;
  assert.deepEqual(await namesOf(top), [names.chief]);
  assert.equal((await bookOf(top)).contacts[mid], undefined);
  await client.call(middle, '/account/reactivate');
  const racing3 = await client.createInvite(middle);
  assert.deepEqual(await client.acceptInvite(top, racing3.code), { connected: mid });
  await fresh().deactivate(middle);
  assert.deepEqual(await namesOf(top), [names.chief], 'connected a moment before: dropped at the next look');
  assert.equal(backend._tables.channels.size, 0);

  // A deactivation that fails half way. After the account was marked: it is
  // deactivated; asking again, or coming back, finishes it.
  await client.call(middle, '/account/reactivate');
  await client.acceptInvite(middle, (await client.createInvite(top)).code);
  await client.whoami(top);
  // (its record is made to look like one from before: two more fields that nothing reads. The mark must not make it seal any longer.)
  const midRow = backend._tables.operatives.get(idOf(mid));
  midRow.sealed = vault.seal('operative', idOf(mid), { ...storedOperative(idOf(mid)), phone_e164: null, created_at: '2026-11-01T10:00:00.000Z' });
  const leftover = await client.sendDrop(middle, { to: 'top-zulu', plaintext: 'from an account about to go' });
  const realBook = backend.removeBook;
  backend.removeBook = async () => { backend.removeBook = realBook; throw new Error('database hiccup'); };
  await rejects(client.deactivate(middle), 500);
  backend.removeBook = realBook;
  assert.equal((await client.whoami(middle)).deactivated, true);
  assert.equal(new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length)).size, 1, 'an older record seals to the same length when deactivated');
  assert.ok(backend._tables.books.has(midId), '(its list is still on file)');
  // (the mailboxes were closed and emptied before anything else: the account was off every list by then)
  assert.equal(storedDrop(leftover.dropId), null);
  await rejects(client.readDrop(top, leftover.dropId), 404, 'not_found');
  assert.deepEqual(await namesOf(top), [names.chief]);
  await rejects(client.sendDrop(top, { to: mid, plaintext: 'x' }), 404, 'no_such_contact');
  assert.deepEqual(await client.deactivate(middle), { codename: mid, deactivated: true });
  await client.call(middle, '/account/reactivate');
  assert.equal(backend._tables.books.has(midId), false);
  assert.deepEqual(await namesOf(middle), [], 'what the failed deactivation left behind did not come back with the account');
  assert.deepEqual(await namesOf(top), [names.chief]);
  // Before it was marked (deleting its AI agent failed): the account is still
  // active, its mailboxes closed and its invitations gone. Asking again finishes.
  await client.acceptInvite(middle, (await client.createInvite(top)).code);
  const helper2 = await join(middle, 'helper2-zulu', { kind: 'agent' });
  const stillOut = await client.createInvite(middle);
  const realGone = backend.removeOperative;
  backend.removeOperative = async () => { backend.removeOperative = realGone; throw new Error('database hiccup'); };
  await rejects(client.deactivate(middle), 500);
  backend.removeOperative = realGone;
  assert.equal(storedOperative(midId).off, undefined);
  assert.equal(shutAt(stillOut.code), true);
  await rejects(client.whoami(helper2), 401, 'unauthorized');
  assert.deepEqual(await client.deactivate(middle), { codename: mid, deactivated: true });
  assert.equal([...backend._tables.operatives.keys()].some((id) => storedOperative(id)?.codename === 'helper2-zulu'), false, 'the agent is gone for good');
  assert.deepEqual(await namesOf(top), [names.chief]);
  assert.equal(backend._tables.books.has(midId), false);
  // what a request names is checked: an invitation or an AI agent of somebody else's is left alone
  await client.call(middle, '/account/reactivate');
  const [lowAgentKeep, notMine] = [(await bookOf(low)).contacts['lowbot-zulu'].k, await client.createInvite(low)];
  assert.match(lowAgentKeep, /^[A-Za-z0-9_-]{22}$/);
  await client.call(middle, '/account/deactivate', {
    invites: [{ code: inviteParts(notMine.code).code, keep: b64u(randomBytes(16)) }, { code: inviteParts(lowOpen.code).code, keep: b64u(randomBytes(16)) }],
    agents: [{ codename: 'lowbot-zulu', keep: b64u(randomBytes(16)) }, { codename: 'low-zulu', keep: lowAgentKeep }, { codename: 'nobody-zulu', keep: lowAgentKeep }],
  });
  assert.equal((await client.checkInvite(notMine.code)).valid, true);
  assert.equal((await client.whoami(lowHelper)).codename, 'lowbot-zulu');
  assert.equal((await client.whoami(low)).codename, 'low-zulu');
  for (const bad of [{ invites: 'x' }, { agents: {} }, { invites: Array.from({ length: 21 }, () => ({})) }, { agents: Array.from({ length: 51 }, () => ({})) }]) {
    await rejects(client.call(middle, '/account/deactivate', bad), 400, 'bad_request');
  }

  for (const who of [top, low]) for (const i of (await client.listInvites(who)).invites) await client.revokeInvite(who, i.id);
  await purge('top-zulu', mid, 'low-zulu', 'lower-zulu', 'lowbot-zulu', 'racer-zulu');
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
  tick(16 * 60e3);

  // the admin can deactivate too: every other account carries on, and the admin comes back as the admin
  const organizer = await join(chief, 'org-zulu', { grant: 'handler' });
  const member = await join(organizer, 'member-zulu');
  const everyone = backend._tables.operatives.size - (idOf(names.bot) ? 1 : 0); // (an AI agent the admin set up goes with it, as anyone's does)
  assert.ok((await client.whoami(chief)).members.some((m) => m.codename === 'org-zulu'));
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
    await client.whoami(inviter);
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
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/clear', madeUp, 'for good\n'), how: 'for good', stamp }), [400, 'bad_request'], 'it is closed one of two ways');
  assert.equal(backend._tables.marks.size, notes, 'a refused request used no stamp and closed nothing');
  assert.deepEqual((await boxLook(...madeUp)).closed, [null, null]);
  assert.deepEqual(await boxClear(madeUp, 'gone', stamp), { cleared: true });
  assert.equal(backend._tables.marks.size, notes + 3, 'one note for each mailbox, and one for the stamp');
  await rejects(boxClear([boxKeys(newTie(), 'x-zulu', 'y-zulu')], 'gone', stamp), 403, 'bad_stamp');
  // Whoever holds a mailbox is told whether it was closed, and which way:
  // `gone` (the connection was deleted) or `keys_changed` (the two make a
  // new one). That is how the other side's device learns of either. The
  // first way stays: closing it again another way does not change it.
  const [replaced, untouched] = [boxKeys(newTie(), 'x-zulu', 'y-zulu'), boxKeys(newTie(), 'x-zulu', 'y-zulu')];
  assert.deepEqual(await boxClear([replaced], 'keys_changed', await stampFor(bea)), { cleared: true, destroyed: 0 });
  assert.deepEqual(await boxClear([madeUp[0], replaced], 'keys_changed', await stampFor(bea)), { cleared: true, destroyed: 0 });
  await boxClear([replaced], 'gone', await stampFor(bea));
  assert.deepEqual((await boxLook(...madeUp, replaced, untouched)).closed, ['gone', 'gone', 'keys_changed', null]);
  const closedNotes = openedMarks().filter((n) => n.record.how);
  assert.ok(closedNotes.length >= 3);
  for (const n of closedNotes) assert.deepEqual(Object.keys(n.record).sort(), ['how', 'until']);
  // a request about several mailboxes is answered once
  const look = closeList('/box/list', madeUp, '');
  assert.equal((await post('/box/list', look))[0], 200);
  assert.deepEqual(await post('/box/list', look), [401, 'replayed']);

  // --- a key change closes the old mailboxes in the same step: a device cut off the moment the server has the new keys leaves none open
  const toAda = await client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'for the old keys' });
  const staleContacts = (await client.whoami(bea)).contacts;
  const oldBoxes = [await boxFrom(bea, ada), await boxFrom(ada, bea), await boxFrom(cy, ada), await boxFrom(ada, cy)];
  const oldPlace = meetOf(ada, bea);
  let cut = false;
  const cutOff = createClient({ baseUrl: 'http://station.test', transport: async (url, init) => { if (cut) throw new TypeError('offline'); return overWire(url, init); } });
  await cutOff.whoami(ada);
  let next = freshKeys('ada-zulu');
  const realUpdate = backend.updateOperative;
  backend.updateOperative = async (...args) => { const done = await realUpdate(...args); backend.updateOperative = realUpdate; cut = true; return done; };
  assert.deepEqual(await cutOff.rotateKeys(ada, next), { codename: 'ada-zulu', rotated: true, destroyed: 1 });
  cut = false;
  for (const box of oldBoxes) await closed(box, bea);
  assert.deepEqual((await boxLook(...oldBoxes)).closed, oldBoxes.map(() => 'keys_changed'));
  assert.deepEqual([storedDrop(toAda.dropId).burn_method, storedDrop(toAda.dropId).body], ['keys_changed', null]);
  // (whoever kept the old keys and the old list can still list the old mailbox, and finds nothing to open in it)
  await rejects(boxAsk(oldBoxes[0], '/box/open', { drop_id: toAda.dropId, format: 'D3D2' }), 410, 'burned');
  // Nothing is waiting at the place the new keys lead to (the device was cut
  // off before it could leave anything). The contact's device sees the new
  // keys and the closed mailboxes, and leaves a new secret there itself.
  assert.deepEqual(await meetGet(meetOf(next, bea), meetOf(next, cy)), [null, null]);
  await rejects(client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'to keys that are gone', contacts: staleContacts }), 409, 'stale_contact');
  const [fromBea] = await meetGet(meetOf(bea, next));
  assert.equal(fromBea.mark, tieMark((await tiesOf(bea))['ada-zulu']));
  assert.deepEqual(await meetGet(oldPlace), [await meetGet(oldPlace).then((p) => p[0])], '(the place the old keys led to is left as it was)');
  ada = next;
  // the first look with the new keys takes it, and leaves one for everyone who has not; then all can write again
  await client.whoami(ada);
  assert.equal((await tiesOf(ada))['bea-zulu'], (await tiesOf(bea))['ada-zulu']);
  const [forCy] = await meetGet(meetOf(ada, cy));
  assert.equal(forCy.mark, tieMark((await tiesOf(ada))['cy-zulu']));
  const again = await client.sendDrop(bea, { to: 'ada-zulu', plaintext: 'for the new keys' });
  assert.equal((await client.readDrop(ada, again.dropId)).plaintext, 'for the new keys');
  await client.burnDrop(ada, again.dropId);
  const viaCy = await client.sendDrop(cy, { to: 'ada-zulu', plaintext: 'cy found the new secret' });
  assert.equal((await tiesOf(cy))['ada-zulu'], (await tiesOf(ada))['cy-zulu']);
  assert.equal((await client.readDrop(ada, viaCy.dropId)).plaintext, 'cy found the new secret');
  await client.burnDrop(ada, viaCy.dropId);

  // --- the meeting place, by hand
  // Only the two can work out where it is, and requests about it are signed
  // with its own key: the server sees that whoever holds the place is
  // asking, and no account.
  const place = meetOf(cy, ada);
  assert.equal(meetOf(ada, cy).box, place.box);
  assert.notEqual(meetOf(bea, ada).box, place.box);
  const [here] = await meetGet(place);
  assert.equal(here.mark, tieMark((await tiesOf(cy))['ada-zulu']));
  const offer = (by, to, tie = newTie()) => ({ tie, sealed: sealTie(tie, by, publicIdentity(to)), mark: tieMark(tie) });
  const leave = async (by, o, over, extra = {}) => boxAsk(place, '/meet/leave', { sealed: o.sealed, mark: o.mark, over, stamp: await stampFor(by), ...extra });
  const refusedWith = async (p) => { try { await p; } catch (e) { return [e.status, e.code, e.data?.current]; } throw new Error('expected a refusal'); };
  const one = offer(cy, ada);
  notes = backend._tables.marks.size;
  // it costs a stamp, and takes a secret locked the way a message is
  assert.deepEqual(await refusedWith(leave(cy, one, here.mark, { stamp: undefined })), [403, 'bad_stamp', undefined]);
  assert.deepEqual(await refusedWith(leave(cy, { ...one, sealed: 'just text' }, here.mark)), [400, 'bad_request', undefined]);
  assert.deepEqual(await refusedWith(leave(cy, { ...one, mark: 'short' }, here.mark)), [400, 'bad_request', undefined]);
  assert.deepEqual(await refusedWith(leave(cy, one, 'not a mark')), [400, 'bad_request', undefined]);
  // it replaces the one its maker saw there, and no other: someone who had not seen the latest is shown it
  assert.deepEqual(await refusedWith(leave(cy, one, null)), [409, 'conflict', here]);
  assert.deepEqual(await refusedWith(leave(cy, one, tieMark(newTie()))), [409, 'conflict', here]);
  // only the place's own key can write there: not an account's, not another place's
  const payload = JSON.stringify({ sealed: one.sealed, mark: one.mark, over: here.mark, stamp: await stampFor(cy) });
  assert.equal((await raw(cy, '/meet/leave', payload)).status, 401);
  assert.equal((await raw(meetOf(bea, ada), '/meet/leave', payload, { header: 'x-d3-box', as: place.box })).status, 401);
  assert.equal((await raw(cy, '/meet/leave', payload, { header: 'x-d3-box', as: place.box })).status, 401);
  const asked = closeList('/meet/get', [place], 'meet\n');
  assert.deepEqual(await post('/meet/get', { ...asked, sigs: closeList('/meet/get', [meetOf(bea, ada)], 'meet\n').sigs }), [401, 'unauthorized']);
  assert.deepEqual(await post('/meet/get', closeList('/box/list', [place], '')), [401, 'unauthorized']);
  assert.deepEqual(await meetGet(place), [here]);
  assert.equal(backend._tables.marks.size, notes, 'none of that used a stamp or left anything');
  // the real thing
  const spent = await stampFor(cy);
  assert.deepEqual(await boxAsk(place, '/meet/leave', { sealed: one.sealed, mark: one.mark, over: here.mark, stamp: spent }), { stored: true });
  assert.deepEqual(await meetGet(place), [{ mark: one.mark, sealed: one.sealed }]);
  assert.deepEqual(await refusedWith(boxAsk(place, '/meet/leave', { ...offer(cy, ada), over: one.mark, stamp: spent })), [403, 'bad_stamp', undefined]);
  // what is on file for it: the locked secret, its mark, a count of the day's changes, and when it runs out. No name, card or key of either.
  const held = openedMarks().find((n) => n.ix === vault.index('meet', place.box));
  assert.deepEqual(Object.keys(held.record).sort(), ['mark', 'sealed', 'swaps', 'until']);
  for (const s of ['ada-zulu', 'cy-zulu', one.tie, await cardOf(ada), await cardOf(cy), b64u(cy.encPub), b64u(ada.encPub), idOf('ada-zulu'), idOf('cy-zulu'), place.box]) assert.equal(held.text.includes(s), false);
  assert.equal(openTie(held.record.sealed, ada, publicIdentity(cy)), one.tie, 'only the other of the two opens it');
  assert.throws(() => openTie(held.record.sealed, bea, publicIdentity(cy)));
  // two at once, both having seen the same: the first stays, and the other is shown it
  const [mine, theirs] = [offer(cy, ada), offer(ada, cy)];
  const both = await Promise.allSettled([leave(cy, mine, one.mark), leave(ada, theirs, one.mark)]);
  assert.deepEqual(both.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  const [won, lost] = both[0].status === 'fulfilled' ? [mine, both[1].reason] : [theirs, both[0].reason];
  assert.deepEqual([lost.status, lost.code, lost.data.current], [409, 'conflict', { mark: won.mark, sealed: won.sealed }]);
  assert.deepEqual(await meetGet(place), [{ mark: won.mark, sealed: won.sealed }]);
  // a few times a day, for the two together: each change makes the other side's device do work
  let last = won.mark;
  let changes = 0;
  for (let i = 0; i < 20; i++) {
    const o = offer(i % 2 ? cy : ada, i % 2 ? ada : cy);
    try { await leave(i % 2 ? cy : ada, o, last); last = o.mark; changes++; } catch (e) { assert.deepEqual([e.status, e.code], [429, 'too_many']); break; }
  }
  assert.ok(changes >= 6 && changes <= 12, `stopped after ${changes} more`);
  assert.equal(openedMarks().find((n) => n.ix === held.ix).record.swaps[1], 12);
  await rejects(leave(ada, offer(ada, cy), last), 429, 'too_many');
  assert.equal((await meetGet(place))[0].mark, last);
  // The two devices end up with the secret that is there, whoever left it.
  // (The last one, made by hand here, is in neither list: the one it was
  // locked for takes it; the other cannot open its own and waits for the day
  // to turn before leaving a new one.)
  for (const who of [ada, cy, ada, cy]) await client.whoami(who);
  tick(24 * 3600e3 + 1000);
  for (const who of [ada, cy, ada, cy]) await client.whoami(who);
  assert.equal((await tiesOf(ada))['cy-zulu'], (await tiesOf(cy))['ada-zulu']);
  assert.equal((await meetGet(place))[0].mark, tieMark((await tiesOf(cy))['ada-zulu']));
  const afterAll = await client.sendDrop(cy, { to: 'ada-zulu', plaintext: 'same secret again' });
  assert.equal((await client.readDrop(ada, afterAll.dropId)).plaintext, 'same secret again');
  await client.burnDrop(ada, afterAll.dropId);

  // --- a secret a contact left just before a key change is taken over by the look the key change starts with, and its mailboxes close with the rest
  const late = offer(cy, ada);
  await leave(cy, late, (await meetGet(place))[0].mark);
  next = freshKeys('ada-zulu');
  assert.equal((await client.rotateKeys(ada, next)).rotated, true);
  ada = next;
  await closed(boxKeys(late.tie, 'cy-zulu', 'ada-zulu'), cy);
  await closed(boxKeys(late.tie, 'ada-zulu', 'cy-zulu'), cy);
  for (const who of [ada, bea, cy, ada]) await client.whoami(who);
  assert.equal((await tiesOf(ada))['cy-zulu'], (await tiesOf(cy))['ada-zulu']);
  assert.notEqual((await tiesOf(cy))['ada-zulu'], late.tie);
  assert.equal((await tiesOf(ada))['bea-zulu'], (await tiesOf(bea))['ada-zulu']);

  // --- a mailbox closed between two who are still connected, with the same keys: the next message makes a new secret and goes through
  const before = (await tiesOf(ada))['bea-zulu'];
  await boxClear([await boxFrom(ada, bea)], 'keys_changed', await stampFor(bea));
  const mended = await client.sendDrop(ada, { to: 'bea-zulu', plaintext: 'through a new mailbox' });
  assert.notEqual((await tiesOf(ada))['bea-zulu'], before);
  assert.equal((await client.readDrop(bea, mended.dropId)).plaintext, 'through a new mailbox');
  await client.burnDrop(bea, mended.dropId);
  assert.equal((await tiesOf(bea))['ada-zulu'], (await tiesOf(ada))['bea-zulu']);
  assert.ok((await bookOf(ada)).was.some((w) => w[0] === 'bea-zulu' && w[1] === before), 'the replaced one is remembered for a day');

  // --- one contact replacing the shared secret over and over pushes out only their own remembered mailbox, nobody else's
  for (let i = 0; i < 5; i++) {
    await boxClear([await boxFrom(cy, ada)], 'keys_changed', await stampFor(cy));
    const d = await client.sendDrop(cy, { to: 'ada-zulu', plaintext: `round ${i}` });
    await client.whoami(ada);
    await client.recallDrop(cy, d.dropId);
  }
  const remembered = (await bookOf(ada)).was.map((w) => w[0]);
  assert.equal(new Set(remembered).size, remembered.length, 'one for each contact at most');
  assert.ok(remembered.includes('bea-zulu') && remembered.includes('cy-zulu'));
  assert.equal((await tiesOf(ada))['cy-zulu'], (await tiesOf(cy))['ada-zulu']);
  // a look that finds nothing new leaves no note and uses no stamp
  for (const who of [ada, cy, bea]) await client.whoami(who);
  const spentBefore = backend._tables.marks.size;
  for (const who of [ada, cy, bea]) await client.whoami(who);
  assert.equal(backend._tables.marks.size, spentBefore);

  // --- closing along with an account's own request: as many mailboxes as an account can share, a few times a day, however they are made up
  const invented = (n) => Array.from({ length: n }, () => boxKeys(newTie(), 'x-zulu', 'y-zulu'));
  const deactivateWith = async (n) => {
    const res = await raw(bea, '/account/deactivate', JSON.stringify({ close: closeList('/account/deactivate', invented(n)) }));
    return [res.status, (await res.json()).error];
  };
  assert.deepEqual(await post('/box/clear', { ...closeList('/box/clear', invented(9), 'gone\n'), how: 'gone', stamp: await stampFor(bea) }), [400, 'bad_request'], 'one stamp closes a few mailboxes, not a hundred');
  const notesBefore = backend._tables.marks.size;
  assert.deepEqual(await deactivateWith(109), [400, 'bad_request'], 'two for each contact an account can have, and a few that were replaced lately');
  assert.equal(backend._tables.marks.size, notesBefore);
  assert.equal((await deactivateWith(108))[0], 200);
  const rounds = [];
  for (let i = 0; i < 7; i++) rounds.push((await deactivateWith(108))[0]);
  assert.deepEqual(rounds, [200, 200, 200, 200, 200, 429, 429], 'six rounds a day in all');
  assert.ok(backend._tables.marks.size - notesBefore <= 6 * 108 + 1);

  await purge('ada-zulu', 'bea-zulu', 'cy-zulu');
  for (const key of [...backend._tables.drops.keys()]) if (!rowsBefore.has(key)) backend._tables.drops.delete(key);
  assert.equal(leaked(['zulu', 'for the new keys', 'closed', 'swaps', 'keys_changed', 'gone']), undefined);
  tick(16 * 60e3);
});

test('public keys are handed out by card and never by username, and an account from before picks its card once', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const join = async (inviter, name, opts) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
    return who;
  };
  const keysOf = (who, kind = 'human') => ({ codename: who.codename, kind, ...publicIdentity(who) });
  let dee = await join(chief, 'dee-zulu');
  const eve = await join(chief, 'eve-zulu');
  const [deeCard, eveCard] = [await cardOf(dee), await cardOf(eve)];
  assert.match(deeCard, /^[A-Za-z0-9_-]{22}$/);
  assert.notEqual(deeCard, eveCard);
  for (const [who, card] of [[dee, deeCard], [eve, eveCard]]) {
    assert.equal(storedOperative(idOf(who.codename)).card, card);
    assert.equal(backend._tables.operatives.get(idOf(who.codename)).card_ix, vault.index('card', card), 'filed under a keyed index of the card, never the card');
  }

  // --- asked by card: answered in the order asked, nothing for a card nobody has, and nobody is asked who they are
  const [marks, strikes] = [backend._tables.marks.size, backend._tables.strikes.size];
  const nobody = newCard();
  assert.deepEqual(await ask('/cards', { cards: [eveCard, nobody, deeCard] }), { cards: [keysOf(eve), null, keysOf(dee)] });
  assert.deepEqual(await ask('/cards', { cards: [nobody] }), { cards: [null] });
  // Only a card is an answerable question: a username, the id of a row, or
  // the index a row is filed under says nothing, so nobody finds out here
  // which usernames exist.
  const notCards = [
    ['dee-zulu'], [idOf('dee-zulu')], [vault.index('card', deeCard)], [vault.index('codename', 'dee-zulu')], [deeCard.slice(1)], [`${deeCard}A`], [`${deeCard.slice(0, -1)}!`],
    [null], [{}], [[deeCard]], [deeCard, deeCard], [deeCard, 'dee-zulu'], [], deeCard, null, { 0: deeCard, length: 1 },
  ];
  for (const cards of notCards) await rejects(ask('/cards', { cards }), 400, 'bad_request');
  await rejects(ask('/cards', {}), 400, 'bad_request');
  // at most 64 at once
  const many = Array.from({ length: 63 }, () => newCard());
  assert.deepEqual((await ask('/cards', { cards: [...many, deeCard] })).cards, [...many.map(() => null), keysOf(dee)]);
  await rejects(ask('/cards', { cards: [...many, deeCard, eveCard] }), 400, 'bad_request');
  assert.deepEqual([backend._tables.marks.size, backend._tables.strikes.size], [marks, strikes], 'asking leaves nothing on file: no count, no note');

  // --- the card stays when the keys change: that is how a contact sees the new ones
  const next = freshKeys('dee-zulu');
  await client.rotateKeys(dee, next);
  dee = next;
  assert.deepEqual((await ask('/cards', { cards: [deeCard] })).cards, [keysOf(dee)]);
  assert.equal(await cardOf(dee), deeCard);

  // --- an AI agent whose deletion is under way is on nobody's list
  const tin = await join(dee, 'tin-zulu', { kind: 'agent' });
  const tinCard = await cardOf(tin);
  assert.deepEqual((await ask('/cards', { cards: [tinCard] })).cards, [keysOf(tin, 'agent')]);
  const tinId = idOf('tin-zulu');
  const tinRow = backend._tables.operatives.get(tinId);
  const tinSealed = tinRow.sealed;
  tinRow.sealed = vault.seal('operative', tinId, { ...storedOperative(tinId), role: 'retired', retired_from: 'operative' }, '', 3072);
  assert.deepEqual((await ask('/cards', { cards: [tinCard, deeCard] })).cards, [null, keysOf(dee)]);
  tinRow.sealed = tinSealed;
  // a row moved under another card's index by a database writer answers for neither
  const [eveRow, moved] = [backend._tables.operatives.get(idOf('eve-zulu')), newCard()];
  eveRow.card_ix = vault.index('card', moved);
  assert.deepEqual([(await ask('/cards', { cards: [moved] })).cards, (await ask('/cards', { cards: [eveCard] })).cards], [[null], [null]]);
  eveRow.card_ix = vault.index('card', eveCard);
  assert.deepEqual((await ask('/cards', { cards: [moved, eveCard] })).cards, [null, keysOf(eve)]);

  // --- an account has one card for good
  await rejects(client.call(eve, '/card/set', { card: newCard() }), 409, 'conflict');
  assert.deepEqual(await client.call(eve, '/card/set', { card: eveCard }), { codename: 'eve-zulu', stored: true }, 'asked again with the card it has: the same answer');
  assert.equal(await cardOf(eve), eveCard);
  await rejects(ask('/card/set', { card: newCard() }), 401);

  // --- an account from before cards: it has none until its own device picks one
  /** Make an account look the way it did before 2026-12-11: no card in its record, none it is filed under. */
  const before = (who) => {
    const id = idOf(who.codename);
    const { card: _card, ...record } = storedOperative(id);
    const row = backend._tables.operatives.get(id);
    row.sealed = vault.seal('operative', id, record, '', 3072);
    row.card_ix = null;
  };
  const [old, older] = [await join(chief, 'old-zulu'), await join(chief, 'older-zulu')];
  const [oldCard, olderCard] = [await cardOf(old), await cardOf(older)];
  before(old); before(older);
  assert.deepEqual((await ask('/cards', { cards: [oldCard, olderCard] })).cards, [null, null]);
  assert.equal((await client.call(old, '/whoami', { gen: GENERATION })).card, null);
  for (const card of [undefined, null, 'old-zulu', oldCard.slice(1), `${oldCard}A`, [oldCard], idOf('old-zulu')]) await rejects(client.call(old, '/card/set', { card }), 400, 'bad_request');
  // (a card somebody else has is refused, and the refusal says no more than "pick another")
  const taken = await client.call(old, '/card/set', { card: deeCard }).catch((e) => e);
  assert.deepEqual([taken.status, taken.code, taken.message], [409, 'conflict', 'Pick another card.']);
  assert.equal((await client.call(old, '/whoami', { gen: GENERATION })).card, null);
  assert.deepEqual((await ask('/cards', { cards: [deeCard] })).cards, [keysOf(dee)], 'whose card it is did not change');
  // two devices of the account pick one at the same moment: one is taken
  const [one, two] = [newCard(), newCard()];
  const both = await Promise.allSettled([client.call(old, '/card/set', { card: one }), client.call(old, '/card/set', { card: two })]);
  assert.deepEqual(both.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  assert.equal(both.find((r) => r.status === 'rejected').reason.code, 'conflict');
  const won = both[0].status === 'fulfilled' ? one : two;
  assert.deepEqual(both.find((r) => r.status === 'fulfilled').value, { codename: 'old-zulu', stored: true });
  assert.equal((await client.call(old, '/whoami', { gen: GENERATION })).card, won);
  assert.equal(backend._tables.operatives.get(idOf('old-zulu')).card_ix, vault.index('card', won));
  assert.deepEqual((await ask('/cards', { cards: [one, two] })).cards.map((c) => c?.codename ?? null), won === one ? ['old-zulu', null] : [null, 'old-zulu']);
  await rejects(client.call(old, '/card/set', { card: won === one ? two : one }), 409, 'conflict');
  // nothing else in the record changed
  const { card: _c, ...rest } = storedOperative(idOf('old-zulu'));
  assert.deepEqual(Object.keys(rest).sort(), ['book_key', 'codename', 'depth', 'enc_pub', 'kem_pub', 'kind', 'role', 'sig_pub']);
  assert.deepEqual([rest.enc_pub, rest.sig_pub, rest.kem_pub], [b64u(old.encPub), b64u(old.sigPub), b64u(old.kemPub)]);
  // The app does it by itself the first time it looks in, and tells nobody but the server.
  const me = await client.whoami(older);
  assert.equal(me.card, undefined, 'the card is not among what a page is shown of its account');
  const picked = await cardOf(older);
  assert.match(picked, /^[A-Za-z0-9_-]{22}$/);
  assert.notEqual(picked, olderCard);
  assert.deepEqual((await ask('/cards', { cards: [picked] })).cards, [keysOf(older)]);
  await client.whoami(older);
  assert.equal(await cardOf(older), picked, 'once');

  for (const who of [tin, dee, eve, old, older]) await client.deactivate(who).catch(() => {});
  await purge('tin-zulu', 'dee-zulu', 'eve-zulu', 'old-zulu', 'older-zulu');
});

test('connections from before are handed to the two devices they belong to, the server deletes its record once both have it, and after that it is not listened to', { skip: remote && 'local only' }, async (t) => {
  tick(16 * 60e3);
  // Old connections are taken over until 2027-02-01 by the device's own
  // clock (see the end of this test). Here it is the middle of December on
  // every device, whatever day the server has got to.
  const deviceClock = (at) => { const ahead = at - clock; Date.now = () => clock + ahead; };
  t.after(() => { Date.now = () => clock; });
  deviceClock(Date.UTC(2026, 11, 15));
  const join = async (inviter, name, opts) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
    return who;
  };
  const rawMe = (who) => client.call(who, '/whoami', { gen: GENERATION });
  const lea = await join(chief, 'lea-zulu');
  const org = await join(chief, 'org-zulu', { grant: 'handler' });
  const [nia, sam, tom, uma, vic] = [await join(chief, 'nia-zulu'), await join(chief, 'sam-zulu'), await join(chief, 'tom-zulu'), await join(chief, 'uma-zulu'), await join(chief, 'vic-zulu')];
  const max = await join(lea, 'max-zulu');
  let agt = await join(lea, 'agt-zulu', { kind: 'agent' });
  const rex = await join(lea, 'rex-zulu', { kind: 'agent' });
  const pim = await join(org, 'pim-zulu');
  await client.acceptInvite(lea, (await client.createInvite(nia)).code);
  await client.acceptInvite(tom, (await client.createInvite(sam)).code);
  await client.acceptInvite(vic, (await client.createInvite(uma)).code);
  for (const who of [nia, sam, tom, uma, vic]) await client.removeContact(chief, who.codename);
  const everyone = [lea, org, nia, sam, tom, uma, vic, max, agt, rex, pim];
  for (let i = 0; i < 2; i++) for (const who of [chief, ...everyone]) await client.whoami(who);
  const ids = Object.fromEntries([chief, ...everyone].map((who) => [who.codename, idOf(who.codename)]));
  const id = (who) => ids[who.codename];
  const tie = async (a, b) => {
    const [mine, theirs] = [(await tiesOf(a))[b.codename], (await tiesOf(b))[a.codename]];
    assert.ok(mine && mine === theirs);
    return mine;
  };
  const T = {
    chiefLea: await tie(chief, lea), leaMax: await tie(lea, max), leaNia: await tie(lea, nia), leaAgt: await tie(lea, agt), leaRex: await tie(lea, rex),
    orgPim: await tie(org, pim), samTom: await tie(sam, tom), umaVic: await tie(uma, vic),
  };
  const chiefCard = await cardOf(chief);
  assert.equal((await bookOf(lea)).x, 1, 'an account made now has no connections from before, and its list says so');
  const waiting = await client.sendDrop(lea, { to: 'max-zulu', plaintext: 'sent before the change' });

  // ---- everything is put back the way it was before 2026-12-11 ----
  //
  // Then an account had no card, no count of invitations and no say over
  // its AI agents; its contact list held usernames and secrets only (in a
  // smaller block), or it had none; and the server kept a record of every
  // connection: who invited whom, the inviter's note, and sometimes a
  // secret one of the two had left for the other.
  const oldList = (who, key, book) => {
    const text = utf8(JSON.stringify(book));
    const plain = new Uint8Array(12288);
    new DataView(plain.buffer).setUint32(0, text.length);
    plain.set(text, 4);
    const nonce = randomBytes(24);
    return b64u(new Uint8Array([...nonce, ...xchacha20poly1305(key, nonce, utf8(`${PROTOCOL}/book\n${who.codename}`)).encrypt(plain)]));
  };
  const before = async (who, ties) => {
    const me = await rawMe(who);
    const { card: _card, owner: _owner, ...record } = storedOperative(id(who));
    if (!ties) delete record.book_key;
    const row = backend._tables.operatives.get(id(who));
    row.sealed = vault.seal('operative', id(who), record, '', 3072);
    row.card_ix = null;
    await backend.removeMark(vault.index('invite-count', id(who)));
    if (!ties) { await backend.removeBook(id(who)); return 0; }
    const blob = oldList(who, unwrapBookKey(who, me.book_key), { v: 1, ties });
    backend._tables.books.set(id(who), { id: id(who), rev: me.book.rev, sealed: vault.seal('book', id(who), { blob }, String(me.book.rev)) });
    return blob.length;
  };
  const oldSize = await before(lea, { 'max-zulu': T.leaMax, 'rex-zulu': T.leaRex });
  await before(max, { 'lea-zulu': T.leaMax });
  await before(nia, { 'lea-zulu': T.leaNia });
  await before(agt, null);
  await before(rex, null);
  await before(org, { 'pim-zulu': T.orgPim });
  await before(pim, { 'org-zulu': T.orgPim });
  await before(sam, { 'tom-zulu': T.samTom });
  await before(tom, { 'sam-zulu': T.samTom });
  await before(uma, { 'vic-zulu': T.umaVic });
  await before(vic, { 'uma-zulu': T.umaVic });
  // (the admin's list is in the new form already; here it is as if its device had not taken its old connections over yet)
  const relist = async (who, change) => {
    const me = await rawMe(who);
    const key = unwrapBookKey(who, me.book_key);
    const book = openBook(key, who.codename, me.book.blob);
    change(book);
    await client.call(who, '/book/put', { rev: me.book.rev, blob: sealBook(key, who.codename, book) });
  };
  await relist(chief, (book) => {
    delete book.x;
    book.contacts['lea-zulu'] = { t: T.chiefLea };
    book.members = (book.members ?? []).filter((m) => m.n !== 'org-zulu');
    if (!book.members.length) delete book.members;
  });
  // (nobody had a meeting place then)
  for (const [a, b] of [[chief, lea], [lea, max], [lea, nia], [lea, agt], [lea, rex], [org, pim], [sam, tom], [uma, vic]]) await backend.removeMark(vault.index('meet', meetOf(a, b).box));
  const pairKey = (a, b) => [id(a), id(b)].sort().join('|');
  const record = (a, b, info) => backend.insertChannel(id(a), id(b), vault.seal('channel', pairKey(a, b), info, '', 3072));
  const recordOf = (a, b) => { const r = backend._tables.channels.get(pairKey(a, b)); return r ? vault.open('channel', pairKey(a, b), r.sealed) : null; };
  const left = (from, to, secret) => ({ from: id(from), mark: tieMark(secret), sealed: sealTie(secret, from, publicIdentity(to)) });
  const recordsBefore = backend._tables.channels.size;
  await record(chief, lea, { linked: true, by: id(chief), hint: 'Lea from before', handover: left(chief, lea, T.chiefLea) });
  await record(chief, org, { sponsor: id(chief), hint: 'Org from before' });
  await record(lea, max, { linked: true, by: id(lea), hint: 'Max from work' });
  await record(lea, nia, { linked: true, by: id(nia), hint: 'Lea, says Nia', handover: left(nia, lea, T.leaNia) });
  await record(lea, agt, { linked: true, by: id(lea), hint: 'My agent' });
  await record(lea, rex, { linked: true, by: id(lea) });
  await record(org, pim, { linked: true }); // (the oldest records do not say who invited whom: an organizer invited, a member was invited)
  await record(sam, tom, { linked: true, by: id(sam) });
  await record(uma, vic, { linked: true, by: id(uma) });
  await backend.insertChannel(id(max), id(nia), 'v1.forged'); // (one nobody can read)
  const records = () => backend._tables.channels.size - recordsBefore;
  assert.equal(records(), 10);

  // ---- what the server hands an account: its old connections, by username, with keys while there is no card to look them up by ----
  const first = await rawMe(lea);
  assert.equal(first.card, null);
  assert.deepEqual(first.legacy.contacts.map((c) => [c.codename, c.kind, c.card, c.invited_by_me, c.hint, c.handover?.from]), [
    ['agt-zulu', 'agent', null, true, 'My agent', undefined],
    [names.chief, 'human', chiefCard, false, undefined, names.chief],
    ['max-zulu', 'human', null, true, 'Max from work', undefined],
    ['nia-zulu', 'human', null, false, undefined, 'nia-zulu'], // (the note is the inviter's own: nobody else is shown it)
    ['rex-zulu', 'agent', null, true, undefined, undefined],
  ]);
  assert.deepEqual(first.legacy.contacts[2].enc_pub, b64u(max.encPub));
  assert.deepEqual(first.legacy.members, []);
  for (const rowId of Object.values(ids)) assert.ok(!JSON.stringify(first).includes(rowId), 'no row id is handed out');
  // Its count of invitations starts from these records (the people it had
  // brought in by then), and goes on file while they are all still here.
  assert.deepEqual(first.circle, { max: 3, used: 3 });
  const { until: _u, ...leaCounts } = countsOf('lea-zulu');
  assert.deepEqual(leaCounts, { places: 3, made: [], gone: [] });
  // (the same when the first thing an account says is about these records)
  assert.equal(countsOf('sam-zulu'), null);
  assert.deepEqual(await client.call(sam, '/legacy/done', {}), { done: true });
  assert.equal(countsOf('sam-zulu').places, 1);
  for (const bad of [{ contacts: 'max-zulu' }, { contacts: ['Not A Name'] }, { gone: {} }, { gone: [7] }, { agents: [] }, { agents: 'x' }]) {
    await rejects(client.call(lea, '/legacy/done', bad), 400, 'bad_request');
  }
  assert.equal(records(), 10);

  // ---- the first look takes them into the account's own list ----
  let me = await client.whoami(lea);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.kind, c.invited_by_me, c.hint]), [
    ['agt-zulu', 'agent', true, 'My agent'], [names.chief, 'human', false, undefined], ['max-zulu', 'human', true, 'Max from work'], ['nia-zulu', 'human', false, undefined], ['rex-zulu', 'agent', true, undefined],
  ]);
  assert.equal(me.legacy, undefined, 'a page is not shown the old records');
  await rejects(client.createInvite(lea, { kind: 'agent' }), 429, 'circle_full');
  const leaCard = await cardOf(lea);
  assert.match(leaCard, /^[A-Za-z0-9_-]{22}$/);
  let book = await bookOf(lea);
  assert.deepEqual([book.v, book.x], [2, undefined], 'in the new form, and not finished: the server still holds records of it');
  assert.ok((await rawMe(lea)).book.blob.length > oldSize);
  // The secrets it had are the ones it keeps (what was sent with them stays
  // readable); one a contact had left for it is taken; with a contact it
  // had none with, a new one is made. A contact with a card is filed with
  // it; the others are, for now, looked up the old way.
  assert.deepEqual(book.contacts[names.chief], { t: T.chiefLea, c: chiefCard });
  assert.deepEqual(book.contacts['max-zulu'], { t: T.leaMax, m: 1, h: 'Max from work' });
  assert.deepEqual(book.contacts['nia-zulu'], { t: T.leaNia });
  const { k: rexKeep, ...rexEntry } = book.contacts['rex-zulu'];
  assert.deepEqual(rexEntry, { t: T.leaRex, m: 1 });
  const { k: agtKeep, t: agtTie, ...agtEntry } = book.contacts['agt-zulu'];
  assert.deepEqual(agtEntry, { m: 1, h: 'My agent' });
  assert.ok(agtTie && agtTie !== T.leaAgt && agtKeep && rexKeep && agtKeep !== rexKeep);
  assert.equal((await meetGet(meetOf(lea, agt)))[0].mark, tieMark(agtTie), 'left where the agent will find it');
  assert.deepEqual(await meetGet(meetOf(lea, max), meetOf(lea, nia), meetOf(lea, chief)), [null, null, null], 'a secret both have is left nowhere');
  // The record of a connection goes once both devices have it: the one with the admin now waits for the admin's.
  assert.equal(records(), 10);
  assert.deepEqual(recordOf(chief, lea).done, { [id(lea)]: true });
  assert.equal(recordOf(lea, max).done, undefined, 'a contact with no card yet is not taken over for good');

  // ---- the other side does the same, and the record is deleted ----
  me = await client.whoami(max);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.invited_by_me]), [['lea-zulu', false]]);
  assert.deepEqual(me.waiting.map((w) => w.drop_id), [waiting.dropId]);
  assert.equal((await client.readDrop(max, waiting.dropId)).plaintext, 'sent before the change');
  const maxCard = await cardOf(max);
  assert.deepEqual((await bookOf(max)).contacts, { 'lea-zulu': { t: T.leaMax, c: leaCard } });
  assert.deepEqual(recordOf(lea, max).done, { [id(max)]: true });
  assert.equal(backend._tables.channels.has(pairKey(max, nia)), false, 'a record nobody can read connects nobody, and is deleted');
  assert.equal(records(), 9);
  await client.whoami(max);
  assert.equal((await bookOf(max)).x, 1, 'nothing of it is left on the server: its list is the only record from now on');
  await client.whoami(lea);
  assert.equal(recordOf(lea, max), null, 'both have it: deleted');
  assert.deepEqual((await bookOf(lea)).contacts['max-zulu'], { t: T.leaMax, c: maxCard, m: 1, h: 'Max from work' });
  const back = await client.sendDrop(max, { to: 'lea-zulu', plaintext: 'after the change' });
  assert.equal((await client.readDrop(lea, back.dropId)).plaintext, 'after the change');
  assert.deepEqual(await meetGet(meetOf(lea, max)), [null]);

  // the admin: its contact, and the organizer it appointed (who has no card yet)
  me = await client.whoami(chief);
  assert.deepEqual(me.contacts.filter((c) => c.codename === 'lea-zulu').map((c) => [c.invited_by_me, c.hint]), [[true, 'Lea from before']]);
  assert.deepEqual(me.members.filter((m) => m.codename === 'org-zulu'), [{ codename: 'org-zulu', hint: 'Org from before' }]);
  assert.equal(recordOf(chief, lea), null);
  book = await bookOf(chief);
  assert.deepEqual(book.contacts['lea-zulu'], { t: T.chiefLea, c: leaCard, m: 1, h: 'Lea from before' });
  assert.deepEqual(book.members.filter((m) => m.n === 'org-zulu'), [{ n: 'org-zulu', h: 'Org from before' }]);
  assert.deepEqual(recordOf(chief, org), { sponsor: id(chief), hint: 'Org from before' });
  const fromChief = await client.sendDrop(chief, { to: 'lea-zulu', plaintext: 'with the secret left for you' });
  assert.equal((await client.readDrop(lea, fromChief.dropId)).plaintext, 'with the secret left for you');

  // the one who invited: its count starts at the one it brought in
  me = await client.whoami(nia);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.invited_by_me, c.hint]), [['lea-zulu', true, 'Lea, says Nia']]);
  assert.deepEqual(me.circle, { max: 3, used: 1 });
  assert.deepEqual(recordOf(lea, nia).done, { [id(nia)]: true });
  await client.whoami(lea);
  assert.equal(recordOf(lea, nia), null);
  assert.deepEqual((await bookOf(lea)).contacts['nia-zulu'], { t: T.leaNia, c: await cardOf(nia) });
  const fromNia = await client.sendDrop(nia, { to: 'lea-zulu', plaintext: 'still the same secret' });
  assert.equal((await client.readDrop(lea, fromNia.dropId)).plaintext, 'still the same secret');
  assert.equal(records(), 6);

  // ---- an AI agent from before: who may delete it is put on file once ----
  assert.equal(storedOperative(id(agt)).owner, undefined);
  await client.call(agt, '/card/set', { card: newCard() }); // (the agent has run since, far enough to have a card)
  // the request that would finish it fails half way, after the server has taken down who the owner is
  const realUpdate = backend.updateChannel;
  backend.updateChannel = async () => { backend.updateChannel = realUpdate; return false; };
  await client.whoami(lea);
  backend.updateChannel = realUpdate;
  assert.equal(storedOperative(id(agt)).owner, inviteRefund(agtKeep), 'what only its owner\'s device can match (see /agents/remove)');
  assert.equal(recordOf(lea, agt).done, undefined);
  assert.equal((await bookOf(lea)).contacts['agt-zulu'].k, agtKeep);
  // Whoever has the account's keys later cannot put themselves in the owner's place.
  await rejects(client.call(lea, '/legacy/done', { contacts: ['agt-zulu'] }), 400, 'bad_request');
  await rejects(client.call(lea, '/legacy/done', { contacts: ['agt-zulu'], agents: { 'agt-zulu': 'not-a-proof' } }), 400, 'bad_request');
  assert.deepEqual(await client.call(lea, '/legacy/done', { contacts: ['agt-zulu'], agents: { 'agt-zulu': inviteRefund(b64u(randomBytes(16))) } }), { done: true });
  assert.equal(storedOperative(id(agt)).owner, inviteRefund(agtKeep), 'once');
  assert.deepEqual(recordOf(lea, agt).done, { [id(lea)]: true });
  await client.call(lea, '/legacy/done', { contacts: ['agt-zulu'], agents: { 'agt-zulu': inviteRefund(b64u(randomBytes(16))) } });
  assert.equal(storedOperative(id(agt)).owner, inviteRefund(agtKeep));
  // the agent itself: no list and no key for one until now; the secret is the one its owner left
  me = await client.whoami(agt);
  assert.deepEqual(me.contacts.map((c) => c.codename), ['lea-zulu']);
  assert.equal((await tiesOf(agt))['lea-zulu'], agtTie);
  assert.equal(recordOf(lea, agt), null);
  assert.ok(storedOperative(id(agt)).book_key);
  const toAgent = await client.sendDrop(lea, { to: 'agt-zulu', plaintext: 'hello again' });
  assert.equal((await client.readDrop(agt, toAgent.dropId)).plaintext, 'hello again');
  // its owner deletes it the way any agent is deleted now, and the place comes back
  assert.deepEqual(await client.removeContact(lea, 'agt-zulu'), { removed: 'agt-zulu', account_deleted: true });
  assert.equal(idOf('agt-zulu'), undefined);
  assert.equal((await client.whoami(lea)).circle.used, 2);
  assert.deepEqual(countsOf('lea-zulu').gone, [agentGone(id(agt))]);
  // An agent that never ran again has no card and was never handed over;
  // its owner can still delete it, and that place comes back too (once).
  assert.deepEqual(recordOf(lea, rex), { linked: true, by: id(lea) });
  assert.equal(storedOperative(id(rex)).owner, undefined);
  await rejects(client.call(rex, '/legacy/done', { gone: ['lea-zulu'] }), 403, 'forbidden');
  await rejects(client.call(max, '/legacy/done', { gone: ['rex-zulu'] }).then(() => { if (idOf('rex-zulu')) throw new ApiError(418, 'untouched'); }), 418);
  await rejects(client.call(max, '/agents/remove', { codename: 'rex-zulu', keep: b64u(randomBytes(16)) }), 404, 'no_such_contact');
  assert.equal(storedOperative(id(rex)).owner, undefined);
  assert.deepEqual(await client.removeContact(lea, 'rex-zulu'), { removed: 'rex-zulu', account_deleted: true });
  assert.equal(idOf('rex-zulu'), undefined);
  assert.equal(recordOf(lea, rex), null);
  assert.deepEqual((await boxLook(boxKeys(T.leaRex, 'lea-zulu', 'rex-zulu'), boxKeys(T.leaRex, 'rex-zulu', 'lea-zulu'))).closed, ['gone', 'gone']);
  me = await client.whoami(lea);
  assert.equal(me.circle.used, 1);
  assert.deepEqual(me.contacts.map((c) => c.codename), [names.chief, 'max-zulu', 'nia-zulu']);
  await client.call(lea, '/legacy/done', { gone: ['rex-zulu', 'agt-zulu'] });
  assert.equal(countsOf('lea-zulu').places, 1, 'asked again: nothing more comes back');
  assert.deepEqual(countsOf('lea-zulu').gone, [agentGone(id(agt)), agentGone(id(rex))], 'each deleted agent is remembered once, by a value only the server can make from its row');
  assert.equal((await bookOf(lea)).x, 1);
  assert.equal(records(), 4);

  // ---- an organizer and its member; the admin's note of the organizer ----
  // (that note is the admin's alone to take off the books: an organizer cannot strike itself off the admin's list)
  assert.deepEqual(await client.call(org, '/legacy/done', { gone: [names.chief] }), { done: true });
  assert.deepEqual(await client.call(org, '/legacy/done', { contacts: [names.chief] }), { done: true });
  assert.deepEqual(recordOf(chief, org), { sponsor: id(chief), hint: 'Org from before' });
  me = await client.whoami(org);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.invited_by_me]), [['pim-zulu', true]]);
  assert.deepEqual([me.role, me.circle], ['handler', { max: 3, used: 1 }]);
  assert.deepEqual((await client.whoami(pim)).contacts.map((c) => [c.codename, c.invited_by_me]), [['org-zulu', false]]);
  await client.whoami(org);
  assert.equal(recordOf(org, pim), null);
  assert.equal(await tie(org, pim), T.orgPim);
  assert.ok(recordOf(chief, org), 'the admin\'s device has not seen the organizer\'s card yet');
  me = await client.whoami(chief);
  assert.equal(recordOf(chief, org), null);
  assert.deepEqual(me.members.filter((m) => m.codename === 'org-zulu'), [{ codename: 'org-zulu', hint: 'Org from before' }]);
  assert.ok(!me.contacts.some((c) => c.codename === 'org-zulu'), 'an organizer the admin appointed is on its list of organizers, and is no contact');
  assert.deepEqual((await bookOf(chief)).members.filter((m) => m.n === 'org-zulu'), [{ n: 'org-zulu', h: 'Org from before', c: await cardOf(org) }]);
  await client.whoami(chief);
  assert.equal((await bookOf(chief)).x, 1);
  assert.ok((await client.whoami(chief)).members.some((m) => m.codename === 'org-zulu'), 'and stays there, looked up by card');

  // ---- a connection deleted before both had taken it over ----
  // Deleted by one: the record goes at once, and the other device, which
  // has only a username and a closed mailbox, drops the contact.
  assert.deepEqual((await client.whoami(tom)).contacts.map((c) => c.codename), ['sam-zulu']);
  assert.deepEqual(await client.removeContact(tom, 'sam-zulu'), { removed: 'sam-zulu', account_deleted: false });
  assert.equal(recordOf(sam, tom), null);
  assert.deepEqual((await boxLook(boxKeys(T.samTom, 'sam-zulu', 'tom-zulu'), boxKeys(T.samTom, 'tom-zulu', 'sam-zulu'))).closed, ['gone', 'gone']);
  me = await client.whoami(sam);
  assert.deepEqual(me.contacts, []);
  assert.equal(me.circle.used, 1, 'a deleted connection gives no place back');
  book = await bookOf(sam);
  assert.deepEqual([book.x, book.contacts], [1, {}]);
  assert.ok(idOf('sam-zulu') && idOf('tom-zulu'), 'both accounts stay');
  // Its mailboxes closed by one whose device got no further: the other
  // sees that, drops the contact, and tells the server the record is done with.
  await boxClear([boxKeys(T.umaVic, 'uma-zulu', 'vic-zulu'), boxKeys(T.umaVic, 'vic-zulu', 'uma-zulu')], 'gone', await stampFor(vic));
  assert.ok(recordOf(uma, vic));
  assert.deepEqual((await client.whoami(uma)).contacts, []);
  assert.equal(recordOf(uma, vic), null);
  assert.deepEqual((await client.whoami(vic)).contacts, []);
  assert.deepEqual((await bookOf(vic)).contacts, {});
  assert.equal(records(), 0, 'nothing is left of the old records');
  notesNameNobody();

  // ---- AI agents from before, deleted by their owner: one agent, one place back, however it is asked ----
  // (the store answers a little late, at random, so that requests sent together overlap in every which way)
  const oldAgent = async (name) => {
    const who = await join(chief, name, { kind: 'agent' });
    ids[name] = idOf(name);
    const { owner: _owner, ...rest } = storedOperative(ids[name]);
    backend._tables.operatives.get(ids[name]).sealed = vault.seal('operative', ids[name], rest, '', 3072);
    await record(chief, who, { linked: true, by: id(chief) });
    return who;
  };
  const statusOf = async (who, route, payload) => (await raw(who, route, JSON.stringify(payload))).status;
  const placesOf = (name) => countsOf(name).places;
  // One that was never handed over is adopted by /agents/remove when an old
  // record says the caller set it up: what its deletion is checked against
  // goes on file first, and from there it is deleted like any other.
  const b0 = await oldAgent('bot0-zulu');
  let places = placesOf(names.chief);
  const k0 = b64u(randomBytes(16));
  await rejects(client.call(lea, '/agents/remove', { codename: 'bot0-zulu', keep: k0 }), 404, 'no_such_contact');
  await rejects(client.call(max, '/agents/remove', { codename: 'bot0-zulu', keep: k0 }), 404, 'no_such_contact');
  assert.equal(storedOperative(id(b0)).owner, undefined, 'someone the record does not name puts nothing on file');
  const realRemove = backend.removeOperative;
  backend.removeOperative = async () => { backend.removeOperative = realRemove; throw new Error('database hiccup'); };
  await assert.rejects(client.call(chief, '/agents/remove', { codename: 'bot0-zulu', keep: k0 }));
  backend.removeOperative = realRemove;
  assert.deepEqual([storedOperative(id(b0)).role, storedOperative(id(b0)).owner], ['retired', inviteRefund(k0)]);
  assert.equal(placesOf(names.chief), places - 1);
  await rejects(client.call(chief, '/agents/remove', { codename: 'bot0-zulu', keep: b64u(randomBytes(16)) }), 404, 'no_such_contact');
  assert.equal(storedOperative(id(b0)).role, 'retired', 'still there, half deleted');
  assert.deepEqual(await client.call(chief, '/agents/remove', { codename: 'bot0-zulu', keep: k0 }), { removed: 'bot0-zulu', account_deleted: true });
  assert.equal(storedOperative(id(b0)), null);
  await client.call(chief, '/legacy/done', { gone: ['bot0-zulu'] });
  assert.equal(recordOf(chief, b0), null);
  assert.equal(placesOf(names.chief), places - 1, 'once');
  assert.equal(countsOf(names.chief).gone.filter((g) => g === agentGone(id(b0))).length, 1);
  // six devices say "deleted" about the same old agent at the same moment
  for (const name of ['bot1-zulu', 'bot2-zulu']) {
    await oldAgent(name);
    places = placesOf(names.chief);
    const calm = jittery();
    const answers = await Promise.all(Array.from({ length: 6 }, () => statusOf(chief, '/legacy/done', { gone: [name] }))).finally(calm);
    assert.ok(answers.includes(200) && answers.every((s) => s === 200 || s === 409), String(answers));
    assert.equal(storedOperative(ids[name]), null);
    assert.equal(placesOf(names.chief), places - 1, `one agent, one place (answers ${answers})`);
    assert.equal(countsOf(names.chief).gone.filter((g) => g === agentGone(ids[name])).length, 1);
    assert.equal(backend._tables.channels.has([id(chief), ids[name]].sort().join('|')), false);
  }
  // the two ways of deleting one, at the same moment
  for (const name of ['bot3-zulu', 'bot4-zulu']) {
    await oldAgent(name);
    places = placesOf(names.chief);
    const keep = b64u(randomBytes(16));
    const calm = jittery();
    const answers = await Promise.all([
      statusOf(chief, '/agents/remove', { codename: name, keep }), statusOf(chief, '/legacy/done', { gone: [name] }),
      statusOf(chief, '/agents/remove', { codename: name, keep }), statusOf(chief, '/legacy/done', { gone: [name] }),
    ]).finally(calm);
    assert.ok(answers.every((s) => [200, 404, 409].includes(s)), String(answers));
    if (storedOperative(ids[name])) await client.call(chief, '/legacy/done', { gone: [name] }); // (every request lost to another: asked once more, in peace)
    assert.equal(storedOperative(ids[name]), null);
    assert.equal(placesOf(names.chief), places - 1, `one agent, one place (answers ${answers})`);
    assert.equal(countsOf(names.chief).gone.filter((g) => g === agentGone(ids[name])).length, 1);
  }
  // and an agent set up since, deleted six times over
  await join(chief, 'bot5-zulu', { kind: 'agent' });
  ids['bot5-zulu'] = idOf('bot5-zulu');
  const k5 = (await bookOf(chief)).contacts['bot5-zulu'].k;
  places = placesOf(names.chief);
  {
    const calm = jittery();
    const answers = await Promise.all(Array.from({ length: 6 }, () => statusOf(chief, '/agents/remove', { codename: 'bot5-zulu', keep: k5 }))).finally(calm);
    assert.ok(answers.includes(200) && answers.every((s) => [200, 404, 409].includes(s)), String(answers));
    assert.equal(storedOperative(ids['bot5-zulu']), null);
    assert.equal(placesOf(names.chief), places - 1, `one agent, one place (answers ${answers})`);
  }
  // Someone signs up with an invitation while three devices cancel it: they
  // get in and it stays on file for its inviter to collect, or they do not
  // and only its closed code is left. Never both, never neither; counted once either way.
  for (const name of ['rush1-zulu', 'rush2-zulu']) {
    const inv = newInvite(leaCard);
    const code = inviteParts(inv.link).code;
    const fresh = createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
    await fresh.health();
    const was = countsOf('lea-zulu');
    await client.call(lea, '/invites/create', { code, refund: inv.refund, made: inv.made });
    const calm = jittery();
    const [entered, ...closes] = await Promise.all([
      fresh.enroll(freshKeys(name), { invite: inv.link }).then(() => true, () => false),
      ...[0, 1, 2].map(async (n) => { await new Promise((r) => { setTimeout(r, n * 4 * Math.random()); }); return statusOf(lea, '/invites/close', { code, keep: inv.keep }); }),
    ]).finally(calm);
    const [joined, onFile, now] = [Boolean(idOf(name)), !shutAt(inv.link) && inviteNote(inv.link)?.used?.how === 'enroll', countsOf('lea-zulu')];
    assert.deepEqual([entered, onFile, shutAt(inv.link)], [joined, joined, !joined], `closes answered ${closes}`);
    assert.deepEqual([now.places, now.made.length], [was.places, was.made.length + (joined ? 1 : 0)]);
    if (joined) {
      assert.ok(closes.every((s) => s === 409), String(closes));
      assert.deepEqual(await client.call(lea, '/invites/close', { code, keep: inv.keep, collected: true }), { closed: true, joined: true, used: was.places + 1 });
      await purge(name);
    } else assert.ok(closes.includes(200), String(closes));
  }

  // ---- once an account's list says it has them all, the server is not listened to about old connections ----
  // A server that says "you were connected with this account, and here is
  // the secret it left for you" could otherwise put a contact on any list.
  let lie = null;
  const asked = [];
  const lied = createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      const res = await overWire(url, init);
      if (init?.method === 'POST') asked.push(String(url).split('/api/v1')[1]);
      if (!lie || !String(url).endsWith('/whoami') || res.status !== 200) return res;
      return new Response(JSON.stringify({ ...(await res.json()), legacy: lie }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  const [samCard, tomCard, planted] = [await cardOf(sam), await cardOf(tom), newTie()];
  const lieTo = (victim) => ({
    contacts: [{ ...publicIdentity(sam), kind: 'human', card: samCard, invited_by_me: true, hint: 'planted', handover: { from: 'sam-zulu', mark: tieMark(planted), sealed: sealTie(planted, sam, publicIdentity(victim)) } }],
    members: [{ codename: 'tom-zulu', card: tomCard, hint: 'planted' }],
  });
  const listed = async (who) => { const m = await rawMe(who); return [m.book.rev, JSON.stringify(openBook(unwrapBookKey(who, m.book_key), who.codename, m.book.blob))]; };
  for (const victim of [max, chief]) {
    const names0 = (await client.whoami(victim)).contacts.map((c) => c.codename);
    const was = await listed(victim);
    assert.equal(JSON.parse(was[1]).x, 1);
    lie = lieTo(victim);
    asked.length = 0;
    me = await lied.whoami(victim);
    lie = null;
    assert.ok(asked.includes('/whoami'));
    assert.deepEqual(me.contacts.map((c) => c.codename), names0);
    assert.ok(!(me.members ?? []).some((m) => m.codename === 'tom-zulu'));
    assert.deepEqual(await listed(victim), was, 'the list on file is the one it was');
    assert.ok(!asked.includes('/legacy/done') && !asked.includes('/meet/leave'));
    assert.deepEqual(await meetGet(meetOf(victim, sam)), [null]);
    assert.equal((await tiesOf(victim))['sam-zulu'], undefined);
  }
  // (The same words do land on a list that does not say so yet: taking the
  // old connections over means believing the server that once.)
  const ctl = await join(chief, 'ctl-zulu');
  await relist(ctl, (b) => { delete b.x; });
  lie = lieTo(ctl);
  me = await lied.whoami(ctl);
  lie = null;
  assert.deepEqual(me.contacts.filter((c) => c.codename === 'sam-zulu').map((c) => c.hint), ['planted']);
  assert.equal((await tiesOf(ctl))['sam-zulu'], planted);

  // ---- from 2027-02-01 on, by the device's own clock, nobody's list takes anything on the server's word ----
  // The note "all taken over" is in the list, and a server can say "you
  // have no list": then any device starts from an empty one. Until that
  // day such a device still believes what it is told about old connections;
  // from that day none does, and the list it saves says so.
  const LEGACY_UNTIL = Date.UTC(2027, 1, 1);
  const starve = () => {
    const seen = { asked: [], put: null };
    const device = createClient({
      baseUrl: 'http://station.test',
      transport: async (url, init) => {
        const route = String(url).split('/api/v1')[1];
        if (init?.method === 'POST') seen.asked.push(route);
        if (route === '/book/put') { seen.put = JSON.parse(init.body).blob; return new Response(JSON.stringify({ rev: 1 }), { status: 200, headers: { 'content-type': 'application/json' } }); }
        const res = await overWire(url, init);
        if (route !== '/whoami' || res.status !== 200) return res;
        return new Response(JSON.stringify({ ...(await res.json()), book: null, legacy: lieTo(max) }), { status: 200, headers: { 'content-type': 'application/json' } });
      },
    });
    const saved = async () => openBook(unwrapBookKey(max, (await rawMe(max)).book_key), 'max-zulu', seen.put);
    return { device, seen, saved };
  };
  const maxWas = await listed(max);
  deviceClock(LEGACY_UNTIL - 60e3);
  const early = starve();
  me = await early.device.whoami(max);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.hint]), [['sam-zulu', 'planted']], '(the day before: told it has no list, it takes what it is told)');
  assert.equal((await early.saved()).contacts['sam-zulu'].t, planted);
  for (const at of [LEGACY_UNTIL, LEGACY_UNTIL + 400 * 24 * 3600e3]) {
    deviceClock(at);
    const late = starve();
    me = await late.device.whoami(max);
    assert.deepEqual(me.contacts, []);
    assert.deepEqual(await late.saved(), { v: 2, x: 1, contacts: {} }, 'nothing was taken, and the list says that nothing will be');
    assert.ok(late.seen.asked.includes('/whoami') && !late.seen.asked.includes('/legacy/done') && !late.seen.asked.includes('/meet/leave'), String(late.seen.asked));
  }
  // (an honest server, the same day: the account's own list is what counts, as ever)
  assert.deepEqual((await client.whoami(max)).contacts.map((c) => c.codename), ['lea-zulu']);
  assert.deepEqual(await listed(max), maxWas);
  Date.now = () => clock;

  for (const who of [lea, org, nia, sam, tom, uma, vic, max, pim, ctl]) await client.deactivate(who).catch(() => {});
  await purge(...[...everyone, ctl].map((who) => who.codename));
  await client.whoami(chief);
});

test('a shared secret ends only when its mailboxes are closed: other keys shown for a contact make a device give up nothing, and a real key change still ends in a new secret', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const join = async (inviter, name, opts) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
    return who;
  };
  const ann = await join(chief, 'ann-zulu');
  let ben = await join(chief, 'ben-zulu');
  await client.acceptInvite(ben, (await client.createInvite(ann)).code);
  for (const who of [ann, ben, ann]) await client.whoami(who);
  const shared = (await tiesOf(ann))['ben-zulu'];
  assert.ok(shared && shared === (await tiesOf(ben))['ann-zulu']);
  const boxes = [boxKeys(shared, 'ann-zulu', 'ben-zulu'), boxKeys(shared, 'ben-zulu', 'ann-zulu')];
  const waiting = await client.sendDrop(ben, { to: 'ann-zulu', plaintext: 'waiting through the lie' });
  const listed = async (who) => { const m = await client.call(who, '/whoami', { gen: GENERATION }); return [m.book.rev, JSON.stringify(openBook(unwrapBookKey(who, m.book_key), who.codename, m.book.blob))]; };
  const code = (me, name) => me.contacts.find((c) => c.codename === name).fingerprint;

  // A server that hands out keys of its own making under ben's card, for as long as it likes.
  const fake = freshKeys('ben-zulu');
  let lying = false;
  const asked = [];
  const lied = createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      const res = await overWire(url, init);
      if (init?.method === 'POST') asked.push(String(url).split('/api/v1')[1]);
      if (!lying || !String(url).endsWith('/cards') || res.status !== 200) return res;
      const data = await res.json();
      return new Response(JSON.stringify({ cards: data.cards.map((c) => (c?.codename === 'ben-zulu' ? { ...c, ...publicIdentity(fake) } : c)) }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  const honest = code(await lied.whoami(ann), 'ben-zulu');
  const was = await listed(ann);
  const placeWas = await meetGet(meetOf(ann, ben));
  const notes = () => openedMarks().filter((n) => typeof n.record.mark === 'string' && typeof n.record.sealed === 'string').length;
  const placesWas = notes();
  asked.length = 0;
  lying = true;
  for (let i = 0; i < 3; i++) {
    const me = await lied.whoami(ann);
    // What the person is shown is what the server said: the security code no longer matches, which is theirs to notice.
    assert.notEqual(code(me, 'ben-zulu'), honest);
    assert.deepEqual(me.waiting.map((w) => w.drop_id), [waiting.dropId], 'what is waiting is still listed');
  }
  lying = false;
  assert.ok(asked.includes('/cards'));
  // The device itself gave up nothing: the list on file is the one it was,
  // the secret in it too, and no new one was left anywhere, least of all
  // at the place that follows from the made-up keys (where whoever made
  // them up could have read it).
  assert.deepEqual(await listed(ann), was);
  for (const route of ['/book/put', '/meet/leave', '/box/clear']) assert.ok(!asked.includes(route), `${route} was not asked`);
  assert.deepEqual(await meetGet(meetOf(ann, ben)), placeWas);
  assert.equal(meetKeys(fake, publicIdentity(ann)).box, meetKeys(ann, publicIdentity(fake)).box);
  assert.deepEqual(await meetGet(meetKeys(ann, publicIdentity(fake))), [null]);
  assert.equal(notes(), placesWas);
  assert.deepEqual((await boxLook(...boxes)).closed, [null, null]);
  // The lie stops: everything is as it was, and what was waiting is read.
  const me = await lied.whoami(ann);
  assert.equal(code(me, 'ben-zulu'), honest);
  assert.equal((await lied.readDrop(ann, waiting.dropId)).plaintext, 'waiting through the lie');
  assert.equal((await tiesOf(ann))['ben-zulu'], shared);
  const reply = await lied.sendDrop(ann, { to: 'ben-zulu', plaintext: 'same secret as ever' });
  assert.equal((await client.readDrop(ben, reply.dropId)).plaintext, 'same secret as ever');
  assert.equal((await tiesOf(ben))['ann-zulu'], shared);

  // --- a real key change: the one who changes has the server close the mailboxes in the same step, and that is what ends the secret
  const next = freshKeys('ben-zulu');
  await client.rotateKeys(ben, next);
  ben = next;
  assert.deepEqual((await boxLook(...boxes)).closed, ['keys_changed', 'keys_changed']);
  const left = (await meetGet(meetOf(ann, ben)))[0];
  assert.match(left.mark, /^[A-Za-z0-9_-]+$/, 'ben left a new secret where ann will look once she sees the new keys');
  const seen = await client.whoami(ann);
  assert.notEqual(code(seen, 'ben-zulu'), honest);
  const renewed = (await tiesOf(ann))['ben-zulu'];
  assert.ok(renewed && renewed !== shared && renewed === (await tiesOf(ben))['ann-zulu']);
  assert.equal(tieMark(renewed), left.mark);
  assert.ok((await bookOf(ann)).was.some((w) => w[0] === 'ben-zulu' && w[1] === shared), 'the old mailboxes are remembered a day, to see how what was sent through them ended');
  const toBen = await client.sendDrop(ann, { to: 'ben-zulu', plaintext: 'for the new keys' });
  assert.equal((await client.readDrop(ben, toBen.dropId)).plaintext, 'for the new keys');
  const toAnn = await client.sendDrop(ben, { to: 'ann-zulu', plaintext: 'and back' });
  assert.equal((await client.readDrop(ann, toAnn.dropId)).plaintext, 'and back');

  for (const who of [ann, ben]) await client.deactivate(who).catch(() => {});
  await purge('ann-zulu', 'ben-zulu');
  await client.whoami(chief);
});

test('a hello that arrived just before its inviter changed keys still connects the two, with a secret the old keys never saw', { skip: remote && 'local only' }, async () => {
  tick(16 * 60e3);
  const join = async (inviter, name, opts) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
    return who;
  };
  /** A device whose request to `route` is held back while something else happens first. */
  const justBefore = (route, act) => createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      if (act && String(url).endsWith(route)) { const first = act; act = null; await first(); }
      return overWire(url, init);
    },
  });
  let ivy = await join(chief, 'ivy-zulu');
  const kim = await join(chief, 'kim-zulu');
  const mal = await join(chief, 'mal-zulu');
  const talk = async (a, b, text) => {
    const sent = await client.sendDrop(a, { to: b.codename, plaintext: text });
    assert.equal((await client.readDrop(b, sent.dropId)).plaintext, text);
  };

  // --- someone signs up with the invitation while the inviter's key change is on its way
  const forJay = (await client.createInvite(ivy, { label: 'Jay' })).code;
  const jay = freshKeys('jay-zulu');
  let next = freshKeys('ivy-zulu');
  let inHello = null;
  assert.deepEqual(await justBefore('/identity/rotate', async () => {
    await client.enroll(jay, { invite: forJay });
    inHello = (await tiesOf(jay))['ivy-zulu']; // (locked for the keys ivy has at this moment)
    // (the hello is on file now, next to the invitation it came with: neither says who left it or whom it is for)
    const seen = notesNameNobody([inviteParts(forJay).code]);
    assert.ok(seen.hellos >= 1 && seen.invitations >= 1 && seen.counts >= 1);
    assert.deepEqual(Object.keys(inviteNote(forJay)).sort(), ['check', 'created_at', 'depth', 'expires_at', 'grant', 'kind', 'refund', 'salt', 'until', 'used']);
    assert.deepEqual(Object.keys(inviteNote(forJay).used).sort(), ['at', 'hello', 'how']);
  }).rotateKeys(ivy, next), { codename: 'ivy-zulu', rotated: true, destroyed: 0 });
  const former = ivy;
  ivy = next;
  assert.ok(inHello);
  assert.equal(shutAt(forJay), true, 'the hello was collected, and the invitation closed');
  let book = await bookOf(ivy);
  const { t: withJay, ...jayEntry } = book.contacts['jay-zulu'];
  assert.deepEqual(jayEntry, { c: await cardOf(jay), m: 1, h: 'Jay' });
  // Whoever held the old keys could open that hello. So the secret in it is
  // not used: the two agree on a new one at the meeting place that follows
  // from the new keys.
  assert.ok(withJay && withJay !== inHello);
  assert.equal(openTie(sealTie(inHello, jay, publicIdentity(former)), former, publicIdentity(jay)), inHello);
  assert.equal((await meetGet(meetOf(ivy, jay)))[0].mark, tieMark(withJay));
  assert.deepEqual(await meetGet(meetOf(former, jay)), [null]);
  let me = await client.whoami(ivy);
  assert.deepEqual(me.contacts.filter((c) => c.codename === 'jay-zulu').map((c) => [c.invited_by_me, c.hint]), [[true, 'Jay']]);
  assert.equal(me.circle.used, 1);
  await client.whoami(jay);
  assert.equal((await tiesOf(jay))['ivy-zulu'], withJay);
  await talk(ivy, jay, 'you made it');
  await talk(jay, ivy, 'just in time');
  assert.equal((await tiesOf(ivy))['jay-zulu'], withJay, 'and it stays');

  // --- the same with someone who has an account already
  const forKim = (await client.createInvite(ivy)).code;
  next = freshKeys('ivy-zulu');
  let kimFirst = null;
  await justBefore('/identity/rotate', async () => {
    assert.deepEqual(await client.acceptInvite(kim, forKim), { connected: 'ivy-zulu' });
    kimFirst = (await tiesOf(kim))['ivy-zulu'];
  }).rotateKeys(ivy, next);
  ivy = next;
  book = await bookOf(ivy);
  const withKim = book.contacts['kim-zulu'].t;
  assert.ok(kimFirst && withKim && withKim !== kimFirst);
  assert.deepEqual(Object.keys(book.contacts).sort(), [names.chief, 'jay-zulu', 'kim-zulu']);
  await client.whoami(kim);
  assert.equal((await tiesOf(kim))['ivy-zulu'], withKim);
  await talk(kim, ivy, 'me too');
  await talk(ivy, kim, 'welcome');
  // (jay sees the new keys as well, and the two meet again)
  await client.whoami(jay);
  await client.whoami(ivy);
  await talk(jay, ivy, 'still here');

  // --- a hello that neither the new keys nor the ones just replaced can open connects nobody
  const forNobody = (await client.createInvite(ivy)).code;
  const strangerKeys = publicIdentity(freshKeys('ivy-zulu'));
  const hello = sealHello(forNobody, mal, await cardOf(mal), newTie(), strangerKeys);
  assert.equal(openHello(forNobody, hello).codename, 'mal-zulu');
  next = freshKeys('ivy-zulu');
  await justBefore('/identity/rotate', async () => {
    assert.equal((await ask('/invites/use', { invite: inviteParts(forNobody).code, hello })).used, true);
  }).rotateKeys(ivy, next);
  ivy = next;
  book = await bookOf(ivy);
  assert.deepEqual(Object.keys(book.contacts).sort(), [names.chief, 'jay-zulu', 'kim-zulu']);
  assert.equal(shutAt(forNobody), true);
  assert.deepEqual(book.invites ?? [], []);
  assert.deepEqual(await meetGet(meetOf(ivy, mal)), [null]);
  // Nor does one for keys from longer ago: only the look that follows a
  // key change has the replaced keys at hand, and then only those.
  const late = (await client.createInvite(ivy)).code;
  await ask('/invites/use', { invite: inviteParts(late).code, hello: sealHello(late, mal, await cardOf(mal), newTie(), publicIdentity(former)) });
  me = await client.whoami(ivy);
  assert.deepEqual(me.contacts.map((c) => c.codename).sort(), [names.chief, 'jay-zulu', 'kim-zulu']);
  assert.equal(shutAt(late), true);
  assert.deepEqual((await client.whoami(mal)).contacts.map((c) => c.codename), [names.chief]);

  // --- a hello belongs to the invitation it was made with: its two halves cannot be put to use under another
  // Someone who holds two of ivy's links reads the hello nat left with the
  // first, and files, under the second, a hello of their own making that
  // names nat and carries the secret nat locked for ivy. If that passed,
  // nat would be on ivy's list as whoever the second invitation was for.
  const nat = await join(chief, 'nat-zulu');
  const [forNat, forBank] = [await client.createInvite(ivy, { label: 'Nat' }), await client.createInvite(ivy, { label: 'my bank manager' })];
  assert.deepEqual(await client.acceptInvite(nat, forNat.code), { connected: 'ivy-zulu' });
  const [left] = (await ask('/invites/look', { codes: [forNat.id] })).invites;
  const real = openHello(forNat.code, left.hello);
  const ivyNow = publicIdentity(ivy);
  assert.equal(openTie(real.sealed, ivy, publicIdentity(nat), real.bound), (await tiesOf(nat))['ivy-zulu']);
  const cover = sealHello(forBank.code, freshKeys('nat-zulu'), real.card, newTie(), ivyNow); // (anyone can make the half that says who)
  const forged = `${cover.split('.')[0]}.${real.sealed}`;
  assert.deepEqual([openHello(forBank.code, forged).codename, openHello(forBank.code, forged).card, openHello(forBank.code, forged).sealed], ['nat-zulu', real.card, real.sealed]);
  assert.notEqual(openHello(forBank.code, forged).bound, real.bound);
  assert.throws(() => openTie(real.sealed, ivy, publicIdentity(nat), openHello(forBank.code, forged).bound));
  assert.deepEqual(await ask('/invites/use', { invite: forBank.id, hello: forged }), { used: true }, 'the server cannot tell');
  // (ivy's device sees the forged one first: the server, or timing, decides which it is shown)
  const hidden = createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      const res = await overWire(url, init);
      if (!String(url).endsWith('/invites/look') || res.status !== 200) return res;
      const [data, codes] = [await res.json(), JSON.parse(init.body).codes];
      return new Response(JSON.stringify({ ...data, invites: data.invites.map((i, n) => (codes[n] === forNat.id ? { kind: 'human', grant: 'contact', expires_at: i.expires_at, state: 'open' } : i)) }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  me = await hidden.whoami(ivy);
  assert.deepEqual(me.contacts.map((c) => c.codename).sort(), [names.chief, 'jay-zulu', 'kim-zulu'], 'it connects nobody');
  assert.equal(shutAt(forBank.code), true);
  me = await client.whoami(ivy);
  assert.deepEqual(me.contacts.filter((c) => c.codename === 'nat-zulu').map((c) => c.hint), ['Nat'], 'and nat is who the first invitation says');
  await talk(nat, ivy, 'it is really me');

  assert.ok(notesNameNobody([forJay, forKim, forNobody, late].map((link) => inviteParts(link).code)).places >= 3, 'the meeting places too');
  for (const who of [ivy, jay, kim, mal, nat]) await client.deactivate(who).catch(() => {});
  await purge('ivy-zulu', 'jay-zulu', 'kim-zulu', 'mal-zulu', 'nat-zulu');
  await client.whoami(chief);
});

test('an invitation in the moment its inviter cancels it, changes keys or deactivates: whoever used it is not lost, and one nobody used is dead', { skip: remote && 'local only' }, async () => {
  tick(24 * 3600e3); // (another day: the admin makes at most thirty invitations in one, like everyone)
  const join = async (inviter, name, opts) => {
    const who = freshKeys(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
    return who;
  };
  /** A device whose request to `route` is held back while something else happens first. */
  const justBefore = (route, act) => createClient({
    baseUrl: 'http://station.test',
    transport: async (url, init) => {
      if (act && String(url).endsWith(route)) { const first = act; act = null; await first(); }
      return overWire(url, init);
    },
  });
  const talk = async (a, b, text) => {
    const sent = await client.sendDrop(a, { to: b.codename, plaintext: text });
    assert.equal((await client.readDrop(b, sent.dropId)).plaintext, text);
  };
  const dead = async (link) => {
    await rejects(client.checkInvite(link), 403, 'invalid_invite');
    assert.equal(shutAt(link), true);
  };
  const namesOf = async (who) => (await client.whoami(who)).contacts.map((c) => c.codename);
  let zoe = await join(chief, 'zoe-zulu');
  const yan = await join(chief, 'yan-zulu');
  const val = await join(chief, 'val-zulu');
  const xia = freshKeys('xia-zulu');

  // ---- cancelled ----
  // Used before the inviter's device looked again: it finds that out on the way, and says so.
  const forYan = await client.createInvite(zoe, { label: 'Yan' });
  assert.deepEqual(await client.acceptInvite(yan, forYan.code), { connected: 'zoe-zulu' });
  assert.deepEqual(await client.revokeInvite(zoe, forYan.id), { revoked: false, used: true });
  assert.deepEqual((await client.whoami(zoe)).contacts.filter((c) => c.codename === 'yan-zulu').map((c) => c.hint), ['Yan']);
  await talk(zoe, yan, 'not cancelled after all');
  // Used in the very moment: the server will not remove an invitation whose
  // hello nobody has taken in, the device is told it was too late, and its
  // next look connects the two.
  const forXia = await client.createInvite(zoe, { label: 'Xia' });
  assert.deepEqual(await justBefore('/invites/close', () => client.enroll(xia, { invite: forXia.code })).revokeInvite(zoe, forXia.id), { revoked: false, used: true });
  let me = await client.whoami(zoe);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.hint]), [[names.chief, undefined], ['xia-zulu', 'Xia'], ['yan-zulu', 'Yan']]);
  assert.deepEqual(me.circle, { max: 3, used: 1 });
  await dead(forXia.code);
  assert.deepEqual((await client.listInvites(zoe)).invites, []);
  await talk(xia, zoe, 'made it');
  await talk(zoe, xia, 'so you did');
  // (and one nobody used is cancelled, as ever)
  const unused = await client.createInvite(zoe);
  assert.deepEqual(await client.revokeInvite(zoe, unused.id), { revoked: true });
  await dead(unused.code);
  assert.deepEqual(await client.revokeInvite(zoe, unused.id), { revoked: false });

  // ---- a key change ----
  // Whoever had the old keys had the list, and in it every open invitation's
  // link. So those the account still has out are closed in the same step as
  // the keys change: an old link is dead, and its place is back.
  const [o1, o2] = [await client.createInvite(zoe), await client.createInvite(zoe, { kind: 'agent' })];
  assert.equal((await client.whoami(zoe)).circle.used, 3);
  let next = freshKeys('zoe-zulu');
  await client.rotateKeys(zoe, next);
  zoe = next;
  for (const link of [o1.code, o2.code]) {
    await dead(link);
    await rejects(client.enroll(freshKeys('newcomer-zulu'), { invite: link }), 403, 'invalid_invite');
    await rejects(client.acceptInvite(val, link), 403, 'invalid_invite');
  }
  me = await client.whoami(zoe);
  assert.deepEqual([me.circle.used, (await client.listInvites(zoe)).invites, (await bookOf(zoe)).invites], [1, [], undefined]);
  assert.deepEqual([countsOf('zoe-zulu').places, countsOf('zoe-zulu').made], [1, []]);
  assert.deepEqual(await namesOf(zoe), [names.chief, 'xia-zulu', 'yan-zulu']);
  // By hand. The list of invitations is checked as a whole before anything
  // is closed or changed; only the account's own are closed, each shown by
  // what its device kept; someone else's stay as they are.
  const mine = await client.createInvite(zoe);
  const yans = await client.createInvite(yan);
  const mineKeep = (await bookOf(zoe)).invites.find((i) => i.l === mine.code).k;
  next = freshKeys('zoe-zulu');
  const rotation = async (invites) => {
    const ts = String(clock);
    const listKey = unwrapBookKey(zoe, (await client.call(zoe, '/whoami', { gen: GENERATION })).book_key);
    const res = await raw(zoe, '/identity/rotate', JSON.stringify({ ...publicIdentity(next), ts, proof: signRotation(next, { station, ts }), book_key: wrapBookKey(next, listKey), invites }));
    return [res.status, (await res.json()).error];
  };
  const own = { code: mine.id, keep: mineKeep };
  for (const bad of ['all', { 0: own }, [own, { code: 'short', keep: mineKeep }], [own, { code: yans.id }], [own, { code: yans.id, keep: 'short' }], [own, null], Array.from({ length: 21 }, () => own)]) {
    assert.deepEqual(await rotation(bad), [400, 'bad_request']);
  }
  assert.equal((await client.checkInvite(mine.code)).valid, true, 'a request that is refused closed nothing');
  assert.equal((await client.whoami(zoe)).codename, 'zoe-zulu', 'and changed no keys');
  assert.deepEqual(await rotation([{ code: yans.id, keep: mineKeep }, { code: yans.id, keep: b64u(randomBytes(16)), collected: true }, own]), [200, undefined]);
  zoe = next;
  await dead(mine.code);
  assert.equal((await client.checkInvite(yans.code)).valid, true);
  assert.equal(countsOf('yan-zulu').made.length, 1);
  assert.deepEqual(countsOf('zoe-zulu').made, []);
  await client.revokeInvite(yan, yans.id);
  assert.deepEqual(await namesOf(zoe), [names.chief, 'xia-zulu', 'yan-zulu']);
  for (const who of [xia, yan, zoe, xia, yan]) await client.whoami(who);
  await talk(yan, zoe, 'new keys again');
  // Someone half way through using an invitation when its inviter changes
  // keys: their device had put the inviter on its list and was cut off
  // before leaving its hello. The hello was made for the old keys; the
  // invitation is dead with them, so when the device gets through again
  // it is refused and takes the inviter off: nobody is left with a contact
  // who does not have them.
  const forVal = await client.createInvite(zoe, { label: 'Val' });
  let offline = true;
  const cutOff = createClient({ baseUrl: 'http://station.test', transport: async (url, init) => { if (offline && String(url).endsWith('/invites/use')) throw new TypeError('offline'); return overWire(url, init); } });
  await assert.rejects(cutOff.acceptInvite(val, forVal.code), TypeError);
  let valList = await bookOf(val);
  assert.ok(valList.contacts['zoe-zulu'].t && valList.pending.length === 1, 'on the list, with a note that the hello is still to be left');
  next = freshKeys('zoe-zulu');
  await client.rotateKeys(zoe, next);
  zoe = next;
  await dead(forVal.code);
  offline = false;
  assert.deepEqual(await namesOf(val), [names.chief]);
  valList = await bookOf(val);
  assert.deepEqual([valList.contacts['zoe-zulu'], valList.pending], [undefined, undefined]);
  assert.deepEqual(await namesOf(zoe), [names.chief, 'xia-zulu', 'yan-zulu']);
  assert.deepEqual(await namesOf(zoe), [names.chief, 'xia-zulu', 'yan-zulu'], 'nor at the look after');
  assert.deepEqual((await client.listInvites(zoe)).invites, []);
  assert.deepEqual(await meetGet(meetOf(zoe, val)), [null]);
  // (they connect with a new invitation, like any two accounts)
  assert.deepEqual(await client.acceptInvite(val, (await client.createInvite(zoe)).code), { connected: 'zoe-zulu' });
  await client.whoami(zoe);
  await talk(val, zoe, 'second try');

  // ---- deactivated ----
  // Its device names the invitations it has out, and all of them go. One
  // that an AI agent joined with a moment ago, which the device has not
  // seen: the agent goes too (nobody else could ever delete it), and no
  // place stays taken. A person who joined a moment ago keeps their account.
  const [forBot, forHal] = [await client.createInvite(zoe, { kind: 'agent' }), await client.createInvite(zoe)];
  assert.equal((await client.whoami(zoe)).circle.used, 3);
  const [wbot, hal] = [freshKeys('wbot-zulu'), freshKeys('hal-zulu')];
  let wbotId = null;
  assert.deepEqual(await justBefore('/account/deactivate', async () => {
    await client.enroll(wbot, { invite: forBot.code });
    await client.enroll(hal, { invite: forHal.code });
    wbotId = idOf('wbot-zulu');
    assert.ok(wbotId && inviteNote(forBot.code).used.hello);
  }).deactivate(zoe), { codename: 'zoe-zulu', deactivated: true });
  assert.equal(storedOperative(wbotId), null, 'the agent is gone');
  await rejects(client.whoami(wbot), 401, 'unauthorized');
  assert.equal(storedOperative(idOf('hal-zulu')).role, 'operative', 'the person is not');
  assert.deepEqual([shutAt(forBot.code), shutAt(forHal.code)], [true, true]);
  // (the agent's place was counted and given back, like any agent that is deleted: once)
  assert.deepEqual([countsOf('zoe-zulu').places, countsOf('zoe-zulu').made, countsOf('zoe-zulu').gone.length], [2, [], 1], 'xia and hal joined; the agent\'s place is free');
  assert.deepEqual(await namesOf(hal), [], 'whoever they joined is deactivated: on nobody\'s list');
  await client.reactivate(zoe);
  assert.deepEqual((await client.whoami(zoe)).circle, { max: 3, used: 2 });
  assert.equal(notesNameNobody().counts >= 4, true);

  for (const who of [zoe, yan, val, xia, hal]) await client.deactivate(who).catch(() => {});
  await purge('zoe-zulu', 'yan-zulu', 'val-zulu', 'xia-zulu', 'hal-zulu');
  await client.whoami(chief);
  assert.equal(inviteNotes().length, 0);
});

test('the database host is never sent a mailbox, a card, an invitation or a meeting place in a request address, which it logs', async () => {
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
  // Nor the index of a card, an invitation or a meeting place. Cards are
  // looked up by whoever holds them, several at once: in an address, the
  // set would tell the host whose contacts they are. Invitations and
  // meeting places are notes, looked up many at a time.
  const cards = ['CARD-INDEX-ONE', 'CARD-INDEX-TWO', 'CARD-INDEX-NEW'];
  await db.operativesByCards(cards.slice(0, 2));
  await db.insertOperative({ id: 'row-id-one', codename_ix: 'name-index', card_ix: cards[2], sealed: 's' });
  await db.updateOperative('row-id-one', 's2', 's', cards[2]);
  const many = Array.from({ length: 130 }, (_, i) => `NOTE-${i}-${randomToken(8)}`);
  await db.marksByIndexes(many);
  await db.removeMark(many[0], 'sealed-as-read');
  assert.equal(seen.filter((call) => call.url.endsWith('/rpc/remove_mark_if')).length, 1, 'the clean-up names the note it read, in the body');
  assert.equal(seen.filter((call) => call.url.endsWith('/rpc/marks_by_indexes')).length, 3, 'asked in portions');
  assert.equal(seen.filter((call) => call.url.endsWith('/rpc/operatives_by_cards')).length, 1);
  assert.ok(seen.length >= 19);
  for (const call of seen) {
    for (const value of [...boxes, ...names, ...cards, ...many]) assert.equal(call.url.includes(value), false, `a mailbox, message, note or card in ${call.url.split('?')[0]}`);
    assert.equal(/[?&](box|id_ix|ix|ixs|card_ix)=/.test(call.url), false);
  }
  assert.ok(seen.some((call) => call.body.includes(boxes[0])), 'it goes in the body, which is not logged');
  for (const value of [...cards, many[0], many[129]]) assert.ok(seen.some((call) => call.body.includes(value)), 'likewise');
});

test('post-quantum: every message needs both locks, older accounts get their key once, and a swapped key shows', { skip: remote && 'local only' }, async () => {
  const pk = freshKeys;
  const join = async (inviter, name, opts) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    await client.whoami(inviter);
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
  // (the secret the two share stays in both lists: nothing goes through its mailboxes until there is a key to lock a message for)
  assert.equal((await tiesOf(peer))['odo-zulu'], (await bookOf(old)).contacts['pol-zulu'].t);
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

test('a favorite is a star inside the account\'s own locked contact list: kept across devices, gone with the contact, and nobody else sees it', { skip: remote && 'local only' }, async () => {
  const [fay, gus, hal] = [freshKeys('fay-zulu'), freshKeys('gus-zulu'), freshKeys('hal-zulu')];
  await client.enroll(fay, { invite: (await client.createInvite(chief)).code });
  await client.enroll(gus, { invite: (await client.createInvite(fay)).code });
  await client.enroll(hal, { invite: (await client.createInvite(fay)).code });
  const favorite = async (who, name, c = client) => (await c.whoami(who)).contacts.find((x) => x.codename === name)?.favorite === true;
  const starred = async (who) => Object.entries((await bookOf(who)).contacts).filter(([, c]) => c.f === 1).map(([name]) => name).sort();
  assert.deepEqual((await client.whoami(fay)).contacts.map((c) => c.codename).sort(), [names.chief, 'gus-zulu', 'hal-zulu'].sort());
  assert.equal(await favorite(fay, 'gus-zulu'), false);
  assert.deepEqual(await starred(fay), []);

  // a star is saved in the account's own list, and read from another device
  await client.setFavorite(fay, 'gus-zulu', true);
  assert.equal(await favorite(fay, 'gus-zulu'), true);
  assert.equal(await favorite(fay, 'hal-zulu'), false);
  assert.deepEqual(await starred(fay), ['gus-zulu']);
  assert.equal(await favorite(fay, 'gus-zulu', createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) })), true, 'another device reads the same list');
  // starring twice changes nothing; it can be taken off
  const revOf = async (who) => (await client.call(who, '/whoami', { gen: GENERATION })).book.rev;
  const rev = await revOf(fay);
  await client.setFavorite(fay, 'gus-zulu', true);
  assert.deepEqual(await starred(fay), ['gus-zulu']);
  assert.equal(await revOf(fay), rev, 'nothing was saved again');
  // nobody else's list, and nothing they are told, says anything about it
  assert.deepEqual(await starred(gus), []);
  assert.equal(await favorite(gus, 'fay-zulu'), false);
  assert.equal(JSON.stringify(await client.whoami(gus)).includes('favorite'), false);

  // a contact that is not on the list cannot be starred; a username is a contact or nothing
  await rejects(client.setFavorite(fay, 'nobody-here', true), 404, 'no_such_contact');
  await rejects(client.setFavorite(fay, names.mole, true), 404, 'no_such_contact');

  // a star goes with the contact: deleting the connection takes it off the list with the contact
  await client.setFavorite(fay, 'hal-zulu', true);
  assert.deepEqual(await starred(fay), ['gus-zulu', 'hal-zulu']);
  await client.removeContact(fay, 'hal-zulu');
  assert.deepEqual(await starred(fay), ['gus-zulu']);
  assert.equal((await client.whoami(fay)).contacts.some((c) => c.codename === 'hal-zulu'), false);
  await client.setFavorite(fay, 'gus-zulu', false);
  assert.deepEqual(await starred(fay), []);
  assert.equal(await favorite(fay, 'gus-zulu'), false);
  await purge('fay-zulu', 'gus-zulu', 'hal-zulu');
});

test('the relay hands on nothing of the caller, and cannot read what it hands on', { skip: remote && 'local only' }, async () => {
  tick(24 * 3600e3); // (another day: the admin makes at most thirty invitations in one, like everyone)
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
  assert.equal((await ask('/api/v1/sealed', { method: 'POST', body: new Uint8Array(48 * 1024 + 1) })).status, 413);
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
  assert.equal((await post(new Uint8Array(44 * 1024))).status, 400, '(as large as a wrapped request gets)');
  assert.equal((await post(new Uint8Array(44 * 1024 + 1))).status, 413);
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
  assert.equal((await inside({ route: '/whoami', body: 'x'.repeat(40 * 1024) })).status, 400, '(as large as a request gets: read, and found not to be one)');
  assert.equal((await inside({ route: '/whoami', body: 'x'.repeat(40 * 1024 + 1) })).status, 413);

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
