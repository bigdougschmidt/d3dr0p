// Protocol tests: run the real handler + client + crypto against the memory
// store (default) or a deployed station (D3_TEST_URL + D3_TEST_ADMIN_INVITE).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHandler } from '../server/handler.js';
import { createMemoryBackend } from '../server/backend-memory.js';
import { createVault } from '../server/vault.js';
import { createClient, ApiError } from '../core/client.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import {
  deriveIdentity, deriveIdentityFromPasskey, wipeIdentity, pinProblem, signRotation, randomBytes, randomToken, parseEnvelope, openDrop, sealDrop,
  signRequest, b64u, unb64u, publicIdentity,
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
/** Change what is stored for a message, the way only someone with the master key could. */
const rewriteDrop = (dropId, change) => {
  const row = backend._tables.drops.get(vault.index('drop', dropId));
  const bind = `${row.sender}|${row.recipient}`;
  row.sealed = vault.seal('drop', row.id_ix, change(vault.open('drop', row.id_ix, row.sealed, bind)), bind, 4096);
};
const storedOperative = (id) => {
  const row = backend._tables.operatives.get(id);
  try { return row ? vault.open('operative', id, row.sealed) : null; } catch { return null; }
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
  await rejects(client.retireOperative(bot, names.chief), 403, 'forbidden');
  assert.equal((await client.whoami(bot)).can_invite, false);
  assert.equal((await client.whoami(asset)).can_invite, true);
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
  await rejects(client.sendDrop(asset, { to: names.bot, plaintext: 'psst' }), 404, 'no_such_contact');
  await rejects(client.call(asset, '/drops/create', { to: names.bot }), 404, 'no_such_contact');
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
    assert.match(body, new RegExp(`^D3D1\\.${made.dropId}\\.[A-Za-z0-9_-]+$`));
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
    rewriteDrop(made.dropId, (d) => ({ ...d, body: `D3D1.${made.dropId}.${b64u(new Uint8Array(32 + 64))}` }));
    await assert.rejects(client.readDrop(asset, made.dropId), /^Error: The message would not open\. It was damaged on the way/);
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
  await rejects(client.call(chief, '/drops/open', { drop_id: 'nope' }), 400);
  await rejects(client.call(chief, '/nope', {}), 404);
  await rejects(client.relay(chief, 'AAAAAAAAAA'), 501, 'manual_transport');
  await rejects(client.call(chief, '/drops/peek', { drop_id: 'AAAAAAAAAA' }), 404);
});

test('a message is handed in once, by its sender, and is not there to read until it is', async () => {
  const contacts = (await client.whoami(chief)).contacts;
  const to = contacts.find((c) => c.codename === names.asset);
  const reserve = () => client.call(chief, '/drops/create', { to: names.asset, to_enc_pub: to.enc_pub });
  const sealFor = (drop, plaintext) => sealDrop({ plaintext, dropId: drop.drop_id, fragmentB64: drop.fragment, sender: chief, recipient: to });
  const drop = await reserve();
  const envelope = sealFor(drop, 'handed in by hand');
  // reserved but not handed in: not on the reader's list, not there to open, and no clock starts
  let view = await client.whoami(asset);
  assert.equal(view.waiting.some((w) => w.drop_id === drop.drop_id), false);
  const before = view.inbound_live;
  await rejects(client.readDrop(asset, drop.drop_id), 404, 'not_found');
  if (!remote) assert.equal(storedDrop(drop.drop_id).opened_at, null);
  // only the sender hands it in; same answer for a stranger, the reader and a message that does not exist
  await rejects(client.call(asset, '/drops/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  await rejects(client.call(bot, '/drops/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  const noSuch = drop.drop_id.slice(0, -1) + (drop.drop_id.endsWith('A') ? 'B' : 'A');
  await rejects(client.call(chief, '/drops/deposit', { drop_id: noSuch, envelope: envelope.replace(drop.drop_id, noSuch) }), 404, 'not_found');
  // only something shaped like this message's own encrypted text
  const body = envelope.split('.')[2];
  const bad = [
    undefined, 7, '', envelope.slice(0, 40), `${envelope}=`, `${envelope} `, `x${envelope}`, envelope.replace(drop.drop_id, noSuch),
    `D3D1.${drop.drop_id}.${'A'.repeat(106)}`, `D3D1.${drop.drop_id}.${'A'.repeat(2753)}`, `D3D1.${drop.drop_id}.${body.slice(0, -1)}.`,
    { toString: () => envelope }, [envelope],
  ];
  for (const e of bad) await rejects(client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope: e }), 400, 'bad_request');
  await rejects(client.call(chief, '/drops/deposit', { drop_id: '../x', envelope }), 400);
  if (!remote) assert.equal(storedDrop(drop.drop_id).body, null);
  // handed in: now it waits
  assert.equal((await client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope })).stored, true);
  view = await client.whoami(asset);
  assert.equal(view.inbound_live, before + 1);
  assert.equal(view.waiting.some((w) => w.drop_id === drop.drop_id), true);
  // again with the same text is the same answer (a retry); with another text it is refused, read or unread
  assert.equal((await client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope })).stored, true);
  const swapped = sealFor(drop, 'something else entirely');
  await rejects(client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope: swapped }), 409, 'already_stored');
  assert.equal((await client.readDrop(asset, drop.drop_id)).plaintext, 'handed in by hand');
  await rejects(client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope: swapped }), 409, 'already_stored');
  await client.burnDrop(asset, drop.drop_id);
  // nothing goes into a deleted one
  await rejects(client.call(chief, '/drops/deposit', { drop_id: drop.drop_id, envelope }), 404, 'not_found');
  if (!remote) assert.equal(storedDrop(drop.drop_id).body, null);
  // the largest message fits, and one that was never handed in is taken back
  const longest = await client.sendDrop(chief, { to: names.asset, plaintext: 'é'.repeat(1000) });
  assert.equal((await client.readDrop(asset, longest.dropId)).plaintext, 'é'.repeat(1000));
  await client.burnDrop(asset, longest.dropId);
  const failing = createClient({
    baseUrl: 'http://station.test',
    fetchImpl: (url, init) => (String(url).endsWith('/drops/deposit') ? Promise.reject(new TypeError('offline')) : handler(new Request(url, init))),
  });
  if (!remote) {
    const rowsBefore = new Set(backend._tables.drops.keys());
    await assert.rejects(failing.sendDrop(chief, { to: names.asset, plaintext: 'lost on the way', contacts }), /offline/);
    const left = [...backend._tables.drops.keys()].filter((k) => !rowsBefore.has(k));
    assert.equal(left.length, 1);
    const stub = vault.open('drop', left[0], backend._tables.drops.get(left[0]).sealed, `${backend._tables.drops.get(left[0]).sender}|${backend._tables.drops.get(left[0]).recipient}`);
    assert.equal(stub.burn_method, 'recalled_by_sender');
    assert.equal(stub.body, null);

    // The answer to the hand-in is lost, though the message arrived. Asked
    // again (the same text is the same answer), and the message is sent.
    const through = (after) => createClient({
      baseUrl: 'http://station.test',
      fetchImpl: async (url, init) => {
        const res = await handler(new Request(url, init));
        await after(String(url), init);
        return res;
      },
    });
    let lose = 1;
    const kept = await through(async (url) => {
      if (url.endsWith('/drops/deposit') && lose-- > 0) throw new TypeError('answer lost');
    }).sendDrop(chief, { to: names.asset, plaintext: 'second try', contacts });
    assert.equal((await client.readDrop(asset, kept.dropId)).plaintext, 'second try');
    await client.burnDrop(asset, kept.dropId);
    // Lost both times, and its reader opens it before it can be taken back: it was sent, and the sender is not told otherwise.
    let seen = null;
    const read = await through(async (url, init) => {
      if (!url.endsWith('/drops/deposit')) return;
      seen ??= (await client.readDrop(asset, JSON.parse(init.body).drop_id)).plaintext;
      throw new TypeError('answer lost');
    }).sendDrop(chief, { to: names.asset, plaintext: 'read in the meantime', contacts });
    assert.equal(seen, 'read in the meantime');
    assert.equal((await client.receipts(chief)).sent.find((d) => d.drop_id === read.dropId).opened_at !== null, true);
    // Lost, and the connection is gone for the taking back too: nobody knows, and the sender is told exactly that.
    const cutOff = createClient({
      baseUrl: 'http://station.test',
      fetchImpl: async (url, init) => {
        if (String(url).endsWith('/drops/recall')) throw new TypeError('offline');
        const res = await handler(new Request(url, init));
        if (String(url).endsWith('/drops/deposit')) throw new TypeError('answer lost');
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
  // the encrypted message itself is in there, sealed again like everything else
  const body = storedDrop(live.dropId).body;
  assert.match(body, /^D3D1\./);
  assert.equal(dump.includes(body.split('.')[2].slice(0, 24)), false, 'database dump leaks the encrypted message');
  // ciphertext length does not depend on a drop's state or on how much was written:
  // a short one, the longest one, one reserved and not handed in, one being read, one deleted
  const long = await client.sendDrop(chief, { to: names.asset, plaintext: '密'.repeat(666) });
  const reserved = await client.call(chief, '/drops/create', { to: names.asset });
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
  const res = await handler(new Request('http://station.test/api/v1/whoami', { method: 'POST', body: big, duplex: 'half' }));
  assert.equal(res.status, 413);
});

test('a database writer without the master key cannot re-aim or forge records', { skip: remote && 'local only' }, async () => {
  const d = await client.sendDrop(chief, { to: names.asset, plaintext: 'for asset only' });
  const row = backend._tables.drops.get(vault.index('drop', d.dropId));
  const botId = (await backend.operativeByIndex(vault.index('codename', names.bot))).id;
  const assetId = row.recipient;
  row.recipient = botId; // re-aim the drop at another operative
  await rejects(client.readDrop(bot, d.dropId), 500);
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
  const toAsset = await client.sendDrop(chief, { to: names.asset, plaintext: 'sealed for the old keys' });
  const fromAsset = await client.sendDrop(asset, { to: names.chief, plaintext: 'also for the old keys' });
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
  await rejects(client.readDrop(next, toAsset.dropId), 410, 'burned');
  const receipts = (await client.receipts(chief)).sent.find((d) => d.drop_id === toAsset.dropId);
  assert.equal(receipts.burn_method, 'keys_changed');
  assert.equal(storedDrop(fromAsset.dropId).burn_method, 'keys_changed');
  // a sender still holding the old key is stopped before making an unreadable package
  const before = backend._tables.drops.size;
  await rejects(client.sendDrop(chief, { to: names.asset, plaintext: 'to a stale key', contacts: staleContacts }), 409, 'stale_contact');
  assert.equal(backend._tables.drops.size, before);
  const fresh = (await client.whoami(chief)).contacts;
  assert.notEqual(fresh.find((c) => c.codename === names.asset).fingerprint, oldSeal, 'the seal changes with the keys');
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
  const slipped = second().sendDrop(asset, { to: names.chief, plaintext: 'wire the money', contacts });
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
  await rejects(second().sendDrop(chief, { to: names.asset, plaintext: 'sealed for keys that just went', contacts: chiefContacts }), 409, 'stale_contact');
  assert.equal(backend._tables.drops.size, before);
  tick(16 * 60e3);
});

test('the chief can retire an operative; everything about them is removed', { skip: remote && 'local only' }, async () => {
  await client.sendDrop(chief, { to: names.bot, plaintext: 'last orders' });
  await rejects(client.retireOperative(asset, names.bot), 404, 'no_such_contact');
  await rejects(client.retireOperative(asset, names.chief), 404, 'no_such_contact');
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
  const d = await client.sendDrop(hawk, { to: 'wren-zulu', plaintext: 'our own channel' });
  assert.equal((await client.readDrop(wren, d.dropId)).plaintext, 'our own channel');
  await client.burnDrop(wren, d.dropId);

  // who may retire whom
  await rejects(client.retireOperative(wren, 'hawk-zulu'), 404, 'no_such_contact');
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
  await rejects(client.whoami(wren), 401, 'unauthorized'); // everyone under the handler is locked out with them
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

test('everyone can invite: chains of contacts, who may remove whom, and who has a message waiting', { skip: remote && 'local only' }, async () => {
  const pk = (name) => deriveIdentityFromPasskey(name, randomBytes(32), '482913');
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
  await rejects(client.call(ben, '/drops/create', { to: names.chief }), 404, 'no_such_contact');
  await rejects(client.call(ben, '/drops/create', { to: 'cy-zulu' }), 404, 'no_such_contact');
  await rejects(client.createInvite(cy), 403, 'forbidden');

  // only the one who invited an account can remove it
  await rejects(client.retireOperative(ada, names.chief), 404, 'no_such_contact');
  await rejects(client.retireOperative(ben, 'ada-zulu'), 404, 'no_such_contact');
  await rejects(client.retireOperative(chief, 'ben-zulu'), 404, 'no_such_contact');
  await rejects(client.retireOperative(ben, 'cy-zulu'), 404, 'no_such_contact');
  await rejects(client.retireOperative(cy, 'ada-zulu'), 403, 'forbidden');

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
  assert.ok(!JSON.stringify(view).includes(storedDrop(fromBen.dropId).fragment) && !JSON.stringify(view).includes('D3D1.'));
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

  // invitations stop five deep, so a removal always has a bounded way down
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
  await rejects(client.retireOperative(ada, names.chief), 404, 'no_such_contact');

  // removing ada removes everyone she invited, and everyone they invited in turn; a run that fails can be repeated
  const realRemove = backend.removeOperative;
  backend.removeOperative = async () => { backend.removeOperative = realRemove; throw new Error('database hiccup'); };
  await rejects(client.retireOperative(chief, 'ada-zulu'), 500);
  for (const who of [ada, ben, dee, eli, fay]) await rejects(client.whoami(who), 401, 'unauthorized');
  await rejects(client.enroll(await pk('late-zulu'), { invite: spare.code }), 403, 'invalid_invite');
  tick(16 * 60e3);
  assert.deepEqual(await client.retireOperative(chief, 'ada-zulu'), { retired: 'ada-zulu', also: 5 });
  for (const who of [ada, ben, cy, dee, eli, fay]) await rejects(client.whoami(who), 401, 'unauthorized');
  assert.ok(!(await namesOf(chief)).includes('ada-zulu'));
  assert.equal(backend._tables.invites.size, 0);
  assert.ok(![...backend._tables.operatives.values()].some((row) => /-zulu$/.test(storedOperative(row.id)?.codename ?? '') && !Object.values(names).includes(storedOperative(row.id).codename)));
  for (const table of Object.values(backend._tables)) {
    for (const row of table.values()) assert.ok(!/zulu|retired|depth|linked/.test(JSON.stringify(row)));
  }
  tick(16 * 60e3);
});

test('a large group is removed over several runs, and every run removes someone', { skip: remote && 'local only' }, async () => {
  // keys straight from random bytes: seventy accounts without seventy slow key derivations
  const pk = (codename) => {
    const [encPriv, sigPriv] = [randomBytes(32), randomBytes(32)];
    return { codename, encPriv, sigPriv, encPub: x25519.getPublicKey(encPriv), sigPub: ed25519.getPublicKey(sigPriv) };
  };
  const join = async (inviter, name) => {
    const who = await pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter)).code });
    return who;
  };
  const root = await join(chief, 'oak-zulu');
  const group = [root];
  // three under each, level by level, until the group is bigger than one run will take
  for (let i = 0; group.length < 70; i++) {
    for (let k = 0; k < 3 && group.length < 70; k++) group.push(await join(group[i], `oak${group.length}-zulu`));
    tick(16 * 60e3);
  }
  const before = backend._tables.operatives.size;
  let done = null;
  let runs = 0;
  while (!done) {
    runs++;
    assert.ok(runs <= 6, 'the removal finishes in a few runs');
    const size = backend._tables.operatives.size;
    try {
      done = await client.retireOperative(chief, 'oak-zulu');
    } catch (e) {
      assert.equal(e.code, 'more_to_remove');
      assert.equal(e.status, 429);
      await rejects(client.whoami(root), 401, 'unauthorized'); // locked out from the first run on
      assert.ok(backend._tables.operatives.size < size, 'every run removes someone');
      assert.ok((await client.whoami(chief)).contacts.some((c) => c.codename === 'oak-zulu'), 'still listed, so the removal can be run again');
    }
  }
  assert.ok(runs > 1, 'a group this size takes more than one run');
  assert.equal(done.retired, 'oak-zulu');
  assert.equal(backend._tables.operatives.size, before - group.length);
  for (const who of [group[1], group[30], group[69]]) await rejects(client.whoami(who), 401, 'unauthorized');
  assert.equal(backend._tables.channels.size, [...backend._tables.channels.values()].filter((c) => backend._tables.operatives.has(c.a) && backend._tables.operatives.has(c.b)).length, 'no tie is left pointing at a removed account');
  tick(16 * 60e3);
});

test('two removals that overlap leave nobody behind, on accounts from before the inviter was recorded', { skip: remote && 'local only' }, async () => {
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = (codename) => {
    const [encPriv, sigPriv] = [randomBytes(32), randomBytes(32)];
    return { codename, encPriv, sigPriv, encPub: x25519.getPublicKey(encPriv), sigPub: ed25519.getPublicKey(sigPriv) };
  };
  const join = async (inviter, name, opts) => {
    const who = pk(name);
    await client.enroll(who, { invite: (await client.createInvite(inviter, opts)).code });
    return who;
  };
  const idOf = (name) => [...backend._tables.operatives.keys()].find((id) => storedOperative(id)?.codename === name);
  const reseal = (id, change) => {
    const row = backend._tables.operatives.get(id);
    row.sealed = vault.seal('operative', id, change(storedOperative(id)));
  };
  // an organizer, their contact and that contact's own invitee; usernames as long as they come
  const long = (start) => start.padEnd(24, '-zulu');
  const organizer = await join(chief, long('org'), { grant: 'handler' });
  const org = idOf(long('org'));
  const yank = await join(organizer, long('yank'));
  await join(yank, long('zed'));
  // ...as the database held them before this was recorded: no depth on the accounts, no inviter on the tie
  for (const name of ['org', 'yank']) reseal(idOf(long(name)), ({ depth, ...rest }) => rest);
  const tie = [...backend._tables.channels.values()].find((r) => [r.a, r.b].includes(org) && [r.a, r.b].includes(idOf(long('yank'))));
  tie.sealed = vault.seal('channel', [tie.a, tie.b].sort().join('|'), { linked: true });

  // Request A stalls just as it reaches the contact; request B runs meanwhile and fails part-way.
  const yankId = idOf(long('yank'));
  const realByIds = backend.operativesByIds;
  const realRemove = backend.removeOperative;
  let reached; let release;
  const atContact = new Promise((r) => { reached = r; });
  const held = new Promise((r) => { release = r; });
  backend.operativesByIds = async (ids) => {
    if (ids.length === 1 && ids[0] === yankId) { backend.operativesByIds = realByIds; reached(); await held; }
    return realByIds(ids);
  };
  const failOnce = () => { backend.removeOperative = async () => { backend.removeOperative = realRemove; throw new Error('database hiccup'); }; };
  const a = client.retireOperative(chief, long('org')).then(() => 'done', (e) => e.status);
  await atContact;
  failOnce();
  await rejects(fresh().retireOperative(chief, long('org')), 500);
  assert.equal(storedOperative(yankId).retired_from, 'operative');
  failOnce();
  release();
  assert.equal(await a, 500);
  // the second request's mark stands: the contact is still known as a plain member, so the tie still says who invited whom
  assert.deepEqual([storedOperative(yankId).role, storedOperative(yankId).retired_from], ['retired', 'operative']);
  // a half-removed account takes no messages, and looks like any other row in the database
  await rejects(client.call(chief, '/drops/create', { to: long('org') }), 404, 'no_such_contact');
  const lengths = new Set([...backend._tables.operatives.values()].map((row) => row.sealed.length));
  assert.equal(lengths.size, 1, 'every account record seals to the same length, removal in progress or not');
  tick(16 * 60e3);
  assert.deepEqual(await client.retireOperative(chief, long('org')), { retired: long('org'), also: 2 });
  for (const name of ['org', 'yank', 'zed']) assert.equal(idOf(long(name)), undefined);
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

test('an enrolment that is undone takes along anyone who joined under it meanwhile', { skip: remote && 'local only' }, async () => {
  const fresh = () => createClient({ baseUrl: 'http://station.test', fetchImpl: (url, init) => handler(new Request(url, init)) });
  const pk = (codename) => {
    const [encPriv, sigPriv] = [randomBytes(32), randomBytes(32)];
    return { codename, encPriv, sigPriv, encPub: x25519.getPublicKey(encPriv), sigPub: ed25519.getPublicKey(sigPriv) };
  };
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
  await fresh().createInvite(pat);
  const fay = pk('fay-zulu');
  await fresh().enroll(fay, { invite: (await fresh().createInvite(eve)).code });
  assert.equal((await fresh().whoami(fay)).codename, 'fay-zulu');
  release();
  assert.equal(await joining, 'invalid_invite', 'pat is over three places, so eve does not stay');
  // ...and neither does fay: nobody is left on the station with no one able to remove them
  assert.equal(idOf('eve-zulu'), undefined);
  assert.equal(idOf('fay-zulu'), undefined);
  await rejects(client.whoami(fay), 401, 'unauthorized');
  assert.ok([...backend._tables.channels.values()].every((c) => backend._tables.operatives.has(c.a) && backend._tables.operatives.has(c.b)));
  tick(16 * 60e3);
  assert.deepEqual(await client.retireOperative(chief, 'pat-zulu'), { retired: 'pat-zulu', also: 2 });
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
    const res = await handler(new Request('http://station.test/api/v1/pin/eval', { method: 'POST', body: JSON.stringify(body), headers }));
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
  // without the station's answer the keys cannot be made at all
  assert.notDeepEqual((await deriveIdentityFromPasskey(name, secret, '482913')).sigPub, first.identity.sigPub);
  tick(16 * 60e3);

  // a stranger learns nothing: an unknown username, another passkey and the real thing all get the same kind of answer
  const probe = async (body) => {
    let seen;
    const spy = createClient({ baseUrl: 'http://station.test', fetchImpl: async (url, init) => { const res = await handler(new Request(url, init)); if (String(url).endsWith('/pin/eval')) seen = { status: res.status, body: await res.clone().json() }; return res; } });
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
  for (const headers of [{}, { 'content-type': 'text/plain' }, { 'content-type': 'application/x-www-form-urlencoded' }]) {
    assert.equal((await evalRaw(fine, headers)).status, 400);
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

  // an account from before (keys from passkey and PIN alone) is not known to the station this way, until it moves over
  const oldSecret = randomBytes(32);
  const old = await deriveIdentityFromPasskey('olga-zulu', oldSecret, '482913');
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
  const { codename: oc, kind: ok, role: orole, depth: od, enc_pub: oe, sig_pub: os } = storedOperative(olgaId);
  const live = olgaRow.sealed;
  const lookUp = backend.operativesByIds;
  backend.operativesByIds = async (ids) => {
    if (ids.length === 1 && ids[0] === olgaId) { // removal gets in between the signature check and the key change
      backend.operativesByIds = lookUp;
      olgaRow.sealed = vault.seal('operative', olgaId, { codename: oc, kind: ok, role: 'retired', retired_from: orole, depth: od, enc_pub: oe, sig_pub: os });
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
  for (const leak of [first.tag, moved.tag, 'zulu', pin]) assert.equal(dump.includes(leak), false, `database dump leaks ${leak}`);

  // removing the account ends the station's part for good: a new account under the same name starts afresh
  await client.retireOperative(chief, name);
  const gone = await client.passkeyIdentity({ codename: name }, secret, pin);
  assert.equal(gone.known, false);
  assert.notDeepEqual(gone.identity.sigPub, first.identity.sigPub);
  const inv2 = await client.createInvite(chief);
  const reborn = await client.passkeyIdentity({ codename: name, invite: inv2.code }, secret, pin);
  assert.notDeepEqual(reborn.identity.sigPub, first.identity.sigPub, 'same name, passkey and PIN, but the old keys cannot be made again');
  await client.revokeInvite(chief, inv2.id);
  await client.retireOperative(chief, 'olga-zulu');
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
  assert.equal(plainPost.status, 400, 'not from a page on another site');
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

  await client.retireOperative(chief, 'hana-zulu'); // (takes ivy along)
  await client.retireOperative(chief, 'olaf-zulu');
});
