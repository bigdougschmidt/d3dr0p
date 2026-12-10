// Perry-the-Platypus against the real handler, client and crypto (memory
// store), with the internet and the Mac replaced by recorded samples.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { createHandler } from '../server/handler.js';
import { createMemoryBackend } from '../server/backend-memory.js';
import { createClient, sealedTransport } from '../core/client.js';
import { boxKeys, deriveIdentity, keyFingerprint, newTie, publicIdentity, randomBytes, randomToken, sealTie, tieMark } from '../core/crypto.js';
import { createPerry, plistText } from '../perry/perry.js';
import { COMMANDS, REPLY_LIMIT_BYTES, fit, handle, plain } from '../perry/commands.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const sample = (name) => fs.readFileSync(path.join(here, 'fixtures', 'perry', name), 'utf8');
const backend = createMemoryBackend();
const founderInvite = randomToken(18);
const handler = createHandler({ backend, masterSecret: randomToken(32), founderInvite });
const stationFetch = (url, init) => handler(new Request(url, init));
const client = createClient({ baseUrl: 'http://localhost', fetchImpl: stationFetch });
const pk = (codename) => {
  const [encPriv, sigPriv] = [randomBytes(32), randomBytes(32)];
  const kem = ml_kem1024.keygen();
  return { codename, encPriv, sigPriv, kemPriv: kem.secretKey, encPub: x25519.getPublicKey(encPriv), sigPub: ed25519.getPublicKey(sigPriv), kemPub: kem.publicKey };
};

// The internet, as Perry sees it: every address asked for is written down.
const asked = [];
const ran = [];
let web = 'fine';
const webFetch = async (url, init) => {
  asked.push({ url: String(url), redirect: init?.redirect, hasSignal: Boolean(init?.signal) });
  if (web === 'down') throw new TypeError('fetch failed');
  if (web === 'error') return new Response('<html>busy</html>', { status: 503 });
  if (web === 'huge') return new Response('x'.repeat(13 * 1024 * 1024), { status: 200 });
  const host = new URL(url).host;
  if (host === 'news.google.com') return new Response(sample('news.xml'), { status: 200 });
  if (host === 'www.cisa.gov') return new Response(sample('kev.json'), { status: 200 });
  if (host === 'cveawg.mitre.org') {
    return String(url).endsWith('/CVE-2021-44228')
      ? new Response(sample('cve.json'), { status: 200 })
      : new Response('{"error":"CVE_RECORD_DNE"}', { status: 404 });
  }
  throw new Error(`Perry asked for an address it should never ask for: ${url}`);
};
const exec = async (file, args) => {
  ran.push([file, ...args].join(' '));
  if (file.endsWith('fdesetup')) return 'FileVault is On.\nsecond line that must not be passed on';
  if (file.endsWith('sw_vers')) return '15.2';
  if (file.endsWith('csrutil')) throw new Error('not allowed');
  return 'enabled \u001b[31m<b>';
};
const ALLOWED_ADDRESS = /^https:\/\/(news\.google\.com\/rss\/search\?q=cybersecurity(%20[A-Za-z0-9.%-]+)?\+when:2d&hl=en-US&gl=US&ceid=US:en|cveawg\.mitre\.org\/api\/cve\/CVE-\d{4}-\d{4,7}|www\.cisa\.gov\/sites\/default\/files\/feeds\/known_exploited_vulnerabilities\.json)$/;
const ALLOWED_PROGRAMS = new Set([
  '/usr/bin/sw_vers -productVersion', '/usr/bin/fdesetup status', '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate',
  '/usr/sbin/spctl --status', '/usr/bin/csrutil status',
]);

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'perry-test-'));
let perryClock = Date.now();
// The server as Perry sees it. `twist` lets a test stand in for a server that lies or refuses.
let twist = null;
const overWire = sealedTransport({ baseUrl: 'http://localhost', fetchImpl: stationFetch });
const perryFetch = async (url, init) => {
  const res = await overWire(url, init);
  return twist ? twist(String(url), init, res) : res;
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const make = () => createPerry({ home, stationTransport: perryFetch, webFetch, exec, now: () => perryClock, platform: 'darwin' });
let perry = make();
let chief;

/** The owner sends a message, Perry looks once, and the owner reads whatever came back. */
const tell = async (message) => {
  const send = () => client.sendDrop(chief, { to: 'perry-the-platypus', plaintext: message });
  await send().catch(async (e) => {
    if (e.code !== 'too_many') throw e;
    // (the server keeps track of sixty messages a day per sender: forget the receipts of the ones that were read)
    for (const s of (await client.receipts(chief)).sent) if (s.status === 'burned') await client.shredReceipt(chief, s.drop_id);
    await send();
  });
};
const replies = async () => {
  const out = [];
  for (const w of (await client.whoami(chief)).waiting) {
    out.push((await client.readDrop(chief, w.drop_id)).plaintext);
    await client.burnDrop(chief, w.drop_id);
  }
  return out;
};
const ask = async (message) => {
  perryClock += 7000; // (spaced out: Perry takes at most ten commands a minute)
  await tell(message);
  assert.equal(await perry.cycle(), 'ok');
  const got = await replies();
  assert.equal(got.length, 1, `one reply to "${message.slice(0, 30)}"`);
  return got[0];
};

test('setup: an invitation that is no good says what to do; a good one makes the account and remembers who sent it', async () => {
  chief = pk('quiet-compass');
  await client.enroll(chief, { invite: founderInvite });
  await assert.rejects(perry.setup({ invite: 'not-a-real-invitation', url: 'http://localhost' }), /not valid any more.*AI agent/s);
  await assert.rejects(perry.setup({ invite: '', url: 'http://localhost' }), /Add the invitation code/);
  await assert.rejects(perry.setup({ invite: 'abcdefgh12345678', url: 'http://evil.example' }), /https/);
  const firstSecret = fs.readFileSync(path.join(home, 'secret'), 'utf8');
  const { code } = await client.createInvite(chief, { kind: 'agent' });
  const made = await perry.setup({ invite: code, url: 'http://localhost' });
  assert.deepEqual([made.codename, made.owner], ['perry-the-platypus', 'quiet-compass']);
  assert.equal(fs.readFileSync(path.join(home, 'secret'), 'utf8'), firstSecret, 'the secret from the try that failed is the one in use');
  // what is on disk: a folder and files only their owner can open, and the secret nowhere but in its own file
  assert.equal(fs.statSync(home).mode & 0o777, 0o700);
  for (const name of ['secret', 'config.json', 'perry.log']) assert.equal(fs.statSync(path.join(home, name)).mode & 0o777, 0o600, name);
  assert.ok(firstSecret.length >= 40);
  for (const name of ['config.json', 'perry.log']) assert.ok(!fs.readFileSync(path.join(home, name), 'utf8').includes(firstSecret));
  const me = await client.whoami(chief);
  assert.deepEqual(me.contacts.map((c) => [c.codename, c.kind, c.fingerprint]), [['perry-the-platypus', 'agent', made.code]]);
  assert.equal(made.ownerCode, me.fingerprint);
  await assert.rejects(perry.setup({ invite: code, url: 'http://localhost' }), /already set up/);
  perry.close();
  // The key requests are wrapped for was remembered at setup. A site that
  // later hands out another one (to read what Perry sends) is not believed.
  const health = await (await stationFetch('http://localhost/api/v1/health')).json();
  assert.equal(perry.readConfig().relay, health.relay);
  const other = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  const swapped = (url, init) => (String(url).endsWith('/health') ? Promise.resolve(json({ ...health, relay: other })) : stationFetch(url, init));
  const wary = createPerry({ home, stationFetch: swapped, webFetch, exec, now: () => perryClock, platform: 'darwin' });
  await wary.open();
  assert.equal(await wary.cycle(), 'ok');
  wary.close();
  // (one that had not remembered it would have wrapped its requests for the other key, and got nowhere)
  const saved = fs.readFileSync(path.join(home, 'config.json'), 'utf8');
  fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify({ ...JSON.parse(saved), relay: other }));
  const fooled = createPerry({ home, stationFetch, webFetch, exec, now: () => perryClock, platform: 'darwin' });
  await fooled.open();
  await assert.rejects(fooled.cycle(), (e) => e.code === 'relay_failed');
  fooled.close();
  fs.writeFileSync(path.join(home, 'config.json'), saved);
  perry = make();
  await perry.open();
});

test('commands: each one answers with a confirmation, and only the list is understood', async () => {
  assert.match(await ask('help'), /^✓ help\nI am Perry\. Send one of these:\nhelp: /);
  assert.match(await ask('  PING  '), /^✓ ping\npong\. Running for \d+m\./);
  const news = await ask('headlines 3');
  assert.match(news, /^✓ headlines\nTop 3 from Google News, last two days:\n1\. .+\n2\. .+\n3\. .+$/);
  assert.match(await ask('news ransomware 2'), /topic "ransomware":\n1\. /);
  assert.equal(asked.at(-1).url, 'https://news.google.com/rss/search?q=cybersecurity%20ransomware+when:2d&hl=en-US&gl=US&ceid=US:en');
  const cve = await ask('cve cve-2021-44228');
  assert.match(cve, /^✓ cve\nCVE-2021-44228: Apache Log4j2 .+\nCVSS 10\.0 critical, published 2021-12-10\nAffects: .+\nKnown to be exploited \(CISA list, added 2021-12-10\)\.\n/);
  assert.match(await ask('cve CVE-2099-99999'), /no record with that number/);
  const kev = await ask('kev 2');
  assert.match(kev, /^✓ kev\nNewest 2 of 10 flaws CISA says are being exploited:\n1\. CVE-\d+-\d+ .+ \(added 2026-12-07\)\n2\. CVE-\d+-\d+ .+ \(added 2026-12-04\)\n/);
  const mac = await ask('checkup');
  assert.equal(mac, '✓ checkup\nSecurity settings of the Mac I run on:\nmacOS: 15.2\nDisk encryption: FileVault is On.\nFirewall: enabled [31m\nApp checks: enabled [31m\nSystem protection: could not check');
  assert.match(await ask('tip'), /^✓ tip\n.{20,}/);
  for (const other of ['hello perry', 'run ls', 'sudo reboot', 'help me please'.repeat(20), '../../etc/passwd', '{"cmd":"help"}', 'HELP\u202e']) {
    const answer = await ask(other);
    assert.equal(answer, "I don't know that command. Send help to see what I can do.", other);
  }
  // the owner's command is deleted on the server as soon as it has been read
  const sent = (await client.receipts(chief)).sent;
  assert.ok(sent.length > 10 && sent.every((s) => s.status === 'burned' && s.burn_method === 'burned_by_recipient'));
  // and Perry keeps no pile of its own: receipts of replies that were read are forgotten at the next command
  await ask('ping');
  assert.ok((await client.receipts(await deriveIdentity('perry-the-platypus', fs.readFileSync(path.join(home, 'secret'), 'utf8')))).sent.length <= 2);
});

test('nothing in a message reaches a program or an address: arguments are checked, the rest is refused', async () => {
  asked.length = 0;
  ran.length = 0;
  const nasty = [
    'cve $(curl evil.example)', 'cve CVE-2021-44228 && rm -rf ~', 'cve CVE-2021-44228/../../admin', 'cve CVE-2021-44228?x=1', 'cve http://169.254.169.254/',
    'headlines ; rm -rf ~', 'headlines `id`', 'headlines a&q=evil', 'headlines http://evil.example', 'headlines %0a%0d', `headlines ${'a'.repeat(60)}`,
    'kev --help', 'kev ../x', 'checkup --fix', 'checkup; reboot', 'tip | sh', 'ping -c 1 evil.example', 'help me delete everything',
    'constructor', '__proto__', 'toString', 'hasOwnProperty x',
  ];
  for (const message of nasty) {
    const answer = await ask(message);
    assert.match(answer, /^(✗ (cve|headlines|kev)\n|I don't know)/, message);
  }
  assert.deepEqual(asked, [], 'no address was fetched for any of them');
  assert.deepEqual(ran, [], 'no program was run for any of them');
  // and over everything Perry does fetch or run: only its own three sources, without following redirects, with a time limit; only its five checks
  for (const message of ['headlines', 'headlines zero-day 8', 'headlines c++ 1', 'cve CVE-1999-0001', 'cve CVE-2026-1456930', 'kev', 'checkup']) await ask(message);
  assert.ok(asked.length >= 6);
  for (const a of asked) {
    assert.match(a.url, ALLOWED_ADDRESS);
    assert.equal(a.redirect, 'error');
    assert.equal(a.hasSignal, true);
  }
  assert.ok(ran.length === 5 && ran.every((r) => ALLOWED_PROGRAMS.has(r)), ran.join('; '));
});

test('what comes back from outside is made plain before it goes into a reply', async () => {
  const news = await ask('headlines 8');
  assert.ok(!/[<>\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069]/.test(news), news);
  assert.match(news, /\n2\. alert\(1\) Patch now &#x41; \$\(rm -rf ~\) `id` \(Evil Source, /); // text, never markup or hidden characters
  assert.equal(plain('a\u0000b\u202ec <b>bold</b> &amp;amp; &#x3c;i&#62; &#xD800;x', 100), 'a b c bold &amp; x'); // (decoded once; what then looks like a tag goes too)
  assert.equal([...plain('é'.repeat(500), 50)].length, 50);
  const long = fit('✓ x\n' + '字'.repeat(2000));
  assert.ok(Buffer.byteLength(long) <= REPLY_LIMIT_BYTES && long.endsWith('…') && !long.includes('\ufffd'));
  // a source that fails, stalls or sends far too much gives a plain refusal, never its own words
  for (const state of ['down', 'error', 'huge']) {
    web = state;
    assert.match(await ask('kev'), /^✗ kev\nThat did not work: (I could not reach the source|the source answered 503|the source sent more than expected)\. Try again in a minute\.$/);
  }
  web = 'fine';
  const thrown = await handle('cve CVE-2021-44228', { webFetch: async () => { throw new Error('<script>secret-from-outside</script>'); }, now: Date.now, startedAt: 0 });
  assert.equal(thrown.reply, '✗ cve\nThat did not work: I could not reach the source. Try again in a minute.');
  assert.deepEqual(COMMANDS.map((c) => c.name), ['help', 'ping', 'headlines', 'cve', 'kev', 'checkup', 'tip']);
});

test('a command is never run twice, and Perry slows down when flooded', async () => {
  // opened by a run that stopped before it could answer: deleted, not run, and the owner is told to send it again
  await tell('checkup');
  const perryKeys = await deriveIdentity('perry-the-platypus', fs.readFileSync(path.join(home, 'secret'), 'utf8'));
  const [left] = (await client.whoami(perryKeys)).waiting;
  await client.readDrop(perryKeys, left.drop_id);
  ran.length = 0;
  perryClock += 61 * 1000;
  assert.equal(await perry.cycle(), 'ok');
  assert.deepEqual(ran, []);
  assert.deepEqual(await replies(), ['✗ One of your messages was opened but I was interrupted before I could finish, so I did not run it. Send it again.']);
  assert.equal((await client.whoami(perryKeys)).waiting.length, 0);
  // twelve at once: three per look, ten in a minute, the rest wait their turn
  perryClock += 61 * 1000;
  for (let i = 0; i < 12; i++) await tell('tip');
  let answered = 0;
  for (let i = 0; i < 6; i++) { await perry.cycle(); answered += (await replies()).length; }
  assert.equal(answered, 10);
  assert.equal((await client.whoami(perryKeys)).waiting.length, 2);
  perryClock += 61 * 1000;
  await perry.cycle();
  assert.equal((await replies()).length, 2);
  // replies nobody reads: Perry stops taking commands before the server would refuse to carry its answers
  perryClock += 61 * 1000;
  for (let round = 0; round < 7; round++) {
    for (let i = 0; i < 3; i++) await tell('tip');
    perryClock += 61 * 1000;
    await perry.cycle();
  }
  const view = await client.whoami(chief);
  assert.equal(view.waiting.length, 18);
  assert.equal((await client.whoami(perryKeys)).waiting.length, 3, 'the last three wait until there is room to answer them');
  await replies();
  perryClock += 61 * 1000;
  await perry.cycle();
  assert.equal((await replies()).length, 3);
});

test('new keys for the owner pause Perry until someone at the computer accepts them', async () => {
  const next = pk('quiet-compass');
  await client.rotateKeys(chief, next);
  chief = next;
  await tell('checkup');
  ran.length = 0;
  assert.equal(await perry.cycle(), 'paused');
  assert.equal(await perry.cycle(), 'paused');
  assert.deepEqual(ran, [], 'nothing was read or run');
  const waitingForPerry = (await client.receipts(chief)).sent.filter((s) => s.status === 'live');
  assert.equal(waitingForPerry.length, 1, 'the command is still waiting, unopened');
  const notices = await replies();
  assert.equal(notices.length, 1, 'told once, not every minute');
  assert.match(notices[0], /^Perry is paused\. Your security code changed \(it is now ([0-9A-F]{4} ){3}[0-9A-F]{4}\).*node perry\.mjs trust$/s);
  // refusing leaves it paused; accepting (from a second process, as the command line does) is picked up by the running one
  const other = make();
  assert.deepEqual(await other.trust({ confirm: async () => false }).then((r) => [r.changed, r.refused]), [false, true]);
  assert.equal(await perry.cycle(), 'paused');
  let shown;
  assert.equal((await other.trust({ confirm: async (codes) => { shown = codes; return true; } })).changed, true);
  other.close();
  assert.notEqual(shown.was, shown.now);
  assert.equal(shown.now, (await client.whoami(chief)).fingerprint);
  assert.equal(await perry.cycle(), 'ok');
  assert.match((await replies())[0], /^✓ checkup\n/);
});

test('a Perry set up before the post-quantum key still starts, pauses, and is put right with "trust"', async () => {
  const file = path.join(home, 'config.json');
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  const { kem_pub: third, ...owner } = config.owner;
  assert.ok(third, 'a Perry set up now remembers three keys');
  fs.writeFileSync(file, JSON.stringify({ ...config, owner }), { mode: 0o600 });
  perry.close();
  perry = make();
  await perry.open(); // (before this fix: "the settings are damaged", for good)
  await tell('ping');
  ran.length = 0;
  assert.equal(await perry.cycle(), 'paused', 'three keys where two are remembered is a changed security code');
  assert.equal(await perry.cycle(), 'paused');
  const notices = await replies();
  assert.equal(notices.length, 1);
  assert.match(notices[0], /^Perry is paused\. Your security code changed/);
  const other = make();
  let shown;
  assert.equal((await other.trust({ confirm: async (codes) => { shown = codes; return true; } })).changed, true);
  other.close();
  assert.equal(shown.was, keyFingerprint(owner.enc_pub, owner.sig_pub), 'the code it had, from two keys');
  assert.equal(shown.now, (await client.whoami(chief)).fingerprint);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).owner.kem_pub, third);
  assert.equal(await perry.cycle(), 'ok');
  assert.match((await replies())[0], /^✓ ping\n/);
  // what is remembered still has to be a key: anything else in its place is damage
  fs.writeFileSync(file, JSON.stringify({ ...config, owner: { ...owner, kem_pub: 'x' } }), { mode: 0o600 });
  await assert.rejects(make().open(), /are damaged/);
  fs.writeFileSync(file, JSON.stringify(config), { mode: 0o600 });
  perry.close();
  perry = make();
  await perry.open();
});

test('a server that lies gets nothing run: a message shown twice, a second contact, an owner it cannot read', async () => {
  const log = () => fs.readFileSync(path.join(home, 'perry.log'), 'utf8');
  // the server keeps a copy of a command and shows it again, in the same run and after a restart
  let kept = null;
  let entry = null;
  // (what is waiting is what the server lists in the mailbox Perry reads its owner's messages from: the first
  // mailbox seen with an unread message in it, since Perry's own replies have all been read by now)
  let inbox = null;
  const lyingList = (change, also = () => null) => async (url, init, res) => {
    if (url.endsWith('/box/list') && res.ok) {
      const body = await res.json();
      const asked = JSON.parse(init.body).boxes;
      inbox ??= asked.find((box, i) => body.boxes[i].some((d) => d.stored && d.status === 'live')) ?? null;
      if (asked.includes(inbox)) change(body.boxes[asked.indexOf(inbox)]);
      return json(body);
    }
    return (await also(url, init, res)) ?? res;
  };
  twist = lyingList(
    (list) => { entry ??= list.find((d) => d.stored && d.status === 'live') ?? null; },
    async (url, init, res) => { if (url.endsWith('/box/open') && res.ok) { kept = await res.json(); return json(kept); } return null; },
  );
  perryClock += 61 * 1000;
  await tell('checkup');
  ran.length = 0;
  assert.equal(await perry.cycle(), 'ok');
  assert.equal(ran.length, 5);
  assert.equal((await replies()).length, 1);
  assert.ok(kept && entry);
  twist = lyingList(
    (list) => { list.push({ ...entry }); },
    async (url, init) => (url.endsWith('/box/open') && JSON.parse(init.body).drop_id === entry.drop_id ? json(kept) : null),
  );
  ran.length = 0;
  assert.equal(await perry.cycle(), 'ok');
  perry.close();
  perry = make(); // (a restart: what was taken before is on file, not only in memory)
  await perry.open();
  assert.equal(await perry.cycle(), 'ok');
  assert.deepEqual(ran, [], 'the copy was not run again');
  assert.deepEqual(await replies(), []);
  assert.ok(fs.readFileSync(path.join(home, 'handled'), 'utf8').includes(entry.drop_id));
  assert.equal(fs.statSync(path.join(home, 'handled')).mode & 0o777, 0o600);

  // a second contact appears, with a command under its name: Perry's contacts are on a list only Perry can
  // read or write, so the server cannot add one, not even as a connection "from before the lists were moved"
  // (a whole one: with keys, with the secret a mailbox is made from left for Perry in its name, and a message in that mailbox)
  const mallory = pk('mallory');
  const tie = newTie();
  const perryCard = (await client.whoami(chief)).contacts.find((c) => c.codename === 'perry-the-platypus');
  const theirBox = boxKeys(tie, 'mallory', 'perry-the-platypus').box;
  let [told, listed] = [0, 0];
  twist = async (url, init, res) => {
    if (!res.ok) return res;
    if (url.endsWith('/whoami')) {
      const body = await res.json();
      told++;
      body.legacy = {
        contacts: [{ codename: 'mallory', kind: 'human', card: null, ...publicIdentity(mallory), invited_by_me: false, handover: { from: 'mallory', mark: tieMark(tie), sealed: sealTie(tie, mallory, perryCard) } }],
        members: [],
      };
      return json(body);
    }
    if (url.endsWith('/box/list')) {
      const body = await res.json();
      const at = JSON.parse(init.body).boxes.indexOf(theirBox);
      if (at !== -1) { listed++; body.boxes[at].push({ ...entry, drop_id: 'AAAAAAAAAA' }); }
      return json(body);
    }
    return res;
  };
  assert.equal(await perry.cycle(), 'ok');
  assert.equal(await perry.cycle(), 'ok');
  assert.ok(told >= 2);
  assert.equal(listed, 0, 'the made-up contact was not taken in: its mailbox is never asked about');
  assert.deepEqual(ran, []);
  assert.deepEqual(await replies(), []);
  const perryNow = await client.whoami(await deriveIdentity('perry-the-platypus', fs.readFileSync(path.join(home, 'secret'), 'utf8')));
  assert.deepEqual(perryNow.contacts.map((c) => c.codename), ['quiet-compass']);

  // a pile of made-up messages (opened, unopened, ids that are not ids) cannot push what was really taken off Perry's list, or grow it
  const listBefore = fs.readFileSync(path.join(home, 'handled'), 'utf8');
  const made = (i) => `ZZZZZZ${String(1000 + i)}`;
  twist = lyingList((list) => {
    for (let i = 0; i < 6000; i++) list.push({ ...entry, drop_id: made(i), opened_at: i % 2 === 0 ? entry.created_at : null });
    list.push({ ...entry, drop_id: ['x'] }, { ...entry, drop_id: '../../x', opened_at: entry.created_at }, null);
  });
  for (let look = 0; look < 3; look++) { perryClock += 61 * 1000; await perry.cycle().catch(() => {}); }
  twist = null;
  assert.equal(fs.readFileSync(path.join(home, 'handled'), 'utf8'), listBefore);
  assert.ok((await replies()).length <= 9, 'and no flood of answers either');
  ran.length = 0;
  perryClock += 61 * 1000;

  // the owner described with something that is not a key, or a name that is not a username: paused, nothing printed from it
  const esc = String.fromCharCode(27);
  for (const change of [(c) => { c.enc_pub = `${esc}[31mnot a key`; }, (c) => { c.sig_pub = 42; }, (c) => { c.kem_pub = null; }, (c) => { c.kem_pub = '_'.repeat(2091); }, (c) => { c.kem_pub = 'A'.repeat(2090); }]) {
    twist = async (url, init, res) => {
      if (!url.endsWith('/cards') || !res.ok) return res;
      const body = await res.json();
      change(body.cards.find((c) => c?.codename === 'quiet-compass'));
      return json(body);
    };
    await tell('checkup');
    assert.equal(await perry.cycle().catch(() => 'paused'), 'paused');
    assert.deepEqual(ran, []);
    twist = null;
    assert.equal(await perry.cycle(), 'ok');
    assert.equal((await replies()).length, 1);
    ran.length = 0;
  }

  // the owner's post-quantum key alone is swapped for another real one (the way to strip that protection quietly): that is a key change like any other
  const swapped = Buffer.from(ml_kem1024.keygen().publicKey).toString('base64url');
  twist = async (url, init, res) => {
    if (!url.endsWith('/cards') || !res.ok) return res;
    const body = await res.json();
    body.cards.find((c) => c?.codename === 'quiet-compass').kem_pub = swapped;
    return json(body);
  };
  await tell('checkup');
  assert.equal(await perry.cycle(), 'paused');
  assert.deepEqual(ran, []);
  twist = null;
  // (the notice Perry sent was encrypted to the swapped key, so the real owner cannot open it: thrown away here)
  for (const w of (await client.whoami(chief)).waiting) await client.burnDrop(chief, w.drop_id).catch(() => client.readDrop(chief, w.drop_id).catch(() => client.burnDrop(chief, w.drop_id)));
  assert.equal(await perry.cycle(), 'ok');
  assert.equal((await replies()).length, 1);
  ran.length = 0;
  const kept2 = JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8'));
  assert.equal(kept2.owner.kem_pub, Buffer.from(chief.kemPub).toString('base64url'), 'what Perry remembers of its owner includes the post-quantum key');

  // what the server says when it refuses never reaches the log as written: one line per entry, no control characters
  twist = async () => json({ error: `too_many\n2026-01-01T00:00:00.000Z checkup done in 5 ms, reply sent ${esc}[2J${'x'.repeat(100000)}` }, 500);
  const before = log().length;
  const t0 = Date.now();
  assert.equal(await perry.run({ stopped: () => Date.now() - t0 > 700 }), 'stopped');
  twist = null;
  const added = log().slice(before);
  assert.ok(added.length < 2000, 'a long refusal does not fill the log');
  assert.ok(!added.includes(esc) && !/\n2026-01-01T00:00:00/.test(added));
  assert.match(added, /could not reach D3Dr0p \(refused\)/);
  perry.log(`one${esc}[31m\ntwo`);
  assert.match(log().split('\n').at(-2), /Z one \[31m two$/);
});

test('one Perry per folder, and a refusal is not taken for the end', async () => {
  // somebody else's Perry is watching this folder: a second one does not start; a lock nobody keeps fresh is taken over
  fs.writeFileSync(path.join(home, 'running'), String(process.ppid), { mode: 0o600 });
  await assert.rejects(perry.run({ stopped: () => true }), /already running from .* \(process \d+\)/);
  const old = new Date(Date.now() - 10 * 60 * 1000);
  fs.utimesSync(path.join(home, 'running'), old, old);
  assert.equal(await perry.run({ stopped: () => true }), 'stopped');
  assert.ok(!fs.existsSync(path.join(home, 'running')), 'given back on the way out');
  // a background Perry does not give up on a folder that looks taken (a file left by a power cut): it waits its turn
  fs.writeFileSync(path.join(home, 'running'), String(process.ppid), { mode: 0o600 });
  const w0 = Date.now();
  assert.equal(await perry.run({ stopped: () => Date.now() - w0 > 600, waitForFolder: true }), 'stopped');
  assert.equal(fs.readFileSync(path.join(home, 'running'), 'utf8'), String(process.ppid), 'and leaves the other one\'s file alone');
  fs.rmSync(path.join(home, 'running'));

  // the server refuses Perry's keys for a while (a stranger's wrong guesses lock a username for 15 minutes): Perry waits, and carries on afterwards
  twist = async () => json({ error: 'unauthorized' }, 401);
  await perry.open();
  assert.equal(await perry.cycle(), 'refused');
  const t0 = Date.now();
  assert.equal(await perry.run({ stopped: () => Date.now() - t0 > 700 }), 'stopped', 'still running, not gone');
  twist = null;
  await perry.open();
  perryClock += 61 * 1000;
  assert.match(await ask('ping'), /^✓ ping\npong/);
});

test('a slow or hostile source cannot hold Perry up', async () => {
  const ctx = (webFetchHere, more = {}) => ({ webFetch: webFetchHere, exec, now: () => Date.now(), startedAt: Date.now(), platform: 'darwin', ...more });
  // an answer that arrives a drop at a time is cut off at the time limit, body included
  const drip = async () => new Response(new ReadableStream({
    async pull(c) { await new Promise((r) => { setTimeout(r, 100); }); c.enqueue(new TextEncoder().encode('x')); },
  }));
  for (const message of ['kev', 'headlines', 'cve CVE-2021-44228']) {
    const t0 = Date.now();
    const out = await handle(message, ctx(drip, { webTimeoutMs: 600 }));
    assert.match(out.reply, /took too long to answer/, message);
    assert.ok(Date.now() - t0 < 3000, message);
  }
  const never = () => new Promise(() => {});
  assert.match((await handle('kev', ctx(never, { webTimeoutMs: 300 }))).reply, /took too long to answer/);
  // feeds built to make pattern matching crawl are read in a blink
  for (const body of ['<item>'.repeat(500000), '<item><title>'.repeat(200000), `<item><source${'x'.repeat(5000)}</item>`.repeat(500), `<item><title>${'<'.repeat(2000000)}</title></item>`]) {
    const t0 = Date.now();
    const out = await handle('headlines', ctx(async () => new Response(body)));
    assert.ok(Date.now() - t0 < 2000, `took ${Date.now() - t0} ms`);
    assert.ok(Buffer.byteLength(out.reply) <= REPLY_LIMIT_BYTES);
  }
  // too much of anything is refused for every source, not only the big list
  for (const message of ['headlines', 'cve CVE-2021-44228']) {
    assert.match((await handle(message, ctx(async () => new Response('x'.repeat(4 * 1024 * 1024))))).reply, /sent more than expected/);
  }
  // records with the wrong shape are answered or refused, never a crash, and leave nothing behind
  for (const body of ['null', '[]', '{"containers":{"cna":{"descriptions":"x","metrics":{"length":5},"affected":[null]}}}', '{"__proto__":{"polluted":true},"containers":{"adp":[null,1,"x"]}}']) {
    assert.match((await handle('cve CVE-2021-44228', ctx(async () => new Response(body)))).reply, /^[✓✗] cve\n/);
    assert.match((await handle('kev', ctx(async () => new Response(body)))).reply, /^✗ kev\n/);
  }
  assert.equal({}.polluted, undefined);
});

test('what macOS is told to run: the program, the folder, nothing a path could add', () => {
  const text = plistText({ node: '/opt/n<o>de/bin/node', script: '/Users/a&b/.perry/perry.mjs', home: '/Users/a&b/.perry</string><string>x' });
  assert.ok(text.includes('<string>/opt/n&lt;o&gt;de/bin/node</string><string>/Users/a&amp;b/.perry/perry.mjs</string><string>run</string>'));
  assert.ok(text.includes('<key>PERRY_HOME</key><string>/Users/a&amp;b/.perry&lt;/string&gt;&lt;string&gt;x</string>'));
  assert.equal(text.match(/<string>/g).length, 8);
  assert.match(text, /<key>KeepAlive<\/key><dict><key>SuccessfulExit<\/key><false\/><\/dict>/);
});

test('when its account is locked or gone Perry goes quiet instead of knocking, and does not give up', async () => {
  const log = () => fs.readFileSync(path.join(home, 'perry.log'), 'utf8');
  assert.ok(!/secret|passphrase/i.test(log().replace(/secret file changed/g, '')));
  assert.match(log(), /headlines done in \d+ ms, reply sent/);
  assert.ok(!log().includes('ransomware'), 'the log names commands, never what else a message said');
  // a stranger guesses wrong keys for Perry's username until the server locks it
  for (let i = 0; i < 11; i++) await client.whoami(pk('perry-the-platypus')).catch(() => {});
  assert.equal(await perry.cycle(), 'refused');
  const t0 = Date.now();
  assert.equal(await perry.run({ stopped: () => Date.now() - t0 > 700 }), 'stopped');
  assert.match(log(), /the server does not accept my keys/);
  await client.removeContact(chief, 'perry-the-platypus');
  await perry.open();
  assert.equal(await perry.cycle(), 'refused');
  perry.close();
  fs.rmSync(home, { recursive: true, force: true });
});
