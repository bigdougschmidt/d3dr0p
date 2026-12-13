// Perry-the-Platypus: a D3Dr0p AI-agent account that takes commands from the
// one person who set it up and answers each with a confirmation.
//
// One file with nothing to install (the crypto is bundled in). Needs Node 20
// or newer. Everything Perry keeps lives in one folder (~/.perry): its secret
// passphrase, which never leaves this computer, who it answers to, and a log
// of which commands ran (never what a message said beyond the command's name).
//
//   node perry.mjs setup --invite CODE     join D3Dr0p with an AI-agent invitation (once)
//   node perry.mjs run                     watch for commands until stopped
//   node perry.mjs help                    everything else
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ApiError, createClient } from '../core/client.js';
import { CODENAME_RE, DROP_ID_RE, isSoundKemPub, b64u, deriveIdentity, keyFingerprint, normalizeCodename, passphraseProblem, randomBytes, wipeIdentity } from '../core/crypto.js';
import { COMMANDS, handle, plain, runLocal } from './commands.js';

const DEFAULT_URL = 'https://d3dr0p.vercel.app';
const DEFAULT_NAME = 'perry-the-platypus';
const POLL_MS = 20 * 1000; // how often Perry looks for a new command
const PAUSED_POLL_MS = 60 * 1000;
const THROTTLED_WAIT_MS = 15 * 60 * 1000;
const REFUSED_WAIT_MS = 20 * 60 * 1000; // after "I do not know these keys": never often enough to count as guessing
const REFUSED_LONG_WAIT_MS = 60 * 60 * 1000;
const REFUSED_PATIENCE = 6;
const HEARTBEAT_MS = 20 * 1000;
const LOCK_STALE_MS = 2 * 60 * 1000;
const HANDLED_MOST = 5000;
const WAITING_MOST = 25; // how many waiting messages one look considers
const MAX_BACKOFF_MS = 5 * 60 * 1000;
const MAX_PER_CYCLE = 3;
const MAX_PER_MINUTE = 10;
const COMMAND_TIMEOUT_MS = 60 * 1000;
const REPLY_TTL_S = 24 * 3600;
const UNREAD_REPLIES_MOST = 18; // the server lets an account have 20 unread messages on their way
const LOG_MOST_BYTES = 512 * 1024;
const LABEL = 'app.d3dr0p.perry';

const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
const isId = (id) => typeof id === 'string' && DROP_ID_RE.test(id);
const KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const twoKeys = (c) => Boolean(c) && typeof c.codename === 'string' && CODENAME_RE.test(c.codename)
  && typeof c.enc_pub === 'string' && KEY_RE.test(c.enc_pub) && typeof c.sig_pub === 'string' && KEY_RE.test(c.sig_pub);
/** A contact as the server describes it, if it has the shape of one: a username and three public keys (the third is the post-quantum one). */
const soundContact = (c) => twoKeys(c) && isSoundKemPub(c.kem_pub);
/**
 * The owner as Perry remembers them. A Perry set up before 2026-12-09
 * remembers two keys; the owner now has three, which reads as a changed
 * security code and is accepted the same way: by a person, with "trust".
 */
const soundRemembered = (c) => twoKeys(c) && (c.kem_pub == null || isSoundKemPub(c.kem_pub));
/** Why the server said no, if it is one of its plain codes; never its own free text. */
const why = (e) => (e instanceof ApiError ? (/^[a-z_]{1,40}$/.test(String(e.code)) ? e.code : 'refused') : 'no connection');
const soundUrl = (url) => /^https:\/\/[a-z0-9.-]+(:\d+)?\/?$/i.test(url) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/?$/.test(url);

/**
 * Perry, bound to one folder. Everything from outside comes in through the
 * options, so the tests can stand in for the server, the internet and the Mac.
 */
export function createPerry({
  home = process.env.PERRY_HOME || path.join(os.homedir(), '.perry'),
  stationFetch,
  stationTransport, // (tests: stands between Perry and the server, above the wrapping every request travels in)
  webFetch = (...a) => globalThis.fetch(...a),
  exec = runLocal,
  now = () => Date.now(),
  platform = process.platform,
  echo = false,
} = {}) {
  const file = (name) => path.join(home, name);
  const startedAt = now();
  let api = null;
  let me = null;
  let config = null;
  let lastNote = '';
  const handled = new Set(); // commands this run has already answered: never twice
  const recent = []; // when the last few commands ran

  // ---- the folder ------------------------------------------------------------

  function prepareHome() {
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    fs.chmodSync(home, 0o700);
  }
  function write(name, text) {
    const tmp = file(`.${name}.${process.pid}.tmp`);
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, file(name));
    fs.chmodSync(file(name), 0o600);
  }
  const read = (name) => { try { return fs.readFileSync(file(name), 'utf8'); } catch { return null; } };
  function readConfig() {
    try { return JSON.parse(read('config.json') ?? 'null'); } catch { return null; }
  }
  const saveConfig = () => write('config.json', `${JSON.stringify(config, null, 2)}\n`);

  function log(line) {
    const entry = `${new Date(now()).toISOString()} ${plain(line, 400)}\n`;
    if (echo) process.stdout.write(entry);
    try {
      try { if (fs.statSync(file('perry.log')).size > LOG_MOST_BYTES) fs.renameSync(file('perry.log'), file('perry.log.1')); } catch { /* no log yet */ }
      fs.appendFileSync(file('perry.log'), entry, { mode: 0o600 });
    } catch { /* a full disk must not stop Perry */ }
  }
  // Which messages were already taken, kept across restarts: a message that
  // is shown a second time (by a server that misbehaves) is not run again.
  function loadHandled({ trim = false } = {}) {
    const ids = (read('handled') ?? '').split('\n').filter(isId);
    const kept = trim && ids.length > HANDLED_MOST ? ids.slice(-Math.floor(HANDLED_MOST * 0.8)) : ids;
    if (kept.length !== ids.length) write('handled', `${kept.join('\n')}\n`);
    handled.clear();
    for (const id of kept) handled.add(id);
  }
  function remember(id) {
    handled.add(id);
    try { fs.appendFileSync(file('handled'), `${id}\n`, { mode: 0o600 }); } catch { /* still remembered for this run */ }
  }
  function forget(id) {
    handled.delete(id);
    try { write('handled', `${[...handled].join('\n')}\n`); } catch { /* as above */ }
  }

  /** The process that is watching this folder right now, if there is one (and it is not this one). */
  function runningPid() {
    try {
      const pid = Number(read('running'));
      if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return 0;
      if (Date.now() - fs.statSync(file('running')).mtimeMs > LOCK_STALE_MS) return 0;
      try { process.kill(pid, 0); } catch (e) { if (e?.code !== 'EPERM') return 0; }
      return pid;
    } catch { return 0; }
  }
  const alreadyRunning = (pid) => Object.assign(
    new Error(`Perry is already running from ${home}${pid ? ` (process ${pid})` : ''}. Stop that one first: node perry.mjs stop, or Ctrl-C in its window.`),
    { alreadyRunning: true },
  );
  /**
   * One Perry per folder. Gives back { release, lost }: `lost()` turns true
   * if another Perry ends up holding the folder after all, and this one
   * must stop.
   */
  function takeLock() {
    const other = runningPid();
    if (other) throw alreadyRunning(other);
    fs.rmSync(file('running'), { force: true }); // (nobody's, or left behind)
    try {
      fs.writeFileSync(file('running'), String(process.pid), { flag: 'wx', mode: 0o600 });
    } catch (e) {
      if (e?.code === 'EEXIST') throw alreadyRunning(runningPid()); // (another one started at the same instant)
      throw e;
    }
    let lost = false;
    const mine = () => read('running') === String(process.pid);
    const beat = setInterval(() => {
      try {
        if (!mine()) { lost = true; return; }
        const t = new Date();
        fs.utimesSync(file('running'), t, t);
      } catch { /* next time */ }
    }, HEARTBEAT_MS);
    beat.unref?.();
    return {
      lost: () => lost,
      release: () => {
        clearInterval(beat);
        try { if (mine()) fs.rmSync(file('running'), { force: true }); } catch { /* it goes stale by itself */ }
      },
    };
  }

  /** Something worth one line, but not the same line every 20 seconds. */
  const note = (line) => { if (line !== lastNote) { lastNote = line; log(line); } };

  // ---- setting up ------------------------------------------------------------

  /**
   * Join D3Dr0p with an AI-agent invitation. Makes the passphrase here (it is
   * never shown and never sent anywhere), and remembers the one person who
   * sent the invitation, with their keys: Perry answers nobody else.
   */
  async function setup({ invite, name = DEFAULT_NAME, url = DEFAULT_URL }) {
    const codename = normalizeCodename(name);
    if (!CODENAME_RE.test(codename)) throw new Error('A username is 3 to 24 characters: lowercase letters, digits, - or _.');
    if (!soundUrl(url)) throw new Error('The address must start with https://');
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(String(invite ?? ''))) throw new Error('Add the invitation code: node perry.mjs setup --invite CODE');
    prepareHome();
    const before = readConfig();
    if (before?.owner) throw new Error(`Perry is already set up in ${home} as ${before.codename}, answering to ${before.owner.codename}. To start over, delete that folder first.`);
    // A secret left by a try that did not finish is used again: the account
    // may already exist under it, and a new secret could never open that one.
    let secret = before?.codename === codename ? read('secret') : null;
    const retry = Boolean(secret);
    while (!secret || passphraseProblem(secret)) secret = b64u(randomBytes(36));
    write('secret', secret);
    config = { url: url.replace(/\/+$/, ''), codename, owner: null };
    saveConfig();
    api = createClient({ baseUrl: config.url, fetchImpl: stationFetch, transport: stationTransport });
    // The key requests are wrapped for is asked for once, now, and remembered:
    // from here on nothing between Perry and the server can hand out another.
    const relay = (await api.health()).relay;
    if (!KEY_RE.test(String(relay ?? ''))) throw new Error('The server did not say which key to wrap requests for. Try again in a moment.');
    config.relay = relay;
    saveConfig();
    api = createClient({ baseUrl: config.url, fetchImpl: stationFetch, transport: stationTransport, relayKey: relay });
    me = await deriveIdentity(codename, secret);
    try {
      await api.enroll(me, { invite });
    } catch (e) {
      const taken = e instanceof ApiError && e.code === 'codename_taken';
      if (e instanceof ApiError && e.code === 'invalid_invite') {
        throw new Error('That invitation is not valid any more. Invitations last 24 hours and work once. Make a new one in D3Dr0p (Invite, then "An AI agent") and run setup again with it.');
      }
      if (taken && !retry) throw new Error(`The username ${codename} is taken. Pick another: node perry.mjs setup --invite CODE --name another-name (the invitation was not used up).`);
      if (!taken) throw e;
      // (taken, on a second try: it may be the account the first try made; whoami below says)
    }
    let info;
    try {
      info = await api.whoami(me);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw new Error(`The username ${codename} belongs to someone else. Delete the folder ${home} and run setup again with --name another-name.`);
      throw e;
    }
    if (info.kind !== 'agent') {
      throw new Error(`That invitation was for a person, not for an AI agent. It is used up now, and it made an ordinary account called ${codename} that Perry cannot use. To tidy up: in D3Dr0p delete the connection with ${codename}, delete the folder ${home}, then choose Invite, "An AI agent", and run setup again with that code and another name (--name perry-2).`);
    }
    const [owner] = info.contacts;
    if (info.contacts.length !== 1) throw new Error('The account was made, but it has no contact to answer to. Ask for a new AI-agent invitation.');
    if (!soundContact(owner)) throw new Error('The account was made, but the person who invited Perry has not opened D3Dr0p since its encryption was strengthened, or the server described them in a way Perry cannot read. Nothing was saved about them. Ask them to sign in to D3Dr0p once, then run setup again with a new AI-agent invitation.');
    config.owner = { codename: owner.codename, enc_pub: owner.enc_pub, sig_pub: owner.sig_pub, kem_pub: owner.kem_pub };
    saveConfig();
    log(`set up as ${codename}, answering to ${owner.codename}`);
    return { codename, owner: owner.codename, ownerCode: owner.fingerprint, code: info.fingerprint, home };
  }

  /** Load what setup saved and make the keys. */
  async function open() {
    config = readConfig();
    const secret = read('secret');
    if (!config?.owner || !secret) throw new Error(`Perry is not set up yet in ${home}. Run: node perry.mjs setup --invite CODE`);
    if (!soundUrl(config.url) || !CODENAME_RE.test(String(config.codename)) || !soundRemembered(config.owner)) throw new Error(`The settings in ${file('config.json')} are damaged.`);
    loadHandled();
    if (config.relay !== undefined && !KEY_RE.test(String(config.relay))) throw new Error(`The settings in ${file('config.json')} are damaged.`);
    api = createClient({ baseUrl: config.url, fetchImpl: stationFetch, transport: stationTransport, relayKey: config.relay });
    // (set up before requests were wrapped: the key is remembered from the first time it is seen)
    if (config.relay === undefined) {
      // (no connection right now: it is asked for again the next time Perry starts)
      const relay = (await api.health().catch(() => null))?.relay;
      if (KEY_RE.test(String(relay ?? ''))) {
        config.relay = relay;
        saveConfig();
        api = createClient({ baseUrl: config.url, fetchImpl: stationFetch, transport: stationTransport, relayKey: relay });
      }
    }
    me = await deriveIdentity(config.codename, secret.trim());
    return config;
  }
  function close() {
    if (me) wipeIdentity(me);
    me = null;
  }

  const pinned = () => ({ ...config.owner, fingerprint: keyFingerprint(config.owner.enc_pub, config.owner.sig_pub, config.owner.kem_pub) });
  const reply = (text, to = pinned()) => api.sendDrop(me, { to: to.codename, plaintext: text, ttlSeconds: REPLY_TTL_S, contacts: [to] });

  // ---- one look at the inbox ---------------------------------------------------

  /**
   * Look once: 'ok' (carry on), 'paused' (the owner's keys changed, or there
   * is no owner: nothing is read), or 'refused' (the server does not accept
   * these keys: the account was deleted, or somebody's wrong guesses have
   * locked the username for a while. Perry cannot tell which, so it asks
   * again much later, never often enough to count as guessing itself).
   */
  async function cycle() {
    let info;
    try {
      info = await api.whoami(me);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        note('the server does not accept my keys: the account was deleted (its owner deleted the connection or their own account), or the username is locked for a while after wrong guesses by someone. Looking again later; to end this, run: node perry.mjs stop');
        return 'refused';
      }
      throw e;
    }
    const owner = info.contacts.find((c) => c?.codename === config.owner.codename);
    if (!owner) {
      note(`paused: ${config.owner.codename} is not my contact any more`);
      return 'paused';
    }
    if (twoKeys(owner) && owner.kem_pub == null) {
      note(`paused: ${config.owner.codename} has not opened D3Dr0p since its encryption was strengthened. They need to sign in once`);
      return 'paused';
    }
    if (!soundContact(owner)) {
      note(`paused: the server described ${config.owner.codename} in a way I cannot read`);
      return 'paused';
    }
    const differs = () => owner.enc_pub !== config.owner.enc_pub || owner.sig_pub !== config.owner.sig_pub || owner.kem_pub !== (config.owner.kem_pub ?? null);
    if (differs()) {
      // ("node perry.mjs trust" may have been run since this Perry started: look at what is on file now)
      const onFile = readConfig();
      if (onFile?.owner?.codename === config.owner.codename && soundRemembered(onFile.owner)) config = { ...config, owner: onFile.owner, told: onFile.told };
    }
    if (differs()) {
      // New keys: the owner changed their PIN, or somebody is standing in for
      // them. Perry cannot tell which, so it reads nothing until a person at
      // this computer says the new security code is right.
      if (config.told !== owner.fingerprint) {
        note(`paused: the security code of ${owner.codename} changed to ${owner.fingerprint}. If that was them, run: node perry.mjs trust`);
        try {
          await reply(`Perry is paused. Your security code changed (it is now ${owner.fingerprint}), so I am not reading commands. If you changed your PIN, or this is the first time since D3Dr0p strengthened its encryption (2026-12-09, when every code changed once), run this on the computer I live on: node perry.mjs trust`, owner);
        } catch { /* said in the log as well */ }
        config.told = owner.fingerprint;
        saveConfig();
      }
      return 'paused';
    }
    const waiting = info.waiting.filter((w) => w?.from === config.owner.codename && isId(w.drop_id)).slice(0, WAITING_MOST);
    if (!waiting.length) return 'ok';

    // Housekeeping first: forget the receipts of replies that were read, and
    // do not take a command while there is no room to answer it.
    const { sent } = await api.receipts(me);
    for (const s of sent) if (s.status === 'burned') await api.shredReceipt(me, s.drop_id).catch(() => {});
    let unread = sent.filter((s) => s.status === 'live').length;

    let done = 0;
    for (const w of waiting) {
      if (handled.has(w.drop_id)) {
        // Taken before (its answer went out, or was at least tried): deleted, never run a second time.
        await api.burnDrop(me, w.drop_id).catch(() => {});
        continue;
      }
      if (done >= MAX_PER_CYCLE) break;
      while (recent.length && now() - recent[0] > 60 * 1000) recent.shift();
      if (recent.length >= MAX_PER_MINUTE) { note('slowing down: ten commands in the last minute'); break; }
      if (unread >= UNREAD_REPLIES_MOST) { note(`waiting: ${config.owner.codename} has ${unread} unread replies from me`); break; }
      if (w.opened) {
        // Open already, and not by anything on Perry's list: a run that was
        // stopped half way, or an answer from the server that got lost.
        // Perry cannot know whether it ran, so it does not run it: it says so.
        await api.burnDrop(me, w.drop_id).catch(() => {});
        recent.push(now());
        done++;
        try {
          await reply('✗ One of your messages was opened but I was interrupted before I could finish, so I did not run it. Send it again.');
          unread++;
          log('skipped one command that had been opened before; said so');
        } catch (e) {
          log(`skipped one command that had been opened before; the reply could not be sent (${why(e)})`);
        }
        continue;
      }

      const began = now();
      remember(w.drop_id); // (before it is opened: whatever happens next, it is never taken twice)
      let message = null;
      try {
        // (opened with the keys Perry remembers, not the ones the server shows: a message from anyone else does not open)
        message = (await api.readDrop(me, w.drop_id, { contacts: [pinned()] })).plaintext;
      } catch (e) {
        forget(w.drop_id); // (it did not run: nothing to remember, and the list holds only what the owner really sent)
        if (!e?.unreadable) throw e;
      }
      await api.burnDrop(me, w.drop_id).catch(() => {}); // (if this fails the server deletes it by itself in ten minutes)
      recent.push(now());
      done++;
      let timer;
      const tooLong = new Promise((resolve) => {
        timer = setTimeout(() => resolve({ command: 'timeout', ok: false, reply: '✗ That took too long, so I stopped. Try again in a minute.' }), COMMAND_TIMEOUT_MS);
      });
      const result = message === null
        ? { command: 'unreadable', ok: false, reply: '✗ I could not open that message. Send it again.' }
        : await Promise.race([handle(message, { webFetch, exec, now, platform, startedAt }), tooLong]);
      clearTimeout(timer);
      try {
        await reply(result.reply);
        unread++;
        log(`${result.command} ${result.ok ? 'done' : 'refused'} in ${now() - began} ms, reply sent`);
      } catch (e) {
        log(`${result.command} ${result.ok ? 'done' : 'refused'}, but the reply could not be sent (${why(e)})`);
        if (e instanceof ApiError && e.code === 'stale_contact') return 'paused';
      }
    }
    return 'ok';
  }

  /**
   * Watch for commands until told to stop. With `waitForFolder` (a background
   * Perry), another Perry holding the folder is waited for instead of being
   * an error: a file left by a power cut goes stale in two minutes.
   */
  async function run({ stopped = () => false, waitForFolder = false } = {}) {
    if (!readConfig()?.owner || !read('secret')) throw new Error(`Perry is not set up yet in ${home}. Run: node perry.mjs setup --invite CODE`);
    let lock = null;
    while (!lock) {
      try {
        lock = takeLock();
      } catch (e) {
        if (!e?.alreadyRunning || !waitForFolder) throw e;
        note('waiting: another Perry is watching this folder (or was, until a moment ago)');
        for (let waited = 0; waited < HEARTBEAT_MS && !stopped(); waited += 500) await sleep(500);
        if (stopped()) return 'stopped';
      }
    }
    try {
      await open();
      loadHandled({ trim: true });
      log(`watching for commands from ${config.owner.codename} (looking every ${POLL_MS / 1000} s)`);
      let wait = POLL_MS;
      let refusals = 0;
      let last = '';
      const over = () => stopped() || lock.lost();
      while (!over()) {
        try {
          const state = await cycle();
          if (state !== last) { last = state; if (state === 'ok') lastNote = ''; } // (so that a second spell of trouble is written down too)
          refusals = state === 'refused' ? refusals + 1 : 0;
          wait = state === 'refused' ? (refusals > REFUSED_PATIENCE ? REFUSED_LONG_WAIT_MS : REFUSED_WAIT_MS)
            : state === 'paused' ? PAUSED_POLL_MS : POLL_MS;
        } catch (e) {
          last = 'error';
          const throttled = e instanceof ApiError && e.code === 'too_many';
          wait = throttled ? THROTTLED_WAIT_MS : Math.min(MAX_BACKOFF_MS, Math.max(POLL_MS, wait) * 2);
          // (an answer that was not the server's own: the connection, or the key Perry wraps its requests for is no longer the server's)
          const unwrapped = e instanceof ApiError && e.code === 'relay_failed' && config?.relay
            ? `. If this goes on while D3Dr0p works in a browser, the server's key may have been replaced: delete the "relay" line from ${file('config.json')} and start Perry again` : '';
          note(`could not reach D3Dr0p (${why(e)}); trying again in ${Math.round(wait / 1000)} s${unwrapped}`);
        }
        for (let waited = 0; waited < wait && !over(); waited += 500) await sleep(Math.min(500, wait - waited));
      }
      if (lock.lost() && !stopped()) log('stopping: another Perry has taken over this folder');
      return 'stopped';
    } finally {
      lock.release();
    }
  }

  /** The owner's keys changed and a person here says that is right: remember the new ones. */
  async function trust({ confirm }) {
    await open();
    const info = await api.whoami(me);
    const owner = info.contacts.find((c) => c?.codename === config.owner.codename);
    if (!owner) throw new Error(`${config.owner.codename} is not Perry's contact any more.`);
    if (!soundContact(owner)) throw new Error('The server described that contact in a way Perry cannot read. Nothing was changed.');
    const was = pinned().fingerprint;
    if (owner.fingerprint === was) return { changed: false, code: was };
    if (!(await confirm({ owner: owner.codename, was, now: owner.fingerprint }))) return { changed: false, refused: true, code: was };
    config.owner = { codename: owner.codename, enc_pub: owner.enc_pub, sig_pub: owner.sig_pub, kem_pub: owner.kem_pub };
    delete config.told;
    saveConfig();
    log(`trusted the new security code of ${owner.codename}`);
    return { changed: true, code: owner.fingerprint };
  }

  return { home, setup, open, close, cycle, run, trust, log, readConfig, runningPid, logTail: (n = 8) => (read('perry.log') ?? '').trim().split('\n').slice(-n) };
}

// ---- command line --------------------------------------------------------------

const USAGE = `Perry-the-Platypus: a D3Dr0p AI agent that takes commands from the person who set it up.

  node perry.mjs setup [--invite CODE] [--name perry-the-platypus] [--url https://d3dr0p.vercel.app]
                          join D3Dr0p with an AI-agent invitation (once); asks for the code if it is not given
  node perry.mjs run      watch for commands in this window until you press Ctrl-C
  node perry.mjs start    (Mac) keep Perry running in the background, also after a restart
  node perry.mjs stop     (Mac) stop the background Perry
  node perry.mjs status   who Perry answers to, and the last lines of its log
  node perry.mjs trust    accept your new security code after you changed your PIN
  node perry.mjs commands the commands Perry understands

Perry keeps its secret, settings and log in ~/.perry (or the folder in PERRY_HOME).
After updating Node on a Mac, run start again: the background Perry uses the Node it was started with.`;

const sh = (file, args) => new Promise((resolve) => {
  execFile(file, args, { timeout: 15000 }, (err, stdout, stderr) => resolve({ ok: !err, out: `${stdout}${stderr}`.trim() }));
});
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** What macOS is told: which program to keep running, with which folder, and nothing else. */
export function plistText({ node, script, home }) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key><array><string>${xml(node)}</string><string>${xml(script)}</string><string>run</string></array>
  <key>EnvironmentVariables</key><dict><key>PERRY_HOME</key><string>${xml(home)}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>${xml(path.join(home, 'background.log'))}</string>
</dict></plist>
`;
}

async function startOnMac(perry) {
  if (process.platform !== 'darwin') throw new Error('start and stop work on a Mac. Elsewhere, keep "node perry.mjs run" going with your system\'s own service manager.');
  if (!perry.readConfig()?.owner) throw new Error('Set Perry up first: node perry.mjs setup --invite CODE');
  const script = fileURLToPath(import.meta.url);
  if (/\/(Desktop|Documents|Downloads)\//.test(script)) {
    throw new Error(`Move perry.mjs out of Desktop, Documents and Downloads first (macOS does not let background programs read those). For example: mv "${script}" ~/.perry/ and run it from there.`);
  }
  const plist = path.join(os.homedir(), 'Library', 'LaunchAgents', `${LABEL}.plist`);
  const domain = `gui/${process.getuid()}`;
  await sh('/bin/launchctl', ['bootout', `${domain}/${LABEL}`]); // (a background Perry already running is replaced)
  for (let i = 0; i < 50 && perry.runningPid(); i++) await sleep(500); // (macOS gives a stopped program up to 20 seconds to finish)
  const other = perry.runningPid();
  if (other) throw new Error(`Perry is already running in a window (process ${other}). Stop it there with Ctrl-C, then run start again.`);
  fs.mkdirSync(path.dirname(plist), { recursive: true });
  fs.writeFileSync(plist, plistText({ node: process.execPath, script, home: perry.home }), { mode: 0o644 });
  const loaded = await sh('/bin/launchctl', ['bootstrap', domain, plist]);
  if (!loaded.ok) {
    const older = await sh('/bin/launchctl', ['load', '-w', plist]);
    if (!older.ok) throw new Error(`macOS would not start it: ${plain(loaded.out || older.out, 300)}`);
  }
  return plist;
}

async function stopOnMac() {
  if (process.platform !== 'darwin') throw new Error('start and stop work on a Mac.');
  const plist = path.join(os.homedir(), 'Library', 'LaunchAgents', `${LABEL}.plist`);
  await sh('/bin/launchctl', ['bootout', `gui/${process.getuid()}/${LABEL}`]);
  fs.rmSync(plist, { force: true });
}

async function main(argv) {
  const [command = 'help', ...rest] = argv;
  const flag = (name) => { const i = rest.indexOf(`--${name}`); return i === -1 ? undefined : rest[i + 1]; };
  if (Number(process.versions.node.split('.')[0]) < 20) throw new Error(`Perry needs Node 20 or newer (this is ${process.versions.node}). Get it from nodejs.org.`);
  // (lines are shown in a window; a background Perry writes them to its log only)
  const perry = createPerry({ echo: command === 'run' && Boolean(process.stdout.isTTY) });
  switch (command) {
    case 'setup': {
      let invite = flag('invite');
      if (invite === undefined && process.stdin.isTTY) {
        // (typed here rather than on the command line, it is not visible to other users of this computer)
        const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
        invite = (await rl.question('Invitation code: ')).trim();
        rl.close();
      }
      console.log('Setting up (making keys takes a few seconds)...');
      const made = await perry.setup({ invite, name: flag('name'), url: flag('url') });
      perry.close();
      console.log(`\nDone. Perry is on D3Dr0p as ${made.codename} and answers only to ${made.owner}.`);
      console.log(`  Security code of ${made.owner}: ${made.ownerCode}`);
      console.log(`  Perry's security code:        ${made.code}`);
      console.log(`  (They should match what D3Dr0p shows ${made.owner} for this contact.)`);
      console.log(`\nIts secret and settings are in ${made.home}. Nothing there needs to be typed or copied anywhere.`);
      console.log(`Next:  node perry.mjs ${process.platform === 'darwin' ? 'start' : 'run'}    then send Perry the message: help`);
      break;
    }
    case 'run': {
      if (!perry.readConfig()?.owner) { console.log(`Perry is not set up yet in ${perry.home}. Run: node perry.mjs setup --invite CODE`); break; }
      let stop = false;
      const end = () => { stop = true; };
      process.on('SIGINT', end);
      process.on('SIGTERM', end);
      try {
        // (in a window a second Perry is refused; in the background it waits its turn)
        await perry.run({ stopped: () => stop, waitForFolder: !process.stdout.isTTY });
      } catch (e) {
        if (!e?.alreadyRunning) throw e;
        console.error(`Perry: ${e.message}`);
      }
      perry.close();
      break;
    }
    case 'start': {
      const plist = await startOnMac(perry);
      console.log(`Perry is running in the background and starts again when you log in.\n(${plist})\nTry it: send Perry the message "help" from D3Dr0p. To look in on it: node perry.mjs status`);
      break;
    }
    case 'stop':
      await stopOnMac();
      console.log('Perry is stopped and will not start by itself again. Its account and settings are untouched.');
      break;
    case 'status': {
      const config = perry.readConfig();
      if (!config?.owner) { console.log(`Perry is not set up yet in ${perry.home}. Run: node perry.mjs setup --invite CODE`); break; }
      if (!soundRemembered(config.owner) || !CODENAME_RE.test(String(config.codename)) || !soundUrl(config.url)) throw new Error(`The settings in ${path.join(perry.home, 'config.json')} are damaged.`);
      console.log(`Perry is ${config.codename} on ${config.url}, answering only to ${config.owner.codename} (security code ${keyFingerprint(config.owner.enc_pub, config.owner.sig_pub, config.owner.kem_pub)}).`);
      if (process.platform === 'darwin') {
        const job = await sh('/bin/launchctl', ['print', `gui/${process.getuid()}/${LABEL}`]);
        const pid = perry.runningPid();
        console.log(job.ok && pid ? 'Running in the background.' : pid ? `Running in a window (process ${pid}), not in the background.`
          : job.ok ? 'Set to run in the background, but not running right now. See the log below; "node perry.mjs start" starts it again.'
            : 'Not running (start it with: node perry.mjs start).');
      }
      console.log(`\nLast lines of ${path.join(perry.home, 'perry.log')}:\n${perry.logTail().map((line) => plain(line, 420)).join('\n')}`);
      break;
    }
    case 'trust': {
      const answer = await perry.trust({
        confirm: async ({ owner, was, now }) => {
          console.log(`The security code of ${owner} changed.\n  Before: ${was}\n  Now:    ${now}\nOnly accept if D3Dr0p shows ${owner} this same new code as their own. (A code changes when its owner changes their PIN, and every code changed once on 2026-12-09, when D3Dr0p strengthened its encryption.)`);
          if (rest.includes('--yes')) return true;
          const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
          const said = await rl.question('Type yes to accept: ');
          rl.close();
          return said.trim().toLowerCase() === 'yes';
        },
      });
      perry.close();
      console.log(answer.changed ? 'Accepted. Perry reads commands again (within a minute if it is running).' : answer.refused ? 'Left as it was. Perry stays paused.' : 'Nothing has changed: Perry already trusts the current security code.');
      break;
    }
    case 'commands':
      console.log(COMMANDS.map((c) => c.hint).join('\n'));
      break;
    case 'help': case '--help': case '-h':
      console.log(USAGE);
      break;
    default:
      throw new Error(`Unknown: ${command}. Try: node perry.mjs help`);
  }
}

const asProgram = () => {
  // (also when it is started through a link to the file)
  try { return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href; } catch { return false; }
};
if (asProgram()) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(`Perry: ${plain(e?.message ?? e, 500)}`); // (a refusal carries the server's own words: shown as plain text)
    process.exit(1);
  });
}
