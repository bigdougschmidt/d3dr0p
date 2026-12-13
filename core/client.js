// Signed API client shared by the web app and the agent SDK.
// Every call is signed with the operative's Ed25519 key; there are no
// sessions, cookies or tokens to store.
import {
  b64u, randomBytes, signRequest, signRotation, publicIdentity, sealDrop, openDrop, parseEnvelope,
  fragmentFingerprint, keyFingerprint, normalizeCodename, utf8, MAX_MESSAGE_BYTES, DROP_ID_RE, ENVELOPE_PREFIX,
  pinTag, pinBlind, pinFinalize, deriveIdentityFromPasskeyAndStation, relaySeal,
  GENERATION, CODENAME_RE, boxKeys, isSoundTie, newTie, tieMark, TIE_MARK_RE, sealTie, openTie,
  newBookKey, wrapBookKey, unwrapBookKey, sealBook, openBook, stampBlind, stampFinish,
  isSoundEncPub, isSoundSigPub, isSoundKemPub, isSoundCard, newCard, newInvite, inviteRefund, isInviteLink, inviteParts,
  sealHello, isSoundHello, openHello, pairMark, meetKeys,
} from './crypto.js';

export class ApiError extends Error {
  constructor(status, code, message, data) {
    super(message);
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

/** How long a request may go unanswered before the client gives up on it. */
export const REQUEST_TIMEOUT_MS = 15 * 1000;
/** Stamps collected in one go (each lets one message be sent; unused ones are lost when the page closes). */
const STAMPS_AT_ONCE = 4;
// How long a mailbox that was replaced is still looked at for how the messages sent through it ended (a little longer than the server keeps that), and how many are remembered.
const OLD_BOX_MS = 25 * 3600 * 1000;
const OLD_BOXES_MOST = 4; // (one per contact at most, so a contact's changes push out only their own)
const UNCLEARED_MOST = 12; // mailboxes that could not be emptied yet and are tried again at the next look
const BOXES_AT_ONCE = 100; // mailboxes looked into with one request (the server takes a few more)
const BOXES_PER_STAMP = 8; // mailboxes one stamp closes
const CARDS_AT_ONCE = 64; // cards looked up with one request
const INVITES_AT_ONCE = 20; // invitations asked about with one request
const MEETS_AT_ONCE = 50; // meeting places looked at with one request
const MAX_CONTACTS = 50; // contacts one account may have (kept to here: the server has no list to count)
const MAX_OPEN_INVITES = 10; // invitations one account may have out at a time (the server counts them too)

/**
 * An inviter's own note about whom an invitation is for, made safe to keep: no
 * control characters, no half characters (which would be stored as long
 * escapes, or show as a broken sign), and at most 40 units long, never cut
 * through the middle of a character. Returns null when nothing is left.
 */
export function cleanHint(value) {
  if (typeof value !== 'string') return null;
  let out = '';
  for (const ch of value.slice(0, 400).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').trim()) {
    if (ch.length === 1 && /[\ud800-\udfff]/.test(ch)) continue; // half of a pair
    if (out.length + ch.length > 40) break;
    out += ch;
  }
  return out.trim() || null;
}

/** No answer from the server itself: the network failed, the wait ran out, or something in front of the server answered for it. */
const noAnswer = (e) => !(e instanceof ApiError) || [502, 503, 504].includes(e.status);

/**
 * How requests travel: wrapped for the server, so that the relay they pass
 * through (the site's own host, which hands them on without the caller's
 * internet address) can read neither the request nor the answer. Returns a
 * function used like fetch, with the ordinary address and headers of each
 * route; what goes over the wire is one kind of request, to one address.
 * Only GET /health goes in the open: it is how the server's key is learned.
 *
 * `relayKey`: the server's key, when the caller already knows it (an agent
 * that remembers it from when it was set up). It is then never taken from
 * /health, so a relay cannot hand out a key of its own to read what passes.
 */
export function sealedTransport({ baseUrl = '', fetchImpl, relayKey } = {}) {
  const rawFetch = fetchImpl ?? ((...a) => globalThis.fetch(...a));
  const root = `${baseUrl.replace(/\/+$/, '')}/api/v1`;
  const pinned = typeof relayKey === 'string' && relayKey !== '';
  let key = pinned ? relayKey : null;
  const learn = async (signal) => {
    const res = await rawFetch(`${root}/health`, { method: 'GET', cache: 'no-store', signal });
    const data = await res.json().catch(() => null);
    if (typeof data?.relay !== 'string') throw new ApiError(503, 'not_configured', 'This station is not open yet.');
    key = data.relay;
  };
  // What a caller is told when no answer of the server's own came back.
  const failed = () => new Response(JSON.stringify({ error: 'relay_failed', message: 'The server could not be reached. Try again in a moment.' }), {
    status: 502, headers: { 'content-type': 'application/json; charset=utf-8' },
  });
  async function transport(url, init = {}, retried = false) {
    if ((init.method ?? 'GET') !== 'POST') return rawFetch(url, init);
    if (!String(url).startsWith(`${root}/`)) throw new Error('Not an address of this server.');
    if (key === null) await learn(init.signal);
    const { 'content-type': _type, ...headers } = init.headers ?? {};
    const sealed = relaySeal(key, { route: String(url).slice(root.length), headers, body: init.body ?? '' });
    const res = await rawFetch(`${root}/sealed`, {
      method: 'POST',
      cache: 'no-store',
      keepalive: init.keepalive,
      signal: init.signal,
      headers: { 'content-type': 'application/octet-stream' },
      body: sealed.packet,
    });
    if (res.status === 200 && /^application\/octet-stream\b/.test(res.headers.get('content-type') ?? '')) {
      // (bytes that are not the server's answer to this very request are no answer at all)
      let opened;
      try { opened = sealed.open(new Uint8Array(await res.arrayBuffer())); } catch { return failed(); }
      const { status, text } = opened;
      return new Response([204, 205, 304].includes(status) ? null : text, { status, headers: { 'content-type': 'application/json; charset=utf-8' } });
    }
    // Anything else did not come from the server wrapped, so it is never
    // taken for the server's answer, whatever it says: only the server can
    // answer a wrapped request, and it wraps what it says. One case is acted
    // on: "not wrapped for this server" can mean the server's key is not the
    // one this client learned (it changes only with the server's master
    // key), so the key is learned again and the request sent once more.
    if (res.status === 400 && !retried && !pinned) {
      const why = await res.json().catch(() => null);
      if (why?.error === 'bad_seal') { key = null; return transport(url, init, true); }
    }
    return failed();
  }
  /** (the client has just read /health itself: no need to ask twice) */
  transport.learn = (health) => { if (!pinned && typeof health?.relay === 'string') key = health.relay; };
  return transport;
}

export function createClient({ baseUrl = '', fetchImpl, transport, relayKey, timeoutMs = REQUEST_TIMEOUT_MS } = {}) {
  // (`transport` replaces the wrapped one: tests use it to stand between the client and the server)
  const rawFetch = transport ?? sealedTransport({ baseUrl, fetchImpl, relayKey });
  // Every request has a time limit. A request the server never answers would
  // otherwise leave its screen waiting for good, and hold up every request
  // queued behind it. Running out of time reads like any lost connection.
  const doFetch = (url, init, limit = timeoutMs) => {
    const stop = typeof AbortController === 'function' ? new AbortController() : null;
    let timer;
    const late = new Promise((_, reject) => {
      timer = setTimeout(() => { reject(new TypeError('The server did not answer in time.')); stop?.abort(); }, limit);
    });
    // (the whole answer is read inside the time limit, so one that stalls half way is given up on as well)
    const answer = Promise.resolve().then(async () => {
      const res = await rawFetch(url, stop ? { ...init, signal: stop.signal } : init);
      const text = await res.text();
      return { ok: res.ok, status: res.status, json: async () => JSON.parse(text) };
    });
    answer.catch(() => {}); // (an answer that fails after the wait ran out has nobody listening)
    return Promise.race([answer, late]).finally(() => clearTimeout(timer));
  };
  const root = `${baseUrl.replace(/\/+$/, '')}/api/v1`;
  let clockOffset = null; // server time minus local time, ms
  let station = null; // public id of this station; signatures are bound to it

  async function parse(res) {
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON error page */ }
    if (!res.ok) {
      throw new ApiError(res.status, data?.error ?? 'http_error', data?.message ?? `Request failed (${res.status}).`, data);
    }
    return data;
  }

  async function health() {
    const res = await doFetch(`${root}/health`, { method: 'GET', cache: 'no-store' });
    const data = await parse(res);
    if (!data?.ok || !data.station) throw new ApiError(503, 'not_configured', 'This station is not open yet.');
    clockOffset = Date.parse(data.time) - Date.now();
    station = data.station;
    rawFetch.learn?.(data);
    return data;
  }

  // Signed requests go out one at a time. The station counts every request
  // that is still in flight against the codename's guessing limit, so a burst
  // of parallel calls could be refused as if the key were wrong. Requests
  // marked keepalive (a burn while the page is closing) skip the queue.
  let queue = Promise.resolve();
  function call(identity, route, payload = {}, opts = {}) {
    if (opts.keepalive) return send(identity, route, payload, opts);
    const result = queue.then(() => send(identity, route, payload, opts));
    queue = result.catch(() => {});
    return result;
  }

  async function send(identity, route, payload, { keepalive = false, retried = false, ticket, patience = 1 } = {}) {
    if (clockOffset === null) await health();
    // Keys that have been wiped (signed out while this request was waiting its
    // turn) would only produce a bad signature, and the station counts those
    // against the codename's guessing limit. Send nothing instead.
    if (identity?.wiped) throw new Error('Signed out before this could be sent.');
    const body = JSON.stringify(payload);
    const ts = String(Date.now() + clockOffset);
    const nonce = b64u(randomBytes(12));
    const res = await doFetch(`${root}${route}`, {
      method: 'POST',
      cache: 'no-store',
      keepalive,
      headers: {
        'content-type': 'application/json',
        'x-d3-codename': identity.codename,
        'x-d3-ts': ts,
        'x-d3-nonce': nonce,
        'x-d3-sig': signRequest(identity, { station, route, ts, nonce, body }),
        // a PIN try the station counted; a good signature on this request gives it back
        ...(ticket ? { 'x-d3-ticket': ticket } : {}),
      },
      body,
    }, timeoutMs * patience);
    try {
      return await parse(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'clock_skew' && !retried) {
        clockOffset = null;
        return send(identity, route, payload, { keepalive, retried: true, ticket, patience });
      }
      throw e;
    }
  }

  /**
   * A request from someone with no keys (yet). Waits its turn like the signed
   * ones, unless `queued` is false: a question that changes nothing and that
   * nothing depends on must not hold up what the person does next.
   */
  function ask(route, payload, queued = true) {
    const send = async () => parse(await doFetch(`${root}${route}`, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    }));
    if (!queued) return send();
    const result = queue.then(send);
    queue = result.catch(() => {});
    return result;
  }

  // ---- what this client keeps in memory about an account, and nowhere else ----
  //
  //   ties      contact's username -> the secret the two share (from the
  //             account's contact list; the mailboxes come from it)
  //   contacts  what callers are told about each contact (public keys included)
  //   drops     message id -> the mailbox it is in and who the other person is
  //   stamps    stamps collected and not yet used
  //
  // The secrets among it are never handed to the caller, so they cannot end
  // up on a screen or in a file by accident. `forget` drops it all (the app
  // does at sign-out).
  const accounts = new Map();
  function stateOf(identity) {
    let st = accounts.get(identity.codename);
    if (!st) accounts.set(identity.codename, st = { ties: null, contacts: [], members: [], invites: [], inboxes: new Map(), was: [], drops: new Map(), stamps: [], collecting: null, meets: new Map(), turn: Promise.resolve() });
    return st;
  }
  /** One thing at a time for an account's contact list: looks and changes wait their turn. */
  function inTurn(identity, work) {
    const st = stateOf(identity);
    const result = st.turn.then(work);
    st.turn = result.catch(() => {});
    return result;
  }

  /**
   * A request signed with a mailbox's key instead of the account's: it says
   * nothing about who is asking. These do not wait in the queue (nothing is
   * counted against a username for them). `identity` is only looked at to
   * send nothing for someone who has signed out.
   */
  async function boxCall(identity, box, route, payload = {}, { keepalive = false, retried = false } = {}) {
    if (clockOffset === null) await health();
    if (identity?.wiped) throw new Error('Signed out before this could be sent.');
    const body = JSON.stringify(payload);
    const ts = String(Date.now() + clockOffset);
    const nonce = b64u(randomBytes(12));
    const res = await doFetch(`${root}${route}`, {
      method: 'POST',
      cache: 'no-store',
      keepalive,
      headers: {
        'content-type': 'application/json',
        'x-d3-box': box.box,
        'x-d3-ts': ts,
        'x-d3-nonce': nonce,
        'x-d3-sig': signRequest(box, { station, route, ts, nonce, body }),
      },
      body,
    });
    try {
      return await parse(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'clock_skew' && !retried) {
        clockOffset = null;
        return boxCall(identity, box, route, payload, { keepalive, retried: true });
      }
      throw e;
    }
  }

  /**
   * A list of mailboxes for one request, signed once with each mailbox's
   * key over the same words: this is how several are looked into or closed
   * at once, without saying whose they are.
   */
  function signedBoxes(route, boxes, what = '') {
    const ts = String(Date.now() + clockOffset);
    const nonce = b64u(randomBytes(12));
    const names = boxes.map((b) => b.box);
    const fields = { station, route, ts, nonce, body: `${what}${names.join('\n')}` };
    return { ts, nonce, boxes: names, sigs: boxes.map((b) => signRequest(b, fields)) };
  }
  /** The mailboxes to close in the same step as a change the account signs (nothing, if there are none). */
  const closing = (route, boxes) => (boxes.length ? { close: signedBoxes(route, boxes, 'close\n') } : {});
  /** A request about several mailboxes, signed by them and not by the account. */
  async function boxesCall(identity, route, boxes, what, extra = {}, retried = false) {
    if (clockOffset === null) await health();
    if (identity?.wiped) throw new Error('Signed out before this could be sent.');
    const res = await doFetch(`${root}${route}`, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...signedBoxes(route, boxes, what), ...extra }),
    });
    try {
      return await parse(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'clock_skew' && !retried) {
        clockOffset = null;
        return boxesCall(identity, route, boxes, what, extra, true);
      }
      throw e;
    }
  }

  const senseless = () => new ApiError(502, 'bad_answer', 'The server sent an answer that makes no sense. Try again.');
  /**
   * What is in each of a set of mailboxes, and whether each was closed for
   * good and how (same order), asked a hundred at a time: `{ lists, closed }`.
   */
  async function lookInBoxes(identity, boxes) {
    const lists = [];
    const closed = [];
    for (let i = 0; i < boxes.length; i += BOXES_AT_ONCE) {
      const some = boxes.slice(i, i + BOXES_AT_ONCE);
      const data = await boxesCall(identity, '/box/list', some);
      if (!Array.isArray(data?.boxes) || data.boxes.length !== some.length || !data.boxes.every(Array.isArray)
        || !Array.isArray(data.closed) || data.closed.length !== some.length) throw senseless();
      lists.push(...data.boxes.map((list) => list.filter((d) => DROP_ID_RE.test(String(d?.drop_id ?? '')))));
      closed.push(...data.closed.map((how) => (how === 'gone' || how === 'keys_changed' ? how : null)));
    }
    return { lists, closed };
  }
  const listBoxes = async (identity, boxes) => (await lookInBoxes(identity, boxes)).lists;

  /**
   * The public keys behind a set of cards (see "connections" in
   * core/crypto.js), asked without saying who asks. Resolves to a map: card
   * -> `{ codename, kind, enc_pub, sig_pub, kem_pub }`, or null where there
   * is none (a deleted account's card answers like one nobody ever had).
   */
  async function lookCards(cards) {
    const out = new Map();
    const all = [...new Set(cards)];
    for (let i = 0; i < all.length; i += CARDS_AT_ONCE) {
      const some = all.slice(i, i + CARDS_AT_ONCE);
      const data = await ask('/cards', { cards: some }, false);
      if (!Array.isArray(data?.cards) || data.cards.length !== some.length) throw senseless();
      data.cards.forEach((c, j) => {
        if (c === null) { out.set(some[j], null); return; }
        if (!CODENAME_RE.test(String(c?.codename ?? '')) || (c.kind !== 'human' && c.kind !== 'agent')) throw senseless();
        if (c.off === true) { out.set(some[j], { codename: c.codename, kind: c.kind, off: true }); return; }
        // (keys this client could not use are no keys: malformed ones never reach the code that encrypts)
        if (!isSoundEncPub(c.enc_pub) || !isSoundSigPub(c.sig_pub) || (c.kem_pub != null && !isSoundKemPub(c.kem_pub))) throw senseless();
        out.set(some[j], { codename: c.codename, kind: c.kind, enc_pub: c.enc_pub, sig_pub: c.sig_pub, kem_pub: c.kem_pub ?? null });
      });
    }
    return out;
  }

  // ---- the contact list, as this client reads and writes it ----
  //
  // contacts  username -> { tie (the shared secret, or null while a new one
  //           is being agreed), card, mine (this account invited them), hint
  //           (the inviter's own note), keep (for an AI agent this account
  //           set up: what proves it may delete it), w (the tie is ours and
  //           was not left at the meeting place yet), fav (starred as a
  //           favorite: only this device's own list knows) }
  // invites   invitations this account has out: { link, keep, label, kind,
  //           grant, expires, collected (taken in; only closing is left),
  //           declined (someone with an account said no to it), shut (and
  //           it is closed on the server: only this note of it is left,
  //           until its owner removes it or it would have expired) }
  // members   (the admin) organizers it appointed: { codename, hint, card }
  // pending   invitations of others it is in the middle of using:
  //           { code, hello, name, mark }
  // was       [name, tie, until]: mailboxes that were replaced, kept a day
  //           to see how what was sent through them ended (until 0: still to
  //           be emptied)
  // legacyDone  the connections the server held before 2026-12-11 are all in
  //           this list (or there never were any). From then on nothing the
  //           server says about old connections is listened to: it could
  //           otherwise add a contact to the list by claiming one.
  const KEEP_RE = /^[A-Za-z0-9_-]{22}$/;
  const INVITE_CODE_RE = /^[A-Za-z0-9_-]{24}$/;
  const LEGACY_UNTIL = Date.UTC(2027, 1, 1); // connections from before 2026-12-11 are taken over until then, and never after
  const MAX_DECLINED_NOTES = 10;
  const newKeep = () => b64u(randomBytes(16));
  const blankContact = () => ({ tie: null, card: null, mine: false, hint: null, keep: null, w: false, fav: false });
  function readBook(raw) {
    const B = { contacts: new Map(), invites: [], members: [], pending: [], was: [], legacyDone: false };
    if (raw === null || typeof raw !== 'object') return B;
    const arr = (v) => (Array.isArray(v) ? v : []);
    if (raw.v === 2) {
      B.legacyDone = raw.x === 1;
      for (const [name, c] of Object.entries(raw.contacts ?? {})) {
        if (!CODENAME_RE.test(name) || c === null || typeof c !== 'object') continue;
        B.contacts.set(name, {
          tie: isSoundTie(c.t) ? c.t : null,
          card: isSoundCard(c.c) ? c.c : null,
          mine: c.m === 1,
          hint: cleanHint(c.h),
          keep: typeof c.k === 'string' && KEEP_RE.test(c.k) ? c.k : null,
          w: c.w === 1,
          fav: c.f === 1,
        });
      }
      for (const i of arr(raw.invites)) {
        if (!isInviteLink(i?.l) || typeof i.k !== 'string' || !KEEP_RE.test(i.k)) continue;
        B.invites.push({ link: i.l, keep: i.k, label: cleanHint(i.h), kind: i.a === 1 ? 'agent' : 'human', grant: i.g === 1 ? 'handler' : 'contact', expires: Number.isFinite(i.e) ? i.e : 0, collected: i.c === 1, only: i.o === 1, declined: i.d === 1, shut: i.s === 1 });
      }
      for (const m of arr(raw.members)) {
        if (CODENAME_RE.test(String(m?.n ?? ''))) B.members.push({ codename: m.n, hint: cleanHint(m.h), card: isSoundCard(m.c) ? m.c : null });
      }
      for (const p of arr(raw.pending)) {
        if (INVITE_CODE_RE.test(String(p?.c ?? '')) && isSoundHello(p.h) && CODENAME_RE.test(String(p.n ?? '')) && TIE_MARK_RE.test(String(p.m ?? ''))) B.pending.push({ code: p.c, hello: p.h, name: p.n, mark: p.m });
      }
    } else {
      // (a list from before 2026-12-11: usernames and secrets only)
      for (const [name, tie] of Object.entries(raw.ties ?? {})) if (CODENAME_RE.test(name) && isSoundTie(tie)) B.contacts.set(name, { ...blankContact(), tie });
    }
    B.was = arr(raw.was).filter((w) => Array.isArray(w) && CODENAME_RE.test(String(w[0])) && isSoundTie(w[1]) && Number.isFinite(w[2])).slice(0, OLD_BOXES_MOST + UNCLEARED_MOST);
    return B;
  }
  function writeBook(B) {
    const contacts = {};
    for (const [name, c] of B.contacts) {
      contacts[name] = {
        ...(c.tie ? { t: c.tie } : {}), ...(c.card ? { c: c.card } : {}), ...(c.mine ? { m: 1 } : {}),
        ...(c.hint ? { h: c.hint } : {}), ...(c.keep ? { k: c.keep } : {}), ...(c.w ? { w: 1 } : {}), ...(c.fav ? { f: 1 } : {}),
      };
    }
    return {
      v: 2,
      ...(B.legacyDone ? { x: 1 } : {}),
      contacts,
      ...(B.invites.length ? { invites: B.invites.map((i) => ({ l: i.link, k: i.keep, ...(i.label ? { h: i.label } : {}), ...(i.kind === 'agent' ? { a: 1 } : {}), ...(i.grant === 'handler' ? { g: 1 } : {}), e: i.expires, ...(i.collected ? { c: 1 } : {}), ...(i.only ? { o: 1 } : {}), ...(i.declined ? { d: 1 } : {}), ...(i.shut ? { s: 1 } : {}) })) } : {}),
      ...(B.members.length ? { members: B.members.map((m) => ({ n: m.codename, ...(m.hint ? { h: m.hint } : {}), ...(m.card ? { c: m.card } : {}) })) } : {}),
      ...(B.pending.length ? { pending: B.pending.map((p) => ({ c: p.code, h: p.hello, n: p.name, m: p.mark })) } : {}),
      ...(B.was.length ? { was: B.was } : {}),
    };
  }
  /** The code the server knows an invitation by (see inviteParts). */
  function codeOf(link) {
    const parts = inviteParts(link);
    parts.key.fill(0);
    return parts.code;
  }

  const inbox = (identity, name, tie) => boxKeys(tie, name, identity.codename);
  const outbox = (identity, name, tie) => boxKeys(tie, identity.codename, name);
  const bothBoxes = (identity, name, tie) => [outbox(identity, name, tie), inbox(identity, name, tie)];

  /** The meeting place of this account and one contact, for the keys both have now (worked out once and remembered). */
  function meetOf(identity, st, keys, pm) {
    const k = `${keys.codename}\n${pm}`;
    if (!st.meets.has(k)) st.meets.set(k, meetKeys(identity, keys));
    return st.meets.get(k);
  }

  /**
   * The account as the server has it, with its contact list opened and
   * brought up to date. The list is the only record of who the account is
   * connected with: the server keeps it, locked, and cannot read it.
   *
   * Bringing it up to date, in this order:
   *  - connections the server still held from before 2026-12-11 are taken
   *    into the list;
   *  - invitations of this account that were used are collected: the hello
   *    says who used it and holds the secret the two now share;
   *  - every contact's public keys are looked up by their card. A contact
   *    whose account is gone is dropped;
   *  - a shared secret is good for the pair of keys it was made between. If
   *    either side's keys changed, or its mailboxes were closed for a key
   *    change, the two agree on a new one at their meeting place: the first
   *    there leaves one, locked for the other's keys, and the other takes it;
   *  - a contact who deleted the connection closed its mailboxes saying so,
   *    and is dropped here.
   * The list is saved before anything is left for anyone, so a secret this
   * device hands out is one it still has.
   *
   * `edit(B, ctx)`: a change to make to the list on the way (it is saved
   * with it); may return a function to run once the list is saved.
   * Resolves to { me, key, B, rev } (`key`: the list's key; the caller wipes it).
   */
  async function openAccount(identity, opts, edit = null, again = false) {
    let me = await call(identity, '/whoami', { gen: GENERATION }, opts);
    const mine = publicIdentity(identity);
    // An account from before post-quantum keys has none on file. Its keys
    // already hold one (it comes from the same PIN or passphrase), so it is
    // put on file here, once, the first time the account looks in.
    if (me.kem_pub == null) {
      // (refused as "already there": another of this account's devices got in first, and the check below says whether with the same key)
      await call(identity, '/identity/kem', { kem_pub: mine.kem_pub }).catch((e) => { if (!(e instanceof ApiError && e.status === 409)) throw e; });
      me = await call(identity, '/whoami', { gen: GENERATION });
    }
    if (me.kem_pub !== mine.kem_pub) {
      throw new ApiError(409, 'key_mismatch', 'The server holds a different encryption key for this account than this device makes, so nothing was opened or sent. Tell whoever runs the server.');
    }
    const st = stateOf(identity);
    const retry = (e, code) => {
      if (e instanceof ApiError && e.code === code && !again) return openAccount(identity, undefined, edit, true);
      throw e;
    };
    // The key of the contact list: on file locked for this account's keys. An
    // account from before contact lists has none and makes one now; so does
    // one whose key on file will not open (then the list starts empty).
    let key = null;
    if (me.book_key != null) { try { key = unwrapBookKey(identity, me.book_key); } catch { key = null; } }
    let raw = null;
    let before = null;
    if (!key) {
      const made = newBookKey(identity);
      try {
        await call(identity, '/book/key', { book_key: made.wrapped, ...(me.book_key != null ? { replace: true } : {}) });
      } catch (e) { return retry(e, 'conflict'); } // (another of this account's devices got in first)
      key = made.key;
    } else if (me.book) {
      // (a list that will not open is replaced)
      try { raw = openBook(key, identity.codename, me.book.blob); before = JSON.stringify(raw); } catch { raw = null; }
    }
    try {
      return await bringUpToDate(identity, st, me, mine, key, readBook(raw), before, edit, again);
    } catch (e) {
      key.fill(0);
      if (e?.lookAgain && !again && !identity?.wiped) return openAccount(identity, undefined, edit, true);
      throw e?.lookAgain ? e.cause : e;
    }
  }
  /** (thrown inside bringUpToDate when the list or a meeting place changed under it: the whole look is done once more) */
  const lookAgain = (cause) => Object.assign(new Error('look again'), { lookAgain: true, cause });

  async function bringUpToDate(identity, st, me, mine, key, B, before, edit, again) {
    const at = Date.now() + (clockOffset ?? 0);
    const me0 = identity.codename;
    let rev = me.book?.rev ?? 0;
    let saved = before;
    /** Save the list if it differs from what is on file. */
    const save = async () => {
      const book = writeBook(B);
      const text = JSON.stringify(book);
      if (text === saved) return;
      const blob = sealBook(key, me0, book);
      try {
        rev = (await call(identity, '/book/put', { rev, blob })).rev;
      } catch (e) {
        if (e instanceof ApiError && e.code === 'book_changed') throw lookAgain(e); // (changed from another device meanwhile)
        throw e;
      }
      saved = text;
    };
    const stale = []; // [name, tie]: mailboxes nobody will use again; what is left in them is removed
    const replaced = []; // [name, tie, until]: mailboxes a new secret took the place of
    const drop = (name) => {
      const e = B.contacts.get(name);
      if (e?.tie) stale.push([name, e.tie]);
      B.contacts.delete(name);
      B.pending = B.pending.filter((p) => p.name !== name);
    };

    // An account from before 2026-12-11 picks its card, once.
    let card = me.card ?? null;
    if (card === null) {
      card = newCard();
      try { await call(identity, '/card/set', { card }); } catch (e) {
        if (e instanceof ApiError && e.code === 'conflict') throw lookAgain(e); // (another of this account's devices got in first)
        throw e;
      }
    }

    // ---- connections the server still held from before 2026-12-11 ----
    //
    // The one place where a device takes contacts on the server's word, as
    // every device did before. It ends for an account once the server lists
    // nothing more for it, and for everyone on LEGACY_UNTIL by the device's
    // own clock: from then on nothing the server says can put a contact on
    // a list (a contact who has not signed in by then is invited again).
    const legacy = B.legacyDone || Date.now() >= LEGACY_UNTIL ? null : (me.legacy ?? null);
    if (!B.legacyDone && legacy === null) B.legacyDone = true;
    const legacyKeys = new Map(); // contacts with no card yet: their keys as the server lists them
    const fold = { contacts: [], gone: [], agents: {} };
    for (const c of Array.isArray(legacy?.contacts) ? legacy.contacts : []) {
      const name = String(c?.codename ?? '');
      if (!CODENAME_RE.test(name) || name === me0) continue;
      let e = B.contacts.get(name);
      if (!e) B.contacts.set(name, e = blankContact());
      const h = c.handover ?? null;
      if (!e.tie && h && h.from === name && isSoundKemPub(c.kem_pub)) {
        try { const tie = openTie(h.sealed, identity, c); if (tieMark(tie) === h.mark) e.tie = tie; } catch { /* not one for these keys */ }
      }
      if (!e.card && isSoundCard(c.card)) e.card = c.card;
      e.mine = c.invited_by_me === true;
      if (e.mine && !e.hint) e.hint = cleanHint(c.hint);
      if (c.kind === 'agent' && e.mine) {
        // (what the agent's deletion is checked against from now on: see /agents/remove)
        e.keep ??= newKeep();
        fold.agents[name] = inviteRefund(e.keep);
      }
      if (e.card) fold.contacts.push(name);
      else if (isSoundEncPub(c.enc_pub) && isSoundSigPub(c.sig_pub)) legacyKeys.set(name, { codename: name, kind: c.kind === 'agent' ? 'agent' : 'human', enc_pub: c.enc_pub, sig_pub: c.sig_pub, kem_pub: isSoundKemPub(c.kem_pub) ? c.kem_pub : null });
    }
    const legacyMembers = new Set();
    for (const m of Array.isArray(legacy?.members) ? legacy.members : []) {
      const name = String(m?.codename ?? '');
      if (!CODENAME_RE.test(name)) continue;
      legacyMembers.add(name);
      let have = B.members.find((x) => x.codename === name);
      if (!have) B.members.push(have = { codename: name, hint: cleanHint(m.hint), card: null });
      if (!have.card && isSoundCard(m.card)) have.card = m.card;
      if (have.card) fold.contacts.push(name);
    }

    // ---- invitations of others this device was in the middle of using ----
    for (const p of [...B.pending]) {
      const e = B.contacts.get(p.name);
      const done = () => { B.pending = B.pending.filter((x) => x !== p); };
      if (!e?.tie || tieMark(e.tie) !== p.mark) { done(); continue; }
      try {
        await ask('/invites/use', { invite: p.code, hello: p.hello }, false);
        done();
      } catch (err) {
        if (identity?.wiped || noAnswer(err)) continue; // (tried again at the next look)
        // Refused: someone else used it, or it ran out. The connection was never made.
        drop(p.name);
      }
    }

    // ---- this account's own invitations ----
    const toClose = [];
    const hellos = [];
    // (a declined one that is closed is only a note for its owner: the server is not asked about it again)
    B.invites = B.invites.filter((i) => !i.shut || i.expires > at); // (its note runs out when the invitation would have)
    const out = B.invites.filter((i) => !i.shut);
    if (out.length) {
      const codes = out.map((i) => codeOf(i.link));
      let states = [];
      for (let i = 0; i < codes.length; i += INVITES_AT_ONCE) {
        const some = codes.slice(i, i + INVITES_AT_ONCE);
        const data = await ask('/invites/look', { codes: some }, false);
        if (!Array.isArray(data?.invites) || data.invites.length !== some.length) throw senseless();
        states = states.concat(data.invites);
      }
      out.forEach((inv, i) => {
        const s = states[i];
        // (a used one is closed as collected: what its hello held is on the list, saved, before the server is asked)
        const close = () => toClose.push({ inv, code: codes[i], collected: inv.collected || s?.state === 'used' });
        if (inv.collected || !s || s.state === 'expired') { close(); return; }
        // (the time it runs out is never later than this device was first told: a note of it cannot be kept alive from outside)
        if (s.state === 'open') { if (Number.isFinite(Date.parse(s.expires_at))) inv.expires = Math.min(inv.expires, Date.parse(s.expires_at)); inv.only = s.only === 'member'; return; }
        if (s.state !== 'used') throw senseless();
        // (someone who has an account said no: nobody to connect with; it is closed, and the list keeps a note of it)
        if (s.how === 'decline') { inv.declined = true; close(); return; }
        if (s.how !== 'failed' && typeof s.hello === 'string') {
          try { hellos.push({ inv, who: openHello(inv.link, s.hello) }); } catch { /* not made with this invitation: nobody to connect with */ }
        }
        close();
      });
    }

    // ---- everyone's public keys, by card ----
    const cards = await lookCards([
      ...[...B.contacts.values()].map((e) => e.card), ...B.members.map((m) => m.card), ...hellos.map((h) => h.who.card),
    ].filter(Boolean));
    for (const { inv, who } of hellos) {
      inv.collected = true;
      const keys = cards.get(who.card);
      // (nobody behind that card, or not who the hello says: no connection)
      if (!keys || keys.off || keys.codename !== who.codename || keys.kem_pub === null || who.codename === me0) continue;
      if (inv.grant === 'handler') {
        // (an organizer the admin appointed is on the admin's list, and is no contact)
        if (!B.members.some((m) => m.codename === who.codename)) B.members.push({ codename: who.codename, hint: inv.label, card: who.card });
        continue;
      }
      let tie = null;
      try { tie = openTie(who.sealed, identity, keys, who.bound); } catch {
        // Not for these keys. Right after a key change it may have been
        // left for the keys this account had until a moment ago: then it is
        // from who it says, and they become a contact, but whoever held the
        // old keys could read the secret in it. So that secret is not used:
        // the two agree on a new one at their meeting place (below).
        let forOld = false;
        if (st.former) { try { openTie(who.sealed, st.former, keys, who.bound); forOld = true; } catch { /* nor for those */ } }
        if (!forOld) continue; // (not from the keys behind that card: nobody to connect with)
      }
      const had = B.contacts.get(who.codename);
      if (tie && had?.tie === tie) continue; // (taken in already)
      if (had?.tie) stale.push([who.codename, had.tie]);
      B.contacts.set(who.codename, {
        tie, card: who.card, mine: true, hint: inv.label ?? had?.hint ?? null,
        keep: inv.kind === 'agent' ? inv.keep : null, w: false, fav: had?.fav ?? false,
      });
      B.pending = B.pending.filter((p) => p.name !== who.codename);
    }
    B.members = B.members.filter((m) => {
      if (!m.card) return legacyMembers.has(m.codename); // (no card yet: listed while the server still does)
      const keys = cards.get(m.card);
      return Boolean(keys) && !keys.off && keys.codename === m.codename;
    });

    const live = new Map(); // username -> public keys
    for (const [name, e] of [...B.contacts]) {
      const keys = e.card ? cards.get(e.card) : legacyKeys.get(name);
      // Gone, or a connection the server no longer lists and this device never had a card for.
      if (!keys || keys.off) {
        // An AI agent this account set up, and its account is gone: if its
        // deletion stopped half way, asking again finishes it (and changes
        // nothing if it was finished).
        if (!keys && e.keep) await call(identity, '/agents/remove', { codename: name, keep: e.keep }).catch((err) => { if (identity?.wiped) throw err; });
        drop(name);
        continue;
      }
      if (keys.codename !== name) throw senseless();
      live.set(name, keys);
    }

    // ---- the secret shared with each, and their meeting place ----
    //
    // A secret is finished when its mailboxes are closed (see below), or
    // when the contact has left another at the meeting place; it is never
    // given up merely because the server shows other keys for a contact.
    // (A server that lies outright can still lose things: it can claim
    // mailboxes are closed, or put back an old note at a meeting place
    // once this device no longer remembers the secret in it. It learns no
    // secret that way and reads nothing; it stores all of it and could as
    // well drop it.)
    const dead = (name, tie) => [...B.was, ...replaced, ...stale].some((w) => w[0] === name && w[1] === tie);
    const meetable = [];
    for (const [name, keys] of live) {
      if (keys.kem_pub === null) continue; // (cannot be written to until they sign in once)
      const e = B.contacts.get(name);
      const pm = pairMark(mine, keys);
      meetable.push({ name, keys, e, pm, meet: meetOf(identity, st, keys, pm) });
    }
    let places = [];
    for (let i = 0; i < meetable.length; i += MEETS_AT_ONCE) {
      const some = meetable.slice(i, i + MEETS_AT_ONCE);
      const data = await boxesCall(identity, '/meet/get', some.map((m) => m.meet), 'meet\n');
      if (!Array.isArray(data?.places) || data.places.length !== some.length) throw senseless();
      places = places.concat(data.places);
    }
    const leave = new Map(); // username -> the mark of what is at the meeting place now (null: nothing)
    meetable.forEach((m, i) => {
      const place = places[i] && typeof places[i].mark === 'string' && TIE_MARK_RE.test(places[i].mark) ? places[i] : null;
      m.over = place?.mark ?? null;
      const { e } = m;
      if (place && e.tie && place.mark === tieMark(e.tie)) { e.w = false; return; } // (the one both hold)
      if (place) {
        let theirs = null;
        try { theirs = openTie(place.sealed, identity, m.keys); } catch { theirs = null; }
        if (theirs && (tieMark(theirs) !== place.mark || dead(m.name, theirs))) theirs = null;
        if (theirs) {
          if (e.tie) replaced.push([m.name, e.tie, at + OLD_BOX_MS]);
          Object.assign(e, { tie: theirs, w: false });
          return;
        }
        leave.set(m.name, m);
      } else if (!e.tie || e.w) leave.set(m.name, m);
    });

    // ---- the mailboxes: what is waiting, and whether any was closed for good ----
    const tied = [...live.keys()].filter((name) => B.contacts.get(name).tie);
    const { lists, closed } = await lookInBoxes(identity, tied.flatMap((name) => bothBoxes(identity, name, B.contacts.get(name).tie)));
    const inboxes = new Map();
    tied.forEach((name, i) => {
      const e = B.contacts.get(name);
      const how = closed[2 * i] === 'gone' || closed[2 * i + 1] === 'gone' ? 'gone' : (closed[2 * i] ?? closed[2 * i + 1]);
      if (!how) { inboxes.set(name, { tie: e.tie, list: lists[2 * i + 1] }); return; }
      // Closed as "gone": the other side deleted the connection. (An AI
      // agent this account set up cannot: with it, a new secret is agreed,
      // so that its owner can still delete it.)
      if (how === 'gone' && !(e.keep && live.get(name).kind === 'agent')) {
        B.contacts.delete(name);
        B.pending = B.pending.filter((p) => p.name !== name);
        live.delete(name);
        leave.delete(name);
        if (legacyKeys.has(name) || fold.contacts.includes(name)) { fold.gone.push(name); fold.contacts = fold.contacts.filter((n) => n !== name); }
        return;
      }
      // Closed for a key change (or the like), and the two stay connected: a new secret.
      replaced.push([name, e.tie, at + OLD_BOX_MS]);
      e.tie = null;
      e.w = false;
      const m = meetable.find((x) => x.name === name);
      if (m) leave.set(name, m);
    });
    for (const m of leave.values()) {
      if (!m.e.tie) m.e.tie = newTie();
      m.e.w = true;
    }

    // Replaced mailboxes are remembered while their contact is, until their
    // day is up: the newest one per contact, a few at most.
    let keep = [];
    for (const w of [...B.was, ...replaced].reverse()) {
      const e = B.contacts.get(w[0]);
      if (e?.tie === w[1] || keep.some((k) => k[1] === w[1]) || stale.some(([, t]) => t === w[1])) continue; // (in use after all, or listed twice)
      if (e && w[2] > at && !keep.some((k) => k[0] === w[0]) && keep.length < OLD_BOXES_MOST) keep.push([w[0], w[1], Math.min(w[2], at + OLD_BOX_MS)]);
      else stale.push([w[0], w[1]]);
    }
    keep.reverse();
    // Until they are dealt with below, the ones to empty stay on the list too.
    const doomed = [...stale.map((t) => [t, 'gone']), ...replaced.filter((r) => !stale.some(([, t]) => t === r[1])).map(([name, tie]) => [[name, tie], 'keys_changed'])];
    B.was = [...keep, ...stale.slice(0, UNCLEARED_MOST).map(([name, tie]) => [name, tie, 0])];

    const after = edit ? await edit(B, { me, card, live, mine, at, save, stale }) : null;
    if (stale.length) B.was = [...keep, ...stale.slice(0, UNCLEARED_MOST).map(([name, tie]) => [name, tie, 0])];
    await save();

    // ---- from here on: what is done for others, with the list safely saved ----
    for (const m of leave.values()) {
      const { e } = m;
      if (!e.tie || !e.w) continue;
      const sealed = sealTie(e.tie, identity, m.keys);
      const put = async () => boxCall(identity, m.meet, '/meet/leave', { sealed, mark: tieMark(e.tie), over: m.over, stamp: await takeStamp(identity) });
      try {
        await put().catch((err) => {
          if (identity?.wiped) throw err;
          if (err instanceof ApiError && err.code === 'bad_stamp') { st.stamps.length = 0; return put(); }
          throw err;
        });
        e.w = false;
      } catch (err) {
        if (identity?.wiped) throw err;
        // (the other side got there first: look again, and take theirs)
        if (err instanceof ApiError && err.code === 'conflict' && !again) throw lookAgain(err);
        // Anything else: not left this time. It is not used until it is
        // (nothing may go into a mailbox its reader cannot find).
      }
    }
    for (const { inv, code, collected } of toClose) {
      try {
        const done = await call(identity, '/invites/close', { code, keep: inv.keep, ...(collected ? { collected: true } : {}) });
        if (inv.declined) {
          inv.shut = true;
          // (a few notes of declined invitations at most: the oldest go first)
          const notes = B.invites.filter((i) => i.shut);
          if (notes.length > MAX_DECLINED_NOTES) B.invites = B.invites.filter((i) => !notes.slice(0, notes.length - MAX_DECLINED_NOTES).includes(i));
        } else B.invites = B.invites.filter((i) => i !== inv);
        // (a place that came back shows at once, not at the next look)
        if (me.circle && Number.isInteger(done?.used)) me.circle.used = done.used;
      } catch (err) { if (identity?.wiped) throw err; }
    }
    // Mailboxes nobody will use again are emptied and closed before the list
    // forgets them (after that nobody could). Whoever deleted the connection
    // or changed their keys had the server do that in the same step; this is
    // for what the other side holds. Closing costs a stamp, so it is done
    // only where something is left: in a mailbox that is gone, anything at
    // all; in one that was replaced, a message nobody has read (it is
    // destroyed, and the record of that stays a day for its sender). One
    // that cannot be dealt with now stays on the list for the next look.
    let uncleared = [];
    if (doomed.length) {
      let found = null;
      try {
        found = await listBoxes(identity, doomed.flatMap(([[name, tie]]) => bothBoxes(identity, name, tie)));
      } catch (e) { if (identity?.wiped) throw e; }
      const todo = { gone: [], keys_changed: [] };
      doomed.forEach(([t, how], i) => {
        if (!found) { uncleared.push(t); return; }
        const rows = [...found[2 * i], ...found[2 * i + 1]];
        if (how === 'gone' ? rows.length > 0 : rows.some((d) => d.status !== 'burned')) todo[how].push(t);
      });
      for (const how of ['gone', 'keys_changed']) {
        if (todo[how].length && !(await clearBoxes(identity, todo[how], how))) uncleared.push(...todo[how]);
      }
    }
    B.was = [...keep, ...uncleared.slice(0, UNCLEARED_MOST).map(([name, tie]) => [name, tie, 0])];
    if (fold.contacts.length || fold.gone.length) {
      // (the server deletes its record of a connection once both devices have it; not reached: said again at the next look)
      await call(identity, '/legacy/done', fold).catch((err) => { if (identity?.wiped) throw err; });
    }
    await save();
    const publish = () => {
      st.ties = new Map([...live.keys()].map((name) => [name, B.contacts.get(name)]).filter(([, e]) => e && e.tie && !e.w).map(([name, e]) => [name, e.tie]));
      st.contacts = [...live].filter(([name]) => B.contacts.has(name)).map(([name, keys]) => {
        const e = B.contacts.get(name);
        return {
          codename: name, kind: keys.kind, enc_pub: keys.enc_pub, sig_pub: keys.sig_pub, kem_pub: keys.kem_pub,
          invited_by_me: e.mine, ...(e.mine && e.hint ? { hint: e.hint } : {}), ...(e.fav ? { favorite: true } : {}),
        };
      }).sort((x, y) => x.codename.localeCompare(y.codename));
      st.members = B.members.map((m) => ({ codename: m.codename, ...(m.hint ? { hint: m.hint } : {}) })).sort((x, y) => x.codename.localeCompare(y.codename));
      st.invites = B.invites.filter((i) => (i.declined || !i.collected) && i.expires > at).map((i) => ({
        id: codeOf(i.link), kind: i.kind, grant: i.grant, label: i.label, expires_at: new Date(i.expires).toISOString(), ...(i.only ? { only: 'member' } : {}),
        ...(i.declined ? { declined: true } : {}),
      }));
      // (what was found waiting, for the mailboxes still in use)
      st.inboxes = new Map([...inboxes].filter(([name, v]) => st.ties.get(name) === v.tie).map(([name, v]) => [name, v.list]));
      st.was = B.was.filter((w) => w[2] > 0);
    };
    publish();
    if (after) { try { await after(); } finally { publish(); } }
    return { me, key, B, rev };
  }

  /**
   * Who am I, who are my contacts, and what is waiting for me. The seals
   * (fingerprints) are computed here, from the very keys this client will
   * encrypt to, never taken from the station's word. Who the contacts are
   * comes from the account's own list; what is waiting is read from the
   * mailboxes it shares with them, in a request that does not say whose
   * they are.
   */
  function whoami(identity, opts) {
    return inTurn(identity, async () => {
      const { me, key } = await openAccount(identity, opts);
      key?.fill(0);
      return describe(identity, me);
    });
  }
  function describe(identity, me) {
    const mine = publicIdentity(identity);
    const st = stateOf(identity);
    for (const [id, known] of st.drops) if (known.inbound) st.drops.delete(id);
    const waiting = [];
    for (const [name, list] of st.inboxes) {
      const box = inbox(identity, name, st.ties.get(name));
      for (const d of list) {
        // (remembered even when it is gone, so that asking for it again says "deleted" and not "no such message")
        st.drops.set(d.drop_id, { box, peer: name, inbound: true });
        // (a message counts once its sender has handed it in; one that never is expires on its own)
        if (d.status === 'burned' || !d.stored) continue;
        waiting.push({
          drop_id: d.drop_id, from: name, sent_at: d.created_at, expires_at: d.expires_at,
          opened: Boolean(d.opened_at), ...(d.opened_at ? { burn_deadline: d.burn_deadline } : {}),
        });
      }
    }
    waiting.sort((a, b) => String(a.sent_at).localeCompare(String(b.sent_at)));
    // (the contact list, its key, the account's card and what is left of the server's old records stay in here)
    const { book, book_key: _key, card: _card, legacy: _legacy, ...rest } = me;
    return {
      ...rest,
      fingerprint: keyFingerprint(mine.enc_pub, mine.sig_pub, mine.kem_pub),
      // A contact with no post-quantum key on file yet (`kem_pub: null`) cannot be written to until they sign in once.
      contacts: st.contacts.map((c) => ({ ...c, fingerprint: keyFingerprint(c.enc_pub, c.sig_pub, c.kem_pub ?? null) })),
      // the admin sees which organizers they appointed, and nothing of those organizers' own contacts
      ...(me.role === 'admin' ? { members: st.members.map((m) => ({ ...m })) } : {}),
      inbound_live: waiting.length,
      waiting,
    };
  }
  /** A change to the account's contact list, made on the way of a fresh look (see openAccount). */
  function change(identity, edit) {
    return inTurn(identity, async () => {
      const { key } = await openAccount(identity, undefined, edit);
      key?.fill(0);
    });
  }

  /** The tie with one contact, looking the account up again if this client has not seen it yet. */
  async function tieWith(identity, name) {
    const st = stateOf(identity);
    if (!st.ties?.has(name)) await whoami(identity);
    const tie = st.ties.get(name);
    if (!tie) {
      if (st.contacts.some((c) => c.codename === name)) throw new ApiError(409, 'not_ready', `The connection with ${name} is being renewed. Try again in a moment.`);
      throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
    }
    return tie;
  }

  /** Where a message is, as far as this client knows; `refresh` looks once more before giving up. */
  async function whereIs(identity, dropId, refresh) {
    if (!DROP_ID_RE.test(String(dropId ?? ''))) throw new Error('That is not a message id.');
    const st = stateOf(identity);
    if (!st.drops.has(dropId) && refresh) await refresh();
    return st.drops.get(dropId) ?? null;
  }

  /**
   * How the messages this account sent have fared, newest first, read from
   * the mailboxes it shares with its contacts.
   */
  async function receipts(identity) {
    const st = stateOf(identity);
    if (!st.ties) await whoami(identity);
    const boxes = [...st.ties].flatMap(([name, tie]) => [
      { name, inbound: false, box: outbox(identity, name, tie) },
      { name, inbound: true, box: inbox(identity, name, tie) },
    ]);
    // (and the mailboxes a key change replaced within the last day: what was sent through them shows how it ended)
    for (const [name, tie] of st.was) boxes.push({ name, inbound: false, box: outbox(identity, name, tie) });
    const lists = await listBoxes(identity, boxes.map((b) => b.box));
    for (const [id, known] of st.drops) if (!known.inbound) st.drops.delete(id);
    const sent = [];
    let inboundLive = 0;
    lists.forEach((list, i) => {
      for (const d of list) {
        if (boxes[i].inbound) {
          if (d.status !== 'burned' && d.stored) inboundLive++;
          continue;
        }
        st.drops.set(d.drop_id, { box: boxes[i].box, peer: boxes[i].name, inbound: false });
        const { stored, ...rest } = d;
        sent.push({ ...rest, to: boxes[i].name });
      }
    });
    sent.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    return { sent, inbound_live: inboundLive, server_time: new Date(Date.now() + (clockOffset ?? 0)).toISOString() };
  }

  /**
   * One stamp: what it costs to leave a message in a mailbox. Collected a few
   * at a time while signed in, on hidden values, and checked against the key
   * the station publishes, so that the stamp handed in later says an account
   * in good standing is sending and cannot say which.
   */
  async function takeStamp(identity) {
    const st = stateOf(identity);
    // (one collection at a time for an account, however many messages are being sent at once: none is thrown away)
    while (st.stamps.length === 0) {
      st.collecting ??= collectStamps(identity, st).finally(() => { st.collecting = null; });
      await st.collecting;
    }
    return st.stamps.pop();
  }
  async function collectStamps(identity, st) {
    for (let attempt = 0; ; attempt++) {
      const published = (await health()).stamps; // (asked without saying who asks)
      if (!Number.isInteger(published?.period) || typeof published.key !== 'string') throw new ApiError(503, 'not_configured', 'This station is not open yet.');
      const hidden = stampBlind(STAMPS_AT_ONCE);
      const answer = await call(identity, '/stamps/issue', { blinded: hidden.blinded });
      // (the period turned between the two questions: ask again, once)
      if (answer?.period !== published.period && attempt === 0) continue;
      st.stamps.push(...stampFinish(hidden.state, published.period, published.key, answer));
      return;
    }
  }

  /**
   * Close and empty the mailboxes shared with some contacts, both ways. It
   * costs a stamp for every few, since anyone can make up a mailbox.
   * Resolves to whether all of it was done.
   */
  async function clearBoxes(identity, ties, how) {
    const boxes = [...ties].flatMap(([name, tie]) => [outbox(identity, name, tie), inbox(identity, name, tie)]);
    const st = stateOf(identity);
    try {
      for (let i = 0; i < boxes.length; i += BOXES_PER_STAMP) {
        const some = boxes.slice(i, i + BOXES_PER_STAMP);
        const clear = async () => boxesCall(identity, '/box/clear', some, `${how}\n`, { how, stamp: await takeStamp(identity) });
        await clear().catch((e) => {
          if (identity?.wiped) throw e;
          // (a stamp whose period ended: the rest are thrown away and new ones collected; no answer is not a no, and closing twice is harmless)
          if (e instanceof ApiError && e.code === 'bad_stamp') { st.stamps.length = 0; return clear(); }
          if (noAnswer(e)) return clear();
          throw e;
        });
      }
      return true;
    } catch (e) {
      if (identity?.wiped) throw e;
      return false;
    }
  }

  /** What the server says about an invitation, by its link: `{ code, card, kind, grant, expires_at }`. Refused with `invalid_invite` if it cannot be used. */
  async function aboutInvite(link) {
    if (!isInviteLink(link)) throw new ApiError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
    const parts = inviteParts(link);
    parts.key.fill(0);
    const about = await ask('/invites/check', { invite: parts.code }, false);
    return { code: parts.code, card: parts.card, kind: about?.kind, grant: about?.grant, expires_at: about?.expires_at, ...(about?.only === 'member' ? { only: 'member' } : {}) };
  }
  /** The account behind an invitation's card (its public keys), or refused as `invalid_invite` if nobody is there to connect with. */
  async function inviterOf(card) {
    const inviter = (await lookCards([card])).get(card);
    if (!inviter || inviter.off || inviter.kem_pub === null) throw new ApiError(403, 'invalid_invite', 'That invitation is not valid any more: whoever sent it is not there.');
    return inviter;
  }
  /** An invitation an account that already exists may use: one for a person, to connect two accounts. */
  async function memberInvite(identity, invite) {
    const about = await aboutInvite(invite);
    if (about.kind === 'agent' || about.grant === 'handler') {
      throw new ApiError(409, 'wrong_invite', 'That invitation sets up a new account. It cannot connect an account that already exists.');
    }
    return about;
  }

  const ownInvite = () => new ApiError(409, 'own_invite', 'That is your own invitation. Send it to the person you want to connect with.');
  // (An AI agent's app keeps to this. The server is not told who uses an invitation, so it cannot.)
  const agentAlone = () => new ApiError(403, 'forbidden', 'An AI agent talks only to whoever set it up.');

  async function contactFor(identity, codename, contacts) {
    const name = normalizeCodename(codename);
    const list = contacts ?? (await whoami(identity)).contacts;
    const contact = list.find((c) => c.codename === name);
    if (!contact) throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
    return contact;
  }

  return {
    health,
    call,
    whoami,
    /** Current station time in ms, as best this client knows. */
    serverNow: () => Date.now() + (clockOffset ?? 0),
    /** Drop what this client holds in memory about an account (all accounts, if none is given). Call at sign-out. */
    forget(identity) {
      if (identity) accounts.delete(identity.codename); else accounts.clear();
    },

    /**
     * Make an account. `invite`: the invitation's link, or the founder's
     * invitation. `tag` and `epoch` (from passkeyIdentity) mark an account
     * whose PIN the station checks.
     *
     * An invited account says hello to whoever invited it in the same step:
     * it makes the secret the two will share and leaves it, locked for the
     * inviter's keys, with the invitation. Its own contact list, with the
     * inviter in it, goes on file with the account.
     */
    async enroll(identity, { invite, tag, epoch }) {
      // (the key of the new account's contact list goes on file with it, locked for its own keys)
      const { key, wrapped } = newBookKey(identity);
      try {
        const mine = publicIdentity(identity);
        const card = newCard();
        const base = { ...mine, card, book_key: wrapped, ...(tag ? { tag, epoch } : {}) };
        if (!isInviteLink(invite)) return await call(identity, '/enroll', { invite, ...base });
        const { code, card: theirCard, grant } = await aboutInvite(invite);
        const inviter = await inviterOf(theirCard);
        const tie = newTie();
        const B = readBook(null);
        B.legacyDone = true; // (a new account has no connections from before)
        // (an organizer the admin appoints is not the admin's contact)
        if (grant !== 'handler') B.contacts.set(inviter.codename, { ...blankContact(), tie, card: theirCard });
        const blob = sealBook(key, identity.codename, writeBook(B));
        const done = await call(identity, '/enroll', { invite: code, hello: sealHello(invite, identity, card, tie, inviter), book: blob, ...base });
        // (not filed with the account: saved now, as every later one is)
        if (done.book !== true) await call(identity, '/book/put', { rev: 0, blob });
        return done;
      } finally { key.fill(0); }
    },

    /**
     * Keys for a passkey account with a server-checked PIN. The station takes
     * a blind part in the derivation (it learns neither the PIN nor the keys)
     * and counts the try. `invite` is given when the account is being set up
     * and does not exist yet; `as` (the keys in force) when a signed-in
     * account is making the keys it is about to change to (`ticket`: a try
     * counted while proving those keys, given back with this request).
     * Resolves to:
     *   identity  the keys this passkey, PIN and station give
     *   tag       what to tell the station about the passkey at enrol / key change
     *   epoch     likewise: a random value picked here for keys that are new
     *             (null when the keys are those the account already has)
     *   ticket    pass it with the next signed request: a good signature gives the try back
     *   known     true if the station knows this passkey as the account's own
     *             (false: the account has other keys, or is not there at all)
     */
    async passkeyIdentity({ codename, invite, as, ticket }, passkeySecret, pin) {
      const tag = pinTag(passkeySecret);
      const hidden = pinBlind(pin);
      // New keys get a value of their own that nobody could have asked the
      // station about beforehand; it goes on file together with the keys.
      const epoch = as || invite ? b64u(randomBytes(12)) : null;
      let result;
      if (as) {
        result = call(as, '/pin/eval-own', { tag, epoch, blinded: hidden.blinded }, { ticket });
      } else {
        // (the station knows an invitation by its code, never by its link)
        result = ask('/pin/eval', { ...(invite ? { invite: isInviteLink(invite) ? codeOf(invite) : invite, epoch } : { codename: normalizeCodename(codename) }), tag, blinded: hidden.blinded });
      }
      let answer;
      try { answer = await result; } catch (e) { hidden.input.fill(0); hidden.blind.fill(0); throw e; }
      const hardened = pinFinalize(hidden, answer.evaluated);
      try {
        const identity = await deriveIdentityFromPasskeyAndStation(as ? as.codename : codename, passkeySecret, pin, hardened);
        return { identity, tag, epoch, ticket: answer.ticket ?? null, known: answer.known === true };
      } finally { hardened.fill(0); }
    },

    /** Whether an invitation can still be used: resolves to { valid, kind, grant, expires_at }, or is refused with `invalid_invite`. */
    checkInvite: (invite) => ask('/invites/check', { invite: isInviteLink(invite) ? codeOf(invite) : String(invite ?? '') }, false),
    /**
     * Make an invitation. It is made here, on the device: the server is told
     * the code it will be asked about and what kind of account it makes,
     * never the link. `label` is the inviter's own note about whom it is
     * for; it stays in the account's contact list. Resolves to
     * { id, code (what goes into the link), kind, grant, label, expires_at }.
     */
    async createInvite(identity, { kind, grant, label } = {}) {
      let made = null;
      await change(identity, (B, { card, at, save }) => {
        if (made) return null; // (a second look, after the first had made it)
        if (B.invites.filter((i) => !i.shut).length >= MAX_OPEN_INVITES) throw new ApiError(429, 'too_many', 'Too many open invitations. Cancel one first.');
        const fresh = newInvite(card);
        const inv = {
          link: fresh.link, keep: fresh.keep, label: cleanHint(label), kind: grant !== 'handler' && kind === 'agent' ? 'agent' : 'human',
          grant: grant === 'handler' ? 'handler' : 'contact', expires: at + 24 * 3600 * 1000, collected: false, only: false,
        };
        const code = codeOf(inv.link);
        // In the list first: an invitation the server counts is one this device can still cancel.
        B.invites.push(inv);
        return async () => {
          const ask2 = () => call(identity, '/invites/create', { code, refund: fresh.refund, made: fresh.made, kind: inv.kind, grant: inv.grant });
          try {
            // (no answer is not a no: asked again, the server answers as it did the first time)
            const filed = await ask2().catch((e) => { if (identity?.wiped || !noAnswer(e)) throw e; return ask2(); });
            if (Number.isFinite(Date.parse(filed?.expires_at))) inv.expires = Date.parse(filed.expires_at);
            // (the server says whether it can make a new account, or only connect one that exists)
            inv.only = filed?.only === 'member';
            made = { id: code, code: inv.link, kind: inv.kind, grant: inv.grant, label: inv.label, expires_at: new Date(inv.expires).toISOString(), ...(inv.only ? { only: 'member' } : {}) };
          } catch (e) {
            // Refused: it comes off the list again. (No answer at all: it stays, and the next look finds out whether it was made.)
            if (!noAnswer(e) && !identity?.wiped) B.invites = B.invites.filter((i) => i !== inv);
            await save().catch(() => {});
            throw e;
          }
          await save();
        };
      });
      return made;
    },
    /** This account's open invitations (their links are not shown again). */
    async listInvites(identity) {
      await whoami(identity);
      return { invites: stateOf(identity).invites.map((i) => ({ ...i })) };
    },
    /** Cancel an invitation (`id` from createInvite or listInvites), or remove the note of one that was declined. */
    async revokeInvite(identity, id) {
      let revoked = false;
      let used = false;
      let again = false;
      await change(identity, (B, { save }) => {
        const inv = B.invites.find((i) => codeOf(i.link) === id);
        if (!inv) return null;
        // (declined and closed already: only the note goes, and the server is not asked)
        if (inv.shut) { B.invites = B.invites.filter((i) => i !== inv); revoked = true; return null; }
        // Used before this look, which has just taken in whoever used it: too late to cancel, and said so.
        if (inv.collected) { used = true; return null; }
        return async () => {
          try {
            await call(identity, '/invites/close', { code: id, keep: inv.keep, ...(inv.collected ? { collected: true } : {}) });
          } catch (e) {
            // Used in this very moment: too late to cancel. The next look collects whoever used it.
            if (e instanceof ApiError && e.code === 'invite_used' && !identity?.wiped) { used = true; again = true; return; }
            throw e;
          }
          B.invites = B.invites.filter((i) => i !== inv);
          revoked = true;
          await save().catch(() => {}); // (not saved: the next look finds it closed and takes it off the list)
        };
      });
      if (again) await change(identity, () => null);
      return { revoked, ...(used ? { used: true } : {}) };
    },
    /** Star a contact as a favorite, or take the star off. The star lives only in this account's own locked contact list. */
    async setFavorite(identity, codename, on) {
      const name = normalizeCodename(codename);
      let done = false;
      await change(identity, async (B) => {
        const e = B.contacts.get(name);
        if (!e) throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
        e.fav = on === true;
        done = true;
        return null;
      });
      if (!done) throw new ApiError(503, 'busy', 'That was not saved. Try again.');
    },
    /**
     * Delete the connection with one contact, and every message either way.
     * The two accounts stay (a star on the contact goes with it).
     * The server keeps no record of connections, so nothing is asked of it but to close and empty the mailboxes the two
     * share: that is also how the other side's device learns of it.
     * An AI agent talks only to whoever set it up, so deleting that
     * connection deletes the agent's account (only its owner can).
     */
    async removeContact(identity, codename) {
      const name = normalizeCodename(codename);
      let done = null;
      await change(identity, async (B, { me, live, stale }) => {
        if (me.kind === 'agent') throw new ApiError(403, 'forbidden', 'An AI agent cannot delete its connection. The person who set it up can.');
        const e = B.contacts.get(name);
        const member = B.members.find((m) => m.codename === name);
        if (!e && !member) {
          if (done) return null; // (a second look, after the first had done it)
          throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
        }
        const legacy = () => call(identity, '/legacy/done', { gone: [name] }).catch(() => {});
        if (!e) {
          // (the admin takes an organizer off their own list; the organizer's account is untouched)
          B.members = B.members.filter((m) => m !== member);
          done = { removed: name, account_deleted: false };
          return legacy;
        }
        const ties = [...(e.tie ? [e.tie] : []), ...B.was.filter((w) => w[0] === name).map((w) => w[1])];
        const boxes = ties.flatMap((tie) => bothBoxes(identity, name, tie));
        const forget = () => {
          B.contacts.delete(name);
          // (an organizer the admin appointed stays on that list: it is taken off by itself, when the admin asks again)
          B.pending = B.pending.filter((p) => p.name !== name);
          B.was = B.was.filter((w) => w[0] !== name);
          live.delete(name);
          for (let i = stale.length - 1; i >= 0; i--) if (stale[i][0] === name) stale.splice(i, 1);
        };
        if (live.get(name)?.kind === 'agent') {
          if (!e.keep) throw new ApiError(403, 'forbidden', 'Only the person who set this AI agent up can delete it.');
          try {
            await call(identity, '/agents/remove', { codename: name, keep: e.keep, ...closing('/agents/remove', boxes) });
          } catch (err) {
            if (!(err instanceof ApiError && err.code === 'no_such_contact')) throw err; // (already gone is as good as deleted)
          }
          forget();
          done = { removed: name, account_deleted: true };
          return legacy;
        }
        // Closed and emptied first: once that is done the connection is over for both, whatever happens to the list.
        if (ties.length && !(await clearBoxes(identity, ties.map((tie) => [name, tie]), 'gone'))) {
          throw new ApiError(503, 'busy', 'The connection could not be deleted just now. Try again in a moment.');
        }
        forget();
        done = { removed: name, account_deleted: false };
        return legacy;
      });
      const st = stateOf(identity);
      for (const [id, known] of st.drops) if (known.peer === name) st.drops.delete(id);
      return done;
    },
    /**
     * Who an invitation is from, for an account that already exists.
     * Changes nothing. Resolves to { from, expires_at }.
     */
    async openInvite(identity, invite) {
      const { card, expires_at } = await memberInvite(identity, invite);
      const from = (await inviterOf(card)).codename;
      // (said here, before anything is asked of the person, as acceptInvite would say it)
      const me = await whoami(identity);
      if (me.kind === 'agent') throw agentAlone();
      if (from === identity.codename) throw ownInvite();
      if (me.contacts.some((c) => c.codename === from)) throw new ApiError(409, 'already_connected', `You and ${from} are already connected.`);
      return { from, expires_at };
    },
    /**
     * An account that already exists uses an invitation to connect with
     * whoever sent it. It says hello exactly as a new account would; the
     * server is not told which account this is.
     */
    async acceptInvite(identity, invite) {
      const { code, card: theirCard } = await memberInvite(identity, invite);
      let connected = null;
      let began = null; // the mark of the secret this device made for the connection, once it is in the list
      await change(identity, async (B, { me, card, live, save }) => {
        if (me.kind === 'agent') throw agentAlone();
        const inviter = await inviterOf(theirCard);
        const name = inviter.codename;
        if (name === identity.codename) throw ownInvite();
        const had = B.contacts.get(name);
        let pending;
        if (had?.tie && began !== null && tieMark(had.tie) === began) {
          // (a second look, after the first had put it in the list: finished already, unless the note is still there)
          pending = B.pending.find((p) => p.name === name && p.mark === began);
          if (!pending) { connected = name; return null; }
        } else {
          if (had) throw new ApiError(409, 'already_connected', `You and ${name} are already connected.`);
          if (B.contacts.size >= MAX_CONTACTS) throw new ApiError(429, 'contacts_full', `An account can have ${MAX_CONTACTS} contacts. Delete a connection first.`);
          const tie = newTie();
          pending = { code, hello: sealHello(invite, identity, card, tie, inviter), name, mark: tieMark(tie) };
          // In the list first, with a note that the hello is still to be left:
          // if this device stops half way, the next look finishes it or undoes it.
          B.contacts.set(name, { ...blankContact(), tie, card: theirCard });
          B.pending.push(pending);
          live.set(name, inviter);
          began = pending.mark;
        }
        return async () => {
          const use = () => ask('/invites/use', { invite: code, hello: pending.hello }, false);
          try {
            await use().catch((e) => { if (identity?.wiped || !noAnswer(e)) throw e; return use(); });
          } catch (e) {
            if (!noAnswer(e) && !identity?.wiped) {
              // Refused: the connection was never made.
              B.contacts.delete(name);
              B.pending = B.pending.filter((p) => p !== pending);
              live.delete(name);
              await save().catch(() => {});
            }
            throw e;
          }
          B.pending = B.pending.filter((p) => p !== pending);
          await save().catch(() => {});
          connected = name;
        };
      });
      return { connected };
    },
    /**
     * An account that already exists says no to an invitation. It is used
     * up from that moment. Not signed: the server is not told who declined.
     */
    async declineInvite(identity, invite) {
      const { code } = await memberInvite(identity, invite);
      const tell = () => ask('/invites/decline', { invite: code }, false);
      // (no answer is not a no: asked again, the server answers as it did the first time)
      await tell().catch((e) => { if (identity?.wiped || !noAnswer(e)) throw e; return tell(); });
      return { declined: true };
    },
    /**
     * Delete the account, for good. The request names what goes with it,
     * since the server has no list of it: the mailboxes shared with its
     * contacts, its open invitations and the AI agents it set up. The server
     * deals with all of it in the same step, and then deletes the account,
     * its contact list and its count of invitations. There is no way back.
     */
    async deleteAccount(identity) {
      const done = await inTurn(identity, async () => {
        const { key, B } = await openAccount(identity);
        key?.fill(0);
        const boxes = [...[...B.contacts].filter(([, e]) => e.tie).map(([name, e]) => [name, e.tie]), ...B.was].flatMap(([name, tie]) => bothBoxes(identity, name, tie));
        const kinds = new Map(stateOf(identity).contacts.map((c) => [c.codename, c.kind]));
        return call(identity, '/account/delete', {
          ...closing('/account/delete', boxes),
          invites: B.invites.filter((i) => !i.shut).map((i) => ({ code: codeOf(i.link), keep: i.keep, ...(i.collected ? { collected: true } : {}) })),
          agents: [...B.contacts].filter(([name, e]) => e.keep && kinds.get(name) === 'agent').map(([name, e]) => ({ codename: name, keep: e.keep })),
        });
      });
      accounts.delete(identity.codename);
      return done;
    },

    /**
     * Replace this account's keys with `next` (same username).
     *
     * Whoever held the old keys could read the contact list, and with it
     * work every mailbox the account shares. So every mailbox is closed in
     * the same step as the keys change (the request names them: the server
     * cannot tell which they are), and what was waiting either way, which
     * was encrypted for the old keys and can never be opened, is destroyed.
     * The secrets those mailboxes came from are finished with that: the
     * first look with the new keys agrees on a new one with every contact,
     * at a meeting place that follows from the new keys (see openAccount).
     * The list itself stays, with its key locked again for the new keys.
     */
    async rotateKeys(identity, next, { tag, epoch, ticket } = {}) {
      const done = await inTurn(identity, async () => {
        const { key, B } = await openAccount(identity);
        let wrapped;
        try { wrapped = wrapBookKey(next, key); } finally { key.fill(0); }
        // (the ones in use, and the few that were replaced lately, which are closed already)
        const boxes = [...[...B.contacts].filter(([, e]) => e.tie).map(([name, e]) => [name, e.tie]), ...B.was].flatMap(([name, tie]) => bothBoxes(identity, name, tie));
        // Its open invitations are cancelled in the same step: their links are
        // on the list, which whoever held the old keys could read. (One used a
        // moment ago stays for the look below, which collects its hello.)
        const invites = B.invites.filter((i) => !i.shut).map((i) => ({ code: codeOf(i.link), keep: i.keep, ...(i.collected ? { collected: true } : {}) }));
        const ts = String(Date.now() + clockOffset);
        const { enc_pub, sig_pub, kem_pub } = publicIdentity(next);
        try {
          return await call(identity, '/identity/rotate', {
            enc_pub, sig_pub, kem_pub, ts, proof: signRotation(next, { station, ts }), book_key: wrapped, ...(tag ? { tag, epoch } : {}),
            ...closing('/identity/rotate', boxes), ...(invites.length ? { invites } : {}),
            // A key change is waited for as long as the server would still accept
            // it: giving up sooner could report as failed a change that then goes through.
          }, { ticket, patience: 4 });
        } catch (e) {
          // No answer is not a no: the change may have gone through. If the
          // new keys are the account's now, it did.
          if (!noAnswer(e) || identity?.wiped) throw e;
          await call(next, '/account/ping').catch(() => { throw e; });
          return { codename: identity.codename, rotated: true, destroyed: 0 };
        }
      });
      // The keys are changed and the old mailboxes closed; nothing below may
      // make that look failed. A first look with the new keys leaves every
      // contact a new secret, so that they can write again as soon as they
      // have seen the new keys.
      accounts.delete(identity.codename);
      // (For this one look the old keys are kept at hand: a hello that
      // arrived in the last moment before the change was locked for them.)
      await inTurn(next, async () => {
        const st = stateOf(next);
        st.former = identity;
        try { (await openAccount(next)).key?.fill(0); } finally { st.former = null; }
      }).catch(() => {});
      return done;
    },

    /**
     * Send a message: reserve a drop, encrypt on this device, hand the
     * encrypted message to the station, where it waits for its reader.
     * Plaintext never leaves this process. The recipient's key comes from the
     * caller's own contact list (pass `contacts` to avoid a second round trip).
     */
    async sendDrop(identity, { to, plaintext, ttlSeconds, contacts }) {
      // Checked before a drop is reserved, so a refused message leaves nothing behind.
      const size = utf8(String(plaintext ?? '')).length;
      if (size === 0) throw new Error('Nothing to encrypt.');
      if (size > MAX_MESSAGE_BYTES) throw new Error('That message is too long.');
      // The keys come from the list the caller holds and has checked (an agent
      // against its pinned security codes), never from a second look of this
      // function's own: a caller whose list is out of date fetches a new one.
      const recipient = await contactFor(identity, to, contacts);
      if (recipient.kem_pub == null) {
        throw new ApiError(409, 'contact_needs_update', `${recipient.codename} has not opened D3Dr0p since its encryption was strengthened. They need to sign in once; after that you can write to them.`);
      }
      // The message goes into the mailbox the two share for this direction,
      // in requests signed with the mailbox's key: the server sees that
      // someone holding the mailbox (and a stamp) leaves a message, not who.
      const st = stateOf(identity);
      let box = outbox(identity, recipient.codename, await tieWith(identity, recipient.codename));
      const reserve = async () => boxCall(identity, box, '/box/create', { ttl_seconds: ttlSeconds, stamp: await takeStamp(identity) });
      // No answer is not a no. Nothing of the message has left this device
      // yet, so asking once more is safe: at worst an empty reservation is
      // left behind, which holds nothing and expires by itself. (A stamp the
      // server would not take, because its period ended: the rest are thrown
      // away and new ones collected.)
      const drop = await reserve().catch((e) => {
        if (identity?.wiped) throw e;
        if (e instanceof ApiError && e.code === 'bad_stamp') { st.stamps.length = 0; return reserve(); }
        if (!noAnswer(e)) throw e;
        return reserve();
      }).catch(async (e) => {
        if (!(e instanceof ApiError && e.code === 'box_closed') || identity?.wiped) throw e;
        // The mailbox was closed for good: this contact changed their keys,
        // or the connection was deleted. A new look says which, and brings
        // the new mailbox if there is one.
        const now = (await whoami(identity)).contacts.find((c) => c.codename === recipient.codename);
        if (!now) throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
        const changed = new ApiError(409, 'stale_contact', 'Your contact has changed keys since you last checked in.');
        // Nothing is sent to keys the caller has not seen: with other keys
        // on file than the ones in hand, the caller compares codes first.
        if (now.enc_pub !== recipient.enc_pub || now.sig_pub !== recipient.sig_pub || now.kem_pub !== recipient.kem_pub) throw changed;
        const next = outbox(identity, recipient.codename, await tieWith(identity, recipient.codename));
        if (next.box === box.box) throw e;
        box = next;
        return reserve().catch((again) => { throw again instanceof ApiError && again.code === 'box_closed' ? changed : again; });
      });
      st.drops.set(drop.drop_id, { box, peer: recipient.codename, inbound: false });
      const takeBack = () => boxCall(identity, box, '/box/recall', { drop_id: drop.drop_id });
      let envelope;
      try {
        envelope = sealDrop({
          plaintext, dropId: drop.drop_id, fragmentB64: drop.fragment, sender: identity, recipient,
        });
      } catch (e) {
        await takeBack().catch(() => {});
        throw e;
      }
      const handIn = () => boxCall(identity, box, '/box/deposit', { drop_id: drop.drop_id, envelope });
      try {
        await handIn();
      } catch (first) {
        // No answer is not a no: the message may be there. Handing the same
        // text in again is harmless, so ask once more before giving up.
        let failure = first;
        if (noAnswer(first)) {
          try { await handIn(); failure = null; } catch (e) { failure = e; }
        }
        if (failure) {
          // Take it back, so that "it failed" is true and nothing half-sent is left waiting.
          let back = null;
          let gone = false;
          try { back = await takeBack(); } catch (e) { gone = e instanceof ApiError && e.status === 404; }
          // Nothing there to take back: the server removed it (the connection was deleted, an account deleted, or the hand-in came too late).
          // Only a refusal of the first hand-in says for certain that it never arrived.
          if (gone) {
            throw new Error(first instanceof ApiError && first.status < 500
              ? 'The message was not sent. Try again; if it keeps failing, this contact is no longer connected with you.'
              : 'This contact is no longer connected with you. The message is deleted; it is not certain whether it was read first.');
          }
          if (!back) {
            throw new Error('The connection dropped while sending, and it is not certain whether the message went. Look at the Messages screen before sending it again.');
          }
          // (if its reader got to it first, it was sent after all)
          if (!back.opened_at) throw failure;
        }
      }
      return {
        dropId: drop.drop_id,
        expiresAt: drop.expires_at,
        fingerprint: fragmentFingerprint(drop.fragment),
        to: recipient.codename,
      };
    },

    /**
     * Read a waiting message: fetch it and its key fragment (this starts the
     * delete clock) and decrypt on this device. The sender's key is looked up
     * in the caller's own contact list, so the station cannot pass a message
     * off as coming from someone else, and a message it swapped for another
     * does not open.
     */
    async readDrop(identity, dropId, { contacts, ticket } = {}) {
      // (a PIN try that was counted for these keys is given back by any request they sign: this one, if nothing else is due)
      let refunded = !ticket;
      const known = await whereIs(identity, dropId, () => { refunded = true; return whoami(identity, { ticket }); });
      if (!refunded) await call(identity, '/account/ping', {}, { ticket }).catch(() => {});
      if (!known?.inbound) throw new ApiError(404, 'not_found', 'No message with that id is waiting for this account. It may already be deleted.');
      // Who it is from is known from the mailbox it is in, and checked again
      // below by the sender's own signature inside the message.
      const sender = await contactFor(identity, known.peer, contacts);
      // (`format`: what this client can read. The server opens nothing for one that cannot read what is waiting.)
      const opened = await boxCall(identity, known.box, '/box/open', { drop_id: dropId, format: ENVELOPE_PREFIX });
      // From here the message is open on the server and its clock is running.
      // If it turns out not to be readable, say so in a way the caller can
      // act on (`unreadable`): it will never open, and can only be deleted.
      let plaintext;
      try {
        const envelope = parseEnvelope(opened.envelope);
        if (envelope.dropId !== dropId) throw new Error('The message would not open: the server sent a different one than was asked for.');
        plaintext = openDrop({ envelope, fragmentB64: opened.fragment, recipient: identity, sender });
      } catch (e) {
        throw Object.assign(new Error(e?.message ?? 'The message would not open.'), { unreadable: true, dropId });
      }
      return {
        plaintext,
        dropId,
        from: sender.codename,
        sentAt: opened.sent_at,
        openedAt: opened.opened_at,
        burnDeadline: opened.burn_deadline,
        fingerprint: fragmentFingerprint(opened.fragment),
      };
    },

    /** Delete a message this account received. */
    async burnDrop(identity, dropId, opts = {}) {
      // (while the page is closing there is no time to look anything up)
      const known = await whereIs(identity, dropId, opts.keepalive ? null : () => whoami(identity));
      if (!known?.inbound) throw new ApiError(404, 'not_found', 'No such message.');
      return boxCall(identity, known.box, '/box/burn', { drop_id: dropId }, { keepalive: opts.keepalive });
    },
    /** Delete a message this account sent. */
    async recallDrop(identity, dropId) {
      const known = await whereIs(identity, dropId, () => receipts(identity));
      if (!known || known.inbound) throw new ApiError(404, 'not_found', 'No such message.');
      return boxCall(identity, known.box, '/box/recall', { drop_id: dropId });
    },
    receipts,
    async shredReceipt(identity, dropId) {
      const known = await whereIs(identity, dropId, () => receipts(identity));
      if (!known || known.inbound) throw new ApiError(404, 'not_found', 'No such sent message.');
      const done = await boxCall(identity, known.box, '/box/shred', { drop_id: dropId });
      stateOf(identity).drops.delete(dropId);
      return done;
    },
  };
}
