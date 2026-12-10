// Signed API client shared by the web app and the agent SDK.
// Every call is signed with the operative's Ed25519 key; there are no
// sessions, cookies or tokens to store.
import {
  b64u, randomBytes, signRequest, signRotation, publicIdentity, sealDrop, openDrop, parseEnvelope,
  fragmentFingerprint, keyFingerprint, normalizeCodename, utf8, MAX_MESSAGE_BYTES, DROP_ID_RE, ENVELOPE_PREFIX,
  pinTag, pinBlind, pinFinalize, deriveIdentityFromPasskeyAndStation, relaySeal,
  GENERATION, CODENAME_RE, boxKeys, isSoundTie, newTie, tieMark, sealTie, openTie,
  newBookKey, unwrapBookKey, sealBook, openBook, stampBlind, stampFinish,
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
  //   ties    contact's username -> the secret the two share (from the
  //           account's contact list; the mailboxes come from it)
  //   drops   message id -> the mailbox it is in and who the other person is
  //   stamps  stamps collected and not yet used
  //
  // None of it is ever handed to the caller, so it cannot end up on a screen
  // or in a file by accident. `forget` drops it (the app does at sign-out).
  const accounts = new Map();
  function stateOf(identity) {
    let st = accounts.get(identity.codename);
    if (!st) accounts.set(identity.codename, st = { ties: null, was: [], drops: new Map(), stamps: [], collecting: null });
    return st;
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

  /** What is in each of a set of mailboxes (same order), asked a hundred at a time. */
  async function listBoxes(identity, boxes) {
    const lists = [];
    for (let i = 0; i < boxes.length; i += BOXES_AT_ONCE) lists.push(...await listSome(identity, boxes.slice(i, i + BOXES_AT_ONCE)));
    return lists;
  }
  async function listSome(identity, boxes) {
    const data = await boxesCall(identity, '/box/list', boxes);
    if (!Array.isArray(data?.boxes) || data.boxes.length !== boxes.length || !data.boxes.every(Array.isArray)) {
      throw new ApiError(502, 'bad_answer', 'The server sent a list that makes no sense. Try again.');
    }
    return data.boxes.map((list) => list.filter((d) => DROP_ID_RE.test(String(d?.drop_id ?? ''))));
  }

  /**
   * The account as the server has it, with its contact list opened and
   * brought up to date. The list holds, for every contact, the secret the
   * two share ("tie"); the server keeps the list and cannot read it.
   *
   * Bringing it up to date: a contact with no tie yet gets one made here and
   * left with the server for them, locked for their keys; a tie a contact
   * left for us is taken over; contacts that are gone are dropped. The list
   * is saved before anything is left for anyone, so a tie we hand out is one
   * we still have. Resolves to { me, ties, key } (`key`: the list's key, for
   * a key change; the caller wipes it).
   */
  async function openAccount(identity, opts, again = false, renew = null) {
    let me = await call(identity, '/whoami', { gen: GENERATION }, opts);
    const mine = publicIdentity(identity);
    // An account from before post-quantum keys has none on file. Its keys
    // already hold one (it comes from the same PIN or passphrase), so it is
    // put on file here, once, the first time the account looks in.
    if (!me.deactivated && me.kem_pub == null) {
      // (refused as "already there": another of this account's devices got in first, and the check below says whether with the same key)
      await call(identity, '/identity/kem', { kem_pub: mine.kem_pub }).catch((e) => { if (!(e instanceof ApiError && e.status === 409)) throw e; });
      me = await call(identity, '/whoami', { gen: GENERATION });
    }
    if (!me.deactivated && me.kem_pub !== mine.kem_pub) {
      throw new ApiError(409, 'key_mismatch', 'The server holds a different encryption key for this account than this device makes, so nothing was opened or sent. Tell whoever runs the server.');
    }
    const st = stateOf(identity);
    if (me.deactivated) {
      st.ties = new Map();
      st.was = [];
      return { me, ties: st.ties, key: null };
    }
    const retry = (e, code) => {
      if (e instanceof ApiError && e.code === code && !again) return openAccount(identity, undefined, true, renew);
      throw e;
    };
    // The key of the contact list: on file locked for this account's keys. An
    // account from before contact lists has none and makes one now; so does
    // one whose key on file will not open (then the list starts empty, and
    // every contact's tie is handed over again).
    let key = null;
    if (me.book_key != null) { try { key = unwrapBookKey(identity, me.book_key); } catch { key = null; } }
    let ties = new Map();
    let was = []; // [name, tie, until]: mailboxes that were replaced, kept a day to see how what was sent through them ended
    let changed = false;
    if (!key) {
      const made = newBookKey(identity);
      try {
        await call(identity, '/book/key', { book_key: made.wrapped, ...(me.book_key != null ? { replace: true } : {}) });
      } catch (e) { return retry(e, 'conflict'); } // (another of this account's devices got in first)
      key = made.key;
      changed = Boolean(me.book);
    } else if (me.book) {
      try {
        const book = openBook(key, identity.codename, me.book.blob);
        ties = new Map(Object.entries(book?.ties ?? {}).filter(([name, tie]) => CODENAME_RE.test(name) && isSoundTie(tie)));
        was = (Array.isArray(book?.was) ? book.was : []).filter((w) => Array.isArray(w) && CODENAME_RE.test(String(w[0])) && isSoundTie(w[1]) && Number.isFinite(w[2])).slice(0, OLD_BOXES_MOST + UNCLEARED_MOST);
      } catch { changed = true; } // (a list that will not open is replaced)
    }
    // A tie counts only while the server holds it for the two of us (it shows
    // its mark). One it holds nothing for is from a connection that was
    // deleted and made again, or was never handed over: it is not used again.
    const next = new Map();
    const leave = [];
    const stale = []; // ties nobody will use again: what is left in their mailboxes is removed
    const replaced = [];
    for (const c of me.contacts ?? []) {
      const name = c.codename;
      if (!CODENAME_RE.test(String(name)) || name === identity.codename) continue;
      const h = c.handover ?? null;
      let tie = ties.get(name) ?? null;
      if (tie && !h) { stale.push([name, tie]); tie = null; }
      if (tie && h.mark === tieMark(tie) && name !== renew) { next.set(name, tie); continue; }
      // Not the tie the server is holding for the two of us (or none is
      // held); or it is, and its mailbox was found closed (`renew`).
      let theirs = null;
      if (h && h.from === name && c.kem_pub != null) {
        try { theirs = openTie(h.sealed, identity, c); } catch { theirs = null; }
        if (theirs && (tieMark(theirs) !== h.mark || theirs === tie)) theirs = null;
      }
      if (theirs) {
        // (the mailbox ours made is closed; how the messages in it ended can still be asked for a day)
        if (tie) replaced.push([name, tie, Date.now() + (clockOffset ?? 0) + OLD_BOX_MS]);
        next.set(name, theirs);
      } else if (c.kem_pub != null) {
        // Nothing of theirs to take over: ours is left for them (a new one
        // if there is none, or if the one we had leads to a closed mailbox).
        if (tie && name === renew && h?.mark === tieMark(tie)) { replaced.push([name, tie, Date.now() + (clockOffset ?? 0) + OLD_BOX_MS]); tie = null; }
        tie ??= newTie();
        next.set(name, tie);
        leave.push({ to: name, mark: tieMark(tie), over: h?.mark ?? null, sealed: sealTie(tie, identity, c) });
      } else if (tie) stale.push([name, tie]);
    }
    // (a contact who is gone: the connection was deleted, or their account was)
    for (const [name, tie] of ties) if (!next.has(name) && !stale.some(([, t]) => t === tie)) stale.push([name, tie]);
    // Replaced mailboxes are remembered while their contact is, until their
    // day is up: the newest one per contact, a few at most.
    const at = Date.now() + (clockOffset ?? 0);
    let keep = [];
    for (const w of [...was, ...replaced].reverse()) {
      if (next.get(w[0]) === w[1] || keep.some((k) => k[1] === w[1]) || stale.some(([, t]) => t === w[1])) continue; // (in use after all, or listed twice)
      if (next.has(w[0]) && w[2] > at && !keep.some((k) => k[0] === w[0]) && keep.length < OLD_BOXES_MOST) keep.push([w[0], w[1], Math.min(w[2], at + OLD_BOX_MS)]);
      else stale.push([w[0], w[1]]);
    }
    keep.reverse();
    // Mailboxes nobody will use again are emptied and closed before the list
    // forgets them (after that nobody could). Whoever deleted the connection
    // or changed their keys had the server do that in the same step; this is
    // for what the other side holds. Closing costs a stamp, so it is done
    // only where something is left: in a mailbox that is gone, anything at
    // all; in one that was replaced, a message nobody has read (it is
    // destroyed, and the record of that stays a day for its sender). One
    // that cannot be dealt with now stays on the list for the next look.
    let uncleared = [];
    const doomed = [...stale.map((t) => [t, 'gone']), ...replaced.map(([name, tie]) => [[name, tie], 'keys_changed'])];
    if (doomed.length) {
      let lists = null;
      try {
        lists = await listBoxes(identity, doomed.flatMap(([[name, tie]]) => [outbox(identity, name, tie), inbox(identity, name, tie)]));
      } catch (e) { if (identity?.wiped) throw e; }
      const todo = { gone: [], keys_changed: [] };
      doomed.forEach(([t, how], i) => {
        if (!lists) { uncleared.push(t); return; }
        const rows = [...lists[2 * i], ...lists[2 * i + 1]];
        if (how === 'gone' ? rows.length > 0 : rows.some((d) => d.status !== 'burned')) todo[how].push(t);
      });
      for (const how of ['gone', 'keys_changed']) {
        if (todo[how].length && !(await clearBoxes(identity, todo[how], how))) uncleared.push(...todo[how]);
      }
    }
    uncleared = uncleared.slice(0, UNCLEARED_MOST).map(([name, tie]) => [name, tie, 0]);
    const kept = [...keep, ...uncleared];
    if (!changed) {
      changed = next.size !== ties.size || [...next].some(([name, tie]) => ties.get(name) !== tie)
        || kept.length !== was.length || kept.some((k, i) => k[1] !== was[i][1]);
    }
    if (changed) {
      const blob = sealBook(key, identity.codename, { v: 1, ties: Object.fromEntries(next), ...(kept.length ? { was: kept } : {}) });
      try {
        await call(identity, '/book/put', { rev: me.book?.rev ?? 0, blob });
      } catch (e) { key.fill(0); return retry(e, 'book_changed'); } // (changed from another device meanwhile: look again)
    }
    // The list is saved before a tie is left for anyone, so one we hand out
    // is one we still have. `over` says which one the server was holding when
    // we looked: if the contact has left theirs meanwhile, ours is refused
    // and we look again, to take theirs. A tie that could not be left is not
    // used this time round (nothing may go into a mailbox its reader cannot find).
    for (const h of leave) {
      try {
        await call(identity, '/contacts/handover', h);
      } catch (e) {
        if (identity?.wiped || !(e instanceof ApiError)) { key.fill(0); throw e; }
        if (e.code === 'conflict' && !again) { key.fill(0); return openAccount(identity, undefined, true, renew); }
        next.delete(h.to);
      }
    }
    st.ties = next;
    st.was = keep;
    return { me, ties: next, key };
  }

  const inbox = (identity, name, tie) => boxKeys(tie, name, identity.codename);
  const outbox = (identity, name, tie) => boxKeys(tie, identity.codename, name);

  /**
   * Who am I, who are my contacts, and what is waiting for me. The seals
   * (fingerprints) are computed here, from the very keys this client will
   * encrypt to, never taken from the station's word. What is waiting is read
   * from the mailboxes the account shares with its contacts, in a request
   * that does not say whose they are.
   */
  async function whoami(identity, opts) {
    const { me, ties, key } = await openAccount(identity, opts);
    key?.fill(0);
    const mine = publicIdentity(identity);
    const st = stateOf(identity);
    const from = [...ties].map(([name, tie]) => ({ name, box: inbox(identity, name, tie) }));
    const lists = await listBoxes(identity, from.map((f) => f.box));
    for (const [id, known] of st.drops) if (known.inbound) st.drops.delete(id);
    const waiting = [];
    lists.forEach((list, i) => {
      for (const d of list) {
        // (remembered even when it is gone, so that asking for it again says "deleted" and not "no such message")
        st.drops.set(d.drop_id, { box: from[i].box, peer: from[i].name, inbound: true });
        // (a message counts once its sender has handed it in; one that never is expires on its own)
        if (d.status === 'burned' || !d.stored) continue;
        waiting.push({
          drop_id: d.drop_id, from: from[i].name, sent_at: d.created_at, expires_at: d.expires_at,
          opened: Boolean(d.opened_at), ...(d.opened_at ? { burn_deadline: d.burn_deadline } : {}),
        });
      }
    });
    waiting.sort((a, b) => String(a.sent_at).localeCompare(String(b.sent_at)));
    // (the contact list and its key stay in here)
    const { book, book_key: _key, ...rest } = me;
    return {
      ...rest,
      fingerprint: keyFingerprint(mine.enc_pub, mine.sig_pub, mine.kem_pub),
      // (a deactivated account is told only that: it has no contacts and nothing waiting)
      // A contact with no post-quantum key on file yet (`kem_pub: null`) cannot be written to until they sign in once.
      contacts: (me.contacts ?? []).map(({ handover, ...c }) => ({ ...c, kem_pub: c.kem_pub ?? null, fingerprint: keyFingerprint(c.enc_pub, c.sig_pub, c.kem_pub ?? null) })),
      inbound_live: waiting.length,
      waiting,
    };
  }

  /** The tie with one contact, looking the account up again if this client has not seen it yet. */
  async function tieWith(identity, name) {
    const st = stateOf(identity);
    if (!st.ties?.has(name)) await whoami(identity);
    const tie = st.ties.get(name);
    if (!tie) throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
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

    /** `tag` and `epoch` (from passkeyIdentity) mark an account whose PIN the station checks. */
    enroll(identity, { invite, tag, epoch }) {
      // (the key of the new account's contact list goes on file with it, locked for its own keys)
      const { key, wrapped } = newBookKey(identity);
      key.fill(0);
      return call(identity, '/enroll', { invite, ...publicIdentity(identity), book_key: wrapped, ...(tag ? { tag, epoch } : {}) });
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
        result = ask('/pin/eval', { ...(invite ? { invite, epoch } : { codename: normalizeCodename(codename) }), tag, blinded: hidden.blinded });
      }
      let answer;
      try { answer = await result; } catch (e) { hidden.input.fill(0); hidden.blind.fill(0); throw e; }
      const hardened = pinFinalize(hidden, answer.evaluated);
      try {
        const identity = await deriveIdentityFromPasskeyAndStation(as ? as.codename : codename, passkeySecret, pin, hardened);
        return { identity, tag, epoch, ticket: answer.ticket ?? null, known: answer.known === true };
      } finally { hardened.fill(0); }
    },

    /** Whether an invitation can still be used: resolves to { valid, expires_at }, or is refused with `invalid_invite`. */
    checkInvite: (invite) => ask('/invites/check', { invite }, false),
    createInvite: (identity, opts = {}) => call(identity, '/invites/create', opts),
    listInvites: (identity) => call(identity, '/invites/list'),
    revokeInvite: (identity, id) => call(identity, '/invites/revoke', { id }),
    /**
     * Delete the connection with one contact (an AI agent's account goes with
     * it), and every message either way. The server cannot tell which
     * mailboxes the two share, so the request names them, and the server
     * closes and empties them in the same step.
     */
    async removeContact(identity, codename) {
      const name = normalizeCodename(codename);
      const st = stateOf(identity);
      if (!st.ties) await whoami(identity);
      const tie = st.ties.get(name);
      const mine = [...(tie ? [[name, tie]] : []), ...st.was.filter((w) => w[0] === name)];
      const boxes = mine.flatMap(([, t]) => [outbox(identity, name, t), inbox(identity, name, t)]);
      const done = await call(identity, '/contacts/remove', { codename, ...closing('/contacts/remove', boxes) });
      st.ties.delete(name);
      st.was = st.was.filter((w) => w[0] !== name);
      for (const [id, known] of st.drops) if (known.peer === name) st.drops.delete(id);
      return done;
    },
    /** Who an invitation is from, for an account that already exists; then connect with them. */
    openInvite: (identity, invite) => call(identity, '/invites/open', { invite }),
    acceptInvite: (identity, invite) => call(identity, '/invites/accept', { invite }),
    /**
     * Deactivate the account. The request names the mailboxes it shares with
     * its contacts (the server cannot tell which those are), and the server
     * closes and empties them in the same step, before it takes the account
     * off every list.
     */
    async deactivate(identity) {
      const st = stateOf(identity);
      if (!st.ties) await whoami(identity).catch(() => {}); // (asked again to finish a deactivation: there is nothing left to look up)
      const boxes = [...(st.ties ?? []), ...st.was].flatMap(([name, tie]) => [outbox(identity, name, tie), inbox(identity, name, tie)]);
      const done = await call(identity, '/account/deactivate', closing('/account/deactivate', boxes));
      accounts.delete(identity.codename);
      return done;
    },
    async reactivate(identity) {
      accounts.delete(identity.codename);
      return call(identity, '/account/reactivate');
    },

    /**
     * Replace this account's keys with `next` (same username).
     *
     * The contact list gets a new key with them, and every contact a new
     * shared secret: whoever held the old keys could read the old list, and
     * with it work every mailbox. So the old list is left behind unreadable;
     * the first look with the new keys makes a new one and hands each contact
     * the new secret, locked for their keys (see openAccount). What was
     * waiting either way was encrypted for the old keys and can never be
     * opened: it is destroyed here, because the server cannot tell which
     * messages are this account's.
     */
    async rotateKeys(identity, next, { tag, epoch, ticket } = {}) {
      const made = newBookKey(next);
      made.key.fill(0);
      let done;
      for (let attempt = 0; ; attempt++) {
        const { ties, key } = await openAccount(identity);
        if (!key) throw new ApiError(403, 'deactivated', 'This account is deactivated. Reactivate it to use D3Dr0p again.');
        key.fill(0);
        // (the ones in use, and the few that were replaced lately, which are closed already)
        const boxes = [...ties, ...stateOf(identity).was].flatMap(([name, tie]) => [outbox(identity, name, tie), inbox(identity, name, tie)]);
        const ts = String(Date.now() + clockOffset);
        const { enc_pub, sig_pub, kem_pub } = publicIdentity(next);
        try {
          done = await call(identity, '/identity/rotate', {
            enc_pub, sig_pub, kem_pub, ts, proof: signRotation(next, { station, ts }), book_key: made.wrapped, ...(tag ? { tag, epoch } : {}),
            // The mailboxes this account shares, closed in the same step as
            // the keys change, and the marks of the shared secrets it knows:
            // if a contact has left another one meanwhile, the server says so
            // and the list is read again first.
            ...closing('/identity/rotate', boxes), ties: [...ties.values()].map(tieMark),
            // A key change is waited for as long as the server would still accept
            // it: giving up sooner could report as failed a change that then goes through.
          }, { ticket, patience: 4 });
          break;
        } catch (e) {
          if (e instanceof ApiError && e.code === 'ties_changed' && !identity?.wiped) {
            if (attempt < 2) continue;
            const who = CODENAME_RE.test(String(e.data?.contact ?? '')) ? e.data.contact : 'A contact';
            throw new ApiError(409, 'busy', `${who} kept renewing the connection with you while your keys were being changed. Try again in a minute; if it keeps happening, delete your connection with them first.`);
          }
          // No answer is not a no: the change may have gone through. If the
          // new keys are the account's now, it did.
          if (!noAnswer(e) || identity?.wiped) throw e;
          await call(next, '/account/ping').catch(() => { throw e; });
          done = { codename: identity.codename, rotated: true, destroyed: 0 };
          break;
        }
      }
      // The keys are changed and the old mailboxes closed; nothing below may
      // make that look failed. A first look with the new keys makes the new
      // list and leaves every contact their new secret, so that they can
      // write again as soon as they have seen the new keys.
      accounts.delete(identity.codename);
      await openAccount(next).then((fresh) => fresh.key?.fill(0), () => {});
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
        // or the connection was deleted (and perhaps made again). A new look
        // says which, and brings the new mailbox if there is one.
        const now = (await whoami(identity)).contacts.find((c) => c.codename === recipient.codename);
        if (!now) throw new ApiError(404, 'no_such_contact', 'You have no contact with that username.');
        const changed = new ApiError(409, 'stale_contact', 'Your contact has changed keys since you last checked in.');
        // Nothing is sent to keys the caller has not seen: with other keys
        // on file than the ones in hand, the caller compares codes first.
        if (now.enc_pub !== recipient.enc_pub || now.sig_pub !== recipient.sig_pub || now.kem_pub !== recipient.kem_pub) throw changed;
        let next = outbox(identity, recipient.codename, await tieWith(identity, recipient.codename));
        if (next.box === box.box) {
          // Still the same mailbox, closed, and the contact's keys are the
          // ones in hand: a new shared secret is made and left for them
          // (they were cut off before they could, or closed it themselves).
          (await openAccount(identity, undefined, false, recipient.codename)).key?.fill(0);
          next = outbox(identity, recipient.codename, await tieWith(identity, recipient.codename));
        }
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
          // Nothing there to take back: the server removed it (the connection was deleted, an account deactivated, or the hand-in came too late).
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
