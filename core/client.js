// Signed API client shared by the web app and the agent SDK.
// Every call is signed with the operative's Ed25519 key; there are no
// sessions, cookies or tokens to store.
import {
  b64u, randomBytes, signRequest, signRotation, publicIdentity, sealDrop, openDrop, parseEnvelope,
  fragmentFingerprint, keyFingerprint, normalizeCodename, utf8, MAX_MESSAGE_BYTES, DROP_ID_RE, ENVELOPE_PREFIX,
  pinTag, pinBlind, pinFinalize, deriveIdentityFromPasskeyAndStation,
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
/** No answer from the server itself: the network failed, the wait ran out, or something in front of the server answered for it. */
const noAnswer = (e) => !(e instanceof ApiError) || [502, 503, 504].includes(e.status);

export function createClient({ baseUrl = '', fetchImpl, timeoutMs = REQUEST_TIMEOUT_MS } = {}) {
  const rawFetch = fetchImpl ?? ((...a) => globalThis.fetch(...a));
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

  /**
   * Who am I and who are my contacts. The seals (fingerprints) are computed
   * here, from the very keys this client will encrypt to, never taken from
   * the station's word.
   */
  async function whoami(identity, opts) {
    let me = await call(identity, '/whoami', {}, opts);
    const mine = publicIdentity(identity);
    // An account from before post-quantum keys has none on file. Its keys
    // already hold one (it comes from the same PIN or passphrase), so it is
    // put on file here, once, the first time the account looks in. Messages
    // waiting at that moment were encrypted the old way and are deleted.
    if (!me.deactivated && me.kem_pub == null) {
      // (refused as "already there": another of this account's devices got in first, and the check below says whether with the same key)
      await call(identity, '/identity/kem', { kem_pub: mine.kem_pub }).catch((e) => { if (!(e instanceof ApiError && e.status === 409)) throw e; });
      me = await call(identity, '/whoami', {});
    }
    if (!me.deactivated && me.kem_pub !== mine.kem_pub) {
      throw new ApiError(409, 'key_mismatch', 'The server holds a different encryption key for this account than this device makes, so nothing was opened or sent. Tell whoever runs the server.');
    }
    return {
      ...me,
      fingerprint: keyFingerprint(mine.enc_pub, mine.sig_pub, mine.kem_pub),
      // (a deactivated account is told only that: it has no contacts and nothing waiting)
      // A contact with no post-quantum key on file yet (`kem_pub: null`) cannot be written to until they sign in once.
      contacts: (me.contacts ?? []).map((c) => ({ ...c, kem_pub: c.kem_pub ?? null, fingerprint: keyFingerprint(c.enc_pub, c.sig_pub, c.kem_pub ?? null) })),
      waiting: me.waiting ?? [],
    };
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

    /** `tag` and `epoch` (from passkeyIdentity) mark an account whose PIN the station checks. */
    enroll(identity, { invite, tag, epoch }) {
      return call(identity, '/enroll', { invite, ...publicIdentity(identity), ...(tag ? { tag, epoch } : {}) });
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
    /** Delete the connection with one contact (an AI agent's account goes with it). */
    removeContact: (identity, codename) => call(identity, '/contacts/remove', { codename }),
    /** Who an invitation is from, for an account that already exists; then connect with them. */
    openInvite: (identity, invite) => call(identity, '/invites/open', { invite }),
    acceptInvite: (identity, invite) => call(identity, '/invites/accept', { invite }),
    deactivate: (identity) => call(identity, '/account/deactivate'),
    reactivate: (identity) => call(identity, '/account/reactivate'),

    /**
     * Replace this operative's keys with `next` (same codename). Packages in
     * flight to or from them are destroyed by the station.
     */
    async rotateKeys(identity, next, { tag, epoch, ticket } = {}) {
      if (clockOffset === null) await health();
      const ts = String(Date.now() + clockOffset);
      const { enc_pub, sig_pub, kem_pub } = publicIdentity(next);
      return call(identity, '/identity/rotate', {
        enc_pub, sig_pub, kem_pub, ts, proof: signRotation(next, { station, ts }), ...(tag ? { tag, epoch } : {}),
        // A key change is waited for as long as the server would still accept
        // it: giving up sooner could report as failed a change that then goes through.
      }, { ticket, patience: 4 });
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
      const reserve = () => call(identity, '/drops/create', {
        to: recipient.codename, ttl_seconds: ttlSeconds, to_enc_pub: recipient.enc_pub,
      });
      // No answer is not a no. Nothing of the message has left this device
      // yet, so asking once more is safe: at worst an empty reservation is
      // left behind, which holds nothing and expires by itself.
      const drop = await reserve().catch((e) => { if (!noAnswer(e) || identity?.wiped) throw e; return reserve(); });
      const takeBack = () => call(identity, '/drops/recall', { drop_id: drop.drop_id });
      let envelope;
      try {
        envelope = sealDrop({
          plaintext, dropId: drop.drop_id, fragmentB64: drop.fragment, sender: identity, recipient,
        });
      } catch (e) {
        await takeBack().catch(() => {});
        throw e;
      }
      const handIn = () => call(identity, '/drops/deposit', { drop_id: drop.drop_id, envelope });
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
      if (!DROP_ID_RE.test(String(dropId ?? ''))) throw new Error('That is not a message id.');
      // (`format`: what this client can read. The server opens nothing for one that cannot read what is waiting.)
      const opened = await call(identity, '/drops/open', { drop_id: dropId, format: ENVELOPE_PREFIX }, { ticket });
      const sender = await contactFor(identity, opened.from, contacts);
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

    burnDrop: (identity, dropId, opts) => call(identity, '/drops/burn', { drop_id: dropId }, opts),
    recallDrop: (identity, dropId) => call(identity, '/drops/recall', { drop_id: dropId }),
    receipts: (identity) => call(identity, '/receipts'),
    shredReceipt: (identity, dropId) => call(identity, '/receipts/shred', { drop_id: dropId }),
    relay: (identity, dropId) => call(identity, '/transport/send', { drop_id: dropId }),
  };
}
