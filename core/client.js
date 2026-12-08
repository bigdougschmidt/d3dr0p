// Signed API client shared by the web app and the agent SDK.
// Every call is signed with the operative's Ed25519 key; there are no
// sessions, cookies or tokens to store.
import {
  b64u, randomBytes, signRequest, signRotation, publicIdentity, sealDrop, openDrop, parseEnvelope,
  fragmentFingerprint, keyFingerprint, normalizeCodename, utf8, MAX_MESSAGE_BYTES,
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

export function createClient({ baseUrl = '', fetchImpl } = {}) {
  const doFetch = fetchImpl ?? ((...a) => globalThis.fetch(...a));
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

  async function send(identity, route, payload, { keepalive = false, retried = false, ticket } = {}) {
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
    });
    try {
      return await parse(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'clock_skew' && !retried) {
        clockOffset = null;
        return send(identity, route, payload, { keepalive, retried: true, ticket });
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
    const me = await call(identity, '/whoami', {}, opts);
    const mine = publicIdentity(identity);
    return {
      ...me,
      fingerprint: keyFingerprint(mine.enc_pub, mine.sig_pub),
      contacts: me.contacts.map((c) => ({ ...c, fingerprint: keyFingerprint(c.enc_pub, c.sig_pub) })),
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
    retireOperative: (identity, codename) => call(identity, '/operatives/retire', { codename }),

    /**
     * Replace this operative's keys with `next` (same codename). Packages in
     * flight to or from them are destroyed by the station.
     */
    async rotateKeys(identity, next, { tag, epoch, ticket } = {}) {
      if (clockOffset === null) await health();
      const ts = String(Date.now() + clockOffset);
      const { enc_pub, sig_pub } = publicIdentity(next);
      return call(identity, '/identity/rotate', {
        enc_pub, sig_pub, ts, proof: signRotation(next, { station, ts }), ...(tag ? { tag, epoch } : {}),
      }, { ticket });
    },

    /**
     * Reserve a drop, encrypt locally, return the envelope. Plaintext never
     * leaves this process. The recipient's key comes from the caller's own
     * contact list (pass `contacts` to avoid a second round trip).
     */
    async makeDrop(identity, { to, plaintext, ttlSeconds, contacts }) {
      // Checked before a drop is reserved, so a refused message leaves nothing behind.
      const size = utf8(String(plaintext ?? '')).length;
      if (size === 0) throw new Error('Nothing to encrypt.');
      if (size > MAX_MESSAGE_BYTES) throw new Error('That message is too long.');
      const recipient = await contactFor(identity, to, contacts);
      const drop = await call(identity, '/drops/create', {
        to: recipient.codename, ttl_seconds: ttlSeconds, to_enc_pub: recipient.enc_pub,
      });
      const envelope = sealDrop({
        plaintext, dropId: drop.drop_id, fragmentB64: drop.fragment, sender: identity, recipient,
      });
      return {
        envelope,
        dropId: drop.drop_id,
        expiresAt: drop.expires_at,
        fingerprint: fragmentFingerprint(drop.fragment),
        to: recipient.codename,
      };
    },

    /**
     * Fetch the key fragment (this starts the burn clock) and decrypt locally.
     * The sender's key is looked up in the caller's own contact list, so the
     * station cannot pass off a package as coming from someone else.
     */
    async revealDrop(identity, envelopeText, { contacts, ticket } = {}) {
      const envelope = parseEnvelope(envelopeText);
      const opened = await call(identity, '/drops/open', { drop_id: envelope.dropId }, { ticket });
      const sender = await contactFor(identity, opened.from, contacts);
      const plaintext = openDrop({ envelope, fragmentB64: opened.fragment, recipient: identity, sender });
      return {
        plaintext,
        dropId: envelope.dropId,
        from: sender.codename,
        sentAt: opened.sent_at,
        openedAt: opened.opened_at,
        burnDeadline: opened.burn_deadline,
        fingerprint: fragmentFingerprint(opened.fragment),
      };
    },

    /**
     * Who a waiting package is from and when it was sent, without opening it:
     * no key fragment is fetched and no timer starts. This is the station's
     * word only; the sender is proven when the package is opened.
     */
    async peekDrop(identity, envelopeText) {
      const envelope = parseEnvelope(envelopeText);
      const seen = await call(identity, '/drops/peek', { drop_id: envelope.dropId });
      return { dropId: envelope.dropId, from: seen.from, sentAt: seen.sent_at, opened: seen.opened };
    },

    burnDrop: (identity, dropId, opts) => call(identity, '/drops/burn', { drop_id: dropId }, opts),
    recallDrop: (identity, dropId) => call(identity, '/drops/recall', { drop_id: dropId }),
    receipts: (identity) => call(identity, '/receipts'),
    shredReceipt: (identity, dropId) => call(identity, '/receipts/shred', { drop_id: dropId }),
    relay: (identity, dropId, envelope) => call(identity, '/transport/send', { drop_id: dropId, envelope }),
  };
}
