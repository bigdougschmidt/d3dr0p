// Signed API client shared by the web app and the agent SDK.
// Every call is signed with the operative's Ed25519 key; there are no
// sessions, cookies or tokens to store.
import {
  b64u, randomBytes, signRequest, signRotation, publicIdentity, sealDrop, openDrop, parseEnvelope,
  fragmentFingerprint, keyFingerprint, normalizeCodename, utf8, MAX_MESSAGE_BYTES,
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

  async function send(identity, route, payload, { keepalive = false, retried = false } = {}) {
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
      },
      body,
    });
    try {
      return await parse(res);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'clock_skew' && !retried) {
        clockOffset = null;
        return send(identity, route, payload, { keepalive, retried: true });
      }
      throw e;
    }
  }

  /**
   * Who am I and who are my contacts. The seals (fingerprints) are computed
   * here, from the very keys this client will encrypt to, never taken from
   * the station's word.
   */
  async function whoami(identity) {
    const me = await call(identity, '/whoami');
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

    enroll(identity, { invite }) {
      return call(identity, '/enroll', { invite, ...publicIdentity(identity) });
    },

    createInvite: (identity, opts = {}) => call(identity, '/invites/create', opts),
    listInvites: (identity) => call(identity, '/invites/list'),
    revokeInvite: (identity, id) => call(identity, '/invites/revoke', { id }),
    retireOperative: (identity, codename) => call(identity, '/operatives/retire', { codename }),

    /**
     * Replace this operative's keys with `next` (same codename). Packages in
     * flight to or from them are destroyed by the station.
     */
    async rotateKeys(identity, next) {
      if (clockOffset === null) await health();
      const ts = String(Date.now() + clockOffset);
      const { enc_pub, sig_pub } = publicIdentity(next);
      return call(identity, '/identity/rotate', { enc_pub, sig_pub, ts, proof: signRotation(next, { station, ts }) });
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
    async revealDrop(identity, envelopeText, { contacts } = {}) {
      const envelope = parseEnvelope(envelopeText);
      const opened = await call(identity, '/drops/open', { drop_id: envelope.dropId });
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
