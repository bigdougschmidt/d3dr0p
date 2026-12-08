// D3Dr0p API. Runtime-agnostic: (Request) => Response, so the same code runs
// in the Supabase Edge Function (production) and the Node dev server (tests).
//
// What the server can know: codenames, public keys, who is linked to whom,
// and one random key fragment per live drop. It never receives a passphrase,
// a private key or a plaintext, and in manual transport it never sees the
// ciphertext either. Everything it does keep is encrypted by vault.js before
// it reaches the database.
import {
  CODENAME_RE, DROP_ID_RE, DECOY_SIG_PUB, verifyRequest, verifyRotation, isSoundEncPub, isSoundSigPub, b64u, randomBytes,
  randomId, randomToken, sha256hex, fragmentFingerprint, unb64u, concat,
} from '../core/crypto.js';
import { createVault } from './vault.js';
import { getTransport } from './transports.js';

const MAX_BODY = 16 * 1024;
const CLOCK_PAST_MS = 60 * 1000; // how old a signed request may be
const CLOCK_FUTURE_MS = 15 * 1000; // how far ahead its clock may run
const BURN_AFTER_OPEN_MS = 10 * 60 * 1000;
const RECEIPT_RETENTION_MS = 24 * 3600 * 1000;
const INVITE_TTL_MS = 7 * 24 * 3600 * 1000;
const MIN_TTL_S = 5 * 60;
const MAX_TTL_S = 7 * 24 * 3600;
const DEFAULT_TTL_S = 24 * 3600;
const MAX_LIVE_DROPS = 20; // per sender, not yet burned
const MAX_TRACKED_DROPS = 60; // per sender, including burn receipts awaiting their 24h purge
const MAX_PENDING_INVITES = 10;
const MAX_HANDLER_CIRCLE = 3; // a handler's contacts plus open invitations
const MIN_FOUNDER_INVITE = 20;
const SWEEP_MIN_INTERVAL_MS = 15 * 1000;
// Cover-key guessing: after this many bad signatures for one codename the
// station refuses that codename (wrong and right keys alike) until the oldest
// strike is this old. See requireOperative.
const THROTTLE_MAX_FAILURES = 10;
const THROTTLE_WINDOW_MS = 15 * 60 * 1000;
const STRIKE_DECOY_BUCKETS = 256; // unknown codenames share this many strike lists

class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

const json = (status, data) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    },
  });

const iso = (t) => (t == null ? null : new Date(t).toISOString());

/** Read the request body, giving up as soon as it exceeds the limit (even without a content-length). */
async function readBody(req) {
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_BODY) {
      await reader.cancel().catch(() => {});
      throw new HttpError(413, 'too_large', 'Request body too large.');
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(concat(...chunks));
}

function sameSecret(a, b) {
  const x = sha256hex(String(a));
  const y = sha256hex(String(b));
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

const dropStatus = (d) => (d.burned_at ? 'burned' : d.opened_at ? 'retrieved' : 'live');

export function createHandler({
  backend, masterSecret, founderInvite, transport = 'manual', env = {}, now = () => Date.now(),
}) {
  const carrier = getTransport(transport);
  let vault = null;
  try { vault = createVault(masterSecret); } catch { /* reported by /health; every other route answers 503 */ }
  const founder = typeof founderInvite === 'string' && founderInvite.trim().length >= MIN_FOUNDER_INVITE
    ? founderInvite.trim() : null;
  // Public identifier of this station. Clients sign it into every request, so
  // a request captured here is useless against any other station.
  const stationId = vault ? vault.index('station', 'id').slice(0, 16) : null;
  // The founder's row id: fixed for this station (so the founder invitation
  // can only ever be claimed once) but unpredictable without the master key.
  const founderId = vault ? vault.rowId('operative', 'founder') : null;
  const seenNonces = new Map(); // signature -> expiry; best-effort replay guard within one instance
  let lastSweep = 0;

  // ---- encrypted records ---------------------------------------------------

  const openOperative = (row) => (row ? { id: row.id, ...vault.open('operative', row.id, row.sealed) } : null);
  async function operativeByCodename(codename) {
    const op = openOperative(await backend.operativeByIndex(vault.index('codename', codename)));
    return op && op.codename === codename ? op : null; // an index pointing at another record is ignored
  }
  const operativeById = async (id) => openOperative((await backend.operativesByIds([id]))[0]);

  const channelKey = (a, b) => [a, b].sort().join('|');
  // Rows in the channels table are one of two things, told apart only inside
  // the sealed record: a link between two contacts ({ linked: true }), or the
  // chief's sponsorship of a handler ({ sponsor: <chief id> }), which lets the
  // chief see and retire the handler but carries no messages.
  function channelInfo(row) {
    try { return row ? vault.open('channel', channelKey(row.a, row.b), row.sealed) : null; } catch { return null; }
  }
  /** A link counts only if the station itself sealed it. */
  const channelIsGenuine = (row) => channelInfo(row)?.linked === true;
  async function linked(a, b) {
    return channelIsGenuine(await backend.getChannel(a, b));
  }
  const byCodename = (a, b) => a.codename.localeCompare(b.codename);
  /** Chiefs and handlers in good standing bring people in. */
  const recruits = (op) => op?.role === 'admin' || op?.role === 'handler';
  const others = async (me, rows) => (await backend.operativesByIds(rows.map((c) => (c.a === me.id ? c.b : c.a)))).map(openOperative).sort(byCodename);
  /** Everyone this operative is tied to: contacts they can exchange drops with, and handlers they sponsor. */
  async function circleOf(me) {
    const rows = await backend.channelsOf(me.id);
    return {
      contacts: await others(me, rows.filter(channelIsGenuine)),
      members: await others(me, rows.filter((r) => { const info = channelInfo(r); return info?.linked !== true && info?.sponsor === me.id; })),
    };
  }
  const contactsOf = async (me) => (await circleOf(me)).contacts;

  const dropIx = (dropId) => vault.index('drop', dropId);
  const dropBind = (row) => `${row.sender}|${row.recipient}`; // sender and recipient columns are authenticated
  const openDropRow = (row) => ({
    ix: row.id_ix, rev: row.rev, sender: row.sender, recipient: row.recipient,
    ...vault.open('drop', row.id_ix, row.sealed, dropBind(row)),
  });
  const dropRecord = ({ ix, rev, sender, recipient, ...record }) => record;
  // An invitation is sealed to its owner and to its code: a database writer cannot hang one code on another invitation.
  const inviteBind = (owner, codeIx) => `${owner}|${codeIx}`;
  const inviteOf = (row) => vault.open('invite', row.id, row.sealed, inviteBind(row.owner, row.code_ix));

  /** Apply any deadline that has passed. Returns the same object if nothing is due. */
  function settle(d) {
    if (d.burned_at) return d;
    if (!d.opened_at && Date.parse(d.expires_at) <= now()) {
      return { ...d, fragment: null, burned_at: d.expires_at, burn_method: 'expired_unread' };
    }
    if (d.opened_at && Date.parse(d.burn_deadline) <= now()) {
      return { ...d, fragment: null, burned_at: d.burn_deadline, burn_method: 'auto_burn_timer' };
    }
    return d;
  }
  const purgeable = (d) => Boolean(d.burned_at) && Date.parse(d.burned_at) < now() - RECEIPT_RETENTION_MS;

  /**
   * Read-modify-write a drop under optimistic locking. Deadlines are always
   * applied first, so no caller can act on a drop that should already be ash.
   * `action(drop)` returns a changed copy, or the same object for "no change".
   * Resolves to the current drop, or null if it does not exist (or was purged).
   */
  async function mutateDrop(ix, action) {
    for (let attempt = 0; attempt < 5; attempt++) {
      const row = await backend.getDrop(ix);
      if (!row) return null;
      const stored = openDropRow(row);
      const settled = settle(stored);
      if (purgeable(settled)) {
        if (await backend.removeDrop(ix, row.rev)) return null;
        continue;
      }
      const next = action ? action(settled) : settled;
      if (next === stored) return stored;
      if (await backend.casDrop(ix, row.rev, vault.seal('drop', ix, dropRecord(next), dropBind(row)))) {
        return { ...next, rev: row.rev + 1 };
      }
    }
    throw new HttpError(503, 'busy', 'The service is busy. Try again.');
  }

  /** Decrypt a set of drop rows, enforcing deadlines and retention on the way. */
  async function settleRows(rows) {
    const out = [];
    for (const row of rows) {
      let d;
      try { d = openDropRow(row); } catch { continue; } // a tampered row is treated as absent
      if (settle(d) === d && !purgeable(d)) out.push(d);
      else {
        const fresh = await mutateDrop(row.id_ix);
        if (fresh) out.push(fresh);
      }
    }
    return out;
  }

  async function sweepAll() {
    await settleRows(await backend.allDrops());
    for (const row of await backend.allInvites()) {
      let expired = true; // unreadable invitations are removed too
      try { expired = Date.parse(inviteOf(row).expires_at) <= now(); } catch { /* tampered */ }
      if (expired) await backend.removeInvite(row.id, row.owner);
    }
    for (const row of await backend.allStrikes()) {
      if (strikeAge(row) >= THROTTLE_WINDOW_MS) await backend.removeStrike(row.id);
    }
  }

  /** How full a handler's circle is: contacts plus invitations still open. */
  const circleSize = async (handler) => (await contactsOf(handler)).length + (await pendingInvites(handler)).length;
  async function pendingInvites(me) {
    const out = [];
    for (const row of await backend.invitesByOwner(me.id)) {
      let inv = null;
      try { inv = inviteOf(row); } catch { /* not one the station sealed for this code: treated as gone */ }
      if (!inv || Date.parse(inv.expires_at) <= now()) await backend.removeInvite(row.id, me.id);
      else out.push({ id: row.id, ...inv });
    }
    return out.sort((a, b) => a.created_at.localeCompare(b.created_at));
  }

  // ---- authentication ------------------------------------------------------

  function readAuth(req, route, bodyText) {
    const codename = req.headers.get('x-d3-codename') ?? '';
    const ts = req.headers.get('x-d3-ts') ?? '';
    const nonce = req.headers.get('x-d3-nonce') ?? '';
    const sig = req.headers.get('x-d3-sig') ?? '';
    const age = now() - Number(ts);
    if (!/^\d{10,16}$/.test(ts) || age > CLOCK_PAST_MS || age < -CLOCK_FUTURE_MS) {
      throw new HttpError(401, 'clock_skew', 'Request timestamp is outside the accepted window.');
    }
    if (!CODENAME_RE.test(codename) || !/^[A-Za-z0-9_-]{16,32}$/.test(nonce) || !/^[A-Za-z0-9_-]{86}$/.test(sig)) {
      throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    }
    return { codename, sig, fields: { station: stationId, route, ts, nonce, body: bodyText } };
  }

  /** Refuse a signature this instance has already accepted. */
  function useOnce(sig) {
    for (const [k, exp] of seenNonces) if (exp <= now()) seenNonces.delete(k);
    if (seenNonces.has(sig)) throw new HttpError(401, 'replayed', 'This request was already used.');
    seenNonces.set(sig, now() + CLOCK_PAST_MS + CLOCK_FUTURE_MS);
  }

  /** Age of a strike in ms; unreadable (tampered) strikes count as expired. */
  function strikeAge(row) {
    try { return now() - vault.open('strike', row.id, row.sealed, row.key_ix).at; } catch { return Infinity; }
  }

  /**
   * Every signed request is charged a strike BEFORE its signature is looked
   * at, and gets the strike back only if the signature was good. Charging
   * first is what makes the limit hold under a burst of parallel guesses:
   * each request counts the strikes already on file, its own included.
   * Returns the strike id and whether the codename is over its limit.
   */
  async function charge(key) {
    const id = crypto.randomUUID();
    await backend.insertStrike({ id, key_ix: key, sealed: vault.seal('strike', id, { at: now() }, key) });
    let live = 0;
    for (const row of await backend.strikesByKey(key)) {
      if (strikeAge(row) >= THROTTLE_WINDOW_MS) await backend.removeStrike(row.id);
      else live++;
    }
    return { id, locked: live > THROTTLE_MAX_FAILURES };
  }

  /**
   * Authenticate a request. Every failure looks the same from outside (same
   * status, same body, same database work), whether the codename is unknown,
   * the key is wrong or the codename is locked after too many wrong keys, so
   * this endpoint cannot be used to find out which codenames exist.
   * Known trade-off: while a codename is locked its real owner is refused too.
   */
  async function requireOperative(req, route, bodyText) {
    const { codename, sig, fields } = readAuth(req, route, bodyText);
    const me = await operativeByCodename(codename);
    // Unknown codenames are charged against a small fixed set of shared lists,
    // so strangers cannot fill the table by inventing names.
    const own = vault.index('strike', codename);
    const key = me ? own : vault.index('strike-decoy', String(unb64u(own)[0] % STRIKE_DECOY_BUCKETS));
    const strike = await charge(key);
    const valid = verifyRequest(me ? me.sig_pub : DECOY_SIG_PUB, fields, sig); // always the same work
    const ok = Boolean(me) && me.role !== 'retired' && valid && !strike.locked;
    // A good request takes its strike back, and so does one refused by the
    // lock (otherwise the list would grow without bound). A wrong key leaves
    // its strike on file; it deletes nothing, but makes the same call.
    // A failed refund must not turn a database hiccup into a lockout: try
    // twice, then carry on (a stray strike simply expires).
    const refund = ok || strike.locked ? strike.id : crypto.randomUUID();
    await backend.removeStrike(refund).catch(() => backend.removeStrike(refund)).catch(() => {});
    if (!ok) throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    useOnce(sig);
    return me;
  }

  const requireDropId = (body) => {
    const id = String(body.drop_id ?? '');
    if (!DROP_ID_RE.test(id)) throw new HttpError(400, 'bad_request', 'Malformed drop id.');
    return id;
  };

  // ---- routes --------------------------------------------------------------

  const routes = {
    async '/enroll'(req, route, bodyText, body) {
      const { codename, sig, fields } = readAuth(req, route, bodyText);
      const { invite, enc_pub, sig_pub } = body;
      if (body.codename !== codename) throw new HttpError(400, 'bad_request', 'Codename mismatch.');
      // Reject malformed and degenerate keys (small-order points would let anyone sign as this codename).
      if (!isSoundEncPub(enc_pub) || !isSoundSigPub(sig_pub)) throw new HttpError(400, 'bad_request', 'Malformed public keys.');
      // Proof of possession: the enrolment itself must be signed by the new key.
      if (!verifyRequest(sig_pub, fields, sig)) {
        throw new HttpError(401, 'unauthorized', 'Enrolment signature did not verify.');
      }
      // The invitation is checked before anything else, so this endpoint tells
      // strangers nothing about which codenames exist.
      const badInvite = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
      const taken = new HttpError(409, 'codename_taken', 'That username is already in use.');
      if (typeof invite !== 'string' || invite.length < 16 || invite.length > 128) throw badInvite;
      const codenameIx = vault.index('codename', codename);
      const record = (kind, role) => ({
        codename, kind, role, enc_pub, sig_pub, phone_e164: null, created_at: iso(now()),
      });

      if (founder && sameSecret(invite, founder)) {
        useOnce(sig);
        if (await backend.operativeByIndex(codenameIx)) throw badInvite; // only possible once a chief exists
        const rec = record('human', 'admin');
        try {
          await backend.insertOperative({ id: founderId, codename_ix: codenameIx, sealed: vault.seal('operative', founderId, rec) });
        } catch (e) {
          if (e.code === 'conflict') throw badInvite; // the station already has its chief
          throw e;
        }
        return json(201, { codename, role: rec.role, kind: rec.kind });
      }

      const inviteIx = vault.index('invite', invite);
      const peek = await backend.inviteByIndex(inviteIx);
      if (!peek) throw badInvite;
      let inv;
      try { inv = inviteOf(peek); } catch { throw badInvite; }
      if (Date.parse(inv.expires_at) <= now()) throw badInvite;
      useOnce(sig); // only requests carrying a real invitation are remembered
      // "That codename is in use" is only told to holders of a valid
      // invitation, and only a few times: each such answer is a strike against
      // whoever issued the invitation (across all their invitations, so
      // minting fresh ones buys nothing), and it cannot be used to sweep the
      // station for codenames.
      const probe = await charge(vault.index('strike-invite', peek.owner));
      const exists = Boolean(await backend.operativeByIndex(codenameIx));
      if (!exists || probe.locked) await backend.removeStrike(probe.id).catch(() => {});
      if (probe.locked) throw badInvite;
      if (exists) throw taken;
      const row = await backend.takeInvite(inviteIx); // atomic: exactly one enrolment can claim it
      if (!row) throw badInvite;
      // Trust the row that was actually claimed, not the earlier peek.
      try { inv = inviteOf(row); } catch { throw badInvite; }
      if (Date.parse(inv.expires_at) <= now()) throw badInvite;
      const id = crypto.randomUUID();
      // A handler's commission can only come from the chief; anything else makes a contact.
      const owner = await operativeById(row.owner);
      if (!recruits(owner)) throw badInvite;
      const commission = inv.grant === 'handler' && owner.role === 'admin';
      const rec = commission ? record('human', 'handler') : record(inv.kind, 'operative');
      try {
        await backend.insertOperative({ id, codename_ix: codenameIx, sealed: vault.seal('operative', id, rec) });
      } catch (e) {
        // Lost a race for the codename. The invitation stays spent on purpose:
        // re-issuing it here would let a revoked invitation come back to life.
        if (e.code === 'conflict') throw taken;
        throw e;
      }
      try {
        await backend.insertChannel(row.owner, id, vault.seal('channel', channelKey(row.owner, id), commission ? { linked: false, sponsor: row.owner } : { linked: true }));
        // Look again with the tie on file: if the recruiter was retired
        // meanwhile, or a handler slipped past the size of their circle by
        // racing invitations against enrolments, this recruit does not stay.
        const still = await operativeById(row.owner);
        if (!recruits(still) || !(await backend.getChannel(row.owner, id))) throw badInvite;
        if (still.role === 'handler' && (await circleSize(still)) > MAX_HANDLER_CIRCLE) throw badInvite;
      } catch (e) {
        // Never leave an operative behind who is linked to nobody and cannot be retired.
        await backend.removeOperative(id).catch(() => {});
        throw e;
      }
      return json(201, { codename, role: rec.role, kind: rec.kind });
    },

    async '/whoami'(req, route, bodyText) {
      const me = await requireOperative(req, route, bodyText);
      const [{ contacts, members }, inbound] = await Promise.all([
        circleOf(me),
        backend.dropsByRecipient(me.id).then(settleRows),
      ]);
      return json(200, {
        codename: me.codename,
        role: me.role,
        kind: me.kind,
        contacts: contacts.map((c) => ({ codename: c.codename, kind: c.kind, enc_pub: c.enc_pub, sig_pub: c.sig_pub })),
        // the chief sees which handlers they commissioned, and nothing of those handlers' own contacts
        ...(me.role === 'admin' ? { members: members.map((m) => ({ codename: m.codename })) } : {}),
        ...(me.role === 'handler' ? { circle: { max: MAX_HANDLER_CIRCLE, used: contacts.length + (await pendingInvites(me)).length } } : {}),
        inbound_live: inbound.filter((d) => !d.burned_at).length,
        transport: carrier.name,
        server_time: iso(now()),
      });
    },

    async '/invites/create'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (!recruits(me)) throw new HttpError(403, 'forbidden', 'This account cannot invite people.');
      // 'contact': the recruit can exchange drops with whoever invited them.
      // 'handler': chief only; the recruit gets a circle of their own instead.
      const grant = body.grant === 'handler' ? 'handler' : 'contact';
      if (grant === 'handler' && me.role !== 'admin') throw new HttpError(403, 'forbidden', 'Only the admin can invite an organizer.');
      const kind = grant === 'contact' && body.kind === 'agent' ? 'agent' : 'human';
      const label = typeof body.label === 'string' ? body.label.trim().slice(0, 40) || null : null;
      const full = async (extra) => {
        const open = (await pendingInvites(me)).length + extra;
        if (open > MAX_PENDING_INVITES) return new HttpError(429, 'too_many', 'Too many open invitations. Cancel one first.');
        if (me.role === 'handler' && open + (await contactsOf(me)).length > MAX_HANDLER_CIRCLE) {
          return new HttpError(429, 'circle_full', `This account can have ${MAX_HANDLER_CIRCLE} contacts, open invitations included.`);
        }
        return null;
      };
      const before = await full(1);
      if (before) throw before;
      const code = randomToken(18);
      const id = crypto.randomUUID();
      const inv = { kind, grant, label, created_at: iso(now()), expires_at: iso(now() + INVITE_TTL_MS) };
      const codeIx = vault.index('invite', code);
      await backend.insertInvite({ id, code_ix: codeIx, owner: me.id, sealed: vault.seal('invite', id, inv, inviteBind(me.id, codeIx)) });
      // Count again with this invitation on file: parallel requests cannot slip past the limits together.
      const after = await full(0);
      if (after) {
        await backend.removeInvite(id, me.id);
        throw after;
      }
      return json(201, { id, code, kind, grant, label, expires_at: inv.expires_at });
    },

    async '/invites/list'(req, route, bodyText) {
      const me = await requireOperative(req, route, bodyText);
      return json(200, { invites: await pendingInvites(me) });
    },

    async '/invites/revoke'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const id = String(body.id ?? '');
      if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) throw new HttpError(400, 'bad_request', 'Malformed invitation id.');
      // One conditional delete; the answer says whether an invitation really went away.
      return json(200, { revoked: await backend.removeInvite(id, me.id) });
    },

    // Remove a contact from the station for good (lost phone, leaked cover key).
    // Their identity, links, pending drops and receipts are all deleted.
    async '/operatives/retire'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (!recruits(me)) throw new HttpError(403, 'forbidden', 'This account cannot remove people.');
      const name = String(body.codename ?? '').toLowerCase();
      const target = CODENAME_RE.test(name) ? await operativeByCodename(name) : null;
      const tie = target && target.id !== me.id ? channelInfo(await backend.getChannel(me.id, target.id)) : null;
      // A recruiter may retire a contact they recruited; the chief may also retire a handler they commissioned.
      const contact = tie?.linked === true && target.role === 'operative';
      const member = me.role === 'admin' && tie?.linked !== true && tie?.sponsor === me.id && (target.role === 'handler' || target.role === 'retired');
      if (!contact && !member) throw new HttpError(404, 'no_such_contact', 'You have no contact with that username.');
      let also = 0;
      if (member) {
        // A handler takes their circle with them: nobody is left behind linked
        // to no one. First the handler is marked retired, which stops them
        // signing in and makes any enrolment still in flight undo itself (it
        // looks at its recruiter again after filing its tie, so one that got
        // past that look is already in the list taken below). The handler's
        // own row goes last: if anything fails on the way, the chief still
        // sees the handler and can retire them again.
        if (target.role !== 'retired') {
          const [row] = await backend.operativesByIds([target.id]);
          const { id, ...record } = openOperative(row) ?? {};
          if (!id || !(await backend.updateOperative(id, vault.seal('operative', id, { ...record, role: 'retired' }), row.sealed))) {
            throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
          }
        }
        for (const inv of await backend.invitesByOwner(target.id)) await backend.removeInvite(inv.id, target.id);
        for (const c of (await contactsOf(target)).filter((x) => x.role === 'operative')) { await backend.removeOperative(c.id); also++; }
        await backend.removeOperative(target.id);
      } else {
        await backend.removeOperative(target.id);
      }
      return json(200, { retired: target.codename, also });
    },

    // Replace this operative's keys (moving to a passkey, changing a PIN).
    // Signed with the current key like any request, and carrying a proof made
    // with the new one. Every package still in flight to or from this
    // operative was sealed for the old keys, so all of them are destroyed.
    async '/identity/rotate'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { enc_pub, sig_pub, proof } = body;
      const ts = String(body.ts ?? '');
      if (!isSoundEncPub(enc_pub) || !isSoundSigPub(sig_pub)) throw new HttpError(400, 'bad_request', 'Malformed public keys.');
      if (enc_pub === me.enc_pub || sig_pub === me.sig_pub) throw new HttpError(400, 'bad_request', 'The new keys must differ from the current ones.');
      const age = now() - Number(ts);
      const fresh = /^\d{10,16}$/.test(ts) && age <= CLOCK_PAST_MS && age >= -CLOCK_FUTURE_MS;
      if (!fresh || typeof proof !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof)
        || !verifyRotation({ station: stationId, codename: me.codename, enc_pub, sig_pub, ts }, proof)) {
        throw new HttpError(400, 'bad_proof', 'The new key did not prove itself.');
      }
      // Swap the record only if it is still the one this request was checked
      // against: two key changes racing each other cannot both succeed.
      const busy = new HttpError(409, 'conflict', 'Your keys changed while this request was in progress. Sign in again.');
      const [row] = await backend.operativesByIds([me.id]);
      const current = openOperative(row);
      if (!current || current.sig_pub !== me.sig_pub || current.enc_pub !== me.enc_pub) throw busy;
      const { id, ...record } = current;
      if (!(await backend.updateOperative(id, vault.seal('operative', id, { ...record, enc_pub, sig_pub }), row.sealed))) throw busy;
      // The keys are changed; nothing below may make this request look failed.
      let destroyed = 0;
      try {
        const rows = [...await backend.dropsBySender(id), ...await backend.dropsByRecipient(id)];
        for (const row of rows) {
          let was = null;
          const drop = await mutateDrop(row.id_ix, (d) => {
            was = d.burned_at;
            return d.burned_at ? d : { ...d, fragment: null, burned_at: iso(now()), burn_method: 'keys_changed' };
          }).catch(() => null);
          if (drop && !was && drop.burn_method === 'keys_changed') destroyed++;
        }
      } catch (e) {
        console.error('d3dr0p rotate cleanup:', e?.message ?? e); // leftovers expire on their own timers
      }
      return json(200, { codename: me.codename, rotated: true, destroyed });
    },

    async '/drops/create'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const toName = String(body.to ?? '').toLowerCase();
      const to = CODENAME_RE.test(toName) ? await operativeByCodename(toName) : null;
      if (!to || to.id === me.id || !(await linked(me.id, to.id))) {
        throw new HttpError(404, 'no_such_contact', 'You have no contact with that username.');
      }
      // The sender says which key it is about to encrypt to. If the contact
      // has changed keys since the sender last looked, stop before a package
      // is made that could never be opened.
      if (body.to_enc_pub != null && body.to_enc_pub !== to.enc_pub) {
        throw new HttpError(409, 'stale_contact', 'Your contact has changed keys since you last checked in.');
      }
      const ttl = body.ttl_seconds == null ? DEFAULT_TTL_S : body.ttl_seconds;
      if (!Number.isInteger(ttl) || ttl < MIN_TTL_S || ttl > MAX_TTL_S) {
        throw new HttpError(400, 'bad_request', `ttl_seconds must be a whole number between ${MIN_TTL_S} and ${MAX_TTL_S}.`);
      }
      const overCap = (mine, extra) => {
        if (mine.filter((d) => !d.burned_at).length + extra > MAX_LIVE_DROPS) {
          return new HttpError(429, 'too_many', 'Too many unread messages on their way. Wait for them to be read, or delete some under Sent messages.');
        }
        if (mine.length + extra > MAX_TRACKED_DROPS) {
          return new HttpError(429, 'too_many', 'Your sent list is full. Remove some entries or wait a day for them to clear.');
        }
        return null;
      };
      const before = overCap(await settleRows(await backend.dropsBySender(me.id)), 1);
      if (before) throw before;
      const id = randomId(10);
      const fragment = b64u(randomBytes(32));
      const record = {
        id, fragment, fingerprint: fragmentFingerprint(fragment),
        created_at: iso(now()), expires_at: iso(now() + ttl * 1000),
        opened_at: null, burn_deadline: null, burned_at: null, burn_method: null,
      };
      const row = { id_ix: dropIx(id), sender: me.id, recipient: to.id, rev: 0 };
      await backend.insertDrop({ ...row, sealed: vault.seal('drop', row.id_ix, record, dropBind(row)) });
      // Count again with this drop on file: parallel requests cannot slip past the caps together.
      const after = overCap(await settleRows(await backend.dropsBySender(me.id)), 0);
      if (after) {
        await backend.removeDrop(row.id_ix, 0);
        throw after;
      }
      // Look at both operatives again with the drop on file: a key change
      // either sees this drop and destroys it, or is seen here.
      const [meNow, toNow] = await Promise.all([operativeById(me.id), operativeById(to.id)]);
      const mineChanged = !meNow || meNow.sig_pub !== me.sig_pub || meNow.enc_pub !== me.enc_pub;
      if (mineChanged || !toNow || toNow.enc_pub !== to.enc_pub) {
        await backend.removeDrop(row.id_ix, 0).catch(() => {}); // if the key change got to it first it is already ash
        throw mineChanged
          ? new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.')
          : new HttpError(409, 'stale_contact', 'Your contact has changed keys since you last checked in.');
      }
      return json(201, { drop_id: id, fragment, expires_at: record.expires_at, to: to.codename });
    },

    async '/drops/open'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const id = requireDropId(body);
      const ix = dropIx(id);
      // Same answer for "does not exist" and "not yours": no probing other people's drops.
      const missing = new HttpError(404, 'not_found', 'No message with that id was sent to this account. It may already be deleted.');
      const peek = await backend.getDrop(ix);
      if (!peek || peek.recipient !== me.id) throw missing;
      const drop = await mutateDrop(ix, (d) => (d.burned_at || d.opened_at
        ? d
        : { ...d, opened_at: iso(now()), burn_deadline: iso(now() + BURN_AFTER_OPEN_MS) }));
      if (!drop || drop.recipient !== me.id) throw missing;
      if (drop.burned_at || !drop.fragment) {
        throw new HttpError(410, 'burned', 'That message has been deleted and can never be opened again.', {
          burned_at: drop.burned_at, burn_method: drop.burn_method,
        });
      }
      const from = await operativeById(drop.sender);
      return json(200, {
        drop_id: id,
        fragment: drop.fragment,
        from: from.codename,
        sent_at: drop.created_at,
        opened_at: drop.opened_at,
        burn_deadline: drop.burn_deadline,
      });
    },

    async '/drops/burn'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      return destroy(me, body, 'recipient', 'burned_by_recipient');
    },

    async '/drops/recall'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      return destroy(me, body, 'sender', 'recalled_by_sender');
    },

    async '/receipts'(req, route, bodyText) {
      const me = await requireOperative(req, route, bodyText);
      const [sent, inbound, contacts] = await Promise.all([
        backend.dropsBySender(me.id).then(settleRows),
        backend.dropsByRecipient(me.id).then(settleRows),
        contactsOf(me),
      ]);
      const names = new Map(contacts.map((c) => [c.id, c.codename]));
      return json(200, {
        sent: sent
          .sort((a, b) => b.created_at.localeCompare(a.created_at))
          .map((d) => ({
            drop_id: d.id,
            to: names.get(d.recipient) ?? 'unknown',
            status: dropStatus(d),
            created_at: d.created_at,
            expires_at: d.expires_at,
            opened_at: d.opened_at,
            burn_deadline: d.burn_deadline,
            burned_at: d.burned_at,
            burn_method: d.burn_method,
            fingerprint: d.fingerprint,
          })),
        inbound_live: inbound.filter((d) => !d.burned_at).length,
        server_time: iso(now()),
      });
    },

    async '/receipts/shred'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const ix = dropIx(requireDropId(body));
      const row = await backend.getDrop(ix);
      if (!row || row.sender !== me.id) throw new HttpError(404, 'not_found', 'No such sent message.');
      const drop = await mutateDrop(ix);
      if (drop && !drop.burned_at) {
        throw new HttpError(409, 'not_burned', 'Only a deleted message can be removed from the list. Delete it first.');
      }
      if (drop) await backend.removeDrop(ix, drop.rev);
      return json(200, { shredded: true });
    },

    // Provider relay hook. Dormant in manual transport: the operative carries
    // the envelope by hand and the server never sees it.
    async '/transport/send'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (!carrier.relay) {
        throw new HttpError(501, 'manual_transport', 'Sending is manual here: copy the link and text it yourself.');
      }
      const ix = dropIx(requireDropId(body));
      const row = await backend.getDrop(ix);
      if (!row || row.sender !== me.id) throw new HttpError(404, 'not_found', 'No such unread message.');
      const drop = await mutateDrop(ix);
      if (!drop || drop.burned_at) throw new HttpError(404, 'not_found', 'No such unread message.');
      const to = await operativeById(drop.recipient);
      if (!to?.phone_e164) throw new HttpError(409, 'no_number', 'The recipient has no delivery number on file.');
      if (typeof body.envelope !== 'string' || body.envelope.length > 4000 || !body.envelope.startsWith(`D3D1.${drop.id}.`)) {
        throw new HttpError(400, 'bad_request', 'Malformed envelope.');
      }
      await carrier.send({ to: to.phone_e164, body: body.envelope, env });
      return json(202, { relayed: true, transport: carrier.name });
    },
  };

  async function destroy(me, body, role, method) {
    const id = requireDropId(body);
    const ix = dropIx(id);
    const row = await backend.getDrop(ix);
    if (!row || row[role] !== me.id) throw new HttpError(404, 'not_found', 'No such message.');
    const drop = await mutateDrop(ix, (d) => (d.burned_at
      ? d
      : { ...d, fragment: null, burned_at: iso(now()), burn_method: method }));
    if (!drop) throw new HttpError(404, 'not_found', 'No such message.');
    return json(200, {
      drop_id: id,
      burned_at: drop.burned_at,
      burn_method: drop.burn_method,
      opened_at: drop.opened_at,
      fingerprint: drop.fingerprint,
    });
  }

  return async function handle(req) {
    try {
      const { pathname } = new URL(req.url);
      // Routes never contain "/v1/", so the last occurrence is the API prefix
      // however many path segments the hosting platform puts in front of it.
      const at = pathname.lastIndexOf('/v1/');
      const route = at === -1 ? '' : pathname.slice(at + 3);
      if (route === '/health') {
        return json(200, {
          ok: Boolean(vault), service: 'd3dr0p', api: 'v1', station: stationId, transport: carrier.name, time: iso(now()),
        });
      }
      if (!vault) throw new HttpError(503, 'not_configured', 'This service has no master key yet.');
      if (req.method !== 'POST') throw new HttpError(405, 'method_not_allowed', 'Use POST.');
      if (route === '/sweep') {
        // Called every minute by the database scheduler. Takes no input and
        // reveals nothing, so it needs no credentials; it is rate limited and
        // the amount of work is bounded by the per-operative caps.
        if (now() - lastSweep >= SWEEP_MIN_INTERVAL_MS) {
          lastSweep = now();
          await sweepAll();
        }
        return json(200, { ok: true });
      }
      const fn = Object.hasOwn(routes, route) ? routes[route] : null;
      if (!fn) throw new HttpError(404, 'no_route', 'Unknown endpoint.');
      if (Number(req.headers.get('content-length') ?? 0) > MAX_BODY) throw new HttpError(413, 'too_large', 'Request body too large.');
      const bodyText = await readBody(req);
      let body;
      try { body = bodyText ? JSON.parse(bodyText) : {}; } catch { throw new HttpError(400, 'bad_request', 'Body must be JSON.'); }
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        throw new HttpError(400, 'bad_request', 'Body must be a JSON object.');
      }
      return await fn(req, route, bodyText, body);
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: e.code, message: e.message, ...e.extra });
      console.error('d3dr0p internal error:', e?.message ?? e);
      return json(500, { error: 'internal', message: 'The station is having trouble. Try again.' });
    }
  };
}
