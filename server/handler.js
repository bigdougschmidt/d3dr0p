// D3Dr0p API. Runtime-agnostic: (Request) => Response, so the same code runs
// in the Supabase Edge Function (production) and the Node dev server (tests).
//
// What the server can know: codenames, public keys, who is linked to whom,
// and, per live drop, a random key fragment and the message as its sender's
// device encrypted it for its reader, filed under a mailbox it cannot
// connect with either of them (see "mailboxes" in core/crypto.js). It never receives a passphrase, a
// private key or a plaintext, so it cannot read what it holds. Everything it
// does keep is encrypted (again) by vault.js before it reaches the database.
import {
  CODENAME_RE, DROP_ID_RE, DECOY_SIG_PUB, verifyRequest, verifyRotation, isSoundEncPub, isSoundSigPub, isSoundKemPub, b64u, randomBytes,
  ENVELOPE_PREFIX, MIN_ENVELOPE_BODY, MAX_ENVELOPE_BODY,
  randomId, randomToken, sha256hex, fragmentFingerprint, unb64u, concat, pinEvaluate, relayOpen, relayPublic,
  GENERATION, isSoundBox, isSoundBookKey, isSoundBookBlob, isSoundHandover, TIE_MARK_RE, stampKey, stampIssue, stampParts, stampValid, MAX_STAMPS_AT_ONCE,
} from '../core/crypto.js';
import { createVault } from './vault.js';
import { getTransport } from './transports.js';

const MAX_BODY = 20 * 1024; // (the largest requests: a contact list being saved, about 16.5 KiB, and a key change by an account with every contact it may have, about 18.5 KiB)
const MAX_SEALED = MAX_BODY + 4096; // a request wrapped for the relay: its headers, padding and seal on top
const MAX_SEEN_SEALS = 20000; // wrapped requests remembered at a time (each for 75 seconds)
const MAX_SEEN_NONCES = 20000; // signatures remembered at a time, likewise
const CLOCK_PAST_MS = 60 * 1000; // how old a signed request may be
const CLOCK_FUTURE_MS = 15 * 1000; // how far ahead its clock may run
const BURN_AFTER_OPEN_MS = 10 * 60 * 1000;
const RECEIPT_RETENTION_MS = 24 * 3600 * 1000;
const INVITE_TTL_MS = 24 * 3600 * 1000; // short on purpose: the link sits in a text thread and in the browser's history
const MIN_TTL_S = 5 * 60;
const MAX_TTL_S = 7 * 24 * 3600;
const DEFAULT_TTL_S = 24 * 3600;
const MAX_LIVE_DROPS = 20; // per mailbox (one direction between two people), not yet burned
// How long a message that was started (/box/create) may wait to be handed in
// (/box/deposit). The app does both within seconds; one still empty after
// this was abandoned (its answer never reached the sender, say) and is removed.
const HAND_IN_WINDOW_MS = 5 * 60 * 1000;
// A message waits here, encrypted for its reader, until it is read or
// expires (how long one can be: MIN_ENVELOPE_BODY and MAX_ENVELOPE_BODY).
// Every row of the messages table is sealed at this length, with a message
// in it or not: the database cannot tell a waiting message from a read one,
// or a long one from a short one.
const DROP_RECORD_BYTES = 6400;
/** Said to a page or agent file from before the encryption was strengthened (2026-12-09). */
const OUT_OF_DATE = 'This copy of the app is out of date. Close the page and open D3Dr0p again (an AI agent: download d3dr0p.mjs or perry.mjs again), then retry.';
// Likewise every account: with its post-quantum key on file or not yet,
// active, deactivated or being removed.
const OPERATIVE_RECORD_BYTES = 3072;
const MAX_TRACKED_DROPS = 60; // per mailbox, including burn receipts awaiting their 24h purge
// Stamps (see "stamps" in core/crypto.js): the station's stamp key changes
// every period, a stamp is good in its own period and the next, and an
// account can collect this many per period.
const STAMP_PERIOD_MS = 24 * 3600 * 1000;
const MAX_STAMPS_PER_PERIOD = 240;
const BOX_CLOSED_MS = 90 * 24 * 3600 * 1000; // how long a mailbox that was emptied for good stays closed (far longer than anything could wait in it, or a device could go without looking at its contacts)
const MAX_BOXES_PER_CLEAR = 8; // mailboxes one stamp closes (/box/clear)
const CLOSE_ROUNDS_PER_PERIOD = 6; // how many times a day an account may close all the mailboxes it shares along with a request of its own (a key change, say)
const HANDOVER_SWAPS_PER_PERIOD = 6; // how many times a day one side of a connection may replace the secret the two share
const HANDOVER_HOLD_MS = 60 * 1000; // after a key change was refused because a contact left a new secret: how long nobody may leave that account another
// A tie's record is sealed at one length, whether a tie is being handed over in it or not.
const CHANNEL_RECORD_BYTES = 3072;
const MAX_PENDING_INVITES = 10;
const MAX_HANDLER_CIRCLE = 3; // people one account (other than the admin) may invite, open invitations included
const MAX_CONTACTS = 50; // contacts one account may have, counting its open invitations, before it can make or accept no more
const MAX_BOXES_AT_ONCE = 2 * MAX_CONTACTS + 8; // mailboxes one request may name: two per contact, and a few that were replaced lately
const MAX_DEPTH = 5; // how many invitations deep the station goes: the admin is 0, the people the admin invites are 1, ...
const MIN_FOUNDER_INVITE = 20;
const SWEEP_MIN_INTERVAL_MS = 15 * 1000;
// Cover-key guessing: after this many bad signatures for one codename the
// station refuses that codename (wrong and right keys alike) until the oldest
// strike is this old. See requireOperative.
const THROTTLE_MAX_FAILURES = 10;
const THROTTLE_WINDOW_MS = 15 * 60 * 1000;
const STRIKE_DECOY_BUCKETS = 256; // unknown codenames share this many strike lists
const TAG_RE = /^[A-Za-z0-9_-]{43}$/; // what a device says about its passkey (32 bytes); see core/crypto.js pinTag
const EPOCH_RE = /^[A-Za-z0-9_-]{16}$/; // chosen afresh by the device for every set of keys it makes (12 random bytes)
const PIN_TAG_KEPT = 22; // characters of the tag kept on file: enough to recognise the passkey by
const UUID_RE = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/**
 * An inviter's hint about whom an invitation is for, made safe to keep: no
 * control characters, no half characters (which would be stored as long
 * escapes, or show as a broken sign), and at most 40 units long, never cut
 * through the middle of a character. Returns null when nothing is left.
 */
function cleanHint(value) {
  if (typeof value !== 'string') return null;
  let out = '';
  for (const ch of value.slice(0, 400).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').trim()) {
    if (ch.length === 1 && /[\ud800-\udfff]/.test(ch)) continue; // half of a pair
    if (out.length + ch.length > 40) break;
    out += ch;
  }
  return out.trim() || null;
}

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
async function readBytes(req, limit) {
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw new HttpError(413, 'too_large', 'Request body too large.');
    }
    chunks.push(value);
  }
  return concat(...chunks);
}
const readBody = async (req) => new TextDecoder().decode(await readBytes(req, MAX_BODY));

function sameSecret(a, b) {
  const x = sha256hex(String(a));
  const y = sha256hex(String(b));
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

const dropStatus = (d) => (d.burned_at ? 'burned' : d.opened_at ? 'retrieved' : 'live');

/** A value from a request as text: itself if it is text, otherwise nothing (never whatever an object says it is). */
const text = (v) => (typeof v === 'string' ? v : '');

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
  // The key requests are wrapped for on their way through the relay (see
  // "sealed requests" in core/crypto.js). Its public half is given out by /health.
  const relayPriv = vault ? vault.secret('relay', 'x25519') : null;
  const relayKey = relayPriv ? relayPublic(relayPriv) : null;
  // The founder's row id: fixed for this station (so the founder invitation
  // can only ever be claimed once) but unpredictable without the master key.
  const founderId = vault ? vault.rowId('operative', 'founder') : null;
  // Everyone else's row id follows from the invitation they joined with, in a
  // way only this station can compute. That lets the station take its part in
  // a server-checked PIN before the account exists (see /pin/eval).
  const accountIdFor = (inviteIx) => vault.rowId('operative-invited', inviteIx);
  const seenNonces = new Map(); // signature -> expiry; best-effort replay guard within one instance
  const seenSeals = new Map(); // one-time key of a wrapped request -> expiry; likewise
  let lastSweep = 0;

  // ---- encrypted records ---------------------------------------------------

  const openOperative = (row) => (row ? { id: row.id, ...vault.open('operative', row.id, row.sealed) } : null);
  const sealOperative = (id, record) => vault.seal('operative', id, record, '', OPERATIVE_RECORD_BYTES);
  async function operativeByCodename(codename) {
    const op = openOperative(await backend.operativeByIndex(vault.index('codename', codename)));
    return op && op.codename === codename ? op : null; // an index pointing at another record is ignored
  }
  const operativeById = async (id) => openOperative((await backend.operativesByIds([id]))[0]);

  const channelKey = (a, b) => [a, b].sort().join('|');
  // Rows in the channels table are one of two things, told apart only inside
  // the sealed record: a link between two contacts ({ linked: true, by: <id of
  // the one who invited the other> }), or the chief's sponsorship of a handler
  // ({ sponsor: <chief id> }), which lets the chief see and retire the handler
  // but carries no messages.
  function channelInfo(row) {
    try { return row ? vault.open('channel', channelKey(row.a, row.b), row.sealed) : null; } catch { return null; }
  }
  /** A link counts only if the station itself sealed it. */
  const channelIsGenuine = (row) => channelInfo(row)?.linked === true;
  const byCodename = (a, b) => a.codename.localeCompare(b.codename);
  /**
   * An account its owner has deactivated: it keeps its username and keys, has
   * no ties, invitations or messages, and may do nothing but come back.
   */
  const dormant = (op) => op?.off === true;
  /** How many invitations lie between an account and the admin. Accounts from before this was recorded were at most two deep. */
  const depthOf = (op) => (Number.isInteger(op?.depth) ? op.depth : op?.role === 'admin' ? 0 : op?.role === 'handler' ? 1 : 2);
  /**
   * Every person in good standing may bring people in, down to a fixed depth.
   * AI agents, deactivated accounts and accounts being removed may not.
   */
  const recruits = (op) => !dormant(op) && (op?.role === 'admin'
    || ((op?.role === 'handler' || (op?.role === 'operative' && op?.kind === 'human')) && depthOf(op) < MAX_DEPTH));
  /** The role an account held before its removal began (never "retired" itself). */
  const roleBefore = (op) => (op?.role !== 'retired' ? op?.role : op.retired_from === 'operative' ? 'operative' : 'handler');
  /**
   * Who invited whom across one tie: the id of the inviting end, or null.
   * `x` and `y` are the two accounts. Links made before invitations recorded
   * this were always between a recruiter and a plain member, so there the
   * member is the invited one.
   */
  function inviterOf(row, x, y) {
    const info = channelInfo(row);
    if (!info || !x || !y) return null;
    if (info.linked !== true) return info.sponsor === x.id || info.sponsor === y.id ? info.sponsor : null;
    if (info.by !== undefined) return info.by === x.id || info.by === y.id ? info.by : null;
    const [rx, ry] = [roleBefore(x), roleBefore(y)];
    if (rx === 'operative' && ry !== 'operative') return y.id;
    if (ry === 'operative' && rx !== 'operative') return x.id;
    return null;
  }
  /**
   * Everyone this operative is tied to: contacts they can exchange drops with
   * (each marked `mine` if this operative invited them), and handlers they sponsor.
   */
  async function circleOf(me) {
    const rows = await backend.channelsOf(me.id);
    const otherId = (r) => (r.a === me.id ? r.b : r.a);
    const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
    const contacts = [];
    const members = [];
    for (const r of rows) {
      const other = ops.get(otherId(r));
      const info = channelInfo(r);
      if (!other || !info || dormant(other)) continue; // (a deactivated account is on nobody's list)
      // (the hint is the inviter's own note about whom they invited: nobody else is shown it)
      const hint = typeof info.hint === 'string' ? info.hint : undefined;
      if (info.linked === true) {
        const mine = inviterOf(r, me, other) === me.id;
        // (a tie one of the two has made and left for the other, locked for them: see /contacts/handover)
        const h = info.handover;
        const handover = h && (h.from === me.id || h.from === other.id) ? { from: h.from === me.id ? me.codename : other.codename, mark: h.mark, sealed: h.sealed } : null;
        contacts.push({ ...other, mine, hint: mine ? hint : undefined, handover });
      } else if (info.sponsor === me.id) members.push({ ...other, hint });
    }
    return { contacts: contacts.sort(byCodename), members: members.sort(byCodename) };
  }
  const contactsOf = async (me) => (await circleOf(me)).contacts;

  const dropIx = (dropId) => vault.index('drop', dropId);
  // A message is filed under a mailbox: the keyed index of the mailbox's
  // address, which says nothing about whose it is (see "mailboxes" in core/crypto.js).
  const boxIx = (box) => vault.index('box', box);
  const dropBind = (row) => `box|${row.box}`; // the mailbox column is authenticated
  const openDropRow = (row) => ({
    ix: row.id_ix, rev: row.rev, box: row.box,
    ...vault.open('drop', row.id_ix, row.sealed, dropBind(row)),
  });
  const dropRecord = ({ ix, rev, box, ...record }) => record;
  const sealChannel = (a, b, info) => vault.seal('channel', channelKey(a, b), info, '', CHANNEL_RECORD_BYTES);
  const openBookRow = (id, row) => { try { return vault.open('book', id, row.sealed, String(row.rev)).blob; } catch { return null; } };
  const openMark = (row) => { try { return vault.open('mark', row.ix, row.sealed); } catch { return null; } };
  const sealMark = (ix, record) => vault.seal('mark', ix, record);
  const sealDropRow = (row, record) => vault.seal('drop', row.id_ix, record, dropBind(row), DROP_RECORD_BYTES);
  /** What is left of a message once it is deleted: when and how, and nothing that could open it. */
  const ash = (d, at, method) => ({ ...d, fragment: null, body: null, burned_at: at, burn_method: method });
  // An invitation is sealed to its owner and to its code: a database writer cannot hang one code on another invitation.
  const inviteBind = (owner, codeIx) => `${owner}|${codeIx}`;
  const inviteOf = (row) => vault.open('invite', row.id, row.sealed, inviteBind(row.owner, row.code_ix));

  /** Apply any deadline that has passed. Returns the same object if nothing is due. */
  function settle(d) {
    if (d.burned_at) return d;
    if (!d.opened_at && Date.parse(d.expires_at) <= now()) {
      return ash(d, d.expires_at, 'expired_unread');
    }
    if (d.opened_at && Date.parse(d.burn_deadline) <= now()) {
      return ash(d, d.burn_deadline, 'auto_burn_timer');
    }
    return d;
  }
  // An empty reservation nobody handed a message in to: it holds nothing, so
  // it leaves no receipt either. It stops counting and being listed.
  const abandoned = (d) => !d.burned_at && !d.opened_at && !d.body && Date.parse(d.created_at) < now() - HAND_IN_WINDOW_MS;
  const purgeable = (d) => abandoned(d) || (Boolean(d.burned_at) && Date.parse(d.burned_at) < now() - RECEIPT_RETENTION_MS);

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
      if (await backend.casDrop(ix, row.rev, sealDropRow(row, dropRecord(next)))) {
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
    for (const row of await backend.allMarks()) {
      const mark = openMark(row); // (one that cannot be read is removed too)
      if (!mark || !(mark.until > now())) await backend.removeMark(row.ix);
    }
  }

  /** How many places an account has used: people it invited plus invitations still open. */
  const circleSize = async (op) => (await contactsOf(op)).filter((c) => c.mine).length + (await pendingInvites(op)).length;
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

  /**
   * Delete one account, and only that one. Nobody can do this to another
   * person: it happens when an enrolment has to be undone (the account is
   * moments old), when someone deletes an AI agent they set up, and to finish
   * such a deletion if it failed half way. Whoever the account invited or
   * connected with meanwhile keeps their own account and their other
   * connections: only their tie to this one goes, with it.
   *
   * The account is first marked retired, which stops it signing in and makes
   * any enrolment or connection under it that is still in flight undo itself
   * (each looks at the inviter again after filing its tie). An AI agent it set
   * up goes too: an agent talks to nobody else, and nobody else could delete
   * it. The row goes last and takes its ties and messages with it in the same
   * step: if anything fails before that, the ties are still there, so whoever
   * started the deletion still sees the account and can run it again.
   */
  async function removeAccount(op) {
    if (!op || op.role === 'admin') return;
    // Mark it, deciding from the row as it is now and not from the copy the
    // caller was holding: another deletion may have got here first.
    for (let attempt = 0; ; attempt++) {
      const [row] = await backend.operativesByIds([op.id]);
      const current = openOperative(row);
      if (!current || current.role === 'admin') return; // already deleted by another request (or never deletable)
      if (current.role === 'retired') { op = current; break; }
      // A retired record keeps only what deletion and contact lists need, so
      // it seals to the same length as any other account.
      const { id, codename, kind, role, depth, enc_pub, sig_pub, kem_pub } = current;
      const retired = { codename, kind, role: 'retired', retired_from: role, depth, enc_pub, sig_pub, kem_pub };
      if (await backend.updateOperative(id, sealOperative(id, retired), row.sealed)) { op = { id, ...retired }; break; }
      // the account changed under us (a key change, most likely): look again
      if (attempt >= 4) throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
    }
    for (const inv of await backend.invitesByOwner(op.id)) await backend.removeInvite(inv.id, op.id);
    if (op.kind !== 'agent') {
      const rows = await backend.channelsOf(op.id);
      const otherId = (r) => (r.a === op.id ? r.b : r.a);
      const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
      for (const r of rows) {
        const other = ops.get(otherId(r));
        if (other?.kind === 'agent' && channelIsGenuine(r) && inviterOf(r, op, other) === op.id) await removeAccount(other);
      }
    }
    await backend.removeOperative(op.id); // (its ties, contact list and invitations go with the row; its messages are in mailboxes, which whoever asks for this names)
  }

  // ---- authentication ------------------------------------------------------

  function readAuth(req, route, bodyText, header = 'x-d3-codename', sound = (name) => CODENAME_RE.test(name)) {
    const codename = req.headers.get(header) ?? '';
    const ts = req.headers.get('x-d3-ts') ?? '';
    const nonce = req.headers.get('x-d3-nonce') ?? '';
    const sig = req.headers.get('x-d3-sig') ?? '';
    const age = now() - Number(ts);
    if (!/^\d{10,16}$/.test(ts) || age > CLOCK_PAST_MS || age < -CLOCK_FUTURE_MS) {
      throw new HttpError(401, 'clock_skew', 'Request timestamp is outside the accepted window.');
    }
    if (!sound(codename) || !/^[A-Za-z0-9_-]{16,32}$/.test(nonce) || !/^[A-Za-z0-9_-]{86}$/.test(sig)) {
      throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    }
    // One spelling per signature: used signatures are remembered as text
    // (useOnce), and the same bytes can be written 16 ways.
    let canonical = false;
    try { canonical = b64u(unb64u(sig)) === sig; } catch { /* not base64url at all */ }
    if (!canonical) throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    return { codename, sig, fields: { station: stationId, route, ts, nonce, body: bodyText } };
  }

  /** Refuse a signature this instance has already accepted. */
  function useOnce(sig) {
    forgetOld(seenNonces);
    if (seenNonces.has(sig)) throw new HttpError(401, 'replayed', 'This request was already used.');
    // (mailbox requests can come from anyone, so what is remembered is capped; see /box/create for what a stranger can do with one: nothing)
    if (seenNonces.size < MAX_SEEN_NONCES) seenNonces.set(sig, now() + CLOCK_PAST_MS + CLOCK_FUTURE_MS);
  }
  /** Drop what has run out from one of the two lists above, looking through it at most every few seconds. */
  function forgetOld(seen) {
    if ((seen.swept ?? 0) > now() - 5000 && (seen.swept ?? 0) <= now()) return;
    seen.swept = now();
    for (const [k, exp] of seen) if (exp <= now()) seen.delete(k);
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
  async function requireOperative(req, route, bodyText, { dormantOk = false } = {}) {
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
    await refundPinTry(me, req.headers.get('x-d3-ticket'));
    // The right keys of a deactivated account: told so (and only they are), and let do nothing else.
    if (dormant(me) && !dormantOk) throw new HttpError(403, 'deactivated', 'This account is deactivated. Reactivate it to use D3Dr0p again.');
    return me;
  }

  // ---- ties between accounts, and leaving -----------------------------------

  /**
   * Mark an account deactivated, or clear the mark. Decided from the row as it
   * is now, and written only if nothing else changed it meanwhile (a key
   * change, say), so neither change can undo the other.
   */
  async function setDormant(id, on) {
    for (let attempt = 0; ; attempt++) {
      const [row] = await backend.operativesByIds([id]);
      const current = openOperative(row);
      if (!current || current.role === 'retired') throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      if (dormant(current) === on) return;
      // (fields from older records that nothing reads are dropped, as a key change does: every record keeps one sealed length)
      const { id: _id, off, phone_e164, created_at, ...record } = current;
      if (await backend.updateOperative(id, sealOperative(id, on ? { ...record, off: true } : record), row.sealed)) return;
      if (attempt >= 4) throw new HttpError(409, 'conflict', 'Your account changed while this was in progress. Try again.');
    }
  }

  /**
   * Take a deactivated account out of everything the station can see of it:
   * its open invitations, the AI agents it set up (an agent talks to nobody
   * else) and its ties. Its messages are filed under mailboxes the station
   * cannot connect with it: the account's own device empties those once
   * this is done, a contact's device does on its next look, and whatever
   * both miss expires by itself. Run only once the account is marked: from the mark
   * on, nothing new can be tied to it (whoever files a tie looks at the
   * account again afterwards and takes the tie back), so nothing is missed.
   * Nobody else's account, contacts or invitations are touched.
   */
  async function clearOut(me) {
    for (const inv of await backend.invitesByOwner(me.id)) await backend.removeInvite(inv.id, me.id);
    const rows = await backend.channelsOf(me.id);
    const otherId = (r) => (r.a === me.id ? r.b : r.a);
    const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
    for (const r of rows) {
      const other = ops.get(otherId(r));
      if (other?.kind === 'agent' && channelIsGenuine(r) && inviterOf(r, me, other) === me.id) await removeAccount(other);
    }
    await backend.removeChannelsOf(me.id);
  }

  /**
   * Look at an invitation on behalf of an account that already exists and
   * wants to connect with whoever sent it. Only an invitation for a person
   * can be used this way: one for an AI agent or an organizer makes a new
   * account of that kind. Nothing is changed.
   */
  async function inviteForMember(me, body) {
    const bad = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
    if (me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent talks only to the person who set it up.');
    const { invite } = body;
    if (typeof invite !== 'string' || invite.length < 16 || invite.length > 128) throw bad;
    if (founder && sameSecret(invite, founder)) throw bad;
    const ix = vault.index('invite', invite);
    const row = await backend.inviteByIndex(ix);
    let inv = null;
    try { inv = row ? inviteOf(row) : null; } catch { /* not one this station sealed */ }
    if (!inv || Date.parse(inv.expires_at) <= now()) throw bad;
    if (row.owner === me.id) throw new HttpError(409, 'own_invite', 'That is your own invitation. Send it to the person you want to connect with.');
    if (inv.kind === 'agent' || inv.grant === 'handler') {
      throw new HttpError(409, 'wrong_invite', 'That invitation sets up a new account. It cannot connect an account that already exists.');
    }
    const owner = await operativeById(row.owner);
    if (!recruits(owner)) throw bad;
    // One tie per pair of accounts: already contacts, or the admin and an organizer the admin appointed.
    if (await backend.getChannel(me.id, owner.id)) {
      throw new HttpError(409, 'already_connected', `You and ${owner.codename} are already connected.`);
    }
    return { ix, inv, owner, bad };
  }

  // ---- server-checked PIN --------------------------------------------------
  //
  // A passkey account's keys are made from the passkey secret, the PIN and an
  // answer only this station can give (core/crypto.js explains the exchange).
  // The station's secret for an account follows from the account's row id,
  // the device's tag and a random value (the "epoch") that the device picks
  // anew for every set of keys and that goes on file only when those keys do.
  // So:
  //  - answers are useless without the passkey secret, and nobody can collect
  //    them ahead of getting hold of it, because the tag comes from it;
  //  - answers collected with one set of keys are useless once the keys are
  //    changed, because the new keys have a new epoch that nobody could know;
  //  - removing an account ends them for good (a new account, even under the
  //    same username, has a new row id).
  // Every answer is a try at the PIN and is charged like one. A try is given
  // back only to whoever then proves they have the account's keys, by showing
  // the ticket that came with the answer on a correctly signed request.

  const pinTicket = (strikeId, codename) => `${strikeId}.${vault.index('pin-ticket', `${strikeId}\n${codename}`)}`;
  const badPin = () => new HttpError(400, 'bad_request', 'Malformed PIN request.');
  function pinRequest(body) {
    const { blinded, tag } = body;
    if (typeof tag !== 'string' || !TAG_RE.test(tag) || typeof blinded !== 'string' || !TAG_RE.test(blinded)) throw badPin();
    return { blinded, tag };
  }
  /** What an account record keeps about its passkey and PIN (`pin`), from what the device sent with its new keys. */
  function pinMark(body) {
    if (body.tag == null && body.epoch == null) return undefined; // keys of another kind (a passphrase)
    if (typeof body.tag !== 'string' || !TAG_RE.test(body.tag) || typeof body.epoch !== 'string' || !EPOCH_RE.test(body.epoch)) {
      throw new HttpError(400, 'bad_request', 'Malformed passkey tag.');
    }
    return `${body.tag.slice(0, PIN_TAG_KEPT)}${body.epoch}`;
  }
  const pinOnFile = (me) => (typeof me?.pin === 'string' && me.pin.length === PIN_TAG_KEPT + 16
    ? { tag: me.pin.slice(0, PIN_TAG_KEPT), epoch: me.pin.slice(PIN_TAG_KEPT) } : null);
  function pinAnswer(ref, tag, epoch, blinded) {
    const seed = vault.secret('pin', `${ref}\n${tag}\n${epoch}`);
    try { return pinEvaluate(seed, blinded); } catch { throw badPin(); } finally { seed.fill(0); }
  }
  /**
   * One counted try at the PIN of `codename` (`me` is its account, or null).
   * Only a device holding the account's own passkey gets the account's
   * answer, a list of tries to itself, and to hear that it is known or out of
   * tries. Everyone else, whether the username exists or not, gets an answer
   * that belongs to no account and shares a fixed few lists: so a stranger
   * can neither use up the owner's tries nor tell which usernames exist.
   */
  async function pinTry(me, codename, tag, blinded) {
    const mine = pinOnFile(me);
    const device = Boolean(mine) && sameSecret(mine.tag, tag.slice(0, PIN_TAG_KEPT));
    // worked out before the try is counted: a malformed request costs nobody a try
    const evaluated = pinAnswer(device ? me.id : `no-account\n${vault.index('codename', codename)}`, tag, device ? mine.epoch : '', blinded);
    const list = device
      ? vault.index('strike-pin', codename)
      : vault.index('strike-pin-decoy', String(unb64u(vault.index('strike-pin-other', codename))[0] % STRIKE_DECOY_BUCKETS));
    const strike = await charge(list);
    const known = device ? { known: true } : {};
    if (strike.locked) {
      await backend.removeStrike(strike.id).catch(() => {}); // refused, so not counted (the list must not grow without bound)
      throw new HttpError(429, 'too_many', 'Too many tries at this PIN. Wait 15 minutes, then try again.', known);
    }
    return json(200, { evaluated, ticket: pinTicket(strike.id, codename), ...known });
  }
  async function refundPinTry(me, ticket) {
    if (typeof ticket !== 'string' || ticket.length > 120) return;
    const [id, mac] = ticket.split('.');
    if (!UUID_RE.test(id ?? '') || !mac || !sameSecret(ticket, pinTicket(id, me.codename))) return;
    await backend.removeStrike(id).catch(() => {}); // a stray strike simply expires
  }

  const requireDropId = (body) => {
    const id = text(body.drop_id);
    if (!DROP_ID_RE.test(id)) throw new HttpError(400, 'bad_request', 'Malformed drop id.');
    return id;
  };

  // ---- mailboxes and stamps --------------------------------------------------

  /**
   * A request signed with a mailbox's key. No account is named or looked up:
   * the address is the key, and whoever can sign with it holds the mailbox
   * (the two people it connects, and nobody else). Resolves to the index the
   * mailbox's messages are filed under.
   */
  function requireBox(req, route, bodyText) {
    const { codename: box, sig, fields } = readAuth(req, route, bodyText, 'x-d3-box', isSoundBox);
    if (!verifyRequest(box, fields, sig)) throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    useOnce(sig);
    return boxIx(box);
  }

  /**
   * Several mailboxes named in one request, each proved by a signature made
   * with its own key over the same words (the route, a time, a nonce, `what`
   * and the list). Used to look into them, and to close them: on their own
   * (/box/clear), or in the same step as the change that ends them (a key
   * change, a deleted connection, a deactivation), where the list comes
   * inside a request the account signed. Resolves to their indexes.
   */
  function requireBoxes(route, list, what = '', most = MAX_BOXES_AT_ONCE) {
    if (list === null || typeof list !== 'object') throw new HttpError(400, 'bad_request', 'Malformed list of mailboxes.');
    const { boxes, sigs } = list;
    const ts = typeof list.ts === 'string' ? list.ts : '';
    const nonce = typeof list.nonce === 'string' ? list.nonce : '';
    const age = now() - Number(ts);
    if (!/^\d{10,16}$/.test(ts) || age > CLOCK_PAST_MS || age < -CLOCK_FUTURE_MS) {
      throw new HttpError(401, 'clock_skew', 'Request timestamp is outside the accepted window.');
    }
    if (!Array.isArray(boxes) || !Array.isArray(sigs) || boxes.length < 1 || boxes.length > most || sigs.length !== boxes.length
      || boxes.some((b) => typeof b !== 'string') || new Set(boxes).size !== boxes.length || !/^[A-Za-z0-9_-]{16,32}$/.test(nonce)) {
      throw new HttpError(400, 'bad_request', 'Malformed list of mailboxes.');
    }
    const fields = { station: stationId, route, ts, nonce, body: `${what}${boxes.join('\n')}` };
    for (let i = 0; i < boxes.length; i++) {
      if (!isSoundBox(boxes[i]) || typeof sigs[i] !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(sigs[i]) || !verifyRequest(boxes[i], fields, sigs[i])) {
        throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      }
    }
    useOnce(sigs[0]);
    return boxes.map(boxIx);
  }
  /** The mailboxes a request names for closing along with what it does (none, if it names none). Checked here; closed by `emptyBoxes` once the request is known to be good. */
  const boxesToClose = (route, body) => (body.close == null ? [] : requireBoxes(route, body.close, 'close\n'));
  /**
   * Close mailboxes for good and deal with what is in them. `gone`: all of
   * it is removed. `keys_changed`: what was waiting is destroyed and says
   * so, for its sender to see. Resolves to how many waiting messages that
   * destroyed. Closed first, so that nothing new comes in behind the
   * clearing (see /box/create).
   */
  async function emptyBoxes(ixs, how) {
    let destroyed = 0;
    for (const box of ixs) await closeBox(box);
    for (const box of ixs) {
      if (how === 'gone') { await backend.removeDropsOfBox(box); continue; }
      for (const row of await backend.dropsByBoxes([box])) {
        let was = null;
        const drop = await mutateDrop(row.id_ix, (d) => {
          was = d.burned_at;
          return d.burned_at ? d : ash(d, iso(now()), 'keys_changed');
        }).catch(() => null);
        if (drop && !was && drop.burn_method === 'keys_changed') destroyed++;
      }
    }
    return destroyed;
  }

  // A mailbox that was emptied for good (one of the two changed keys, the
  // connection was deleted, an account deactivated) is closed: nothing can be
  // started in it again. The two make a new one from a new secret; someone
  // who has not noticed yet is told, instead of leaving a message where
  // nobody will look. The note says nothing but "closed", under a keyed index.
  const closedIx = (box) => vault.index('box-closed', box);
  const boxClosed = async (box) => Boolean(await backend.getMark(closedIx(box)));
  const closedError = () => new HttpError(410, 'box_closed', 'This contact has changed keys, or is no longer connected with you. Look at your contacts again.');
  async function closeBox(box) {
    const ix = closedIx(box);
    try {
      await backend.insertMark({ ix, sealed: sealMark(ix, { until: now() + BOX_CLOSED_MS }) });
    } catch (e) { if (e.code !== 'conflict') throw e; }
  }

  const stampPeriod = () => Math.floor(now() / STAMP_PERIOD_MS);
  const stampKeys = new Map(); // period -> that period's key (made from the master key, never stored)
  function stampKeyOf(period) {
    let key = stampKeys.get(period);
    if (!key) {
      for (const p of stampKeys.keys()) if (p < period - 2) stampKeys.delete(p);
      const seed = vault.secret('stamp', String(period));
      key = stampKey(seed);
      seed.fill(0);
      stampKeys.set(period, key);
    }
    return key;
  }
  /** The stamp that came with a request, if it is one of this station's from this period or the last. Nothing is used up yet. */
  function stampOf(body) {
    const parts = stampParts(body.stamp);
    const period = stampPeriod();
    if (!parts || (parts.period !== period && parts.period !== period - 1) || !stampValid(stampKeyOf(parts.period), body.stamp)) {
      throw new HttpError(403, 'bad_stamp', 'That stamp is not valid here.');
    }
    return parts;
  }
  /** Use a stamp up. Filing its note fails if the note is already there: a stamp works once, however many requests carry it at once. */
  async function spendStamp(parts) {
    const ix = vault.index('stamp', `${parts.period}\n${parts.id}`);
    try {
      await backend.insertMark({ ix, sealed: sealMark(ix, { until: (parts.period + 2) * STAMP_PERIOD_MS }) });
    } catch (e) {
      if (e.code === 'conflict') throw new HttpError(403, 'bad_stamp', 'That stamp was already used.');
      throw e;
    }
  }
  const tooManyStamps = () => new HttpError(429, 'too_many', 'You have sent as many messages as this app allows in a day. Try again tomorrow.');
  /** Count `n` more of something against an account's allowance for this period, in a sealed note; `over` is thrown past `most`. */
  async function countUp(kind, me, period, n, most, over) {
    const ix = vault.index(kind, `${period}\n${me.id}`);
    for (let attempt = 0; attempt < 5; attempt++) {
      const row = await backend.getMark(ix);
      const taken = row ? openMark(row)?.n : 0;
      // (a note that cannot be read counts as a full one: tampering buys nothing)
      if (!Number.isInteger(taken) || taken + n > most) throw over();
      const sealed = sealMark(ix, { n: taken + n, until: (period + 1) * STAMP_PERIOD_MS });
      const filed = row
        ? await backend.updateMark(ix, sealed, row.sealed)
        : await backend.insertMark({ ix, sealed }).then(() => true, (e) => { if (e.code === 'conflict') return false; throw e; });
      if (filed) return;
    }
    throw new HttpError(503, 'busy', 'The service is busy. Try again.');
  }
  const countStamps = (me, period, n) => countUp('stamp-count', me, period, n, MAX_STAMPS_PER_PERIOD, tooManyStamps);
  /**
   * Closing a mailbox leaves a note, and a mailbox is only a key, so an
   * account could name as many made-up ones as it liked along with its own
   * requests. It may name as many as it has (two per contact, and a few
   * that were replaced lately), a few times a day.
   */
  async function countCloses(me, ixs) {
    if (ixs.length === 0) return;
    const most = 2 * (await contactsOf(me)).length + 8;
    if (ixs.length > most) throw new HttpError(400, 'bad_request', 'More mailboxes than this account shares.');
    await countUp('close-count', me, stampPeriod(), ixs.length, CLOSE_ROUNDS_PER_PERIOD * most,
      () => new HttpError(429, 'too_many', 'That was done too often today. Try again tomorrow.'));
  }
  // After a key change was refused because a contact had just left a new
  // secret (see /identity/rotate), nobody may leave that account another for
  // a minute: the device reads its list again and its next try goes through.
  const holdIx = (id) => vault.index('handover-hold', id);
  async function holdHandovers(id) {
    const ix = holdIx(id);
    const sealed = sealMark(ix, { until: now() + HANDOVER_HOLD_MS });
    const row = await backend.getMark(ix);
    if (row) await backend.updateMark(ix, sealed, row.sealed);
    else await backend.insertMark({ ix, sealed }).catch((e) => { if (e.code !== 'conflict') throw e; });
  }
  const handoversHeld = async (id) => { const row = await backend.getMark(holdIx(id)); return Boolean(row && openMark(row)?.until > now()); };

  /** What a mailbox's holder is told about one message in it. Never anything of what it says. */
  const dropSummary = (d) => ({
    drop_id: d.id,
    status: dropStatus(d),
    stored: Boolean(d.body), // (false: started, and not handed in yet)
    created_at: d.created_at,
    expires_at: d.expires_at,
    opened_at: d.opened_at,
    burn_deadline: d.burn_deadline,
    burned_at: d.burned_at,
    burn_method: d.burn_method,
    fingerprint: d.fingerprint,
  });

  // ---- routes --------------------------------------------------------------

  const routes = {
    async '/enroll'(req, route, bodyText, body) {
      const { codename, sig, fields } = readAuth(req, route, bodyText);
      const { invite, enc_pub, sig_pub, kem_pub } = body;
      if (body.codename !== codename) throw new HttpError(400, 'bad_request', 'Codename mismatch.');
      // A passkey account says which passkey its server-checked PIN belongs to, and which epoch its keys were made with.
      const pin = pinMark(body);
      // Reject malformed and degenerate keys (small-order points would let anyone sign as this codename).
      if (!isSoundEncPub(enc_pub) || !isSoundSigPub(sig_pub)) throw new HttpError(400, 'bad_request', 'Malformed public keys.');
      // Every account has a post-quantum key from the start. An app from before they existed sends none: it is told to reload.
      if (!isSoundKemPub(kem_pub)) throw new HttpError(400, 'needs_update', OUT_OF_DATE);
      // And the key of its contact list, locked for its own keys (see "the contact list" in core/crypto.js).
      const { book_key } = body;
      if (!isSoundBookKey(book_key)) throw new HttpError(400, 'needs_update', OUT_OF_DATE);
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
      const record = (kind, role, depth) => ({ codename, kind, role, depth, enc_pub, sig_pub, kem_pub, pin, book_key });

      if (founder && sameSecret(invite, founder)) {
        useOnce(sig);
        if (await backend.operativeByIndex(codenameIx)) throw badInvite; // only possible once a chief exists
        const rec = record('human', 'admin', 0);
        try {
          await backend.insertOperative({ id: founderId, codename_ix: codenameIx, sealed: sealOperative(founderId, rec) });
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
      const id = accountIdFor(inviteIx);
      // A handler's commission can only come from the chief; anything else makes a contact.
      const owner = await operativeById(row.owner);
      if (!recruits(owner)) throw badInvite;
      const commission = inv.grant === 'handler' && owner.role === 'admin';
      const depth = depthOf(owner) + 1;
      const rec = commission ? record('human', 'handler', depth) : record(inv.kind === 'agent' ? 'agent' : 'human', 'operative', depth);
      try {
        await backend.insertOperative({ id, codename_ix: codenameIx, sealed: sealOperative(id, rec) });
      } catch (e) {
        // Lost a race for the codename. The invitation stays spent on purpose:
        // re-issuing it here would let a revoked invitation come back to life.
        if (e.code === 'conflict') throw taken;
        throw e;
      }
      try {
        const kept = cleanHint(inv.label); // (cleaned again: an invitation from before this rule may carry anything)
        const hint = kept ? { hint: kept } : {};
        await backend.insertChannel(row.owner, id, sealChannel(row.owner, id,
          commission ? { linked: false, sponsor: row.owner, ...hint } : { linked: true, by: row.owner, ...hint }));
        // Look again with the tie on file: if the recruiter was retired
        // meanwhile, or slipped past their number of places by racing
        // invitations against enrolments, this recruit does not stay.
        const still = await operativeById(row.owner);
        if (!recruits(still) || !(await backend.getChannel(row.owner, id))) throw badInvite;
        if (still.role !== 'admin' && (await circleSize(still)) > MAX_HANDLER_CIRCLE) throw badInvite;
      } catch (e) {
        // The enrolment is undone: this account, moments old, goes. Its row
        // has existed long enough for it to have invited or connected with
        // someone itself; they keep their accounts and lose only this tie.
        await removeAccount({ id, ...rec }).catch(() => backend.removeOperative(id).catch(() => {}));
        throw e;
      }
      return json(201, { codename, role: rec.role, kind: rec.kind });
    },

    // The station's part in a server-checked PIN. Not signed: whoever asks
    // has no keys yet. Body: `blinded` (the hidden PIN), `tag` (from the
    // passkey), and either `codename` (signing in, opening a message, changing
    // PIN) or `invite` with the `epoch` of the keys being made (setting up an
    // account that does not exist yet).
    // Answers always look the same: a stranger learns neither whether a
    // username exists nor whether an invitation is good.
    async '/pin/eval'(req, route, bodyText, body) {
      // A page on another site can only make a visitor's browser send this
      // content type after asking this station first, and it is never told yes.
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw badPin();
      const { blinded, tag } = pinRequest(body);

      if (body.invite !== undefined) {
        // Setting up: the answer is the one the account will get once it
        // exists, because its row id follows from the invitation. Nothing can
        // be guessed here yet (there are no keys to check a guess against), so
        // these are not charged. A used, cancelled or made-up invitation gets
        // an answer too, from a secret that belongs to no account.
        const { invite, epoch } = body;
        if (typeof invite !== 'string' || invite.length < 16 || invite.length > 128) throw badPin();
        if (typeof epoch !== 'string' || !EPOCH_RE.test(epoch)) throw badPin();
        const inviteIx = vault.index('invite', invite);
        let ref = `no-account\n${inviteIx}`;
        if (founder && sameSecret(invite, founder)) {
          // only until the station has its admin: afterwards the admin's PIN is tried by username, where tries are counted
          if ((await backend.operativesByIds([founderId])).length === 0) ref = founderId;
        } else {
          const row = await backend.inviteByIndex(inviteIx);
          let live = false;
          try { live = Boolean(row) && Date.parse(inviteOf(row).expires_at) > now(); } catch { /* not one this station sealed */ }
          if (live) ref = accountIdFor(inviteIx);
        }
        return json(200, { evaluated: pinAnswer(ref, tag, epoch, blinded) });
      }

      const codename = text(body.codename);
      if (!CODENAME_RE.test(codename)) throw badPin();
      const found = await operativeByCodename(codename);
      return pinTry(found && found.role !== 'retired' ? found : null, codename, tag, blinded);
    },

    // The same, asked by someone who is signed in: for the keys an account is
    // about to change to, with the `epoch` the device has just picked for
    // them. No keys are made from such an answer until a key change puts that
    // epoch on file, so there is nothing to guess and nothing to count; and
    // because the request is signed, strangers cannot stand in its way.
    // (Asked with the passkey and epoch already on file, it is a try at the
    // PIN in force like any other.)
    async '/pin/eval-own'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { blinded, tag } = pinRequest(body);
      const { epoch } = body;
      if (typeof epoch !== 'string' || !EPOCH_RE.test(epoch)) throw badPin();
      const mine = pinOnFile(me);
      if (mine && sameSecret(`${mine.tag}${mine.epoch}`, `${tag.slice(0, PIN_TAG_KEPT)}${epoch}`)) return pinTry(me, me.codename, tag, blinded);
      return json(200, { evaluated: pinAnswer(me.id, tag, epoch, blinded) });
    },

    async '/whoami'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText, { dormantOk: true });
      // A page or agent file from before messages moved to mailboxes would
      // show an empty list and say nothing: it is told to reload instead.
      if (body.gen !== GENERATION) throw new HttpError(409, 'needs_update', OUT_OF_DATE);
      // A deactivated account is told that, and nothing else: it has no contacts and no messages.
      if (dormant(me)) return json(200, { codename: me.codename, kind: me.kind, deactivated: true, server_time: iso(now()) });
      const [{ contacts, members }, bookRow] = await Promise.all([circleOf(me), backend.getBook(me.id)]);
      const inviter = recruits(me);
      // (a contact list this station cannot open is one somebody else put there: the account starts a new one)
      const blob = bookRow ? openBookRow(me.id, bookRow) : null;
      return json(200, {
        codename: me.codename,
        role: me.role,
        kind: me.kind,
        // the post-quantum key on file for this account (null: none yet, see /identity/kem); the app checks it against its own
        kem_pub: me.kem_pub ?? null,
        // The account's contact list and its key, both locked on its own
        // devices: the station keeps them and cannot read them. What is
        // waiting to be read is not listed here: the station does not know
        // which messages are this account's (see /box/list).
        book_key: me.book_key ?? null,
        book: bookRow ? { rev: bookRow.rev, blob } : null,
        can_invite: inviter,
        contacts: contacts.map((c) => ({
          codename: c.codename, kind: c.kind, enc_pub: c.enc_pub, sig_pub: c.sig_pub, kem_pub: c.kem_pub ?? null, invited_by_me: c.mine, ...(c.hint ? { hint: c.hint } : {}),
          handover: c.handover,
        })),
        // the chief sees which handlers they commissioned, and nothing of those handlers' own contacts
        ...(me.role === 'admin' ? { members: members.map((m) => ({ codename: m.codename, ...(m.hint ? { hint: m.hint } : {}) })) } : {}),
        ...(inviter && me.role !== 'admin' ? { circle: { max: MAX_HANDLER_CIRCLE, used: contacts.filter((c) => c.mine).length + (await pendingInvites(me)).length } } : {}),
        transport: carrier.name,
        server_time: iso(now()),
      });
    },

    // Nothing but a signature check. A device that was charged a try at the
    // PIN to make its keys gets the try back by signing any request with them
    // (see requireOperative); this is the one to send when no other is due.
    async '/account/ping'(req, route, bodyText) {
      await requireOperative(req, route, bodyText, { dormantOk: true });
      return json(200, { ok: true });
    },

    // An account from before contact lists puts the key of its list on file,
    // locked for its own keys (the station cannot use it). Once: after that
    // it changes hands only with the account's keys (/identity/rotate).
    // `replace` starts over with an empty list, for an account whose key on
    // file will not open with its keys any more (its contacts are still
    // tied to it here, and their ties are handed over again).
    async '/book/key'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { book_key } = body;
      if (!isSoundBookKey(book_key)) throw new HttpError(400, 'bad_request', 'Malformed contact list key.');
      const replace = body.replace === true;
      const busy = new HttpError(409, 'conflict', 'Your account changed while this request was in progress. Sign in again.');
      const [row] = await backend.operativesByIds([me.id]);
      const current = openOperative(row);
      if (!current || current.sig_pub !== me.sig_pub || current.enc_pub !== me.enc_pub) throw busy;
      if (current.role === 'retired') throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      if (current.book_key != null && !replace) throw new HttpError(409, 'conflict', 'This account already has a contact list.');
      const { id, phone_e164, created_at, ...record } = current;
      if (!(await backend.updateOperative(id, sealOperative(id, { ...record, book_key }), row.sealed))) throw busy;
      return json(200, { codename: me.codename, stored: true });
    },

    // Save the contact list: one block locked on the account's device, always
    // the same size. It replaces the version the device last saw (`rev`; 0:
    // none yet) and nothing else, so two devices cannot overwrite each other
    // unnoticed.
    async '/book/put'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { rev, blob } = body;
      if (!Number.isInteger(rev) || rev < 0 || rev > 2 ** 31 - 2 || !isSoundBookBlob(blob)) throw new HttpError(400, 'bad_request', 'Malformed contact list.');
      if (!(await backend.putBook(me.id, rev, vault.seal('book', me.id, { blob }, String(rev + 1))))) {
        throw new HttpError(409, 'book_changed', 'Your contact list was changed from another device. Try again.');
      }
      return json(200, { rev: rev + 1 });
    },

    // One of two contacts makes the secret their mailboxes come from (a
    // "tie") and leaves it here for the other, locked like a message for the
    // other's keys: the station passes it on and cannot open it. `mark` is a
    // short name for the tie (it says nothing about the tie or its
    // mailboxes) by which each side sees whether it already holds this one.
    // Either may leave a new one in place of the one they saw here; of two
    // left at once, the first stays and the other device takes it over.
    async '/contacts/handover'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const name = text(body.to).toLowerCase();
      const to = CODENAME_RE.test(name) ? await operativeByCodename(name) : null;
      const gone = new HttpError(404, 'no_such_contact', 'You have no contact with that username.');
      if (!to || to.id === me.id || to.role === 'retired' || dormant(to)) throw gone;
      const { sealed, mark } = body;
      if (!isSoundHandover(sealed) || typeof mark !== 'string' || !TIE_MARK_RE.test(mark)) throw new HttpError(400, 'bad_request', 'Malformed tie.');
      const row = await backend.getChannel(me.id, to.id);
      const info = channelInfo(row);
      if (info?.linked !== true) throw gone;
      // `over`: the mark of the tie this device saw held here (null: none).
      // If the other of the two has left one since, this one is refused, so
      // that both end up with the same tie whoever was first.
      const changed = new HttpError(409, 'conflict', 'That connection changed while this was in progress. Try again.');
      const over = body.over ?? null;
      if (over !== null && (typeof over !== 'string' || !TIE_MARK_RE.test(over))) throw new HttpError(400, 'bad_request', 'Malformed tie.');
      if ((info.handover?.mark ?? null) !== over) throw changed;
      if (await handoversHeld(to.id)) throw changed;
      // Leaving the first secret is free. Replacing the one that is held
      // makes the other side's device do work (and may cost it a stamp), so
      // each side may do it a few times a day.
      const period = stampPeriod();
      const counted = Object.fromEntries(Object.entries(info.swaps ?? {}).filter(([id, v]) => (id === me.id || id === to.id) && Array.isArray(v) && v[0] === period && Number.isInteger(v[1])));
      if (info.handover) {
        const mine = counted[me.id]?.[1] ?? 0;
        if (mine >= HANDOVER_SWAPS_PER_PERIOD) throw new HttpError(429, 'too_many', 'The secret you share with this contact was renewed too often today. Try again tomorrow.');
        counted[me.id] = [period, mine + 1];
      }
      const { swaps: _old, ...rest } = info;
      const next = sealChannel(me.id, to.id, { ...rest, handover: { from: me.id, mark, sealed }, ...(Object.keys(counted).length ? { swaps: counted } : {}) });
      if (!(await backend.updateChannel(me.id, to.id, next, row.sealed))) throw changed;
      return json(200, { to: to.codename, stored: true });
    },

    // Collect stamps (see "stamps" in core/crypto.js). The account is known
    // here, and counted; what it is given is worked out on hidden values, so
    // a stamp handed in later cannot be traced to it.
    async '/stamps/issue'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const period = stampPeriod();
      // (an account that has had its day's stamps is told before any work is done for it)
      const row = await backend.getMark(vault.index('stamp-count', `${period}\n${me.id}`));
      if (row && !(openMark(row)?.n < MAX_STAMPS_PER_PERIOD)) throw tooManyStamps();
      let answer;
      // (worked out before it is counted: a malformed request costs no stamps)
      try { answer = stampIssue(stampKeyOf(period), body.blinded); } catch { throw new HttpError(400, 'bad_request', 'Malformed stamp request.'); }
      await countStamps(me, period, answer.evaluated.length);
      return json(200, { period, ...answer });
    },

    async '/invites/create'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (!recruits(me)) throw new HttpError(403, 'forbidden', 'This account cannot invite people.');
      // 'contact': the recruit can exchange drops with whoever invited them.
      // 'handler': chief only; the recruit gets a circle of their own instead.
      const grant = body.grant === 'handler' ? 'handler' : 'contact';
      if (grant === 'handler' && me.role !== 'admin') throw new HttpError(403, 'forbidden', 'Only the admin can invite an organizer.');
      const kind = grant === 'contact' && body.kind === 'agent' ? 'agent' : 'human';
      // The inviter's hint about whom this is for. It stays with the invitation and then with the tie it makes.
      const label = cleanHint(body.label);
      const full = async (extra) => {
        const open = (await pendingInvites(me)).length + extra;
        if (open > MAX_PENDING_INVITES) return new HttpError(429, 'too_many', 'Too many open invitations. Cancel one first.');
        // (an organizer invited by the admin is not a contact, and does not count)
        if (grant === 'contact' && open + (await contactsOf(me)).length > MAX_CONTACTS) {
          return new HttpError(429, 'contacts_full', `An account can have ${MAX_CONTACTS} contacts. Delete a connection first.`);
        }
        if (me.role !== 'admin' && open + (await contactsOf(me)).filter((c) => c.mine).length > MAX_HANDLER_CIRCLE) {
          return new HttpError(429, 'circle_full', `This account can invite ${MAX_HANDLER_CIRCLE} people, open invitations included.`);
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

    // Whether an invitation can still be used: asked by the sign-up screen as
    // soon as it opens, so nobody fills in a form for a link that is dead.
    // Not signed (whoever asks has no account yet). Only someone who holds
    // the code can ask about it (it is 144 random bits). Nothing is counted,
    // changed or stored, so whoever has seen the link can watch for free
    // whether it was used yet; they could as well use it themselves.
    async '/invites/check'(req, route, bodyText, body) {
      // (a page on another site cannot make a visitor's browser send this content type unasked)
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const dead = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
      const { invite } = body;
      if (typeof invite !== 'string' || invite.length < 16 || invite.length > 128) throw dead;
      if (founder && sameSecret(invite, founder)) {
        if ((await backend.operativesByIds([founderId])).length > 0) throw dead; // the station already has its admin
        return json(200, { valid: true });
      }
      const row = await backend.inviteByIndex(vault.index('invite', invite));
      let inv = null;
      try { inv = row ? inviteOf(row) : null; } catch { /* not one this station sealed */ }
      if (!inv || Date.parse(inv.expires_at) <= now()) throw dead;
      return json(200, { valid: true, expires_at: inv.expires_at });
    },

    async '/invites/list'(req, route, bodyText) {
      const me = await requireOperative(req, route, bodyText);
      return json(200, { invites: await pendingInvites(me) });
    },

    async '/invites/revoke'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const id = text(body.id);
      if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) throw new HttpError(400, 'bad_request', 'Malformed invitation id.');
      // One conditional delete; the answer says whether an invitation really went away.
      return json(200, { revoked: await backend.removeInvite(id, me.id) });
    },

    // Delete your connection with one contact. Either of the two may do it,
    // whoever invited whom. Both accounts stay, and so do everyone else's
    // connections: only the tie between these two goes, with every message
    // that went either way between them. An AI agent talks only to whoever
    // set it up, so deleting that connection deletes the agent's account.
    // To connect again, one of the two sends the other a new invitation.
    async '/contacts/remove'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent cannot delete its connection. The person who set it up can.');
      const name = text(body.codename).toLowerCase();
      const target = CODENAME_RE.test(name) ? await operativeByCodename(name) : null;
      const tie = target && target.id !== me.id ? await backend.getChannel(me.id, target.id) : null;
      const info = channelInfo(tie);
      const gone = new HttpError(404, 'no_such_contact', 'You have no contact with that username.');
      if (!info || (info.linked !== true && info.sponsor !== me.id)) throw gone;
      // The mailboxes the two share, named by the device that asks (the
      // station cannot tell which they are): closed and emptied in this same
      // step, before the connection goes, so nothing can be left in them.
      const close = boxesToClose(route, body);
      await countCloses(me, close);
      await emptyBoxes(close, 'gone');
      let deleted = false;
      if (info.linked === true) {
        if (target.kind === 'agent' || target.role === 'retired') {
          // (a retired account is one whose deletion failed half way: this finishes it, for that account alone)
          await removeAccount(target);
          deleted = true;
        } else {
          // The tie goes, and with it the copy of the pair's secret that was
          // waiting here for either of them.
          await backend.removeChannel(me.id, target.id);
        }
      } else {
        // The admin takes an organizer off their list. The organizer's account and contacts are untouched.
        await backend.removeChannel(me.id, target.id);
      }
      return json(200, { removed: target.codename, account_deleted: deleted });
    },

    // Who an invitation is from, asked by an account that already exists
    // before it connects (see /invites/accept). Changes nothing.
    async '/invites/open'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { inv, owner } = await inviteForMember(me, body);
      return json(200, { from: owner.codename, expires_at: inv.expires_at });
    },

    // An account that already exists uses an invitation to connect with
    // whoever sent it: this is how two people find each other again after a
    // connection was deleted or an account was deactivated. The invitation is
    // spent exactly as when a new account is made with it.
    async '/invites/accept'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { ix, owner, bad } = await inviteForMember(me, body);
      // (its own open invitations count: each is a contact as soon as it is used)
      if ((await contactsOf(me)).length + (await pendingInvites(me)).filter((i) => i.grant !== 'handler').length >= MAX_CONTACTS) {
        throw new HttpError(429, 'contacts_full', `An account can have ${MAX_CONTACTS} contacts, counting its open invitations. Delete a connection or an invitation first.`);
      }
      const row = await backend.takeInvite(ix); // atomic: exactly one account can claim it
      if (!row || row.owner !== owner.id) throw bad;
      let inv;
      try { inv = inviteOf(row); } catch { throw bad; }
      if (Date.parse(inv.expires_at) <= now() || inv.kind === 'agent' || inv.grant === 'handler') throw bad;
      const kept = cleanHint(inv.label);
      // (Looked at again first: if the other side used an invitation of ours
      // in this same moment the tie is already there.)
      if (await backend.getChannel(owner.id, me.id)) throw new HttpError(409, 'already_connected', `You and ${owner.codename} are already connected.`);
      try {
        await backend.insertChannel(owner.id, me.id, sealChannel(owner.id, me.id,
          { linked: true, by: owner.id, ...(kept ? { hint: kept } : {}) }));
      } catch (e) {
        if (e.code === 'conflict') throw new HttpError(409, 'already_connected', `You and ${owner.codename} are already connected.`);
        throw e;
      }
      // Look at both accounts again with the tie on file: if either was
      // deactivated or removed meanwhile, or the inviter slipped past their
      // number of places, the tie does not stay.
      const [still, meNow] = await Promise.all([operativeById(owner.id), operativeById(me.id)]);
      const sound = recruits(still) && meNow && meNow.role !== 'retired' && !dormant(meNow)
        && (still.role === 'admin' || (await circleSize(still)) <= MAX_HANDLER_CIRCLE);
      if (!sound) {
        await backend.removeChannel(owner.id, me.id);
        throw bad;
      }
      return json(200, { connected: owner.codename });
    },

    // Deactivate your own account. It disappears from every contact list, its
    // open invitations, the AI agents it set up and every message to or from
    // it are deleted, and nobody else's account or connections are touched.
    // The username and keys stay, so the same person can sign in later and
    // reactivate; they then need new invitations to connect with anyone.
    // (Asking again finishes a deactivation that failed half way.)
    async '/account/deactivate'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText, { dormantOk: true });
      if (me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent cannot deactivate itself. The person who set it up can delete it.');
      // (the mailboxes shared with its contacts, named by the device: closed and emptied first, in this same step)
      const close = boxesToClose(route, body);
      await countCloses(me, close);
      await emptyBoxes(close, 'gone');
      await setDormant(me.id, true);
      await clearOut(me);
      return json(200, { codename: me.codename, deactivated: true });
    },

    async '/account/reactivate'(req, route, bodyText) {
      const me = await requireOperative(req, route, bodyText, { dormantOk: true });
      if (dormant(me)) {
        await clearOut(me); // (nothing left over from a deactivation that failed half way comes back with the account)
        await setDormant(me.id, false);
      }
      return json(200, { codename: me.codename, reactivated: true });
    },

    // Replace this operative's keys (moving to a passkey, changing a PIN).
    // Signed with the current key like any request, and carrying a proof made
    // with the new one, and the key of the contact list locked again for the
    // new keys (it goes on file in the same step as they do, so the list is
    // never left locked for keys the account no longer has).
    //
    // Whoever held the old keys could read the contact list, and with it work
    // every mailbox the account shares. So the request names those mailboxes
    // (`close`, each proved with its own key: the station cannot tell which
    // they are), and they are closed here before the keys change: what was
    // waiting in them was encrypted for the old keys and is destroyed, and
    // nothing can be put in them again. `ties` lists the marks of the shared
    // secrets the device knows. If a contact has left one here that is not
    // among them, its mailboxes would stay open: the change is refused and
    // the device looks again first.
    async '/identity/rotate'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { enc_pub, sig_pub, kem_pub, proof } = body;
      const ts = text(body.ts);
      if (!isSoundEncPub(enc_pub) || !isSoundSigPub(sig_pub)) throw new HttpError(400, 'bad_request', 'Malformed public keys.');
      if (!isSoundKemPub(kem_pub)) throw new HttpError(400, 'needs_update', OUT_OF_DATE);
      const { book_key } = body;
      if (!isSoundBookKey(book_key)) throw new HttpError(400, 'needs_update', OUT_OF_DATE);
      // New keys from a passkey and a server-checked PIN come with that passkey's tag and their epoch; any others come without.
      const pin = pinMark(body);
      if (enc_pub === me.enc_pub || sig_pub === me.sig_pub || kem_pub === me.kem_pub) throw new HttpError(400, 'bad_request', 'The new keys must differ from the current ones.');
      const held = body.ties ?? [];
      if (!Array.isArray(held) || held.length > 2 * MAX_CONTACTS || held.some((m) => typeof m !== 'string' || !TIE_MARK_RE.test(m))) throw new HttpError(400, 'bad_request', 'Malformed list of ties.');
      const age = now() - Number(ts);
      const fresh = /^\d{10,16}$/.test(ts) && age <= CLOCK_PAST_MS && age >= -CLOCK_FUTURE_MS;
      if (!fresh || typeof proof !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof)
        || !verifyRotation({ station: stationId, codename: me.codename, enc_pub, sig_pub, kem_pub, ts }, proof)) {
        throw new HttpError(400, 'bad_proof', 'The new key did not prove itself.');
      }
      // Swap the record only if it is still the one this request was checked
      // against: two key changes racing each other cannot both succeed.
      const busy = new HttpError(409, 'conflict', 'Your keys changed while this request was in progress. Sign in again.');
      const [row] = await backend.operativesByIds([me.id]);
      const current = openOperative(row);
      if (!current || current.sig_pub !== me.sig_pub || current.enc_pub !== me.enc_pub) throw busy;
      // new keys always come with a value of their own (see "server-checked PIN")
      if (pin !== undefined && current.pin === pin) throw new HttpError(400, 'bad_request', 'New keys need a new epoch.');
      // removed while this request was on its way: the record stays as removal left it
      if (current.role === 'retired') throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      const close = boxesToClose(route, body);
      for (const c of await contactsOf(me)) {
        if (c.handover && c.role !== 'retired' && !held.includes(c.handover.mark)) {
          await holdHandovers(me.id);
          throw new HttpError(409, 'ties_changed', `${c.codename} left a new shared secret while this was in progress. Try again.`, { contact: c.codename });
        }
      }
      await countCloses(me, close);
      const destroyed = await emptyBoxes(close, 'keys_changed');
      // (fields from older records that nothing reads are dropped here, which keeps every record the same sealed length)
      const { id, phone_e164, created_at, pin: oldPin, ...record } = current;
      if (!(await backend.updateOperative(id, sealOperative(id, { ...record, enc_pub, sig_pub, kem_pub, pin, book_key }), row.sealed))) throw busy;
      return json(200, { codename: me.codename, rotated: true, destroyed });
    },

    // An account from before post-quantum keys puts its own on file, once.
    // The key comes from the same PIN or passphrase as the account's other
    // two, which stay as they are; from then on it changes only together
    // with them (/identity/rotate).
    async '/identity/kem'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { kem_pub } = body;
      if (!isSoundKemPub(kem_pub)) throw new HttpError(400, 'bad_request', 'Malformed public key.');
      if (me.kem_pub != null) {
        if (me.kem_pub === kem_pub) return json(200, { codename: me.codename, stored: true }); // (asked twice: the same answer)
        throw new HttpError(409, 'conflict', 'This account already has a post-quantum key. It changes only with the other keys.');
      }
      const busy = new HttpError(409, 'conflict', 'Your keys changed while this request was in progress. Sign in again.');
      const [row] = await backend.operativesByIds([me.id]);
      const current = openOperative(row);
      if (!current || current.sig_pub !== me.sig_pub || current.enc_pub !== me.enc_pub || current.kem_pub != null) throw busy;
      if (current.role === 'retired') throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      const { id, phone_e164, created_at, ...record } = current;
      if (!(await backend.updateOperative(id, sealOperative(id, { ...record, kem_pub }), row.sealed))) throw busy;
      return json(200, { codename: me.codename, stored: true });
    },

    // ---- messages ----
    //
    // Every route below is signed with a mailbox's key, not an account's
    // (see requireBox): the station learns that the holder of a mailbox is
    // asking, and files and finds messages under that mailbox alone. Who the
    // two people are, it is not told and cannot work out from what it keeps.

    // Start a message: the station makes its id and its half of the key. It
    // costs a stamp, which says an account in good standing is sending and
    // not which one.
    async '/box/create'(req, route, bodyText, body) {
      const box = requireBox(req, route, bodyText);
      const ttl = body.ttl_seconds == null ? DEFAULT_TTL_S : body.ttl_seconds;
      if (!Number.isInteger(ttl) || ttl < MIN_TTL_S || ttl > MAX_TTL_S) {
        throw new HttpError(400, 'bad_request', `ttl_seconds must be a whole number between ${MIN_TTL_S} and ${MAX_TTL_S}.`);
      }
      const stamp = stampOf(body);
      const overCap = (inBox, extra) => {
        if (inBox.filter((d) => !d.burned_at).length + extra > MAX_LIVE_DROPS) {
          return new HttpError(429, 'too_many', 'Too many unread messages on their way to this contact. Wait until some have been read or have expired, then try again.');
        }
        if (inBox.length + extra > MAX_TRACKED_DROPS) {
          return new HttpError(429, 'too_many', 'You have sent this contact as many messages as this app keeps track of in a day. Try again tomorrow.');
        }
        return null;
      };
      const inBox = async () => settleRows(await backend.dropsByBoxes([box]));
      // (looked at before the stamp is used up: a refusal costs nothing)
      if (await boxClosed(box)) throw closedError();
      const before = overCap(await inBox(), 1);
      if (before) throw before;
      await spendStamp(stamp);
      const id = randomId(10);
      const fragment = b64u(randomBytes(32));
      const record = {
        id, fragment, fingerprint: fragmentFingerprint(fragment), body: null,
        created_at: iso(now()), expires_at: iso(now() + ttl * 1000),
        opened_at: null, burn_deadline: null, burned_at: null, burn_method: null,
      };
      const row = { id_ix: dropIx(id), box, rev: 0 };
      await backend.insertDrop({ ...row, sealed: sealDropRow(row, record) });
      // Count again with this drop on file: parallel requests cannot slip past the caps together.
      // ... and look again whether the mailbox was closed meanwhile: a
      // message started while it was being emptied does not stay behind.
      const after = (await boxClosed(box)) ? closedError() : overCap(await inBox(), 0);
      if (after) {
        await backend.removeDrop(row.id_ix, 0);
        throw after;
      }
      return json(201, { drop_id: id, fragment, expires_at: record.expires_at });
    },

    // The sender hands in the encrypted message, made on their device with
    // the fragment from /box/create. It waits here for its reader. The
    // station cannot read it (it has no private key of either person) and
    // cannot check it: a message that is not what it claims fails to open on
    // the reader's device. Handed in once, never replaced.
    async '/box/deposit'(req, route, bodyText, body) {
      const box = requireBox(req, route, bodyText);
      const id = requireDropId(body);
      const ix = dropIx(id);
      const missing = new HttpError(404, 'not_found', 'No such unread message.');
      const row = await backend.getDrop(ix);
      if (!row || row.box !== box) throw missing;
      const { envelope } = body;
      const prefix = `${ENVELOPE_PREFIX}.${id}.`;
      if (typeof envelope !== 'string' || !envelope.startsWith(prefix)
        || envelope.length < prefix.length + MIN_ENVELOPE_BODY || envelope.length > prefix.length + MAX_ENVELOPE_BODY
        || !/^[A-Za-z0-9_-]+$/.test(envelope.slice(prefix.length))) {
        throw new HttpError(400, 'bad_request', 'Malformed message.');
      }
      const drop = await mutateDrop(ix, (d) => (d.burned_at || d.opened_at || d.body ? d : { ...d, body: envelope }));
      if (!drop || drop.box !== box || drop.burned_at) throw missing;
      if (drop.body !== envelope) throw new HttpError(409, 'already_stored', 'That message was already sent.');
      return json(200, { drop_id: id, stored: true, expires_at: drop.expires_at });
    },

    async '/box/open'(req, route, bodyText, body) {
      const box = requireBox(req, route, bodyText);
      const id = requireDropId(body);
      const ix = dropIx(id);
      // Same answer for "does not exist" and "not in this mailbox": no probing other people's messages.
      const missing = new HttpError(404, 'not_found', 'No message with that id is waiting here. It may already be deleted.');
      const peek = await backend.getDrop(ix);
      if (!peek || peek.box !== box) throw missing;
      // Opening starts the delete timer and tells the sender it was read, so
      // nothing is opened for a page or agent file that says nothing about
      // being able to read it.
      if (body.format !== ENVELOPE_PREFIX) throw new HttpError(409, 'needs_update', OUT_OF_DATE);
      // (a message its sender has not handed in yet is not there to open, and no clock starts for it)
      const drop = await mutateDrop(ix, (d) => (d.burned_at || d.opened_at || !d.body
        ? d
        : { ...d, opened_at: iso(now()), burn_deadline: iso(now() + BURN_AFTER_OPEN_MS) }));
      if (!drop || drop.box !== box) throw missing;
      if (!drop.burned_at && !drop.body) throw missing;
      if (drop.burned_at || !drop.fragment) {
        throw new HttpError(410, 'burned', 'That message has been deleted and can never be opened again.', {
          burned_at: drop.burned_at, burn_method: drop.burn_method,
        });
      }
      return json(200, {
        drop_id: id,
        fragment: drop.fragment,
        envelope: drop.body,
        sent_at: drop.created_at,
        opened_at: drop.opened_at,
        burn_deadline: drop.burn_deadline,
      });
    },

    // Delete a message, as its reader (burn) or as its sender (recall). Both
    // hold the mailbox, so the station takes the asker's word for which they
    // are: it only decides what the other is told about how the message went.
    async '/box/burn'(req, route, bodyText, body) {
      return destroy(requireBox(req, route, bodyText), body, 'burned_by_recipient');
    },
    async '/box/recall'(req, route, bodyText, body) {
      return destroy(requireBox(req, route, bodyText), body, 'recalled_by_sender');
    },

    // What is in a set of mailboxes: for each, every message with its times
    // and state, never anything of what it says. This is how an account sees
    // what is waiting for it and how its own messages fared, without saying
    // who it is. One signature per mailbox, all over the same few lines; the
    // body carries them (a request has room for one signature in its headers).
    async '/box/list'(req, route, bodyText, body) {
      const ixs = requireBoxes(route, body);
      const drops = await settleRows(await backend.dropsByBoxes(ixs));
      return json(200, {
        // (in the order asked; a started message that was never handed in is not shown once its time is up)
        boxes: ixs.map((ix) => drops.filter((d) => d.box === ix).sort((a, b) => a.created_at.localeCompare(b.created_at)).map(dropSummary)),
        server_time: iso(now()),
      });
    },

    // Take a deleted message off the list (its sender does, once they have seen how it went).
    async '/box/shred'(req, route, bodyText, body) {
      const box = requireBox(req, route, bodyText);
      const ix = dropIx(requireDropId(body));
      const row = await backend.getDrop(ix);
      if (!row || row.box !== box) throw new HttpError(404, 'not_found', 'No such sent message.');
      const drop = await mutateDrop(ix);
      if (drop && !drop.burned_at) {
        throw new HttpError(409, 'not_burned', 'Only a deleted message can be removed from the list. Delete it first.');
      }
      if (drop) await backend.removeDrop(ix, drop.rev);
      return json(200, { shredded: true });
    },

    // Empty a mailbox, for good: it is closed with this, and the two make a
    // new one. `keys_changed`: one of the two has new keys, so what is
    // waiting can never be opened; each message is destroyed and its sender
    // still sees how it went. `gone`: the connection is being deleted or an
    // account deactivated, and nothing of the mailbox is kept.
    async '/box/clear'(req, route, bodyText, body) {
      if (body.how !== 'gone' && body.how !== 'keys_changed') throw new HttpError(400, 'bad_request', 'Say how: keys_changed or gone.');
      const ixs = requireBoxes(route, body, `${body.how}\n`, MAX_BOXES_PER_CLEAR);
      // Closing leaves a note per mailbox, and anyone can make up a mailbox:
      // so it costs a stamp, which only an account can get, a few a day, and
      // a stamp closes only a few.
      await spendStamp(stampOf(body));
      const destroyed = await emptyBoxes(ixs, body.how);
      return json(200, { cleared: true, ...(body.how === 'keys_changed' ? { destroyed } : {}) });
    },
  };

  // Routes from before messages moved to mailboxes: a page or agent file that
  // still asks for them is told to reload.
  for (const old of ['/drops/create', '/drops/deposit', '/drops/open', '/drops/burn', '/drops/recall', '/receipts', '/receipts/shred', '/transport/send']) {
    routes[old] = async () => { throw new HttpError(409, 'needs_update', OUT_OF_DATE); };
  }

  async function destroy(box, body, method) {
    const id = requireDropId(body);
    const ix = dropIx(id);
    const row = await backend.getDrop(ix);
    if (!row || row.box !== box) throw new HttpError(404, 'not_found', 'No such message.');
    const drop = await mutateDrop(ix, (d) => (d.burned_at
      ? d
      : ash(d, iso(now()), method)));
    if (!drop) throw new HttpError(404, 'not_found', 'No such message.');
    return json(200, {
      drop_id: id,
      burned_at: drop.burned_at,
      burn_method: drop.burn_method,
      opened_at: drop.opened_at,
      fingerprint: drop.fingerprint,
    });
  }

  /** One request to one route, whichever way it arrived. Always resolves to a response. */
  async function answer(req, route) {
    try {
      if (!vault) throw new HttpError(503, 'not_configured', 'This service has no master key yet.');
      if (req.method !== 'POST') throw new HttpError(405, 'method_not_allowed', 'Use POST.');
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
          ok: Boolean(vault), service: 'd3dr0p', api: 'v1', station: stationId, relay: relayKey, transport: carrier.name, time: iso(now()),
          // the key this period's stamps are made with: a device checks its stamps against it (see "stamps" in core/crypto.js)
          stamps: vault ? { period: stampPeriod(), key: stampKeyOf(stampPeriod()).publicKey } : null,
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
      if (route === '/sealed') {
        // A request wrapped for this server, so that whatever passed it on
        // could read neither it nor the answer. Inside is an ordinary request
        // to one of the routes above; the answer, its status included, goes back wrapped.
        // Only as the kind of request a web page cannot make another site's
        // visitors send without that site being asked first (and it never is):
        // inside, nothing more is known about where a request came from.
        if (!/^application\/octet-stream\s*(;|$)/i.test(req.headers.get('content-type') ?? '')) {
          throw new HttpError(415, 'unsupported_media_type', 'Wrapped requests are sent as application/octet-stream.');
        }
        if (Number(req.headers.get('content-length') ?? 0) > MAX_SEALED) throw new HttpError(413, 'too_large', 'Request body too large.');
        let inner;
        try { inner = relayOpen(relayPriv, await readBytes(req, MAX_SEALED)); } catch (e) {
          if (e instanceof HttpError) throw e;
          throw new HttpError(400, 'bad_seal', 'This request was not wrapped for this server.');
        }
        // The same wrapped request is answered once (as far as one instance
        // can tell): whatever passes requests on gains nothing by sending one twice.
        forgetOld(seenSeals);
        if (seenSeals.has(inner.once)) throw new HttpError(409, 'seal_used', 'This request was already answered.');
        if (seenSeals.size < MAX_SEEN_SEALS) seenSeals.set(inner.once, now() + CLOCK_PAST_MS + CLOCK_FUTURE_MS);
        const res = await answer(new Request('http://sealed.invalid/v1/', {
          method: 'POST', headers: { ...inner.headers, 'content-type': 'application/json' }, body: inner.body,
        }), inner.route);
        return new Response(inner.seal(res.status, await res.text()), {
          status: 200,
          headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
        });
      }
      // Requests come wrapped, all of them. One that does not is from a page
      // or agent file from before 2026-12-09: it is told to reload.
      return json(409, { error: 'needs_update', message: OUT_OF_DATE });
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: e.code, message: e.message, ...e.extra });
      console.error('d3dr0p internal error:', e?.message ?? e);
      return json(500, { error: 'internal', message: 'The station is having trouble. Try again.' });
    }
  };
}
