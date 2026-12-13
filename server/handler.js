// D3Dr0p API. Runtime-agnostic: (Request) => Response, so the same code runs
// in the Supabase Edge Function (production) and the Node dev server (tests).
//
// What the server can know: codenames and public keys, and, per live drop, a
// random key fragment and the message as its sender's device encrypted it
// for its reader, filed under a mailbox it cannot connect with either of
// them (see "mailboxes" in core/crypto.js). It keeps no list of who is
// connected with whom: that is known to the two devices alone (see
// "connections" in core/crypto.js). It never receives a passphrase, a
// private key or a plaintext, so it cannot read what it holds. Everything it
// does keep is encrypted (again) by vault.js before it reaches the database.
import {
  CODENAME_RE, DROP_ID_RE, DECOY_SIG_PUB, verifyRequest, verifyRotation, isSoundEncPub, isSoundSigPub, isSoundKemPub, b64u, randomBytes,
  ENVELOPE_PREFIX, MIN_ENVELOPE_BODY, MAX_ENVELOPE_BODY,
  randomId, randomToken, sha256hex, fragmentFingerprint, unb64u, concat, pinEvaluate, relayOpen, relayPublic,
  GENERATION, isSoundBox, isSoundBookKey, isSoundBookBlob, isSoundHandover, TIE_MARK_RE, stampKey, stampIssue, stampParts, stampValid, MAX_STAMPS_AT_ONCE,
  isSoundCard, isSoundHello, inviteRefund, inviteMade, inviteGone, INVITE_REFUND_RE,
} from '../core/crypto.js';
import { createVault } from './vault.js';
import { getTransport } from './transports.js';

const MAX_BODY = 40 * 1024; // (the largest requests: a new account with its first contact list and its hello, about 37.5 KiB; a contact list on its own is about 32 KiB)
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
const OUT_OF_DATE = 'This copy of the app is out of date. Close the page and open D3Dr0p again (an AI agent: download d3dr0p.mjs again), then retry.';
// Likewise every account: with its post-quantum key on file or not yet,
// active or being removed.
const OPERATIVE_RECORD_BYTES = 3072;
// And every note that holds an invitation, an account's count of invitations
// or what waits at a meeting place: open or used, with a hello in it or
// without, few invitations out or many. (The largest, a used invitation, is
// about 2800 bytes.)
const NOTE_RECORD_BYTES = 3072;
const MAX_TRACKED_DROPS = 60; // per mailbox, including burn receipts awaiting their 24h purge
// Stamps (see "stamps" in core/crypto.js): the station's stamp key changes
// every period, a stamp is good in its own period and the next, and an
// account can collect this many per period.
const STAMP_PERIOD_MS = 24 * 3600 * 1000;
const MAX_STAMPS_PER_PERIOD = 240;
const BOX_CLOSED_MS = 90 * 24 * 3600 * 1000; // how long a mailbox that was emptied for good stays closed (far longer than anything could wait in it, or a device could go without looking at its contacts)
const MAX_BOXES_PER_CLEAR = 8; // mailboxes one stamp closes (/box/clear)
const CLOSE_ROUNDS_PER_PERIOD = 6; // how many times a day an account may close all the mailboxes it shares along with a request of its own (a key change, say)
const MEET_SWAPS_PER_PERIOD = 12; // how many times a day the secret two contacts share may be replaced at their meeting place
const MEET_MS = 365 * 24 * 3600 * 1000; // how long a secret left at a meeting place waits for the other of the two
// (a record of a connection from before 2026-12-11, kept until both devices have it in their own lists)
const CHANNEL_RECORD_BYTES = 3072;
const MAX_INVITES_PER_PERIOD = 30; // invitations one account may make in a day (each lets its holder ask ten times whether a username is taken)
const MAX_PENDING_INVITES = 10; // invitations one account may have out at a time (used ones count until its device has collected them)
// How many new accounts one account (other than the admin) may bring in, in
// all. An invitation takes a place when it is made and gives it back if it
// expires or is cancelled, or is used by someone who already had an account;
// an AI agent gives its place back when it is deleted. The station cannot
// tell whether two people are still connected, so a person who joined keeps
// their inviter's place for good.
const MAX_HANDLER_CIRCLE = 3;
const INVITE_SHUT_MS = 24 * 3600 * 1000; // how long the code of an invitation that was taken off the books stays taken (nothing can be made under it meanwhile)
const COUNTS_UNTIL = Date.UTC(2100, 0, 1); // an account's count of invitations is kept for good
// An invitation's note stays until its inviter's device closes it, used or not, however long that takes: it holds the only copy of a hello, and
// while it is there nobody else can file that code (whoever was sent the link could, and the inviter's count would never get its place back).
const COUNTS_KEPT_MS = 20 * 365 * 24 * 3600 * 1000;
const MAX_CONTACTS = 50; // contacts one account may have (its own device keeps to this; the station sees only how many mailboxes a request names)
const MAX_BOXES_AT_ONCE = 2 * MAX_CONTACTS + 8; // mailboxes one request may name: two per contact, and a few that were replaced lately
const MAX_CARDS_AT_ONCE = MAX_CONTACTS + 14; // cards looked up with one request: every contact, and whoever sent the invitations being used
const MAX_INVITES_AT_ONCE = 2 * MAX_PENDING_INVITES;
const INVITE_CODE_RE = /^[A-Za-z0-9_-]{24}$/;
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
  // (`salt`: a value the station picked for that invitation, so that a code
  // used a second time never leads to the same row id.)
  const accountIdFor = (inviteIx, salt) => vault.rowId('operative-invited', `${inviteIx}\n${salt}`);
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
  // An account's card: the address its public keys are handed out under (see "connections" in core/crypto.js).
  const cardIx = (card) => vault.index('card', card);

  // ---- connections from before 2026-12-11 -----------------------------------
  //
  // Until then the station kept a record of every connection (the channels
  // table). Each is handed to the two devices it belongs to, which keep it in
  // their own contact lists from then on, and is deleted here once both have
  // it. Nothing new is ever written to that table.
  const channelKey = (a, b) => [a, b].sort().join('|');
  // A record is one of two things, told apart only inside it: a link between
  // two contacts ({ linked: true, by: <id of the one who invited the other> }),
  // or the admin's note of an organizer they appointed ({ sponsor: <admin id> }).
  function channelInfo(row) {
    try { return row ? vault.open('channel', channelKey(row.a, row.b), row.sealed) : null; } catch { return null; }
  }
  const byCodename = (a, b) => a.codename.localeCompare(b.codename);
  /**
   * An account that was deactivated before 2026-12-13, when accounts could
   * still be switched off and on. Since then an account is deleted instead,
   * and these are deleted too: nobody can sign in to one, nobody is shown
   * one, and the first sweep after this server starts removes them.
   */
  const dormant = (op) => op?.off === true && op.role !== 'admin'; // (never the admin: nobody could make another)
  /** How many invitations lie between an account and the admin. Accounts from before this was recorded were at most two deep. */
  const depthOf = (op) => (Number.isInteger(op?.depth) ? op.depth : op?.role === 'admin' ? 0 : op?.role === 'handler' ? 1 : 2);
  /**
   * Every person in good standing may bring people in, down to a fixed depth.
   * AI agents and accounts being removed may not.
   */
  const recruits = (op) => !dormant(op) && (op?.role === 'admin'
    || ((op?.role === 'handler' || (op?.role === 'operative' && op?.kind === 'human')) && depthOf(op) < MAX_DEPTH));
  /** The role an account held before its removal began (never "retired" itself). */
  const roleBefore = (op) => (op?.role !== 'retired' ? op?.role : op.retired_from === 'operative' ? 'operative' : 'handler');
  /** Who invited whom across one old record: the id of the inviting end, or null. */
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
   * The old records this account's device has not taken over yet: contacts
   * (each with their card, once they have one; `mine` if this account
   * invited them; and the shared secret one of the two left here for the
   * other, if any), and organizers the admin appointed.
   */
  async function legacyOf(me, all = false) {
    const rows = await backend.channelsOf(me.id);
    if (rows.length === 0) return { contacts: [], members: [] };
    const otherId = (r) => (r.a === me.id ? r.b : r.a);
    const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
    const contacts = [];
    const members = [];
    for (const r of rows) {
      const other = ops.get(otherId(r));
      const info = channelInfo(r);
      if (!other || !info || other.role === 'retired' || dormant(other) || (!all && info.done?.[me.id] === true)) continue;
      // (the hint is the inviter's own note about whom they invited: nobody else is shown it)
      const hint = typeof info.hint === 'string' ? info.hint : undefined;
      if (info.linked === true) {
        const mine = inviterOf(r, me, other) === me.id;
        const h = info.handover;
        const handover = h && (h.from === me.id || h.from === other.id) ? { from: h.from === me.id ? me.codename : other.codename, mark: h.mark, sealed: h.sealed } : null;
        contacts.push({ id: other.id, codename: other.codename, kind: other.kind, card: other.card ?? null, enc_pub: other.enc_pub, sig_pub: other.sig_pub, kem_pub: other.kem_pub ?? null, mine, hint: mine ? hint : undefined, handover });
      } else if (info.sponsor === me.id) members.push({ id: other.id, codename: other.codename, card: other.card ?? null, hint });
    }
    return { contacts: contacts.sort(byCodename), members: members.sort(byCodename) };
  }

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
  /** The same, for the notes that are all one size (see NOTE_RECORD_BYTES). */
  const sealNote = (ix, record) => vault.seal('mark', ix, record, '', NOTE_RECORD_BYTES);
  const sealDropRow = (row, record) => vault.seal('drop', row.id_ix, record, dropBind(row), DROP_RECORD_BYTES);
  /** What is left of a message once it is deleted: when and how, and nothing that could open it. */
  const ash = (d, at, method) => ({ ...d, fragment: null, body: null, burned_at: at, burn_method: method });
  // An invitation is a note filed under the keyed index of its code. It says
  // what kind of account it makes and how deep in, and nothing about who
  // made it: its inviter proves it was theirs with a value only their device
  // has (`refund` is what that value is checked against). Once used, it
  // holds the hello its user left for the inviter, until the inviter's
  // device has collected it.
  const inviteIxOf = (code) => vault.index('invite', code);
  const inviteAt = async (ix) => {
    const row = await backend.getMark(ix);
    const inv = row ? openMark(row) : null;
    return inv && typeof inv.refund === 'string' && inv.until > now() ? { row, inv } : null;
  };
  const inviteLive = (inv) => !inv.used && !inv.closed && !inv.pending && typeof inv.salt === 'string' && Date.parse(inv.expires_at) > now();
  /**
   * What an invitation's note keeps of the value its inviter's count goes by
   * (`made`): the two are told to the station together, and from then on
   * only a request that shows both is taken for the inviter's. It matches
   * nothing in any account's count.
   */
  const madeCheck = (made) => vault.index('invite-check', made).slice(0, 22);
  const inviteOf = (inv, refund, check) => sameSecret(inv.refund, refund) && typeof inv.check === 'string' && sameSecret(inv.check, check);
  /**
   * What stays under an invitation's code once it is off the books: nothing
   * of the invitation, only that the code is taken, and whether a new account
   * joined with it. For a day; for good if one did, so that its place is
   * counted whenever its inviter comes to close it, whoever closed it first.
   */
  const shutNote = (refund, check, joined = false) => ({ refund, check, closed: true, shut: true, ...(joined ? { joined: true } : {}), until: joined ? COUNTS_UNTIL : now() + INVITE_SHUT_MS }); // (for good: the same time for every one, so it says nothing about when)
  /** File a note where there is none (or only one that has run out). Resolves to whether it went on file. */
  async function putNote(ix, sealed) {
    try { await backend.insertMark({ ix, sealed }); return true; } catch (e) { if (e.code !== 'conflict') throw e; }
    const row = await backend.getMark(ix);
    const old = row ? openMark(row) : null;
    return Boolean(row) && !(old?.until > now()) && backend.updateMark(ix, sealed, row.sealed);
  }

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

  let dormantGone = false;
  async function sweepAll() {
    await settleRows(await backend.allDrops());
    for (const row of await backend.allStrikes()) {
      if (strikeAge(row) >= THROTTLE_WINDOW_MS) await backend.removeStrike(row.id);
    }
    for (const row of await backend.allMarks()) {
      const mark = openMark(row); // (one that cannot be read is removed too)
      // (only the note that was read: a new one may be filed under the same index in this very moment)
      if (!mark || !(mark.until > now())) await backend.removeMark(row.ix, row.sealed);
    }
    if (!dormantGone) {
      // Once per start of this server, after everything else: accounts
      // deactivated before 2026-12-13 are deleted (see `dormant`). One that
      // cannot be dealt with now is tried again at the next sweep.
      let all = true;
      for (const row of await backend.allOperatives()) {
        let op = null;
        try { op = openOperative(row); } catch { /* a row that cannot be read is left alone */ }
        if (!dormant(op) || op.role === 'admin') continue;
        try { await clearOut(op); await eraseAccount(op); } catch { all = false; }
      }
      dormantGone = all;
    }
  }

  // ---- an account's count of invitations ----------------------------------
  //
  // Kept in a note of the account's own. `places`: accounts that joined with
  // one of its invitations (see MAX_HANDLER_CIRCLE). `made`: its invitations
  // that are still out, each as a value only its own device can connect with
  // the invitation (inviteMade in core/crypto.js). `gone`: likewise for AI
  // agents it deleted, so that one deletion gives one place back. Nothing in
  // the note says who was invited, or which invitations on file are its own.
  // An invitation that only someone who already has an account can use
  // takes no place; it is listed as `m:` and that value.
  //
  // What stands in the note for an invitation follows from what the device
  // said (`made`) and from that very invitation (`countedAs`): one counted
  // invitation cannot stand for another, or be taken off the count by
  // naming a different one. `places` goes below zero for a moment when an
  // AI agent is deleted before its invitation was closed; the two meet at
  // nothing once it is.
  const countsIx = (id) => vault.index('invite-count', id);
  const countedAs = (made, ix) => vault.index('invite-counted', `${made}\n${ix}`).slice(0, 22);
  /** What an account's count remembers of an AI agent it deleted, so that one deletion gives one place back. */
  const agentGone = (id) => vault.index('agent-gone', id).slice(0, 22);
  /** Places an account has in use: accounts that joined, and its open invitations that could make one. */
  const placesUsed = (c) => Math.max(0, c.places + c.made.filter((m) => !m.startsWith('m:')).length);
  async function countsOf(me) {
    const row = await backend.getMark(countsIx(me.id));
    const c = row ? openMark(row) : null;
    const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
    if (c && Number.isInteger(c.places)) return { row, places: c.places, made: list(c.made), gone: list(c.gone) };
    // No note yet. An account from before 2026-12-11 starts with the people
    // it had invited by then (read from the connections the station still
    // held), everyone else at nothing. (A note that cannot be read counts as full.)
    const places = row ? MAX_HANDLER_CIRCLE : (await legacyOf(me, true)).contacts.filter((c2) => c2.mine).length;
    return { row, places, made: [], gone: [] };
  }
  /**
   * Change an account's counts: `change(counts)` returns the new ones, or the
   * same object for "no change" (or throws). Written only over the note it
   * was worked out from. `always`: put the note on file even unchanged.
   */
  async function changeCounts(me, change, always = false) {
    const ix = countsIx(me.id);
    for (let attempt = 0; attempt < 6; attempt++) {
      const have = await countsOf(me);
      const next = change(have);
      if (next === have && (have.row || !always)) return have;
      // (`until` is the same for every such note, always: a time in it would say when the account last made or closed an invitation, and so which)
      const sealed = sealNote(ix, { places: next.places, made: next.made.slice(-MAX_INVITES_AT_ONCE), gone: next.gone.slice(-MAX_INVITES_AT_ONCE), until: COUNTS_UNTIL });
      const filed = have.row
        ? await backend.updateMark(ix, sealed, have.row.sealed)
        : await backend.insertMark({ ix, sealed }).then(() => true, (e) => { if (e.code === 'conflict') return false; throw e; });
      if (filed) return next;
    }
    throw new HttpError(503, 'busy', 'The service is busy. Try again.');
  }

  /**
   * Delete one account, and only that one. Nobody can do this to another
   * person: it happens when someone deletes an AI agent they set up (they
   * hold the proof that the invitation it joined with was theirs), and to
   * finish such a deletion if it failed half way.
   *
   * The account is first marked retired, which stops it signing in and takes
   * it off its card. The row goes last, with its contact list.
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
      // A retired record keeps only what deletion needs, so it seals to the
      // same length as any other account.
      const { id, codename, kind, role, depth, enc_pub, sig_pub, kem_pub, card, owner, claim } = current;
      const retired = { codename, kind, role: 'retired', retired_from: role, depth, enc_pub, sig_pub, kem_pub, card, owner, ...(claim ? { claim } : {}) };
      if (await backend.updateOperative(id, sealOperative(id, retired), row.sealed)) { op = { id, ...retired }; break; }
      // the account changed under us (a key change, most likely): look again
      if (attempt >= 4) throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
    }
    await backend.removeOperative(op.id); // (its contact list goes with the row; its messages are in mailboxes, which whoever asks for this names)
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
  async function requireOperative(req, route, bodyText) {
    const { codename, sig, fields } = readAuth(req, route, bodyText);
    const me = await operativeByCodename(codename);
    // Unknown codenames are charged against a small fixed set of shared lists,
    // so strangers cannot fill the table by inventing names.
    const own = vault.index('strike', codename);
    const key = me ? own : vault.index('strike-decoy', String(unb64u(own)[0] % STRIKE_DECOY_BUCKETS));
    const strike = await charge(key);
    const valid = verifyRequest(me ? me.sig_pub : DECOY_SIG_PUB, fields, sig); // always the same work
    const ok = Boolean(me) && me.role !== 'retired' && !dormant(me) && valid && !strike.locked;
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
    return me;
  }

  // ---- ties between accounts, and leaving -----------------------------------

  /**
   * Take an account's own records off the station: its contact list, its
   * row (the username is free from that moment) and its count of
   * invitations. Its mailboxes, invitations and AI agents are dealt with
   * before this by whoever calls it. Nothing is kept that says the account
   * was ever here. Never the admin.
   */
  async function eraseAccount(me) {
    if (!me || me.role === 'admin') return;
    await backend.removeBook(me.id);
    await backend.removeOperative(me.id);
    await backend.removeMark(countsIx(me.id));
  }

  /**
   * What is left on the station of a deleted account's connections: old
   * records from before 2026-12-11 that its device had not taken over. They
   * go, and with them an AI agent such a record says it set up (an agent
   * talks to nobody else). Everything newer is named by the device in the
   * request that deletes the account (see /account/delete).
   */
  async function clearOut(me) {
    const rows = await backend.channelsOf(me.id);
    if (rows.length === 0) return;
    const otherId = (r) => (r.a === me.id ? r.b : r.a);
    const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
    for (const r of rows) {
      const other = ops.get(otherId(r));
      if (other?.kind === 'agent' && channelInfo(r)?.linked === true && inviterOf(r, me, other) === me.id) await removeAccount(other);
    }
    await backend.removeChannelsOf(me.id);
  }

  /** What a request says about one of the account's own invitations: its code, and what only its inviter's device has. */
  function ownInviteEntry(entry) {
    const code = text(entry?.code);
    if (!INVITE_CODE_RE.test(code)) throw new HttpError(400, 'bad_request', 'Malformed invitation.');
    try {
      return { ix: inviteIxOf(code), refund: inviteRefund(entry.keep), made: inviteMade(entry.keep) };
    } catch { throw new HttpError(400, 'bad_request', 'Malformed invitation.'); }
  }
  /**
   * Take one of an account's own invitations off the books: cancelled while
   * open, reclaimed once expired, or collected after it was used. Its place
   * comes back with it, unless a new account joined with it. Asked again, it
   * changes nothing more.
   *
   * The one rule that keeps the count honest: what is counted for a code
   * comes off the count only while that code is held closed on file, and a
   * closed code stays closed for a day. So no order of requests, however
   * they cross, leaves an invitation that can be used and is not counted.
   * And the note says whether a new account joined for as long as it is
   * there, shut or not, so the place is counted for whoever holds the entry,
   * whoever else (holding the same `keep`) closed it first.
   */
  const closeInvite = (me, entry, how = 'ask') => shutInvite(me, ownInviteEntry(entry), how, entry.collected === true);
  /** `how`: 'ask', 'unused', 'all' as above; 'draft': give up one that /invites/create could not finish (one that is open stays). */
  async function shutInvite(me, { ix, refund, made }, how, collected = false) {
    const counted = countedAs(made, ix);
    const check = madeCheck(made);
    const uncount = (joined) => changeCounts(me, (c) => {
      const [plain, member] = [c.made.includes(counted), c.made.includes(`m:${counted}`)];
      if (!plain && !member) return c;
      // (one that took no place leaves none taken, whoever used it)
      return { ...c, places: c.places + (joined && plain ? 1 : 0), made: c.made.filter((m) => m !== counted && m !== `m:${counted}`) };
    });
    for (let attempt = 0; attempt < 6; attempt++) {
      const found = await inviteAt(ix);
      if (!found) {
        // Nothing on file under this code: it ran out long ago, or never got
        // there. What was counted for it comes back, with the code closed first.
        const c = await countsOf(me);
        if (!c.made.includes(counted) && !c.made.includes(`m:${counted}`)) return { closed: false, used: placesUsed(c) };
        if (!(await putNote(ix, sealNote(ix, shutNote(refund, check))))) continue;
        return { closed: false, used: placesUsed(await uncount(false)) };
      }
      const { row, inv } = found;
      // On file, and not shown to be the caller's: nothing changes.
      if (!inviteOf(inv, refund, check)) return { closed: false, used: placesUsed(await countsOf(me)) };
      // Already off the books (this finishes one that stopped half way).
      if (inv.shut) return { closed: false, used: placesUsed(await uncount(inv.joined === true)) };
      if (how === 'draft' && !inv.pending && !inv.closed) return { closed: false, open: inv };
      const joined = inv.used?.how === 'enroll';
      // Used, and the hello in it is the only copy there is: it goes only
      // once the inviter's device says it has it. A key change leaves it
      // (`unused`); deleting the account takes it (`all`).
      const unseen = !inv.closed && typeof inv.used?.hello === 'string' && !collected;
      if (unseen && how === 'unused') return { closed: false, used: placesUsed(await countsOf(me)) };
      if (unseen && how === 'ask') throw new HttpError(409, 'invite_used', 'That invitation has just been used. Look at your contacts again.');
      // Marked first, and only if nobody used it in this very moment; then
      // counted (once, however often this is asked); then emptied.
      let held = row.sealed;
      if (!inv.closed) {
        held = sealNote(ix, { ...inv, closed: true, until: Math.max(inv.until, now() + INVITE_SHUT_MS) });
        if (!(await backend.updateMark(ix, held, row.sealed))) continue;
      }
      let counts = await uncount(joined);
      if (how === 'all' && joined && inv.kind === 'agent' && !collected) {
        // (deleting the account: an AI agent that joined a moment ago, which the device has not seen, goes too; nobody else could
        // ever delete it. Its place was counted just now, and comes back as for any agent that is deleted: once.)
        const [stored] = await backend.operativesByIds([accountIdFor(ix, inv.salt)]);
        const agent = stored ? openOperative(stored) : null;
        if (agent && agent.kind === 'agent' && typeof agent.owner === 'string' && sameSecret(agent.owner, refund)) counts = (await dropAgent(me, agent)) ?? counts;
        // (not on file yet: its sign-up is still on its way, finds the invitation closed, and does not finish: see /enroll)
      }
      await backend.updateMark(ix, sealNote(ix, shutNote(refund, check, joined)), held);
      return { closed: true, joined, used: placesUsed(counts) }; // (`used`: the places the account has in use now)
    }
    throw new HttpError(503, 'busy', 'The service is busy. Try again.');
  }

  /**
   * Delete an AI agent for whoever set it up: they show what only the device
   * that made its invitation has (`keep`), and the agent's record holds what
   * that is checked against. Resolves to whether an agent was deleted (false:
   * no such agent of theirs; the answer does not say which).
   */
  async function removeAgent(me, entry, first = async () => {}) {
    const name = text(entry?.codename).toLowerCase();
    let refund;
    try { refund = inviteRefund(entry?.keep); } catch { throw new HttpError(400, 'bad_request', 'Malformed request.'); }
    const target = CODENAME_RE.test(name) ? await operativeByCodename(name) : null;
    const agent = Boolean(target) && target.id !== me.id && target.kind === 'agent';
    let theirs = agent && typeof target.owner === 'string' && sameSecret(target.owner, refund);
    if (!theirs && agent && target.owner == null) {
      // One from before 2026-12-11 that was never handed over: an old record
      // says who set it up. What its deletion is checked against goes on file
      // first (once), and from there on it is deleted like any other.
      const row = (await backend.channelsOf(me.id)).find((r) => (r.a === me.id ? r.b : r.a) === target.id);
      if (row && channelInfo(row)?.linked === true && inviterOf(row, me, target) === me.id) {
        const [stored] = await backend.operativesByIds([target.id]);
        const current = openOperative(stored);
        if (current && current.owner == null) {
          const { id, phone_e164, created_at, ...record } = current;
          theirs = await backend.updateOperative(id, sealOperative(id, { ...record, owner: refund }), stored.sealed);
        }
        if (!theirs) throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
      }
    }
    if (!theirs) return false;
    await first(); // (what the caller does only for an agent that is theirs)
    return (await dropAgent(me, target)) !== null;
  }
  /**
   * Delete an AI agent for an account that has shown what its deletion is
   * checked against. Its place comes back once: to one account, however many
   * ask at the same moment (its record is claimed first, for the account
   * that asks, and only that account goes on), and once for that account,
   * however often it asks (a deletion that failed half way is finished by
   * asking again). Resolves to the account's counts, or null if the agent is
   * being deleted for another account.
   */
  async function dropAgent(me, agent) {
    const claim = vault.index('agent-claim', `${me.id}\n${agent.id}`).slice(0, 22);
    for (let attempt = 0; ; attempt++) {
      const [row] = await backend.operativesByIds([agent.id]);
      const current = openOperative(row);
      if (!current) return countsOf(me); // (already gone: nothing more to give back)
      if (typeof current.claim === 'string') {
        if (!sameSecret(current.claim, claim)) return null;
        break;
      }
      const { id, phone_e164, created_at, ...record } = current;
      if (await backend.updateOperative(id, sealOperative(id, { ...record, claim }), row.sealed)) break;
      if (attempt >= 4) throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
    }
    const gone = agentGone(agent.id);
    const counts = await changeCounts(me, (c) => (c.gone.includes(gone) ? c : { ...c, places: c.places - 1, gone: [...c.gone, gone] }));
    await removeAccount(agent);
    return counts;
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
  function requireKey(req, route, bodyText) {
    const { codename: box, sig, fields } = readAuth(req, route, bodyText, 'x-d3-box', isSoundBox);
    if (!verifyRequest(box, fields, sig)) throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
    useOnce(sig);
    return box;
  }
  const requireBox = (req, route, bodyText) => boxIx(requireKey(req, route, bodyText));

  /**
   * Several mailboxes named in one request, each proved by a signature made
   * with its own key over the same words (the route, a time, a nonce, `what`
   * and the list). Used to look into them, and to close them: on their own
   * (/box/clear), or in the same step as the change that ends them (a key
   * change, a deleted connection, a deleted account), where the list comes
   * inside a request the account signed. Resolves to their indexes.
   */
  function requireBoxes(route, list, what = '', most = MAX_BOXES_AT_ONCE, index = boxIx) {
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
    return boxes.map(index);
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
    for (const box of ixs) await closeBox(box, how);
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
  // connection was deleted, an account deleted) is closed: nothing can be
  // started in it again. The two make a new one from a new secret; someone
  // who has not noticed yet is told, instead of leaving a message where
  // nobody will look. The note says "closed" and which way (`gone`: the
  // connection is over; `keys_changed`: the two make a new mailbox), under a
  // keyed index. The other of the two reads it from /box/list: it is how
  // their device learns that a connection was deleted.
  const closedIx = (box) => vault.index('box-closed', box);
  const boxClosed = async (box) => Boolean(await backend.getMark(closedIx(box)));
  const closedError = () => new HttpError(410, 'box_closed', 'This contact has changed keys, or is no longer connected with you. Look at your contacts again.');
  async function closeBox(box, how) {
    const ix = closedIx(box);
    try {
      await backend.insertMark({ ix, sealed: sealMark(ix, { how, until: now() + BOX_CLOSED_MS }) });
    } catch (e) { if (e.code !== 'conflict') throw e; }
  }
  /** For each mailbox: null (open), or how it was closed. */
  async function closedHow(ixs) {
    const rows = new Map((await backend.marksByIndexes(ixs.map(closedIx))).map((r) => [r.ix, r]));
    return ixs.map((box) => {
      const row = rows.get(closedIx(box));
      if (!row) return null;
      return openMark(row)?.how === 'gone' ? 'gone' : 'keys_changed'; // (one closed before 2026-12-11 does not say: its two make a new one)
    });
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
    // (each try that loses means another request of this account got its count in: a handful at once all get through)
    for (let attempt = 0; attempt < 10; attempt++) {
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
   * requests. It may name as many as an account can have (two per contact,
   * and a few that were replaced lately), a few times a day.
   */
  async function countCloses(me, ixs) {
    if (ixs.length === 0) return;
    await countUp('close-count', me, stampPeriod(), ixs.length, CLOSE_ROUNDS_PER_PERIOD * MAX_BOXES_AT_ONCE,
      () => new HttpError(429, 'too_many', 'That was done too often today. Try again tomorrow.'));
  }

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
      // Its card: the address its keys are handed out under (see "connections" in core/crypto.js).
      const { card } = body;
      if (!isSoundCard(card)) throw new HttpError(400, 'needs_update', OUT_OF_DATE);
      // Its first contact list, if it comes with one (an invited account does: its inviter is in it).
      const { book } = body;
      if (book != null && !isSoundBookBlob(book)) throw new HttpError(400, 'bad_request', 'Malformed contact list.');
      const codenameIx = vault.index('codename', codename);
      const record = (kind, role, depth) => ({ codename, kind, role, depth, enc_pub, sig_pub, kem_pub, pin, book_key, card });
      // Files the account. Resolves to whether its first contact list is on
      // file with it (if not, the device saves it itself, as it does later ones).
      const file = async (id, rec) => {
        try {
          await backend.insertOperative({ id, codename_ix: codenameIx, card_ix: cardIx(card), sealed: sealOperative(id, rec) });
        } catch (e) {
          if (e.code !== 'conflict') throw e;
          if (await backend.operativeByIndex(codenameIx)) throw taken;
          throw new HttpError(409, 'conflict', 'That did not work. Open the invitation again and start over.'); // (a card that is in use)
        }
        if (book == null) return false;
        const put = () => backend.putBook(id, 0, vault.seal('book', id, { blob: book }, '1'));
        return put().catch(put).then(Boolean, () => false);
      };

      if (founder && sameSecret(invite, founder)) {
        useOnce(sig);
        if (await backend.operativeByIndex(codenameIx)) throw badInvite; // only possible once a chief exists
        const rec = record('human', 'admin', 0);
        let stored;
        try {
          stored = await file(founderId, rec);
        } catch (e) {
          if (e === taken || e.code === 'conflict') throw badInvite; // the station already has its chief
          throw e;
        }
        return json(201, { codename, role: rec.role, kind: rec.kind, book: stored });
      }

      // An invited account leaves a hello for its inviter (who it is, and the
      // secret the two will share, which only the inviter can open). It is
      // kept with the invitation, in the same step that uses the invitation
      // up, until the inviter's device collects it.
      const { hello } = body;
      // (none at all: whatever was sent as an invitation is not one of this station's)
      if (hello === undefined) throw badInvite;
      if (!isSoundHello(hello)) throw new HttpError(400, 'bad_request', 'Malformed hello.');
      const inviteIx = inviteIxOf(invite);
      const peek = await inviteAt(inviteIx);
      if (!peek || !inviteLive(peek.inv)) throw badInvite;
      // (one that only connects accounts that exist makes none: it is not used up, and nothing is counted)
      if (peek.inv.only === 'member') throw new HttpError(403, 'wrong_invite', 'That invitation is for someone who already has an account. Sign in to connect.');
      useOnce(sig); // only requests carrying a real invitation are remembered
      // "That codename is in use" is only told to holders of a valid
      // invitation, and only a few times for each invitation (an account can
      // have only a few out, and gets only a few places): it cannot be used
      // to sweep the station for codenames.
      const probe = await charge(vault.index('strike-invite', inviteIx));
      const exists = Boolean(await backend.operativeByIndex(codenameIx));
      if (!exists || probe.locked) await backend.removeStrike(probe.id).catch(() => {});
      if (probe.locked) throw badInvite;
      if (exists) throw taken;
      // Atomic: exactly one enrolment (or one account connecting, see /invites/use) can claim it.
      const { row, inv } = peek;
      // (a used invitation waits for its inviter's device for as long as it takes: it holds the only copy of the hello)
      const used = sealNote(inviteIx, { ...inv, used: { how: 'enroll', hello, at: iso(now()) }, until: now() + COUNTS_KEPT_MS });
      if (!(await backend.updateMark(inviteIx, used, row.sealed))) throw badInvite;
      const id = accountIdFor(inviteIx, inv.salt);
      // An organizer is appointed by the admin (only the admin can make such an invitation); anything else makes a member.
      const rec = inv.grant === 'handler'
        ? record('human', 'handler', inv.depth)
        // (an AI agent's record keeps what its inviter's proof is checked against: they alone can delete it)
        : { ...record(inv.kind === 'agent' ? 'agent' : 'human', 'operative', inv.depth), ...(inv.kind === 'agent' ? { owner: inv.refund } : {}) };
      let stored;
      try {
        stored = await file(id, rec);
      } catch (e) {
        // Lost a race for the username, most likely. The invitation stays
        // spent on purpose (re-issuing it here would let a cancelled one come
        // back to life), but it says that nobody joined with it, so its
        // inviter gets the place back.
        const failed = sealNote(inviteIx, { ...inv, used: { how: 'failed', at: iso(now()) }, until: now() + COUNTS_KEPT_MS });
        await backend.updateMark(inviteIx, failed, used).catch(() => {});
        throw e;
      }
      if (inv.kind === 'agent') {
        // The invitation was closed while this was on its way: whoever set
        // the agent up deleted their account, or their device looked for
        // the agent before it was on file and found nobody. Either way they
        // do not have it as a contact, and nobody else could ever delete
        // it (an AI agent talks to nobody else): it does not stay.
        const after = await backend.getMark(inviteIx);
        if ((after ? openMark(after) : null)?.closed === true) {
          await backend.removeOperative(id);
          throw badInvite;
        }
      }
      return json(201, { codename, role: rec.role, kind: rec.kind, book: stored });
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
          const found = await inviteAt(inviteIx);
          if (found && inviteLive(found.inv) && found.inv.only !== 'member') ref = accountIdFor(inviteIx, found.inv.salt);
        }
        return json(200, { evaluated: pinAnswer(ref, tag, epoch, blinded) });
      }

      const codename = text(body.codename);
      if (!CODENAME_RE.test(codename)) throw badPin();
      const found = await operativeByCodename(codename);
      return pinTry(found && found.role !== 'retired' && !dormant(found) ? found : null, codename, tag, blinded);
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
      const me = await requireOperative(req, route, bodyText);
      // A page or agent file from before connections moved to the devices
      // would show an empty list and say nothing: it is told to reload instead.
      if (body.gen !== GENERATION) throw new HttpError(409, 'needs_update', OUT_OF_DATE);
      const [legacy, bookRow, had] = await Promise.all([legacyOf(me), backend.getBook(me.id), countsOf(me)]);
      // (its count of invitations goes on file the first time it looks in, while the old records it starts from are all still here)
      const counts = had.row ? had : await changeCounts(me, (c) => c, true);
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
        // devices: the station keeps them and cannot read them. Who its
        // contacts are and what is waiting to be read is not listed here: the
        // station knows neither (see /cards and /box/list).
        book_key: me.book_key ?? null,
        book: bookRow ? { rev: bookRow.rev, blob } : null,
        // the address its public keys are handed out under (null: an account from before 2026-12-11 that has not picked one yet, see /card/set)
        card: me.card ?? null,
        can_invite: inviter,
        ...(inviter && me.role !== 'admin' ? { circle: { max: MAX_HANDLER_CIRCLE, used: placesUsed(counts) } } : {}),
        // Connections from before 2026-12-11 that this account's device has
        // not taken into its own list yet (see /legacy/done).
        ...(legacy.contacts.length + legacy.members.length > 0 ? {
          legacy: {
            // (with their public keys, for as long as they have no card to look them up by)
            contacts: legacy.contacts.map((c) => ({ codename: c.codename, kind: c.kind, card: c.card, enc_pub: c.enc_pub, sig_pub: c.sig_pub, kem_pub: c.kem_pub, invited_by_me: c.mine, ...(c.hint ? { hint: c.hint } : {}), handover: c.handover })),
            // (with their card, once they have one: the admin's device keeps it, and only then is the record here done with)
            members: legacy.members.map((m) => ({ codename: m.codename, card: m.card, ...(m.hint ? { hint: m.hint } : {}) })),
          },
        } : {}),
        transport: carrier.name,
        server_time: iso(now()),
      });
    },

    // An account from before 2026-12-11 picks its card (see "connections" in
    // core/crypto.js), once. A new account has one from the start.
    async '/card/set'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const { card } = body;
      if (!isSoundCard(card)) throw new HttpError(400, 'bad_request', 'Malformed card.');
      const busy = new HttpError(409, 'conflict', 'Your account changed while this request was in progress. Sign in again.');
      const [row] = await backend.operativesByIds([me.id]);
      const current = openOperative(row);
      if (!current || current.sig_pub !== me.sig_pub || current.enc_pub !== me.enc_pub) throw busy;
      if (current.role === 'retired') throw new HttpError(401, 'unauthorized', 'Unknown account or wrong credentials.');
      if (current.card != null) {
        if (current.card === card) return json(200, { codename: me.codename, stored: true }); // (asked twice: the same answer)
        throw new HttpError(409, 'conflict', 'This account already has a card.');
      }
      const { id, phone_e164, created_at, ...record } = current;
      try {
        if (!(await backend.updateOperative(id, sealOperative(id, { ...record, card }), row.sealed, cardIx(card)))) throw busy;
      } catch (e) {
        if (e.code === 'conflict') throw new HttpError(409, 'conflict', 'Pick another card.');
        throw e;
      }
      return json(200, { codename: me.codename, stored: true });
    },

    // The public keys behind a set of cards. Not signed, and nobody is asked
    // who they are: this is how an account reads its contacts' keys (and
    // sees that one changed them or is gone) without the station
    // learning whose contacts they are. Only someone who was given a card
    // can ask about it (it is 128 random bits), so this cannot be used to
    // find out which usernames exist.
    async '/cards'(req, route, bodyText, body) {
      // (a page on another site cannot make a visitor's browser send this content type unasked)
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const { cards } = body;
      if (!Array.isArray(cards) || cards.length < 1 || cards.length > MAX_CARDS_AT_ONCE || !cards.every(isSoundCard) || new Set(cards).size !== cards.length) {
        throw new HttpError(400, 'bad_request', 'Malformed list of cards.');
      }
      const found = new Map();
      for (const row of await backend.operativesByCards(cards.map(cardIx))) {
        let op = null;
        try { op = openOperative(row); } catch { /* a tampered row is treated as absent */ }
        // (a row whose index points at another record's card is ignored)
        if (op && typeof op.card === 'string' && op.role !== 'retired' && !dormant(op)) found.set(op.card, op);
      }
      return json(200, {
        cards: cards.map((card) => {
          const op = found.get(card);
          if (!op) return null;
          return { codename: op.codename, kind: op.kind, enc_pub: op.enc_pub, sig_pub: op.sig_pub, kem_pub: op.kem_pub ?? null };
        }),
      });
    },

    // Nothing but a signature check. A device that was charged a try at the
    // PIN to make its keys gets the try back by signing any request with them
    // (see requireOperative); this is the one to send when no other is due.
    async '/account/ping'(req, route, bodyText) {
      await requireOperative(req, route, bodyText);
      return json(200, { ok: true });
    },

    // An account from before contact lists puts the key of its list on file,
    // locked for its own keys (the station cannot use it). Once: after that
    // it changes hands only with the account's keys (/identity/rotate).
    // `replace` starts over with an empty list, for an account whose key on
    // file will not open with its keys any more (its contacts are lost with
    // the list: nobody else has it).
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

    // The meeting place of two contacts (see "connections" in core/crypto.js):
    // signed with a key only the two of them can make, so the station sees
    // that someone who holds this place is asking, and not who. One of them
    // leaves the secret their mailboxes will come from, locked like a message
    // for the other's keys: the station keeps it and cannot open it. `mark`
    // is a short name for the secret (it says nothing about it or its
    // mailboxes) by which each side sees whether it already holds this one.
    // Either may leave a new one in place of the one they saw here (`over`:
    // its mark; null: none); of two left at once the first stays, and the
    // other device is shown it and takes it over. It costs a stamp, like
    // anything else that makes the station keep something for nobody it knows.
    async '/meet/leave'(req, route, bodyText, body) {
      const ix = vault.index('meet', requireKey(req, route, bodyText));
      const { sealed, mark } = body;
      const over = body.over ?? null;
      if (!isSoundHandover(sealed) || typeof mark !== 'string' || !TIE_MARK_RE.test(mark)
        || (over !== null && (typeof over !== 'string' || !TIE_MARK_RE.test(over)))) throw new HttpError(400, 'bad_request', 'Malformed shared secret.');
      const stamp = stampOf(body);
      const row = await backend.getMark(ix);
      const held = row ? openMark(row) : null;
      const current = held && held.until > now() && typeof held.sealed === 'string' ? held : null;
      const changed = () => new HttpError(409, 'conflict', 'The other side left a new shared secret first.', { current: current ? { mark: current.mark, sealed: current.sealed } : null });
      if ((current?.mark ?? null) !== over) throw changed();
      // Replacing the one that is here makes the other side's device do work
      // (and may cost it a stamp), so it can be done a few times a day.
      const period = stampPeriod();
      const swaps = current && Array.isArray(current.swaps) && current.swaps[0] === period && Number.isInteger(current.swaps[1]) ? current.swaps[1] : 0;
      if (current && swaps >= MEET_SWAPS_PER_PERIOD) throw new HttpError(429, 'too_many', 'The secret you share with this contact was renewed too often today. Try again tomorrow.');
      await spendStamp(stamp);
      const next = sealNote(ix, { sealed, mark, swaps: [period, current ? swaps + 1 : 0], until: now() + MEET_MS });
      const filed = row
        ? await backend.updateMark(ix, next, row.sealed)
        : await backend.insertMark({ ix, sealed: next }).then(() => true, (e) => { if (e.code === 'conflict') return false; throw e; });
      if (!filed) throw new HttpError(409, 'conflict', 'That connection changed while this was in progress. Try again.');
      return json(200, { stored: true });
    },

    // What is waiting at a set of meeting places, each proved with its own
    // key, as mailboxes are looked into (see /box/list).
    async '/meet/get'(req, route, bodyText, body) {
      const ixs = requireBoxes(route, body, 'meet\n', MAX_CONTACTS, (addr) => vault.index('meet', addr));
      const rows = new Map((await backend.marksByIndexes(ixs)).map((r) => [r.ix, r]));
      return json(200, {
        places: ixs.map((ix) => {
          const held = rows.has(ix) ? openMark(rows.get(ix)) : null;
          return held && held.until > now() && typeof held.sealed === 'string' ? { mark: held.mark, sealed: held.sealed } : null;
        }),
      });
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

    // ---- invitations ----
    //
    // An invitation is made on its inviter's device (see "connections" in
    // core/crypto.js). The station is told the code it will be asked about,
    // what kind of account it makes, and two values that mean something only
    // together with what the device keeps to itself. It checks that the
    // account may invite and counts the invitation against it; the note it
    // files says nothing about who made it.
    async '/invites/create'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (!recruits(me)) throw new HttpError(403, 'forbidden', 'This account cannot invite people.');
      // 'contact': whoever uses it is connected with whoever sent it.
      // 'handler': admin only; a new organizer, with no connection to the admin.
      const grant = body.grant === 'handler' ? 'handler' : 'contact';
      if (grant === 'handler' && me.role !== 'admin') throw new HttpError(403, 'forbidden', 'Only the admin can invite an organizer.');
      const kind = grant === 'contact' && body.kind === 'agent' ? 'agent' : 'human';
      const { code, refund, made } = body;
      if (typeof code !== 'string' || !INVITE_CODE_RE.test(code) || typeof refund !== 'string' || !INVITE_REFUND_RE.test(refund)
        || typeof made !== 'string' || !INVITE_REFUND_RE.test(made) || made === refund) throw new HttpError(400, 'bad_request', 'Malformed invitation.');
      const ix = inviteIxOf(code);
      const own = { ix, refund, made };
      const counted = countedAs(made, ix);
      const check = madeCheck(made);
      const answer = (i) => json(201, { kind: i.kind, grant: i.grant, expires_at: i.expires_at, ...(i.only === 'member' ? { only: 'member' } : {}) });
      const refused = () => new HttpError(409, 'conflict', 'That invitation could not be made. Make a new one.');
      let inv = {
        kind, grant, depth: depthOf(me) + 1, created_at: iso(now()), expires_at: iso(now() + INVITE_TTL_MS), refund, check,
        salt: randomToken(16), pending: true, until: now() + COUNTS_KEPT_MS,
      };
      // Where it stands on the account's count. One with no place left can
      // still invite someone who already has an account: such an invitation
      // makes no new one, and takes no place.
      const place = (c) => {
        if (c.made.includes(`m:${counted}`)) return { have: true, memberOnly: true };
        if (c.made.includes(counted)) return { have: true, memberOnly: false };
        if (c.made.length >= MAX_PENDING_INVITES) throw new HttpError(429, 'too_many', 'Too many open invitations. Cancel one first.');
        if (me.role !== 'admin' && placesUsed(c) >= MAX_HANDLER_CIRCLE) {
          if (inv.grant !== 'contact' || inv.kind !== 'human') {
            throw new HttpError(429, 'circle_full', `This account has brought in ${MAX_HANDLER_CIRCLE} new people or AI agents, which is all one account can. It can still invite someone who already has an account.`);
          }
          return { have: false, memberOnly: true };
        }
        return { have: false, memberOnly: false };
      };
      // Refused before anything is written, if it is going to be. And so many
      // a day, however many are cancelled in between: making and cancelling
      // invitations is not a way to ask about usernames without end.
      if (!place(await countsOf(me)).have) {
        await countUp('invite-day', me, stampPeriod(), 1, MAX_INVITES_PER_PERIOD,
          () => new HttpError(429, 'too_many', 'This account has made as many invitations as it can in one day. Try again tomorrow.'));
      }
      // Filed first, as a draft nobody can use; then counted (once, if this
      // is asked again); then opened. Whatever stops it on the way, the draft
      // is closed before anything comes off the count (see shutInvite).
      let sealed = sealNote(ix, inv);
      if (!(await putNote(ix, sealed))) {
        // Something is on file under this code. Not this request's own
        // invitation: the code cannot be used, and no count changes.
        const there = await inviteAt(ix);
        if (!there || !inviteOf(there.inv, refund, check) || there.inv.closed) throw refused();
        // This same request, sent twice: the same answer.
        if (!there.inv.pending) return answer(there.inv);
        ({ inv } = there);
        sealed = there.row.sealed;
      }
      let memberOnly = false;
      try {
        await changeCounts(me, (c) => {
          const at = place(c);
          ({ memberOnly } = at);
          return at.have ? c : { ...c, made: [...c.made, memberOnly ? `m:${counted}` : counted] };
        });
      } catch (e) {
        await shutInvite(me, own, 'draft').catch(() => {});
        throw e;
      }
      const { pending, ...open } = { ...inv, ...(memberOnly ? { only: 'member' } : {}) };
      if (await backend.updateMark(ix, sealNote(ix, open), sealed)) return answer(open);
      // Not as it was: opened by this same request sent twice, or closed meanwhile.
      const gone = await shutInvite(me, own, 'draft');
      if (gone.open) return answer(gone.open);
      throw refused();
    },

    // Whether an invitation can still be used, and what for: asked by the
    // sign-up screen as soon as it opens, so nobody fills in a form for a
    // link that is dead. Not signed (whoever asks has no account yet). Only
    // someone who holds the link can ask about it (144 random bits). Nothing
    // is counted, changed or stored, so whoever has seen the link can watch
    // for free whether it was used yet; they could as well use it themselves.
    async '/invites/check'(req, route, bodyText, body) {
      // (a page on another site cannot make a visitor's browser send this content type unasked)
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const dead = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
      const { invite } = body;
      if (typeof invite !== 'string' || invite.length < 16 || invite.length > 128) throw dead;
      if (founder && sameSecret(invite, founder)) {
        if ((await backend.operativesByIds([founderId])).length > 0) throw dead; // the station already has its admin
        return json(200, { valid: true, kind: 'human', grant: 'founder' });
      }
      const found = INVITE_CODE_RE.test(invite) ? await inviteAt(inviteIxOf(invite)) : null;
      if (!found || !inviteLive(found.inv)) throw dead;
      return json(200, { valid: true, kind: found.inv.kind, grant: found.inv.grant, expires_at: found.inv.expires_at, ...(found.inv.only === 'member' ? { only: 'member' } : {}) });
    },

    // How a set of invitations are doing, asked by the device that made them
    // (it knows their codes; nobody is asked who they are). One that was used
    // comes with the hello its user left: only the inviter's device can read
    // it. Changes nothing: the device closes each invitation once it has
    // what it needs (/invites/close).
    async '/invites/look'(req, route, bodyText, body) {
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const { codes } = body;
      if (!Array.isArray(codes) || codes.length < 1 || codes.length > MAX_INVITES_AT_ONCE || new Set(codes).size !== codes.length
        || codes.some((c) => typeof c !== 'string' || !INVITE_CODE_RE.test(c))) throw new HttpError(400, 'bad_request', 'Malformed list of invitations.');
      const ixs = codes.map(inviteIxOf);
      const rows = new Map((await backend.marksByIndexes(ixs)).map((r) => [r.ix, r]));
      return json(200, {
        invites: ixs.map((ix) => {
          const inv = rows.has(ix) ? openMark(rows.get(ix)) : null;
          if (!inv || typeof inv.refund !== 'string' || !(inv.until > now()) || inv.closed || inv.pending) return null; // (not on file, not yet, or being taken off it)
          const about = { kind: inv.kind, grant: inv.grant, expires_at: inv.expires_at, ...(inv.only === 'member' ? { only: 'member' } : {}) };
          if (inv.used) return { ...about, state: 'used', how: inv.used.how, at: inv.used.at, ...(typeof inv.used.hello === 'string' ? { hello: inv.used.hello } : {}) };
          return { ...about, state: Date.parse(inv.expires_at) > now() ? 'open' : 'expired' };
        }),
        server_time: iso(now()),
      });
    },

    // An account that already exists uses an invitation to connect with
    // whoever sent it: this is how two people find each other again after a
    // connection was deleted. It leaves its
    // hello, exactly as a new account does when it signs up with one. Not
    // signed: the station is not told which account this is, and whoever
    // holds the link may use it. No account is made, so the inviter's place
    // comes back when their device collects the hello.
    async '/invites/use'(req, route, bodyText, body) {
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const bad = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
      const { invite, hello } = body;
      if (typeof invite !== 'string' || !INVITE_CODE_RE.test(invite)) throw bad;
      if (!isSoundHello(hello)) throw new HttpError(400, 'bad_request', 'Malformed hello.');
      const ix = inviteIxOf(invite);
      const found = await inviteAt(ix);
      if (!found) throw bad;
      const { row, inv } = found;
      // (sent twice: the same answer)
      if (inv.used?.how === 'accept' && !inv.closed && sameSecret(inv.used.hello, hello)) return json(200, { used: true });
      if (!inviteLive(inv)) throw bad;
      // An invitation for an AI agent or an organizer makes a new account, and nothing else.
      if (inv.kind === 'agent' || inv.grant === 'handler') throw new HttpError(403, 'wrong_invite', 'That invitation is for making a new account. It cannot connect an account that already exists.');
      // Atomic: exactly one account (or one new account, see /enroll) can claim it.
      const used = sealNote(ix, { ...inv, used: { how: 'accept', hello, at: iso(now()) }, until: now() + COUNTS_KEPT_MS });
      if (!(await backend.updateMark(ix, used, row.sealed))) throw bad;
      return json(200, { used: true });
    },

    // Someone who already has an account looked at an invitation and said
    // no. It is used up from that moment: the link works for nobody. Not
    // signed, like /invites/use: the station is not told who declined, and
    // whoever holds the link may. The inviter's device learns of it when it
    // next looks (/invites/look), and the place comes back when it closes it.
    async '/invites/decline'(req, route, bodyText, body) {
      if (!/^application\/json\b/i.test(req.headers.get('content-type') ?? '')) throw new HttpError(400, 'bad_request', 'Body must be JSON.');
      const bad = new HttpError(403, 'invalid_invite', 'That invitation is not valid, already used, or expired.');
      const { invite } = body;
      if (typeof invite !== 'string' || !INVITE_CODE_RE.test(invite)) throw bad;
      const ix = inviteIxOf(invite);
      const found = await inviteAt(ix);
      if (!found) throw bad;
      const { row, inv } = found;
      // (sent twice: the same answer)
      if (inv.used?.how === 'decline' && !inv.closed) return json(200, { declined: true });
      if (!inviteLive(inv)) throw bad;
      // (one that makes a new account is not for an account that exists to accept or decline)
      if (inv.kind === 'agent' || inv.grant === 'handler') throw new HttpError(403, 'wrong_invite', 'That invitation is for making a new account. It cannot connect an account that already exists.');
      // (nothing but the fact: no time, and kept no longer than the invitation would have been)
      const used = sealNote(ix, { ...inv, used: { how: 'decline' } });
      if (!(await backend.updateMark(ix, used, row.sealed))) throw bad;
      return json(200, { declined: true });
    },

    // Take one of your own invitations off the books: cancel it while it is
    // open, give up one that expired, or clear one that was used once the
    // hello is safely in your contact list. `keep` is what only the device
    // that made the invitation has. The place it took comes back, unless a
    // new account joined with it.
    async '/invites/close'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      return json(200, await closeInvite(me, body));
    },

    // Delete an AI agent you set up: its account goes, with the mailboxes
    // the two of you share (named by your device: the station cannot tell
    // which they are; closed and emptied in this same step) and it gives
    // its place back. Nobody else can do this, and it can be done to nobody
    // but an AI agent. (A person's connection is deleted by their two
    // devices alone: see /box/clear. The station is not told.)
    async '/agents/remove'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent cannot delete accounts.');
      const close = boxesToClose(route, body);
      // The mailboxes shared with it are closed in this same step, once the
      // agent is known to be the caller's and before its account goes.
      // (the same answer whether there is no such account, it is not an AI agent, or it is someone else's)
      const emptied = async () => { await countCloses(me, close); await emptyBoxes(close, 'gone'); };
      if (!(await removeAgent(me, body, emptied))) throw new HttpError(404, 'no_such_contact', 'You have no AI agent with that username.');
      return json(200, { removed: text(body.codename).toLowerCase(), account_deleted: true });
    },

    // Delete your own account, for good. Its device names what goes with
    // it (the station has no list of it): the mailboxes it shares with its
    // contacts, which are closed and emptied, so each contact's device sees
    // that the connection is over (and is told nothing else); its open
    // invitations; and the AI agents it set up, which are deleted. All of
    // it in this same step. Then its contact list, its row and its count of
    // invitations go: the username is free, and nothing on file says the
    // account was here. Nobody else's account or connections are touched,
    // and whoever invited it does not get the place back. There is no way
    // back: the same person needs a new invitation and starts a new account.
    // The admin's account cannot be deleted (nobody could make another).
    // (Asked again after it failed half way, it finishes; once the row is
    // gone the keys are not known any more, which is what was asked for.)
    async '/account/delete'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      if (me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent cannot delete itself. The person who set it up can delete it.');
      if (me.role === 'admin') throw new HttpError(403, 'forbidden', 'The admin account cannot be deleted.');
      const close = boxesToClose(route, body);
      const invites = body.invites ?? [];
      const agents = body.agents ?? [];
      if (!Array.isArray(invites) || invites.length > MAX_INVITES_AT_ONCE || !Array.isArray(agents) || agents.length > MAX_CONTACTS) throw new HttpError(400, 'bad_request', 'Malformed request.');
      // (all sound, before anything is closed or deleted)
      for (const entry of invites) ownInviteEntry(entry);
      for (const entry of agents) {
        try { inviteRefund(entry?.keep); } catch { throw new HttpError(400, 'bad_request', 'Malformed request.'); }
      }
      await countCloses(me, close);
      await emptyBoxes(close, 'gone');
      for (const entry of invites) await closeInvite(me, entry, 'all');
      for (const entry of agents) await removeAgent(me, entry);
      await clearOut(me);
      await eraseAccount(me);
      return json(200, { codename: me.codename, deleted: true });
    },

    // An account's device has taken connections from before 2026-12-11 into
    // its own contact list (`contacts`: their usernames), or its owner
    // deleted them (`gone`). A record is deleted here once both of its
    // devices have it, or as soon as either deletes the connection. `agents`:
    // for each AI agent this account set up back then, what its deletion will
    // be checked against from now on (see /agents/remove).
    async '/legacy/done'(req, route, bodyText, body) {
      const me = await requireOperative(req, route, bodyText);
      const names = (v) => (Array.isArray(v) && v.length <= 2 * MAX_CONTACTS && v.every((n) => typeof n === 'string' && CODENAME_RE.test(n)) ? new Set(v) : null);
      const kept = names(body.contacts ?? []);
      const gone = names(body.gone ?? []);
      const agents = body.agents ?? {};
      if (!kept || !gone || agents === null || typeof agents !== 'object' || Array.isArray(agents)) throw new HttpError(400, 'bad_request', 'Malformed request.');
      if (gone.size > 0 && me.kind === 'agent') throw new HttpError(403, 'forbidden', 'An AI agent cannot delete its connection. The person who set it up can.');
      // (its count of invitations starts from these records: it goes on file before any of them is deleted)
      await changeCounts(me, (c) => c, true);
      const rows = await backend.channelsOf(me.id);
      const otherId = (r) => (r.a === me.id ? r.b : r.a);
      const ops = new Map((await backend.operativesByIds(rows.map(otherId))).map(openOperative).map((o) => [o.id, o]));
      // An AI agent deleted from here gives its place back once, whether
      // it is asked here or through /agents/remove, however often.
      const deleteAgent = (agent) => dropAgent(me, agent);
      for (const r of rows) {
        const other = ops.get(otherId(r));
        const info = channelInfo(r);
        // A record of an account that is gone, or one that cannot be read, is of no use to anyone.
        if (!other || !info || other.role === 'retired' || dormant(other)) {
          // (an AI agent whose deletion failed half way is finished first, for whoever set it up)
          if (other?.role === 'retired' && other.kind === 'agent' && inviterOf(r, me, other) === me.id) await deleteAgent(other);
          await backend.removeChannel(me.id, otherId(r));
          continue;
        }
        // (the admin's note of an organizer is the admin's alone to take off the books)
        if ((gone.has(other.codename) && (info.linked === true || info.sponsor === me.id)) || (info.linked !== true && info.sponsor === me.id && kept.has(other.codename))) {
          // (an AI agent talks only to whoever set it up: deleting that connection deletes the agent's account)
          if (info.linked === true && other.kind === 'agent' && inviterOf(r, me, other) === me.id) await deleteAgent(other);
          await backend.removeChannel(me.id, other.id);
          continue;
        }
        if (info.linked !== true || !kept.has(other.codename) || info.done?.[me.id] === true) continue;
        if (other.kind === 'agent' && inviterOf(r, me, other) === me.id) {
          // Once: whoever holds the account's keys later cannot change who may delete the agent.
          const refund = Object.hasOwn(agents, other.codename) ? agents[other.codename] : null;
          if (typeof refund !== 'string' || !INVITE_REFUND_RE.test(refund)) throw new HttpError(400, 'bad_request', 'Malformed request.');
          const [row] = await backend.operativesByIds([other.id]);
          const current = openOperative(row);
          if (current && current.role !== 'retired' && current.owner == null) {
            const { id, phone_e164, created_at, ...record } = current;
            if (!(await backend.updateOperative(id, sealOperative(id, { ...record, owner: refund }), row.sealed))) throw new HttpError(409, 'conflict', 'That account changed while this was in progress. Try again.');
          }
        }
        if (info.done?.[other.id] === true) await backend.removeChannel(me.id, other.id);
        else if (!(await backend.updateChannel(me.id, other.id, sealChannel(me.id, other.id, { ...info, done: { ...info.done, [me.id]: true } }), r.sealed))) {
          throw new HttpError(409, 'conflict', 'That connection changed while this was in progress. Try again.');
        }
      }
      return json(200, { done: true });
    },

    // Replace this account's keys (moving to a passkey, changing a PIN).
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
    // nothing can be put in them again. The account and each contact then
    // agree on a new secret at their meeting place, which follows from the
    // new keys (see /meet/leave).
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
      // Its open invitations go too: their links are in the contact list,
      // which whoever held the old keys could read. (One that was used a
      // moment ago stays until the device has collected its hello.)
      const invites = body.invites ?? [];
      if (!Array.isArray(invites) || invites.length > MAX_INVITES_AT_ONCE) throw new HttpError(400, 'bad_request', 'Malformed request.');
      for (const entry of invites) ownInviteEntry(entry); // (all sound, before anything is closed)
      await countCloses(me, close);
      const destroyed = await emptyBoxes(close, 'keys_changed');
      for (const entry of invites) await closeInvite(me, entry, 'unused');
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
      const [drops, closed] = await Promise.all([backend.dropsByBoxes(ixs).then(settleRows), closedHow(ixs)]);
      return json(200, {
        // (in the order asked; a started message that was never handed in is not shown once its time is up)
        boxes: ixs.map((ix) => drops.filter((d) => d.box === ix).sort((a, b) => a.created_at.localeCompare(b.created_at)).map(dropSummary)),
        // for each: null, or how it was closed for good (`gone`: the connection was deleted; `keys_changed`: the two make a new one)
        closed,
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
    // account deleted, and nothing of the mailbox is kept.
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
  for (const old of [
    '/drops/create', '/drops/deposit', '/drops/open', '/drops/burn', '/drops/recall', '/receipts', '/receipts/shred', '/transport/send',
    // (and from before connections moved to the devices, 2026-12-11)
    '/contacts/handover', '/contacts/remove', '/invites/list', '/invites/revoke', '/invites/open', '/invites/accept',
  ]) {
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
