// D3Dr0p cryptographic core. Runs unchanged in the browser, in Node (agent SDK)
// and on the server (signature checks only). No state, no I/O.
import { ed25519, x25519, ristretto255_oprf } from '@noble/curves/ed25519.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { chacha20poly1305, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

export const PROTOCOL = 'd3dr0p/v1';
export const ENVELOPE_PREFIX = 'D3D2';
// Which way of working a page or agent file knows (3: messages are filed under mailboxes). An older one is told to reload.
export const GENERATION = 4;
/** Sizes of the post-quantum key (ML-KEM-1024, FIPS 203): its public half and what it adds to every message. */
export const KEM_PUB_BYTES = 1568;
export const KEM_CT_BYTES = 1568;
export const MIN_PASSPHRASE = 40;
export const MAX_MESSAGE_BYTES = 2000;
export const CODENAME_RE = /^[a-z0-9][a-z0-9_-]{2,23}$/;
export const DROP_ID_RE = /^[0-9A-HJKMNP-TV-Z]{10}$/;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

export const utf8 = (s) => enc.encode(s);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export function b64u(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function unb64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('bad encoding');
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function hex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function sha256hex(data) {
  return hex(sha256(typeof data === 'string' ? utf8(data) : data));
}

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function randomId(len = 10) {
  const r = randomBytes(len);
  let s = '';
  for (let i = 0; i < len; i++) s += CROCKFORD[r[i] & 31];
  return s;
}

export function randomToken(bytes = 32) {
  return b64u(randomBytes(bytes));
}

export function normalizeCodename(raw) {
  return String(raw ?? '').trim().toLowerCase();
}

export function normalizePassphrase(raw) {
  return String(raw ?? '').normalize('NFKC').trim();
}

/** Human-readable problem with a passphrase, or null if it is acceptable. */
export function passphraseProblem(raw) {
  const p = normalizePassphrase(raw);
  if (p.length < MIN_PASSPHRASE) return `A passphrase must be at least ${MIN_PASSPHRASE} characters (yours is ${p.length}).`;
  if (new Set(p).size < 10) return 'That passphrase is too repetitive.';
  return null;
}

// What the slow hash gives is cut into three keys: 32 bytes for X25519
// (encryption), 32 for Ed25519 (signing) and 64 for ML-KEM-1024, the
// post-quantum key every message is also encrypted to. The first 64 bytes
// are what they were before the third key existed (scrypt's output is made
// block by block), so an account's first two keys did not change when it
// got its third.
const IDENTITY_SEED_BYTES = 128;
function identityFromSeed(codename, seed) {
  const encPriv = seed.slice(0, 32);
  const sigPriv = seed.slice(32, 64);
  const kemSeed = seed.slice(64, 128);
  seed.fill(0);
  const kem = ml_kem1024.keygen(kemSeed);
  kemSeed.fill(0);
  return {
    codename,
    encPriv,
    sigPriv,
    kemPriv: kem.secretKey,
    encPub: x25519.getPublicKey(encPriv),
    sigPub: ed25519.getPublicKey(sigPriv),
    kemPub: kem.publicKey,
  };
}

/**
 * Derive an operative's identity from codename + passphrase. Deterministic:
 * the same pair always yields the same keys, so nothing has to be stored.
 * scrypt (64 MB) makes guessing passphrases expensive.
 */
export async function deriveIdentity(codenameRaw, passphraseRaw) {
  const codename = normalizeCodename(codenameRaw);
  if (!CODENAME_RE.test(codename)) throw new Error('A username is 3 to 24 characters: letters, digits, - or _.');
  const problem = passphraseProblem(passphraseRaw);
  if (problem) throw new Error(problem);
  const seed = await scryptAsync(utf8(normalizePassphrase(passphraseRaw)), utf8(`${PROTOCOL}/identity/${codename}`), {
    N: 2 ** 16, r: 8, p: 1, dkLen: IDENTITY_SEED_BYTES,
  });
  return identityFromSeed(codename, seed);
}

// ---- passkey identities ------------------------------------------------------
// A second way to hold an identity, with nothing long to remember: the keys
// are derived from a secret that only the operative's passkey can produce
// (released by Face ID or the like) together with a short PIN. The passkey
// secret is 32 random bytes, so nobody without the device can even start
// guessing; the PIN means the device and its unlock code are still not enough.

export const MIN_PIN = 6;
export const MAX_PIN = 12;
/** The fixed input every D3Dr0p passkey is asked to evaluate (WebAuthn PRF extension). */
export const PASSKEY_PRF_INPUT = sha256(utf8(`${PROTOCOL}/passkey-prf`));

export function normalizePin(raw) {
  return String(raw ?? '').replace(/\s+/g, '');
}

/**
 * Human-readable problem with a PIN, or null if it is acceptable. A PIN is
 * letters and digits (capitals count as different letters), nothing else.
 */
export function pinProblem(raw) {
  const pin = normalizePin(raw);
  if (!/^[A-Za-z0-9]*$/.test(pin)) return 'A PIN is letters and digits only.';
  if (pin.length < MIN_PIN) return `A PIN must be at least ${MIN_PIN} characters.`;
  if (pin.length > MAX_PIN) return `A PIN must be at most ${MAX_PIN} characters.`;
  const digits = /^\d+$/.test(pin);
  const steps = new Set();
  for (let i = 1; i < pin.length; i++) {
    steps.add(digits ? (Number(pin[i]) - Number(pin[i - 1]) + 10) % 10 : pin.charCodeAt(i) - pin.charCodeAt(i - 1));
  }
  // one repeated character, or a straight run up or down (123456, 987654, 890123, abcdef)
  if (steps.size === 1 && (digits ? [0, 1, 9] : [0, 1, -1]).includes([...steps][0])) return 'That PIN is too easy to guess.';
  const half = pin.length / 2;
  if (new Set(pin).size <= 2 || (Number.isInteger(half) && pin.slice(0, half) === pin.slice(half))) {
    return 'That PIN is too easy to guess.';
  }
  return null;
}

// ---- server-checked PIN ----------------------------------------------------
//
// Keys made from the passkey secret and the PIN alone could be attacked by
// someone who holds the passkey secret (the unlocked phone) and anything to
// check a guess against (a public key, a security code): they try PINs on
// their own machine until one fits. So the station takes a blind part in
// turning the PIN into keys (an
// oblivious pseudorandom function, RFC 9497 over ristretto255): the device
// sends the PIN hidden under a random blind, the station applies a secret of
// its own without learning the PIN or the result, and the result goes into
// the key derivation. Every guess now needs the station, and the station
// counts them.

const oprf = ristretto255_oprf.oprf;
const pinInput = (pinRaw) => utf8(`${PROTOCOL}/pin\n${normalizePin(pinRaw)}`);

/**
 * What a device tells the station about its passkey: a value only a holder
 * of the passkey secret can produce, and which says nothing about the secret.
 * The station folds it into its own secret, so its answers are useless to
 * anyone else and cannot be collected in advance.
 */
export function pinTag(passkeySecret) {
  if (!(passkeySecret instanceof Uint8Array) || passkeySecret.length !== 32) throw new Error('The passkey did not release a usable secret.');
  return b64u(hkdf(sha256, passkeySecret, utf8(`${PROTOCOL}/pin-tag`), utf8('tag'), 32));
}

/** Device, step 1: hide the PIN. Send `blinded` to the station; keep the rest. */
export function pinBlind(pinRaw) {
  const problem = pinProblem(pinRaw);
  if (problem) throw new Error(problem);
  const input = pinInput(pinRaw);
  const { blind, blinded } = oprf.blind(input);
  return { input, blind, blinded: b64u(blinded) };
}

/** Station: apply the station's secret for this account (`seed`, 32 bytes) to a hidden PIN. */
export function pinEvaluate(seed, blindedB64) {
  if (typeof blindedB64 !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(blindedB64)) throw new Error('malformed');
  const { secretKey } = oprf.deriveKeyPair(seed, utf8(`${PROTOCOL}/pin-key`));
  try {
    return b64u(oprf.blindEvaluate(secretKey, unb64u(blindedB64))); // throws on anything that is not a proper group element
  } finally { secretKey.fill(0); }
}

/** Device, step 2: remove the blind. 64 bytes that depend on the PIN and on the station's secret. */
export function pinFinalize(state, evaluatedB64) {
  try {
    if (typeof evaluatedB64 !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(evaluatedB64)) throw new Error('The server sent an unusable answer.');
    return oprf.finalize(state.input, state.blind, unb64u(evaluatedB64));
  } finally {
    state.input.fill(0);
    state.blind.fill(0);
  }
}

/**
 * Derive an identity from a passkey secret, a PIN and the station's answer
 * for that PIN (`hardened`, from pinFinalize). Deterministic like the others.
 * The slow hash stays, so that even someone holding the station's secret and
 * the passkey secret pays for every guess.
 */
export async function deriveIdentityFromPasskeyAndStation(codenameRaw, passkeySecret, pinRaw, hardened) {
  const codename = normalizeCodename(codenameRaw);
  if (!CODENAME_RE.test(codename)) throw new Error('A username is 3 to 24 characters: letters, digits, - or _.');
  if (!(passkeySecret instanceof Uint8Array) || passkeySecret.length !== 32) throw new Error('The passkey did not release a usable secret.');
  if (!(hardened instanceof Uint8Array) || hardened.length !== 64) throw new Error('The server sent an unusable answer.');
  const problem = pinProblem(pinRaw);
  if (problem) throw new Error(problem);
  const salt = concat(utf8(`${PROTOCOL}/identity-passkey-2/${codename}\n`), passkeySecret, hardened);
  const seed = await scryptAsync(utf8(normalizePin(pinRaw)), salt, { N: 2 ** 16, r: 8, p: 1, dkLen: IDENTITY_SEED_BYTES });
  salt.fill(0);
  return identityFromSeed(codename, seed);
}

/** Zero the private halves of an identity. */
/**
 * A private copy of an identity's keys, for one operation that must outlive
 * the original (which may be wiped at any moment). Kept next to wipeIdentity
 * on purpose: every private key wiped there is copied here, so wiping the
 * copy never reaches into the original.
 */
export function copyIdentity(id) {
  return { ...id, encPriv: id.encPriv.slice(), sigPriv: id.sigPriv.slice(), kemPriv: id.kemPriv.slice() };
}

export function wipeIdentity(id) {
  if (!id) return;
  id.encPriv?.fill(0);
  id.sigPriv?.fill(0);
  id.kemPriv?.fill(0);
  id.wiped = true; // the client refuses to sign with it from here on
}

export function publicIdentity(id) {
  return { codename: id.codename, enc_pub: b64u(id.encPub), sig_pub: b64u(id.sigPub), kem_pub: b64u(id.kemPub) };
}

/**
 * Short fingerprint two operatives can compare out of band. It covers all
 * three public keys, so a station that swapped any of them, the post-quantum
 * one included, shows a different code. (An account that has no post-quantum
 * key on file yet gets a code from its two older keys; nobody can write to
 * it until it has one, and its code changes when it does.)
 */
export function keyFingerprint(encPubB64, sigPubB64, kemPubB64) {
  const parts = [unb64u(encPubB64), unb64u(sigPubB64)];
  if (kemPubB64 != null) parts.push(utf8(`\n${PROTOCOL}/kem\n`), sha256(unb64u(kemPubB64)));
  const h = sha256hex(concat(...parts)).slice(0, 16).toUpperCase();
  return h.match(/.{4}/g).join(' ');
}

export function fragmentFingerprint(fragmentB64) {
  return sha256hex(unb64u(fragmentB64)).slice(0, 16).toUpperCase();
}

// ---- key hygiene ---------------------------------------------------------

/** A usable Ed25519 public key: on the curve, not small-order, torsion-free. */
export function isSoundSigPub(b64) {
  try {
    const bytes = unb64u(b64);
    if (bytes.length !== 32 || b64u(bytes) !== b64) return false; // (one spelling per key: keys are compared as text)
    const point = ed25519.Point.fromBytes(bytes);
    return !point.isSmallOrder() && point.isTorsionFree();
  } catch {
    return false;
  }
}

/** A usable X25519 public key: 32 bytes and not a low-order point. */
export function isSoundEncPub(b64) {
  try {
    const bytes = unb64u(b64);
    if (bytes.length !== 32 || b64u(bytes) !== b64) return false;
    x25519.getSharedSecret(randomBytes(32), bytes); // throws on low-order points
    return true;
  } catch {
    return false;
  }
}

const KEM_PUB_RE = new RegExp(`^[A-Za-z0-9_-]{${Math.ceil((KEM_PUB_BYTES * 4) / 3)}}$`);
/** A usable ML-KEM-1024 public key: the right length, and every number in it in range (the check FIPS 203 asks for). */
export function isSoundKemPub(b64) {
  try {
    if (typeof b64 !== 'string' || !KEM_PUB_RE.test(b64)) return false;
    const bytes = unb64u(b64);
    if (bytes.length !== KEM_PUB_BYTES || b64u(bytes) !== b64) return false;
    ml_kem1024.encapsulate(bytes); // throws on a key that is not one
    return true;
  } catch {
    return false;
  }
}

/** A well-formed signing key that nobody holds the private half of in practice. */
export const DECOY_SIG_PUB = b64u(ed25519.getPublicKey(sha256(utf8(`${PROTOCOL}/decoy`))));

// ---- request signing -------------------------------------------------------
// A signature covers the station it is meant for, the route, a timestamp, a
// one-time nonce and the exact body, so it cannot be replayed elsewhere,
// re-aimed at another endpoint or reused.

function authMessage({ station, route, ts, nonce, body }) {
  return utf8(`${PROTOCOL}/auth\n${station}\n${route}\n${ts}\n${nonce}\n${sha256hex(body)}`);
}

export function signRequest(identity, fields) {
  return b64u(ed25519.sign(authMessage(fields), identity.sigPriv));
}

export function verifyRequest(sigPubB64, fields, sigB64) {
  try {
    // zip215: false = strict RFC 8032 verification (rejects small-order tricks)
    return ed25519.verify(unb64u(sigB64), authMessage(fields), unb64u(sigPubB64), { zip215: false });
  } catch {
    return false;
  }
}

// ---- key rotation ----------------------------------------------------------
// Replacing an operative's keys takes two signatures: the request itself is
// signed with the old key (as every request is), and it carries this proof,
// signed with the new key, that whoever asks really holds the new one.

function rotationMessage({ station, codename, enc_pub, sig_pub, kem_pub, ts }) {
  return utf8(`${PROTOCOL}/rotate2\n${station}\n${codename}\n${enc_pub}\n${sig_pub}\n${sha256hex(String(kem_pub))}\n${ts}`);
}

export function signRotation(newIdentity, { station, ts }) {
  return b64u(ed25519.sign(rotationMessage({ station, ts, ...publicIdentity(newIdentity) }), newIdentity.sigPriv));
}

export function verifyRotation(fields, proofB64) {
  try {
    return ed25519.verify(unb64u(proofB64), rotationMessage(fields), unb64u(fields.sig_pub), { zip215: false });
  } catch {
    return false;
  }
}

// ---- drops -----------------------------------------------------------------

// The message key is made from four secrets, and all four are needed:
//   dh1   an X25519 exchange with a one-time key (nothing of the sender's opens it later)
//   dh2   the X25519 exchange between sender and recipient (says who sent it)
//   kem   a secret sent under the recipient's ML-KEM-1024 key (holds if X25519 is ever broken, by a quantum computer or otherwise)
//   fragment  held by the station until the message is read or expires
// and it is tied to both usernames, every public key involved and the exact
// post-quantum ciphertext, so none of them can be swapped for another.
function dropKey({ dh1, dh2, kem, fragment, dropId, ephPub, senderPub, recipientPub, kemCt, recipientKemPub, from, to }) {
  const ikm = concat(dh1, dh2, kem, fragment);
  const okm = hkdf(
    sha512,
    ikm,
    utf8(dropId),
    concat(utf8(`${PROTOCOL}/drop2\n${from}\n${to}\n`), ephPub, senderPub, recipientPub, sha256(kemCt), sha256(recipientKemPub)),
    44,
  );
  const out = { key: okm.slice(0, 32), nonce: okm.slice(32, 44) };
  ikm.fill(0);
  okm.fill(0);
  return out;
}

// Messages are padded to a multiple of PAD_BLOCK bytes before encryption so the
// length of the text message only reveals a rough size, not the exact length.
const PAD_BLOCK = 32;
function pad(msg) {
  const out = new Uint8Array(Math.ceil((msg.length + 2) / PAD_BLOCK) * PAD_BLOCK);
  out[0] = msg.length >> 8;
  out[1] = msg.length & 0xff;
  out.set(msg, 2);
  return out;
}
function unpad(padded) {
  const len = (padded[0] << 8) | padded[1];
  if (padded.length < 2 || padded.length % PAD_BLOCK !== 0 || len > padded.length - 2) throw new Error('bad padding');
  return padded.slice(2, 2 + len);
}

/**
 * Encrypt a message for one recipient (see dropKey for what goes into the
 * key). Destroying the server-held fragment makes the envelope permanently
 * unreadable, also for someone who kept a copy of it.
 */
export function sealDrop({ plaintext, dropId, fragmentB64, sender, recipient }) {
  const msg = utf8(plaintext);
  if (msg.length === 0) throw new Error('Nothing to encrypt.');
  if (msg.length > MAX_MESSAGE_BYTES) throw new Error('That message is too long.');
  if (!DROP_ID_RE.test(dropId)) throw new Error('Bad drop id.');
  if (!isSoundKemPub(recipient.kem_pub)) throw new Error('That contact has no post-quantum key on file yet. They need to sign in to D3Dr0p once; then try again.');
  const recipientPub = unb64u(recipient.enc_pub);
  const recipientKemPub = unb64u(recipient.kem_pub);
  const fragment = unb64u(fragmentB64);
  const eph = randomBytes(32);
  const ephPub = x25519.getPublicKey(eph);
  const { cipherText: kemCt, sharedSecret: kem } = ml_kem1024.encapsulate(recipientKemPub);
  const { key, nonce } = dropKey({
    dh1: x25519.getSharedSecret(eph, recipientPub),
    dh2: x25519.getSharedSecret(sender.encPriv, recipientPub),
    kem, fragment, dropId, ephPub, senderPub: sender.encPub, recipientPub, kemCt, recipientKemPub,
    from: sender.codename, to: recipient.codename,
  });
  const padded = pad(msg);
  const ct = chacha20poly1305(key, nonce, utf8(dropId)).encrypt(padded);
  eph.fill(0); kem.fill(0); key.fill(0); fragment.fill(0); padded.fill(0); msg.fill(0);
  return `${ENVELOPE_PREFIX}.${dropId}.${b64u(concat(ephPub, kemCt, ct))}`;
}

// An encrypted message is `D3D2.<id>.<base64url(one-time X25519 key ‖ ML-KEM ciphertext ‖ sealed text)>`.
const ENVELOPE_FIXED_BYTES = 32 + KEM_CT_BYTES + 16;
const b64Len = (bytes) => Math.ceil((bytes * 4) / 3);
/** The shortest and longest an encrypted message's last part can be, in characters. */
export const MIN_ENVELOPE_BODY = b64Len(ENVELOPE_FIXED_BYTES + PAD_BLOCK);
export const MAX_ENVELOPE_BODY = b64Len(ENVELOPE_FIXED_BYTES + Math.ceil((MAX_MESSAGE_BYTES + 2) / PAD_BLOCK) * PAD_BLOCK);
const ENVELOPE_RE = new RegExp(`^${ENVELOPE_PREFIX}\\.([0-9A-HJKMNP-TV-Z]{10})\\.([A-Za-z0-9_-]{${MIN_ENVELOPE_BODY},${MAX_ENVELOPE_BODY}})$`);

/** Take an encrypted message (`D3D2.<id>.<body>`) apart. Exactly that and nothing around it. */
export function parseEnvelope(raw) {
  const m = (typeof raw === 'string' ? raw : '').match(ENVELOPE_RE);
  const body = m ? unb64u(m[2]) : null;
  if (!body || body.length < ENVELOPE_FIXED_BYTES + PAD_BLOCK) throw new Error('The message would not open: what the server sent is not a whole D3Dr0p message.');
  return { dropId: m[1], ephPub: body.slice(0, 32), kemCt: body.slice(32, 32 + KEM_CT_BYTES), ct: body.slice(32 + KEM_CT_BYTES) };
}

export function openDrop({ envelope, fragmentB64, recipient, sender }) {
  const { dropId, ephPub, kemCt, ct } = typeof envelope === 'string' ? parseEnvelope(envelope) : envelope;
  // Whatever is wrong with it (a key that is no key, a seal that does not
  // fit, contents that are not text), the answer is the same plain sentence.
  let key = null;
  let kem = null;
  let fragment = null;
  let plain = null;
  try {
    const senderPub = unb64u(sender.enc_pub);
    fragment = unb64u(fragmentB64);
    // (a ciphertext made for another key, or a damaged one, gives a secret that opens nothing: ML-KEM never says which)
    kem = ml_kem1024.decapsulate(kemCt, recipient.kemPriv);
    let nonce;
    ({ key, nonce } = dropKey({
      dh1: x25519.getSharedSecret(recipient.encPriv, ephPub),
      dh2: x25519.getSharedSecret(recipient.encPriv, senderPub),
      kem, fragment, dropId, ephPub, senderPub, recipientPub: recipient.encPub, kemCt, recipientKemPub: recipient.kemPub,
      from: sender.codename, to: recipient.codename,
    }));
    const padded = chacha20poly1305(key, nonce, utf8(dropId)).decrypt(ct);
    plain = unpad(padded);
    padded.fill(0);
    return dec.decode(plain);
  } catch {
    throw new Error('The message would not open. It was damaged on the way, or it was not sent to this account.');
  } finally {
    key?.fill(0); kem?.fill(0); fragment?.fill(0); plain?.fill(0);
  }
}

// ---- sealed requests (the relay) ---------------------------------------------
//
// Requests reach the server through a relay (the site's own host), which
// passes them on without the caller's internet address. So that the relay in
// turn learns nothing of what it passes on (which account, which mailbox,
// which route, what answer), every request is encrypted to a key only the
// server has, and the answer comes back under a key only the caller has:
//
//   request  = one-time X25519 public key (32) ‖ ChaCha20-Poly1305(frame)
//   frame    = u16 header length ‖ u32 body length ‖ header (JSON: route and
//              the request's own headers) ‖ body ‖ zeros up to a whole number
//              of RELAY_PAD bytes
//   response = nonce (12 random bytes) ‖ ChaCha20-Poly1305(u16 status ‖ u32
//              length ‖ body ‖ zeros)
//
// Both keys come from one X25519 exchange between a key made for this one
// request and the server's key (HKDF-SHA256, bound to both public keys). A
// new one-time key per request means two requests cannot be told to come
// from the same device by it. The answer's nonce is picked by the server for
// each answer: a relay that sends the same request on twice gets two answers
// that share nothing (with a fixed nonce it could have laid a known answer
// over an unknown one and read it). This layer hides a request from the
// relay; it is not what keeps messages secret (they are encrypted before
// they get here), it is X25519 only, and whoever later gets the server's key
// can open requests that were kept (the server's key does not change per
// request).
const RELAY_PAD = 1024;
const RELAY_OVERHEAD = 32 + 16;
function relayKeys(shared, onePub, serverPub) {
  const okm = hkdf(sha256, shared, concat(onePub, serverPub), utf8(`${PROTOCOL}/relay`), 76);
  shared.fill(0);
  const keys = { reqKey: okm.slice(0, 32), reqNonce: okm.slice(32, 44), resKey: okm.slice(44, 76) };
  okm.fill(0);
  return keys;
}
function relayFrame(head, body) {
  const out = new Uint8Array(Math.ceil((6 + head.length + body.length) / RELAY_PAD) * RELAY_PAD);
  const view = new DataView(out.buffer);
  view.setUint16(0, head.length);
  view.setUint32(2, body.length);
  out.set(head, 6);
  out.set(body, 6 + head.length);
  return out;
}
function relayUnframe(frame) {
  if (frame.length < 6 || frame.length % RELAY_PAD !== 0) throw new Error('bad frame');
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const [h, b] = [view.getUint16(0), view.getUint32(2)];
  if (6 + h + b > frame.length) throw new Error('bad frame');
  return { head: frame.subarray(6, 6 + h), body: frame.subarray(6 + h, 6 + h + b) };
}
const relayStatus = (n) => new Uint8Array([n >> 8, n & 0xff]);

/** The public half of the server's relay key, as /health gives it out. */
export function relayPublic(serverPriv) {
  return b64u(x25519.getPublicKey(serverPriv));
}

/**
 * Wrap one request for the server. `request` is { route, headers, body }
 * (body a string). Returns the bytes to send and `open`, which turns the
 * bytes that come back into { status, text }.
 */
export function relaySeal(serverPubB64, { route, headers = {}, body = '' }) {
  const serverPub = unb64u(serverPubB64);
  if (serverPub.length !== 32) throw new Error('bad relay key');
  const onePriv = randomBytes(32);
  const onePub = x25519.getPublicKey(onePriv);
  const keys = relayKeys(x25519.getSharedSecret(onePriv, serverPub), onePub, serverPub); // (throws on a key that is no key)
  onePriv.fill(0);
  const frame = relayFrame(utf8(JSON.stringify({ route, headers })), utf8(body));
  const packet = concat(onePub, chacha20poly1305(keys.reqKey, keys.reqNonce).encrypt(frame));
  return {
    packet,
    open(bytes) {
      if (!(bytes instanceof Uint8Array) || bytes.length < 12 + 16 + RELAY_PAD) throw new Error('bad answer');
      const { head, body: text } = relayUnframe(chacha20poly1305(keys.resKey, bytes.subarray(0, 12)).decrypt(bytes.subarray(12)));
      if (head.length !== 2) throw new Error('bad frame');
      return { status: (head[0] << 8) | head[1], text: dec.decode(text) };
    },
  };
}

/**
 * The server's side: unwrap a request. Returns { route, headers, body },
 * `once` (the request's one-time key as text: a server can remember it and
 * refuse the same request a second time) and `seal(status, text)`, which
 * wraps the answer for whoever sent it. Throws on anything that was not
 * sealed to this key.
 */
export function relayOpen(serverPriv, packet) {
  if (!(packet instanceof Uint8Array) || packet.length < RELAY_OVERHEAD + RELAY_PAD || (packet.length - RELAY_OVERHEAD) % RELAY_PAD !== 0) throw new Error('bad packet');
  const onePub = packet.subarray(0, 32);
  const keys = relayKeys(x25519.getSharedSecret(serverPriv, onePub), onePub, x25519.getPublicKey(serverPriv));
  const { head, body } = relayUnframe(chacha20poly1305(keys.reqKey, keys.reqNonce).decrypt(packet.subarray(32)));
  const { route, headers } = JSON.parse(dec.decode(head));
  if (typeof route !== 'string' || headers === null || typeof headers !== 'object' || Array.isArray(headers)) throw new Error('bad frame');
  // (names and values that are safe to hand to anything that takes HTTP headers)
  for (const [k, v] of Object.entries(headers)) if (typeof v !== 'string' || !/^[a-z0-9-]{1,40}$/.test(k) || !/^[\x20-\x7e]{0,200}$/.test(v)) throw new Error('bad frame');
  return {
    route,
    headers,
    body: dec.decode(body),
    once: b64u(onePub),
    seal(status, text) {
      const nonce = randomBytes(12); // a new one for every answer, also for the same request answered twice
      return concat(nonce, chacha20poly1305(keys.resKey, nonce).encrypt(relayFrame(relayStatus(status), utf8(text))));
    },
  };
}

// ---- mailboxes -------------------------------------------------------------
//
// Two connected people share a secret (a "tie": 32 random bytes that each
// keeps in their own contact list and the station never sees). From it both
// make the same two mailboxes, one for each direction. A mailbox is a signing
// key: its public half is the address the station files messages under, and
// requests about the mailbox are signed with its private half, not with an
// account's key. So the station can tell that whoever asks holds the mailbox,
// and nothing about which accounts those are.

export const TIE_BYTES = 32;
const TIE_RE = /^[A-Za-z0-9_-]{43}$/;
export const isSoundTie = (b64) => typeof b64 === 'string' && TIE_RE.test(b64) && b64u(unb64u(b64)) === b64;
export const newTie = () => b64u(randomBytes(TIE_BYTES));

/** The mailbox for messages from `from` to `to`: `{ box, sigPriv }`. Usable with signRequest as it is. */
export function boxKeys(tieB64, from, to) {
  if (!isSoundTie(tieB64) || !CODENAME_RE.test(from) || !CODENAME_RE.test(to) || from === to) throw new Error('No mailbox can be made from that.');
  const tie = unb64u(tieB64);
  try {
    const sigPriv = hkdf(sha256, tie, utf8(`${PROTOCOL}/box`), utf8(`${from}\n${to}`), 32);
    return { box: b64u(ed25519.getPublicKey(sigPriv)), sigPriv };
  } finally { tie.fill(0); }
}

/** A mailbox address is an Ed25519 public key in its one accepted spelling. */
export const isSoundBox = (b64) => isSoundSigPub(b64);

// ---- handing a tie to a contact ---------------------------------------------
//
// Whoever makes a tie passes it to the other person locked exactly like a
// message (for both of the reader's keys, and bound to the sender's: it
// opens only if it was made with the sender's private key), so only that
// contact can open it and they can tell who it is from.

const HANDOVER_ID = 'HAND0VER00';
const HANDOVER_FRAGMENT = b64u(sha256(utf8(`${PROTOCOL}/handover`)));

/** `bound`: what else it is made for (see sealHello); it opens only when the same is given. */
export function sealTie(tieB64, sender, recipient, bound = HANDOVER_FRAGMENT) {
  if (!isSoundTie(tieB64)) throw new Error('That is not a tie.');
  return sealDrop({ plaintext: tieB64, dropId: HANDOVER_ID, fragmentB64: bound, sender, recipient });
}

/** Throws unless `sealed` is a tie from `sender` for `recipient` (and, if it was `bound` to something, for that). */
export function openTie(sealed, recipient, sender, bound = HANDOVER_FRAGMENT) {
  const envelope = parseEnvelope(sealed);
  if (envelope.dropId !== HANDOVER_ID) throw new Error('That is not a tie.');
  const tie = openDrop({ envelope, fragmentB64: bound, recipient, sender });
  if (!isSoundTie(tie)) throw new Error('That is not a tie.');
  return tie;
}

// ---- connections ---------------------------------------------------------------
//
// Who is connected with whom is known to the two devices and nobody else: the
// station keeps no list of it. What takes the place of such a list:
//
// A card. Every account has an address under which the station hands out its
// public keys to whoever asks, without asking who they are: 16 random bytes
// its owner picked. An account gives its card to the people it connects with
// (it is in every invitation it sends), and they look its keys up by it, so
// nobody can go through usernames to see who exists.
//
// An invitation. Its link holds 18 random bytes and the inviter's card.
// From the random bytes follow the code the station knows the invitation by
// (it never sees the link itself) and a key for the note the invited person
// leaves for the inviter when they use it (a "hello": who they are, and the
// secret the two will share from then on, locked for the inviter's keys like
// a message). The station keeps the hello under the invitation's code until
// the inviter's device collects it; it can read none of it. What the inviter
// keeps to itself (`keep`) is how it later proves the invitation was its own.
//
// A meeting place. When one of two contacts changes keys, the secret they
// shared is finished (whoever had the old keys could read it). They agree on
// a new one at an address that follows from an exchange between their
// current keys, which only the two of them can work out: whoever gets there
// first leaves a new secret, locked for the other's keys.

export const CARD_BYTES = 16;
const CARD_RE = /^[A-Za-z0-9_-]{22}$/;
export const isSoundCard = (b64) => typeof b64 === 'string' && CARD_RE.test(b64) && b64u(unb64u(b64)) === b64;
export const newCard = () => b64u(randomBytes(CARD_BYTES));

const INVITE_SECRET_BYTES = 18;
const INVITE_SECRET_CHARS = 24;
const INVITE_LINK_RE = /^[A-Za-z0-9_-]{46}$/;
const KEEP_RE = /^[A-Za-z0-9_-]{22}$/;
export const INVITE_REFUND_RE = /^[A-Za-z0-9_-]{43}$/;
const keepMark = (label, keep) => {
  if (typeof keep !== 'string' || !KEEP_RE.test(keep) || b64u(unb64u(keep)) !== keep) throw new Error('That is not an invitation of this account.');
  return b64u(sha256(concat(utf8(`${PROTOCOL}/${label}\n`), unb64u(keep))));
};
/**
 * What the station is given in place of `keep`. `inviteRefund`: filed with
 * the invitation; the station checks `keep` against it later. `inviteMade`:
 * filed with the inviter's own count of invitations. `inviteGone`: likewise,
 * once an AI agent set up with the invitation was deleted. None of the three
 * can be worked out from another, so nothing on file connects an invitation
 * with whoever made it.
 */
export const inviteRefund = (keep) => keepMark('invite-refund', keep);
export const inviteMade = (keep) => keepMark('invite-made', keep);
export const inviteGone = (keep) => keepMark('invite-gone', keep);
/** A new invitation from the account whose card this is: `{ link, keep, refund, made }`. Only `refund` and `made` (and the code, see inviteParts) go to the station. */
export function newInvite(card) {
  if (!isSoundCard(card)) throw new Error('That is not a card.');
  const keep = b64u(randomBytes(16));
  return { link: `${b64u(randomBytes(INVITE_SECRET_BYTES))}${card}`, keep, refund: inviteRefund(keep), made: inviteMade(keep) };
}
export const isInviteLink = (link) => typeof link === 'string' && INVITE_LINK_RE.test(link) && isSoundCard(link.slice(INVITE_SECRET_CHARS));
/** What follows from an invitation's link: the `code` the station knows it by, the inviter's `card`, and the `key` of its hello (the caller wipes it). */
export function inviteParts(link) {
  if (!isInviteLink(link)) throw new Error('That is not an invitation.');
  const secret = unb64u(link.slice(0, INVITE_SECRET_CHARS));
  try {
    return {
      code: b64u(hkdf(sha256, secret, utf8(`${PROTOCOL}/invite`), utf8('code'), 18)),
      key: hkdf(sha256, secret, utf8(`${PROTOCOL}/invite`), utf8('hello'), 32),
      card: link.slice(INVITE_SECRET_CHARS),
    };
  } finally { secret.fill(0); }
}

/** What ties the secret in a hello to the one invitation it answers: moved under another invitation, it does not open. */
const helloBound = (code) => b64u(sha256(utf8(`${PROTOCOL}/hello-tie\n${code}`)));
const HELLO_WHO_BYTES = 96;
const HELLO_WHO_CHARS = b64Len(24 + HELLO_WHO_BYTES + 16);
/**
 * The note an invited account leaves for its inviter: its username and
 * card, locked with the invitation's own key, and the secret the two will
 * share, locked for the inviter's keys (`inviter`: their public keys, as
 * looked up by their card). Always the same length.
 */
export function sealHello(link, identity, card, tieB64, inviter) {
  if (!isSoundCard(card)) throw new Error('That is not a card.');
  const { code, key } = inviteParts(link);
  try {
    const text = utf8(JSON.stringify({ n: identity.codename, c: card }));
    const plain = new Uint8Array(HELLO_WHO_BYTES);
    plain[0] = text.length;
    plain.set(text, 1);
    const nonce = randomBytes(24);
    const who = b64u(concat(nonce, xchacha20poly1305(key, nonce, utf8(`${PROTOCOL}/hello\n${code}`)).encrypt(plain)));
    return `${who}.${sealTie(tieB64, identity, inviter, helloBound(code))}`;
  } finally { key.fill(0); }
}
/** Has the text the shape of a hello? (Only the inviter can tell whether it is one.) */
export function isSoundHello(hello) {
  if (typeof hello !== 'string' || hello[HELLO_WHO_CHARS] !== '.') return false;
  return /^[A-Za-z0-9_-]+$/.test(hello.slice(0, HELLO_WHO_CHARS)) && isSoundHandover(hello.slice(HELLO_WHO_CHARS + 1));
}
/** Inviter: who left this hello, `{ codename, card, sealed, bound }`. `sealed` opens with openTie (given `bound`) once their keys are looked up by the card. Throws if it was not made with this invitation. */
export function openHello(link, hello) {
  if (!isSoundHello(hello)) throw new Error('That is not a hello.');
  const { code, key } = inviteParts(link);
  try {
    const raw = unb64u(hello.slice(0, HELLO_WHO_CHARS));
    const plain = xchacha20poly1305(key, raw.subarray(0, 24), utf8(`${PROTOCOL}/hello\n${code}`)).decrypt(raw.subarray(24));
    const who = JSON.parse(dec.decode(plain.subarray(1, 1 + plain[0])));
    if (!CODENAME_RE.test(String(who?.n ?? '')) || !isSoundCard(who?.c)) throw new Error('bad');
    return { codename: who.n, card: who.c, sealed: hello.slice(HELLO_WHO_CHARS + 1), bound: helloBound(code) };
  } catch {
    throw new Error('That hello was not made with this invitation.');
  } finally { key.fill(0); }
}

/**
 * A short name for "these two accounts with the keys they have now": it
 * goes into where the two meet (see meetKeys), so that a key change on
 * either side moves their meeting place.
 * `a`, `b`: `{ codename, enc_pub, sig_pub, kem_pub }`, in either order.
 */
export function pairMark(a, b) {
  const one = (x) => `${x.codename}\n${keyFingerprint(x.enc_pub, x.sig_pub, x.kem_pub)}`;
  return b64u(sha256(utf8(`${PROTOCOL}/pair\n${[one(a), one(b)].sort().join('\n')}`)).subarray(0, 16));
}

/**
 * The meeting place of an account and one contact, for the keys both have
 * now: `{ box, sigPriv }`, used like a mailbox. Only the two can work it
 * out (it follows from an exchange between their keys). It hides where the
 * two meet; what they leave there is locked as a message is.
 */
export function meetKeys(identity, contact) {
  if (!isSoundEncPub(contact?.enc_pub) || !CODENAME_RE.test(String(contact?.codename ?? '')) || contact.codename === identity.codename) throw new Error('No meeting place can be made from that.');
  const shared = x25519.getSharedSecret(identity.encPriv, unb64u(contact.enc_pub));
  try {
    const sigPriv = hkdf(sha256, shared, utf8(`${PROTOCOL}/meet`), utf8(pairMark(publicIdentity(identity), contact)), 32);
    return { box: b64u(ed25519.getPublicKey(sigPriv)), sigPriv };
  } finally { shared.fill(0); }
}

// ---- the contact list ("book") ------------------------------------------------
//
// An account's ties live in its contact list, which the station stores as
// one locked block of a fixed size: it cannot read it, and its size says
// nothing about how many contacts are in it. The block is locked with a
// random key of its own; that key is kept next to the account's public keys,
// itself locked with a key made from the account's three private keys, so a
// key change replaces one small value and never has to touch the list.

export const BOOK_BYTES = 24576; // what the list is padded to before it is locked (room for every contact an account may have, each with its secret, card and note)
const OLD_BOOK_BYTES = 12288; // (lists saved before 2026-12-11: still opened, never written)
const blobChars = (bytes) => Math.ceil(((24 + bytes + 16) * 4) / 3);
export const BOOK_BLOB_CHARS = blobChars(BOOK_BYTES);
export const BOOK_KEY_CHARS = Math.ceil(((24 + 32 + 16) * 4) / 3);
const b64Exactly = (n) => new RegExp(`^[A-Za-z0-9_-]{${n}}$`);
const BOOK_BLOB_RE = b64Exactly(BOOK_BLOB_CHARS);
const OLD_BOOK_BLOB_RE = b64Exactly(blobChars(OLD_BOOK_BYTES));
const BOOK_KEY_RE = b64Exactly(BOOK_KEY_CHARS);
export const isSoundBookBlob = (b64) => typeof b64 === 'string' && BOOK_BLOB_RE.test(b64);
export const isSoundBookKey = (b64) => typeof b64 === 'string' && BOOK_KEY_RE.test(b64);

function bookWrapKey(identity) {
  const ikm = concat(identity.encPriv, identity.sigPriv, identity.kemPriv);
  try { return hkdf(sha256, ikm, utf8(`${PROTOCOL}/book-key`), utf8(identity.codename), 32); } finally { ikm.fill(0); }
}

/** A new key for a contact list: `{ key, wrapped }`. `wrapped` goes on file with the account. */
export function newBookKey(identity) {
  const key = randomBytes(32);
  return { key, wrapped: wrapBookKey(identity, key) };
}

/** Lock a contact list's key for an account's (new) keys. */
export function wrapBookKey(identity, key) {
  const kek = bookWrapKey(identity);
  try {
    const nonce = randomBytes(24);
    return b64u(concat(nonce, xchacha20poly1305(kek, nonce, utf8(`${PROTOCOL}/book-key\n${identity.codename}`)).encrypt(key)));
  } finally { kek.fill(0); }
}

/** Throws when `wrapped` was not locked for these keys. */
export function unwrapBookKey(identity, wrapped) {
  if (!isSoundBookKey(wrapped)) throw new Error('The contact list key is damaged.');
  const raw = unb64u(wrapped);
  const kek = bookWrapKey(identity);
  try {
    return xchacha20poly1305(kek, raw.subarray(0, 24), utf8(`${PROTOCOL}/book-key\n${identity.codename}`)).decrypt(raw.subarray(24));
  } catch {
    throw new Error('The contact list on the server was not locked with these keys.');
  } finally { kek.fill(0); }
}

export function sealBook(key, codename, book) {
  const text = utf8(JSON.stringify(book));
  if (text.length + 4 > BOOK_BYTES) throw new Error('The contact list is full.');
  const plain = new Uint8Array(BOOK_BYTES);
  new DataView(plain.buffer).setUint32(0, text.length);
  plain.set(text, 4);
  const nonce = randomBytes(24);
  try {
    return b64u(concat(nonce, xchacha20poly1305(key, nonce, utf8(`${PROTOCOL}/book\n${codename}`)).encrypt(plain)));
  } finally { plain.fill(0); text.fill(0); }
}

export function openBook(key, codename, blob) {
  if (!isSoundBookBlob(blob) && !(typeof blob === 'string' && OLD_BOOK_BLOB_RE.test(blob))) throw new Error('The contact list is damaged.');
  const raw = unb64u(blob);
  let plain;
  try {
    plain = xchacha20poly1305(key, raw.subarray(0, 24), utf8(`${PROTOCOL}/book\n${codename}`)).decrypt(raw.subarray(24));
  } catch {
    throw new Error('The contact list on the server would not open.');
  }
  try {
    const len = new DataView(plain.buffer, plain.byteOffset).getUint32(0);
    if (len > plain.length - 4) throw new Error('The contact list is damaged.');
    return JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + len)));
  } finally { plain.fill(0); }
}

// ---- stamps -------------------------------------------------------------------
//
// Leaving a message in a mailbox costs a stamp. An account collects stamps
// while signed in and spends them later without saying who it is; the
// station can check that a stamp is one of its own and has not been used,
// and cannot tell which account it gave it to (a verifiable oblivious
// pseudorandom function, RFC 9497 over ristretto255: the station works on a
// hidden value, and proves it used the key it publishes, so it cannot mark
// one account's stamps by using a key of their own for them).

const voprf = ristretto255_oprf.voprf;
const POINT_RE = /^[A-Za-z0-9_-]{43}$/;
const STAMP_RE = /^(\d{1,8})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{86})$/;
export const MAX_STAMPS_AT_ONCE = 16;

/** Station: the stamp key of one period (`seed`: 32 secret bytes of that period). */
export function stampKey(seed) {
  const { secretKey, publicKey } = voprf.deriveKeyPair(seed, utf8(`${PROTOCOL}/stamp-key`));
  return { secretKey, publicKey: b64u(publicKey) };
}

/** Device, step 1: `n` hidden values. Send `blinded`; keep `state`. */
export function stampBlind(n) {
  const state = Array.from({ length: n }, () => {
    const input = randomBytes(32);
    const { blind, blinded } = voprf.blind(input);
    return { input, blind, blinded };
  });
  return { state, blinded: state.map((s) => b64u(s.blinded)) };
}

/** Station: work on the hidden values with this period's key. */
export function stampIssue(key, blinded) {
  if (!Array.isArray(blinded) || blinded.length < 1 || blinded.length > MAX_STAMPS_AT_ONCE
    || !blinded.every((b) => typeof b === 'string' && POINT_RE.test(b))) throw new Error('malformed');
  const { evaluated, proof } = voprf.blindEvaluateBatch(key.secretKey, unb64u(key.publicKey), blinded.map(unb64u)); // throws on anything that is not a proper group element
  return { evaluated: evaluated.map(b64u), proof: b64u(proof) };
}

/**
 * Device, step 2: check the station's proof against the key it publishes
 * (`publicKey`, learned without saying who is asking) and finish the stamps.
 * Throws when the proof does not hold: such stamps are never used.
 */
export function stampFinish(state, period, publicKey, answer) {
  try {
    if (!Number.isInteger(period) || !POINT_RE.test(String(publicKey ?? '')) || !Array.isArray(answer?.evaluated) || answer.evaluated.length !== state.length
      || !answer.evaluated.every((e) => typeof e === 'string' && POINT_RE.test(e)) || typeof answer.proof !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(answer.proof)) {
      throw new Error('The server sent unusable stamps.');
    }
    let outputs;
    try {
      outputs = voprf.finalizeBatch(state.map((s, i) => ({ input: s.input, blind: s.blind, blinded: s.blinded, evaluated: unb64u(answer.evaluated[i]) })), unb64u(publicKey), unb64u(answer.proof));
    } catch {
      throw new Error('The server sent stamps that do not check out. Nothing was sent.');
    }
    return outputs.map((out, i) => `${period}.${b64u(state[i].input)}.${b64u(out)}`);
  } finally {
    for (const s of state) s.blind.fill(0);
  }
}

/** Station: `{ period, id }` when the text has the shape of a stamp (nothing is checked yet), else null. */
export function stampParts(stamp) {
  const m = typeof stamp === 'string' ? STAMP_RE.exec(stamp) : null;
  // (one accepted spelling, so a used stamp cannot be handed in again written differently)
  if (!m || String(Number(m[1])) !== m[1] || b64u(unb64u(m[2])) !== m[2] || b64u(unb64u(m[3])) !== m[3]) return null;
  return { period: Number(m[1]), id: m[2], output: m[3] };
}

/** Station: is this a stamp made with `key`? */
export function stampValid(key, stamp) {
  const parts = stampParts(stamp);
  if (!parts) return false;
  let expected;
  try { expected = voprf.evaluate(key.secretKey, unb64u(parts.id)); } catch { return false; }
  const got = unb64u(parts.output);
  if (got.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got[i] ^ expected[i];
  return diff === 0;
}

/** A short public name for a tie: lets two sides see whether they hold the same one without showing it. */
export function tieMark(tieB64) {
  if (!isSoundTie(tieB64)) throw new Error('That is not a tie.');
  const tie = unb64u(tieB64);
  try { return b64u(hkdf(sha256, tie, utf8(`${PROTOCOL}/tie-mark`), utf8('mark'), 16)); } finally { tie.fill(0); }
}
export const TIE_MARK_RE = /^[A-Za-z0-9_-]{22}$/;
const HANDOVER_PREFIX = `${ENVELOPE_PREFIX}.${HANDOVER_ID}.`;
const HANDOVER_BODY_CHARS = b64Len(ENVELOPE_FIXED_BYTES + 2 * PAD_BLOCK);
/** Has the text the shape of a tie being handed over? (Only its reader can tell whether it is one.) */
export const isSoundHandover = (sealed) => typeof sealed === 'string' && sealed.length === HANDOVER_PREFIX.length + HANDOVER_BODY_CHARS
  && sealed.startsWith(HANDOVER_PREFIX) && /^[A-Za-z0-9_-]+$/.test(sealed.slice(HANDOVER_PREFIX.length));

export { randomBytes, sha256 };
