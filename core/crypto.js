// D3Dr0p cryptographic core. Runs unchanged in the browser, in Node (agent SDK)
// and on the server (signature checks only). No state, no I/O.
import { ed25519, x25519, ristretto255_oprf } from '@noble/curves/ed25519.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';

export const PROTOCOL = 'd3dr0p/v1';
export const ENVELOPE_PREFIX = 'D3D1';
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
    N: 2 ** 16, r: 8, p: 1, dkLen: 64,
  });
  const encPriv = seed.slice(0, 32);
  const sigPriv = seed.slice(32, 64);
  seed.fill(0);
  return {
    codename,
    encPriv,
    sigPriv,
    encPub: x25519.getPublicKey(encPriv),
    sigPub: ed25519.getPublicKey(sigPriv),
  };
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

/**
 * Derive an identity from a passkey secret and a PIN. Deterministic, like
 * deriveIdentity: nothing is stored anywhere, the same passkey and PIN always
 * give the same keys, and a different PIN gives unrelated ones.
 */
export async function deriveIdentityFromPasskey(codenameRaw, passkeySecret, pinRaw) {
  const codename = normalizeCodename(codenameRaw);
  if (!CODENAME_RE.test(codename)) throw new Error('A username is 3 to 24 characters: letters, digits, - or _.');
  if (!(passkeySecret instanceof Uint8Array) || passkeySecret.length !== 32) throw new Error('The passkey did not release a usable secret.');
  const problem = pinProblem(pinRaw);
  if (problem) throw new Error(problem);
  const salt = concat(utf8(`${PROTOCOL}/identity-passkey/${codename}\n`), passkeySecret);
  const seed = await scryptAsync(utf8(normalizePin(pinRaw)), salt, { N: 2 ** 16, r: 8, p: 1, dkLen: 64 });
  salt.fill(0);
  const encPriv = seed.slice(0, 32);
  const sigPriv = seed.slice(32, 64);
  seed.fill(0);
  return {
    codename,
    encPriv,
    sigPriv,
    encPub: x25519.getPublicKey(encPriv),
    sigPub: ed25519.getPublicKey(sigPriv),
  };
}

// ---- server-checked PIN ----------------------------------------------------
//
// The identity above can be attacked by someone who holds the passkey secret
// (the unlocked phone) and anything to check a guess against (a public key, a
// security code): they try PINs on their own machine until one fits. To close
// that, the station takes a blind part in turning the PIN into keys (an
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
  const seed = await scryptAsync(utf8(normalizePin(pinRaw)), salt, { N: 2 ** 16, r: 8, p: 1, dkLen: 64 });
  salt.fill(0);
  const encPriv = seed.slice(0, 32);
  const sigPriv = seed.slice(32, 64);
  seed.fill(0);
  return {
    codename,
    encPriv,
    sigPriv,
    encPub: x25519.getPublicKey(encPriv),
    sigPub: ed25519.getPublicKey(sigPriv),
  };
}

/** Zero the private halves of an identity. */
export function wipeIdentity(id) {
  if (!id) return;
  id.encPriv?.fill(0);
  id.sigPriv?.fill(0);
  id.wiped = true; // the client refuses to sign with it from here on
}

export function publicIdentity(id) {
  return { codename: id.codename, enc_pub: b64u(id.encPub), sig_pub: b64u(id.sigPub) };
}

/** Short fingerprint two operatives can compare out of band. */
export function keyFingerprint(encPubB64, sigPubB64) {
  const h = sha256hex(concat(unb64u(encPubB64), unb64u(sigPubB64))).slice(0, 16).toUpperCase();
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
    if (bytes.length !== 32) return false;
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
    if (bytes.length !== 32) return false;
    x25519.getSharedSecret(randomBytes(32), bytes); // throws on low-order points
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

function rotationMessage({ station, codename, enc_pub, sig_pub, ts }) {
  return utf8(`${PROTOCOL}/rotate\n${station}\n${codename}\n${enc_pub}\n${sig_pub}\n${ts}`);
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

function dropKey({ dh1, dh2, fragment, dropId, ephPub, senderPub, recipientPub, from, to }) {
  const okm = hkdf(
    sha256,
    concat(dh1, dh2, fragment),
    utf8(dropId),
    concat(utf8(`${PROTOCOL}/drop\n${from}\n${to}\n`), ephPub, senderPub, recipientPub),
    44,
  );
  return { key: okm.slice(0, 32), nonce: okm.slice(32, 44) };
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
 * Encrypt a message for one recipient.
 * The key mixes three secrets: an ephemeral DH (forward secrecy on the sender
 * side), a static DH (proves which operative sent it) and the server-held
 * fragment (destroying it makes the envelope permanently unreadable, also
 * for someone who kept a copy of it).
 */
export function sealDrop({ plaintext, dropId, fragmentB64, sender, recipient }) {
  const msg = utf8(plaintext);
  if (msg.length === 0) throw new Error('Nothing to encrypt.');
  if (msg.length > MAX_MESSAGE_BYTES) throw new Error('That message is too long.');
  if (!DROP_ID_RE.test(dropId)) throw new Error('Bad drop id.');
  const recipientPub = unb64u(recipient.enc_pub);
  const fragment = unb64u(fragmentB64);
  const eph = randomBytes(32);
  const ephPub = x25519.getPublicKey(eph);
  const { key, nonce } = dropKey({
    dh1: x25519.getSharedSecret(eph, recipientPub),
    dh2: x25519.getSharedSecret(sender.encPriv, recipientPub),
    fragment, dropId, ephPub, senderPub: sender.encPub, recipientPub,
    from: sender.codename, to: recipient.codename,
  });
  const padded = pad(msg);
  const ct = chacha20poly1305(key, nonce, utf8(dropId)).encrypt(padded);
  eph.fill(0); key.fill(0); fragment.fill(0); padded.fill(0); msg.fill(0);
  return `${ENVELOPE_PREFIX}.${dropId}.${b64u(concat(ephPub, ct))}`;
}

/** Take an encrypted message (`D3D1.<id>.<body>`) apart. Exactly that and nothing around it. */
export function parseEnvelope(raw) {
  const m = (typeof raw === 'string' ? raw : '').match(/^D3D1\.([0-9A-HJKMNP-TV-Z]{10})\.([A-Za-z0-9_-]{64,4000})$/);
  const body = m ? unb64u(m[2]) : null;
  if (!body || body.length < 32 + 16 + PAD_BLOCK) throw new Error('The message would not open: what the server sent is not a whole D3Dr0p message.');
  return { dropId: m[1], ephPub: body.slice(0, 32), ct: body.slice(32) };
}

export function openDrop({ envelope, fragmentB64, recipient, sender }) {
  const { dropId, ephPub, ct } = typeof envelope === 'string' ? parseEnvelope(envelope) : envelope;
  // Whatever is wrong with it (a key that is no key, a seal that does not
  // fit, contents that are not text), the answer is the same plain sentence.
  let key = null;
  let fragment = null;
  let plain = null;
  try {
    const senderPub = unb64u(sender.enc_pub);
    fragment = unb64u(fragmentB64);
    let nonce;
    ({ key, nonce } = dropKey({
      dh1: x25519.getSharedSecret(recipient.encPriv, ephPub),
      dh2: x25519.getSharedSecret(recipient.encPriv, senderPub),
      fragment, dropId, ephPub, senderPub, recipientPub: recipient.encPub,
      from: sender.codename, to: recipient.codename,
    }));
    const padded = chacha20poly1305(key, nonce, utf8(dropId)).decrypt(ct);
    plain = unpad(padded);
    padded.fill(0);
    return dec.decode(plain);
  } catch {
    throw new Error('The message would not open. It was damaged on the way, or it was not sent to this account.');
  } finally {
    key?.fill(0); fragment?.fill(0); plain?.fill(0);
  }
}

export { randomBytes, sha256 };
