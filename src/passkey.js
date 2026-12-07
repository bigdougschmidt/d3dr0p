// Passkeys as a key store. The station is never involved: D3Dr0p does not use
// the passkey to "log in" anywhere. It only asks the passkey for a secret
// (WebAuthn PRF extension) that the device releases after Face ID or its
// equivalent; that secret plus the operative's PIN regenerate the identity
// keys. The passkey lives in the device's own keychain, not in this page:
// the browser still stores nothing for the app.
import { PASSKEY_PRF_INPUT, randomBytes, concat, utf8, b64u } from '../core/crypto.js';

export const passkeysAvailable = () =>
  typeof window.PublicKeyCredential === 'function' && typeof navigator.credentials?.create === 'function';

/** What to call the unlock step on this device. */
export const UNLOCK = /iPhone|iPad|iPod/.test(navigator.userAgent) ? 'Face ID' : 'your passkey';

const dec = new TextDecoder('utf-8', { fatal: true });
const PRF = { prf: { eval: { first: PASSKEY_PRF_INPUT } } };

/** iPhone browsers other than Safari handle passkeys their own way; the app is only proven in Safari there. */
export const OTHER_IOS_BROWSER = /iPhone|iPad|iPod/.test(navigator.userAgent) && /CriOS|FxiOS|EdgiOS|OPiOS|DuckDuckGo|GSA\//.test(navigator.userAgent);

function problem(e) {
  if (e?.name === 'NotAllowedError') {
    // `cancelled` lets a screen add its own advice (at the door: this phone may never have been set up)
    return Object.assign(new Error(`${UNLOCK === 'Face ID' ? 'Face ID' : 'The passkey prompt'} was cancelled or timed out. Try again.`), { cancelled: true });
  }
  if (e?.name === 'SecurityError') return new Error('Passkeys cannot be used on this address.');
  if (e?.name === 'InvalidStateError') return new Error('This device already holds a passkey for that codename.');
  return e instanceof Error ? e : new Error('The passkey could not be used.');
}
const unsupported = () => new Error('This device cannot keep a D3Dr0p key in a passkey. Use a cover key instead.');

function secretOf(credential) {
  const first = credential.getClientExtensionResults?.().prf?.results?.first;
  if (!first) return null;
  const bytes = new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer ?? first).slice();
  return bytes.length === 32 ? bytes : null;
}

/**
 * Ask a passkey for its D3Dr0p secret. With no credential id the device
 * offers whichever D3Dr0p passkeys it holds and the codename comes back with
 * the answer. Resolves to { codename, credentialId, secret }.
 */
export async function usePasskey({ credentialId } = {}) {
  let credential;
  try {
    credential = await navigator.credentials.get({
      publicKey: {
        rpId: location.hostname,
        challenge: randomBytes(32),
        userVerification: 'required',
        allowCredentials: credentialId ? [{ type: 'public-key', id: credentialId }] : [],
        extensions: PRF,
      },
    });
  } catch (e) { throw problem(e); }
  const secret = secretOf(credential);
  if (!secret) throw unsupported();
  let codename = null;
  try {
    // account id = codename, a zero byte, random bytes (see createPasskey)
    const handle = new Uint8Array(credential.response.userHandle ?? []);
    const end = handle.indexOf(0);
    if (handle.length) codename = dec.decode(end < 0 ? handle : handle.subarray(0, end));
  } catch { /* not one of ours */ }
  return { codename, credentialId: new Uint8Array(credential.rawId), secret };
}

/**
 * Create the passkey for a codename. Resolves to { credentialId, secret };
 * `secret` is null when the device only releases it on a later usePasskey()
 * (the caller then asks for one more glance).
 */
export async function createPasskey(codename) {
  const tail = randomBytes(16);
  const tag = [...tail.subarray(0, 2)].map((b) => b.toString(16).padStart(2, '0')).join('');
  let credential;
  try {
    credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: 'D3Dr0p' },
        // The account id starts with the codename, so signing in needs nothing
        // typed but the PIN. The random tail makes every passkey its own
        // account: a device replaces a passkey when a new one has the same
        // account id, and a retried or mistaken enlistment must never be able
        // to replace (and so destroy) the passkey of a working identity.
        // The label carries a short tag too, so a stray from a failed attempt can be told from the real one.
        user: { id: concat(utf8(codename), new Uint8Array(1), tail), name: `${codename} · ${tag}`, displayName: `${codename} · ${tag}` },
        challenge: randomBytes(32),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        // 'platform': the passkey lives in this device (and its own keychain sync), not on a plugged-in or nearby key
        authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        attestation: 'none',
        extensions: PRF,
      },
    });
  } catch (e) { throw problem(e); }
  const prf = credential.getClientExtensionResults?.().prf;
  if (!prf || prf.enabled === false) throw unsupported();
  return { credentialId: new Uint8Array(credential.rawId), secret: secretOf(credential) };
}

/** Tell the device a passkey turned out to be useless (enlistment failed), where the browser supports that. */
export function forgetPasskey(credentialId) {
  try {
    window.PublicKeyCredential?.signalUnknownCredential?.({ rpId: location.hostname, credentialId: b64u(credentialId) })?.catch?.(() => {});
  } catch { /* best effort */ }
}
