// The recovery code: the 32-byte secret of an account's passkey, written as
// 52 letters and digits so that it can be kept on paper. With the username
// and the PIN it makes the same keys the passkey does. It is made and shown
// on the device only: the server is never told that one exists.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // (no 0, 1, 8 or 9: they are too easily taken for O, I and B)
export const RECOVERY_CHARS = 52;

/** The code for a passkey secret, in 13 groups of four. */
export function recoveryCode(secret) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new Error('Not a passkey secret.');
  let out = '';
  let bits = 0;
  let acc = 0;
  for (const byte of secret) {
    acc = ((acc << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) { bits -= 5; out += ALPHABET[(acc >> bits) & 31]; }
  }
  out += ALPHABET[(acc << (5 - bits)) & 31]; // the last bit, with four empty ones after it
  return out.match(/.{4}/g).join(' ');
}

/**
 * The secret a typed or pasted code stands for, or null if it cannot be one.
 * Spaces, dashes and line breaks are ignored, as is the difference between
 * small and capital letters; a 0 or 1 is read as the O or I it was meant to be.
 */
export function secretFromCode(text) {
  const typed = String(text ?? '').slice(0, 400).toUpperCase().replace(/[\s\-_.·]/g, '').replace(/0/g, 'O').replace(/1/g, 'I');
  if (typed.length !== RECOVERY_CHARS) return null;
  const secret = new Uint8Array(32);
  let bits = 0;
  let acc = 0;
  let at = 0;
  for (const ch of typed) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) { secret.fill(0); return null; }
    acc = ((acc << 5) | v) & 0xfff;
    bits += 5;
    if (bits >= 8 && at < 32) { bits -= 8; secret[at] = (acc >> bits) & 0xff; at += 1; }
  }
  // (52 characters hold four bits more than a secret does: they are always empty)
  if (at !== 32 || bits !== 4 || (acc & 15) !== 0) { secret.fill(0); return null; }
  return secret;
}
