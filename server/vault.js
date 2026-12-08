// Application-level encryption for everything the station stores.
//
// The master secret lives only in the Edge Function's secret store, never in
// the database. From it we derive two keys:
//   - a sealing key: every stored record is XChaCha20-Poly1305 ciphertext,
//     bound (via AAD) to its table and row so blobs cannot be swapped around;
//   - an index key: lookups use HMAC-SHA256 "blind indexes", so codenames,
//     invitation codes and drop ids never appear in the database either.
// A database dump on its own is therefore opaque: random row ids, keyed
// digests, a revision counter and ciphertext.
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { utf8, concat, b64u, unb64u, hex } from '../core/crypto.js';

export const MIN_MASTER_SECRET = 32;
const VERSION = 'v1';
// Records are padded to a multiple of this many bytes before sealing, so
// ciphertext length does not give away a record's state or contents.
const PAD_TO = 256;
const dec = new TextDecoder('utf-8', { fatal: true });

export function createVault(masterSecret) {
  if (typeof masterSecret !== 'string' || masterSecret.trim().length < MIN_MASTER_SECRET) {
    throw new Error(`master secret must be at least ${MIN_MASTER_SECRET} characters`);
  }
  const ikm = utf8(masterSecret.trim());
  const salt = utf8('d3dr0p/v1/vault');
  const sealKey = hkdf(sha256, ikm, salt, utf8('seal'), 32);
  const indexKey = hkdf(sha256, ikm, salt, utf8('index'), 32);
  const deriveKey = hkdf(sha256, ikm, salt, utf8('derive'), 32);
  // The AAD ties each ciphertext to its table, its row and any plaintext
  // columns that row carries (`bind`), so none of them can be altered or the
  // blob moved without decryption failing.
  const aad = (scope, rowKey, bind) => utf8(`${scope}\n${rowKey}\n${bind}`);

  return {
    /** Keyed, non-reversible lookup token for `value` within `scope`. */
    index(scope, value) {
      return b64u(hmac(sha256, indexKey, utf8(`${scope}\n${value}`)));
    },
    /** A stable random-looking row id (uuid format) that only this station can derive. */
    rowId(scope, value) {
      const h = hex(hmac(sha256, indexKey, utf8(`rowid\n${scope}\n${value}`))).slice(0, 32);
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    },
    /**
     * 32 secret bytes for `value` within `scope`, never stored and never sent
     * anywhere: key material that only this station can recompute.
     */
    secret(scope, value) {
      return hmac(sha256, deriveKey, utf8(`${scope}\n${value}`));
    },
    /**
     * Encrypt a JSON-serialisable record for the row identified by `rowKey`.
     * `size` is a length in bytes to pad to at least: a table whose records
     * vary a lot (a message, or the empty place it leaves) gives one, so
     * that every row of it is the same length whatever it holds.
     */
    seal(scope, rowKey, record, bind = '', size = 0) {
      // Padded with spaces to a whole number of blocks, counted in bytes: a
      // record with accents or emoji in it is no longer than any other.
      const json = utf8(JSON.stringify(record));
      const padded = new Uint8Array(Math.max(size, Math.max(1, Math.ceil(json.length / PAD_TO)) * PAD_TO)).fill(0x20);
      padded.set(json);
      const nonce = randomBytes(24);
      const ct = xchacha20poly1305(sealKey, nonce, aad(scope, rowKey, bind)).encrypt(padded);
      return `${VERSION}.${b64u(concat(nonce, ct))}`;
    },
    /** Decrypt a record; throws if it, its row or its bound columns were tampered with. */
    open(scope, rowKey, sealed, bind = '') {
      if (typeof sealed !== 'string' || !sealed.startsWith(`${VERSION}.`)) throw new Error('unreadable record');
      const raw = unb64u(sealed.slice(VERSION.length + 1));
      const plain = xchacha20poly1305(sealKey, raw.slice(0, 24), aad(scope, rowKey, bind)).decrypt(raw.slice(24));
      return JSON.parse(dec.decode(plain));
    },
  };
}
