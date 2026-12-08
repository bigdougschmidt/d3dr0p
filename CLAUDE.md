# D3Dr0p: working rules

Standing instructions from the owner. They apply to every change.

1. **Security review before every commit and every deploy.** Red-team the diff (auth, authorization on every route, crypto use, races around open/burn, client-side leaks, config) and fix or explicitly report what you find before committing. Use an independent reviewer for anything touching `core/`, `server/` or `vercel.json`.
2. **Everything stored in a database is encrypted.** New columns hold only ciphertext from `server/vault.js`, a keyed blind index, a random row id or a revision counter. No plaintext timestamps, names, flags or labels. `test/api.test.js` has a test that scans the stored rows; extend it when the schema grows.
3. **The server never sees plaintext, passphrases or private keys.** Encryption and decryption stay on the client (`core/crypto.js`).
4. **The browser remembers nothing.** No localStorage/sessionStorage/cookies/IndexedDB/service worker, no `<form>` elements, no `type=password` inputs, no third-party requests. `test/e2e.mjs` asserts this.
5. **Dependencies are pinned and minimal.** Runtime: `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, `preact` (all zero-dependency). Build: `esbuild`. Exact versions only, installed with `npm ci` (lifecycle scripts are disabled in `.npmrc`). Do not add or upgrade a dependency without the owner's approval; when upgrading, read the changelog and diff first. Nothing is loaded from a CDN at runtime.
6. Private repository. Never commit secrets; the master key and founder invitation live only in Supabase Edge Function secrets.
7. Plain language everywhere a person reads: no spy vocabulary (the owner asked for it to go). Say "message", "username", "PIN", "passphrase", "security code", "invite", "delete". The code and API keep their original names (`drop`, `codename`, `burn`, role `handler` = "organizer" on screen); `src/words.js` holds shared wording. Controls say what they do, errors say what went wrong and what to do next. Keep the "novelty app, not for real secrets" line visible.

## Commands

- `npm ci` then `npm test` (protocol tests, in-memory backend)
- `npm run test:e2e` (builds, then runs three emulated phones through a full exchange; Playwright is expected to be available globally)
- `npm run build` writes `dist/` (Vercel) and `supabase/functions/api/index.ts` (Edge Function bundle, generated, committed so deploys are reproducible)
- `npm run dev` serves the built app locally with an in-memory station and prints a founder invitation

## Layout

- `core/` crypto and signed API client, shared by web app, agent SDK and server
- `server/` API handler, encryption vault, storage backends, transport adapters
- `src/`, `web/`, `public/` web app
- `sdk/` AI-agent CLI/SDK (served at `/agent/d3dr0p.mjs`)
- `supabase/migrations/` schema; `vercel.json` headers, CSP and the `/api` proxy
