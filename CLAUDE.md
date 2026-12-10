# D3Dr0p: working rules

Standing instructions from the owner. They apply to every change.

1. **Security review before every commit and every deploy.** Red-team the diff (auth, authorization on every route, crypto use, races around open/burn, client-side leaks, config) and fix or explicitly report what you find before committing. Use an independent reviewer for anything touching `core/`, `server/` or `vercel.json`.
2. **Everything stored in a database is encrypted.** New columns hold only ciphertext from `server/vault.js`, a keyed blind index, a random row id or a revision counter. No plaintext timestamps, names, flags or labels. `test/api.test.js` has a test that scans the stored rows; extend it when the schema grows.
3. **The server never sees plaintext, passphrases or private keys.** Encryption and decryption stay on the client (`core/crypto.js`). Since 2026-12-08 (the owner chose an inbox over message links) the server does hold each message while it waits to be read, encrypted on the sender's device for the reader and sealed again by the vault; it is destroyed with its key fragment when the message is read, expires or is taken back. Since 2026-12-10 messages are filed under anonymous mailboxes (`/box/...`, signed with a mailbox key, never an account's): no row, column or sealed record may connect a message with an account, and the secret a mailbox is made from never reaches the server unsealed. An account's contact list is encrypted on its own device; the server must never be able to read it. A mailbox's index never goes into the address of a database request (the database host logs those): use the functions in `server/backend-supabase.js`. Whatever ends a mailbox (a key change, a deleted connection, a deactivation) closes it in the same server step, from the list the request names; never leave that to a follow-up request from the device.
4. **The browser remembers nothing.** No localStorage/sessionStorage/cookies/IndexedDB/service worker, no `<form>` elements, no `type=password` inputs, no third-party requests. `test/e2e.mjs` asserts this.
5. **Dependencies are pinned and minimal.** Runtime: `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, `@noble/post-quantum` (ML-KEM-1024 only; it depends on exactly those three and nothing else), `preact`. Build: `esbuild`. Exact versions only, installed with `npm ci` (lifecycle scripts are disabled in `.npmrc`). Do not add or upgrade a dependency without the owner's approval; when upgrading, read the changelog and diff first. Nothing is loaded from a CDN at runtime.
6. Private repository. Never commit secrets; the master key and founder invitation live only in Supabase Edge Function secrets.
7. Plain language everywhere a person reads: no spy vocabulary (the owner asked for it to go). Say "message", "username", "PIN", "passphrase", "security code", "invite", "delete". The code and API keep their original names (`drop`, `codename`, `burn`, role `handler` = "organizer" on screen); `src/words.js` holds shared wording. Controls say what they do, errors say what went wrong and what to do next. Keep the "novelty app, not for real secrets" line visible. One exception the owner asked for (2026-12-08): the notice that goes out by text when a message is sent reads "You have a new drop from <username> on <date and time>:".
8. **Nobody removes another person's account** (the owner decided, 2026-12-09: no moderator, not even the admin). An account can delete its own connections, deactivate itself and reactivate itself. Deleting a connection or deactivating never touches anyone else's account, connections or invitations; the one exception is an AI agent, which is deleted with the connection to whoever set it up. Two existing accounts connect only through an invitation one of them chose to use.

## Commands

- `npm ci` then `npm test` (protocol tests and Perry's tests, in-memory backend)
- `npm run test:e2e` (builds, then runs four emulated phones through full exchanges; Playwright is expected to be available globally)
- `npm run build` writes `dist/` (Vercel) and `supabase/functions/api/index.ts` (Edge Function bundle, generated, committed so deploys are reproducible)
- `npm run dev` serves the built app locally with an in-memory station and prints a founder invitation

## Layout

- `core/` crypto and signed API client, shared by web app, agent SDK and server
- `server/` API handler, encryption vault, storage backends, transport adapters
- `src/`, `web/`, `public/` web app
- `sdk/` AI-agent CLI/SDK (served at `/agent/d3dr0p.mjs`)
- `perry/` Perry-the-Platypus, a ready-made agent that runs on its owner's computer and takes a fixed list of commands by message (served at `/agent/perry.mjs`; tests in `test/perry.test.js`). A message must never reach a shell, a file path or an address it chose.
- `supabase/migrations/` schema; `vercel.json` headers, CSP and the rewrite of `/api/v1/*` to the relay
- `api/relay.js` the Vercel Function in front of the API (Node.js runtime, never Edge: Edge adds the caller's address to outgoing requests); all of its logic is `server/relay.js` (no imports, hands on nothing of the caller). Requests are wrapped for the API in `core/crypto.js` ("sealed requests") so the relay cannot read them

## Reminders the owner asked for

Raise these with the owner when the current round of app changes is finished (do not start them unasked), and delete each line once it is done.

- **Lock down the accounts that can change the app** (asked 2026-12-08). Done, as the owner reported on 2026-12-09: two-factor sign-in with passkeys on GitHub, Vercel and Supabase, and the `D3_FOUNDER_INVITE` secret is deleted. Still to do, by the owner once the architecture changes are finished: delete the Supabase deploy token (it is what lets a session deploy the Edge Function, so a new one is needed for the next server change), then remove this line.
- **Hide who talks to whom from whoever runs the server** (asked 2026-12-08). Done so far: the relay (requests reach the API without the caller's address, 2026-12-09) and mailboxes (messages are no longer filed under accounts, 2026-12-10). Still to do: take invitations and connections off the server's books, then delete the stored ties (`channels`). Small gaps the 2026-12-10 review left for that change: a contact who leaves a shared secret the device cannot open can hold up a PIN change until the connection is deleted; more than six PIN changes in a day stop new messages until the next day; deactivating twice from one page reports an error although it worked; the functions in `0003_mailboxes.sql` use `ix` and `was` unqualified. After that, remove this line.
