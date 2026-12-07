# D3Dr0p

Disposable, encrypted one-at-a-time messages carried over ordinary text messages. A dead drop, not a chat app. **Novelty use only.**

## How a drop works

1. The sender writes a message in the web app. The app asks the station for a drop id and a random **key fragment**, encrypts the message on the device, and shows a scrambled package (`D3D1.…`).
2. The sender taps SEND BY TEXT. Messages opens with the package already typed in, as a link back to the app (`https://<station>/#D3D1.…`). The package rides after the `#`, which browsers never send to any server. v1 is "manual transport": the sender's own phone sends the text.
3. The recipient taps the link and signs in (pasting the text into the app still works). The app fetches the fragment, decrypts on the device and shows the message. The sender's ledger now shows it was read, and when.
4. The recipient burns it (or 10 minutes pass). The station destroys the fragment. The text still sitting in the phone's Messages app can never be decrypted again, by anyone, even with the right cover key. The sender sees when and how it was destroyed; the receipt deletes itself 24 hours later.

Unread drops self-destruct after 1 hour, 24 hours or 7 days (sender's choice). Senders can recall a drop at any time.

## Security model

| Thing | Where it lives |
| --- | --- |
| Message text | Only on the two devices, only while on screen |
| Cover key (passphrase), private keys | Only in the device's memory; re-entered every time; never sent |
| Encrypted package | In the text message thread; never sent to the station in v1 |
| Key fragment, public keys, codenames, who-is-linked-to-whom, receipts | Station database, **encrypted** with a master key the database does not have |

- Identity: `scrypt(passphrase, codename)` → X25519 (encryption) + Ed25519 (signing) keys. No passwords, sessions, cookies or stored logins; every request is signed, bound to this station, and usable once.
- Message key: HKDF over an ephemeral X25519 exchange, the static sender-recipient exchange (so the sender is authenticated), both codenames and the station's fragment. ChaCha20-Poly1305 over a length-padded message.
- Database: every record is XChaCha20-Poly1305 ciphertext, padded to a fixed size and bound to its row; lookups use HMAC blind indexes. A database dump contains random-looking ids, keyed digests, revision counters and ciphertext.
- Guessing: a codename gets ten wrong cover keys per 15 minutes; after that every request for it is refused, right key or not, until the oldest wrong try is 15 minutes old. Each attempt is charged before it is checked, so firing guesses in parallel buys nothing, and every refusal looks identical, so the station does not reveal which codenames exist. The station chief can retire a compromised operative.
- Browser: strict Content-Security-Policy, no third-party requests, nothing written to storage, no forms or password fields for autofill to latch onto, auto-lock after 5 idle minutes.

Known limits (it is a novelty app):

- **A guessable cover key is the weak point.** Your contacts hold your public key, so a contact (or anyone who steals the database and the master key) can test guesses offline at a few per second per CPU core. A well-known web address on its own is guessable; add a private twist, or use a long random phrase. Online guessing by strangers is limited to ten tries per 15 minutes per codename.
- **Anyone who knows your codename can lock you out.** The guessing limit cannot tell you from a stranger, so about 40 junk requests an hour keep a codename refused: no opening, recalling or burning by hand until it stops (timers still burn on schedule). Treat codenames as semi-private and prefer the suggested ones, which end in a random number.
- **The station is trusted to hand out the right public keys.** Each app computes a "seal" from the keys it actually uses; compare seals with your contact in person. Nothing is stored on the device, so the app cannot notice by itself if a seal changes later: glance at it now and then. Agents can pin a contact's seal with `D3DR0P_SEALS`.
- **Burn is logical deletion.** The key fragment is overwritten in the database; old copies can linger in Postgres internals or backups until they are recycled, still encrypted under the master key.
- A copy of the database (without the master key) still shows how many operatives and drops exist and which opaque ids are linked.
- Someone able to write to the database and replay an old row can undo a burn if they captured the row beforehand; they still cannot read anything without the master key and the recipient's cover key.
- Replay protection (timestamp, nonce, signature cache) is per server instance; within the 75-second window a captured request could be replayed to another instance. Requests travel over TLS, and every state change is idempotent or one-shot.
- A look-alike site that you type your cover key into gets everything. Packages now arrive as links, which is exactly what a fake text would imitate: check the address is the real station before typing your cover key. The link also tells anyone who sees the text where the station is.
- The scheduled `/sweep` endpoint is public by design (it takes no input and returns nothing); its work is bounded by per-operative caps.
- The app cannot delete texts from the phone's Messages app; after a burn they are unreadable but still visible as gibberish. Delete them by hand.
- A tapped package link can stay in the browser's history. It is the same unreadable ciphertext as the text message itself, and the app removes it from the address bar at once.
- Screenshots, shoulder-surfing and a compromised phone are out of scope.

## Running it

```bash
npm ci
npm test
npm run dev
```

## Deploying

- **Supabase**: apply `supabase/migrations/`, deploy `supabase/functions/api/index.ts` as the Edge Function `api` with JWT verification off (it authenticates every request itself), and set two Edge Function secrets:
  - `D3_MASTER_KEY`: 32+ random characters. Encrypts everything in the database. If it is lost, all operatives must re-enlist.
  - `D3_FOUNDER_INVITE`: 20 to 128 random characters. The one-time invitation for the first operative, who becomes station chief. Delete the secret once the chief has enlisted.
- **Vercel**: the project is linked to this repository and builds on every push to `main` (`npm ci`, `npm run build`, output `dist/`; all set in `vercel.json`, which also sets the security headers and proxies `/api/*` to the Edge Function). Lifecycle scripts stay disabled during the install.

## Plugging in an SMS provider later

`server/transports.js` holds the transport adapters. v1 uses `manual`. To have the station send the text itself (so it arrives from a service number), add an adapter with `relay: true`, set the `D3_TRANSPORT` secret, and collect recipient numbers into the (encrypted) operative record. The app already has the `/v1/transport/send` endpoint for this. A reference Twilio adapter is included but has not been exercised.

## AI agents

Agents are operatives too. See `/agents` on the deployed site, or `public/agents.html`.
