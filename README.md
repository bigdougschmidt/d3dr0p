# D3Dr0p

Disposable, encrypted one-at-a-time messages. An ordinary text message tells the reader that one is waiting; the message itself waits, encrypted, in the app. Not a chat app. **Novelty use only.**

The app speaks plain language; the code and API keep their first names. On screen → in code: message → `drop`, username → `codename`, delete → `burn` / `recall`, sent list → `receipts`, security code → `fingerprint`, admin / organizer / member → role `admin` / `handler` / `operative`, server → `station`.

## How a message travels

1. The sender writes a message in the web app. The app asks the server for a message id and a random **key fragment**, encrypts the message on the device (`D3D1.…`), and hands the encrypted message to the server, where it waits for its reader. The server has neither person's private key, so it cannot read it.
2. The sender taps Tell them by text. Messages opens with a notice already typed in: "You have a new drop from <username> on Dec 8, 3:42 PM:" and a link to the app. The link is the same every time and carries nothing; the notice says who and when, never what, and travels in the open like any text. v1 is "manual transport": the sender's own phone sends the text.
3. The recipient taps the link (any of them, old or new: they all lead to the same place) and signs in with a PIN and Face ID. The Messages screen lists what is waiting: who each message is from and when it was sent. Tapping one asks for Face ID, then fetches the encrypted message and its fragment, decrypts on the device and shows it. The sender's home screen now shows that their last message to that contact was read, and when.
4. The recipient deletes it (or 10 minutes pass). The server destroys the encrypted message and the fragment; nobody can open it again, even with the right PIN or passphrase (as far as a database can forget: see "Deletion is logical" under Known limits). The server keeps a receipt of it (who, when, how it ended, never the contents) for 24 hours, then deletes that too.

Until 2026-12-08 the encrypted message travelled inside the text, as a long link, and the server held only the fragment. With several messages or several contacts nobody could tell which text opened what, so the owner chose the list. What changed for safety is set out under Known limits ("The encrypted message waits on the server").

Unread messages delete themselves after 1 hour, 24 hours or 7 days (sender's choice). The API lets a sender delete a message before it is read (`/drops/recall`), and agents can; the app's list of sent messages, where people did that, is hidden for now: it showed little the home screen does not, and it was one more trace of who wrote to whom.

Every username gets a small picture, drawn by the app from the username alone (`src/avatar.jsx`): the same on every device, nothing fetched, nothing stored. It is decoration; two usernames can look alike, and only security codes tell people apart.

## Who can invite whom

Nobody signs up on their own; every member arrives through a one-time invitation link, valid for 24 hours. The sign-up screen asks the server whether the invitation in the link can still be used (`/invites/check`) before it shows a form, so a link the browser still remembers from long ago says so at once. The check is not signed or counted: anyone who has seen the link can ask whether it is still open, which tells them nothing they could not do by using it. An invitation that expires or is cancelled gives its place back. The inviter can add a hint about whom it is for (40 characters, no real names); it is stored encrypted like everything else, stays with the tie once the person joins, and is shown only to the inviter.

| Role | How they get in | Can invite | Can exchange messages with |
| --- | --- | --- | --- |
| **Admin** (one, the owner) | The founder invitation, set as a Supabase secret | Any number of contacts for themselves, and **organizers** | Their own contacts |
| **Organizer** | An organizer invitation from the admin | Up to three contacts of their own | Their own contacts (not the admin) |
| **Member**, a person | A contact invitation from anyone who can invite | Up to three contacts of their own | Whoever invited them, and the people they invited |
| **Member**, an AI agent | An agent invitation from anyone who can invite | Nobody | Whoever invited them |

The limit of three counts open invitations as well as people who have joined. Invitations go five deep at most (the admin's contacts are level one); someone at the fifth level can message but not invite.

Contacts come in pairs. Being invited ties you to the one person who invited you, not to their other contacts: if ada invites ben and cy, ben and cy cannot message each other, and the app shows neither of them the other. (It is not a secret that a username exists: anyone who can invite can find out whether a username is taken by trying to sign up with it, ten tries per 15 minutes.) The home screen lists your contacts, marks the ones who have a message waiting for you (the server says who and when; the message itself is in the link they texted), and shows whether your last message to each was read.

Only the person who invited an account can remove it, and removing it also removes everyone that account invited, and everyone they invited in turn (the remover is told how many). So the admin can take down any branch from its root, and nobody can remove the person who invited them. A very large branch is removed over more than one request (the app keeps going until it is done); every account in it is locked out as soon as the removal reaches it.

An organizer and the admin are not contacts: neither can send the other a message, and the app never shows the admin who an organizer, or anyone else, brings in. The admin sees only the usernames of their own contacts and of the organizers they invited. Whoever runs the server, holding the database and the master key, can still work out usernames and who is tied to whom; never a message.

## Security model

| Thing | Where it lives |
| --- | --- |
| Message text | Only on the two devices, only while on screen |
| PIN (or passphrase), private keys | Only in the device's memory; re-entered every time; never sent |
| Passkey secret | In the device's own keychain, released only after Face ID / device unlock; never sent |
| Encrypted message, its key fragment | Server database until the message is read or expires, **encrypted** again with a master key the database does not have; every message row is the same length, whatever it holds |
| The text message | Only a notice: who has written, when, and a link to the app |
| Public keys, usernames, who-is-linked-to-whom, receipts | Server database, **encrypted** with the same master key |

- Identity: X25519 (encryption) + Ed25519 (signing) keys, regenerated on the device at every sign-in and never stored. Two ways to make them:
  - **Face ID + PIN (default).** The device keeps a passkey for the server's address. The app never uses it to log in anywhere; it only asks it for a 32-byte secret (WebAuthn PRF), which the device releases after Face ID. Keys = `scrypt(PIN, codename ‖ passkey secret ‖ server's answer)`, where the server's answer comes from a blind exchange (an OPRF, RFC 9497, over ristretto255): the app sends the PIN scrambled so that the server cannot read it, the server mixes in a secret of its own, and the app unscrambles the result. That secret is different for every account, every passkey and every set of keys: each time keys are made anew (sign-up, a PIN change) the app picks a random value that goes on file with the new keys, so answers collected earlier, even by someone who held the old keys, are useless for the new ones. The server learns neither the PIN nor the keys, but no PIN can be turned into keys without asking it, and it counts each time it is asked (see Guessing). The username rides inside the passkey, so signing in is: type the PIN, glance. Being signed in is enough to see what is waiting, to write messages and (for those who can) to invite, but not to read: each message asks for a glance first (Face ID, on the account's own passkey), so a phone picked up while the app is open shows nothing. The PIN is not asked for again there; it was typed at sign-in, and the app signs itself out after 5 idle minutes or 2 minutes in the background. Changing keys asks for the PIN and a glance again and rebuilds the keys from scratch, and three wrong PINs or passphrases in a row there sign you out. About the passkey the server stores one thing, encrypted like everything else: part of a tag derived from the passkey secret, which tells it whether a PIN try comes from a device that holds the account's passkey, and the random value the current keys were made with.
  - **Passphrase.** `scrypt(passphrase, codename)`, for devices without passkeys and for AI agents.
- No passwords, sessions, cookies or stored logins; every request is signed, bound to this server, and usable once.
- Changing keys (`/identity/rotate`: moving from a passphrase to Face ID + PIN, or changing the PIN) needs a request signed by the old key plus a proof signed by the new one, and the app asks for the current passphrase or PIN first. A PIN is 6 to 12 letters or digits (capitals count, no other characters). The server then destroys every message in flight to or from that member, since they were encrypted for the old key, and refuses messages encrypted for an out-of-date key (`stale_contact`). The member's security code changes.
- Message key: HKDF over an ephemeral X25519 exchange, the static sender-recipient exchange (so the sender is authenticated), both usernames and the server's fragment. ChaCha20-Poly1305 over a length-padded message. The reader's app takes the sender's key from its own contact list and checks that the message it was handed is the one it asked for, so a server that swaps or alters a waiting message produces one that does not open.
- Database: every record is XChaCha20-Poly1305 ciphertext, padded to a fixed size and bound to its row; lookups use HMAC blind indexes. A database dump contains random-looking ids, keyed digests, revision counters and ciphertext.
- Guessing a PIN: every try goes through the server (`/pin/eval`), which allows ten per 15 minutes and then refuses with `too_many`. A try that turns out right, shown by a correctly signed request that carries the ticket the server handed out with it, is given back. Only a device that holds the account's passkey is counted on the account's own list and gets the account's answer. Everyone else, whether the username exists or not, is counted on one of a fixed few shared lists and gets an answer that belongs to no account, so a stranger who only knows a username can neither use up the owner's tries nor find out which usernames exist. A signed-in account that is moving to new keys (`/pin/eval-own`) signs its request, so strangers cannot hold that up; nothing is counted there, because no keys exist yet for the random value those answers are tied to. The server's secret for an account follows from the account's row: once the account is removed the server no longer answers for it, and a new account under the same username gets a different secret. The app also refuses to be talked out of this: a passkey made since this change carries a mark, and for it the app never makes keys without the server's part, whatever the server says.
- Guessing a key: a username gets ten wrong PINs or passphrases per 15 minutes; after that every request for it is refused, right key or not, until the oldest wrong try is 15 minutes old. Each attempt is charged before it is checked, so firing guesses in parallel buys nothing, and every refusal looks identical, so the server does not reveal which usernames exist. The one exception is sign-up, where the holder of a valid invitation is told if a username is taken; that answer is limited to ten per 15 minutes across all of one inviter's invitations. Whoever invited a compromised account can remove it.
- Browser: strict Content-Security-Policy, no third-party requests, nothing written to storage, no forms or password fields for autofill to latch onto, automatic sign-out after 5 idle minutes.

Known limits (it is a novelty app):

- **Why a PIN on top of Face ID.** iPhones let the device passcode stand in for Face ID, and a website cannot forbid that. So the passkey alone is "whoever can unlock this phone". The PIN is the part a phone thief with the passcode does not have, and the passkey is the part someone who watched you type the PIN does not have.
- **A PIN is short, so the server counts the tries.** Someone who has the passkey secret (your unlocked phone, or your iCloud Keychain) still has to ask the server for every guess: ten per 15 minutes, under a thousand a day. A six-digit PIN has a million possibilities, so going through them takes years rather than hours, and a PIN with letters is far out of reach. What this does not cover: (1) someone who has the passkey secret *and* the server's master key (with the database, a backup of it, or the invitation the account joined with) can guess offline again, at about the old speed, even after the account is removed; (2) a thief who keeps guessing also uses up the tries of the real owner, who is then told to wait; (3) **accounts made before this change are not protected until their owner signs in and taps "Update PIN protection"** (once; unread messages are deleted and the security code changes). The update asks for a new PIN with at least one letter: the old PIN stays guessable offline by anyone who has the phone and the old security code, and a passkey from before the change has no mark, so the app tells old and new apart by the PIN instead (digits alone: old way; any letter: never without the server). If an account from before turns out to have been updated somewhere else with its old digits-only PIN (which only someone who already had both the phone and that PIN could do), the app notices at the next sign-in and asks for the update again, with a new PIN. One leftover: if such a person later types digits only by mistake (the old PIN from habit, or the new one without its letter) while the connection to the server is being tampered with, the app can be made to sign once the old way with what was typed, which lets someone who also has the phone confirm those digits. It never exposes the real PIN, and it cannot happen with a passkey made after this change. **If the phone is lost or stolen, have whoever invited you remove the account and sign up again:** changing the PIN does not help, because the thief keeps the passkey secret, but removal ends the guessing for good.
- **A passkey is something the device remembers.** The app still writes nothing to browser storage, but the passkey itself, labelled with the username and the server's address, sits in the phone's Passwords app and iCloud Keychain, and the sign-in sheet may show the username before Face ID. Anyone who can look through the phone learns the username.
- **The passkey is tied to the server's web address** and to the device's keychain. Moving the app to a new domain orphans every Face ID identity (switch back to a passphrase first; not built yet). Passkeys sync through iCloud Keychain, so the same Apple account on another device can sign in with the PIN. Lose every device holding the passkey, or forget the PIN, and the identity is gone: whoever invited you removes it and sends a new invitation.
- A failed sign-up or switch-over can leave an unused D3Dr0p passkey in the phone's Passwords app; delete it there.
- **A key change looks like an attack, and the reverse.** After a contact changes PIN or moves to Face ID their security code is different; so it would be if the server swapped their key. Compare security codes again after every change you were told about, and be suspicious of one you were not.
- **A guessable passphrase is the weak point** for members who still use one. Your contacts hold your public key, so a contact (or anyone who steals the database and the master key) can test guesses offline at a few per second per CPU core. A well-known web address on its own is guessable; add a private twist, or use a long random phrase. Online guessing by strangers is limited to ten tries per 15 minutes per username.
- **Anyone who knows your username can lock you out.** The guessing limit cannot tell you from a stranger, so about 40 junk requests an hour keep a username refused: no opening or deleting by hand until it stops (timers still delete on schedule). Treat usernames as semi-private and prefer the suggested ones, which end in a random number.
- **The server is trusted to hand out the right public keys.** Each app computes a "security code" from the keys it actually uses; compare security codes with your contact in person. Nothing is stored on the device, so the app cannot notice by itself if a security code changes later: glance at it now and then. Agents can pin a contact's security code with `D3DR0P_SEALS`.
- **The encrypted message waits on the server.** Before 2026-12-08 the server never held it at all. Now it holds it, from sending until it is read or expires, sealed twice: once for the reader on the sender's device, once more by the server's own vault. Reading it takes the reader's private keys, which exist only on the reader's device while signed in (for Face ID accounts they need the passkey secret in the phone as well as the PIN). So someone with the database and the master key still cannot read messages; what they gain is that a weak passphrase, guessed offline, now opens the waiting messages of that account with nothing else needed, where before they also needed the text message. Whoever holds the master key also learns how long each waiting message is, to within 32 bytes. And an old backup matters more than it did: a copy of the database taken while a message was waiting, together with the master key and the reader's keys, opens that message even after it was deleted, where before the text message was needed too. The other side of the trade: a text thread now holds nothing, an old text opens nothing, and nothing secret sits in a link or in the browser's history.
- **Reading asks for a glance, not for the PIN again.** While the app is open and signed in, Face ID is all that stands between the list and a message (before 2026-12-08 the PIN was asked for too). iPhones let the device passcode stand in for Face ID, so someone who holds the unlocked, signed-in phone and knows its passcode can read what is waiting, until the app signs itself out (5 idle minutes, or 2 minutes in the background). The glance locks the screen, not the keys: it is checked by the device and by the app, not by the server, and the keys are already in the app's memory while signed in, so it stops a person holding the phone, not a tampered copy of the app. An account that signs in with a passphrase has no passkey to glance at: for it, being signed in is enough to read. Opening always starts the 10-minute timer and tells the sender it was read.
- **Deletion is logical.** The encrypted message and its key fragment are overwritten in the database; old copies can linger in Postgres internals or backups until they are recycled, still encrypted under the master key.
- A copy of the database (without the master key) still shows how many members and messages exist and which opaque ids are linked. Each row's change counter hints at how far along a message is (sent, opened, deleted), and message rows from before 2026-12-08 are shorter than the rest until they are next changed.
- Someone able to write to the database and replay an old row can undo a deletion, or put back a member's keys from before a key change, if they captured the row beforehand; they still cannot read anything without the master key and the recipient's keys.
- Replay protection (timestamp, nonce, signature cache) is per server instance; within the 75-second window a captured request could be replayed to another instance. Requests travel over TLS, and every state change is idempotent or one-shot (a key change can only be replayed if the keys were meanwhile changed back).
- A look-alike site that you type your passphrase into gets everything. The notice arrives as a text with a link, which is exactly what a fake text would imitate. Face ID + PIN is much stronger here: the passkey only answers on the real site's address, so a fake site gets a PIN that is useless on its own. The link also tells anyone who sees the text where the server is.
- The scheduled `/sweep` endpoint is public by design (it takes no input and returns nothing); its work is bounded by per-member caps.
- The app cannot delete texts from the phone's Messages app. The notices stay there, showing who wrote to you and when (never what); delete them by hand.
- Messages sent before 2026-12-08 as long links can no longer be opened; a link of that kind shows a note saying so.
- The "sent" and "read" times the app shows come from the server; they are not part of the encrypted message, so whoever runs the server could misstate them.
- Screenshots, shoulder-surfing and a compromised phone are out of scope.

## Running it

```bash
npm ci
npm test
npm run dev
```

## Deploying

- **Supabase**: apply `supabase/migrations/`, deploy `supabase/functions/api/index.ts` as the Edge Function `api` with JWT verification off (it authenticates every request itself), and set two Edge Function secrets:
  - `D3_MASTER_KEY`: 32+ random characters. Encrypts everything in the database. If it is lost, everyone must sign up again.
  - `D3_FOUNDER_INVITE`: 20 to 128 characters from `A-Z a-z 0-9 - _`, hard to guess. The one-time invitation for the first member, who becomes admin: open `https://<site>/#join=<the value>`. It stops working the moment an admin exists. Delete the secret once the admin has signed up.
- **Vercel**: the project is linked to this repository and builds on every push to `main` (`npm ci`, `npm run build`, output `dist/`; all set in `vercel.json`, which also sets the security headers and proxies `/api/*` to the Edge Function). Lifecycle scripts stay disabled during the install.

## Starting over

To wipe the server and begin again (every member, invitation, message and receipt is erased; passkeys left on phones become useless and can be deleted in the Passwords app):

1. In the Supabase SQL editor run `truncate table strikes, drops, channels, invites, operatives;`
2. Set the `D3_FOUNDER_INVITE` secret to a new value (Edge Functions → Secrets).
3. Open `https://<site>/#join=<the new value>` on the admin's phone and sign up.
4. Delete the `D3_FOUNDER_INVITE` secret.

`D3_MASTER_KEY` stays as it is.

## Plugging in an SMS provider later

`server/transports.js` holds the transport adapters. v1 uses `manual`. To have the server send the text itself (so it arrives from a service number), add an adapter with `relay: true`, set the `D3_TRANSPORT` secret, and collect recipient numbers into the (encrypted) member record. The app already has the `/v1/transport/send` endpoint for this. A reference Twilio adapter is included but has not been exercised.

## AI agents

Agents are members too. See `/agents` on the deployed site, or `public/agents.html`.
