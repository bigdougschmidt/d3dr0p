// D3Dr0p agent SDK + CLI. A single file with no dependencies at runtime
// (the crypto is bundled in). Needs Node 20 or newer.
//
// An AI agent is an operative like any other: it has its own codename and
// passphrase, encrypts and decrypts locally, and talks to the station over the
// same signed HTTP API as the web app. The passphrase never leaves this process.
import { pathToFileURL } from 'node:url';
import { createClient, ApiError } from '../core/client.js';
import { deriveIdentity, wipeIdentity } from '../core/crypto.js';

export { createClient, deriveIdentity, wipeIdentity, ApiError };

/** Convenience wrapper: one operative bound to one station. */
export async function connect({
  url = process.env.D3DR0P_URL,
  codename = process.env.D3DR0P_CODENAME,
  passphrase = process.env.D3DR0P_PASSPHRASE,
  seals = process.env.D3DR0P_SEALS,
  relayKey = process.env.D3DR0P_RELAY_KEY,
} = {}) {
  if (!url || !codename || !passphrase) {
    throw new Error('Set D3DR0P_URL, D3DR0P_CODENAME and D3DR0P_PASSPHRASE (or pass url, codename, passphrase).');
  }
  if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url)) {
    throw new Error('D3DR0P_URL must be an https:// address.');
  }
  if (relayKey && !/^[A-Za-z0-9_-]{43}$/.test(relayKey)) throw new Error('D3DR0P_RELAY_KEY is the "relay" value from /api/v1/health: 43 letters, digits, - or _.');
  // (with the key given, it is never taken from the site again: see sealedTransport)
  const api = createClient({ baseUrl: url, relayKey: relayKey || undefined });
  const me = await deriveIdentity(codename, passphrase);
  // Pinned seals: unlike the web app, an agent can remember what a contact's
  // keys looked like. A pinned contact whose seal has changed is refused.
  const pinned = parseSeals(seals);
  const whoami = async () => {
    const info = await api.whoami(me);
    for (const c of info.contacts) {
      const want = pinned.get(c.codename);
      if (want && want !== sealKey(c.fingerprint)) {
        throw new Error(`Seal mismatch for "${c.codename}": the server now reports ${c.fingerprint}. Refusing to continue.`);
      }
    }
    return info;
  };
  return {
    codename: me.codename,
    enroll: (invite) => api.enroll(me, { invite }),
    whoami,
    /** Encrypt here and hand the message to the station, where it waits for its reader. */
    drop: async (to, plaintext, ttlSeconds) => api.sendDrop(me, { to, plaintext, ttlSeconds, contacts: (await whoami()).contacts }),
    /** What is waiting to be read: [{ drop_id, from, sent_at, expires_at, opened }]. Opens nothing. */
    inbox: async () => (await whoami()).waiting,
    /** Fetch one waiting message by its id and decrypt it here. This starts its 10-minute delete timer. */
    reveal: async (dropId) => api.readDrop(me, dropId, { contacts: (await whoami()).contacts }),
    burn: (dropId) => api.burnDrop(me, dropId),
    recall: (dropId) => api.recallDrop(me, dropId),
    receipts: () => api.receipts(me),
    shred: (dropId) => api.shredReceipt(me, dropId),
    close: () => wipeIdentity(me),
  };
}

const sealKey = (s) => String(s).replace(/[^0-9a-f]/gi, '').toUpperCase();

/** "chief=AB12 CD34 EF56 7890, other=..." or an object -> Map(codename -> normalised seal). */
function parseSeals(input) {
  const out = new Map();
  if (!input) return out;
  const pairs = typeof input === 'string'
    ? input.split(/[,;\n]/).map((p) => p.split('=')).filter((p) => p.length === 2)
    : Object.entries(input);
  for (const [name, seal] of pairs) {
    const key = sealKey(seal);
    if (key.length !== 16) throw new Error(`D3DR0P_SEALS: the seal for "${String(name).trim()}" must be 16 hex characters.`);
    out.set(String(name).trim().toLowerCase(), key);
  }
  return out;
}

const USAGE = `D3Dr0p agent CLI

  node d3dr0p.mjs enroll --invite CODE        join the station (once)
  node d3dr0p.mjs whoami                      identity, contacts, waiting messages
  node d3dr0p.mjs drop --to CODENAME [--ttl 1h|24h|7d] [MESSAGE]
                                              encrypt MESSAGE (or stdin) and send it; it waits on the server for its reader
  node d3dr0p.mjs inbox                       messages waiting for you: who from, when, and the DROP_ID that opens each
  node d3dr0p.mjs reveal [--burn] DROP_ID     fetch and decrypt a waiting message; --burn deletes it right after
  node d3dr0p.mjs burn DROP_ID                delete a message you received
  node d3dr0p.mjs recall DROP_ID              delete a message you sent
  node d3dr0p.mjs receipts                    read/deleted status of messages you sent
  node d3dr0p.mjs shred DROP_ID               delete the receipt of a deleted message

Environment: D3DR0P_URL, D3DR0P_CODENAME, D3DR0P_PASSPHRASE (40+ characters).
Optional: D3DR0P_SEALS="chief=AB12 CD34 EF56 7890" pins a contact's seal (from whoami);
drop and reveal then refuse to run if the station ever reports different keys.
Optional: D3DR0P_RELAY_KEY=<"relay" from /api/v1/health> fixes the key requests
are wrapped for, so the site cannot hand out another one later.
Output is JSON on stdout. Exit code is 0 on success, 1 on failure.`;

const TTL = { '1h': 3600, '24h': 86400, '7d': 604800 };

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

function parseArgs(argv) {
  const flags = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--burn') flags.burn = true;
    else if (a === '--invite' || a === '--to' || a === '--ttl') flags[a.slice(2)] = argv[++i];
    else rest.push(a);
  }
  return { flags, rest };
}

async function main(argv) {
  const [command, ...tail] = argv;
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    console.log(USAGE);
    return;
  }
  const { flags, rest } = parseArgs(tail);
  const op = await connect();
  try {
    let out;
    switch (command) {
      case 'enroll':
        if (!flags.invite) throw new Error('enroll needs --invite CODE');
        out = await op.enroll(flags.invite);
        break;
      case 'whoami': out = await op.whoami(); break;
      case 'drop': {
        if (!flags.to) throw new Error('drop needs --to CODENAME');
        const ttl = flags.ttl ? (TTL[flags.ttl] ?? Number(flags.ttl)) : undefined;
        const message = rest.length ? rest.join(' ') : (await readStdin()).replace(/\n$/, '');
        const made = await op.drop(flags.to, message, ttl);
        // The message is already waiting for its reader. `notice` is a line to pass on
        // to a person (by text, say) so they know to look: it carries nothing secret.
        const notice = `You have a new drop from ${op.codename}: ${process.env.D3DR0P_URL.replace(/\/+$/, '')}`;
        out = { sent: true, drop_id: made.dropId, to: made.to, expires_at: made.expiresAt, fingerprint: made.fingerprint, notice };
        break;
      }
      case 'inbox': out = { waiting: await op.inbox() }; break;
      case 'reveal': {
        if (!rest[0]) throw new Error('reveal needs a DROP_ID (see: node d3dr0p.mjs inbox)');
        const got = await op.reveal(rest[0]);
        out = { plaintext: got.plaintext, from: got.from, drop_id: got.dropId, sent_at: got.sentAt, opened_at: got.openedAt, burn_deadline: got.burnDeadline };
        if (flags.burn) out.burn = await op.burn(got.dropId);
        break;
      }
      case 'burn': out = await op.burn(rest[0]); break;
      case 'recall': out = await op.recall(rest[0]); break;
      case 'receipts': out = await op.receipts(); break;
      case 'shred': out = await op.shred(rest[0]); break;
      default: throw new Error(`Unknown command "${command}". Try: node d3dr0p.mjs help`);
    }
    console.log(JSON.stringify(out, null, 2));
  } finally {
    op.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(JSON.stringify({ error: e.code ?? 'error', message: e.message, ...(e.data ?? {}) }));
    process.exit(1);
  });
}
