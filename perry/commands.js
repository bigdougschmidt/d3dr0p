// What Perry can be asked to do. A fixed list, on purpose: a message is
// matched against these names and nothing else, so whoever can write to Perry
// can pick from this menu and no more. Nothing a message says is ever run as
// a program, put into a shell, or used as an address to fetch: arguments are
// checked against a narrow pattern and placed into addresses fixed here.
//
// To add a command, add an entry to COMMANDS (name, one line of help, run).
import { execFile } from 'node:child_process';
import { randomInt } from 'node:crypto';

export const REPLY_LIMIT_BYTES = 1800; // a message holds 2000; this leaves room to spare
const MAX_COMMAND_CHARS = 200;
const WEB_TIMEOUT_MS = 15 * 1000;
const LOCAL_TIMEOUT_MS = 5 * 1000;
const FEED_ITEM_MOST_CHARS = 8000;
const UNKNOWN = "I don't know that command. Send help to see what I can do.";

// ---- text from outside -------------------------------------------------------

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
const decodeEntities = (s) => s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,6});/gi, (whole, e) => {
  if (e[0] !== '#') return ENTITIES[e.toLowerCase()] ?? whole;
  const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
  return n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? String.fromCodePoint(n) : '';
});

/**
 * Anything that came from the internet or from a program, made safe to put in
 * a reply: markup and entities resolved to plain text, control and invisible
 * direction characters removed, whitespace collapsed, cut to `max` characters.
 */
export function plain(value, max = 200) {
  let t = typeof value === 'string' ? value : value == null ? '' : String(value);
  t = t.slice(0, 20000).replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
  t = decodeEntities(t).replace(/<[^>]{0,500}>/g, ' ');
  // (joiners inside a word or an emoji vanish; anything else invisible or direction-changing becomes a space)
  t = t.replace(/[\u00ad\u034f\u180b-\u180f\u200c\u200d\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu, '').replace(/[\u0000-\u001f\u007f-\u009f\p{Cf}\u115f\u1160\u17b4\u17b5\u2028\u2029\u3164\uffa0\ufff0-\ufffb\u{e0000}-\u{e0fff}]/gu, ' ');
  t = t.replace(/\s+/g, ' ').trim();
  const chars = [...t];
  return chars.length > max ? `${chars.slice(0, max - 1).join('').trimEnd()}…` : t;
}

/** Cut a reply so that it fits in one message, on a character boundary. */
export function fit(text, limit = REPLY_LIMIT_BYTES) {
  if (Buffer.byteLength(text, 'utf8') <= limit) return text;
  const chars = [...text];
  let size = Buffer.byteLength(text, 'utf8');
  while (chars.length && size > limit - 3) size -= Buffer.byteLength(chars.pop(), 'utf8');
  return `${chars.join('').trimEnd()}…`;
}

const ago = (then, now) => {
  const mins = Math.max(0, Math.round((now - then) / 60000));
  if (!Number.isFinite(mins)) return '';
  if (mins < 60) return `${mins}m ago`;
  if (mins < 48 * 60) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / 1440)}d ago`;
};
const span = (ms) => {
  const mins = Math.floor(ms / 60000);
  if (mins < 60) return `${mins}m`;
  if (mins < 24 * 60) return `${Math.floor(mins / 60)}h ${mins % 60}m`;
  return `${Math.floor(mins / 1440)}d ${Math.floor((mins % 1440) / 60)}h`;
};

// ---- the three places Perry reads from, and nowhere else ------------------------

const SOURCES = {
  news: (topic) => `https://news.google.com/rss/search?q=${encodeURIComponent(`cybersecurity ${topic}`.trim())}+when:2d&hl=en-US&gl=US&ceid=US:en`,
  cve: (id) => `https://cveawg.mitre.org/api/cve/${id}`,
  kev: () => 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
};

/**
 * Fetch one of the sources: no redirects followed, a size limit, and one time
 * limit for the whole download (a source that sends its answer a drop at a
 * time is cut off too). Resolves to text, or null for "not found".
 */
async function download(ctx, url, maxBytes) {
  const control = new AbortController();
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error('too slow'), { name: 'TimeoutError' }));
      control.abort();
    }, ctx.webTimeoutMs ?? WEB_TIMEOUT_MS);
  });
  late.catch(() => {});
  const inTime = (promise) => Promise.race([promise, late]);
  let reader;
  try {
    const res = await inTime(ctx.webFetch(url, {
      redirect: 'error',
      signal: control.signal,
      headers: { 'user-agent': 'perry-agent', accept: '*/*' },
    }));
    reader = res.body?.getReader?.();
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`the source answered ${Number(res.status)}`);
    if (!reader) {
      const text = await inTime(res.text());
      if (Buffer.byteLength(text, 'utf8') > maxBytes) throw new Error('the source sent more than expected');
      return text;
    }
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await inTime(reader.read());
      if (done) { reader = null; break; }
      size += value.length;
      if (size > maxBytes) throw new Error('the source sent more than expected');
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    clearTimeout(timer);
    // (whatever was not read to the end is let go of: nothing keeps downloading behind Perry's back)
    try { reader?.cancel().catch(() => {}); } catch { /* already closed */ }
  }
}

/** Run one fixed local program (never a shell) and give back the first line it prints. */
export function runLocal(file, args) {
  return new Promise((resolve, reject) => {
    execFile(file, args, {
      timeout: LOCAL_TIMEOUT_MS, maxBuffer: 64 * 1024, windowsHide: true,
      env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C' },
    }, (err, stdout, stderr) => {
      const out = `${stdout ?? ''}`.trim() || `${stderr ?? ''}`.trim();
      if (err && !out) reject(err); else resolve(out);
    });
  });
}

// ---- commands ----------------------------------------------------------------

const TIPS = [
  'Turn on two-factor sign-in for your email first: whoever has your email can reset almost everything else.',
  'Use a password manager and let it make a different password for every site.',
  'Install updates when they arrive. Most break-ins use holes that already had a fix.',
  'A message that rushes you ("act now", "account locked") is the usual sign of phishing. Go to the site yourself instead of tapping the link.',
  'Back up what you cannot lose, and keep one copy that is not plugged in or always online.',
  'An authenticator app or a passkey beats codes by text message, which can be redirected to another phone.',
  'Check which apps and devices are signed in to your main accounts, and remove the ones you do not recognise.',
  'Lock your screen when you walk away, and keep disk encryption on (FileVault on a Mac).',
  'Do not reuse your phone passcode as a PIN anywhere else.',
  'Before you install a browser extension, look at what it can read: many can see every page you open.',
  'Freeze your credit if you are not about to apply for a loan. It is free and stops most identity fraud.',
  'On public Wi-Fi, stick to sites and apps that use https, and turn off automatic joining of open networks.',
];

const CVE_RE = /^CVE-(19|20)\d{2}-\d{4,7}$/;
/** The day part of a date from outside, or nothing if it is not one. */
const day = (v) => (/^\d{4}-\d{2}-\d{2}/.test(String(v ?? '')) ? String(v).slice(0, 10) : '');
const TOPIC_RE = /^[a-z0-9][a-z0-9 .+-]{0,39}$/i;
const count = (words, standard, most) => {
  const i = words.findIndex((w) => /^\d{1,2}$/.test(w));
  if (i === -1) return standard;
  const n = Number(words.splice(i, 1)[0]);
  return Math.min(most, Math.max(1, n));
};

/** The text between two markers, or nothing. Plain searching: no pattern that a hostile feed could make slow. */
const between = (text, open, close) => {
  const from = text.indexOf(open);
  if (from === -1) return '';
  const to = text.indexOf(close, from + open.length);
  return to === -1 ? '' : text.slice(from + open.length, to);
};
/** Up to 60 items of a feed, each cut to a size no real headline needs. */
function feedItems(xml) {
  const items = [];
  let at = 0;
  while (items.length < 60) {
    const from = xml.indexOf('<item>', at);
    if (from === -1) break;
    const to = xml.indexOf('</item>', from);
    if (to === -1) break;
    items.push(xml.slice(from + 6, Math.min(to, from + 6 + FEED_ITEM_MOST_CHARS)));
    at = to + 7;
  }
  return items;
}

async function headlines(words, ctx) {
  const n = count(words, 5, 8);
  const topic = words.join(' ');
  if (topic && !TOPIC_RE.test(topic)) return { ok: false, text: 'A topic is up to 40 letters, digits or spaces. Example: headlines ransomware' };
  const xml = await download(ctx, SOURCES.news(topic), 3 * 1024 * 1024);
  if (xml === null) return { ok: false, text: 'Google News had nothing at that address.' };
  const seen = new Set();
  const items = [];
  for (const block of feedItems(xml)) {
    const source = plain(between(block, '<source', '</source>').replace(/^[^>]{0,400}>/, ''), 160);
    let title = plain(between(block, '<title>', '</title>'), 160);
    if (source && title.endsWith(` - ${source}`)) title = title.slice(0, -source.length - 3).trimEnd();
    const when = Date.parse(between(block, '<pubDate>', '</pubDate>').slice(0, 60));
    const key = title.toLowerCase();
    if (!title || seen.has(key)) continue;
    seen.add(key);
    items.push(`${items.length + 1}. ${title}${source || when ? ` (${[source, when ? ago(when, ctx.now()) : ''].filter(Boolean).join(', ')})` : ''}`);
    if (items.length >= n) break;
  }
  if (!items.length) return { ok: true, text: `No headlines in the last two days${topic ? ` for "${topic}"` : ''}.` };
  return { ok: true, text: `Top ${items.length} from Google News, last two days${topic ? `, topic "${topic}"` : ''}:\n${items.join('\n')}` };
}

async function cve(words, ctx) {
  const id = String(words[0] ?? '').toUpperCase();
  if (words.length !== 1 || !CVE_RE.test(id)) return { ok: false, text: 'Send it like this: cve CVE-2021-44228' };
  const raw = await download(ctx, SOURCES.cve(id), 2 * 1024 * 1024);
  if (raw === null) return { ok: true, text: `${id}: there is no record with that number.` };
  let rec;
  try { rec = JSON.parse(raw); } catch { throw new Error('the source sent something unreadable'); }
  const cna = rec?.containers?.cna ?? {};
  const adp = Array.isArray(rec?.containers?.adp) ? rec.containers.adp : [];
  const metrics = [cna, ...adp].flatMap((c) => (Array.isArray(c?.metrics) ? c.metrics : []));
  let score = '';
  for (const version of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
    const m = metrics.find((x) => x && typeof x[version] === 'object' && Number.isFinite(Number(x[version]?.baseScore)));
    if (m) {
      score = `CVSS ${Number(m[version].baseScore).toFixed(1)}${m[version].baseSeverity ? ` ${plain(m[version].baseSeverity, 12).toLowerCase()}` : ''}`;
      break;
    }
  }
  const kev = metrics.find((x) => x?.other?.type === 'kev')?.other?.content?.dateAdded;
  const description = (Array.isArray(cna.descriptions) ? cna.descriptions : []).find((d) => String(d?.lang ?? '').toLowerCase().startsWith('en'))?.value
    ?? cna.descriptions?.[0]?.value;
  const product = Array.isArray(cna.affected) && cna.affected[0] ? plain(`${cna.affected[0].vendor ?? ''} ${cna.affected[0].product ?? ''}`, 80) : '';
  const lines = [
    `${id}${cna.title ? `: ${plain(cna.title, 140)}` : ''}`,
    [score, rec?.cveMetadata?.state && rec.cveMetadata.state !== 'PUBLISHED' ? plain(rec.cveMetadata.state, 12).toLowerCase() : '',
      day(rec?.cveMetadata?.datePublished) ? `published ${day(rec.cveMetadata.datePublished)}` : ''].filter(Boolean).join(', '),
    product ? `Affects: ${product}` : '',
    kev ? `Known to be exploited (CISA list${day(kev) ? `, added ${day(kev)}` : ''}).` : '',
    description ? plain(description, 600) : 'No description on file.',
  ];
  return { ok: true, text: lines.filter(Boolean).join('\n') };
}

async function kev(words, ctx) {
  const n = count(words, 5, 8);
  if (words.length) return { ok: false, text: 'Send it like this: kev, or kev 8' };
  const raw = await download(ctx, SOURCES.kev(), 12 * 1024 * 1024);
  if (raw === null) return { ok: false, text: 'The CISA list was not at its usual address.' };
  let list;
  try { list = JSON.parse(raw); } catch { throw new Error('the source sent something unreadable'); }
  const all = (Array.isArray(list?.vulnerabilities) ? list.vulnerabilities : [])
    .filter((v) => v && /^\d{4}-\d{2}-\d{2}$/.test(v.dateAdded) && CVE_RE.test(String(v.cveID ?? '')));
  all.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));
  const rows = all.slice(0, n).map((v, i) => `${i + 1}. ${v.cveID} ${plain(`${v.vendorProject ?? ''} ${v.product ?? ''}`, 70)} (added ${v.dateAdded}${
    /^known$/i.test(String(v.knownRansomwareCampaignUse ?? '')) ? ', used by ransomware' : ''})`);
  if (!rows.length) return { ok: false, text: 'The CISA list came back empty.' };
  return { ok: true, text: `Newest ${rows.length} of ${all.length} flaws CISA says are being exploited:\n${rows.join('\n')}\nFor details send: cve <number>` };
}

const MAC_CHECKS = [
  ['macOS', '/usr/bin/sw_vers', ['-productVersion']],
  ['Disk encryption', '/usr/bin/fdesetup', ['status']],
  ['Firewall', '/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']],
  ['App checks', '/usr/sbin/spctl', ['--status']],
  ['System protection', '/usr/bin/csrutil', ['status']],
];

async function checkup(words, ctx) {
  if (ctx.platform !== 'darwin') return { ok: false, text: 'checkup only works when I run on a Mac.' };
  const lines = [];
  for (const [label, file, args] of MAC_CHECKS) {
    let found;
    try { found = plain((await ctx.exec(file, args)).split('\n')[0], 90); } catch { found = ''; }
    lines.push(`${label}: ${found || 'could not check'}`);
  }
  return { ok: true, text: `Security settings of the Mac I run on:\n${lines.join('\n')}` };
}

export const COMMANDS = [
  { name: 'help', hint: 'help: this list', bare: true, run: async () => ({ ok: true, text: `I am Perry. Send one of these:\n${COMMANDS.map((c) => c.hint).join('\n')}` }) },
  { name: 'ping', hint: 'ping: check that I am awake', bare: true,
    run: async (words, ctx) => ({ ok: true, text: `pong. Running for ${span(ctx.now() - ctx.startedAt)}. My clock says ${new Date(ctx.now()).toISOString().replace('T', ' ').slice(0, 16)} UTC.` }) },
  { name: 'headlines', hint: 'headlines [topic] [1-8]: top cybersecurity headlines from Google News', aliases: ['news'], run: headlines },
  { name: 'cve', hint: 'cve CVE-2021-44228: what a numbered flaw is and how bad', run: cve },
  { name: 'kev', hint: 'kev [1-8]: newest flaws CISA says are being exploited', run: kev },
  { name: 'checkup', hint: 'checkup: security settings of the Mac I run on', bare: true, run: checkup },
  { name: 'tip', hint: 'tip: one security tip', bare: true, run: async () => ({ ok: true, text: TIPS[randomInt(TIPS.length)] }) },
];

/**
 * Answer one message. Resolves to { command, ok, reply }: `command` is the
 * name from the list ('unknown' for anything else), `reply` is what to send
 * back, already cut to fit. Never throws.
 */
export async function handle(message, ctx) {
  const text = typeof message === 'string' ? message.replace(/\s+/g, ' ').trim() : '';
  const [first = '', ...words] = text.length <= MAX_COMMAND_CHARS ? text.split(' ') : [];
  const name = first.toLowerCase().replace(/[?!.]+$/, '');
  const command = /^[a-z]{2,12}$/.test(name) ? COMMANDS.find((c) => c.name === name || c.aliases?.includes(name)) : null;
  // (a command that takes nothing after it, followed by something, is not on the list either)
  if (!command || (command.bare && words.length)) return { command: 'unknown', ok: false, reply: UNKNOWN };
  try {
    const { ok, text: answer } = await command.run(words, ctx);
    return { command: command.name, ok, reply: fit(`${ok ? '✓' : '✗'} ${command.name}\n${answer}`) };
  } catch (e) {
    // (what went wrong is ours to word: an error from outside could carry anything)
    const why = /more than expected|unreadable|answered \d{3}$/.test(e?.message ?? '') ? plain(e.message, 80)
      : e?.name === 'TimeoutError' || e?.name === 'AbortError' ? 'the source took too long to answer'
        : 'I could not reach the source';
    return { command: command.name, ok: false, reply: fit(`✗ ${command.name}\nThat did not work: ${why}. Try again in a minute.`) };
  }
}
