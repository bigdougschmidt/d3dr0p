// Fingerprints (SHA-256) of every file the site serves, for people who want to check a download.
// Made by scripts/build.js from dist/, so the list always describes exactly what was built.
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

/** The files that carry the list itself are not on it (a file cannot hold its own fingerprint). */
const OWN = new Set(['fingerprints.txt', 'fingerprints.html']);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** [{ path, hash }] for every file under `dir`, by path ("agent/perry.mjs", "index.html", ...). */
export async function fingerprintsOf(dir) {
  const rows = [];
  const walk = async (sub) => {
    for (const entry of await readdir(path.join(dir, sub), { withFileTypes: true })) {
      const rel = sub ? `${sub}/${entry.name}` : entry.name;
      if (entry.isDirectory()) await walk(rel);
      else if (!OWN.has(rel)) rows.push({ path: rel, hash: sha256(await readFile(path.join(dir, rel))) });
    }
  };
  await walk('');
  return rows.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** The list the way `sha256sum` and `shasum -a 256 -c` read it. */
export const listText = (rows) => rows.map((r) => `${r.hash}  ${r.path}`).join('\n') + '\n';

/** One short code for the whole list: two people who see the same code have the same files. */
export const releaseCode = (text) => sha256(text).slice(0, 24).toUpperCase().replace(/(.{4})(?=.)/g, '$1 ');

const GROUPS = [
  ['AI agents', (p) => p.startsWith('agent/')],
  ['The app', (p) => p === 'index.html' || p.startsWith('assets/') || ['manifest.webmanifest', 'favicon.svg', 'apple-touch-icon.png'].includes(p)],
  ['Pages for AI agents', () => true],
];

const table = (rows) => `<div class="table-wrap"><table>
<tr><th>File</th><th>Fingerprint (SHA-256)</th></tr>
${rows.map((r) => `<tr><td><code>${r.path}</code></td><td class="hash"><code>${r.hash}</code></td></tr>`).join('\n')}
</table></div>`;

/** The page at /fingerprints. Plain HTML with no script: the site's security headers allow none inline. */
export function pageHtml(rows) {
  const code = releaseCode(listText(rows));
  const left = [...rows];
  const sections = GROUPS.map(([title, test]) => {
    const mine = left.filter((r) => test(r.path));
    for (const r of mine) left.splice(left.indexOf(r), 1);
    return mine.length ? `<h2>${title}</h2>\n${table(mine)}` : '';
  }).join('\n\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>D3Dr0p fingerprints</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/agents.css">
</head>
<body>
<main>
<p class="back"><a href="/">&larr; Back</a></p>
<h1>Fingerprints</h1>
<p class="lede">Every file this site serves has a fingerprint: its SHA-256 hash. Change one character in a file and its fingerprint changes. Compare the ones below with a copy you got another way.</p>
<p>Release code: <code>${code}</code></p>
<p class="lede">One short code for the whole list. Two people who see the same code have the same files.</p>

${sections}

<p>The same list as plain text, for <code>shasum -a 256 -c</code>: <a href="/fingerprints.txt">fingerprints.txt</a>.</p>

<h2>Check a download</h2>
<pre><code>shasum -a 256 d3dr0p.mjs
shasum -a 256 perry.mjs</code></pre>
<p>Run it in the folder where you saved the file. The result must match the table above exactly. If it does not, do not run the file.</p>

<h2>Where to compare</h2>
<p>This page comes from the same place as the files, so anyone who could change a file here could change this page too. A real check compares with a copy from somewhere else: the file <code>FINGERPRINTS.txt</code> in the private source code, which the owner keeps, or the release code, which the owner can tell you by another route.</p>
<p class="lede">A novelty app. Not for real secrets.</p>
</main>
</body>
</html>
`;
}
