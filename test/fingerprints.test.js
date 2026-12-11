// The published fingerprints describe the files the build makes now: FINGERPRINTS.txt (kept in the source,
// the copy that does not come from the site) must equal the list the build writes. If this fails after a
// change, run `npm run fingerprints` in the main checkout and commit FINGERPRINTS.txt with the change.
// (A side checkout builds different comments into the agent files, so the list is made in the main checkout only.)
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('FINGERPRINTS.txt is the list of the files the build makes', () => {
  execFileSync(process.execPath, ['scripts/build.js'], { cwd: root, stdio: 'pipe' });
  const built = readFileSync(path.join(root, 'dist/fingerprints.txt'), 'utf8');
  const kept = readFileSync(path.join(root, 'FINGERPRINTS.txt'), 'utf8');
  assert.equal(kept, built, 'run `npm run fingerprints` and commit FINGERPRINTS.txt');
  // every line is "<64 hex>  <path>", and the files that matter are on it
  const lines = built.trim().split('\n');
  for (const line of lines) assert.match(line, /^[0-9a-f]{64} {2}[A-Za-z0-9._\/-]+$/);
  const paths = lines.map((l) => l.slice(66));
  for (const need of ['index.html', 'agent/d3dr0p.mjs', 'agents.html', 'manifest.webmanifest']) assert.ok(paths.includes(need), need);
  assert.ok(paths.some((p) => /^assets\/app-[A-Z0-9]+\.js$/.test(p)) && paths.some((p) => /^assets\/app-[A-Z0-9]+\.css$/.test(p)));
  assert.equal(paths.some((p) => p.startsWith('fingerprints.')), false, 'the list is not on itself');
  assert.deepEqual(paths, [...paths].sort(), 'sorted');
  // the line for a file is that file's SHA-256 as the site serves it
  assert.equal(paths.some((p) => /perry/i.test(p)), false, 'the owner\'s test agent is not served');
  for (const file of ['agent/d3dr0p.mjs', 'index.html']) {
    const sum = createHash('sha256').update(readFileSync(path.join(root, 'dist', file))).digest('hex');
    assert.ok(lines.includes(`${sum}  ${file}`), file);
  }
});

test('the fingerprints page shows every file once, with the release code, and no script', () => {
  const html = readFileSync(path.join(root, 'dist/fingerprints.html'), 'utf8');
  const lines = readFileSync(path.join(root, 'dist/fingerprints.txt'), 'utf8').trim().split('\n');
  for (const line of lines) {
    const [hash, file] = [line.slice(0, 64), line.slice(66)];
    assert.equal(html.split(`<td><code>${file}</code></td><td class="hash"><code>${hash}</code></td>`).length, 2, file);
  }
  assert.match(html, /Release code: <code>([0-9A-F]{4} ){5}[0-9A-F]{4}<\/code>/);
  assert.equal(/<script|<form|style=|onclick/i.test(html), false);
  assert.match(html, /<a href="\/">&larr; Back<\/a>/);
});
