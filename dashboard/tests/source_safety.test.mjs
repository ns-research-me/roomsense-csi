import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

// Regime guard added in Round 5 after a seeded XSS (dangerouslySetInnerHTML in
// Rooms.tsx) was not flagged by the available Semgrep React rules.  All
// dashboard source must render untrusted strings through React text nodes;
// raw HTML/eval sinks are forbidden unless explicitly reviewed here.
const FORBIDDEN = [
  /dangerouslySetInnerHTML/,
  /\.innerHTML\s*=/,
  /\.outerHTML\s*=/,
  /document\.write\s*\(/,
  /insertAdjacentHTML\s*\(/,
  /\beval\s*\(/,
  /new\s+Function\s*\(/,
];
const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs)$/;

async function walk(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...await walk(full));
    else if (SOURCE_EXT.test(entry.name)) out.push(full);
  }
  return out;
}

test('dashboard source contains no raw HTML/eval sinks', async () => {
  const root = path.resolve('src');
  const files = await walk(root);
  assert.ok(files.length >= 10, 'expected dashboard source files');
  const hits = [];
  for (const file of files) {
    const text = await readFile(file, 'utf8');
    for (const pattern of FORBIDDEN) {
      if (pattern.test(text)) hits.push(`${path.relative(root, file)}: ${pattern}`);
    }
  }
  assert.deepEqual(hits, []);
});
