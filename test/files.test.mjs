// files.test.mjs — the written claims are the coded claims, and the repository's front door says where the live page is.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import K from '../src/claims.mjs';

const read = (p) => readFileSync(new URL('../' + p, import.meta.url), 'utf8');

test('CLAIMS.md carries every claim the code rules on, under the same id and name, and says what is not claimed', () => {
  const md = read('CLAIMS.md');
  for (const c of K.CLAIMS) assert.ok(md.includes(`**${c.id} · ${c.name}.**`), `${c.id} · ${c.name} is not in CLAIMS.md`);
  assert.ok(md.includes('## What is not claimed')); assert.ok(md.includes('expected to FAIL'));
  for (const n of ['200 asks', '16 forgery classes × 20 cases', '4 classes × 10 cases']) assert.ok(md.includes(n), n);
  assert.equal(K.REG.honest, 200); assert.equal(K.REG.classes * K.REG.per, 320);
});

test('the README opens with the live page, and the credit and licence are there', () => {
  const md = read('README.md');
  assert.ok(md.startsWith('**Live: https://sjgant80-hub.github.io/node-weld/**'));
  assert.match(md, /Thomas Frumkin/); assert.match(md, /Gary W\. Floyd/); assert.ok(existsSync(new URL('../LICENSE', import.meta.url)));
});
