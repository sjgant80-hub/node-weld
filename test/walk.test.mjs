// walk.test.mjs — the buyer walkthrough, kept as checks. Five buyers (played by the builder, not by real buyers) opened the
// live page cold and asked their questions; each gap they found was fixed, and each answer is held here so it cannot be lost.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8'), body = html.slice(html.indexOf('<body>'), html.indexOf('<script type="module">'));
const has = (re) => assert.match(body, re);
const section = (id) => { const m = body.match(new RegExp(`<details class="honest reveal" id="${id}">[\\s\\S]*?</details>`)); assert.ok(m, `the fold #${id} is on the page`); return m[0]; };

test('CEO: why should the board care, and what is asked of it', () => { const b = section('board'); assert.match(b, /The risk/); assert.match(b, /The evidence/); assert.match(b, /200 of 200/); assert.match(b, /none of 320/); assert.match(b, /The honest cost/); assert.match(b, /The ask/); });
test('CFO: what does checking cost, with my own numbers, and is the red claim a fault', () => { has(/id="calcBtn"/); has(/Your numbers/); has(/id="w8why"/); assert.match(section('w8why'), /A true limit of the idea|true limit of the idea/); assert.match(section('versus'), /Zero-knowledge proofs/); assert.match(section('roles'), /a check costs what the work cost/); });
test('COO: roll-out, who supplies it, support, and how to leave', () => { assert.match(section('rollout'), /five|<ol>/); const o = section('own'); assert.match(o, /MIT licence, no licence fee/); assert.match(o, /agreed per deployment/); assert.match(o, /AI Native Solutions/); assert.match(o, /Exit/); assert.match(o, /keeps running without us/); });
test('CISO: where data goes, what the page sends, personal data, locks, standards, what is not built', () => { const s = section('security'); assert.match(s, /sends:<\/b> nothing/); assert.match(s, /sets no cookies/); assert.match(s, /UK GDPR/); assert.match(s, /SHA-256/); assert.match(s, /not certified/); assert.match(s, /Who can ask whom:<\/b> not built/); assert.match(section('risks'), /hostile sender can make you spend compute/); });
test('engineer: a link to the code, the sealed run, the gates in order, the limits', () => { has(/href="https:\/\/github\.com\/sjgant80-hub\/node-weld"/); has(/href="data\/run\.json"/); const g = section('gates'); for (const s of ['wire', 'light', 'schema', 'address', 'bound', 'replay', 'kernel', 'cap', 'inputs', 'rerun']) assert.match(g, new RegExp(`<b>${s}:</b>`)); assert.match(section('limits'), /re-derivable from the public ask/); });
test('everyone: the credit, and the gaps the walk found are on the page', () => {
  has(/Thomas Frumkin/); has(/Gary W\. Floyd/); has(/ThunderStruck Service, LLC/);
  const w = section('walk'); for (const who of ['CFO', 'CISO', 'COO', 'CEO', 'Engineer']) assert.match(w, new RegExp(`<b>${who}:</b>`)); assert.match(w, /Real buyers have not seen it/);
});
