// spotclaims.test.mjs — each of round two's claims' verdict on a run built to pass it, and then on the same run with one
// thing wrong; and the written claims (CLAIMS3.md) are the coded ones.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import K from '../src/spotclaims.mjs';

const IDS = Object.keys(K.STAGES);
const cell = (kind, t, accepted = 0) => ({ kind, t, L: 28, k: 8, trials: 300, accepted, forged: 300 });
export const fullRun = () => ({
  v: 'node-weld-spot-run/1', seed: 's',
  honest: { n: 100, accepted: 100, sameAsLearn: 100, checkOps: 25000, doOps: 100000, aOps: 130000, maxPermille: 400, minPermille: 150, revealed: 700, k: 8, digest: 'd', first: [] },
  forged: { classes: IDS.map((id) => ({ id, expect: K.STAGES[id], n: 20, rejected: 20, atStage: 20, accepted: 0 })), total: 320, accepted: 0 },
  tamper: { cells: ['diverge', 'inflate', 'splice'].flatMap((kind) => [4, 7, 14].map((t) => cell(kind, t))) },
  oneLeaf: { trials: 600, detected: 171, L: 28, k: 8, forged: 600 },
  small: { n: 20, accepted: 20, L: 3, checkOps: 5000, doOps: 2000 },
  wire: { asks: 20, k: 8, revealed: 140, distinctMax: 8, seenRevealed: 140, missedRevealed: 0, seenUnrevealed: 0, rowHits: 0, bytes: 100000 },
  oracle: { cases: 420, agree: 420 },
});
const pass = (run) => Object.fromEntries(K.verdicts(run).map((v) => [v.id, v.pass]));
const rd = (f) => { const r = fullRun(); f(r); return pass(r); };

test('with no run every claim is pending: never passed, never failed, by default', () => {
  for (const bad of [null, undefined, 7, 'x', {}, [], { v: 'node-weld-spot-run/1' }, { v: 'other', honest: {}, forged: {} }, { honest: {}, forged: {} }, { v: 'node-weld-spot-run/1', honest: {} }, { v: 'node-weld-chain-run/1', honest: {}, forged: {} }]) {
    assert.deepEqual(K.verdicts(bad).map((v) => v.pass), Array(6).fill(null), JSON.stringify(bad)); assert.deepEqual(K.receipts(bad), []);
    for (const v of K.verdicts(bad)) assert.equal(v.result, 'the run has not been made');
  }
  assert.deepEqual(K.verdicts(null).map((v) => [v.id, v.name, v.bar]), K.CLAIMS.map((c) => [c.id, c.name, c.bar])); assert.deepEqual(K.CLAIMS.map((c) => c.id), ['S1', 'S2', 'S3', 'S4', 'S5', 'S6']);
});

test('the registered sizes and the stage each class is written to be caught at', () => {
  assert.deepEqual({ ...K.REG }, { honest: 100, per: 20, classes: 16, k: 8, L: 28, kinds: 3, sizes: 3, trials: 300, one: 600, small: 20, wire: 20, costPct: 40, worstPermille: 600 });
  assert.equal(IDS.length, 16); assert.equal(K.STAGES['edit-resealed'], 'spot'); assert.equal(K.STAGES['carries-rows'], 'schema'); assert.equal(K.STAGES['truncated-frame'], 'wire');
});

test('the bound: at most (1 − t/L)^k of the trials, plus three standard errors', () => {
  const b = (t) => Math.pow(1 - t / 28, 8), want = (t) => 300 * b(t) + 3 * Math.sqrt(300 * b(t) * (1 - b(t)));
  for (const t of [1, 4, 7, 14, 28]) assert.equal(K.allowed(t, 28, 8, 300), want(t)); assert.equal(K.allowed(28, 28, 8, 300), 0); assert.ok(K.allowed(4, 28, 8, 300) > K.allowed(7, 28, 8, 300));
  assert.equal(K.allowed(7, 28, 8, 600), 600 * b(7) + 3 * Math.sqrt(600 * b(7) * (1 - b(7)))); assert.equal(K.allowed(7, 28, 4, 300) > K.allowed(7, 28, 8, 300), true);
  assert.ok(Math.abs(K.allowed(7, 28, 8, 300) - 45.6) < 0.1);
});

test('CLAIMS3.md carries every claim the code rules on, under the same id and name, and says what is not claimed', () => {
  const md = readFileSync(new URL('../CLAIMS3.md', import.meta.url), 'utf8');
  for (const c of K.CLAIMS) assert.ok(md.includes(`**${c.id} · ${c.name}.**`), `${c.id} · ${c.name} is not in CLAIMS3.md`);
  assert.ok(md.includes('## What is not claimed')); assert.ok(md.includes('W8 failed, and it stays on the page, red, as round one'));
  for (const n of ['100 asks', '**40%**', '**60%**', 'nine cells', '320 forged', '300 trials', 'k = 8 leaves', 'at most 8 per ask']) assert.ok(md.includes(n), n);
});

test('a run that does everything it should: S1–S6 all pass', () => {
  assert.deepEqual(pass(fullRun()), { S1: true, S2: true, S3: true, S4: true, S5: true, S6: true });
  const v = K.verdicts(fullRun());
  assert.equal(v[0].result, '100 of 100 honest asks accepted; 100 give learn/1\'s model, steps, hits and errors exactly');
  assert.equal(v[1].result, 'the check cost 25000 ops for the 100000 of a re-run: 25%; the dearest single ask 40%; A paid 130% of a plain run to build the tree');
  assert.equal(v[2].result, ['diverge', 'inflate', 'splice'].flatMap((k) => [[4, 111], [7, 45], [14, 4]].map(([t, m]) => `${k} ${t}/28: 0 of 300 accepted (at most ${m})`)).join('; '));
  assert.equal(v[3].result, '0 of 320 forged accepted; 16 of 16 classes caught at the named stage; 420 of 420 verdicts agree with the oracle');
  assert.equal(v[4].result, '140 states shown in 20 asks, all of them sampled; 0 other states and 0 rows on the wire; at most 8 distinct states in one ask');
  assert.equal(v[5].result, 'one wrong leaf of 28 was caught 171 times in 600 (171 expected, 8 in 28); on 3-leaf work the check cost 250% of a re-run');
});

test('S1: every honest ask accepted, and the same work as learn/1', () => {
  assert.equal(rd((r) => { r.honest.accepted = 99; }).S1, false); assert.equal(rd((r) => { r.honest.sameAsLearn = 99; }).S1, false); assert.equal(rd((r) => { r.honest.n = 99; r.honest.accepted = 99; r.honest.sameAsLearn = 99; }).S1, false); assert.equal(rd((r) => { r.honest.k = 7; }).S1, false);
});

test('S2: at most 40% in all and 60% for any one ask, in whole numbers', () => {
  const s2 = (c, d, worst) => rd((r) => { Object.assign(r.honest, { checkOps: c, doOps: d, maxPermille: worst }); }).S2;
  assert.equal(s2(40000, 100000, 600), true); assert.equal(s2(40001, 100000, 600), false); assert.equal(s2(0, 100000, 0), true); assert.equal(s2(25000, 100000, 601), false); assert.equal(s2(25000, 0, 100), false); assert.equal(s2(-1, 100000, 100), false);
  assert.equal(s2(0, 0, 0), false, 'no work done is no cheaper'); assert.equal(s2(25000.5, 100000, 100), false); assert.equal(s2(25000, 100000.5, 100), false); assert.equal(s2(25000, 100000, 100.5), false); assert.equal(rd((r) => { r.honest.n = 99; }).S2, false); assert.equal(rd((r) => { delete r.honest.checkOps; }).S2, false); assert.equal(rd((r) => { delete r.honest.maxPermille; }).S2, false);
});

test('S3: nine cells, each within its bound, each trace really a forgery', () => {
  const c = (kind, t) => (r) => r.tamper.cells.find((x) => x.kind === kind && x.t === t);
  assert.equal(rd((r) => { c('diverge', 7)(r).accepted = 45; }).S3, true); assert.equal(rd((r) => { c('diverge', 7)(r).accepted = 46; }).S3, false); assert.equal(rd((r) => { c('splice', 14)(r).accepted = 4; }).S3, true); assert.equal(rd((r) => { c('splice', 14)(r).accepted = 5; }).S3, false);
  assert.equal(rd((r) => { c('inflate', 4)(r).accepted = 112; }).S3, false); assert.equal(rd((r) => { c('inflate', 4)(r).accepted = 111; }).S3, true);
  for (const k of ['trials', 'forged', 'L', 'k']) assert.equal(rd((r) => { c('inflate', 4)(r)[k] -= 1; }).S3, false, k);
  assert.equal(rd((r) => { c('inflate', 4)(r).accepted = 1.5; }).S3, false); assert.equal(rd((r) => { r.tamper.cells.pop(); }).S3, false); assert.equal(rd((r) => { r.tamper.cells.push(r.tamper.cells[0]); }).S3, false); assert.equal(rd((r) => { r.tamper.cells[1] = { ...r.tamper.cells[0] }; }).S3, false, 'a cell twice, another missing');
  assert.equal(rd((r) => { delete r.tamper; }).S3, false);
});

test('S4: nothing forged accepted, each class at its stage, and the oracle agrees', () => {
  const c = (id) => (r) => r.forged.classes.find((x) => x.id === id);
  assert.equal(rd((r) => { r.forged.accepted = 1; }).S4, false); assert.equal(rd((r) => { r.forged.total = 319; }).S4, false); assert.equal(rd((r) => { c('wrong-chain')(r).atStage = 19; }).S4, false); assert.equal(rd((r) => { c('wrong-chain')(r).accepted = 1; }).S4, false);
  assert.equal(rd((r) => { c('wrong-chain')(r).rejected = 19; }).S4, false); assert.equal(rd((r) => { c('wrong-chain')(r).n = 19; }).S4, false); assert.equal(rd((r) => { c('wrong-chain')(r).expect = 'rerun'; }).S4, false, 'a stage other than the registered one');
  assert.equal(rd((r) => { r.forged.classes.pop(); }).S4, false); assert.equal(rd((r) => { r.forged.classes.push(r.forged.classes[0]); }).S4, false); assert.equal(rd((r) => { r.forged.classes[1] = { ...r.forged.classes[0] }; }).S4, false);
  assert.equal(rd((r) => { r.oracle.agree = 419; }).S4, false); assert.equal(rd((r) => { r.oracle.cases = 421; r.oracle.agree = 421; }).S4, false);
});

test('S5: only the sampled states cross, the scanner sees them, no rows', () => {
  const w = (f) => rd((r) => f(r.wire)).S5;
  assert.equal(w((x) => { x.rowHits = 1; }), false); assert.equal(w((x) => { x.seenUnrevealed = 1; }), false); assert.equal(w((x) => { x.missedRevealed = 1; x.seenRevealed = 139; }), false); assert.equal(w((x) => { x.asks = 19; }), false); assert.equal(w((x) => { x.k = 7; }), false);
  assert.equal(w((x) => { x.distinctMax = 9; }), false); assert.equal(w((x) => { x.revealed = 0; x.seenRevealed = 0; }), false); assert.equal(w((x) => { x.seenRevealed = 139; }), false); assert.equal(w((x) => { x.revealed = 1.5; x.seenRevealed = 1.5; }), false);
  assert.equal(rd((r) => { delete r.wire; }).S5, false);
});

test('S6: one wrong leaf is caught as often as the bound says, and small work does not pay', () => {
  const o = (f) => rd((r) => f(r.oneLeaf)).S6, s = (f) => rd((r) => f(r.small)).S6, mean = 600 * 8 / 28, tol = 3 * Math.sqrt(600 * (8 / 28) * (20 / 28));
  assert.equal(o((x) => { x.detected = Math.floor(mean + tol); }), true); assert.equal(o((x) => { x.detected = Math.ceil(mean + tol); }), false); assert.equal(o((x) => { x.detected = Math.ceil(mean - tol); }), true); assert.equal(o((x) => { x.detected = Math.floor(mean - tol); }), false);
  assert.equal(o((x) => { x.trials = 599; }), false); assert.equal(o((x) => { x.forged = 599; }), false); assert.equal(o((x) => { x.L = 27; }), false); assert.equal(o((x) => { x.k = 7; }), false); assert.equal(o((x) => { x.detected = 171.5; }), false);
  assert.equal(s((x) => { x.checkOps = 2000; }), false); assert.equal(s((x) => { x.checkOps = 2001; }), true); assert.equal(s((x) => { x.n = 19; }), false); assert.equal(s((x) => { x.accepted = 19; }), false); assert.equal(s((x) => { x.L = 9; }), false); assert.equal(s((x) => { x.L = 8; }), true);
  assert.equal(s((x) => { x.doOps = 0; }), false); { const r = fullRun(); r.small.doOps = 0; assert.ok(K.verdicts(r)[5].result.endsWith('the check cost ?% of a re-run'), 'no division by nothing'); } assert.equal(s((x) => { x.checkOps = 5000.5; }), false); assert.equal(s((x) => { x.doOps = 2000.5; x.checkOps = 5000; }), false); assert.equal(rd((r) => { delete r.small; }).S6, false); assert.equal(rd((r) => { delete r.oneLeaf; }).S6, false);
});

test('receipts: the page\'s numbers are counts of the run', () => {
  assert.deepEqual(K.receipts(fullRun()), [
    { was: '100%', now: '25%', label: 'of a re-run: what round one cost, then what the spot check costs' }, { was: '320', now: '0', label: 'forged receipts sent, then accepted' },
    { was: '600', now: '429', label: 'receipts with one wrong leaf of 28 sent, then accepted: it is a spot check' }]);
});

test('verdicts and receipts are total: whatever they are given, they answer and never throw', () => {
  const junk = [null, undefined, 0, 1.5, NaN, 'x', true, [], [1], {}, { v: 'node-weld-spot-run/1', honest: 1, forged: 1 }, { v: 'node-weld-spot-run/1', honest: {}, forged: {}, wire: 5, oneLeaf: 'x', small: [], tamper: null, oracle: 'a' }, new Proxy({}, { get() { throw new Error('boom'); } })];
  for (const j of junk) { assert.doesNotThrow(() => K.verdicts(j)); assert.doesNotThrow(() => K.receipts(j)); }
  for (const v of K.verdicts({ v: 'node-weld-spot-run/1', honest: {}, forged: {} })) assert.ok(v.pass === false || v.pass === null, v.id);
  const r = fullRun(); r.forged.classes = [null, 7, 'x']; r.tamper.cells = [null, 3]; assert.doesNotThrow(() => K.verdicts(r));
});
