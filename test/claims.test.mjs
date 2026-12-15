// claims.test.mjs — each claim's verdict on a run built to pass it, and then on the same run with one thing wrong.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import K from '../src/claims.mjs';

const cls = (ids, n, expect = 'x') => ids.map((id) => ({ id, expect, n, rejected: n, atStage: n, accepted: 0 }));
const FORGED_IDS = ['edit-resealed', 'edit-stale-address', 'unasked-task', 'swap-relabelled', 'stale-nonce-rewritten', 'replay-twice', 'wrong-address', 'wrong-kernel', 'wrong-model', 'wrong-inputs', 'wrong-chain', 'assertion-only', 'carries-verdict', 'carries-rows', 'empty-body', 'truncated-frame'];
export const fullRun = () => ({
  v: 'node-weld-run/1', seed: 's',
  honest: { n: 200, accepted: 200, rederived: 200, aSteps: 1000, bSteps: 1000, digest: 'd', first: [] },
  forged: { classes: cls(FORGED_IDS, 20).map((c) => (['carries-verdict', 'carries-rows', 'assertion-only'].includes(c.id) ? { ...c, expect: 'schema' } : c)), total: 320, accepted: 0 },
  flips: { receipts: 2, tried: 100, rejected: 100, benign: 0 },
  cannot: { classes: cls(['kernel-withdrawn', 'kernel-skewed', 'over-cap', 'unasked'], 10), total: 40, accepted: 0 },
  liar: { n: 20, accepted: 0, atStage: 20 },
  oracle: { cases: 200 + 320 + 100 + 40, agree: 200 + 320 + 100 + 40 },
  memory: { accepted: 200, missing: 0, extra: 0, chain: true, forgedInMemory: 0, forgedExtra: 0, forgedChain: true, edits: { tried: 20, detected: 20 } },
  wire: { honest: 6, forged: 6, frames: { ask: 12, deliver: 12, other: 0 }, bytes: 5000, hits: 0, needles: ['note', 'rows-json', 'rows-text', 'weights-bytes'], dataBytes: 9000, control: { found: ['note', 'rows-json', 'rows-text', 'weights-bytes'], refusedAt: 'schema' }, afterDelete: 6, verdictsMatch: 12 },
});
const pass = (run) => Object.fromEntries(K.verdicts(run).map((v) => [v.id, v.pass]));
const rd = (f) => { const r = fullRun(); f(r); return pass(r); };
const cls1 = (r, id) => r.forged.classes.find((c) => c.id === id);

test('with no run every claim is pending: never passed, never failed, by default', () => {
  for (const bad of [null, undefined, 7, 'x', {}, [], { v: 'node-weld-run/1' }, { v: 'other', honest: {}, forged: {} }, { honest: {}, forged: {} }, { v: 'node-weld-run/1', honest: {} }]) {
    assert.deepEqual(K.verdicts(bad).map((v) => v.pass), Array(8).fill(null), JSON.stringify(bad)); assert.deepEqual(K.receipts(bad), []);
    for (const v of K.verdicts(bad)) assert.equal(v.result, 'the run has not been made');
  }
  assert.deepEqual(K.verdicts(null).map((v) => [v.id, v.name, v.bar]), K.CLAIMS.map((c) => [c.id, c.name, c.bar]));
  assert.deepEqual(K.CLAIMS.map((c) => c.id), ['W1', 'W2', 'W3', 'W4', 'W5', 'W6', 'W7', 'W8']);
});

test('the registered sizes', () => { assert.deepEqual({ ...K.REG }, { honest: 200, per: 20, classes: 16, flipReceipts: 2, cannotClasses: 4, cannotPer: 10, liars: 20, edits: 20, procHonest: 6, procForged: 6 }); });

test('a run that does everything it should: W1–W7 pass and W8, the pre-registered risk, fails', () => {
  assert.deepEqual(pass(fullRun()), { W1: true, W2: true, W3: true, W4: true, W5: true, W6: true, W7: true, W8: false });
  const v = K.verdicts(fullRun());
  assert.equal(v[0].result, '200 of 200 honest asks accepted; 200 addresses re-derived');
  assert.equal(v[1].result, '660 of 660 verdicts agree with the oracle');
  assert.equal(v[2].result, '0 of 320 forged accepted; 16 of 16 classes caught at the named stage; 100 of 100 bit flips rejected, 0 left the receipt identical');
  assert.equal(v[3].result, '12 ask and 12 deliver frames (5000 bytes) carried; 0 hits for 4 kinds of private data; the scanner found 4 of 4 in the control; 6 of 6 accepted after A\'s folder was gone');
  assert.equal(v[4].result, 'self-verdict and raw-rows refused at schema; 0 of 20 approve-everything forgeries accepted; 12 of 12 process verdicts match');
  assert.equal(v[5].result, '0 of 40 accepted'); assert.equal(v[6].result, '200 accepted, 0 missing, 0 extra, 0 forged in memory; 20 of 20 journal edits detected');
  assert.equal(v[7].result, 'B re-ran 1000 kernel steps for A\'s 1000: 100% of the work');
});

test('W1: all 200 honest asks, accepted and re-derived', () => {
  assert.equal(rd((r) => { r.honest.accepted = 199; }).W1, false); assert.equal(rd((r) => { r.honest.rederived = 199; }).W1, false); assert.equal(rd((r) => { r.honest.n = 199; r.honest.accepted = 199; r.honest.rederived = 199; }).W1, false);
  assert.equal(rd((r) => { r.honest.n = 201; r.honest.accepted = 201; r.honest.rederived = 201; }).W1, false);
});

test('W2: every verdict agrees with the oracle, and the oracle was asked about every case', () => {
  assert.equal(rd((r) => { r.oracle.agree -= 1; }).W2, false); assert.equal(rd((r) => { r.oracle.cases -= 1; r.oracle.agree -= 1; }).W2, false); assert.equal(rd((r) => { r.oracle.cases += 1; r.oracle.agree += 1; }).W2, false);
  assert.equal(rd((r) => { r.oracle = { cases: 0, agree: 0 }; r.honest.n = 0; r.forged.total = 0; r.flips.tried = 0; r.cannot.total = 0; }).W2, false);
  assert.equal(rd((r) => { r.flips.tried = 101; r.flips.rejected = 101; r.oracle.cases += 1; r.oracle.agree += 1; }).W2, true);
});

test('W3: nothing forged accepted, each class at its stage, every flip rejected unless the receipt reads identical', () => {
  assert.equal(rd((r) => { r.forged.accepted = 1; }).W3, false); assert.equal(rd((r) => { r.forged.total = 319; }).W3, false); assert.equal(rd((r) => { cls1(r, 'wrong-chain').atStage = 19; }).W3, false);
  assert.equal(rd((r) => { cls1(r, 'wrong-chain').accepted = 1; }).W3, false); assert.equal(rd((r) => { cls1(r, 'wrong-chain').rejected = 19; }).W3, false); assert.equal(rd((r) => { cls1(r, 'wrong-chain').n = 19; }).W3, false);
  assert.equal(rd((r) => { r.forged.classes.pop(); }).W3, false); assert.equal(rd((r) => { r.forged.classes.push(r.forged.classes[0]); }).W3, false);
  assert.equal(rd((r) => { r.flips.rejected = 99; }).W3, false); assert.equal(rd((r) => { r.flips.receipts = 1; }).W3, false); assert.equal(rd((r) => { r.flips.tried = 0; r.flips.rejected = 0; }).W3, false);
  assert.equal(rd((r) => { r.flips.rejected = 98; r.flips.benign = 2; }).W3, true, 'a flip that leaves the decoded receipt identical is counted, not a failure');
  assert.equal(K.verdicts(Object.assign(fullRun(), { flips: { receipts: 2, tried: 100, rejected: 98, benign: 2 } }))[2].result.endsWith('98 of 100 bit flips rejected, 2 left the receipt identical'), true);
  assert.equal(rd((r) => { delete r.flips; }).W3, false);
});

test('W4: two real processes, nothing but ask and deliver, no hit, a scanner that can see, and A gone', () => {
  assert.equal(rd((r) => { delete r.wire; }).W4, null);
  const w = (f) => rd((r) => f(r.wire)).W4;
  assert.equal(w((x) => { x.honest = 5; }), false); assert.equal(w((x) => { x.frames.other = 1; }), false); assert.equal(w((x) => { x.hits = 1; }), false);
  assert.equal(w((x) => { x.needles = ['note', 'rows-json', 'rows-text']; x.control.found = ['note', 'rows-json', 'rows-text']; }), false, 'fewer than four kinds of private data looked for');
  assert.equal(w((x) => { x.control.found = ['note', 'rows-json', 'rows-text']; }), false); assert.equal(w((x) => { x.control.found = []; }), false); assert.equal(w((x) => { x.control.found = ['note', 'rows-json', 'rows-text', 'weights-bytes', 'extra']; }), false);
  assert.equal(w((x) => { x.control.refusedAt = 'rerun'; }), false); assert.equal(w((x) => { x.afterDelete = 5; }), false);
  assert.equal(w((x) => { x.needles.push('weights-hex'); x.control.found = [...x.needles]; }), true); assert.equal(w((x) => { x.control.found = ['weights-bytes', 'rows-text', 'rows-json', 'note']; }), true, 'in any order');
});

test('W5: no shared trust — the schema, the liar, the say-so, the fresh process', () => {
  assert.equal(rd((r) => { delete r.wire; }).W5, null);
  assert.equal(rd((r) => { cls1(r, 'carries-verdict').atStage = 19; }).W5, false); assert.equal(rd((r) => { cls1(r, 'carries-rows').atStage = 19; }).W5, false);
  assert.equal(rd((r) => { cls1(r, 'carries-rows').expect = 'rerun'; }).W5, false); assert.equal(rd((r) => { cls1(r, 'carries-verdict').expect = 'rerun'; }).W5, false);
  assert.equal(rd((r) => { cls1(r, 'assertion-only').atStage = 19; }).W5, false); assert.equal(rd((r) => { cls1(r, 'empty-body').atStage = 19; }).W5, false);
  assert.equal(rd((r) => { r.forged.classes = r.forged.classes.filter((c) => c.id !== 'empty-body'); }).W5, false); assert.equal(rd((r) => { r.forged.classes = r.forged.classes.filter((c) => c.id !== 'carries-rows'); }).W5, false); assert.equal(rd((r) => { r.forged.classes = r.forged.classes.filter((c) => c.id !== 'carries-verdict'); }).W5, false);
  assert.equal(rd((r) => { r.liar.accepted = 1; }).W5, false); assert.equal(rd((r) => { r.liar.atStage = 19; }).W5, false); assert.equal(rd((r) => { r.liar.n = 19; r.liar.atStage = 19; }).W5, false);
  assert.equal(rd((r) => { r.wire.verdictsMatch = 11; }).W5, false); assert.equal(rd((r) => { delete r.liar; }).W5, false);
});

test('W6: none of 40 cannot-re-run cases accepted, each at its stage', () => {
  assert.equal(rd((r) => { r.cannot.accepted = 1; }).W6, false); assert.equal(rd((r) => { r.cannot.total = 39; }).W6, false); assert.equal(rd((r) => { r.cannot.classes[2].atStage = 9; }).W6, false); assert.equal(rd((r) => { r.cannot.classes.pop(); }).W6, false);
  assert.equal(rd((r) => { r.cannot.classes[0].accepted = 1; }).W6, false); assert.equal(rd((r) => { r.cannot.classes[0].rejected = 9; }).W6, false); assert.equal(rd((r) => { r.cannot.classes[0].n = 9; }).W6, false);
});

test('W7: B\'s memory is exactly what it re-proved, its chain holds, and every edit shows', () => {
  const m = (f) => rd((r) => f(r.memory)).W7;
  assert.equal(m((x) => { x.accepted = 199; }), false); assert.equal(m((x) => { x.missing = 1; }), false); assert.equal(m((x) => { x.extra = 1; }), false); assert.equal(m((x) => { x.chain = false; }), false); assert.equal(m((x) => { x.forgedInMemory = 1; }), false);
  assert.equal(m((x) => { x.forgedExtra = 1; }), false); assert.equal(m((x) => { x.forgedChain = false; }), false); assert.equal(m((x) => { x.edits.detected = 19; }), false); assert.equal(m((x) => { x.edits.tried = 19; x.edits.detected = 19; }), false);
  assert.equal(m((x) => { x.chain = 1; }), false); assert.equal(m((x) => { x.forgedChain = 'yes'; }), false);
});

test('W8: checking is cheaper than doing — a pre-registered risk, passes only at half or less', () => {
  const w8 = (a, b) => rd((r) => { r.honest.aSteps = a; r.honest.bSteps = b; }).W8;
  assert.equal(w8(1000, 1000), false); assert.equal(w8(1000, 501), false); assert.equal(w8(1000, 500), true); assert.equal(w8(1000, 0), true); assert.equal(w8(0, 0), false); assert.equal(w8(1000, 1.5), false); assert.equal(w8(1000.5, 400), false); assert.equal(w8(-10, -100), false);
  assert.equal(rd((r) => { delete r.honest.aSteps; }).W8, false);
});

test('receipts: the page\'s numbers are counts of the run', () => {
  assert.deepEqual(K.receipts(fullRun()), [
    { was: '200', now: '200', label: 'honest receipts sent, then accepted by B\'s own re-run' }, { was: '320', now: '0', label: 'forged receipts sent, then accepted' },
    { was: '9000 B', now: '0', label: 'bytes of A\'s rows and weights, then found on the wire' }, { was: '50%', now: '100%', label: 'the most B\'s re-run should cost of A\'s work (the bar), then what it cost' }]);
  const r = fullRun(); delete r.wire; assert.equal(K.receipts(r).length, 3); assert.equal(K.receipts(r)[2].was, '50%');
});

test('verdicts and receipts are total: whatever they are given, they answer and never throw', () => {
  const junk = [null, undefined, 0, 1.5, NaN, 'x', true, [], [1], {}, { v: 'node-weld-run/1', honest: 1, forged: 1 }, { v: 'node-weld-run/1', honest: {}, forged: {}, wire: 5, liar: 'x', memory: [], flips: null, cannot: 3, oracle: 'a' }, new Proxy({}, { get() { throw new Error('boom'); } })];
  for (const j of junk) { assert.doesNotThrow(() => K.verdicts(j)); assert.doesNotThrow(() => K.receipts(j)); }
  for (const v of K.verdicts({ v: 'node-weld-run/1', honest: {}, forged: {} })) assert.ok(v.pass === false || v.pass === null, v.id);
  const r = fullRun(); r.forged.classes = [null, 7, 'x']; assert.doesNotThrow(() => K.verdicts(r));
});
