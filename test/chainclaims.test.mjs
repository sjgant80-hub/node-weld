// chainclaims.test.mjs — each of the chain's claims' verdict on a run built to pass it, and then on the same run with
// one thing wrong; and the written claims (CLAIMS2.md) are the coded ones.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import K from '../src/chainclaims.mjs';

const cls = (ids, n, where, expect = 'x') => ids.map((id) => ({ id, where, expect, n, rejected: n, atStage: n, accepted: 0 }));
const UPS = ['edit-resealed', 'edit-stale-address', 'wrong-address', 'wrong-kernel', 'wrong-inputs', 'carries-verdict', 'empty-body', 'truncated-frame', 'unknown-kernel'];
const DOWNS = ['edit-resealed', 'wrong-address', 'wrong-kernel', 'wrong-inputs', 'wrong-chain', 'stale-nonce-rewritten', 'replay-twice', 'carries-verdict', 'carries-rows', 'empty-body', 'truncated-frame', 'swap-upstream', 'forged-upstream', 'ignore-upstream', 'splice-edge1'];
const STAGE = { 'up|carries-verdict': 'schema', 'down|carries-verdict': 'schema', 'down|carries-rows': 'schema', 'down|swap-upstream': 'inputs', 'down|forged-upstream': 'inputs', 'down|ignore-upstream': 'inputs' };
export const fullRun = () => ({
  v: 'node-weld-chain-run/1', seed: 's',
  honest: { n: 100, take: 100, audited: 100, accepted: 100, rederived: 100, aSteps: 1000, bSteps: 800, auditSteps: 1000, verifySteps: 800, digest: 'd', first: [] },
  forged: { classes: [...cls(UPS, 20, 'up'), ...cls(DOWNS, 20, 'down')].map((c) => ({ ...c, expect: STAGE[`${c.where}|${c.id}`] ?? c.expect })), total: 480, accepted: 0 },
  flips: { receipts: 2, tried: 100, rejected: 100, benign: 0 },
  cannot: { classes: cls(['a', 'b', 'c', 'd', 'e', 'f', 'g'], 10, undefined), total: 70, accepted: 0 },
  liar: { n: 20, accepted: 0, atStage: 20, upstreamsKept: 0 },
  oracle: { cases: 200 + 480 + 100 + 70, agree: 200 + 480 + 100 + 70 },
  memory: { accepted: 100, missing: 0, extra: 0, audited: 100, auditedMissing: 0, auditedExtra: 0, chain: true, forgedInMemory: 0, forgedExtra: 0, upAudited: 0, downAuditedExtra: 0, forgedChain: true, edits: { tried: 40, detected: 40 } },
  wire: { honest: 4, forged: 13, frames: { ask: 24, deliver: 36, other: 0 }, bytes: 20000, hits: 0, needles: ['note', 'rows-json', 'rows-text', 'weights-bytes'], dataBytes: 40000, control: { found: ['note', 'rows-json', 'rows-text', 'weights-bytes'], foundB: ['note', 'rows-json', 'rows-text', 'weights-bytes'], refusedAt: 'schema' }, folderControl: ['note', 'rows-text', 'weights-json'], cHits: [], aFolderGone: true, bFolderGone: true, afterDelete: 4, edgeOne: 12, audited: 12, forgedAccepted: 0, verdictsMatch: 29, verdictsTotal: 29 },
});
const pass = (run) => Object.fromEntries(K.verdicts(run).map((v) => [v.id, v.pass]));
const rd = (f) => { const r = fullRun(); f(r); return pass(r); };
const one = (r, where, id) => r.forged.classes.find((c) => c.where === where && c.id === id);

test('with no run every claim is pending: never passed, never failed, by default', () => {
  for (const bad of [null, undefined, 7, 'x', {}, [], { v: 'node-weld-chain-run/1' }, { v: 'other', honest: {}, forged: {} }, { honest: {}, forged: {} }, { v: 'node-weld-chain-run/1', honest: {} }, { v: 'node-weld-run/1', honest: {}, forged: {} }]) {
    assert.deepEqual(K.verdicts(bad).map((v) => v.pass), Array(8).fill(null), JSON.stringify(bad)); assert.deepEqual(K.receipts(bad), []);
    for (const v of K.verdicts(bad)) assert.equal(v.result, 'the run has not been made');
  }
  assert.deepEqual(K.verdicts(null).map((v) => [v.id, v.name, v.bar]), K.CLAIMS.map((c) => [c.id, c.name, c.bar]));
  assert.deepEqual(K.CLAIMS.map((c) => c.id), ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8']);
});

test('the registered sizes', () => { assert.deepEqual({ ...K.REG }, { honest: 100, per: 20, up: 9, down: 15, classes: 24, flipReceipts: 2, cannotClasses: 7, cannotPer: 10, liars: 20, edits: 40, procHonest: 4, procForged: 13, procVerdicts: 29 }); assert.equal(K.REG.up + K.REG.down, K.REG.classes); });

test('CLAIMS2.md carries every claim the code rules on, under the same id and name, and says what is not claimed', () => {
  const md = readFileSync(new URL('../CLAIMS2.md', import.meta.url), 'utf8');
  for (const c of K.CLAIMS) assert.ok(md.includes(`**${c.id} · ${c.name}.**`), `${c.id} · ${c.name} is not in CLAIMS2.md`);
  assert.ok(md.includes('## What is not claimed')); assert.ok(md.includes('expected to FAIL'));
  for (const n of ['100 chains', '24 forgery classes × 20 cases', '7 classes × 10 cases', 'None of the 480 forged', 'None of 70', 'each of 40 single edits']) assert.ok(md.includes(n), n);
  assert.equal(K.REG.classes * K.REG.per, 480); assert.equal(K.REG.cannotClasses * K.REG.cannotPer, 70);
});

test('a run that does everything it should: C1–C7 pass and C8, the pre-registered risk, fails', () => {
  assert.deepEqual(pass(fullRun()), { C1: true, C2: true, C3: true, C4: true, C5: true, C6: true, C7: true, C8: false });
  const v = K.verdicts(fullRun());
  assert.equal(v[0].result, '100 of 100 chains accepted by C (B accepted 100 upstreams, C re-ran 100); 100 addresses re-derived');
  assert.equal(v[1].result, '850 of 850 verdicts agree with the oracle');
  assert.equal(v[2].result, '0 of 480 forged accepted; 24 of 24 classes caught at the named stage; 100 of 100 bit flips rejected, 0 left the receipt identical');
  assert.equal(v[3].result, '24 ask and 36 deliver frames (20000 bytes) carried; 0 hits in them and 0 in C\'s folder for 4 kinds of private data; the scanner found 4 of 4 in the control; 4 of 4 accepted after A\'s and B\'s folders were gone');
  assert.equal(v[4].result, 'verdict and raw-rows refused at schema; swap, forged and ignored upstreams refused at inputs; 0 of 20 fabricated upstreams accepted; 29 of 29 process verdicts match');
  assert.equal(v[5].result, '0 of 70 accepted');
  assert.equal(v[6].result, '100 accepted and 100 audited, 0 missing, 0 extra, 0 forged in memory; 40 of 40 edits detected');
  assert.equal(v[7].result, 'C re-ran 1800 kernel steps for the 1800 A and B did: 100% of the work');
});

test('C1: all 100 chains, accepted at every step and re-derived', () => {
  for (const k of ['take', 'audited', 'accepted', 'rederived']) assert.equal(rd((r) => { r.honest[k] = 99; }).C1, false, k);
  assert.equal(rd((r) => { r.honest.n = 99; r.honest.take = 99; r.honest.audited = 99; r.honest.accepted = 99; r.honest.rederived = 99; }).C1, false);
  assert.equal(rd((r) => { r.honest.n = 101; r.honest.take = 101; r.honest.audited = 101; r.honest.accepted = 101; r.honest.rederived = 101; }).C1, false);
});

test('C2: every verdict agrees with the oracle, and the oracle was asked about every case, twice for each chain', () => {
  assert.equal(rd((r) => { r.oracle.agree -= 1; }).C2, false); assert.equal(rd((r) => { r.oracle.cases -= 1; r.oracle.agree -= 1; }).C2, false); assert.equal(rd((r) => { r.oracle.cases += 1; r.oracle.agree += 1; }).C2, false);
  assert.equal(rd((r) => { r.oracle = { cases: 0, agree: 0 }; r.honest.n = 0; r.forged.total = 0; r.flips.tried = 0; r.cannot.total = 0; }).C2, false);
  assert.equal(rd((r) => { r.oracle = { cases: 100 + 480 + 100 + 70, agree: 100 + 480 + 100 + 70 }; }).C2, false, 'one question a chain is not two');
  assert.equal(rd((r) => { r.flips.tried = 101; r.flips.rejected = 101; r.oracle.cases += 1; r.oracle.agree += 1; }).C2, true);
});

test('C3: nothing forged accepted, each class at its stage, 9 up and 15 down, every flip rejected unless the receipt reads identical', () => {
  assert.equal(rd((r) => { r.forged.accepted = 1; }).C3, false); assert.equal(rd((r) => { r.forged.total = 479; }).C3, false); assert.equal(rd((r) => { one(r, 'down', 'wrong-chain').atStage = 19; }).C3, false);
  assert.equal(rd((r) => { one(r, 'up', 'wrong-address').accepted = 1; }).C3, false); assert.equal(rd((r) => { one(r, 'up', 'wrong-address').rejected = 19; }).C3, false); assert.equal(rd((r) => { one(r, 'up', 'wrong-address').n = 19; }).C3, false);
  assert.equal(rd((r) => { r.forged.classes.pop(); }).C3, false); assert.equal(rd((r) => { r.forged.classes.push(r.forged.classes[0]); }).C3, false);
  assert.equal(rd((r) => { one(r, 'down', 'splice-edge1').where = 'up'; }).C3, false, '10 up and 14 down is not 9 and 15');
  assert.equal(rd((r) => { one(r, 'up', 'unknown-kernel').where = 'down'; }).C3, false);
  assert.equal(rd((r) => { r.flips.rejected = 99; }).C3, false); assert.equal(rd((r) => { r.flips.receipts = 1; }).C3, false); assert.equal(rd((r) => { r.flips.tried = 0; r.flips.rejected = 0; }).C3, false);
  assert.equal(rd((r) => { r.flips.rejected = 98; r.flips.benign = 2; }).C3, true);
  assert.equal(K.verdicts(Object.assign(fullRun(), { flips: { receipts: 2, tried: 100, rejected: 98, benign: 2 } }))[2].result.endsWith('98 of 100 bit flips rejected, 2 left the receipt identical'), true);
  assert.equal(rd((r) => { delete r.flips; }).C3, false);
});

test('C4: three real processes, only ask and deliver, no hit anywhere, a scanner that can see, and A and B gone', () => {
  assert.equal(rd((r) => { delete r.wire; }).C4, null);
  const w = (f) => rd((r) => f(r.wire)).C4;
  assert.equal(w((x) => { x.honest = 3; }), false); assert.equal(w((x) => { x.frames.other = 1; }), false); assert.equal(w((x) => { x.hits = 1; }), false); assert.equal(w((x) => { x.cHits = ['note']; }), false);
  assert.equal(w((x) => { x.needles = ['note', 'rows-json', 'rows-text']; x.control.found = [...x.needles]; x.control.foundB = [...x.needles]; }), false, 'fewer than four kinds');
  assert.equal(w((x) => { x.control.found = ['note', 'rows-json', 'rows-text']; }), false); assert.equal(w((x) => { x.control.foundB = ['note', 'rows-json', 'rows-text']; }), false); assert.equal(w((x) => { x.control.found = []; x.control.foundB = []; }), false);
  assert.equal(w((x) => { x.folderControl = ['note', 'rows-text']; }), false); assert.equal(w((x) => { x.folderControl = ['rows-text', 'weights-json']; }), false); assert.equal(w((x) => { x.folderControl = ['note', 'weights-json']; }), false);
  assert.equal(w((x) => { x.control.refusedAt = 'rerun'; }), false); assert.equal(w((x) => { x.afterDelete = 3; }), false); assert.equal(w((x) => { x.aFolderGone = false; }), false); assert.equal(w((x) => { x.bFolderGone = false; }), false);
  assert.equal(w((x) => { x.needles.push('weights-hex'); x.control.found.push('weights-hex'); x.control.foundB.push('weights-hex'); }), true); assert.equal(w((x) => { x.control.found.reverse(); x.control.foundB.reverse(); x.folderControl.reverse(); }), true);
});

test('C5: no shared trust across the chain — the schema, the inputs, the liar, the fresh process', () => {
  assert.equal(rd((r) => { delete r.wire; }).C5, null);
  for (const [where, id] of [['down', 'carries-verdict'], ['down', 'carries-rows'], ['up', 'carries-verdict'], ['down', 'swap-upstream'], ['down', 'forged-upstream'], ['down', 'ignore-upstream']]) {
    assert.equal(rd((r) => { one(r, where, id).atStage = 19; }).C5, false, `${where} ${id}`);
    assert.equal(rd((r) => { one(r, where, id).expect = 'rerun'; }).C5, false, `${where} ${id} expects another stage`);
    assert.equal(rd((r) => { r.forged.classes = r.forged.classes.filter((c) => !(c.where === where && c.id === id)); }).C5, false, `${where} ${id} missing`);
  }
  assert.equal(rd((r) => { one(r, 'up', 'carries-verdict').where = 'down'; }).C5, false, 'the upstream class is looked for among the upstream ones');
  assert.equal(rd((r) => { r.liar.accepted = 1; }).C5, false); assert.equal(rd((r) => { r.liar.atStage = 19; }).C5, false); assert.equal(rd((r) => { r.liar.n = 19; r.liar.atStage = 19; }).C5, false); assert.equal(rd((r) => { r.liar.upstreamsKept = 1; }).C5, false);
  assert.equal(rd((r) => { r.wire.verdictsMatch = 28; }).C5, false); assert.equal(rd((r) => { r.wire.verdictsTotal = 30; r.wire.verdictsMatch = 30; }).C5, false); assert.equal(rd((r) => { r.wire.forgedAccepted = 1; }).C5, false); assert.equal(rd((r) => { delete r.liar; }).C5, false);
});

test('C6: none of 70 cannot-re-run cases accepted, each at its stage', () => {
  assert.equal(rd((r) => { r.cannot.accepted = 1; }).C6, false); assert.equal(rd((r) => { r.cannot.total = 69; }).C6, false); assert.equal(rd((r) => { r.cannot.classes[2].atStage = 9; }).C6, false); assert.equal(rd((r) => { r.cannot.classes.pop(); }).C6, false);
  assert.equal(rd((r) => { r.cannot.classes[0].accepted = 1; }).C6, false); assert.equal(rd((r) => { r.cannot.classes[0].rejected = 9; }).C6, false); assert.equal(rd((r) => { r.cannot.classes[0].n = 9; }).C6, false);
});

test('C7: C\'s memory is exactly what it re-proved, in the journal and the ledger, its chains hold, and every edit shows', () => {
  const m = (f) => rd((r) => f(r.memory)).C7;
  for (const k of ['accepted', 'audited']) assert.equal(m((x) => { x[k] = 99; }), false, k);
  for (const k of ['missing', 'extra', 'auditedMissing', 'auditedExtra', 'forgedInMemory', 'forgedExtra', 'upAudited', 'downAuditedExtra']) assert.equal(m((x) => { x[k] = 1; }), false, k);
  assert.equal(m((x) => { x.chain = false; }), false); assert.equal(m((x) => { x.forgedChain = false; }), false); assert.equal(m((x) => { x.chain = 1; }), false); assert.equal(m((x) => { x.forgedChain = 'yes'; }), false);
  assert.equal(m((x) => { x.edits.detected = 39; }), false); assert.equal(m((x) => { x.edits.tried = 39; x.edits.detected = 39; }), false);
});

test('C8: checking a chain is cheaper than doing it — a pre-registered risk, passes only at half or less', () => {
  const c8 = (a, b, au, ve) => rd((r) => { Object.assign(r.honest, { aSteps: a, bSteps: b, auditSteps: au, verifySteps: ve }); }).C8;
  assert.equal(c8(1000, 800, 1000, 800), false); assert.equal(c8(1000, 1000, 600, 401), false); assert.equal(c8(1000, 1000, 600, 400), true); assert.equal(c8(1000, 1000, 0, 0), true); assert.equal(c8(0, 0, 0, 0), false);
  assert.equal(c8(1000, 1000, 100.5, 100), false); assert.equal(c8(1000.5, 1000, 100, 100), false); assert.equal(c8(-10, -10, -100, -100), false);
  assert.equal(c8(1000, 1000, 1000, 1), false, 'one over half');
  assert.equal(c8(1000, 1000, 1000, 0), true);
  assert.equal(rd((r) => { delete r.honest.aSteps; }).C8, false); assert.equal(rd((r) => { delete r.honest.verifySteps; }).C8, false);
});

test('receipts: the page\'s numbers are counts of the run', () => {
  assert.deepEqual(K.receipts(fullRun()), [
    { was: '100', now: '100', label: 'honest chains sent, then accepted by C\'s own two re-runs' }, { was: '480', now: '0', label: 'forged receipts sent along the chain, then accepted' },
    { was: '40000 B', now: '0', label: 'bytes of A\'s and B\'s rows and weights, then found on the wire' }, { was: '50%', now: '100%', label: 'the most C\'s two re-runs should cost of the work done (the bar), then what they cost' }]);
  const r = fullRun(); delete r.wire; assert.equal(K.receipts(r).length, 3); assert.equal(K.receipts(r)[2].was, '50%');
});

test('verdicts and receipts are total: whatever they are given, they answer and never throw', () => {
  const junk = [null, undefined, 0, 1.5, NaN, 'x', true, [], [1], {}, { v: 'node-weld-chain-run/1', honest: 1, forged: 1 }, { v: 'node-weld-chain-run/1', honest: {}, forged: {}, wire: 5, liar: 'x', memory: [], flips: null, cannot: 3, oracle: 'a' }, new Proxy({}, { get() { throw new Error('boom'); } })];
  for (const j of junk) { assert.doesNotThrow(() => K.verdicts(j)); assert.doesNotThrow(() => K.receipts(j)); }
  for (const v of K.verdicts({ v: 'node-weld-chain-run/1', honest: {}, forged: {} })) assert.ok(v.pass === false || v.pass === null, v.id);
  const r = fullRun(); r.forged.classes = [null, 7, 'x']; assert.doesNotThrow(() => K.verdicts(r));
});
