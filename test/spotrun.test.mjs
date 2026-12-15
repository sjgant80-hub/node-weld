// spotrun.test.mjs — round two's legs, at small sizes: every leg's counts are exact, the oracle is held to its own
// definition, each forgery class lands at the stage written down for it, and each kind of forged trace is what it says.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as R from '../src/spotrun.mjs';
import { traceOf, commitW, leaves, chunks, plainOps, createSpotter, ruleOf, runLeaf, meter, openingFor, parseSpot, frameChallenge, K, receiptOf } from '../src/spot.mjs';
import { FORGERIES, seedOf } from '../src/run.mjs';
import { LEARN, rng, rows } from '../src/learn.mjs';
import { canon, address } from '../src/receipt.mjs';
import { parseFrame, MIN_NEEDLE, frameDeliver, frameAsk, scan } from '../src/wire.mjs';
import { encode } from '../vendor/light/codec.mjs';
import { ascii } from '../src/receipt.mjs';

const SM = { n: [100, 140], dim: [4, 6], epochs: [2, 3] }, TINY = { n: 64, dim: 4, epochs: 2 };

test('the sealed seed, the sizes and the parameters are fixed by the seed and nothing else', () => {
  assert.equal(R.SEED3, 'node-weld/spot/1');
  const h = createHash('sha256').update(`${R.SEED3}|x`).digest(), want = rng(((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0), s1 = R.stream('x');
  assert.deepEqual([s1(), s1(), s1()], [want(), want(), want()]); assert.notEqual(R.stream('x')(), R.stream('y')());
  assert.deepEqual(R.SIZES, { big: { n: [384, 512], dim: [12, 16], epochs: [8, 12] }, tamper: { n: 256, dim: 8, epochs: 6 }, forged: { n: 128, dim: 6, epochs: 3 }, small: { n: 64, dim: 4, epochs: 2 }, wire: { n: [256, 384], dim: [8, 12], epochs: [4, 6] } });
  const r = R.stream('p'); for (let i = 0; i < 100; i++) { const p = R.paramsOf(r, R.SIZES.big); assert.ok(p.n >= 384 && p.n <= 512 && p.dim >= 12 && p.dim <= 16 && p.epochs >= 8 && p.epochs <= 12 && p.seed >= 0 && p.seed <= 2147483647); assert.ok(LEARN.wellFormed(p)); }
  assert.deepEqual(R.paramsOf(R.stream('p'), R.SIZES.tamper), { ...R.paramsOf(R.stream('p'), R.SIZES.tamper) }); const f = R.paramsOf(R.stream('q'), R.SIZES.tamper); assert.equal(f.n, 256); assert.equal(f.dim, 8); assert.equal(f.epochs, 6);
  assert.equal(leaves(R.SIZES.tamper), 28); assert.equal(Object.keys(R.SIZES.tamper).length, 3);
  assert.deepEqual(Object.keys(R.paramsOf(R.stream('k'), R.SIZES.small)), ['seed', 'n', 'dim', 'epochs']);
});

test('reference is what an honest A\'s delivery carries; contextOf reads a delivery; provideFrom answers from a trace', () => {
  const p = { seed: 5, n: 70, dim: 3, epochs: 2 }, B = createSpotter({ seedText: 'b' }), A = R.createProver('A', 'a'), a = B.ask(p), w = A.work(a.bytes), c = R.contextOf(a.ask, w.bytes), ref = R.reference(a.ask), rc = receiptOf(a.ask, traceOf(a.ask));
  assert.deepEqual(ref, { addr: address(rc), text: canon(rc) }); assert.equal(c.addr, ref.addr); assert.equal(c.addr, w.addr); assert.deepEqual(c.r(), rc); assert.notEqual(c.r(), c.r()); assert.deepEqual(c.body, parseFrame(w.bytes).body); assert.equal(c.bytes, w.bytes);
  assert.deepEqual(c.held.rows, rows(a.ask)); assert.deepEqual(c.held.model, LEARN.run(a.ask).held.model); const x = c.r(); x.result.steps = 0; assert.notEqual(c.r().result.steps, 0);
  const cf = frameChallenge(w.addr, [0, 3]), o = parseSpot(R.provideFrom(a.ask, c.tr)(cf));
  assert.equal(o.kind, 'opening'); assert.equal(o.addr, w.addr); assert.deepEqual(o.value, JSON.parse(JSON.stringify(openingFor(a.ask, c.tr, [0, 3]))));
  assert.equal(R.provideFrom(a.ask, c.tr)(frameChallenge('lt1-' + 'c'.repeat(64), [1])).length > 70, true, 'it answers whatever address the receipt now carries');
});

test('a prover does the work as a trace and opens it on request; for an address it never worked it opens nothing', () => {
  const A = R.createProver('A', 'a'), B = createSpotter({ seedText: 'b' }), a = B.ask({ seed: 5, n: 70, dim: 3, epochs: 2 }), w = A.work(a.bytes);
  assert.equal(w.ok, true); assert.deepEqual(A.traces.get(w.addr).ask, a.ask); assert.deepEqual(A.traces.get(w.addr).tr.result, traceOf(a.ask).result);
  assert.equal(parseSpot(A.provide(frameChallenge(w.addr, [2]))).kind, 'opening');
  assert.equal(A.provide(frameChallenge('lt1-' + 'd'.repeat(64), [2])).length, 0); assert.equal(A.provide(new Uint8Array(3)).length, 0);
  assert.equal(A.work(new Uint8Array(3)).ok, false); assert.equal(A.traces.size, 1);
});

test('honest leg: every ask accepted, each the same work as learn/1, cost counted in ops, the dearest and cheapest recorded', () => {
  const h = R.honestLeg(3, SM, 'honest'), r = R.stream('honest'), A = R.createProver('A', `${R.SEED3}|A|honest`), B = createSpotter({ seedText: `${R.SEED3}|B|honest` }), addrs = [], pm = [];
  let c = 0, d = 0, a_ = 0, rev = 0;
  for (let i = 0; i < 3; i++) { const a = B.ask(R.paramsOf(r, SM)), w = A.work(a.bytes), v = B.check(w.bytes, A.provide); addrs.push(w.addr); c += v.ops; d += plainOps(a.ask); a_ += A.traces.get(w.addr).tr.ops; rev += v.revealed; pm.push(Math.round((1000 * v.ops) / plainOps(a.ask))); }
  assert.deepEqual(h.honest, { n: 3, accepted: 3, sameAsLearn: 3, checkOps: c, doOps: d, aOps: a_, maxPermille: Math.max(...pm), minPermille: Math.min(...pm), revealed: rev, k: 8, digest: createHash('sha256').update(addrs.join('')).digest('hex'), first: addrs.slice(0, 3) });
  assert.deepEqual(h.oracle, { cases: 3, agree: 3 }); assert.deepEqual(R.honestLeg(3, SM, 'honest').honest, h.honest, 'deterministic'); assert.notEqual(R.honestLeg(3, SM, 'other').honest.digest, h.honest.digest);
  const none = R.honestLeg(0, SM); assert.deepEqual(none.honest.first, []); assert.equal(none.honest.minPermille, 0); assert.equal(none.honest.maxPermille, 0);
  assert.ok(a_ > d, 'A pays for the tree');
}, { timeout: 120000 });

test('the sixteen classes: their names and the stage each is written to be caught at', () => {
  assert.deepEqual(Object.keys(R.SPOT_STAGES), FORGERIES.map((f) => f.id)); assert.equal(Object.keys(R.SPOT_STAGES).length, 16);
  assert.deepEqual(R.SPOT_STAGES, { 'edit-resealed': 'spot', 'edit-stale-address': 'address', 'unasked-task': 'bound', 'swap-relabelled': 'inputs', 'stale-nonce-rewritten': 'bound', 'replay-twice': 'replay', 'wrong-address': 'address', 'wrong-kernel': 'bound', 'wrong-model': 'spot', 'wrong-inputs': 'inputs', 'wrong-chain': 'spot', 'assertion-only': 'schema', 'carries-verdict': 'schema', 'carries-rows': 'schema', 'empty-body': 'light', 'truncated-frame': 'wire' });
});

test('forged leg: every class, every case, refused at the named stage by a B that spot-checks', () => {
  const f = R.forgedLeg(1);
  assert.equal(f.forged.total, 16); assert.equal(f.forged.accepted, 0); assert.equal(f.forged.classes.length, 16);
  for (const [i, row] of f.forged.classes.entries()) assert.deepEqual(row, { id: FORGERIES[i].id, expect: R.SPOT_STAGES[FORGERIES[i].id], n: 1, rejected: 1, atStage: 1, accepted: 0 });
  assert.deepEqual(f.oracle, { cases: 16, agree: 16 });
  const pass = R.forgedLeg(2, [{ id: 'edit-resealed', make: (c) => c.bytes }]); assert.equal(pass.forged.accepted, 2, 'a delivery that is in truth honest is accepted'); assert.deepEqual(pass.oracle, { cases: 2, agree: 2 });
  assert.deepEqual(R.forgedLeg(2, FORGERIES.slice(0, 1)).forged, R.forgedLeg(2, FORGERIES.slice(0, 1)).forged); assert.deepEqual(R.forgedLeg(2, FORGERIES.slice(0, 2)).forged.classes.map((c) => c.n), [2, 2]);
}, { timeout: 240000 });

test('sample draws t distinct leaves of L, the same way every time, and every leaf is reachable', () => {
  const a = R.sample(R.stream('s'), 28, 7); assert.equal(a.size, 7); assert.ok([...a].every((j) => Number.isInteger(j) && j >= 0 && j < 28)); assert.deepEqual([...R.sample(R.stream('s'), 28, 7)], [...a]); assert.notDeepEqual([...R.sample(R.stream('t'), 28, 7)], [...a]);
  assert.equal(R.sample(R.stream('s'), 28, 0).size, 0); assert.deepEqual([...R.sample(R.stream('s'), 5, 5)].sort(), [0, 1, 2, 3, 4]); assert.equal(R.sample(R.stream('s'), 1, 1).has(0), true);
  const hit = new Set(); const r = R.stream('cover'); for (let i = 0; i < 400; i++) for (const j of R.sample(r, 28, 3)) hit.add(j); assert.equal(hit.size, 28);
});

test('the three forged traces are what they say: inflate claims more steps, splice borrows another task\'s leaves, diverge goes wrong and carries on', () => {
  const t = { seed: 14, n: 130, dim: 4, epochs: 2 }, base = traceOf(t), other = traceOf({ ...t, seed: t.seed ^ 1 }), S = new Set([1, 4]), L = leaves(t);
  const inf = R.forgedRecs('inflate', t, base, other, S);
  inf.forEach((x, j) => { assert.deepEqual(x.w, base.recs[j].w); assert.equal(x.hw, base.recs[j].hw); assert.deepEqual(x.sums, S.has(j) ? [base.recs[j].sums[0] + 1, ...base.recs[j].sums.slice(1)] : base.recs[j].sums); });
  const spl = R.forgedRecs('splice', t, base, other, S); spl.forEach((x, j) => assert.equal(x, S.has(j) ? other.recs[j] : base.recs[j]));
  const div = R.forgedRecs('diverge', t, base, other, S), rule = ruleOf(t, meter()); assert.equal(div.length, L);
  let w = new Array(t.dim).fill(0);
  div.forEach((x, j) => { const o = runLeaf(t, rule, j, w, meter()); assert.deepEqual(x.sums, o.sums, 'the sums are the leaf\'s own'); const same = x.w.every((v, i) => v === o.w[i]); assert.equal(same, !S.has(j), `leaf ${j}: wrong exactly where it was told to be`); assert.equal(x.hw, commitW(x.w, meter()), 'each leaf carries the hash of its own model'); w = x.w; });
  assert.deepEqual(div.slice(0, 1).map((x) => x.w), [runLeaf(t, rule, 0, new Array(t.dim).fill(0), meter()).w], 'before the first wrong leaf it is honest');
  assert.notDeepEqual(div[4].w, base.recs[4].w);
});

test('forgeTrial: B accepts an honest trace, refuses any forgery of leaves it checks, and says whether it was a forgery', () => {
  const p = { seed: 8, n: 64, dim: 4, epochs: 2 }, base = traceOf(p), B = createSpotter({ seedText: 'ft' });
  assert.deepEqual(R.forgeTrial(B, p, base.recs, base.result), { accept: true, forged: false });
  for (const kind of R.TAMPER) assert.deepEqual(R.forgeTrial(B, p, R.forgedRecs(kind, p, base, traceOf({ ...p, seed: 9 }), new Set([0, 1, 2])), base.result), { accept: false, forged: true }, kind);
  assert.deepEqual(R.forgeTrial(B, p, R.forgedRecs('inflate', p, base, base, new Set([1])), base.result), { accept: false, forged: true }, 'three leaves, all drawn: one wrong leaf is seen');
  assert.deepEqual(R.TAMPER, ['diverge', 'inflate', 'splice']);
});

test('a tamper cell: trials of forged traces, with how many were forgeries and how many B accepted', () => {
  const c = R.tamperCell('inflate', 1, 4, 'cell', TINY);
  assert.deepEqual(c, { kind: 'inflate', t: 1, L: 3, k: 8, trials: 4, accepted: 0, forged: 4 });
  const d = R.tamperCell('diverge', 2, 3, 'cell2', TINY); assert.deepEqual([d.kind, d.t, d.trials, d.accepted, d.forged], ['diverge', 2, 3, 0, 3]);
  assert.deepEqual(R.tamperCell('splice', 1, 2, 'cell3', TINY), R.tamperCell('splice', 1, 2, 'cell3', TINY));
  const leg = R.tamperLeg(2, [4]); assert.deepEqual(leg.tamper.cells.map((x) => [x.kind, x.t, x.L, x.trials]), [['diverge', 4, 28, 2], ['inflate', 4, 28, 2], ['splice', 4, 28, 2]]);
  assert.ok(leg.tamper.cells.every((x) => x.forged === 2 && x.accepted <= 2)); assert.equal(R.tamperLeg(1).tamper.cells.length, 9);
  const one = R.oneLeafLeg(4); assert.deepEqual([one.oneLeaf.trials, one.oneLeaf.L, one.oneLeaf.k, one.oneLeaf.forged], [4, 28, 8, 4]); assert.ok(one.oneLeaf.detected >= 0 && one.oneLeaf.detected <= 4);
}, { timeout: 240000 });

test('small work: B checks every leaf, and it costs more than the re-run', () => {
  const s = R.smallLeg(2).small; assert.deepEqual([s.n, s.accepted, s.L], [2, 2, 3]); assert.ok(s.checkOps > s.doOps && s.doOps > 0);
  const A = R.createProver('A', `${R.SEED3}|A|small`), B = createSpotter({ seedText: `${R.SEED3}|B|small` }), r = R.stream('small');
  let c = 0, d = 0; for (let i = 0; i < 2; i++) { const a = B.ask(R.paramsOf(r, TINY)), w = A.work(a.bytes); c += B.check(w.bytes, A.provide).ops; d += plainOps(a.ask); }
  assert.equal(s.checkOps, c); assert.equal(s.doOps, d); assert.equal(R.smallLeg(0).small.L, 0);
});

test('the shortest state worth looking for is the first edge\'s', () => { assert.equal(R.MIN_STATE, MIN_NEEDLE); });

test('the scanner looks for every shape of a model state, and leaves out what is too short to look for', () => {
  const w = [1, -2, 3, 4, 5, 6, 7, 8]; assert.deepEqual(R.stateNeedles(w).map((n) => n.name), ['state-json', 'state-bytes', 'state-hex']);
  assert.deepEqual(R.stateNeedles([5]), []); assert.deepEqual(R.stateNeedles([1, 2, 3]).map((n) => n.name), ['state-bytes', 'state-hex']);
});

test('wire leg: the only states on the wire are the sampled ones, no rows, and the scanner sees what it should', () => {
  const w = R.wireLeg(2).wire;
  assert.deepEqual([w.asks, w.k, w.rowHits, w.seenUnrevealed, w.missedRevealed], [2, 8, 0, 0, 0]); assert.ok(w.revealed > 0); assert.ok(w.distinctMax >= 1 && w.distinctMax <= 8); assert.ok(w.bytes > 10000);
  assert.equal(w.seenRevealed, w.revealed);
});

test('makeSpotRun puts the legs together, and it is the same bytes every time', () => {
  const o = { honest: 2, per: 1, trials: 2, one: 3, small: 2, wire: 2, classes: FORGERIES.slice(0, 2), ts: [4], size: SM }, r = R.makeSpotRun(o);
  assert.deepEqual(Object.keys(r), ['v', 'seed', 'honest', 'forged', 'tamper', 'oneLeaf', 'small', 'wire', 'oracle']); assert.equal(r.v, 'node-weld-spot-run/1'); assert.equal(r.seed, R.SEED3);
  assert.equal(r.honest.n, 2); assert.equal(r.forged.total, 2); assert.equal(r.tamper.cells.length, 3); assert.equal(r.oneLeaf.trials, 3); assert.equal(r.small.n, 2); assert.equal(r.wire.asks, 2); assert.deepEqual(r.oracle, { cases: 4, agree: 4 });
  assert.equal(JSON.stringify(R.makeSpotRun(o)), JSON.stringify(r));
}, { timeout: 480000 });

test('two results are the same work when they agree in everything but the chain', () => {
  const x = LEARN.run({ seed: 5, n: 20, dim: 3, epochs: 2 }).result;
  assert.equal(R.sameWork(x, { ...x, chain: 'other' }), true); assert.equal(R.sameWork(x, x), true);
  for (const [k, v] of [['steps', x.steps + 1], ['testCorrect', x.testCorrect + 1], ['modelCommit', 'z'], ['testN', x.testN + 1], ['trainErrors', [...x.trainErrors, 1]]]) assert.equal(R.sameWork(x, { ...x, [k]: v }), false, k);
  assert.equal(R.sameWork(x, { ...x, trainErrors: [x.trainErrors[0] + 1, x.trainErrors[1]] }), false);
});

test('the wrong leaves of a forged trace: t of them, and one that goes wrong and carries on goes wrong in the training', () => {
  const size = { n: 64, dim: 4, epochs: 2 }, train = 2;   // three leaves: two of training, one of test
  let testOnly = 0;
  const r = R.stream('wl');
  for (let i = 0; i < 300; i++) {
    const d = R.wrongLeaves(r, 'diverge', size, 1); assert.equal(d.size, 1); assert.ok([...d].every((j) => j < train), 'a diverge starts in the training');
    const f = R.wrongLeaves(r, 'inflate', size, 1); if ([...f].every((j) => j >= train)) testOnly++;
    assert.equal(R.wrongLeaves(r, 'splice', size, 2).size, 2);
  }
  assert.ok(testOnly > 50 && testOnly < 150, 'the other kinds are not held to the training: about a third are the test leaf alone');
  assert.equal(R.wrongLeaves(R.stream('wl'), 'diverge', R.SIZES.tamper, 4).size, 4);
});

test('the scanner reads a delivery with its LIGHT body opened, and every other frame as it is', () => {
  const secret = ascii('{"state":[1,2,3,4,5,6,7,8,9,10,11,12]}'), leak = frameDeliver('lt1-' + 'a'.repeat(64), encode(secret, null).bytes), ask = frameAsk({ a: 1 }), needles = R.stateNeedles([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  assert.deepEqual(scan(leak, needles), [], 'the state is not in the raw bytes of a LIGHT-coded body'); assert.deepEqual(scan(R.hayOf(leak), needles), ['state-json'], 'it is, once the body is opened');
  assert.equal(R.hayOf(ask), ask); const junk = new Uint8Array(9); assert.equal(R.hayOf(junk), junk);
});

test('the states B was shown are the models that entered the sampled leaves after the first', () => {
  const tr = traceOf({ seed: 5, n: 130, dim: 3, epochs: 2 });
  assert.deepEqual([...R.shownStates(tr, [0, 3, 5])], [canon(tr.recs[2].w), canon(tr.recs[4].w)]); assert.equal(R.shownStates(tr, [0]).size, 0); assert.equal(R.shownStates(tr, []).size, 0);
  assert.equal(R.shownStates(tr, [1, 2]).size, 2, 'the first model is not the zero model once a leaf has changed it'); assert.deepEqual([...R.shownStates(tr, [4, 4])], [canon(tr.recs[3].w)]);
});
