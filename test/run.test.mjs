// run.test.mjs — the sealed run's legs, at small sizes: every leg's counts are exact, the oracle is held to its own
// definition, and each forgery class lands at the stage written down for it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SEED, NOTE, seedOf, streamOf, paramsFor, flipHex, copy, reference, oracle, contextOf, leakyFrame, FORGERIES, EDITS, honestLeg, forgedLeg, flipLeg, cannotLeg, liarLeg, editLeg, makeRun } from '../src/run.mjs';
import { ZERO, chainOk } from '../src/node.mjs';
import { createNode } from '../src/node.mjs';
import { LEARN } from '../src/learn.mjs';
import { canon, address, seal, RECEIPT_V, ascii } from '../src/receipt.mjs';
import { frameDeliver, frameAsk, needlesFor, audit, parseFrame } from '../src/wire.mjs';
import { encode, decode } from '../vendor/light/codec.mjs';

const sha = (s) => createHash('sha256').update(s).digest();
const pair = () => ({ A: createNode({ name: 'A', seedText: 'a' }), B: createNode({ name: 'B', seedText: 'b' }) });
const ctx = (p = { seed: 3, n: 12, dim: 4, epochs: 2 }) => { const { A, B } = pair(), a = B.ask(p); return { A, B, a, c: contextOf(a.ask, A.work(a.bytes).bytes) }; };

test('the sealed seed, the stream and the parameters are fixed by the seed and nothing else', () => {
  assert.equal(SEED, 'node-weld/run/1'); assert.equal(NOTE, 'a-private-note-of-node-a-7f3a9c2e1d4b');
  const h = sha('x'); assert.equal(seedOf('x'), ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0);
  assert.ok(seedOf('x') > 0x7fffffff || seedOf('x') >= 0, 'unsigned'); assert.notEqual(seedOf('x'), seedOf('y'));
  const a = streamOf('honest'), b = streamOf('honest'), c = streamOf('forged');
  assert.deepEqual([a(), a(), a()], [b(), b(), b()]); assert.notEqual(streamOf('honest')(), c());
  const r = streamOf('t'); for (let i = 0; i < 200; i++) { const p = paramsFor(r); assert.ok(p.seed >= 0 && p.seed <= 2147483647); assert.ok(p.n >= 16 && p.n <= 64); assert.ok(p.dim >= 3 && p.dim <= 8); assert.ok(p.epochs >= 2 && p.epochs <= 5); assert.ok(LEARN.wellFormed(p)); }
  const q = streamOf('t'), seen = new Set(); for (let i = 0; i < 300; i++) { const p = paramsFor(q, 6, 8); assert.ok(p.dim >= 6 && p.dim <= 8); seen.add(p.dim); } assert.deepEqual([...seen].sort(), [6, 7, 8]);
  assert.deepEqual(Object.keys(paramsFor(streamOf('k'))), ['seed', 'n', 'dim', 'epochs']);
  assert.deepEqual(paramsFor(streamOf('t')), (() => { const s = streamOf('t'); return paramsFor(s); })());
});

test('small helpers: flipHex changes exactly the last hex digit; copy is deep', () => {
  assert.equal(flipHex('abc0'), 'abc1'); assert.equal(flipHex('abc1'), 'abc0'); assert.equal(flipHex('abcf'), 'abce'); assert.equal(flipHex('0'), '1'); assert.equal(flipHex('ab2e'), 'ab2f');
  for (const s of ['00', 'ff', 'a9']) { assert.notEqual(flipHex(s), s); assert.equal(flipHex(flipHex(s)), s); assert.equal(flipHex(s).length, s.length); }
  const x = { a: [1, { b: 2 }] }, y = copy(x); y.a[1].b = 3; assert.equal(x.a[1].b, 2);
});

test('reference is what an honest A must deliver; contextOf reads a delivery', () => {
  const { a, c } = ctx(), ref = reference(a.ask), o = LEARN.run(a.ask), rc = { ask: a.ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  assert.deepEqual(ref, { addr: address(rc), text: canon(rc) });
  assert.equal(c.addr, ref.addr); assert.deepEqual(c.ask, a.ask); assert.deepEqual(c.r(), rc); assert.notEqual(c.r(), c.r()); assert.deepEqual(c.held.model, o.held.model); assert.equal(parseFrame(c.bytes).addr, c.addr); assert.deepEqual(c.body, parseFrame(c.bytes).body);
  const m = c.r(); m.result.steps = 0; assert.notEqual(c.r().result.steps, 0, 'a copy, not the receipt itself');
});

test('the oracle: accept iff the ask is open, B can re-run it, and the delivery is the honest address and the honest bytes', () => {
  const { a, c } = ctx(), ref = reference(a.ask);
  assert.equal(oracle(ref, c.bytes), true); assert.equal(oracle(ref, c.bytes, { open: false }), false); assert.equal(oracle(ref, c.bytes, { canRerun: false }), false); assert.equal(oracle(ref, c.bytes, { open: true, canRerun: true }), true);
  assert.equal(oracle(ref, frameDeliver(flipHex(c.addr), c.body)), false); assert.equal(oracle(ref, frameAsk(a.ask)), false); assert.equal(oracle(ref, new Uint8Array(3)), false);
  assert.equal(oracle(ref, frameDeliver(c.addr, new Uint8Array(0))), false);
  const bad = c.r(); bad.result.steps += 1; const sb = seal(bad); assert.equal(oracle(ref, frameDeliver(sb.addr, sb.body)), false, 'another receipt, honestly addressed');
  assert.equal(oracle(ref, frameDeliver(c.addr, sb.body)), false);
  const padded = frameDeliver(c.addr, Uint8Array.from([...c.body, 0])); assert.equal(typeof oracle(ref, padded), 'boolean');
  assert.equal(oracle({ addr: c.addr, text: ref.text + ' ' }, c.bytes), false); assert.equal(oracle({ addr: ref.addr, text: ref.text.slice(1) }, c.bytes), false);
  assert.equal(oracle(ref, frameDeliver(c.addr, encode(ascii(ref.text + 'x'), null).bytes)), false);
});

test('leakyFrame carries the rows, the weights in every shape and the note: the scanner finds all six, and an honest frame has none', () => {
  const { a, c } = ctx({ seed: 3, n: 12, dim: 6, epochs: 2 }), needles = needlesFor(c.held, NOTE);
  assert.deepEqual(audit([c.bytes, frameAsk(a.ask)], needles).hitNames, []);
  const lk = leakyFrame(c, NOTE), out = audit([lk], needles);
  assert.deepEqual(out.hitNames, needles.map((n) => n.name).sort()); assert.equal(parseFrame(lk).ok, true); assert.equal(parseFrame(lk).addr, c.addr);
});

test('the sixteen forgery classes: their names and the stage each is written to be caught at', () => {
  assert.deepEqual(FORGERIES.map((f) => [f.id, f.expect]), [['edit-resealed', 'rerun'], ['edit-stale-address', 'address'], ['unasked-task', 'bound'], ['swap-relabelled', 'inputs'], ['stale-nonce-rewritten', 'bound'], ['replay-twice', 'replay'], ['wrong-address', 'address'], ['wrong-kernel', 'bound'], ['wrong-model', 'rerun'], ['wrong-inputs', 'inputs'], ['wrong-chain', 'rerun'], ['assertion-only', 'schema'], ['carries-verdict', 'schema'], ['carries-rows', 'schema'], ['empty-body', 'light'], ['truncated-frame', 'wire']]);
  assert.deepEqual(FORGERIES.filter((f) => f.needs).map((f) => [f.id, f.needs]), [['unasked-task', 'stranger'], ['swap-relabelled', 'other'], ['stale-nonce-rewritten', 'other']]);
});

test('each forgery, built by hand, is refused at its stage by a B that asked for the real thing', () => {
  for (const f of FORGERIES) {
    const { A, B, c } = ctx(), other = (() => { const a2 = B.ask({ seed: 4, n: 12, dim: 4, epochs: 2 }); return contextOf(a2.ask, A.work(a2.bytes).bytes); })();
    const C = createNode({ name: 'C', seedText: 'c' }), sa = C.ask({ seed: 9, n: 12, dim: 3, epochs: 2 }), stranger = contextOf(sa.ask, A.work(sa.bytes).bytes);
    const cc = { ...c, other, stranger };
    if (f.first) assert.equal(B.verify(c.bytes).accept, true, f.id);
    const v = B.verify(f.make(cc, 3));
    assert.deepEqual([f.id, v.accept, v.stage], [f.id, false, f.expect]);
  }
  const { A, B, c } = ctx(), t = FORGERIES.find((f) => f.id === 'truncated-frame');
  for (let i = 0; i < 8; i++) assert.equal(t.make(c, i).length, c.bytes.length - 1 - (i % 7));
});

test('edit-resealed moves testCorrect up one, and down from the top; the others change exactly what they say', () => {
  const rc = (tc) => ({ ask: { n: 8 }, inputCommit: 'x', result: { testCorrect: tc, testN: 8, steps: 5 }, v: 'v' });
  const read = (bytes) => JSON.parse(String.fromCharCode(...decode(parseFrame(bytes).body, null, {}).bytes));
  for (const [tc, want] of [[0, 1], [3, 4], [7, 8], [8, 7]]) assert.equal(read(FORGERIES[0].make({ r: () => rc(tc) })).result.testCorrect, want, `from ${tc}`);
  assert.equal(read(FORGERIES[1].make({ r: () => rc(3), addr: 'lt1-' + 'a'.repeat(64) })).result.steps, 6);
});

test('honest leg: every honest ask accepted, the addresses A shipped re-derived, steps counted, memory exact', () => {
  const h = honestLeg(5), r = streamOf('honest'), A = createNode({ name: 'A', seedText: `${SEED}|A|honest` }), B = createNode({ name: 'B', seedText: `${SEED}|B|honest` }), addrs = [];
  let steps = 0; for (let i = 0; i < 5; i++) { const a = B.ask(paramsFor(r)), w = A.work(a.bytes); addrs.push(w.addr); steps += w.steps; B.verify(w.bytes); }
  assert.deepEqual(h.honest, { n: 5, accepted: 5, rederived: 5, aSteps: steps, bSteps: steps, digest: createHash('sha256').update(addrs.join('')).digest('hex'), first: addrs.slice(0, 3) });
  assert.deepEqual(h.memoryHonest, { accepted: 5, missing: 0, extra: 0, chain: true }); assert.deepEqual(h.oracle, { cases: 5, agree: 5 });
  assert.deepEqual(h.journal, B.journal()); assert.deepEqual(honestLeg(5).honest, h.honest, 'deterministic');
  assert.notEqual(honestLeg(6).honest.digest, h.honest.digest); assert.deepEqual(honestLeg(0).honest.first, []);
});

test('forged leg: every class, every case, rejected at the named stage; B\'s memory holds none of it', () => {
  const f = forgedLeg(1);
  assert.equal(f.forged.total, 16); assert.equal(f.forged.accepted, 0); assert.equal(f.forged.classes.length, 16);
  for (const [i, row] of f.forged.classes.entries()) assert.deepEqual(row, { id: FORGERIES[i].id, expect: FORGERIES[i].expect, n: 1, rejected: 1, atStage: 1, accepted: 0 });
  assert.deepEqual(f.oracle, { cases: 16, agree: 16 });
  assert.equal(f.memoryForged.accepted, 1); assert.equal(f.memoryForged.extra, 0); assert.equal(f.memoryForged.forgedInMemory, 0); assert.equal(f.memoryForged.chain, true);
  const two = forgedLeg(2, FORGERIES.filter((x) => ['replay-twice', 'wrong-address'].includes(x.id))); assert.equal(two.forged.total, 4); assert.equal(two.memoryForged.accepted, 2); assert.deepEqual(two.forged.classes.map((c) => c.n), [2, 2]);
  assert.deepEqual(forgedLeg(2, FORGERIES.slice(0, 1)).forged, forgedLeg(2, FORGERIES.slice(0, 1)).forged);
  const leaky = forgedLeg(1, [{ id: 'honest-passes', expect: 'none', make: (c) => c.bytes }]);
  assert.equal(leaky.forged.accepted, 1, 'a delivery that is in truth honest is accepted'); assert.equal(leaky.memoryForged.forgedInMemory, 1, 'and the memory report sees it'); assert.equal(leaky.memoryForged.extra, 1); assert.deepEqual(leaky.oracle, { cases: 1, agree: 1 });
  const first = forgedLeg(1, FORGERIES.filter((x) => x.id === 'replay-twice')); assert.equal(first.memoryForged.forgedInMemory, 0, 'the first delivery of a replay is not counted as a forgery');
});

test('bit-flip leg: every bit of the wire body flipped, each rejected unless the receipt reads identical', () => {
  const l = flipLeg(2, 12);
  assert.deepEqual(l.flips, { receipts: 2, tried: 24, rejected: 24, benign: 0 }); assert.deepEqual(l.oracle, { cases: 24, agree: 24 });
  const few = flipLeg(1, 5); assert.equal(few.flips.tried, 5); assert.equal(few.flips.tried, few.flips.rejected + few.flips.benign); assert.equal(few.oracle.cases, 5);
});

test('cannot-re-run leg: four classes, each caught at its stage, none accepted, B restored after each case', () => {
  const c = cannotLeg(2);
  assert.deepEqual(c.cannot, { classes: [['kernel-withdrawn', 'kernel'], ['kernel-skewed', 'kernel'], ['over-cap', 'cap'], ['unasked', 'bound']].map(([id, expect]) => ({ id, expect, n: 2, rejected: 2, atStage: 2, accepted: 0 })), total: 8, accepted: 0 });
  assert.deepEqual(c.oracle, { cases: 8, agree: 8 });
});

test('liar leg: an A that makes the result up, with the right inputs and a proper address, is refused at the re-run', () => {
  assert.deepEqual(liarLeg(4), { liar: { n: 4, accepted: 0, atStage: 4 } }); assert.deepEqual(liarLeg(0), { liar: { n: 0, accepted: 0, atStage: 0 } });
});

test('the five edits each do what they say to a journal, and each breaks the chain', () => {
  const j0 = honestLeg(4).journal, at = 3;
  const run1 = (k) => { const j = copy(j0); EDITS[k](j, at); return j; };
  assert.equal(EDITS.length, 5); assert.ok(chainOk(j0));
  assert.equal(run1(0)[at].nonce, flipHex(j0[at].nonce)); assert.notEqual(run1(0)[at].nonce, j0[at].nonce);
  assert.equal(run1(1)[at].seq, j0[at].seq + 1);
  assert.equal(run1(2).length, j0.length - 1); assert.deepEqual(run1(2)[at], j0[at + 1]);
  assert.deepEqual(run1(3)[at], j0[at + 1]); assert.deepEqual(run1(3)[at + 1], j0[at]);
  assert.equal(run1(4)[at].prev === j0[at].prev, false); assert.equal(run1(4)[at].prev, j0[at].prev === ZERO ? '1'.repeat(64) : ZERO);
  const z = copy(j0); z[at].prev = ZERO; EDITS[4](z, at); assert.equal(z[at].prev, '1'.repeat(64), 'a predecessor that is already zero becomes ones');
  for (let k = 0; k < 5; k++) assert.equal(chainOk(run1(k)), false, 'edit ' + k);
});

test('edit leg: every one of the five kinds of single edit to a journal is caught', () => {
  const h = honestLeg(6);
  assert.deepEqual(editLeg(h.journal, 20), { tried: 20, detected: 20 }); assert.deepEqual(editLeg(h.journal, 0), { tried: 0, detected: 0 });
  const before = JSON.stringify(h.journal); editLeg(h.journal, 20); assert.equal(JSON.stringify(h.journal), before, 'the journal itself is not touched');
});

test('makeRun puts the legs together; it is the same bytes every time', () => {
  const o = { honest: 3, per: 1, flipReceipts: 1, maxBits: 16, cannot: 1, liars: 2, edits: 5 }, r = makeRun(o);
  assert.deepEqual(Object.keys(r), ['v', 'seed', 'honest', 'forged', 'flips', 'cannot', 'liar', 'oracle', 'memory']); assert.equal(r.v, 'node-weld-run/1'); assert.equal(r.seed, SEED);
  assert.equal(r.honest.n, 3); assert.equal(r.forged.total, 16); assert.equal(r.flips.tried, 16); assert.equal(r.cannot.total, 4); assert.deepEqual(r.liar, { n: 2, accepted: 0, atStage: 2 });
  assert.deepEqual(r.oracle, { cases: 3 + 16 + 16 + 4, agree: 3 + 16 + 16 + 4 });
  assert.deepEqual(r.memory, { accepted: 3, missing: 0, extra: 0, chain: true, forgedInMemory: 0, forgedExtra: 0, forgedChain: true, edits: { tried: 5, detected: 5 } });
  assert.equal(r.honest.digest, honestLeg(3).honest.digest);
}, { timeout: 120000 });
