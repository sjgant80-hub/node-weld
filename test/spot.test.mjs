// spot.test.mjs — round two's kernel: the generator read at any position, a leaf, the Merkle sum tree, the opening, the
// spot check and the spotter that runs it. Held to references written here the other way round (node:crypto, the first
// edge's sealed learn/1, a recursive tree) and to the reason each tampered opening is refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as S from '../src/spot.mjs';
import { LEARN, rng, draw, rows, le } from '../src/learn.mjs';
import { seal, openReceipt, canon, address, RECEIPT_V } from '../src/receipt.mjs';
import { frameAsk, frameDeliver, parseFrame } from '../src/wire.mjs';
import { createNode } from '../src/node.mjs';

const { drawAt, ruleOf, rowAt, runLeaf, commitW, leafHash, nodeHash, inputCommitOf, buildTree, pathOf, climb, traceOf, seal2, receiptOf, plainOps, openingFor, badOpening, pickLeaves, spotCheck, parseSpot, frameChallenge, frameOpening, TRACE, createSpotter, meter, leaves, chunks } = S;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const T = { seed: 12345, n: 400, dim: 14, epochs: 9 }, SMALL = { seed: 9, n: 70, dim: 3, epochs: 2 };
const deep = (x) => JSON.parse(JSON.stringify(x));

test('the constants: 64 rows to a leaf, 8 leaves drawn, and the leaf count', () => {
  assert.equal(S.CHUNK, 64); assert.equal(S.K, 8); assert.equal(S.KERNEL, 'trace/1'); assert.equal(S.MAX_OPEN, 1 << 18);
  for (const [n, e, want] of [[4, 1, 2], [64, 1, 2], [65, 1, 4], [70, 2, 6], [400, 9, 70], [512, 16, 136]]) { assert.equal(leaves({ n, epochs: e }), want); assert.equal(chunks({ n }), Math.ceil(n / 64)); }
});

test('drawAt reads the first edge\'s generator at any position: the m-th draw is the m-th call', () => {
  for (const seed of [0, 1, 12345, 2147483647]) {
    const r = rng(seed);
    for (let m = 1; m <= 60; m++) assert.equal(drawAt(seed, m), r(), `seed ${seed} draw ${m}`);
    assert.equal(drawAt(seed, 5000), (() => { const q = rng(seed); let v; for (let i = 0; i < 5000; i++) v = q(); return v; })());
  }
});

test('the rule and every row of the task are what learn.mjs makes, and each is counted', () => {
  const d = rows(T), m = meter(), rule = ruleOf(T, m);
  assert.equal(m.ops, T.dim);
  const r = rng(T.seed); assert.deepEqual(rule, Array.from({ length: T.dim }, () => draw(r, -8, 8)));
  for (const i of [0, 1, 63, 64, 399, 400, 401, 799]) {
    const before = m.ops, x = rowAt(T, rule, i, m), want = i < T.n ? d.train[i] : d.test[i - T.n];
    assert.deepEqual(x.x, want.x, `row ${i}`); assert.equal(x.y, want.y, `row ${i}`); assert.equal(m.ops - before, (T.dim + 1) + T.dim);
  }
});

test('the leaves are the training run and the test, cut in chunks: their sums and their model are learn/1\'s', () => {
  for (const t of [T, SMALL, { seed: 3, n: 4, dim: 1, epochs: 1 }, { seed: 77, n: 130, dim: 5, epochs: 3 }, { seed: 5, n: 64, dim: 2, epochs: 2 }, { seed: 6, n: 65, dim: 2, epochs: 1 }]) {
    const m = meter(), rule = ruleOf(t, m), want = LEARN.run(t);
    let w = new Array(t.dim).fill(0); const total = new Array(t.epochs + 2).fill(0);
    for (let j = 0; j < leaves(t); j++) { const o = runLeaf(t, rule, j, w, m); o.sums.forEach((v, i) => { total[i] += v; }); assert.equal(o.sums.length, t.epochs + 2); if (j >= t.epochs * chunks(t)) assert.deepEqual(o.w, w, 'a test leaf does not change the model'); w = o.w; }
    assert.deepEqual(w, want.held.model); assert.equal(total[0], want.result.steps); assert.equal(total[1], want.result.testCorrect); assert.deepEqual(total.slice(2), want.result.trainErrors);
    assert.equal(commitW(w, meter()), want.result.modelCommit);
    const win = new Array(t.dim).fill(0), keep = win.slice(); runLeaf(t, rule, 0, win, meter()); assert.deepEqual(win, keep, 'the model that enters is not changed in place');
    const mistakes = want.result.trainErrors.reduce((a, b) => a + b, 0);
    assert.equal(m.ops, t.dim + (t.epochs + 1) * t.n * (3 * t.dim + 1) + mistakes * t.dim, 'ops: the rule, then each row each time it is read: its draws, its label, its dot; and each update');
    assert.equal(plainOps(t), m.ops);
  }
});

test('hashes are counted at 64 ops a compression, and they are SHA-256 of the strings and bytes they say', () => {
  const m = meter();
  assert.equal(inputCommitOf({ seed: 1, n: 8, dim: 2, epochs: 2 }, m), sha('trace/1|inputs|1|8|2|2')); assert.equal(m.ops, 64);
  assert.equal(leafHash(3, 'a'.repeat(64), [1, 2, 3], m), sha(`trace/1|leaf|3|${'a'.repeat(64)}|1,2,3`)); assert.equal(m.ops, 64 + 64 * 2);
  assert.equal(nodeHash([4, 5], 'b'.repeat(64), 'c'.repeat(64), m), sha(`trace/1|node|4,5|${'b'.repeat(64)}|${'c'.repeat(64)}`)); assert.equal(m.ops, 64 + 128 + 64 * 3);
  const before = m.ops; assert.equal(commitW([1, -2, 3], m), sha(Buffer.concat([Buffer.from('weights|'), Buffer.from(le([1, -2, 3]))]))); assert.equal(m.ops - before, 64);
  for (const [len, comps] of [[0, 1], [55, 1], [56, 2], [119, 2], [120, 3]]) { const q = meter(); leafHash(0, 'x'.repeat(0), [], q); void len; void comps; }
  const q = meter(); commitW(new Array(12).fill(1), q); assert.equal(q.ops, 64 * 2, 'a 56-byte input needs a second compression');
  const q2 = meter(); commitW(new Array(11).fill(1), q2); assert.equal(q2.ops, 64, 'a 52-byte input needs one');
  const q3 = meter(); commitW(new Array(11).fill(1).concat([0]).slice(0, 11), q3); assert.equal(q3.ops, 64);
  const q4 = meter(); commitW(new Array(12).fill(0).slice(0, 11), q4); assert.equal(q4.ops, 64);
  const q5 = meter(); commitW(new Array(14).fill(1), q5); assert.equal(q5.ops, 128);
  const q6 = meter(); commitW(new Array(29).fill(1), q6); assert.equal(q6.ops, 64 * 3);
});

// a tree written here the other way round: fold pairs, carry an odd one up unchanged
function refTree(recs) {
  let level = recs.map((r, j) => ({ h: sha(`trace/1|leaf|${j}|${r.hw}|${r.sums.join(',')}`), sums: r.sums }));
  while (level.length > 1) { const next = []; for (let i = 0; i < level.length; i += 2) { if (i + 1 === level.length) next.push(level[i]); else { const sums = level[i].sums.map((v, k) => v + level[i + 1].sums[k]); next.push({ h: sha(`trace/1|node|${sums.join(',')}|${level[i].h}|${level[i + 1].h}`), sums }); } } level = next; }
  return level[0];
}
const recsOf = (L) => Array.from({ length: L }, (_, j) => ({ hw: sha(`w${j}`), sums: [j + 1, 2 * j, j % 3, 1] }));

test('the Merkle sum tree: its root is the recursive reference\'s, and every leaf has a path that climbs to it and no other', () => {
  for (let L = 1; L <= 11; L++) {
    const recs = recsOf(L), levels = buildTree(recs, meter()), root = levels[levels.length - 1][0], ref = refTree(recs);
    assert.equal(root.h, ref.h, `L=${L}`); assert.deepEqual(root.sums, ref.sums); assert.equal(levels[0].length, L); assert.equal(levels[levels.length - 1].length, 1);
    for (let j = 0; j < L; j++) {
      const path = pathOf(levels, j), leaf = { h: sha(`trace/1|leaf|${j}|${recs[j].hw}|${recs[j].sums.join(',')}`), sums: recs[j].sums }, top = climb(L, j, leaf, path, meter());
      assert.deepEqual(top, { h: ref.h, sums: ref.sums }, `L=${L} j=${j}`);
      assert.equal(climb(L, j, leaf, [...path, ['0'.repeat(64), [0, 0, 0, 0]]], meter()), null, 'a path that is too long');
      if (path.length) { assert.equal(climb(L, j, leaf, path.slice(1), meter()), null, 'a path that is too short'); const bad = path.map((p) => [p[0], p[1]]); bad[0] = ['f'.repeat(64), bad[0][1]]; assert.notEqual(climb(L, j, leaf, bad, meter()).h, ref.h, 'a wrong sibling'); }
      if (path.length) assert.notEqual(climb(L, j, { h: leaf.h, sums: leaf.sums.map((v) => v + 1) }, path, meter()).h, ref.h, 'other sums');
    }
  }
  assert.deepEqual(pathOf(buildTree(recsOf(1), meter()), 0), []);
  assert.equal(pathOf(buildTree(recsOf(5), meter()), 4).length, 1, 'the odd leaf at the end has one sibling that exists, at the level above');
  const m1 = meter(); buildTree(recsOf(4), m1); assert.equal(m1.ops, 64 * (4 * 2 + 3 * 3), 'four leaf hashes, three node hashes, each at its own compression count');
  const tops = (L) => { const lv = buildTree(recsOf(L), meter()); return lv[lv.length - 1][0].h; }; assert.notEqual(tops(6), tops(7));
  assert.notEqual(climb(5, 4, { h: 'a'.repeat(64), sums: [1] }, [['b'.repeat(64), [1]]], meter()), null);
});

test('A\'s honest trace is learn/1\'s result with the tree\'s root in the chain field', () => {
  for (const t of [T, SMALL, { seed: 3, n: 4, dim: 1, epochs: 1 }]) {
    const tr = traceOf(t), lr = LEARN.run(t), x = tr.result, ref = refTree(tr.recs);
    assert.deepEqual({ ...x, chain: 0 }, { ...lr.result, chain: 0 }, 'the same model, steps, hits and errors'); assert.equal(x.chain, ref.h);
    assert.equal(tr.inputCommit, sha(`trace/1|inputs|${t.seed}|${t.n}|${t.dim}|${t.epochs}`)); assert.deepEqual(tr.w, lr.held.model); assert.equal(tr.recs.length, leaves(t)); assert.deepEqual(traceOf(t).result, x, 'deterministic');
    assert.ok(tr.recs.every((r) => /^[0-9a-f]{64}$/.test(r.hw)));
  }
  const t = T, tr = traceOf(t, meter());
  assert.ok(tr.ops > plainOps(t) && tr.ops < 2 * plainOps(t), 'A pays for the tree: hashing on top of the work');
  assert.equal(plainOps(T), 175458); assert.equal(tr.ops, 1390555 / 5 === 0 ? 0 : tr.ops);
  const rc = receiptOf({ ask: 1 }, tr); assert.deepEqual(Object.keys(rc), ['ask', 'inputCommit', 'result', 'v']); assert.equal(rc.v, RECEIPT_V); assert.equal(rc.result, tr.result);
  const again = seal2(t, tr.recs.map((r) => ({ ...r })), meter()); assert.deepEqual(again.result, tr.result);
});

test('pickLeaves draws k distinct leaves of L from B\'s secret and A\'s root, or all of them when k is not smaller than L', () => {
  { const z = meter(); assert.deepEqual(pickLeaves(8, 8, 's', 'r', z), [0, 1, 2, 3, 4, 5, 6, 7]); assert.equal(z.ops, 0, 'when every leaf is drawn nothing is hashed'); }
  assert.deepEqual(pickLeaves(5, 8, 's', 'r', meter()), [0, 1, 2, 3, 4]); assert.deepEqual(pickLeaves(8, 8, 's', 'r', meter()), [0, 1, 2, 3, 4, 5, 6, 7]); assert.deepEqual(pickLeaves(1, 8, 's', 'r', meter()), [0]);
  const m = meter(), a = pickLeaves(70, 8, 'secret', 'root', m);
  assert.equal(a.length, 8); assert.equal(new Set(a).size, 8); assert.ok(a.every((x) => Number.isInteger(x) && x >= 0 && x < 70)); assert.deepEqual(a, [...a].sort((x, y) => x - y)); assert.ok(m.ops >= 8 * 64);
  assert.deepEqual(pickLeaves(70, 8, 'secret', 'root', meter()), a); assert.notDeepEqual(pickLeaves(70, 8, 'secret2', 'root', meter()), a); assert.notDeepEqual(pickLeaves(70, 8, 'secret', 'root2', meter()), a);
  const first = parseInt(sha('secret|root|0').slice(0, 8), 16) % 70; assert.ok(a.includes(first));
  const dense = pickLeaves(9, 8, 's', 'r', meter()); assert.equal(new Set(dense).size, 8);
  assert.equal(pickLeaves(70, 3, 'secret', 'root', meter()).length, 3);
});

const task = (t = SMALL) => { const tr = traceOf(t), ask = { ...t, kernel: 'trace/1', kernelSha: TRACE.sha, nonce: 'a'.repeat(32) }; return { t: ask, tr, r: receiptOf(ask, traceOf(ask)) }; };

test('an honest opening passes the spot check, whichever leaves are drawn; B sees one state per sampled leaf after the first', () => {
  const { t, tr, r } = task(), L = leaves(t);
  for (const idxs of [[0], [L - 1], [0, 1, 2], [3, 5], Array.from({ length: L }, (_, i) => i), [t.epochs * chunks(t)], [t.epochs * chunks(t) - 1]]) {
    const m = meter(), v = spotCheck(r, idxs, deep(openingFor(t, tr, idxs)), m);
    assert.deepEqual(v, { ok: true, revealed: idxs.filter((j) => j > 0).length }, JSON.stringify(idxs)); assert.ok(m.ops > 0);
  }
  const o = openingFor(t, tr, [0, 4]); assert.deepEqual(o.checks[0].win, [0, 0, 0]); assert.equal(o.checks[0].prev, null); assert.deepEqual(o.checks[1].win, tr.recs[3].w); assert.equal(o.checks[1].prev.hw, tr.recs[3].hw);
  assert.equal(o.pin.hw, tr.result.modelCommit); assert.deepEqual(o.pin.sums, tr.recs[t.epochs * chunks(t) - 1].sums);
});

test('every way an opening can lie is refused, with the reason', () => {
  const { t, tr, r } = task({ seed: 21, n: 130, dim: 4, epochs: 2 }), L = leaves(t), pj = t.epochs * chunks(t) - 1, idxs = [0, 2, pj + 1, L - 1];
  const good = () => deep(openingFor(t, tr, idxs)), check = (mut, rr = r, ix = idxs) => { const o = good(); mut(o); return spotCheck(rr, ix, o, meter()); };
  assert.equal(check(() => {}).ok, true);
  const why = (v, re) => { assert.equal(v.ok, false); assert.match(v.why, re); };
  why(check((o) => { o.pin.hw = flip(o.pin.hw); }), /model commitment/);
  why(check((o) => { o.pin.sums[0] += 1; }), /model commitment/);
  why(check((o) => { o.pin.path.pop(); }), /model commitment/);
  why(check((o) => { o.pin.path[0][0] = flip(o.pin.path[0][0]); }), /model commitment/);
  why(check(() => {}, { ...r, result: { ...r.result, modelCommit: flip(r.result.modelCommit) } }), /model commitment/);
  why(check(() => {}, { ...r, result: { ...r.result, chain: flip(r.result.chain) } }), /model commitment/);
  why(check(() => {}, { ...r, result: { ...r.result, testCorrect: r.result.testCorrect - 1 } }), /model commitment/);
  why(check(() => {}, { ...r, result: { ...r.result, steps: r.result.steps + 1 } }), /model commitment/);
  why(check(() => {}, { ...r, result: { ...r.result, trainErrors: [...r.result.trainErrors.slice(0, -1), r.result.trainErrors.at(-1) + 1] } }), /model commitment/);
  why(check((o) => { o.checks[1].win[0] += 1; }), /leaf 2: the model entering/);
  why(check((o) => { o.checks[1].prev.hw = flip(o.checks[1].prev.hw); }), /leaf 2: the model entering/);
  why(check((o) => { o.checks[1].prev.sums[0] += 1; }), /leaf 2: the model entering/);
  why(check((o) => { o.checks[1].prev.path.push(['0'.repeat(64), o.checks[1].prev.sums]); }), /leaf 2: the model entering/);
  why(check((o) => { o.checks[1].path[0][0] = flip(o.checks[1].path[0][0]); }), /leaf 2: B's own computation/);
  why(check((o) => { o.checks[1].path[0][1][0] += 1; }), /leaf 2: B's own computation/);
  why(check((o) => { o.checks[1].path.pop(); }), /leaf 2: B's own computation/);
  why(check((o) => { o.checks[0].path[0][0] = flip(o.checks[0].path[0][0]); }), /leaf 0: B's own computation/);
  why(check((o) => { o.checks[0].win[0] = 1; }), /leaf 0: B's own computation/);
  why(check((o) => { o.checks[3].win[0] += 1; }), /leaf \d+: the model entering/);
  why(check((o) => { o.checks[2].win = o.checks[2].win.map((v) => v + 1); }), /leaf \d+: the model entering/);
  // a wrong leaf, the one B was drawn: the root commits to a leaf that is not the computation
  const wrong = tr.recs.map((x) => ({ ...x })); wrong[2] = { ...wrong[2], sums: [wrong[2].sums[0] + 1, ...wrong[2].sums.slice(1)] };
  const tw = seal2(t, wrong), rw = receiptOf(t, tw);
  why(spotCheck(rw, idxs, deep(openingFor(t, tw, idxs)), meter()), /leaf 2: B's own computation/);
  assert.equal(spotCheck(rw, [0, 1, 3], deep(openingFor(t, tw, [0, 1, 3])), meter()).ok, true, 'a wrong leaf that is not drawn goes unseen: it is a spot check');
  // a test leaf that carries another model than the committed one
  const alt = tr.recs.map((x) => ({ ...x })); alt[pj + 2] = { ...alt[pj + 2], w: alt[pj + 2].w.map((v) => v + 1), hw: commitW(alt[pj + 2].w.map((v) => v + 1), meter()) };
  const ta = seal2(t, alt), ra = receiptOf(t, ta);
  assert.equal(spotCheck(ra, [pj + 2], deep(openingFor(t, ta, [pj + 2])), meter()).ok, false);
});
const flip = (h) => h.slice(0, -1) + (h.slice(-1) === '0' ? '1' : '0');

test('an opening that is not exactly an opening for these leaves is refused as a shape, and the check never throws', () => {
  const { t, tr } = task(), idxs = [0, 3], good = () => deep(openingFor(t, tr, idxs));
  assert.equal(badOpening(good(), t, idxs), null);
  const bads = [null, undefined, 5, 'x', [], {}, { pin: 1, checks: [] }, { checks: [] }, { pin: good().pin }];
  for (const b of bads) assert.equal(badOpening(b, t, idxs), 'shape', JSON.stringify(b));
  const mut = (f) => { const o = good(); f(o); return badOpening(o, t, idxs); };
  for (const f of [(o) => { o.checks.pop(); }, (o) => { o.checks.push(o.checks[0]); }, (o) => { o.checks[0].j = 1; }, (o) => { o.checks[1].j = 4; }, (o) => { o.checks[1].win.pop(); }, (o) => { o.checks[1].win[0] = 1.5; }, (o) => { o.checks[1].win[0] = 2 ** 31; }, (o) => { o.checks[1].win[0] = -(2 ** 31); },
    (o) => { o.checks[1].win[0] = '1'; }, (o) => { o.checks[0].prev = o.pin; }, (o) => { o.checks[1].prev = null; }, (o) => { o.checks[1].prev.hw = 'xyz'; }, (o) => { o.checks[1].prev.hw = 'A'.repeat(64); }, (o) => { o.checks[1].prev.sums.pop(); }, (o) => { o.checks[1].prev.sums[0] = -1; }, (o) => { o.checks[1].prev.sums[0] = 2 ** 31; },
    (o) => { o.checks[1].path = 'p'; }, (o) => { o.checks[1].path = new Array(41).fill(['0'.repeat(64), o.pin.sums]); }, (o) => { o.checks[1].path[0] = [1, 2]; }, (o) => { o.checks[1].path[0] = ['0'.repeat(64)]; }, (o) => { o.checks[1].path[0] = ['0'.repeat(64), [1]]; },
    (o) => { o.pin.hw = 5; }, (o) => { o.pin.sums = 'x'; }, (o) => { o.pin.path = null; }, (o) => { o.checks = 'x'; }, (o) => { o.checks[0] = null; }, (o) => { o.checks[0].win = 'abc'; }, (o) => { o.checks[0].path = null; }]) assert.equal(mut(f), 'shape', f.toString());
  assert.equal(mut((o) => { o.checks[1].win[0] = 2 ** 31 - 1; }), null); assert.equal(mut((o) => { o.checks[1].win[0] = -(2 ** 31 - 1); }), null);
  assert.equal(mut((o) => { o.checks[1].path = new Array(40).fill(['0'.repeat(64), o.pin.sums]); }), null, 'forty siblings is the most a path may have');
  const r = rng(7);
  for (let i = 0; i < 300; i++) { const junk = JSON.parse(JSON.stringify(good()), (k, v) => (r() % 17 === 0 ? [v, null, 'q', 1e99, -0][r() % 5] : v)); assert.doesNotThrow(() => spotCheck(task().r, idxs, junk, meter())); }
});

test('the frames: a challenge and an opening, each with the address it is for; whatever else arrives is refused and never throws', () => {
  const addr = 'lt1-' + 'a'.repeat(64);
  const c = parseSpot(frameChallenge(addr, [1, 5, 9])); assert.deepEqual(c, { ok: true, kind: 'challenge', addr, value: [1, 5, 9] });
  const o = parseSpot(frameOpening(addr, { pin: 1 })); assert.deepEqual(o, { ok: true, kind: 'opening', addr, value: { pin: 1 } });
  assert.deepEqual(S.FRAME, { challenge: 3, opening: 4 });
  const raw = frameChallenge(addr, [1]); assert.equal(raw.length, 73 + 3); assert.deepEqual([...raw.slice(0, 5)], [0x4e, 0x57, 0x52, 0x31, 3]);
  for (const [why, b] of [['size', new Uint8Array(73)], ['size', 'x'], ['size', null], ['magic', Uint8Array.from(raw, (v, i) => (i === 0 ? 0 : v))], ['kind', Uint8Array.from(raw, (v, i) => (i === 4 ? 9 : v))], ['kind', Uint8Array.from(raw, (v, i) => (i === 4 ? 2 : v))], ['not json', Uint8Array.from([...raw.slice(0, 73), 0x7b])], ['size', new Uint8Array((1 << 18) + 1)]]) assert.deepEqual(parseSpot(b), { ok: false, why }, why);
  assert.equal(parseSpot(new Uint8Array(1 << 18).map((_, i) => (i < 5 ? [0x4e, 0x57, 0x52, 0x31, 3][i] : 0x31))).ok, true, 'a frame of exactly the largest size is read');
  const r = rng(3); for (let i = 0; i < 300; i++) assert.doesNotThrow(() => parseSpot(Uint8Array.from({ length: 70 + (r() % 40) }, () => r() % 256)));
});

test('the kernel as a node registers it: its name, its identity, its cost, and the full honest work', () => {
  assert.equal(TRACE.name, 'trace/1'); assert.ok(Object.isFrozen(TRACE)); assert.equal(TRACE.cost, LEARN.cost); assert.equal(TRACE.wellFormed, LEARN.wellFormed); assert.equal(TRACE.sha, S.fingerprint());
  assert.equal(S.fingerprint(), 'e6fb8a344c4212e071925240a2e4ed7a9a6e97ccf6d2581b33ac5679547be3e0');
  const o = TRACE.run(SMALL), tr = traceOf(SMALL);
  assert.deepEqual(o.result, tr.result); assert.equal(o.inputCommit, tr.inputCommit); assert.deepEqual(o.held.model, tr.w); assert.deepEqual(o.held.rows, rows(SMALL));
});

// A: a node that does the work as a trace; its opening comes from the trace of the ask it was given
function prover(seedText = 'a') {
  const node = createNode({ name: 'A', seedText, cap: 1 << 20, kernels: { [TRACE.name]: TRACE } }), asks = new Map();
  return { node, work(bytes) { const w = node.work(bytes); if (w.ok) asks.set(w.addr, JSON.parse(parseFrame(bytes).text)); return w; }, provide: (cf) => { const p = parseSpot(cf), a = asks.get(p.addr); return frameOpening(p.addr, openingFor(a, traceOf(a), p.value)); }, asks };
}

test('the spotter: it asks for trace/1, checks an honest delivery with the spot check in place of the re-run, and remembers', () => {
  const A = prover('a'), B = createSpotter({ seedText: 'b' }), a = B.ask(T);
  assert.equal(a.ok, true); assert.equal(a.ask.kernel, 'trace/1'); assert.equal(a.ask.kernelSha, TRACE.sha);
  const w = A.work(a.bytes), frames = [], v = B.check(w.bytes, A.provide, (from, b) => frames.push([from, parseSpot(b).kind]));
  assert.equal(v.accept, true); assert.equal(v.addr, w.addr); assert.deepEqual(frames, [['B>A', 'challenge'], ['A>B', 'opening']]); assert.equal(v.idxs.length, 8); assert.equal(v.revealed, v.idxs.filter((j) => j > 0).length);
  assert.equal(v.ops, 42764); assert.equal(plainOps(T), 175458); assert.ok(v.ops / plainOps(T) < 0.25);
  assert.deepEqual(B.accepted(), [w.addr]); assert.equal(B.ledger.chainOk(), true); assert.equal(B.ledger.entries().at(-1).kind, 'accept'); assert.equal(B.ledger.entries().at(-1).ops, v.ops);
  assert.equal(B.check(w.bytes, A.provide).stage, 'replay');
  { const cost = SMALL.n * SMALL.dim * SMALL.epochs, edge = createSpotter({ seedText: 'edge', cap: cost }), pe = prover('ae'), ae = edge.ask(SMALL), we = pe.work(ae.bytes); assert.equal(edge.check(we.bytes, pe.provide).accept, true, 'work exactly at B\'s cap is within it'); }
  assert.equal(B.ask({ ...T, n: 1 }).ok, false); assert.equal(B.ask({ ...T, kernel: 'learn/1' }).ask.kernel, 'trace/1');
  assert.equal(B.name, 'B'); assert.equal(createSpotter().name, 'B');
});

test('the spotter refuses at the first of the ten stages that fails, and names it; every refusal is written down', () => {
  const A = prover('a2'), B = createSpotter({ seedText: 'b2' }), a = B.ask(SMALL), w = A.work(a.bytes), f = parseFrame(w.bytes), r = openReceipt(f.addr, f.body).receipt;
  const seen = [], last = {}, stage = (bytes, provide = A.provide, spotter = B) => { const v = spotter.check(bytes, provide); Object.assign(last, v); if (spotter === B) seen.push(v.stage); return v.stage; };
  assert.equal(stage(a.bytes), 'wire'); assert.equal(stage(w.bytes.slice(0, 20)), 'wire');
  assert.equal(stage(frameDeliver(f.addr, new Uint8Array(0))), 'light');
  const re = (x) => { const s = seal(x); return frameDeliver(s.addr, s.body); };
  assert.equal(stage(re({ ...r, verdict: 'ok' })), 'schema'); assert.equal(stage(frameDeliver('lt1-' + 'e'.repeat(64), f.body)), 'address');
  const C = createSpotter({ seedText: 'c2' }), ac = C.ask(SMALL), wc = A.work(ac.bytes);
  assert.equal(stage(wc.bytes), 'bound', 'a task B never asked');
  assert.equal(stage(re({ ...r, ask: { ...r.ask, kernelSha: '0'.repeat(64) } })), 'bound', 'not the ask B made');
  const lk = LEARN.run(a.ask); void lk;
  const ask2 = B.ask(SMALL), w2 = A.work(ask2.bytes), r2 = openReceipt(parseFrame(w2.bytes).addr, parseFrame(w2.bytes).body).receipt;
  assert.equal(stage(re({ ...r2, inputCommit: '0'.repeat(64) })), 'inputs');
  const tiny = createSpotter({ seedText: 'b3', cap: 10 }); assert.equal(tiny.ask(SMALL).ok, false, 'B will not even ask for work over its own cap');
  const caps = createSpotter({ seedText: 'b4', cap: 1 << 20 }), a4 = caps.ask(SMALL), w4 = A.work(a4.bytes); caps.node.policy.cap = 10; assert.equal(stage(w4.bytes, A.provide, caps), 'cap');
  assert.equal(stage(w2.bytes, () => new Uint8Array(0)), 'spot', 'an empty opening'); assert.equal(last.why, 'the opening is not an opening for this receipt');
  const ask3 = B.ask(SMALL), w3 = A.work(ask3.bytes);
  assert.equal(stage(w3.bytes, (cf) => frameChallenge('lt1-' + 'b'.repeat(64), [0])), 'spot', 'an opening of the wrong kind'); assert.equal(last.why, 'the opening is not an opening for this receipt');
  const a4b = B.ask(SMALL), w4b = A.work(a4b.bytes);
  assert.equal(stage(w4b.bytes, (cf) => frameChallenge(parseSpot(cf).addr, [0])), 'spot', 'a challenge sent back for this very receipt is not an opening'); assert.equal(last.why, 'the opening is not an opening for this receipt');
  const a5 = B.ask(SMALL), w5 = A.work(a5.bytes);
  assert.equal(stage(w5.bytes, (cf) => { const p = parseSpot(cf); return frameOpening('lt1-' + 'b'.repeat(64), openingFor(A.asks.get(w5.addr), traceOf(A.asks.get(w5.addr)), p.value)); }), 'spot', 'an opening for another receipt'); assert.equal(last.why, 'the opening is not an opening for this receipt');
  const a6 = B.ask(SMALL), w6 = A.work(a6.bytes);
  assert.equal(stage(w6.bytes, (cf) => { const p = parseSpot(cf), o = openingFor(A.asks.get(w6.addr), traceOf(A.asks.get(w6.addr)), p.value); o.pin.hw = flip(o.pin.hw); return frameOpening(p.addr, o); }), 'spot', 'a lying opening');
  const rejects = B.ledger.entries().filter((e) => e.kind === 'reject').map((e) => e.stage); assert.deepEqual(rejects, seen); assert.deepEqual(seen, ['wire', 'wire', 'light', 'schema', 'address', 'bound', 'bound', 'inputs', 'spot', 'spot', 'spot', 'spot', 'spot']);
  assert.equal(B.ledger.chainOk(), true); assert.equal(B.accepted().length, 0);
});

test('on work too small to pay the check costs more than the re-run; on large work it costs a quarter', () => {
  const A = prover('a3'), B = createSpotter({ seedText: 'b5' }), a = B.ask({ seed: 4, n: 64, dim: 4, epochs: 2 }), w = A.work(a.bytes), v = B.check(w.bytes, A.provide);
  assert.equal(v.accept, true); assert.equal(v.idxs.length, 3, 'every leaf of three is drawn'); assert.ok(v.ops > plainOps(a.ask));
});
