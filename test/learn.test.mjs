// learn.test.mjs — the work kernel, held to a reference written here the other way round: BigInt for the generator and
// node:crypto for the hashes, so nothing the kernel does is checked against the kernel itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { rng, draw, le, rows, rowsText, run, LEARN, KERNEL, LIMITS, inRange, wellFormed, cost, fingerprint } from '../src/learn.mjs';

const sha = (b) => createHash('sha256').update(b).digest('hex');
const M = 0xffffffffn;
function refRng(seed) {
  let a = BigInt(seed) & M;
  return () => {
    a = (a + 0x6d2b79f5n) & M;
    let t = ((((a ^ (a >> 15n)) * (1n | a)) & M));
    t = (((t + ((((t ^ (t >> 7n)) * (61n | t)) & M))) & M) ^ t);
    return Number((t ^ (t >> 14n)) & M);
  };
}
const refLe = (ints) => Buffer.concat(ints.map((v) => { const b = Buffer.alloc(4); b.writeInt32LE(v); return b; }));
function ref(t) {
  const r = refRng(t.seed), pick = (lo, hi) => lo + (r() % (hi - lo + 1)), dot = (a, b) => a.reduce((s, v, i) => s + v * b[i], 0);
  const rule = []; for (let i = 0; i < t.dim; i++) rule.push(pick(-8, 8));
  const make = () => { const x = []; for (let i = 0; i < t.dim; i++) x.push(pick(-16, 16)); const noise = pick(-8, 8); return { x, y: dot(rule, x) + noise >= 0 ? 1 : -1 }; };
  const train = [], test = [];
  for (let i = 0; i < t.n; i++) train.push(make());
  for (let i = 0; i < t.n; i++) test.push(make());
  const w = Array(t.dim).fill(0), errs = [];
  let steps = 0, h = createHash('sha256').update(`learn/1|${t.seed}|${t.n}|${t.dim}|${t.epochs}`).digest();
  for (let e = 0; e < t.epochs; e++) {
    let bad = 0;
    for (const row of train) { steps += t.dim; if (row.y * dot(w, row.x) <= 0) { bad++; steps += t.dim; row.x.forEach((v, i) => { w[i] += row.y * v; }); } }
    errs.push(bad);
    h = createHash('sha256').update(Buffer.concat([h, refLe([e]), refLe(w)])).digest();
  }
  const right = test.filter((row) => (dot(w, row.x) >= 0 ? 1 : -1) === row.y).length;
  const text = [train, test].map((s) => s.map((row) => `${row.x.join(',')};${row.y}`).join('|')).join('#');
  return { result: { chain: h.toString('hex'), modelCommit: sha(Buffer.concat([Buffer.from('weights|'), refLe(w)])), steps, testCorrect: right, testN: t.n, trainErrors: errs }, inputCommit: sha(text), model: w, train, test, text };
}
const TASKS = [{ seed: 0, n: 4, dim: 1, epochs: 1 }, { seed: 1, n: 8, dim: 2, epochs: 2 }, { seed: 12345, n: 16, dim: 3, epochs: 3 }, { seed: 2147483647, n: 20, dim: 4, epochs: 4 }, { seed: 99, n: 33, dim: 8, epochs: 5 }, { seed: 7, n: 64, dim: 16, epochs: 2 }, { seed: 31337, n: 512, dim: 2, epochs: 16 }, { seed: 1, n: 4, dim: 1, epochs: 1 }];

test('the generator is mulberry32: the same stream as an independent BigInt version', () => {
  for (const seed of [0, 1, 12345, 2147483647, 4294967295]) { const a = rng(seed), b = refRng(seed); for (let i = 0; i < 40; i++) assert.equal(a(), b(), `seed ${seed} draw ${i}`); }
  const a = rng(5), b = rng(5), c = rng(6);
  assert.equal(a(), b()); assert.notEqual(rng(5)(), c());
});

test('draw stays inside its bounds and reaches both ends', () => {
  const r = rng(3), seen = new Set();
  for (let i = 0; i < 400; i++) { const v = draw(r, -2, 2); assert.ok(v >= -2 && v <= 2); seen.add(v); }
  assert.deepEqual([...seen].sort((x, y) => x - y), [-2, -1, 0, 1, 2]);
  assert.equal(draw(() => 7, 5, 5), 5);
  assert.equal(draw(() => 4294967295, 0, 9), 4294967295 % 10);
});

test('le() writes signed 32-bit little-endian', () => {
  assert.deepEqual([...le([1, -1, 256, -2147483648, 2147483647])], [1, 0, 0, 0, 255, 255, 255, 255, 0, 1, 0, 0, 0, 0, 0, 128, 255, 255, 255, 127]);
  assert.deepEqual([...le([])], []);
});

test('the rows are the reference rows: n to train on, n to test on, in range, labelled by a hidden rule', () => {
  for (const t of TASKS) {
    const d = rows(t), e = ref(t);
    assert.equal(d.train.length, t.n); assert.equal(d.test.length, t.n);
    assert.deepEqual(d.train, e.train); assert.deepEqual(d.test, e.test);
    assert.equal(rowsText(d), e.text);
    for (const r of [...d.train, ...d.test]) { assert.equal(r.x.length, t.dim); assert.ok(r.x.every((v) => v >= -16 && v <= 16)); assert.ok(r.y === 1 || r.y === -1); }
  }
  assert.notDeepEqual(rows({ seed: 1, n: 8, dim: 2, epochs: 1 }), rows({ seed: 2, n: 8, dim: 2, epochs: 1 }));
});

test('run() is the reference run, field by field and hash by hash', () => {
  for (const t of TASKS) {
    const o = run(t), e = ref(t);
    assert.deepEqual(o.result, e.result, JSON.stringify(t));
    assert.deepEqual(Object.keys(o.result), ['chain', 'modelCommit', 'steps', 'testCorrect', 'testN', 'trainErrors']);
    assert.equal(o.inputCommit, e.inputCommit);
    assert.deepEqual(o.held.model, e.model); assert.deepEqual(o.held.rows.train, e.train);
  }
});

test('a test row the weights score exactly zero is read as +1 (a tie goes to the positive side)', () => {
  const t = { seed: 1, n: 4, dim: 1, epochs: 1 }, o = run(t), w = o.held.model, d = rows(t);
  const ties = d.test.filter((r) => r.x[0] * w[0] === 0);
  assert.ok(ties.length === 1 && ties[0].y === 1, 'this task has a tie row labelled +1');
  assert.equal(o.result.testCorrect, 3); assert.equal(d.test.filter((r) => (r.x[0] * w[0] > 0 ? 1 : -1) === r.y).length, 2, 'and a strict rule would score it 2');
});

test('it learns: the rule is found well above chance, and more epochs never make a task cost fewer steps', () => {
  const o = run({ seed: 12345, n: 64, dim: 4, epochs: 5 });
  assert.ok(o.result.testCorrect >= 50, `${o.result.testCorrect} of 64`);
  assert.ok(o.result.trainErrors[4] < o.result.trainErrors[0] + 1);
  assert.ok(run({ seed: 5, n: 20, dim: 3, epochs: 4 }).result.steps > run({ seed: 5, n: 20, dim: 3, epochs: 2 }).result.steps);
});

test('the weights and the rows stay in `held`: nothing of them is in the report', () => {
  const o = run(TASKS[2]), report = JSON.stringify(o.result);
  assert.equal(o.held.model.length, 3); assert.ok(o.held.rows.train.length === 16);
  assert.ok(!report.includes(JSON.stringify(o.held.model)));
  assert.deepEqual(Object.keys(o).sort(), ['held', 'inputCommit', 'result']);
});

test('every part of the ask moves the commitments: seed, size, dimension, epochs', () => {
  const base = run({ seed: 4, n: 12, dim: 3, epochs: 2 });
  for (const t of [{ seed: 5, n: 12, dim: 3, epochs: 2 }, { seed: 4, n: 13, dim: 3, epochs: 2 }, { seed: 4, n: 12, dim: 4, epochs: 2 }, { seed: 4, n: 12, dim: 3, epochs: 3 }]) {
    const o = run(t);
    assert.notEqual(o.result.chain, base.result.chain);
    assert.equal(o.inputCommit === base.inputCommit, t.epochs === 3, 'the rows do not depend on the epochs, and on nothing else of the ask does');
  }
  assert.deepEqual(run({ seed: 4, n: 12, dim: 3, epochs: 2 }), base);
});

test('the limits: each field has its own edges, and a malformed ask is not well formed', () => {
  assert.deepEqual(LIMITS, { seed: [0, 2147483647], n: [4, 512], dim: [1, 16], epochs: [1, 16] });
  for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
    assert.ok(inRange(k, lo)); assert.ok(inRange(k, hi)); assert.ok(!inRange(k, lo - 1)); assert.ok(!inRange(k, hi + 1)); assert.ok(!inRange(k, 1.5)); assert.ok(!inRange(k, '5')); assert.ok(!inRange(k, NaN));
  }
  const ok = { seed: 1, n: 4, dim: 1, epochs: 1 };
  assert.ok(wellFormed(ok));
  for (const k of Object.keys(ok)) { assert.ok(!wellFormed({ ...ok, [k]: undefined })); assert.ok(!wellFormed({ ...ok, [k]: LIMITS[k][1] + 1 })); }
  for (const bad of [null, undefined, 5, 'x', [], {}]) assert.ok(!wellFormed(bad));
  assert.equal(cost({ n: 64, dim: 8, epochs: 5 }), 2560);
});

test('the kernel is named by what it computes: the fingerprint is the reference one and is frozen into LEARN', () => {
  const fixed = [{ seed: 1, n: 8, dim: 2, epochs: 2 }, { seed: 7, n: 16, dim: 3, epochs: 3 }, { seed: 99, n: 12, dim: 5, epochs: 1 }, { seed: 2147483647, n: 20, dim: 4, epochs: 4 }];
  const want = sha(fixed.map((t) => { const e = ref(t); return JSON.stringify(e.result) + e.inputCommit; }).join('\n'));
  assert.equal(fingerprint(), want); assert.equal(LEARN.sha, want);
  assert.equal(LEARN.name, KERNEL); assert.equal(KERNEL, 'learn/1');
  assert.ok(Object.isFrozen(LEARN)); assert.equal(LEARN.run, run); assert.equal(LEARN.cost, cost); assert.equal(LEARN.wellFormed, wellFormed);
});
