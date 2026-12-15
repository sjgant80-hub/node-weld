// chain.test.mjs — the second edge's kernel: refine/1, the ledger, and the link that joins a node to a chain. Held to
// references written here the other way round (node:crypto, BigInt) and to the stages a delivery must be refused at.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { REFINE, seedFrom, refineRun, fingerprint, refineSha, refineFor, createLedger, createLink } from '../src/chain.mjs';
import { LEARN, run as learn } from '../src/learn.mjs';
import { seal, address, canon, openReceipt } from '../src/receipt.mjs';
import { frameDeliver, frameAsk, fromHex, toHex, parseFrame } from '../src/wire.mjs';
import { memoryStore, chainOk, ZERO } from '../src/node.mjs';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const up = (chain, addr = 'lt1-' + '2'.repeat(64)) => ({ addr, receipt: { result: { chain } } });
const P = { seed: 5, n: 24, dim: 4, epochs: 3 }, Q = { seed: 9, n: 20, dim: 3, epochs: 2 };
const trio = (tag = '') => ['A', 'B', 'C'].map((n) => createLink({ name: n, seedText: `chain-test|${n}|${tag}` }));
const reframe = (r, addr) => { const s = seal(r); return frameDeliver(addr ?? s.addr, s.body); };
const openRaw = (body, addr) => { const o = openReceipt(addr, body); assert.equal(o.ok, true); return o.receipt; };
const parseUp = (bytes) => { const f = parseFrame(bytes); return openRaw(f.body, f.addr); };
/** edge one done and B's delivery relayed: the pieces a chain test starts from */
function edge(A, B, p = P) { const a = B.ask(p), w = A.work(a.bytes); return { a, w, take: B.take(w.bytes) }; }
function through(A, B, C, p = P, q = Q) {
  const e = edge(A, B, p), au = C.audit(e.w.bytes), c = C.askOn(e.w.addr, q), wb = B.work(c.bytes);
  return { e, au, c, wb };
}

test('seedFrom mixes the first 32 bits of the upstream chain into the seed and keeps the result in the seed range', () => {
  const ff = 'ff'.repeat(32);
  assert.equal(seedFrom(up(ff), { seed: 5 }), Number((5n ^ 0xffffffffn) & 0x7fffffffn));
  assert.equal(seedFrom(up(ff), { seed: 5 }), 2147483642);
  assert.equal(seedFrom(up('00000000' + 'ff'.repeat(28)), { seed: 5 }), 5);
  assert.equal(seedFrom(up('00000003' + '00'.repeat(28)), { seed: 5 }), 6);
  assert.equal(seedFrom(up('00000003' + 'ab'.repeat(28)), { seed: 5 }), 6, 'only the first 32 bits count');
  assert.equal(seedFrom(up('ffffffff' + 'ab'.repeat(28)), { seed: 5 }), seedFrom(up(ff), { seed: 5 }));
  assert.equal(seedFrom(up('80000000' + '00'.repeat(28)), { seed: 2147483647 }), 2147483647);
  assert.equal(seedFrom(up('7fffffff' + '00'.repeat(28)), { seed: 0 }), 2147483647);
  for (const c of ['0f'.repeat(32), 'a5'.repeat(32), 'ff'.repeat(32)]) for (const s of [0, 1, 2147483647]) {
    const want = Number((BigInt(s) ^ BigInt('0x' + c.slice(0, 8))) & 0x7fffffffn);
    assert.equal(seedFrom(up(c), { seed: s }), want);
  }
});

test('refine/1 is the training run on a task only that upstream gives, committed to the upstream\'s address', () => {
  const u = up('0f'.repeat(32), 'lt1-' + 'c'.repeat(64)), t = { ...P, kernel: REFINE, nonce: 'n'.repeat(32), kernelSha: 'k' };
  const o = refineRun(u, t), inner = learn({ ...P, seed: seedFrom(u, P) });
  assert.deepEqual(o.result, inner.result);
  assert.equal(o.inputCommit, sha(`refine/1|${u.addr}|${inner.inputCommit}`));
  assert.deepEqual(o.held, inner.held);
  assert.notDeepEqual(o.result, learn(P).result, 'the upstream changes what is trained on');
  assert.notEqual(o.inputCommit, refineRun({ ...u, addr: 'lt1-' + 'd'.repeat(64) }, t).inputCommit, 'a different address is a different commitment');
  assert.notEqual(o.result.chain, refineRun(up('f0'.repeat(32), u.addr), t).result.chain, 'a different upstream result is a different task');
  assert.equal(refineRun(u, t).inputCommit, o.inputCommit, 'it repeats');
});

test('the kernel\'s identity is what it computes on a fixed battery, and it names the upstream it is bound to', () => {
  assert.match(fingerprint(), /^[0-9a-f]{64}$/);
  assert.equal(fingerprint(), '2f988c983c82449bbcc3393dc70cb80a61e67cb27af183a7eb68908f27690977');
  const a = 'lt1-' + '3'.repeat(64), b = 'lt1-' + '4'.repeat(64);
  assert.equal(refineSha(a), sha(`nodeweld/refine/1\0${fingerprint()}\0${a}`));
  assert.notEqual(refineSha(a), refineSha(b));
  const k = refineFor(up('0f'.repeat(32), a));
  assert.equal(k.name, REFINE); assert.equal(k.name, 'refine/1'); assert.equal(k.sha, refineSha(a));
  assert.deepEqual(k.run(P), refineRun(up('0f'.repeat(32), a), P));
  assert.equal(k.cost(P), P.n * P.dim * P.epochs); assert.equal(k.cost, LEARN.cost); assert.equal(k.wellFormed, LEARN.wellFormed);
  assert.ok(Object.isFrozen(k));
  assert.throws(() => { 'use strict'; k.sha = 'x'; });
});

test('the ledger is a hash chain of its own: each entry carries its place, its predecessor and its own hash', () => {
  const l = createLedger();
  assert.deepEqual(l.entries(), []); assert.equal(l.chainOk(), true);
  l.append('audit', { addr: 'a', steps: 3 }); l.append('audit-reject', { stage: 'rerun', addr: 'b' });
  const [e0, e1] = l.entries();
  assert.equal(e0.seq, 0); assert.equal(e0.prev, ZERO); assert.equal(e0.kind, 'audit'); assert.equal(e0.addr, 'a'); assert.equal(e0.steps, 3);
  const { h, ...rest } = e0;
  assert.equal(h, sha(canon(rest)));
  assert.equal(e1.seq, 1); assert.equal(e1.prev, e0.h); assert.equal(e1.stage, 'rerun');
  assert.equal(l.chainOk(), true);
  l.entries().pop(); l.entries()[0].addr = 'x';
  assert.equal(l.entries().length, 2, 'what entries() hands out is a copy of the list');
  const store = memoryStore(), m = createLedger(store);
  m.append('audit', { addr: 'a' });
  assert.equal(createLedger(store).entries().length, 1, 'a ledger with a store keeps what it wrote');
  const bad = memoryStore(); bad.save('ledger', [{ seq: 0, prev: ZERO, kind: 'audit', addr: 'a', h: '0'.repeat(64) }]);
  assert.throws(() => createLedger(bad), /does not chain/);
  assert.equal(createLedger(memoryStore()).entries().length, 0);
});

test('an honest chain: B accepts A, C re-runs A and keeps it, asks B on it, and accepts B\'s work by its own re-run', () => {
  const [A, B, C] = trio('honest'), e = edge(A, B), au = C.audit(e.w.bytes);
  assert.equal(e.take.accept, true); assert.equal(e.take.addr, e.w.addr);
  assert.deepEqual(au, { accept: true, addr: e.w.addr, steps: e.w.steps });
  assert.deepEqual(Object.keys(C.ups), [e.w.addr]); assert.deepEqual(Object.keys(B.ups), [e.w.addr]);
  const c = C.askOn(e.w.addr, Q);
  assert.equal(c.ok, true); assert.equal(c.ask.kernel, 'refine/1'); assert.equal(c.ask.kernelSha, refineSha(e.w.addr));
  assert.deepEqual([c.ask.seed, c.ask.n, c.ask.dim, c.ask.epochs], [Q.seed, Q.n, Q.dim, Q.epochs]);
  const wb = B.work(c.bytes);
  assert.equal(wb.ok, true);
  const v = C.verify(wb.bytes);
  assert.equal(v.accept, true); assert.equal(v.addr, wb.addr); assert.equal(v.steps, wb.steps);
  const u = { addr: e.w.addr, receipt: parseUp(e.w.bytes) };
  const o = refineRun(u, c.ask);
  assert.equal(wb.addr, address({ ask: c.ask, inputCommit: o.inputCommit, result: o.result, v: 'nodeweld-receipt/1' }), 'the address is the receipt of the independent re-run');
  assert.deepEqual(C.accepted(), [wb.addr]); assert.deepEqual(C.audited(), [e.w.addr]);
  assert.equal(C.verify(wb.bytes).stage, 'replay');
  assert.equal(C.node.chainOk(), true); assert.equal(C.ledger.chainOk(), true);
  assert.equal(B.accepted().length, 1); assert.deepEqual(A.accepted(), []);
});

test('ask makes a learn/1 ask whatever kernel it is told', () => {
  const [, B] = trio('ask');
  assert.equal(B.ask({ ...P, kernel: REFINE }).ask.kernel, 'learn/1');
  assert.equal(B.ask(P).ask.kernel, 'learn/1');
  assert.equal(B.ask().ok, false); assert.equal(B.ask({ ...P, n: 1 }).ok, false);
});

test('take keeps an upstream only when B\'s own re-run accepted it', () => {
  const [A, B] = trio('take'), a = B.ask(P), w = A.work(a.bytes), r = openRaw(parseFrame(w.bytes).body, w.addr);
  const forged = reframe({ ...r, result: { ...r.result, testCorrect: r.result.testCorrect === r.result.testN ? 0 : r.result.testCorrect + 1 } });
  const bad = B.take(forged);
  assert.equal(bad.accept, false); assert.equal(bad.stage, 'rerun');
  assert.deepEqual(Object.keys(B.ups), []);
  assert.equal(B.take(w.bytes).accept, true);
  assert.deepEqual(Object.keys(B.ups), [w.addr]);
  assert.deepEqual(B.ups[w.addr], r);
  assert.equal(B.take(w.bytes).stage, 'replay'); assert.equal(Object.keys(B.ups).length, 1);
});

test('audit re-runs an upstream C never asked for, at every stage, and keeps only what is identical', () => {
  const [A, B, C] = trio('audit'), e = edge(A, B), r = openRaw(parseFrame(e.w.bytes).body, e.w.addr), f = parseFrame(e.w.bytes);
  const stage = (bytes) => { const v = C.audit(bytes); assert.equal(v.accept, false); return v.stage; };
  assert.equal(stage(frameAsk(e.a.ask)), 'wire');
  assert.equal(stage(e.w.bytes.slice(0, 40)), 'wire');
  assert.equal(stage(frameDeliver(f.addr, new Uint8Array(0))), 'light');
  assert.equal(stage(reframe({ ...r, verdict: 'ok' })), 'schema');
  assert.equal(stage(frameDeliver('lt1-' + 'e'.repeat(64), f.body)), 'address');
  assert.equal(stage(reframe({ ...r, ask: { ...r.ask, kernel: 'other/1' } })), 'kernel');
  assert.equal(stage(reframe({ ...r, ask: { ...r.ask, kernelSha: '0'.repeat(64) } })), 'kernel');
  assert.equal(stage(reframe({ ...r, inputCommit: '0'.repeat(64) })), 'inputs');
  assert.equal(stage(reframe({ ...r, result: { ...r.result, chain: '0'.repeat(64) } })), 'rerun');
  assert.deepEqual(Object.keys(C.ups), []);
  const log = C.ledger.entries();
  assert.equal(log.length, 9); assert.ok(log.every((x) => x.kind === 'audit-reject'));
  assert.deepEqual(log.map((x) => x.stage), ['wire', 'wire', 'light', 'schema', 'address', 'kernel', 'kernel', 'inputs', 'rerun']);
  assert.equal(log[0].addr, ''); assert.equal(log[2].addr, f.addr); assert.equal(log[4].addr, 'lt1-' + 'e'.repeat(64));
  const ok = C.audit(e.w.bytes);
  assert.equal(ok.accept, true);
  const last = C.ledger.entries().pop();
  assert.equal(last.kind, 'audit'); assert.equal(last.addr, f.addr); assert.equal(last.steps, e.w.steps);
  assert.deepEqual(C.ups[f.addr], r);
  assert.equal(C.audit(e.w.bytes).accept, true, 'an audit has no ask to be answered once: C may check the same receipt again');
  assert.equal(C.ledger.chainOk(), true);
});

test('audit holds to C\'s own kernel and cap', () => {
  const [A, B, C] = trio('audit-own'), e = edge(A, B, { seed: 3, n: 30, dim: 5, epochs: 4 });
  const learn1 = C.kernels[LEARN.name];
  delete C.kernels[LEARN.name];
  assert.equal(C.audit(e.w.bytes).stage, 'kernel');
  C.kernels[LEARN.name] = { ...LEARN, sha: '1'.repeat(64) };
  assert.equal(C.audit(e.w.bytes).stage, 'kernel');
  C.kernels[LEARN.name] = learn1;
  C.node.policy.cap = 30 * 5 * 4 - 1;
  assert.equal(C.audit(e.w.bytes).stage, 'cap');
  C.node.policy.cap = 30 * 5 * 4;
  assert.equal(C.audit(e.w.bytes).accept, true, 'a task exactly at the cap is within it');
  assert.equal(C.ledger.entries().map((x) => x.stage ?? x.kind).join(), 'kernel,kernel,cap,audit');
});

test('a refine receipt is not an upstream: C holds the kernel only for a learn receipt', () => {
  const [A, B, C] = trio('depth'), r = through(A, B, C), v = C.verify(r.wb.bytes);
  assert.equal(v.accept, true);
  const again = C.audit(r.wb.bytes);
  assert.equal(again.accept, false); assert.equal(again.stage, 'kernel');
  assert.deepEqual(Object.keys(C.ups), [r.e.w.addr]);
});

test('askOn asks only on an upstream C has itself re-proved', () => {
  const [A, B, C] = trio('askon'), e = edge(A, B);
  assert.deepEqual(C.askOn(e.w.addr, Q), { ok: false, why: 'upstream' });
  for (const k of ['__proto__', 'toString', 'constructor', 'hasOwnProperty']) assert.deepEqual(C.askOn(k, Q), { ok: false, why: 'upstream' }, k);
  C.audit(e.w.bytes);
  assert.equal(C.askOn(e.w.addr, { ...Q, n: 1 }).ok, false, 'a malformed task is refused as before');
  assert.equal(C.askOn(e.w.addr).ok, false);
  const c = C.askOn(e.w.addr, { ...Q, kernel: 'learn/1' });
  assert.equal(c.ask.kernel, 'refine/1', 'whatever kernel it is told');
  C.node.policy.cap = 5;
  assert.equal(C.askOn(e.w.addr, Q).why, 'cap');
});

test('B serves refine/1 for the upstream an ask names, for any it holds, and for no other', () => {
  const [A, B, C] = trio('serve'), e1 = edge(A, B, P), e2 = edge(A, B, { seed: 77, n: 16, dim: 3, epochs: 2 });
  C.audit(e1.w.bytes); C.audit(e2.w.bytes);
  const c1 = C.askOn(e1.w.addr, Q), c2 = C.askOn(e2.w.addr, Q);
  const w2 = B.work(c2.bytes), w1 = B.work(c1.bytes);
  assert.equal(w1.ok, true); assert.equal(w2.ok, true); assert.notEqual(w1.addr, w2.addr);
  assert.equal(C.verify(w1.bytes).accept, true); assert.equal(C.verify(w2.bytes).accept, true);
  // an ask for an upstream B has never held: refused, and a binding left by the last call does not serve it
  const stranger = C.node.ask({ ...Q, kernel: 'learn/1' }).ask;
  const unknown = frameAsk({ ...stranger, kernel: REFINE, kernelSha: refineSha('lt1-' + '9'.repeat(64)) });
  const no = B.work(unknown);
  assert.equal(no.ok, false); assert.equal(no.why, 'kernel');
  assert.deepEqual(Object.keys(B.kernels), ['learn/1'], 'B keeps no refinement bound once nothing it holds is asked for');
  // a plain learn ask after a refinement is served as learn
  assert.equal(B.work(A.ask({ ...P, seed: 1 }).bytes).ok, true);
  assert.equal(B.work(e1.a.bytes.slice(0, 3)).why, 'wire');
  assert.equal(B.work(frameDeliver(e1.w.addr, parseFrame(e1.w.bytes).body)).why, 'wire');
});

test('C verifies a delivery against the upstream its ask named, however many it has outstanding', () => {
  const [A, B, C] = trio('verify'), e1 = edge(A, B, P), e2 = edge(A, B, { seed: 77, n: 16, dim: 3, epochs: 2 });
  C.audit(e1.w.bytes); C.audit(e2.w.bytes);
  const c1 = C.askOn(e1.w.addr, Q), c2 = C.askOn(e2.w.addr, Q), w1 = B.work(c1.bytes), w2 = B.work(c2.bytes);
  assert.equal(C.verify(w2.bytes).accept, true);
  assert.equal(C.verify(w1.bytes).accept, true);
  assert.deepEqual(Object.keys(C.node.kernels).sort(), ['learn/1', 'refine/1']);
  const rcpt = (w) => openRaw(parseFrame(w.bytes).body, w.addr);
  const d = C.askOn(e1.w.addr, { ...Q, seed: 10 }), wd = B.work(d.bytes);
  const swapped = reframe({ ...rcpt(w1), ask: d.ask });
  const v = C.verify(swapped);
  assert.equal(v.accept, false); assert.equal(v.stage, 'inputs', 'work done on the answer to another ask is not this ask\'s');
  assert.equal(C.verify(wd.bytes).accept, true);
});

test('C never takes a delivery for an ask it did not make, and cannot re-run one whose upstream it has lost', () => {
  const [A, B, C] = trio('lost'), [, , D] = trio('other'), e = edge(A, B);
  C.audit(e.w.bytes); D.audit(e.w.bytes);
  const d = D.askOn(e.w.addr, Q), wd = B.work(d.bytes);
  assert.equal(C.verify(wd.bytes).stage, 'bound');
  const c = C.askOn(e.w.addr, Q), wb = B.work(c.bytes), lost = C.ups[e.w.addr];
  delete C.ups[e.w.addr];
  assert.equal(C.verify(wb.bytes).stage, 'kernel');
  C.ups[e.w.addr] = lost;
  assert.equal(C.verify(wb.bytes).accept, true);
  assert.equal(C.verify(frameAsk(c.ask)).stage, 'wire');
  assert.equal(C.verify(null).stage, 'wire');
  assert.equal(C.verify(e.w.bytes).stage, 'bound');
});

test('a link with a store keeps its upstreams, its asks and its audits, and a restart verifies what was outstanding', () => {
  const store = memoryStore(), [A, B] = trio('restart'), C1 = createLink({ name: 'C', seedText: 'chain-test|C|restart', store });
  const e = edge(A, B);
  C1.audit(e.w.bytes);
  const c = C1.askOn(e.w.addr, Q), wb = B.work(c.bytes);
  const C2 = createLink({ name: 'C', seedText: 'chain-test|C|restart', store });
  assert.deepEqual(Object.keys(C2.ups), [e.w.addr]); assert.deepEqual(C2.audited(), [e.w.addr]);
  assert.equal(C2.verify(wb.bytes).accept, true);
  assert.deepEqual(createLink({ name: 'C', seedText: 'chain-test|C|restart', store }).accepted(), [wb.addr]);
  const bare = createLink({ name: 'X' });
  assert.deepEqual(bare.ups, {}); assert.deepEqual(bare.accepted(), []); assert.equal(bare.name, 'X'); assert.equal(bare.kernels, bare.node.kernels);
});

test('handle is the same node as JSON: every command, hex frames, and a no for anything else', () => {
  const [A, B, C] = trio('handle');
  const a = B.handle({ cmd: 'ask', params: P });
  assert.equal(a.ok, true); assert.match(a.frame, /^[0-9a-f]+$/); assert.equal(a.ask.kernel, 'learn/1');
  const w = A.handle({ cmd: 'work', frame: a.frame });
  assert.equal(w.ok, true); assert.equal(w.addr, parseFrame(fromHex(w.frame)).addr); assert.ok(w.steps > 0);
  assert.equal(B.handle({ cmd: 'take', frame: w.frame }).accept, true);
  assert.equal(C.handle({ cmd: 'audit', frame: w.frame }).accept, true);
  const c = C.handle({ cmd: 'askOn', addr: w.addr, params: Q });
  assert.equal(c.ok, true); assert.equal(c.ask.kernel, 'refine/1');
  const wb = B.handle({ cmd: 'work', frame: c.frame });
  assert.equal(C.handle({ cmd: 'verify', frame: wb.frame }).accept, true);
  assert.deepEqual(C.handle({ cmd: 'accepted' }), { ok: true, accepted: [wb.addr], audited: [w.addr] });
  assert.deepEqual(C.handle({ cmd: 'askOn', addr: 'lt1-x', params: Q }), { ok: false, why: 'upstream' });
  assert.deepEqual(B.handle({ cmd: 'ask', params: { ...P, n: 1 } }), { ok: false, why: 'invalid' });
  assert.equal(B.handle({ cmd: 'take', frame: 'zz' }).stage, 'wire');
  for (const bad of [null, undefined, 5, 'x', {}, { cmd: 'nope' }]) assert.deepEqual(A.handle(bad), { ok: false, why: 'command' });
  assert.equal(toHex(fromHex('00ff')), '00ff');
});

test('what B does for C is work on A\'s result: the receipt does not verify on any other upstream', () => {
  const [A, B, C] = trio('only'), r = through(A, B, C), [A2, B2, C2] = trio('only2');
  const e2 = edge(A2, B2, P);
  assert.notEqual(e2.w.addr, r.e.w.addr, 'a second honest receipt for the same task has another nonce, hence another address');
  C2.audit(e2.w.bytes);
  const c2 = C2.askOn(e2.w.addr, Q), wb2 = B2.work(c2.bytes);
  assert.notEqual(wb2.addr, r.wb.addr);
  const rr = (w) => openRaw(parseFrame(w.bytes).body, w.addr);
  assert.notEqual(rr(r.wb).inputCommit, rr(wb2).inputCommit);
});
