// node.test.mjs — a node: its memory, its asks, its work, and every stage of its gate, each reached by a frame built
// to be caught there and nowhere earlier.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createNode, chainOk, memoryStore, ZERO, DEFAULT_CAP } from '../src/node.mjs';
import { LEARN, run, rowsText } from '../src/learn.mjs';
import { canon, seal, address, RECEIPT_V, ascii } from '../src/receipt.mjs';
import { frameAsk, frameDeliver, parseFrame, toHex, fromHex } from '../src/wire.mjs';
import { encode } from '../vendor/light/codec.mjs';

const P = { seed: 11, n: 12, dim: 3, epochs: 2 };
const pair = (opts = {}) => { const A = createNode({ name: 'A', seedText: 'a', note: 'a-private-note-0123456789', ...opts.a }), B = createNode({ name: 'B', seedText: 'b', ...opts.b }); return { A, B }; };
const honest = (A, B, p = P) => { const a = B.ask(p), w = A.work(a.bytes); return { a, w }; };
const receiptOf = (frame) => { const f = parseFrame(frame); return JSON.parse(String.fromCharCode(...require_decode(f.body))); };
import { decode } from '../vendor/light/codec.mjs';
const require_decode = (body) => decode(body, null, {}).bytes;
const reframe = (r, addr) => { const s = seal(r); return frameDeliver(addr ?? s.addr, s.body); };
const edit = (frame, f, addr) => { const r = receiptOf(frame); f(r); return reframe(r, addr); };
const stages = (B) => B.journal().filter((e) => e.kind === 'reject').map((e) => e.stage);

test('chainOk: every entry carries its place, the hash before it and its own hash; any edit breaks it', () => {
  const { A, B } = pair(), { w } = honest(A, B);
  B.verify(w.bytes);
  const j = B.journal();
  assert.equal(j.length, 3); assert.deepEqual(j.map((e) => e.kind), ['genesis', 'ask', 'accept']);
  assert.ok(chainOk(j)); assert.ok(chainOk([])); assert.equal(j[0].prev, ZERO); assert.equal(j[1].prev, j[0].h); assert.equal(j[0].seq, 0); assert.equal(j[1].seq, 1);
  const { h, ...rest } = j[0]; assert.equal(h, createHash('sha256').update(canon(rest)).digest('hex'));
  const copy = () => JSON.parse(JSON.stringify(j));
  const bad = (f) => { const x = copy(); f(x); return chainOk(x); };
  assert.equal(bad((x) => { x[1].nonce = '0'.repeat(32); }), false); assert.equal(bad((x) => { x[1].seq = 5; }), false); assert.equal(bad((x) => { x[1].prev = ZERO; }), false); assert.equal(bad((x) => { x[1].h = ZERO; }), false);
  assert.equal(bad((x) => { x.splice(1, 1); }), false); assert.equal(bad((x) => { [x[1], x[2]] = [x[2], x[1]]; }), false); assert.equal(bad((x) => { x[0].name = 'C'; }), false); assert.equal(bad((x) => { delete x[1].h; }), false);
  assert.equal(bad((x) => { x[1].extra = 1.5; x[1].h = 'x'; }), false); assert.equal(bad((x) => { x[0] = null; }), false); assert.equal(bad((x) => { x[2].steps = 0; }), false);
  // an entry whose own hash is right for what it says, but which says the wrong place or the wrong predecessor
  const rehash = (e) => { const { h, ...rest } = e; return { ...rest, h: createHash('sha256').update(canon(rest)).digest('hex') }; };
  const seqOff = copy(); seqOff[2] = rehash({ ...seqOff[2], seq: 7 }); assert.equal(chainOk(seqOff), false);
  const prevOff = copy(); prevOff[2] = rehash({ ...prevOff[2], prev: ZERO }); assert.equal(chainOk(prevOff), false);
  const both = copy(); both[2] = rehash(both[2]); assert.equal(chainOk(both), true, 'rehashing an honest entry changes nothing');
  for (const nope of [null, undefined, 'x', {}, 5]) assert.equal(chainOk(nope), false);
  assert.equal(chainOk(j.slice(0, 2)), true, 'a journal cut short is still a chain (what is cut is gone, not forged)');
  assert.equal(chainOk(j.slice(1)), false, 'but it cannot start in the middle');
});

test('a node starts with a genesis entry, and keeps nothing outside itself unless it is given a store', () => {
  const n = createNode({ name: 'A', note: 'a-private-note-0123456789' }), j = n.journal();
  assert.equal(j.length, 1); assert.equal(j[0].kind, 'genesis'); assert.equal(j[0].name, 'A'); assert.equal(j[0].kernelSha, LEARN.sha); assert.equal(j[0].note, 'a-private-note-0123456789');
  assert.equal(n.name, 'A'); assert.deepEqual(n.policy, { cap: DEFAULT_CAP }); assert.equal(DEFAULT_CAP, 4096); assert.deepEqual(Object.keys(n.kernels), ['learn/1']); assert.equal(n.kernels['learn/1'], LEARN);
  assert.deepEqual(n.accepted(), []); assert.ok(n.chainOk());
  n.journal().pop(); assert.equal(n.journal().length, 1, 'journal() is a copy');
  assert.equal(createNode({ name: 'C', cap: 10 }).policy.cap, 10);
  assert.notEqual(createNode({ name: 'X' }).kernels, createNode({ name: 'X' }).kernels, 'each node has its own registry');
  assert.equal(createNode({ name: 'N' }).journal()[0].note, '');
  assert.throws(() => createNode(), /not canonical/, 'a node needs a plain name');
});

test('memory and data survive a restart through a store; a damaged journal is refused, not read', () => {
  const store = memoryStore(), saved = [];
  const spy = { load: (k) => store.load(k), save: (k, v) => { saved.push(k); store.save(k, v); } };
  const A = createNode({ name: 'A', seedText: 'a', store: spy }), B = createNode({ name: 'B', seedText: 'b' });
  const { a, w } = honest(A, B);
  assert.ok(saved.includes('journal') && saved.includes('held'));
  const again = createNode({ name: 'A', seedText: 'a', store });
  assert.deepEqual(again.journal(), A.journal()); assert.deepEqual(Object.keys(again.held), [w.addr]); assert.deepEqual(again.held[w.addr].model, run(a.ask).held.model);
  assert.equal(again.held[w.addr].rows, rowsText(run(a.ask).held.rows)); assert.equal(again.held[w.addr].nonce, a.ask.nonce);
  const next = createNode({ name: 'B', seedText: 'b', store: memoryStore() });
  const store2 = memoryStore(); const B1 = createNode({ name: 'B', seedText: 'b', store: store2 }); const n1 = B1.ask(P).ask.nonce;
  const B2 = createNode({ name: 'B', seedText: 'b', store: store2 }); assert.notEqual(B2.ask(P).ask.nonce, n1, 'a restarted node does not reuse a nonce'); assert.equal(B2.journal().length, 3);
  assert.equal(next.journal().length, 1);
  const bad = memoryStore(); bad.save('journal', [{ seq: 0, prev: ZERO, kind: 'genesis', h: 'f'.repeat(64) }]);
  assert.throws(() => createNode({ name: 'X', store: bad }), /memory damaged/);
  const empty = memoryStore(); empty.save('journal', []); assert.equal(createNode({ name: 'X', store: empty }).journal().length, 1);
  assert.equal(memoryStore().load('nothing'), undefined);
  const m = memoryStore(); const v = { a: [1] }; m.save('k', v); v.a.push(2); assert.deepEqual(m.load('k'), { a: [1] }, 'a store keeps a copy');
});

test('ask: a recipe in a frame, with a nonce of its own; a node says no to what it cannot or will not ask', () => {
  const B = createNode({ name: 'B', seedText: 'b' }), r = B.ask(P);
  assert.equal(r.ok, true); assert.deepEqual(Object.keys(r.ask).sort(), ['dim', 'epochs', 'kernel', 'kernelSha', 'n', 'nonce', 'seed']);
  assert.deepEqual({ ...r.ask, nonce: 0 }, { ...P, kernel: 'learn/1', kernelSha: LEARN.sha, nonce: 0 }); assert.match(r.ask.nonce, /^[0-9a-f]{32}$/);
  assert.equal(r.ask.nonce, createHash('sha256').update('b|ask|0').digest('hex').slice(0, 32));
  assert.deepEqual(r.bytes, frameAsk(r.ask)); assert.equal(B.journal().at(-1).kind, 'ask'); assert.equal(B.journal().at(-1).nonce, r.ask.nonce); assert.deepEqual(B.journal().at(-1).ask, r.ask);
  const r2 = B.ask(P); assert.equal(r2.ask.nonce, createHash('sha256').update('b|ask|1').digest('hex').slice(0, 32));
  assert.equal(createNode({ name: 'B', seedText: 'b' }).ask(P).ask.nonce, r.ask.nonce, 'the same node history gives the same nonce'); assert.notEqual(createNode({ name: 'B', seedText: 'c' }).ask(P).ask.nonce, r.ask.nonce);
  assert.equal(createNode({ name: 'Q' }).ask(P).ask.nonce, createHash('sha256').update('Q|ask|0').digest('hex').slice(0, 32), 'seedText defaults to the name');
  const n = B.journal().length;
  assert.deepEqual(B.ask({ ...P, kernel: 'nope/1' }), { ok: false, why: 'kernel' }); assert.deepEqual(B.ask({ ...P, n: 3 }), { ok: false, why: 'invalid' }); assert.deepEqual(B.ask({ ...P, seed: 1.5 }), { ok: false, why: 'invalid' });
  assert.deepEqual(B.ask({ seed: 1, n: 512, dim: 16, epochs: 16 }), { ok: false, why: 'cap' }); assert.deepEqual(B.ask(), { ok: false, why: 'invalid' });
  assert.equal(B.journal().length, n, 'a refused ask leaves no entry');
  const edge = createNode({ name: 'E', cap: 4 * 3 * 2 * 1 }); assert.equal(edge.ask({ seed: 1, n: 4, dim: 3, epochs: 2 }).ok, true);
  assert.equal(createNode({ name: 'E', cap: 23 }).ask({ seed: 1, n: 4, dim: 3, epochs: 2 }).why, 'cap');
  assert.equal(B.ask({ ...P, kernel: 'learn/1' }).ok, true);
});

test('work: A runs the ask twice, seals the receipt, keeps the rows and weights, and puts only the address and receipt on the wire', () => {
  const { A, B } = pair(), a = B.ask(P), w = A.work(a.bytes), o = run(a.ask);
  assert.equal(w.ok, true); assert.equal(w.steps, o.result.steps);
  const f = parseFrame(w.bytes); assert.equal(f.kind, 'deliver'); assert.equal(f.addr, w.addr);
  const rc = { ask: a.ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V }; assert.equal(w.addr, address(rc)); assert.deepEqual(w.bytes, reframe(rc));
  assert.deepEqual(Object.keys(A.held), [w.addr]); assert.deepEqual(A.held[w.addr], { nonce: a.ask.nonce, rows: rowsText(o.held.rows), model: o.held.model });
  const last = A.journal().at(-1); assert.deepEqual({ ...last, seq: 0, prev: 0, h: 0 }, { seq: 0, prev: 0, kind: 'sealed', nonce: a.ask.nonce, addr: w.addr, steps: o.result.steps, h: 0 });
  const wire = String.fromCharCode(...w.bytes) + String.fromCharCode(...require_decode(f.body));
  assert.ok(!wire.includes(JSON.stringify(o.held.model)) && !wire.includes(rowsText(o.held.rows)) && !wire.includes('a-private-note'));
  assert.ok(A.chainOk());
});

test('work: A says no, and journals the no — to a frame that is not an ask, an ask that is not well formed, a kernel it does not have, work over its cap, work that does not repeat', () => {
  const { A, B } = pair(), a = B.ask(P), no = (bytes, why) => { const r = A.work(bytes), e = A.journal().at(-1); assert.deepEqual(r, { ok: false, why }); assert.equal(e.kind, 'refuse'); assert.equal(e.why, why); return e; };
  assert.equal(no(new Uint8Array(3), 'wire').nonce, ''); no(frameDeliver('lt1-' + 'a'.repeat(64), Uint8Array.of(1)), 'wire');
  const txt = (t) => { const o = new Uint8Array(5 + t.length); o.set([0x4e, 0x57, 0x52, 0x31, 1]); o.set(ascii(t), 5); return o; };
  no(txt('{"a": 1}'), 'invalid'); no(txt('{{'), 'invalid'); no(txt(canon({ ...a.ask, extra: 1 })), 'invalid'); no(txt(canon({ ...a.ask, n: 3 })), 'invalid');
  assert.equal(no(txt(canon({ ...a.ask, kernel: 'other/1' })), 'kernel').nonce, a.ask.nonce); assert.equal(no(txt(canon({ ...a.ask, kernelSha: 'f'.repeat(64) })), 'kernel').nonce, a.ask.nonce);
  const small = createNode({ name: 'S', cap: 10 }); assert.deepEqual(small.work(a.bytes), { ok: false, why: 'cap' }); assert.equal(small.journal().at(-1).nonce, a.ask.nonce);
  const k = LEARN, flaky = { ...k, run: (t) => { const o = run(t); calls++; return { ...o, result: { ...o.result, steps: o.result.steps + calls } }; } }; let calls = 0;
  const odd = createNode({ name: 'O', kernels: { 'learn/1': flaky } }); assert.deepEqual(odd.work(a.bytes), { ok: false, why: 'unstable' }); assert.equal(odd.journal().at(-1).nonce, a.ask.nonce);
  let c2 = 0; const flaky2 = { ...k, run: (t) => { const o = run(t); return { ...o, inputCommit: o.inputCommit.slice(0, 63) + (c2++ % 2) }; } };
  assert.deepEqual(createNode({ name: 'O2', kernels: { 'learn/1': flaky2 } }).work(a.bytes), { ok: false, why: 'unstable' });
  assert.equal(A.work(a.bytes).ok, true, 'and then it says yes to a good ask'); assert.equal(Object.keys(A.held).length, 1);
  const edge = createNode({ name: 'E', cap: 4 * 3 * 2 }); const t = createNode({ name: 'T', seedText: 't' }).ask({ seed: 1, n: 4, dim: 3, epochs: 2 }); assert.equal(edge.work(t.bytes).ok, true);
  assert.equal(createNode({ name: 'E', cap: 23 }).work(t.bytes).why, 'cap');
});

test('verify: B accepts what its own re-run reproduces, once; the accept is the only thing that enters its memory as proven', () => {
  const { A, B } = pair(), { a, w } = honest(A, B);
  const v = B.verify(w.bytes); assert.deepEqual(v, { accept: true, addr: w.addr, steps: w.steps });
  assert.deepEqual(B.accepted(), [w.addr]); const e = B.journal().at(-1); assert.equal(e.kind, 'accept'); assert.equal(e.nonce, a.ask.nonce); assert.equal(e.addr, w.addr); assert.equal(e.steps, w.steps);
  assert.deepEqual(B.verify(w.bytes), { accept: false, stage: 'replay', why: 'this ask is already answered' }); assert.deepEqual(B.accepted(), [w.addr]);
  assert.ok(B.chainOk());
});

test('verify: every stage of the gate refuses, in its place, and a refusal leaves the ask open and B\'s accepted list as it was', () => {
  const { A, B } = pair(), { a, w } = honest(A, B), good = w.bytes, why = (frame) => B.verify(frame);
  const at = (frame, stage) => { const r = why(frame); assert.equal(r.accept, false); assert.equal(r.stage, stage, JSON.stringify(r)); assert.equal(typeof r.why, 'string'); return r; };
  at(new Uint8Array(3), 'wire'); at(a.bytes, 'wire'); at(good.slice(0, good.length - 1), 'wire');
  at(frameDeliver(w.addr, new Uint8Array(0)), 'light'); at(frameDeliver(w.addr, Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8)), 'light');
  at(reframe({ attested: 1, verdict: 'valid' }), 'schema'); at(edit(good, (r) => { r.verdict = 'accept'; }), 'schema'); at(edit(good, (r) => { r.rows = [[1, 2]]; }), 'schema');
  at(frameDeliver('lt1-' + '0'.repeat(64), parseFrame(good).body), 'address'); at(edit(good, (r) => { r.result.steps += 1; }, w.addr), 'address');
  at(edit(good, (r) => { r.ask.nonce = '0'.repeat(32); }), 'bound'); at(edit(good, (r) => { r.ask.seed += 1; }), 'bound'); at(edit(good, (r) => { r.ask.kernelSha = 'f'.repeat(64); }), 'bound');
  at(edit(good, (r) => { r.inputCommit = 'f'.repeat(64); }), 'inputs'); at(edit(good, (r) => { r.result.testCorrect = (r.result.testCorrect + 1) % (r.result.testN + 1); }), 'rerun');
  at(edit(good, (r) => { r.result.chain = 'f'.repeat(64); }), 'rerun'); at(edit(good, (r) => { r.result.modelCommit = 'f'.repeat(64); }), 'rerun'); at(edit(good, (r) => { r.result.steps += 1; }), 'rerun');
  assert.deepEqual(stages(B), ['wire', 'wire', 'wire', 'light', 'light', 'schema', 'schema', 'schema', 'address', 'address', 'bound', 'bound', 'bound', 'inputs', 'rerun', 'rerun', 'rerun', 'rerun']);
  assert.deepEqual(B.accepted(), []); assert.equal(B.verify(good).accept, true, 'the ask stayed open, and the honest receipt is accepted after all those refusals');
  const rej = B.journal().find((e) => e.stage === 'address'); assert.deepEqual(Object.keys(rej).sort(), ['addr', 'h', 'kind', 'nonce', 'prev', 'seq', 'stage']); assert.equal(rej.nonce, '');
  const rr = B.journal().find((e) => e.stage === 'rerun'); assert.equal(rr.nonce, a.ask.nonce); assert.match(rr.addr, /^lt1-/);
  const bd = B.journal().filter((e) => e.stage === 'bound'); assert.equal(bd[0].nonce, '0'.repeat(32));
  assert.ok(B.chainOk());
});

test('verify: B cannot re-run what its own kernel does not give — withdrawn, another version, over its own cap — whatever A says', () => {
  const run3 = () => { const { A, B } = pair(); const { w } = honest(A, B); return { A, B, w }; };
  let x = run3(); delete x.B.kernels['learn/1']; assert.deepEqual({ ...x.B.verify(x.w.bytes), why: 0 }, { accept: false, stage: 'kernel', why: 0 });
  x = run3(); x.B.kernels['learn/1'] = { ...LEARN, sha: '1'.repeat(64) }; assert.equal(x.B.verify(x.w.bytes).stage, 'kernel');
  x = run3(); x.B.policy.cap = 10; assert.equal(x.B.verify(x.w.bytes).stage, 'cap');
  x = run3(); x.B.policy.cap = 12 * 3 * 2; assert.equal(x.B.verify(x.w.bytes).accept, true, 'a cap equal to the cost is enough');
  x = run3(); x.B.policy.cap = 12 * 3 * 2 - 1; assert.equal(x.B.verify(x.w.bytes).stage, 'cap');
  x = run3(); x.B.kernels['learn/1'] = { ...LEARN, run: (t) => { const o = run(t); return { ...o, result: { ...o.result, chain: '2'.repeat(64) } }; } }; assert.equal(x.B.verify(x.w.bytes).stage, 'rerun', 'a node that computes something else rejects an honest receipt: its own re-run decides');
  x = run3(); x.B.kernels['learn/1'] = { ...LEARN, run: (t) => ({ ...run(t), inputCommit: '3'.repeat(64) }) }; assert.equal(x.B.verify(x.w.bytes).stage, 'inputs');
});

test('verify: a receipt for an ask another node made is not B\'s to accept, and a receipt cannot be moved from one ask to another', () => {
  const { A, B } = pair(), C = createNode({ name: 'C', seedText: 'c' }), mine = B.ask(P), theirs = C.ask({ ...P, seed: 99 });
  const wc = A.work(theirs.bytes), wm = A.work(mine.bytes);
  assert.equal(B.verify(wc.bytes).stage, 'bound');
  const moved = edit(wm.bytes, (r) => { r.ask.nonce = theirs.ask.nonce; }); assert.equal(C.verify(moved).stage, 'bound', 'nonce moved, the ask no longer matches');
  const other = B.ask({ ...P, seed: P.seed + 1 }), wo = A.work(other.bytes), swapped = edit(wo.bytes, (r) => { r.ask = { ...mine.ask }; }); assert.equal(B.verify(swapped).stage, 'inputs');
  assert.equal(B.verify(wm.bytes).accept, true); assert.equal(B.verify(wo.bytes).accept, true);
});

test('handle: the same three acts and the accepted list, as JSON, for a node in its own process', () => {
  const A = createNode({ name: 'A', seedText: 'a' }), B = createNode({ name: 'B', seedText: 'b' });
  const a = B.handle({ cmd: 'ask', params: P }); assert.equal(a.ok, true); assert.deepEqual(fromHex(a.frame), frameAsk(a.ask)); assert.deepEqual(Object.keys(a).sort(), ['ask', 'frame', 'ok']);
  const w = A.handle({ cmd: 'work', frame: a.frame }); assert.equal(w.ok, true); assert.deepEqual(Object.keys(w).sort(), ['addr', 'frame', 'ok', 'steps']); assert.match(w.addr, /^lt1-/);
  assert.deepEqual(B.handle({ cmd: 'verify', frame: w.frame }), { accept: true, addr: w.addr, steps: w.steps }); assert.deepEqual(B.handle({ cmd: 'accepted' }), { ok: true, accepted: [w.addr] });
  assert.deepEqual(B.handle({ cmd: 'ask', params: { ...P, n: 1 } }), { ok: false, why: 'invalid' }); assert.deepEqual(A.handle({ cmd: 'work', frame: 'zz' }), { ok: false, why: 'wire' });
  assert.equal(B.handle({ cmd: 'verify', frame: 'zz' }).stage, 'wire'); assert.equal(B.handle({ cmd: 'verify' }).stage, 'wire');
  for (const bad of [null, undefined, 5, 'ask', [], {}, { cmd: 'nope' }, { cmd: 'quit' }]) assert.deepEqual(B.handle(bad), { ok: false, why: 'command' });
});
