// chainrun.test.mjs — the chain run's legs, at small sizes: every leg's counts are exact, the oracle is held to its own
// definition, and each forgery class lands at the stage written down for it, against a C that asked for the real thing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { SEED2, NOTE_A, NOTE_B, stream, refineReference, refineContext, UP, DOWN, CLASSES, chainsOk, honestLeg, forgedLeg, flipBits, flipLeg, cannotLeg, liarLeg, LEDGER_EDITS, ledgerEdits, makeChainRun } from '../src/chainrun.mjs';
import { createLink, refineRun } from '../src/chain.mjs';
import { paramsFor, flipHex, copy, contextOf, reference, seedOf, NOTE, FORGERIES } from '../src/run.mjs';
import { LEARN, rng } from '../src/learn.mjs';
import { canon, address, seal, openReceipt, RECEIPT_V } from '../src/receipt.mjs';
import { frameDeliver, parseFrame } from '../src/wire.mjs';
import { chainOk, ZERO } from '../src/node.mjs';
import { createLedger } from '../src/chain.mjs';

const link = (n, tag) => createLink({ name: n, seedText: `${SEED2}|${n}|${tag}` });
const open = (bytes) => { const f = parseFrame(bytes), o = openReceipt(f.addr, f.body); assert.equal(o.ok, true); return o.receipt; };
const reframe = (r) => { const s = seal(r); return frameDeliver(s.addr, s.body); };
/** a chain done by hand to B's delivery, C having audited A and asked, nothing verified yet */
function made(tag = 'x', p = { seed: 3, n: 12, dim: 4, epochs: 2 }, q = { seed: 8, n: 12, dim: 3, epochs: 2 }) {
  const [A, B, C] = ['A', 'B', 'C'].map((n) => link(n, tag)), a = B.ask(p), w = A.work(a.bytes);
  B.take(w.bytes); C.audit(w.bytes);
  const up = { addr: w.addr, receipt: contextOf(a.ask, w.bytes).r() }, c = C.askOn(w.addr, q), wb = B.work(c.bytes);
  return { A, B, C, a, w, up, c, wb, down: Object.assign(refineContext(c.ask, wb.bytes, up), { upBytes: w.bytes }) };
}

test('the run\'s seed, notes and stream are fixed, and the stream is its own', () => {
  assert.equal(SEED2, 'node-weld/chain/1'); assert.equal(NOTE_A, NOTE); assert.equal(NOTE_B, 'a-private-note-of-node-b-5c8e2a91f06d');
  const h = createHash('sha256').update(`${SEED2}|honest`).digest(), want = rng(((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0);
  const s1 = stream('honest'); assert.deepEqual([s1(), s1(), s1()], [want(), want(), want()]);
  const a = stream('t'), b = stream('t'); assert.deepEqual([a(), a(), a()], [b(), b(), b()]);
  assert.notEqual(stream('t')(), stream('u')()); assert.notEqual(stream('t')(), rng(seedOf('node-weld/run/1|t'))());
});

test('refineReference is what an honest B must deliver; refineContext reads a delivery', () => {
  const m = made(), o = refineRun(m.up, m.c.ask), rc = { ask: m.c.ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  assert.deepEqual(refineReference(m.c.ask, m.up), { addr: address(rc), text: canon(rc) }); assert.equal(refineReference(m.c.ask, m.up).addr, m.wb.addr);
  const c = m.down;
  assert.deepEqual(c.ask, m.c.ask); assert.equal(c.bytes, m.wb.bytes); assert.equal(c.addr, m.wb.addr); assert.deepEqual(c.body, parseFrame(m.wb.bytes).body); assert.deepEqual(c.r(), rc); assert.notEqual(c.r(), c.r());
  assert.deepEqual(c.held.model, o.held.model); assert.equal(c.up, m.up);
  const x = c.r(); x.result.steps = 0; assert.notEqual(c.r().result.steps, 0, 'a copy, not the receipt itself');
  assert.notEqual(refineReference(m.c.ask, { ...m.up, addr: 'lt1-' + 'f'.repeat(64) }).addr, m.wb.addr);
});

test('the classes: nine against the upstream C audits, fifteen against B\'s delivery, each with its stage written down', () => {
  assert.deepEqual(UP.map((c) => [c.id, c.expect, c.where]), [['edit-resealed', 'rerun'], ['edit-stale-address', 'address'], ['wrong-address', 'address'], ['wrong-kernel', 'kernel'], ['wrong-inputs', 'inputs'], ['carries-verdict', 'schema'], ['empty-body', 'light'], ['truncated-frame', 'wire'], ['unknown-kernel', 'kernel']].map(([i, e]) => [i, e, 'up']));
  assert.deepEqual(DOWN.map((c) => [c.id, c.expect, c.where]), [['edit-resealed', 'rerun'], ['wrong-address', 'address'], ['wrong-kernel', 'bound'], ['wrong-inputs', 'inputs'], ['wrong-chain', 'rerun'], ['stale-nonce-rewritten', 'bound'], ['replay-twice', 'replay'], ['carries-verdict', 'schema'], ['carries-rows', 'schema'], ['empty-body', 'light'], ['truncated-frame', 'wire'], ['swap-upstream', 'inputs'], ['forged-upstream', 'inputs'], ['ignore-upstream', 'inputs'], ['splice-edge1', 'bound']].map(([i, e]) => [i, e, 'down']));
  assert.deepEqual(CLASSES, [...UP, ...DOWN]); assert.equal(CLASSES.length, 24);
  assert.deepEqual(CLASSES.filter((c) => c.needs).map((c) => [c.id, c.needs]), [['stale-nonce-rewritten', 'other'], ['swap-upstream', 'other']]);
  assert.deepEqual(CLASSES.filter((c) => c.first).map((c) => c.id), ['replay-twice']);
  for (const c of UP.slice(0, 8)) assert.equal(c.make, FORGERIES.find((f) => f.id === c.id).make, 'the same forgery edge one met');
});

test('the four forgeries only a chain has, built by hand, each do what they say', () => {
  const m = made('hand'), by = (id) => CLASSES.find((c) => c.where === 'down' && c.id === id), other = made('hand2', { seed: 4, n: 12, dim: 4, epochs: 2 });
  const sw = open(by('swap-upstream').make({ ...m.down, other: other.down }, 0)), o = refineRun(other.up, m.c.ask);
  assert.deepEqual(sw.ask, m.c.ask); assert.deepEqual(sw.result, o.result); assert.equal(sw.inputCommit, o.inputCommit); assert.notEqual(sw.inputCommit, m.down.r().inputCommit);
  const fu = open(by('forged-upstream').make(m.down, 0)), forged = copy(m.up.receipt);
  forged.result.testCorrect = forged.result.testCorrect === forged.result.testN ? forged.result.testN - 1 : forged.result.testCorrect + 1;
  assert.deepEqual(fu.result, refineRun({ addr: address(forged), receipt: forged }, m.c.ask).result); assert.equal(fu.inputCommit, refineRun({ addr: address(forged), receipt: forged }, m.c.ask).inputCommit);
  assert.notEqual(address(forged), m.up.addr);
  const top = { ...m.down, up: { addr: m.up.addr, receipt: { ...copy(m.up.receipt), result: { ...m.up.receipt.result, testCorrect: m.up.receipt.result.testN } } } };
  const fut = open(by('forged-upstream').make(top, 0)), lowered = copy(top.up.receipt); lowered.result.testCorrect = lowered.result.testN - 1;
  assert.equal(fut.inputCommit, refineRun({ addr: address(lowered), receipt: lowered }, m.c.ask).inputCommit, 'from the top it goes down one');
  const mid = copy(m.up.receipt); mid.result.testCorrect = 2; mid.result.testN = 12;
  assert.equal(open(by('forged-upstream').make({ ...m.down, up: { addr: m.up.addr, receipt: mid } }, 0)).inputCommit, refineRun({ addr: address({ ...mid, result: { ...mid.result, testCorrect: 3 } }), receipt: { ...mid, result: { ...mid.result, testCorrect: 3 } } }, m.c.ask).inputCommit, 'from below it goes up one');
  const ig = open(by('ignore-upstream').make(m.down, 0)), plain = LEARN.run(m.c.ask);
  assert.deepEqual(ig.result, plain.result); assert.equal(ig.inputCommit, plain.inputCommit); assert.deepEqual(ig.ask, m.c.ask);
  assert.equal(by('splice-edge1').make(m.down, 0), m.w.bytes);
  const uk = open(UP.find((c) => c.id === 'unknown-kernel').make(contextOf(m.a.ask, m.w.bytes), 0));
  assert.equal(uk.ask.kernel, 'other/1'); assert.equal(uk.ask.kernelSha, m.a.ask.kernelSha); assert.deepEqual(uk.result, m.up.receipt.result);
  for (const f of [by('swap-upstream').make({ ...m.down, other: other.down }, 0), by('ignore-upstream').make(m.down, 0)]) assert.equal(parseFrame(f).ok, true);
});

test('honest leg: every chain accepted by C\'s own re-runs, the addresses re-derived, steps counted, memory exact', () => {
  const h = honestLeg(3), A = link('A', 'honest'), B = link('B', 'honest'), C = link('C', 'honest'), ra = stream('honest|a'), rb = stream('honest|b'), addrs = [];
  let a = 0, b = 0, au = 0, ve = 0;
  for (let i = 0; i < 3; i++) {
    const ask = B.ask(paramsFor(ra)), w = A.work(ask.bytes); B.take(w.bytes);
    const x = C.audit(w.bytes), c = C.askOn(w.addr, paramsFor(rb)), wb = B.work(c.bytes), v = C.verify(wb.bytes);
    addrs.push(wb.addr); a += w.steps; b += wb.steps; au += x.steps; ve += v.steps;
  }
  assert.deepEqual(h.honest, { n: 3, take: 3, audited: 3, accepted: 3, rederived: 3, aSteps: a, bSteps: b, auditSteps: au, verifySteps: ve, digest: createHash('sha256').update(addrs.join('')).digest('hex'), first: addrs.slice(0, 3) });
  assert.equal(a, au); assert.equal(b, ve);
  assert.deepEqual(h.memoryHonest, { accepted: 3, missing: 0, extra: 0, audited: 3, auditedMissing: 0, auditedExtra: 0, chain: true });
  assert.deepEqual(h.oracle, { cases: 6, agree: 6 });
  assert.deepEqual(h.journal, C.node.journal()); assert.deepEqual(h.ledger, C.ledger.entries());
  assert.deepEqual(honestLeg(3).honest, h.honest, 'deterministic'); assert.notEqual(honestLeg(4).honest.digest, h.honest.digest); assert.deepEqual(honestLeg(0).honest.first, []);
}, { timeout: 120000 });

test('forged leg: every class, every case, rejected at the named stage by a C that asked for the real thing', () => {
  const f = forgedLeg(1);
  assert.equal(f.forged.total, 24); assert.equal(f.forged.accepted, 0); assert.equal(f.forged.classes.length, 24);
  for (const [i, row] of f.forged.classes.entries()) assert.deepEqual(row, { id: CLASSES[i].id, where: CLASSES[i].where, expect: CLASSES[i].expect, n: 1, rejected: 1, atStage: 1, accepted: 0 });
  assert.deepEqual(f.oracle, { cases: 24, agree: 24 });
  assert.deepEqual(f.memoryForged, { accepted: 1, extra: 0, forgedInMemory: 0, upAudited: 0, downAuditedExtra: 0, chain: true });
}, { timeout: 240000 });

test('forged leg: its memory report sees a forgery that gets through, and does not count the first delivery of a replay', () => {
  const pass = forgedLeg(1, [{ id: 'honest-up-passes', expect: 'none', where: 'up', make: (c) => c.bytes }, { id: 'honest-down-passes', expect: 'none', where: 'down', make: (c) => c.bytes }]);
  assert.equal(pass.forged.accepted, 2); assert.equal(pass.memoryForged.upAudited, 1, 'an upstream that audits clean is in C\'s ledger'); assert.equal(pass.memoryForged.forgedInMemory, 1); assert.equal(pass.memoryForged.extra, 1);
  assert.deepEqual(pass.oracle, { cases: 2, agree: 2 }); assert.deepEqual(pass.forged.classes.map((c) => [c.where, c.accepted, c.atStage]), [['up', 1, 0], ['down', 1, 0]]);
  const re = forgedLeg(2, CLASSES.filter((c) => c.id === 'replay-twice'));
  assert.equal(re.memoryForged.forgedInMemory, 0); assert.equal(re.memoryForged.accepted, 2); assert.equal(re.memoryForged.extra, 0); assert.equal(re.forged.classes[0].atStage, 2); assert.deepEqual(re.oracle, { cases: 2, agree: 2 });
  const two = forgedLeg(2, CLASSES.filter((c) => c.id === 'stale-nonce-rewritten' || c.id === 'wrong-address' && c.where === 'up')); assert.equal(two.forged.total, 4); assert.deepEqual(two.forged.classes.map((c) => c.n), [2, 2]);
  assert.equal(two.memoryForged.downAuditedExtra, 0, 'the second chain a class needs is an honest one, and C audited it');
  assert.deepEqual(forgedLeg(2, CLASSES.slice(0, 1)).forged, forgedLeg(2, CLASSES.slice(0, 1)).forged);
}, { timeout: 240000 });

test('flipBits flips each bit of the body once, never past maxBits, and lets only an earlier acceptance close the ask', () => {
  const seen = [], or = { cases: 0, agree: 0 }, body = Uint8Array.from([0b00000001, 0b10000000, 0]);
  const t = flipBits(body, 100, (b) => Array.from(b).join('.'), (bytes) => { seen.push(bytes); return { accept: bytes === '1.128.0' }; }, (bytes, answered) => !answered && bytes === '1.128.0', or);
  assert.equal(seen.length, 24); assert.deepEqual(seen.slice(0, 3), ['0.128.0', '3.128.0', '5.128.0']); assert.equal(seen[8], '1.129.0'); assert.equal(seen[15], '1.0.0'); assert.equal(seen[16], '1.128.1'); assert.equal(seen[23], '1.128.128');
  assert.deepEqual(body, Uint8Array.from([1, 128, 0]), 'the body itself is not touched');
  assert.deepEqual(t, { tried: 24, rejected: 24, benign: 0 }); assert.deepEqual(or, { cases: 24, agree: 24 });
  const or2 = { cases: 0, agree: 0 }, answeredSeen = [];
  const u = flipBits(Uint8Array.from([0, 0]), 100, (b) => Array.from(b).join('.'), (bytes) => ({ accept: bytes === '2.0' || bytes === '0.4' }), (bytes, answered) => { answeredSeen.push(answered); return false; }, or2);
  assert.deepEqual(u, { tried: 16, rejected: 14, benign: 2 }); assert.deepEqual(or2, { cases: 16, agree: 14 });
  assert.equal(answeredSeen[0], false); assert.equal(answeredSeen[1], false); assert.equal(answeredSeen[2], true); assert.equal(answeredSeen[8], true);
  assert.deepEqual(flipBits(body, 5, (b) => b, () => ({ accept: false }), () => false, { cases: 0, agree: 0 }), { tried: 5, rejected: 5, benign: 0 });
  assert.deepEqual(flipBits(body, 0, (b) => b, () => ({ accept: false }), () => false, { cases: 0, agree: 0 }), { tried: 0, rejected: 0, benign: 0 });
});

test('bit-flip leg: every bit of the upstream\'s body and of the delivery\'s, each rejected unless the receipt reads identical', () => {
  const l = flipLeg(6);
  assert.deepEqual(l.flips, { receipts: 2, tried: 12, rejected: 12, benign: 0, up: { tried: 6, rejected: 6, benign: 0 }, down: { tried: 6, rejected: 6, benign: 0 } }); assert.deepEqual(l.oracle, { cases: 12, agree: 12 });
}, { timeout: 120000 });

test('cannot-re-run leg: seven classes, each caught at its stage, none accepted, C restored after each case', () => {
  const c = cannotLeg(2);
  assert.deepEqual(c.cannot, { classes: [['audit-no-learn', 'kernel'], ['audit-skewed', 'kernel'], ['audit-over-cap', 'cap'], ['ask-unaudited', 'upstream'], ['verify-over-cap', 'cap'], ['verify-lost-upstream', 'kernel'], ['unasked', 'bound']].map(([id, expect]) => ({ id, expect, n: 2, rejected: 2, atStage: 2, accepted: 0 })), total: 14, accepted: 0 });
  assert.deepEqual(c.oracle, { cases: 14, agree: 14 });
}, { timeout: 240000 });

test('liar leg: an upstream made up with the right inputs and a proper address, handed to C unread by B, is refused at C\'s own re-run', () => {
  assert.deepEqual(liarLeg(4), { liar: { n: 4, accepted: 0, atStage: 4, upstreamsKept: 0 } }); assert.deepEqual(liarLeg(0), { liar: { n: 0, accepted: 0, atStage: 0, upstreamsKept: 0 } });
});

test('the five ledger edits each do what they say to a ledger, and each breaks its chain', () => {
  const l = createLedger(); for (let i = 0; i < 6; i++) l.append('audit', { addr: 'lt1-' + String(i).repeat(64), steps: i });
  const j0 = l.entries(), at = 3, run1 = (k) => { const j = copy(j0); LEDGER_EDITS[k](j, at); return j; };
  assert.equal(LEDGER_EDITS.length, 5); assert.ok(chainOk(j0));
  assert.equal(run1(0)[at].addr, flipHex(j0[at].addr)); assert.notEqual(run1(0)[at].addr, j0[at].addr);
  assert.equal(run1(1)[at].seq, j0[at].seq + 1); assert.equal(run1(2).length, j0.length - 1);
  assert.deepEqual(run1(3)[at], j0[at + 1]); assert.equal(run1(4)[at].prev, j0[at].prev === ZERO ? '1'.repeat(64) : ZERO);
  for (let k = 0; k < 5; k++) assert.equal(chainOk(run1(k)), false, 'edit ' + k);
});

test('ledger edit leg: every one of the five kinds of single edit to a ledger is caught, and the ledger is not touched', () => {
  const l = createLedger(); for (let i = 0; i < 8; i++) l.append('audit', { addr: 'lt1-' + String(i).repeat(64), steps: i });
  const e = l.entries(), before = JSON.stringify(e);
  assert.deepEqual(ledgerEdits(e, 20), { tried: 20, detected: 20 }); assert.deepEqual(ledgerEdits(e, 0), { tried: 0, detected: 0 }); assert.equal(JSON.stringify(e), before);
});

test('makeChainRun puts the legs together; it is the same bytes every time', () => {
  const o = { honest: 4, per: 1, maxBits: 4, cannot: 1, liars: 2, edits: 5, classes: [UP[0], DOWN[0]] }, r = makeChainRun(o);
  assert.deepEqual(Object.keys(r), ['v', 'seed', 'honest', 'forged', 'flips', 'cannot', 'liar', 'oracle', 'memory']); assert.equal(r.v, 'node-weld-chain-run/1'); assert.equal(r.seed, SEED2);
  assert.equal(r.honest.n, 4); assert.equal(r.forged.total, 2); assert.equal(r.flips.tried, 8); assert.equal(r.cannot.total, 7); assert.deepEqual(r.liar, { n: 2, accepted: 0, atStage: 2, upstreamsKept: 0 });
  assert.deepEqual(r.oracle, { cases: 8 + 2 + 8 + 7, agree: 8 + 2 + 8 + 7 });
  assert.deepEqual(r.memory, { accepted: 4, missing: 0, extra: 0, audited: 4, auditedMissing: 0, auditedExtra: 0, chain: true, forgedInMemory: 0, forgedExtra: 0, upAudited: 0, downAuditedExtra: 0, forgedChain: true, edits: { tried: 10, detected: 10 } });
  assert.equal(r.honest.digest, honestLeg(4).honest.digest);
  assert.equal(makeChainRun({ ...o, classes: undefined, per: 0, honest: 4, maxBits: 0, cannot: 0, liars: 0, edits: 0 }).forged.classes.length, 24, 'with no classes named it runs all twenty-four');
}, { timeout: 480000 });

test('chainsOk is true only when every journal and every ledger chains', () => {
  const ok = { node: { chainOk: () => true }, ledger: { chainOk: () => true } }, nodeBad = { node: { chainOk: () => false }, ledger: { chainOk: () => true } }, ledgerBad = { node: { chainOk: () => true }, ledger: { chainOk: () => false } };
  assert.equal(chainsOk([ok, ok]), true); assert.equal(chainsOk([]), true); assert.equal(chainsOk([ok, nodeBad]), false); assert.equal(chainsOk([ledgerBad, ok]), false); assert.equal(chainsOk([nodeBad, ledgerBad]), false);
  assert.equal(chainsOk([link('A', 'x'), link('B', 'x')]), true);
});
