// chainrun.mjs — the sealed chain run's in-process legs: the honest chains, the forged chains (against the upstream C
// audits and against B's delivery), the bit flips, what C cannot re-run, the liars, C's memory. The three-real-processes
// leg is made by scripts/threeproc.mjs and joined to this record by scripts/run2.mjs. Everything is deterministic from
// SEED2, so the run can be made again from nothing and must come out as the same bytes.
//
// Every case is held to an ORACLE that does not use C's audit() or verify(): C accepts if and only if the bytes are the
// exact bytes an honest re-derivation gives (A's receipt for B's ask; B's refine/1 receipt for C's ask, on that upstream).
import { LEARN, rng, draw } from './learn.mjs';
import { canon, seal, address, RECEIPT_V } from './receipt.mjs';
import { frameDeliver, parseFrame } from './wire.mjs';
import { chainOk } from './node.mjs';
import { createLink, refineRun } from './chain.mjs';
import { seedOf, paramsFor, flipHex, copy, reference, oracle, contextOf, FORGERIES, EDITS, editLeg, NOTE } from './run.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';
import { ascii } from './receipt.mjs';

export const SEED2 = 'node-weld/chain/1';
export const NOTE_A = NOTE;
export const NOTE_B = 'a-private-note-of-node-b-5c8e2a91f06d';
export const stream = (text) => rng(seedOf(`${SEED2}|${text}`));
const reframe = (obj, addr) => { const s = seal(obj); return frameDeliver(addr ?? s.addr, s.body); };
const links = (tag) => ['A', 'B', 'C'].map((n) => createLink({ name: n, seedText: `${SEED2}|${n}|${tag}`, note: n === 'A' ? NOTE_A : n === 'B' ? NOTE_B : '' }));
/** true when every link's journal and every link's ledger is an unbroken hash chain */
export const chainsOk = (ls) => ls.every((n) => n.node.chainOk() && n.ledger.chainOk());
const tally = () => ({ cases: 0, agree: 0 });
const judged = (t, got, want) => { t.cases++; if (got === want) t.agree++; };

/** what an honest B's delivery for this ask, on this upstream { addr, receipt }, must carry, byte for byte */
export function refineReference(ask, up) {
  const o = refineRun(up, ask), receipt = { ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  return { addr: address(receipt), text: canon(receipt) };
}
/** an honest delivery of refine/1, done; the pieces a forger starts from (what contextOf is for edge one) */
export function refineContext(ask, bytes, up) {
  const f = parseFrame(bytes), o = refineRun(up, ask), receipt = { ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  return { ask, bytes, addr: f.addr, body: f.body, r: () => copy(receipt), held: o.held, up };
}

/** edge one: B asks A, A works, B re-runs and accepts. `up` is what A's delivery is, as an upstream; `ref` is its honest address */
export function edgeOne(A, B, r, lo = 3, hi = 8) {
  const a = B.ask(paramsFor(r, lo, hi)), w = A.work(a.bytes), take = B.take(w.bytes), up = contextOf(a.ask, w.bytes);
  return { a, w, take, up, ref: reference(a.ask), upstream: { addr: reference(a.ask).addr, receipt: up.r() } };
}
/** edge two: C asks B for refine/1 on the upstream C has audited; B works */
function edgeTwo(B, C, e, r) {
  const c = C.askOn(e.upstream.addr, paramsFor(r)), wb = B.work(c.bytes);
  return { c, wb, down: refineContext(c.ask, wb.bytes, e.upstream), ref: refineReference(c.ask, e.upstream) };
}
/** a chain up to B's delivery: C has audited A's delivery before it asks, and has not yet verified B's */
export function chainTo(A, B, C, ra, rb) {
  const e = edgeOne(A, B, ra), au = C.audit(e.w.bytes);
  return { e, au, ...edgeTwo(B, C, e, rb) };
}
/** a whole honest chain, C's verdict on B's delivery included */
function chain(A, B, C, ra, rb) {
  const k = chainTo(A, B, C, ra, rb);
  return { ...k, v: C.verify(k.wb.bytes) };
}

// forgeries against the upstream receipt C audits: the same forgeries edge one met, and the stage of the audit that catches each
const pick = (id) => FORGERIES.find((f) => f.id === id);
export const UP = [
  ['edit-resealed', 'rerun'], ['edit-stale-address', 'address'], ['wrong-address', 'address'], ['wrong-kernel', 'kernel'], ['wrong-inputs', 'inputs'],
  ['carries-verdict', 'schema'], ['empty-body', 'light'], ['truncated-frame', 'wire'],
].map(([id, expect]) => ({ id, expect, where: 'up', make: pick(id).make })).concat([
  { id: 'unknown-kernel', expect: 'kernel', where: 'up', make: (c) => { const r = c.r(); r.ask.kernel = 'other/1'; return reframe(r); } },
]);
const over = (c, up) => { const r = c.r(), o = refineRun(up, c.ask); r.result = o.result; r.inputCommit = o.inputCommit; return reframe(r); };
// forgeries against B's delivery of refine/1: edge one's, then the four only a chain has
export const DOWN = ['edit-resealed', 'wrong-address', 'wrong-kernel', 'wrong-inputs', 'wrong-chain', 'stale-nonce-rewritten', 'replay-twice', 'carries-verdict', 'carries-rows', 'empty-body', 'truncated-frame']
  .map((id) => ({ ...pick(id), where: 'down' })).concat([
    { id: 'swap-upstream', expect: 'inputs', needs: 'other', where: 'down', make: (c) => over(c, c.other.up) },
    { id: 'forged-upstream', expect: 'inputs', where: 'down', make: (c) => { const r = copy(c.up.receipt); r.result.testCorrect = r.result.testCorrect === r.result.testN ? r.result.testN - 1 : r.result.testCorrect + 1; return over(c, { addr: address(r), receipt: r }); } },
    { id: 'ignore-upstream', expect: 'inputs', where: 'down', make: (c) => { const r = c.r(), o = LEARN.run(c.ask); r.result = o.result; r.inputCommit = o.inputCommit; return reframe(r); } },
    { id: 'splice-edge1', expect: 'bound', where: 'down', make: (c) => c.upBytes },
  ]);
export const CLASSES = [...UP, ...DOWN];

/** the honest battery: A works, B accepts, C audits A and accepts B's work; every address follows from the seed */
export function honestLeg(count = 100) {
  const [A, B, C] = links('honest'), ra = stream('honest|a'), rb = stream('honest|b'), or = tally(), addrs = [], ups = [];
  let take = 0, audited = 0, accepted = 0, same = 0, aSteps = 0, bSteps = 0, auditSteps = 0, verifySteps = 0;
  for (let i = 0; i < count; i++) {
    const k = chain(A, B, C, ra, rb);
    judged(or, k.au.accept, oracle(k.e.ref, k.e.w.bytes));
    judged(or, k.v.accept, oracle(k.ref, k.wb.bytes));
    addrs.push(k.wb.addr); ups.push(k.e.w.addr);
    if (k.e.take.accept) take++;
    if (k.au.accept) { audited++; auditSteps += k.au.steps; aSteps += k.e.w.steps; }
    if (k.v.accept) { accepted++; verifySteps += k.v.steps; bSteps += k.wb.steps; if (k.v.addr === k.ref.addr) same++; }
  }
  const got = C.accepted(), aud = C.audited();
  return {
    honest: { n: count, take, audited, accepted, rederived: same, aSteps, bSteps, auditSteps, verifySteps, digest: hex(sha256(ascii(addrs.join('')))), first: addrs.slice(0, 3) },
    memoryHonest: {
      accepted: got.length, missing: addrs.filter((x) => !got.includes(x)).length, extra: got.filter((x) => !addrs.includes(x)).length,
      audited: aud.length, auditedMissing: ups.filter((x) => !aud.includes(x)).length, auditedExtra: aud.filter((x) => !ups.includes(x)).length,
      chain: chainsOk([A, B, C]),
    },
    journal: C.node.journal(), ledger: C.ledger.entries(), oracle: or,
  };
}

/** the forged battery: every class, `per` cases each. The upstream classes meet one C (which must audit nothing); the delivery classes another */
export function forgedLeg(per = 20, classes = CLASSES) {
  const [A, B, Cup] = links('forged|up'), [, , Cdown] = links('forged|down'), or = tally(), forgedAddrs = new Set(), firsts = [], honestUps = new Set(), rows = [];
  let accepted = 0, total = 0;
  for (const cls of classes) {
    const r = stream(`forged|${cls.where}|${cls.id}`), rb = stream(`forged|${cls.where}|${cls.id}|b`), row = { id: cls.id, where: cls.where, expect: cls.expect, n: per, rejected: 0, atStage: 0, accepted: 0 };
    for (let i = 0; i < per; i++) {
      let bytes, v, want;
      if (cls.where === 'up') {
        const e = edgeOne(A, B, r);
        bytes = cls.make(e.up, i); v = Cup.audit(bytes); want = oracle(e.ref, bytes);
      } else {
        const k = chainTo(A, B, Cdown, r, rb), c = k.down;
        honestUps.add(k.e.w.addr);
        c.upBytes = k.e.w.bytes;
        if (cls.needs === 'other') { const o = chainTo(A, B, Cdown, r, rb); c.other = o.down; honestUps.add(o.e.w.addr); }
        if (cls.first) { const f = Cdown.verify(c.bytes); if (f.accept) firsts.push(c.addr); }
        bytes = cls.make(c, i); v = Cdown.verify(bytes); want = oracle(k.ref, bytes, { open: cls.open ?? true });
      }
      const f = parseFrame(bytes);
      if (f.ok && f.kind === 'deliver' && !cls.first) forgedAddrs.add(f.addr);
      judged(or, v.accept, want);
      total++;
      if (v.accept) { accepted++; row.accepted++; } else { row.rejected++; if (v.stage === cls.expect) row.atStage++; }
    }
    rows.push(row);
  }
  const got = Cdown.accepted(), aud = Cdown.audited();
  return {
    forged: { classes: rows, total, accepted },
    memoryForged: {
      accepted: got.length, extra: got.filter((x) => !firsts.includes(x)).length, forgedInMemory: got.filter((x) => forgedAddrs.has(x)).length,
      upAudited: Cup.audited().length, downAuditedExtra: aud.filter((x) => !honestUps.has(x)).length, chain: chainsOk([Cup, Cdown]),
    },
    oracle: or,
  };
}

/** every bit of `body` flipped one at a time, each flipped frame judged by verdictOf against wantOf (told whether an earlier flip was already accepted) */
export function flipBits(body, maxBits, bytesOf, verdictOf, wantOf, or) {
  const t = { tried: 0, rejected: 0, benign: 0 };
  let answered = false;
  for (let bit = 0; bit < Math.min(body.length * 8, maxBits); bit++) {
    const b = Uint8Array.from(body);
    b[bit >> 3] ^= 1 << (bit & 7);
    const bytes = bytesOf(b), v = verdictOf(bytes);
    judged(or, v.accept, wantOf(bytes, answered));
    t.tried++;
    if (v.accept) { t.benign++; answered = true; } else t.rejected++;
  }
  return t;
}

/** every bit of the wire body of one upstream receipt (flipped, then audited) and of one delivery (flipped, then verified) */
export function flipLeg(maxBits = Infinity) {
  const [A, B, C] = links('flips'), r = stream('flips'), or = tally(), k = chainTo(A, B, C, r, r), e = k.e;
  const up = flipBits(e.up.body, maxBits, (b) => frameDeliver(e.up.addr, b), (bytes) => C.audit(bytes), (bytes) => oracle(e.ref, bytes), or);
  const down = flipBits(k.down.body, maxBits, (b) => frameDeliver(k.down.addr, b), (bytes) => C.verify(bytes), (bytes, answered) => oracle(k.ref, bytes, { open: !answered }), or);
  return { flips: { receipts: 2, tried: up.tried + down.tried, rejected: up.rejected + down.rejected, benign: up.benign + down.benign, up, down }, oracle: or };
}

/** what C cannot re-run: no learn/1, another learn/1, an upstream over its cap, an upstream it never audited, a delivery over its cap, an upstream it has lost, a task it never asked */
export function cannotLeg(per = 10) {
  const [A, B, C] = links('cannot'), [, , Cother] = links('cannot|other'), or = tally(), rows = [], learn = C.kernels[LEARN.name];
  const cap = () => { C.node.policy.cap = 10; return () => { C.node.policy.cap = 4096; }; };
  const cases = [
    ['audit-no-learn', 'kernel', (e) => { delete C.kernels[LEARN.name]; const v = C.audit(e.w.bytes); C.kernels[LEARN.name] = learn; return v; }],
    ['audit-skewed', 'kernel', (e) => { C.kernels[LEARN.name] = { ...LEARN, sha: flipHex(LEARN.sha) }; const v = C.audit(e.w.bytes); C.kernels[LEARN.name] = learn; return v; }],
    ['audit-over-cap', 'cap', (e) => { const undo = cap(), v = C.audit(e.w.bytes); undo(); return v; }],
    ['ask-unaudited', 'upstream', (e, r) => { const a = C.askOn(e.upstream.addr, paramsFor(r)); return { accept: a.ok, stage: a.why }; }],
    ['verify-over-cap', 'cap', (e, r) => { C.audit(e.w.bytes); const t = edgeTwo(B, C, e, r), undo = cap(), v = C.verify(t.wb.bytes); undo(); return v; }],
    ['verify-lost-upstream', 'kernel', (e, r) => { C.audit(e.w.bytes); const t = edgeTwo(B, C, e, r), lost = C.ups[e.upstream.addr]; delete C.ups[e.upstream.addr]; const v = C.verify(t.wb.bytes); C.ups[e.upstream.addr] = lost; return v; }],
    ['unasked', 'bound', (e, r) => { Cother.audit(e.w.bytes); const t = edgeTwo(B, Cother, e, r); return C.verify(t.wb.bytes); }],
  ];
  let total = 0, accepted = 0;
  for (const [id, expect, attempt] of cases) {
    const r = stream(`cannot|${id}`), row = { id, expect, n: per, rejected: 0, atStage: 0, accepted: 0 };
    for (let i = 0; i < per; i++) {
      const v = attempt(edgeOne(A, B, r), r);
      judged(or, v.accept, false);
      total++;
      if (v.accept) { accepted++; row.accepted++; } else { row.rejected++; if (v.stage === expect) row.atStage++; }
    }
    rows.push(row);
  }
  return { cannot: { classes: rows, total, accepted }, oracle: or };
}

/** an upstream made up by an A that approves everything, sealed properly and handed straight to C by a B that never re-ran it */
export function liarLeg(count = 20) {
  const [, B, C] = links('liar'), r = stream('liar'), q = stream('liar|lies');
  let accepted = 0, atStage = 0;
  for (let i = 0; i < count; i++) {
    const a = B.ask(paramsFor(r)).ask, real = LEARN.run(a);
    const lie = { ...real.result, testCorrect: a.n, chain: hex(sha256(ascii(`lie${q()}`))), modelCommit: hex(sha256(ascii(`lie${q()}`))) };
    const v = C.audit(reframe({ ask: a, inputCommit: real.inputCommit, result: lie, v: RECEIPT_V }));
    if (v.accept) accepted++; else if (v.stage === 'rerun') atStage++;
  }
  return { liar: { n: count, accepted, atStage, upstreamsKept: C.audited().length } };
}

// single edits to C's ledger: its entries carry an address where the journal's carry a nonce
export const LEDGER_EDITS = [(j, at) => { j[at].addr = flipHex(j[at].addr); }, ...EDITS.slice(1)];
export function ledgerEdits(ledger, count = 20) {
  const r = stream('edits|ledger');
  let detected = 0;
  for (let i = 0; i < count; i++) {
    const j = copy(ledger);
    LEDGER_EDITS[i % LEDGER_EDITS.length](j, draw(r, 1, j.length - 2));
    if (!chainOk(j)) detected++;
  }
  return { tried: count, detected };
}

export function makeChainRun({ honest = 100, per = 20, maxBits = Infinity, cannot = 10, liars = 20, edits = 20, classes = CLASSES } = {}) {
  const h = honestLeg(honest), f = forgedLeg(per, classes), fl = flipLeg(maxBits), c = cannotLeg(cannot), l = liarLeg(liars);
  const legs = [h.oracle, f.oracle, fl.oracle, c.oracle], j = editLeg(h.journal, edits), g = ledgerEdits(h.ledger, edits);
  return {
    v: 'node-weld-chain-run/1', seed: SEED2,
    honest: h.honest, forged: f.forged, flips: fl.flips, cannot: c.cannot, liar: l.liar,
    oracle: { cases: legs.reduce((s, x) => s + x.cases, 0), agree: legs.reduce((s, x) => s + x.agree, 0) },
    memory: { ...h.memoryHonest, forgedInMemory: f.memoryForged.forgedInMemory, forgedExtra: f.memoryForged.extra, upAudited: f.memoryForged.upAudited, downAuditedExtra: f.memoryForged.downAuditedExtra, forgedChain: f.memoryForged.chain, edits: { tried: j.tried + g.tried, detected: j.detected + g.detected } },
  };
}
