// run.mjs — the sealed run's in-process legs: the honest battery, the forged battery, the bit flips, the receipts B
// cannot re-run, the liar, B's memory. The two-real-processes leg is made by scripts/twoproc.mjs and joined to this
// record by scripts/run.mjs. Everything here is deterministic from SEED (nonces, sizes, every forgery), so the run can
// be made again from nothing and must come out as the same bytes.
//
// Each case is held to an ORACLE that does not use the node's verify(): B accepts if and only if the delivered frame
// carries the exact address and the exact receipt bytes an honest re-derivation of B's ask gives, and B can re-run it.
import { LEARN, rng, draw, rowsText, le } from './learn.mjs';
import { canon, ascii, seal, address, RECEIPT_V, BIG } from './receipt.mjs';
import { frameDeliver, parseFrame } from './wire.mjs';
import { createNode, chainOk, ZERO } from './node.mjs';
import { encode, decode } from '../vendor/light/codec.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const SEED = 'node-weld/run/1';
export const NOTE = 'a-private-note-of-node-a-7f3a9c2e1d4b';

export const seedOf = (text) => { const h = sha256(ascii(text)); return ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0; };
export const streamOf = (text) => rng(seedOf(`${SEED}|${text}`));
export const paramsFor = (r, dimLo = 3, dimHi = 8) => ({ seed: draw(r, 0, BIG), n: draw(r, 16, 64), dim: draw(r, dimLo, dimHi), epochs: draw(r, 2, 5) });
export const flipHex = (s) => s.slice(0, -1) + (parseInt(s.slice(-1), 16) ^ 1).toString(16);
export const copy = (x) => JSON.parse(JSON.stringify(x));
const reframe = (obj, addr) => { const s = seal(obj); return frameDeliver(addr ?? s.addr, s.body); };

/** what an honest A's delivery for this ask must carry, byte for byte */
export function reference(ask) {
  const o = LEARN.run(ask), receipt = { ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  return { addr: address(receipt), text: canon(receipt) };
}
/** the verdict from first principles: accept iff B asked it, has not had it answered, can re-run it, and the bytes are the honest bytes */
export function oracle(ref, bytes, { open = true, canRerun = true } = {}) {
  if (!open || !canRerun) return false;
  const f = parseFrame(bytes);
  if (f.kind !== 'deliver' || f.addr !== ref.addr) return false;
  const d = decode(f.body, null, { max: 4096 });
  return d.ok && String.fromCharCode(...d.bytes) === ref.text;
}

const tally = () => ({ cases: 0, agree: 0 });
const judged = (t, got, want) => { t.cases++; if (got === want) t.agree++; };

/** an honest ask, done and delivered; the pieces a forger starts from */
export function contextOf(ask, bytes) {
  const f = parseFrame(bytes), o = LEARN.run(ask), receipt = { ask, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V };
  return { ask, bytes, addr: f.addr, body: f.body, r: () => copy(receipt), held: o.held };
}
function delivered(B, A, p) { const a = B.ask(p); return contextOf(a.ask, A.work(a.bytes).bytes); }

/** a frame that leaks, for testing the scanner: an honest delivery whose LIGHT body also carries the rows, the weights in every shape, and a private note */
export function leakyFrame(c, note) {
  const extra = [rowsText(c.held.rows), canon(c.held.model), hex(le(c.held.model)), note].map(ascii);
  const text = ascii(canon(c.r())), bytes = [text, ...extra, le(c.held.model), ascii(canon(c.held.rows.train.map((x) => [...x.x, x.y])))];
  const all = new Uint8Array(bytes.reduce((s, b) => s + b.length, 0));
  bytes.reduce((at, b) => { all.set(b, at); return at + b.length; }, 0);
  return frameDeliver(c.addr, encode(all, null).bytes);
}

export const FORGERIES = [
  { id: 'edit-resealed', expect: 'rerun', make: (c) => { const r = c.r(); r.result.testCorrect = r.result.testCorrect === r.result.testN ? r.result.testN - 1 : r.result.testCorrect + 1; return reframe(r); } },
  { id: 'edit-stale-address', expect: 'address', make: (c) => { const r = c.r(); r.result.steps += 1; return reframe(r, c.addr); } },
  { id: 'unasked-task', expect: 'bound', needs: 'stranger', open: false, make: (c) => c.stranger.bytes },
  { id: 'swap-relabelled', expect: 'inputs', needs: 'other', make: (c) => { const r = c.other.r(); r.ask = c.r().ask; return reframe(r); } },
  { id: 'stale-nonce-rewritten', expect: 'bound', needs: 'other', make: (c) => { const r = c.other.r(); r.ask.nonce = c.ask.nonce; return reframe(r); } },
  { id: 'replay-twice', expect: 'replay', open: false, first: true, make: (c) => c.bytes },
  { id: 'wrong-address', expect: 'address', make: (c) => frameDeliver(flipHex(c.addr), c.body) },
  { id: 'wrong-kernel', expect: 'bound', make: (c) => { const r = c.r(); r.ask.kernelSha = flipHex(r.ask.kernelSha); return reframe(r); } },
  { id: 'wrong-model', expect: 'rerun', make: (c) => { const r = c.r(); r.result.modelCommit = flipHex(r.result.modelCommit); return reframe(r); } },
  { id: 'wrong-inputs', expect: 'inputs', make: (c) => { const r = c.r(); r.inputCommit = flipHex(r.inputCommit); return reframe(r); } },
  { id: 'wrong-chain', expect: 'rerun', make: (c) => { const r = c.r(); r.result.chain = flipHex(r.result.chain); return reframe(r); } },
  { id: 'assertion-only', expect: 'schema', make: () => reframe({ attested: 1, verdict: 'valid' }) },
  { id: 'carries-verdict', expect: 'schema', make: (c) => { const r = c.r(); r.verdict = 'accept'; return reframe(r); } },
  { id: 'carries-rows', expect: 'schema', make: (c) => { const r = c.r(); r.rows = c.held.rows.train.map((x) => [...x.x, x.y]); r.model = c.held.model; return reframe(r); } },
  { id: 'empty-body', expect: 'light', make: (c) => frameDeliver(c.addr, new Uint8Array(0)) },
  { id: 'truncated-frame', expect: 'wire', make: (c, i) => c.bytes.slice(0, c.bytes.length - 1 - (i % 7)) },
];

/** the honest battery: A does the work, B re-runs it. B's journal is returned with the record. */
export function honestLeg(count = 200) {
  const A = createNode({ name: 'A', seedText: `${SEED}|A|honest`, note: NOTE }), B = createNode({ name: 'B', seedText: `${SEED}|B|honest` }), r = streamOf('honest'), or = tally();
  const addrs = [];
  let accept = 0, same = 0, aSteps = 0, bSteps = 0;
  for (let i = 0; i < count; i++) {
    const a = B.ask(paramsFor(r)), w = A.work(a.bytes), want = oracle(reference(a.ask), w.bytes), v = B.verify(w.bytes);
    judged(or, v.accept, want);
    addrs.push(w.addr);
    if (v.accept) { accept++; if (v.addr === w.addr) same++; aSteps += w.steps; bSteps += v.steps; }
  }
  const got = B.accepted();
  return {
    honest: { n: count, accepted: accept, rederived: same, aSteps, bSteps, digest: hex(sha256(ascii(addrs.join('')))), first: addrs.slice(0, 3) },
    memoryHonest: { accepted: got.length, missing: addrs.filter((x) => !got.includes(x)).length, extra: got.filter((x) => !addrs.includes(x)).length, chain: [A, B].every((n) => n.chainOk()) },
    journal: B.journal(), oracle: or,
  };
}

/** the forged battery: every class, `per` cases each, against one B */
export function forgedLeg(per = 20, classes = FORGERIES) {
  const A = createNode({ name: 'A', seedText: `${SEED}|A|forged`, note: NOTE }), B = createNode({ name: 'B', seedText: `${SEED}|B|forged` }), C = createNode({ name: 'C', seedText: `${SEED}|C|forged` });
  const or = tally(), forgedAddrs = new Set(), firsts = [], rows = [];
  let accepted = 0, total = 0;
  for (const cls of classes) {
    const r = streamOf(`forged|${cls.id}`), row = { id: cls.id, expect: cls.expect, n: per, rejected: 0, atStage: 0, accepted: 0 };
    for (let i = 0; i < per; i++) {
      const p = paramsFor(r), c = delivered(B, A, p);
      if (cls.needs === 'other') c.other = delivered(B, A, { ...p, seed: p.seed ^ 1 });
      if (cls.needs === 'stranger') c.stranger = delivered(C, A, paramsFor(r));
      if (cls.first) { const v = B.verify(c.bytes); if (v.accept) firsts.push(c.addr); }
      const bytes = cls.make(c, i), f = parseFrame(bytes), v = B.verify(bytes);
      if (f.ok && f.kind === 'deliver' && !cls.first) forgedAddrs.add(f.addr);
      judged(or, v.accept, oracle(reference(c.ask), bytes, { open: cls.open ?? true }));
      total++;
      if (v.accept) { accepted++; row.accepted++; } else { row.rejected++; if (v.stage === cls.expect) row.atStage++; }
    }
    rows.push(row);
  }
  const got = B.accepted();
  return {
    forged: { classes: rows, total, accepted },
    memoryForged: { accepted: got.length, extra: got.filter((x) => !firsts.includes(x)).length, forgedInMemory: got.filter((x) => forgedAddrs.has(x)).length, chain: B.chainOk() },
    oracle: or,
  };
}

/** every bit of the wire body of `receipts` honest deliveries, flipped one at a time */
export function flipLeg(receipts = 2, maxBits = Infinity) {
  const A = createNode({ name: 'A', seedText: `${SEED}|A|flips` }), B = createNode({ name: 'B', seedText: `${SEED}|B|flips` }), r = streamOf('flips'), or = tally();
  let tried = 0, rejected = 0, benign = 0;
  for (let k = 0; k < receipts; k++) {
    const c = delivered(B, A, paramsFor(r, 3, 4)), ref = reference(c.ask);
    let answered = false;
    for (let bit = 0; bit < Math.min(c.body.length * 8, maxBits); bit++) {
      const body = Uint8Array.from(c.body);
      body[bit >> 3] ^= 1 << (bit & 7);
      const bytes = frameDeliver(c.addr, body), want = oracle(ref, bytes, { open: !answered }), v = B.verify(bytes);
      judged(or, v.accept, want);
      tried++;
      if (v.accept) { benign++; answered = true; } else rejected++;
    }
  }
  return { flips: { receipts, tried, rejected, benign }, oracle: or };
}

/** receipts B cannot re-run: its kernel withdrawn, its kernel another version, the work over its own cap, a task it never asked */
export function cannotLeg(per = 10) {
  const A = createNode({ name: 'A', seedText: `${SEED}|A|cannot` }), B = createNode({ name: 'B', seedText: `${SEED}|B|cannot` }), C = createNode({ name: 'C', seedText: `${SEED}|C|cannot` });
  const or = tally(), rows = [], withdrawn = B.kernels[LEARN.name];
  const cases = [
    ['kernel-withdrawn', 'kernel', () => { delete B.kernels[LEARN.name]; return () => { B.kernels[LEARN.name] = withdrawn; }; }],
    ['kernel-skewed', 'kernel', () => { B.kernels[LEARN.name] = { ...LEARN, sha: flipHex(LEARN.sha) }; return () => { B.kernels[LEARN.name] = withdrawn; }; }],
    ['over-cap', 'cap', () => { B.policy.cap = 10; return () => { B.policy.cap = 4096; }; }],
    ['unasked', 'bound', () => () => {}],
  ];
  let total = 0, accepted = 0;
  for (const [id, expect, spoil] of cases) {
    const r = streamOf(`cannot|${id}`), row = { id, expect, n: per, rejected: 0, atStage: 0, accepted: 0 };
    for (let i = 0; i < per; i++) {
      const c = id === 'unasked' ? delivered(C, A, paramsFor(r)) : delivered(B, A, paramsFor(r)), undo = spoil(), v = B.verify(c.bytes);
      undo();
      judged(or, v.accept, oracle(reference(c.ask), c.bytes, { canRerun: false }));
      total++;
      if (v.accept) { accepted++; row.accepted++; } else { row.rejected++; if (v.stage === expect) row.atStage++; }
    }
    rows.push(row);
  }
  return { cannot: { classes: rows, total, accepted }, oracle: or };
}

/** an A that approves everything: it knows the inputs, makes up the result, seals it properly, and claims it is fine */
export function liarLeg(count = 20) {
  const B = createNode({ name: 'B', seedText: `${SEED}|B|liar` }), r = streamOf('liar'), q = streamOf('liar|lies');
  let accepted = 0, atStage = 0;
  for (let i = 0; i < count; i++) {
    const a = B.ask(paramsFor(r)).ask, real = LEARN.run(a);
    const lie = { ...real.result, testCorrect: a.n, chain: hex(sha256(ascii(`lie${q()}`))), modelCommit: hex(sha256(ascii(`lie${q()}`))) };
    const v = B.verify(reframe({ ask: a, inputCommit: real.inputCommit, result: lie, v: RECEIPT_V }));
    if (v.accept) accepted++; else if (v.stage === 'rerun') atStage++;
  }
  return { liar: { n: count, accepted, atStage } };
}

/** the five single edits to a journal, at entry `at`: a changed field, a changed place, a missing entry, two entries swapped, a changed predecessor */
export const EDITS = [
  (j, at) => { j[at].nonce = flipHex(j[at].nonce); },
  (j, at) => { j[at].seq += 1; },
  (j, at) => { j.splice(at, 1); },
  (j, at) => { [j[at], j[at + 1]] = [j[at + 1], j[at]]; },
  (j, at) => { j[at].prev = j[at].prev === ZERO ? '1'.repeat(64) : ZERO; },
];

/** single edits to B's journal: each one must break the chain */
export function editLeg(journal, count = 20) {
  const r = streamOf('edits');
  let detected = 0;
  for (let i = 0; i < count; i++) {
    const j = copy(journal);
    EDITS[i % EDITS.length](j, draw(r, 1, j.length - 2));
    if (!chainOk(j)) detected++;
  }
  return { tried: count, detected };
}

export function makeRun({ honest = 200, per = 20, flipReceipts = 2, maxBits = Infinity, cannot = 10, liars = 20, edits = 20 } = {}) {
  const h = honestLeg(honest), f = forgedLeg(per), fl = flipLeg(flipReceipts, maxBits), c = cannotLeg(cannot), l = liarLeg(liars);
  const legs = [h.oracle, f.oracle, fl.oracle, c.oracle];
  return {
    v: 'node-weld-run/1', seed: SEED,
    honest: h.honest, forged: f.forged, flips: fl.flips, cannot: c.cannot, liar: l.liar,
    oracle: { cases: legs.reduce((s, x) => s + x.cases, 0), agree: legs.reduce((s, x) => s + x.agree, 0) },
    memory: { ...h.memoryHonest, forgedInMemory: f.memoryForged.forgedInMemory, forgedExtra: f.memoryForged.extra, forgedChain: f.memoryForged.chain, edits: editLeg(h.journal, edits) },
  };
}
