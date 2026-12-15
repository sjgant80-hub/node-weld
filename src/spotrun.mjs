// spotrun.mjs — the sealed spot-check run (round two of W8), in one process with every frame kept. Legs: the honest asks
// (cost and completeness), the sixteen forgery classes of the first edge on spot-check receipts, three kinds of forged
// trace at three sizes, a single wrong leaf, work too small to pay, and what the wire carried. Everything is
// deterministic from SEED3, so the run can be made again from nothing and must come out as the same bytes.
import { LEARN, rng, draw, rows, le } from './learn.mjs';
import { canon, seal, address, BIG } from './receipt.mjs';
import { frameDeliver, parseFrame, makeTap, needlesFor, scan, view } from './wire.mjs';
import { createNode } from './node.mjs';
import { seedOf, flipHex, copy, oracle, FORGERIES } from './run.mjs';
import { TRACE, createSpotter, traceOf, seal2, receiptOf, openingFor, frameOpening, parseSpot, plainOps, leaves, chunks, commitW, ruleOf, runLeaf, meter, K } from './spot.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';
import { ascii } from './receipt.mjs';

export const SEED3 = 'node-weld/spot/1';
export const stream = (text) => rng(seedOf(`${SEED3}|${text}`));
export const SIZES = Object.freeze({ big: { n: [384, 512], dim: [12, 16], epochs: [8, 12] }, tamper: { n: 256, dim: 8, epochs: 6 }, forged: { n: 128, dim: 6, epochs: 3 }, small: { n: 64, dim: 4, epochs: 2 }, wire: { n: [256, 384], dim: [8, 12], epochs: [4, 6] } });
export const paramsOf = (r, s) => ({ seed: draw(r, 0, BIG), n: Array.isArray(s.n) ? draw(r, ...s.n) : s.n, dim: Array.isArray(s.dim) ? draw(r, ...s.dim) : s.dim, epochs: Array.isArray(s.epochs) ? draw(r, ...s.epochs) : s.epochs });
const tally = () => ({ cases: 0, agree: 0 });
const judged = (t, got, want) => { t.cases++; if (got === want) t.agree++; };
const reframe = (obj, addr) => { const s = seal(obj); return frameDeliver(addr ?? s.addr, s.body); };

/** what an honest A's spot-check delivery for this ask carries, byte for byte */
export function reference(ask) { const rc = receiptOf(ask, traceOf(ask)); return { addr: address(rc), text: canon(rc) }; }
/** an honest delivery, done; the pieces a forger starts from. `tr` is A's trace and keeps A's side of the opening */
export function contextOf(ask, bytes) {
  const f = parseFrame(bytes), tr = traceOf(ask), rc = receiptOf(ask, tr);
  return { ask, bytes, addr: f.addr, body: f.body, r: () => copy(rc), held: { rows: rows(ask), model: tr.w }, tr };
}
/** A's answer to B's challenge, from this trace, whatever address the receipt now carries */
export const provideFrom = (ask, tr) => (cf) => { const p = parseSpot(cf); return frameOpening(p.addr, openingFor(ask, tr, p.value)); };

/** a node that does the work and can answer for it: work(askBytes) seals, provide(challenge) opens */
export function createProver(name, seedText, note = '') {
  const node = createNode({ name, seedText, note, cap: 1 << 20, kernels: { [TRACE.name]: TRACE } }), traces = new Map();
  return {
    node, traces,
    work(bytes) {
      const w = node.work(bytes);
      if (w.ok) { const a = JSON.parse(parseFrame(bytes).text); traces.set(w.addr, { ask: a, tr: traceOf(a) }); }
      return w;
    },
    provide(cf) { const p = parseSpot(cf), h = p.ok ? traces.get(p.addr) : undefined; return h ? frameOpening(p.addr, openingFor(h.ask, h.tr, p.value)) : new Uint8Array(0); },
  };
}

/** two results are the same work when they agree in everything but the chain field (the tree's root is not learn/1's epoch chain) */
export const sameWork = (a, b) => canon({ ...a, chain: '' }) === canon({ ...b, chain: '' });
/** the honest battery: A works, B spot-checks; cost in ops, and the same result as learn/1's */
export function honestLeg(count = 100, size = SIZES.big, tag = 'honest') {
  const A = createProver('A', `${SEED3}|A|${tag}`), B = createSpotter({ seedText: `${SEED3}|B|${tag}` }), r = stream(tag), addrs = [], or = tally();
  let accepted = 0, same = 0, checkOps = 0, doOps = 0, aOps = 0, maxPermille = 0, minPermille = Infinity, revealed = 0;
  for (let i = 0; i < count; i++) {
    const a = B.ask(paramsOf(r, size)), w = A.work(a.bytes), v = B.check(w.bytes, A.provide), pl = plainOps(a.ask), lr = LEARN.run(a.ask).result, tr = A.traces.get(w.addr).tr;
    judged(or, v.accept, oracle(reference(a.ask), w.bytes));
    addrs.push(w.addr);
    if (v.accept) { accepted++; checkOps += v.ops; revealed += v.revealed; }
    doOps += pl; aOps += tr.ops;
    const permille = Math.round((1000 * v.ops) / pl);
    maxPermille = Math.max(maxPermille, permille); minPermille = Math.min(minPermille, permille);
    if (sameWork(tr.result, lr)) same++;
  }
  return { honest: { n: count, accepted, sameAsLearn: same, checkOps, doOps, aOps, maxPermille, minPermille: count ? minPermille : 0, revealed, k: K, digest: hex(sha256(ascii(addrs.join('')))), first: addrs.slice(0, 3) }, oracle: or };
}

// the stage each of the first edge's forgery classes is caught at, once the re-run is a spot check
export const SPOT_STAGES = Object.freeze({ 'edit-resealed': 'spot', 'edit-stale-address': 'address', 'unasked-task': 'bound', 'swap-relabelled': 'inputs', 'stale-nonce-rewritten': 'bound', 'replay-twice': 'replay', 'wrong-address': 'address', 'wrong-kernel': 'bound', 'wrong-model': 'spot', 'wrong-inputs': 'inputs', 'wrong-chain': 'spot', 'assertion-only': 'schema', 'carries-verdict': 'schema', 'carries-rows': 'schema', 'empty-body': 'light', 'truncated-frame': 'wire' });

/** the sixteen classes, `per` cases each, against one B that spot-checks */
export function forgedLeg(per = 20, classes = FORGERIES) {
  const A = createProver('A', `${SEED3}|A|forged`), B = createSpotter({ seedText: `${SEED3}|B|forged` }), C = createSpotter({ seedText: `${SEED3}|C|forged` }), or = tally(), rows_ = [];
  const delivered = (asker, p) => { const a = asker.ask(p), w = A.work(a.bytes); return contextOf(a.ask, w.bytes); };
  let accepted = 0, total = 0;
  for (const cls of classes) {
    const r = stream(`forged|${cls.id}`), row = { id: cls.id, expect: SPOT_STAGES[cls.id], n: per, rejected: 0, atStage: 0, accepted: 0 };
    for (let i = 0; i < per; i++) {
      const p = paramsOf(r, SIZES.forged), c = delivered(B, p);
      if (cls.needs === 'other') c.other = delivered(B, { ...p, seed: p.seed ^ 1 });
      if (cls.needs === 'stranger') c.stranger = delivered(C, paramsOf(r, SIZES.forged));
      if (cls.first) B.check(c.bytes, provideFrom(c.ask, c.tr));
      const bytes = cls.make(c, i), v = B.check(bytes, provideFrom(c.ask, c.tr));
      judged(or, v.accept, oracle(reference(c.ask), bytes, { open: cls.open ?? true }));
      total++;
      if (v.accept) { accepted++; row.accepted++; } else { row.rejected++; if (v.stage === row.expect) row.atStage++; }
    }
    rows_.push(row);
  }
  return { forged: { classes: rows_, total, accepted }, oracle: or };
}

// ---- forged traces: leaf records [{ w, hw, sums }] changed in the leaves of S
export const TAMPER = ['diverge', 'inflate', 'splice'];
export function sample(r, L, t) {
  const pool = Array.from({ length: L }, (_, i) => i), out = [];
  for (let i = 0; i < t; i++) { const at = draw(r, i, L - 1); [pool[i], pool[at]] = [pool[at], pool[i]]; out.push(pool[i]); }
  return new Set(out);
}
export function forgedRecs(kind, t, base, other, S) {
  if (kind === 'inflate') return base.recs.map((x, j) => (S.has(j) ? { ...x, sums: [x.sums[0] + 1, ...x.sums.slice(1)] } : x));
  if (kind === 'splice') return base.recs.map((x, j) => (S.has(j) ? other.recs[j] : x));
  const m = meter(), rule = ruleOf(t, m), out = [];
  let w = new Array(t.dim).fill(0);
  for (let j = 0; j < leaves(t); j++) {
    const o = runLeaf(t, rule, j, w, m);
    if (S.has(j)) o.w[0] += 1;
    w = o.w;
    out.push({ w, hw: commitW(w, m), sums: o.sums });
  }
  return out;
}
/** B asks, a forger who has committed to these leaf records answers: did B accept, and was it really a forgery */
export function forgeTrial(B, t, recs, honestResult) {
  const a = B.ask(t), tr = seal2(a.ask, recs), rc = receiptOf(a.ask, tr), s = seal(rc), v = B.check(frameDeliver(s.addr, s.body), provideFrom(a.ask, tr));
  return { accept: v.accept, forged: canon(tr.result) !== canon(honestResult) };
}
/** the t wrong leaves of a forged trace; a trace that goes wrong and carries on must go wrong somewhere in the training */
export function wrongLeaves(r, kind, size, t) {
  const L = leaves(size), training = size.epochs * chunks(size);
  let S = sample(r, L, t);
  while (kind === 'diverge' && ![...S].some((j) => j < training)) S = sample(r, L, t);
  return S;
}
/** one cell: `trials` forged traces of `kind` with t of the L leaves wrong, made on ten tasks taken in turn */
export function tamperCell(kind, t, trials, tag, size = SIZES.tamper) {
  const B = createSpotter({ seedText: `${SEED3}|B|${tag}` }), r = stream(tag), L = leaves(size);
  const pool = Array.from({ length: 10 }, () => { const p = paramsOf(r, size); return { p, base: traceOf(p), other: traceOf({ ...p, seed: p.seed ^ 1 }) }; });
  let accepted = 0, forged = 0;
  for (let i = 0; i < trials; i++) {
    const { p, base, other } = pool[i % 10];
    const S = wrongLeaves(r, kind, size, t);
    const x = forgeTrial(B, p, forgedRecs(kind, p, base, other, S), base.result);
    if (x.accept) accepted++;
    if (x.forged) forged++;
  }
  return { kind, t, L, k: K, trials, accepted, forged };
}
export function tamperLeg(trials = 300, ts = [4, 7, 14]) {
  return { tamper: { cells: TAMPER.flatMap((kind) => ts.map((t) => tamperCell(kind, t, trials, `tamper|${kind}|${t}`))) } };
}
/** one wrong leaf of 28: how often is it caught */
export function oneLeafLeg(trials = 600) {
  const c = tamperCell('inflate', 1, trials, 'oneleaf');
  return { oneLeaf: { trials, detected: trials - c.accepted, L: c.L, k: c.k, forged: c.forged } };
}
/** work too small to pay: B checks every leaf, and it costs more than the re-run */
export function smallLeg(count = 20) {
  const A = createProver('A', `${SEED3}|A|small`), B = createSpotter({ seedText: `${SEED3}|B|small` }), r = stream('small');
  let accepted = 0, checkOps = 0, doOps = 0, L = 0;
  for (let i = 0; i < count; i++) {
    const a = B.ask(paramsOf(r, SIZES.small)), w = A.work(a.bytes), v = B.check(w.bytes, A.provide);
    if (v.accept) accepted++;
    checkOps += v.ops; doOps += plainOps(a.ask); L = leaves(a.ask);
  }
  return { small: { n: count, accepted, L, checkOps, doOps } };
}

/** what the wire carried: every state of the trace and every row, looked for in every frame */
export const MIN_STATE = 12;   // the shortest thing worth looking for: the same as wire.mjs's MIN_NEEDLE
export function stateNeedles(w) {
  return [['state-json', ascii(canon(w))], ['state-bytes', le(w)], ['state-hex', ascii(hex(le(w)))]].filter(([, b]) => b.length >= MIN_STATE).map(([name, bytes]) => ({ name, bytes }));
}
/** a frame as the scanner reads it: a delivery with its LIGHT body opened as well, any other frame as it is */
export const hayOf = (b) => (parseFrame(b).kind === 'deliver' ? view(b) : b);
/** the distinct model states B was shown: the one entering each sampled leaf after the first */
export const shownStates = (tr, idxs) => new Set(idxs.filter((j) => j > 0).map((j) => canon(tr.recs[j - 1].w)));
export function wireLeg(count = 20) {
  const A = createProver('A', `${SEED3}|A|wire`), B = createSpotter({ seedText: `${SEED3}|B|wire` }), r = stream('wire');
  let asks = 0, revealed = 0, seenRevealed = 0, missedRevealed = 0, seenUnrevealed = 0, rowHits = 0, bytes = 0, distinctMax = 0;
  for (let i = 0; i < count; i++) {
    const tap = makeTap(), a = B.ask(paramsOf(r, SIZES.wire)), w = A.work(a.bytes);
    tap.push('B>A', a.bytes); tap.push('A>B', w.bytes);
    const v = B.check(w.bytes, A.provide, (from, b) => tap.push(from, b)), tr = A.traces.get(w.addr).tr, frames = tap.frames.map((f) => f.bytes);
    const hay = frames.map(hayOf), seenIn = (needles) => hay.some((h) => scan(h, needles).length > 0), shown = shownStates(tr, v.idxs);
    for (const j of new Set(tr.recs.map((x) => canon(x.w)))) {
      const state = JSON.parse(j), hit = seenIn(stateNeedles(state));
      if (shown.has(j)) { if (hit) seenRevealed++; else missedRevealed++; } else if (hit) seenUnrevealed++;
    }
    rowHits += seenIn(needlesFor({ rows: rows(a.ask), model: [] }, '').filter((n) => n.name.startsWith('rows'))) ? 1 : 0;
    asks++; revealed += shown.size; distinctMax = Math.max(distinctMax, shown.size); bytes += frames.reduce((s, f) => s + f.length, 0);
  }
  return { wire: { asks, k: K, revealed, distinctMax, seenRevealed, missedRevealed, seenUnrevealed, rowHits, bytes } };
}

export function makeSpotRun({ honest = 100, per = 20, trials = 300, one = 600, small = 20, wire = 20, classes = FORGERIES, ts = [4, 7, 14], size = SIZES.big } = {}) {
  const h = honestLeg(honest, size), f = forgedLeg(per, classes), t = tamperLeg(trials, ts), o = oneLeafLeg(one), s = smallLeg(small), w = wireLeg(wire);
  return {
    v: 'node-weld-spot-run/1', seed: SEED3,
    honest: h.honest, forged: f.forged, ...t, ...o, ...s, ...w,
    oracle: { cases: h.oracle.cases + f.oracle.cases, agree: h.oracle.agree + f.oracle.agree },
  };
}
