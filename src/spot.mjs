// spot.mjs — round two of W8: check a trace, do not re-run it. A does the work as a sequence of LEAVES (the training run
// in chunks of 64 rows, one chunk per epoch, then the test rows in chunks of 64). Each leaf records the model after it
// (by hash) and its own sums. The leaves are folded into a Merkle sum tree; the root is the receipt's `chain`, and the
// totals it commits to are the receipt's totals. B draws k leaves from its own secret and A's root, and for each one takes
// the model that entered the leaf, regenerates that chunk's rows from the public ask, recomputes the leaf and requires
// it to be the very leaf the root commits to. B does the work of k leaves, not of all of them. It is a spot check, not a
// proof: if t of the L leaves are wrong, B accepts with probability at most (1 − t/L)^k.
//
//   TRACE                the kernel, as a node registers it (the full honest work, for the node that does the work)
//   traceOf(t)           A's side: the leaves, the tree, the result; and what A spent (ops)
//   openingFor(t, tr, i) A's answer to a challenge: the sampled leaves, their predecessors and their paths
//   spotCheck(...)       B's side: the check of an opening against a receipt, and what it cost (ops)
//   createSpotter(...)   B: asks, runs the first nine gates of the first edge, draws, checks, remembers
//
// Cost is counted in ops: one for each multiply-add, one for each draw that makes a row, 64 for each SHA-256 compression.
import { LEARN, le } from './learn.mjs';
import { ascii, openReceipt, canon, RECEIPT_V } from './receipt.mjs';
import { parseFrame } from './wire.mjs';
import { createNode } from './node.mjs';
import { createLedger } from './chain.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const KERNEL = 'trace/1';
export const CHUNK = 64;
export const K = 8;
export const MAX_OPEN = 1 << 18;
export const chunks = (t) => Math.ceil(t.n / CHUNK);
export const leaves = (t) => (t.epochs + 1) * chunks(t);
const INT = 2147483647;
const comp = (len) => Math.ceil((len + 9) / 64);
const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
const dot = (w, x) => w.reduce((s, v, i) => s + v * x[i], 0);
const add = (a, b) => a.map((v, i) => v + b[i]);
export const meter = () => ({ ops: 0 });

/** SHA-256 of a string, counted */
function H(m, s) { m.ops += 64 * comp(s.length); return hex(sha256(ascii(s))); }
/** the hash a leaf's model goes by: the same as the receipt's modelCommit */
export function commitW(w, m) { const b = cat(ascii('weights|'), le(w)); m.ops += 64 * comp(b.length); return hex(sha256(b)); }
export const leafHash = (j, hw, sums, m) => H(m, `trace/1|leaf|${j}|${hw}|${sums.join(',')}`);
export const nodeHash = (sums, hl, hr, m) => H(m, `trace/1|node|${sums.join(',')}|${hl}|${hr}`);
export const inputCommitOf = (t, m) => H(m, `trace/1|inputs|${t.seed}|${t.n}|${t.dim}|${t.epochs}`);

// the generator of learn.mjs, read at any position: its state after m draws is seed + m·c (mod 2^32)
export function drawAt(seed, m) {
  const a = (seed + Math.imul(m, 0x6d2b79f5)) >>> 0;
  let t = Math.imul(a ^ (a >>> 15), 1 | a);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return (t ^ (t >>> 14)) >>> 0;
}
const pick = (seed, m, lo, hi) => lo + (drawAt(seed, m) % (hi - lo + 1));
export function ruleOf(t, m) { m.ops += t.dim; return Array.from({ length: t.dim }, (_, p) => pick(t.seed, p + 1, -8, 8)); }
/** row `idx` of the task (the n training rows, then the n test rows), exactly as learn.mjs's rows() makes it */
export function rowAt(t, rule, idx, m) {
  const base = t.dim + idx * (t.dim + 1);
  const x = Array.from({ length: t.dim }, (_, p) => pick(t.seed, base + 1 + p, -16, 16));
  m.ops += (t.dim + 1) + t.dim;
  return { x, y: dot(rule, x) + pick(t.seed, base + t.dim + 1, -8, 8) >= 0 ? 1 : -1 };
}

/** one leaf: the model that entered it → the model that leaves it and its sums [steps, test hits, mistakes in epoch 0, 1, …] */
export function runLeaf(t, rule, j, win, m) {
  const train = j < t.epochs * chunks(t), c = train ? j % chunks(t) : j - t.epochs * chunks(t), w = win.slice(), sums = new Array(t.epochs + 2).fill(0);
  for (let i = c * CHUNK; i < Math.min(t.n, (c + 1) * CHUNK); i++) {
    const r = rowAt(t, rule, (train ? 0 : t.n) + i, m), s = dot(w, r.x);
    m.ops += t.dim;
    if (!train) { if ((s >= 0 ? 1 : -1) === r.y) sums[1]++; continue; }
    sums[0] += t.dim;
    if (r.y * s <= 0) { sums[0] += t.dim; sums[2 + Math.floor(j / chunks(t))]++; m.ops += t.dim; for (let p = 0; p < t.dim; p++) w[p] += r.y * r.x[p]; }
  }
  return { w, sums };
}

/** the tree over leaf records [{ hw, sums }]: levels from the leaves up; an odd node at the end of a level is carried up as it is */
export function buildTree(recs, m) {
  let level = recs.map((r, j) => ({ h: leafHash(j, r.hw, r.sums, m), sums: r.sums }));
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) { next.push(level[i]); continue; }
      const sums = add(level[i].sums, level[i + 1].sums);
      next.push({ h: nodeHash(sums, level[i].h, level[i + 1].h, m), sums });
    }
    levels.push(next);
    level = next;
  }
  return levels;
}
/** the siblings that lead from leaf j to the root: [hash, sums] pairs, bottom first */
export function pathOf(levels, j) {
  const out = [];
  levels.slice(0, -1).forEach((level, i) => { const s = level[(j >> i) ^ 1]; if (s) out.push([s.h, s.sums]); });
  return out;
}
/** from leaf j (hash and sums) up a path, in a tree of L leaves: the root { h, sums }, or null when the path is not the right length */
export function climb(L, j, leaf, path, m) {
  let at = leaf, size = L, idx = j, used = 0;
  while (size > 1) {
    if ((idx ^ 1) < size) {
      const s = path[used++];
      if (!s) return null;
      const sums = add(at.sums, s[1]);
      at = { h: (idx & 1) === 0 ? nodeHash(sums, at.h, s[0], m) : nodeHash(sums, s[0], at.h, m), sums };
    }
    idx >>= 1; size = Math.ceil(size / 2);
  }
  return used === path.length ? at : null;
}

/** A's side: the honest trace of a task */
export function traceOf(t, m = meter()) {
  const rule = ruleOf(t, m), recs = [];
  let w = new Array(t.dim).fill(0);
  for (let j = 0; j < leaves(t); j++) { const o = runLeaf(t, rule, j, w, m); w = o.w; recs.push({ w, hw: commitW(w, m), sums: o.sums }); }
  return seal2(t, recs, m);
}
/** the receipt's result, the tree and the records of a set of leaf records (honest or not), with what building them cost */
export function seal2(t, recs, m = meter()) {
  const levels = buildTree(recs, m), top = levels[levels.length - 1][0], pin = recs[t.epochs * chunks(t) - 1];
  const result = { chain: top.h, modelCommit: pin.hw, steps: top.sums[0], testCorrect: top.sums[1], testN: t.n, trainErrors: top.sums.slice(2) };
  return { recs, levels, result, inputCommit: inputCommitOf(t, m), w: pin.w, ops: m.ops };
}
export const receiptOf = (ask, tr) => ({ ask, inputCommit: tr.inputCommit, result: tr.result, v: RECEIPT_V });
/** what a plain re-run of the work costs: the same leaves, no hashing (the cost of round one's check, in round two's ops) */
export function plainOps(t) {
  const m = meter(), rule = ruleOf(t, m);
  Array.from({ length: leaves(t) }).reduce((w, _, j) => runLeaf(t, rule, j, w, m).w, new Array(t.dim).fill(0));
  return m.ops;
}

/** A's answer to a challenge: the pinned leaf, and for each sampled leaf j its predecessor, the model entering it, and both paths */
export function openingFor(t, tr, idxs) {
  const part = (j) => ({ hw: tr.recs[j].hw, sums: tr.recs[j].sums, path: pathOf(tr.levels, j) });
  return { pin: part(t.epochs * chunks(t) - 1), checks: idxs.map((j) => ({ j, win: j === 0 ? new Array(t.dim).fill(0) : tr.recs[j - 1].w, prev: j === 0 ? null : part(j - 1), path: pathOf(tr.levels, j) })) };
}

// ---- B's side
const isInt = (v, lo = 0, hi = INT) => Number.isInteger(v) && v >= lo && v <= hi;
const isHex = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const isSums = (s, t) => Array.isArray(s) && s.length === t.epochs + 2 && s.every((v) => isInt(v));
const isPath = (p, t) => Array.isArray(p) && p.length <= 40 && p.every((e) => Array.isArray(e) && e.length === 2 && isHex(e[0]) && isSums(e[1], t));
const isPart = (o, t) => !!o && typeof o === 'object' && isHex(o.hw) && isSums(o.sums, t) && isPath(o.path, t);
const sameList = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** null when the opening is exactly an opening for these leaves of this task; otherwise why not */
export function badOpening(o, t, idxs) {
  if (!o || typeof o !== 'object' || !isPart(o.pin, t) || !Array.isArray(o.checks) || o.checks.length !== idxs.length) return 'shape';
  for (const [i, c] of o.checks.entries()) {
    if (!c || typeof c !== 'object' || c.j !== idxs[i] || !Array.isArray(c.win) || c.win.length !== t.dim || !c.win.every((v) => isInt(v, -INT)) || !isPath(c.path, t)) return 'shape';
    if (c.j === 0 ? c.prev !== null : !isPart(c.prev, t)) return 'shape';
  }
  return null;
}

/** B draws k distinct leaves of L from its own secret and A's root: A has committed before it can know them */
export function pickLeaves(L, k, secret, root, m) {
  if (k >= L) return Array.from({ length: L }, (_, i) => i);
  const got = [];
  for (let i = 0; got.length < k; i++) { const x = parseInt(H(m, `${secret}|${root}|${i}`).slice(0, 8), 16) % L; if (!got.includes(x)) got.push(x); }
  return got.sort((a, b) => a - b);
}

/** the check: { ok:true, revealed } or { ok:false, why }. `m` is B's meter; every hash and every row B makes is counted on it */
export function spotCheck(r, idxs, o, m) {
  const t = r.ask, L = leaves(t), E = t.epochs, pj = E * chunks(t) - 1, want = [r.result.steps, r.result.testCorrect, ...r.result.trainErrors];
  const bad = badOpening(o, t, idxs);
  if (bad) return { ok: false, why: bad };
  const reach = (j, hw, sums, path) => {
    const top = climb(L, j, { h: leafHash(j, hw, sums, m), sums }, path, m);
    return top !== null && top.h === r.result.chain && sameList(top.sums, want);
  };
  if (o.pin.hw !== r.result.modelCommit || !reach(pj, o.pin.hw, o.pin.sums, o.pin.path)) return { ok: false, why: 'the model commitment is not the last training leaf of the tree' };
  const rule = ruleOf(t, m);
  for (const c of o.checks) {
    if (c.j > 0 && (commitW(c.win, m) !== c.prev.hw || !reach(c.j - 1, c.prev.hw, c.prev.sums, c.prev.path))) return { ok: false, why: `leaf ${c.j}: the model entering it is not the one the tree commits to` };
    const out = runLeaf(t, rule, c.j, c.win, m), hw = commitW(out.w, m);
    if (!reach(c.j, hw, out.sums, c.path)) return { ok: false, why: `leaf ${c.j}: B's own computation of it is not the leaf the root commits to` };
  }
  return { ok: true, revealed: o.checks.filter((c) => c.j > 0).length };
}

// ---- the frames of the spot check: B's challenge and A's opening (the ask and the delivery are wire.mjs's)
const MAGIC = Uint8Array.of(0x4e, 0x57, 0x52, 0x31);
export const FRAME = Object.freeze({ challenge: 3, opening: 4 });
function frame(kind, addr, text) { const t = ascii(text), o = new Uint8Array(5 + 68 + t.length); o.set(MAGIC, 0); o[4] = kind; o.set(ascii(addr), 5); o.set(t, 73); return o; }
export const frameChallenge = (addr, idxs) => frame(FRAME.challenge, addr, JSON.stringify(idxs));
export const frameOpening = (addr, o) => frame(FRAME.opening, addr, JSON.stringify(o));
const text = (b) => Array.from({ length: Math.ceil(b.length / 8192) }, (_, i) => String.fromCharCode(...b.subarray(i * 8192, (i + 1) * 8192))).join('');
/** { ok, kind, addr, value } or { ok:false, why }: total; never throws */
export function parseSpot(b) {
  if (!(b instanceof Uint8Array) || b.length < 74 || b.length > MAX_OPEN) return { ok: false, why: 'size' };
  if (MAGIC.some((v, i) => b[i] !== v)) return { ok: false, why: 'magic' };
  const kind = b[4] === FRAME.challenge ? 'challenge' : b[4] === FRAME.opening ? 'opening' : null;
  if (!kind) return { ok: false, why: 'kind' };
  const addr = text(b.subarray(5, 73));
  let value;
  try { value = JSON.parse(text(b.subarray(73))); } catch { return { ok: false, why: 'not json' }; }
  return { ok: true, kind, addr, value };
}

/** A's work as a node's kernel: the full honest computation (what node.work runs twice and seals) */
export function run(t) {
  const tr = traceOf(t);
  return { result: tr.result, inputCommit: tr.inputCommit, held: { rows: LEARN.run(t).held.rows, model: tr.w } };
}
const FIXED = [{ seed: 1, n: 8, dim: 2, epochs: 2 }, { seed: 7, n: 70, dim: 3, epochs: 2 }, { seed: 2147483647, n: 130, dim: 4, epochs: 1 }];
export const fingerprint = () => hex(sha256(ascii(FIXED.map((t) => { const o = run(t); return JSON.stringify(o.result) + o.inputCommit; }).join('\n'))));
export const TRACE = Object.freeze({ name: KERNEL, sha: fingerprint(), run, cost: LEARN.cost, wellFormed: LEARN.wellFormed });

/** B: asks for trace/1 work, runs the first nine gates of the first edge on the delivery, then the spot check in place of the re-run */
export function createSpotter({ name = 'B', seedText = name, k = K, cap = 1 << 20 } = {}) {
  const node = createNode({ name, seedText, cap, kernels: { [TRACE.name]: TRACE } }), ledger = createLedger();
  const asked = (nonce) => node.journal().find((e) => e.kind === 'ask' && e.nonce === nonce);
  const answered = (nonce) => ledger.entries().some((e) => e.kind === 'accept' && e.nonce === nonce);
  const ask = (p) => node.ask({ ...p, kernel: TRACE.name });

  /** bytes: A's delivery; provide(challengeBytes) → A's opening bytes; tap(from, bytes) sees every frame */
  function check(bytes, provide, tap = () => {}) {
    const m = meter(), no = (stage, why, nonce = '', addr = '') => { ledger.append('reject', { stage, nonce, addr }); return { accept: false, stage, why, ops: m.ops }; };
    const f = parseFrame(bytes);
    if (!f.ok || f.kind !== 'deliver') return no('wire', f.ok ? 'not a delivery' : f.why);
    const o = openReceipt(f.addr, f.body);
    if (!o.ok) return no(o.stage, o.why, '', f.addr);
    const r = o.receipt, n = r.ask.nonce, mine = asked(n);
    if (!mine) return no('bound', 'B never asked this', n, f.addr);
    if (answered(n)) return no('replay', 'this ask is already answered', n, f.addr);
    if (canon(r.ask) !== canon(mine.ask)) return no('bound', 'not the ask B made', n, f.addr);
    if (TRACE.cost(r.ask) > node.policy.cap) return no('cap', 'over B\'s own cap', n, f.addr);
    if (r.inputCommit !== inputCommitOf(r.ask, m)) return no('inputs', 'not the inputs B derived', n, f.addr);
    const idxs = pickLeaves(leaves(r.ask), k, hex(sha256(ascii(`${seedText}|challenge|${n}`))), r.result.chain, m), cf = frameChallenge(f.addr, idxs);
    tap('B>A', cf);
    const ob = provide(cf), p = parseSpot(ob);
    tap('A>B', ob);
    if (!p.ok || p.kind !== 'opening' || p.addr !== f.addr) return no('spot', 'the opening is not an opening for this receipt', n, f.addr);
    const v = spotCheck(r, idxs, p.value, m);
    if (!v.ok) return no('spot', v.why, n, f.addr);
    ledger.append('accept', { nonce: n, addr: f.addr, ops: m.ops });
    return { accept: true, addr: f.addr, ops: m.ops, revealed: v.revealed, idxs };
  }
  return { name, node, ledger, ask, check, accepted: () => ledger.entries().filter((e) => e.kind === 'accept').map((e) => e.addr) };
}
export default createSpotter;
