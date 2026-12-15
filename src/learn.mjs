// learn.mjs — the work a node does in this build: kernel "learn/1". It trains a tiny integer perceptron on synthetic
// rows that anyone can regenerate from the ask {seed, n, dim, epochs}, and reports what it did. Integers only (no
// floating point, no clock, no randomness but a seeded generator), so Node, a browser and any other machine give the
// same bytes: that is what makes a receipt for it re-runnable.
//
//   run(ask)   → { result, inputCommit, held }   result = the public report; inputCommit = SHA-256 of the rows;
//                held = the rows and the weights, which stay with whoever ran it and never go in a receipt
//   LEARN      the kernel as a node registers it: { name, sha, run, cost, wellFormed }; sha is a behavioural
//              fingerprint (what it computes on a fixed battery), so a copy that computes anything else has another name
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const KERNEL = 'learn/1';
export const LIMITS = Object.freeze({ seed: [0, 2147483647], n: [4, 512], dim: [1, 16], epochs: [1, 16] });
export const inRange = (k, v) => Number.isInteger(v) && v >= LIMITS[k][0] && v <= LIMITS[k][1];
export const wellFormed = (t) => !!t && typeof t === 'object' && Object.keys(LIMITS).every((k) => inRange(k, t[k]));
export const cost = (t) => t.n * t.dim * t.epochs;

// mulberry32: a 32-bit generator in integer arithmetic only
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}
export const draw = (r, lo, hi) => lo + (r() % (hi - lo + 1));

const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));
export const le = (ints) => { const o = new Uint8Array(ints.length * 4), v = new DataView(o.buffer); ints.forEach((n, i) => v.setInt32(4 * i, n, true)); return o; };
const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };
const dot = (w, x) => w.reduce((s, v, i) => s + v * x[i], 0);

/** the synthetic rows of an ask: n to train on and n to test on, labelled by a hidden rule plus a little noise */
export function rows(t) {
  const r = rng(t.seed), rule = Array.from({ length: t.dim }, () => draw(r, -8, 8));
  const make = () => { const x = Array.from({ length: t.dim }, () => draw(r, -16, 16)); return { x, y: dot(rule, x) + draw(r, -8, 8) >= 0 ? 1 : -1 }; };
  return { train: Array.from({ length: t.n }, make), test: Array.from({ length: t.n }, make) };
}
export const rowsText = (d) => [d.train, d.test].map((s) => s.map((r) => `${r.x.join(',')};${r.y}`).join('|')).join('#');

export function run(t) {
  const d = rows(t), w = new Array(t.dim).fill(0), errors = [];
  let steps = 0, h = sha256(ascii(`${KERNEL}|${t.seed}|${t.n}|${t.dim}|${t.epochs}`));
  for (let e = 0; e < t.epochs; e++) {
    let bad = 0;
    for (const r of d.train) {
      steps += t.dim;
      if (r.y * dot(w, r.x) <= 0) { bad++; steps += t.dim; for (let i = 0; i < t.dim; i++) w[i] += r.y * r.x[i]; }
    }
    errors.push(bad);
    h = sha256(cat(cat(h, le([e])), le(w)));
  }
  const right = d.test.filter((r) => (dot(w, r.x) >= 0 ? 1 : -1) === r.y).length;
  return {
    result: { chain: hex(h), modelCommit: hex(sha256(cat(ascii('weights|'), le(w)))), steps, testCorrect: right, testN: t.n, trainErrors: errors },
    inputCommit: hex(sha256(ascii(rowsText(d)))),
    held: { rows: d, model: w },
  };
}

const FIXED = [{ seed: 1, n: 8, dim: 2, epochs: 2 }, { seed: 7, n: 16, dim: 3, epochs: 3 }, { seed: 99, n: 12, dim: 5, epochs: 1 }, { seed: 2147483647, n: 20, dim: 4, epochs: 4 }];
export const fingerprint = () => hex(sha256(ascii(FIXED.map((t) => { const o = run(t); return JSON.stringify(o.result) + o.inputCommit; }).join('\n'))));

export const LEARN = Object.freeze({ name: KERNEL, sha: fingerprint(), run, cost, wellFormed });
export default LEARN;
