// node.mjs — a sovereign node: a cube with its own gate, memory and data, and the right to say no. The same code
// plays A (does the work, seals a receipt) and B (asks, re-runs, accepts or rejects); what a node does depends on
// which end of the wire it is.
//
//   its memory   an append-only journal, each entry hashed over the one before (chainOk); a delivery enters B's memory as
//                "accept" only when B's own re-run gave the same bytes. A forgery leaves a "reject" and nothing else.
//   its data     what it made and keeps: the rows and weights of the work it did. They are never put in a receipt.
//   its gate     verify(): the stages, in order, each of which can refuse — wire, light, schema, address, bound, replay,
//                kernel, cap, inputs, rerun. Only when every one passes does it write "accept".
//   its no       ask() and work() refuse an unknown kernel, a malformed ask, a cost over the node's own cap; A's own gate
//                refuses to seal work that does not give the same bytes twice.
//
//   const n = createNode({ name, seedText, kernels, cap, note, store })
//   n.ask(params) → { ok, bytes, ask }      n.work(askBytes) → { ok, bytes, addr }      n.verify(deliverBytes) → { accept, stage, why }
//   n.handle({cmd, …})                      the same three, plus accepted, as JSON, for a node in its own process
import { LEARN, rowsText } from './learn.mjs';
import { canon, tryCanon, ascii, RECEIPT_V, isAsk, parseCanonical, openReceipt, seal } from './receipt.mjs';
import { frameAsk, frameDeliver, parseFrame, toHex, fromHex } from './wire.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const ZERO = '0'.repeat(64);
export const DEFAULT_CAP = 4096;
const digest = (e) => hex(sha256(ascii(canon(e))));

/** a store that keeps JSON in memory: { load(key), save(key, value) }; a node with no store keeps nothing outside itself */
export function memoryStore() {
  const m = new Map();
  return { load: (k) => (m.has(k) ? JSON.parse(m.get(k)) : undefined), save: (k, v) => { m.set(k, JSON.stringify(v)); } };
}

/** true when every entry carries its place, the hash of the one before it, and its own hash over all of that */
export function chainOk(entries) {
  if (!Array.isArray(entries)) return false;
  let prev = ZERO;
  for (let i = 0; i < entries.length; i++) {
    const { h, ...rest } = entries[i] ?? {};
    if (rest.seq !== i || rest.prev !== prev || tryCanon(rest) === null || h !== digest(rest)) return false;
    prev = h;
  }
  return true;
}

export function createNode({ name, seedText = name, kernels = { [LEARN.name]: LEARN }, cap = DEFAULT_CAP, note = '', store = null } = {}) {
  const policy = { cap };
  const saved = store ? store.load('journal') : undefined, held = (store && store.load('held')) || {};
  if (saved !== undefined && !chainOk(saved)) throw new Error('memory damaged: the journal does not chain');
  const journal = saved ?? [];
  const append = (kind, fields) => {
    const e = { seq: journal.length, prev: journal.length ? journal[journal.length - 1].h : ZERO, kind, ...fields };
    journal.push({ ...e, h: digest(e) });
    if (store) store.save('journal', journal);
  };
  if (journal.length === 0) append('genesis', { name, kernelSha: LEARN.sha, note });

  const asked = (nonce) => journal.find((e) => e.kind === 'ask' && e.nonce === nonce);
  const answered = (nonce) => journal.some((e) => e.kind === 'accept' && e.nonce === nonce);
  const accepted = () => journal.filter((e) => e.kind === 'accept').map((e) => e.addr);

  function ask(p = {}) {
    const kernel = p.kernel ?? LEARN.name, k = kernels[kernel];
    if (!k) return { ok: false, why: 'kernel' };
    const t = { seed: p.seed, n: p.n, dim: p.dim, epochs: p.epochs };
    if (!k.wellFormed(t)) return { ok: false, why: 'invalid' };
    if (k.cost(t) > policy.cap) return { ok: false, why: 'cap' };
    const nonce = hex(sha256(ascii(`${seedText}|ask|${journal.filter((e) => e.kind === 'ask').length}`))).slice(0, 32);
    const a = { ...t, kernel, kernelSha: k.sha, nonce };
    append('ask', { nonce, ask: a });
    return { ok: true, bytes: frameAsk(a), ask: a };
  }

  function work(bytes) {
    const say = (why, nonce = '') => { append('refuse', { why, nonce }); return { ok: false, why }; };
    const f = parseFrame(bytes);
    if (!f.ok || f.kind !== 'ask') return say('wire');
    const p = parseCanonical(f.text);
    if (!p.ok || !isAsk(p.value)) return say('invalid');
    const a = p.value, k = kernels[a.kernel];
    if (!k || k.sha !== a.kernelSha) return say('kernel', a.nonce);
    if (k.cost(a) > policy.cap) return say('cap', a.nonce);
    const first = k.run(a), again = k.run(a);
    if (tryCanon(first.result) !== tryCanon(again.result) || first.inputCommit !== again.inputCommit) return say('unstable', a.nonce);
    const s = seal({ ask: a, inputCommit: first.inputCommit, result: first.result, v: RECEIPT_V });
    held[s.addr] = { nonce: a.nonce, rows: rowsText(first.held.rows), model: first.held.model };
    if (store) store.save('held', held);
    append('sealed', { nonce: a.nonce, addr: s.addr, steps: first.result.steps });
    return { ok: true, bytes: frameDeliver(s.addr, s.body), addr: s.addr, steps: first.result.steps };
  }

  function verify(bytes) {
    const no = (stage, why, nonce = '', addr = '') => { append('reject', { stage, nonce, addr }); return { accept: false, stage, why }; };
    const f = parseFrame(bytes);
    if (!f.ok || f.kind !== 'deliver') return no('wire', f.ok ? 'not a delivery' : f.why);
    const o = openReceipt(f.addr, f.body);
    if (!o.ok) return no(o.stage, o.why, '', f.addr);
    const r = o.receipt, mine = asked(r.ask.nonce);
    if (!mine) return no('bound', 'B never asked this', r.ask.nonce, f.addr);
    if (answered(r.ask.nonce)) return no('replay', 'this ask is already answered', r.ask.nonce, f.addr);
    if (canon(r.ask) !== canon(mine.ask)) return no('bound', 'not the ask B made', r.ask.nonce, f.addr);
    const k = kernels[r.ask.kernel];
    if (!k || k.sha !== r.ask.kernelSha) return no('kernel', 'B cannot re-run this kernel', r.ask.nonce, f.addr);
    if (k.cost(r.ask) > policy.cap) return no('cap', 'over B\'s own cap', r.ask.nonce, f.addr);
    const again = k.run(r.ask);
    if (again.inputCommit !== r.inputCommit) return no('inputs', 'not the inputs B derived', r.ask.nonce, f.addr);
    if (canon(again.result) !== canon(r.result)) return no('rerun', 'B\'s re-run gave other bytes', r.ask.nonce, f.addr);
    append('accept', { nonce: r.ask.nonce, addr: f.addr, steps: again.result.steps });
    return { accept: true, addr: f.addr, steps: again.result.steps };
  }

  function handle(c) {
    if (!c || typeof c !== 'object') return { ok: false, why: 'command' };
    if (c.cmd === 'ask') { const r = ask(c.params); return r.ok ? { ok: true, frame: toHex(r.bytes), ask: r.ask } : r; }
    if (c.cmd === 'work') { const r = work(fromHex(c.frame)); return r.ok ? { ok: true, frame: toHex(r.bytes), addr: r.addr, steps: r.steps } : r; }
    if (c.cmd === 'verify') return verify(fromHex(c.frame));
    if (c.cmd === 'accepted') return { ok: true, accepted: accepted() };
    return { ok: false, why: 'command' };
  }

  return { name, policy, kernels, held, ask, work, verify, handle, accepted, journal: () => journal.slice(), chainOk: () => chainOk(journal) };
}
export default createNode;
