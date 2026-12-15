// chain.mjs — the second edge: A to B to C. Edge one (src/node.mjs) lets B accept A's work only by re-running it. Here B
// does more work ON TOP of A's result, and C, who trusts neither, accepts B's work only by re-running it too, and A's
// before it. C never reads B's journal or B's word: it audits the upstream receipt itself, then re-runs B's.
//
//   refine/1      B's kernel, bound to ONE upstream receipt (by address). The task it trains on is derived from A's result,
//                 and the receipt's input commitment commits to A's address, so a delivery made on any other upstream
//                 (a different one, a forged one, none) re-runs to other bytes. The kernel's identity (its sha) names the
//                 upstream, so an ask for it says which upstream it means.
//   audit         a verify by a node that did not ask: every check of node.verify except the two that belong to an ask
//                 (bound, replay). It opens the receipt, re-runs the work, and only then keeps the receipt as an upstream.
//   createLink    a node (src/node.mjs, unchanged) plus what a chain needs: the upstreams it has itself verified, a ledger
//                 (its own hash-chained memory of its audits), and the right to say no.
//
//   link.take(bytes)         B: verify an edge-one delivery by re-run (as before), and keep it as an upstream if accepted
//   link.audit(bytes)        C: re-run an upstream receipt C did not ask for; keep it if identical
//   link.askOn(addr, params) C: ask for refine/1 on an upstream C has audited
//   link.work(bytes)         A: the work as before; B: also refine/1, for any upstream B holds
//   link.verify(bytes)       C: verify a delivery of refine/1 by re-run, on the upstream it was asked for
import { LEARN } from './learn.mjs';
import { canon, ascii, isAsk, parseCanonical, openReceipt } from './receipt.mjs';
import { parseFrame, toHex, fromHex } from './wire.mjs';
import { createNode, chainOk, ZERO, DEFAULT_CAP } from './node.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const REFINE = 'refine/1';

/** the task of a refinement: B's seed mixed with the first 32 bits of the upstream's chain hash, kept in the seed's range */
export const seedFrom = (up, t) => (t.seed ^ parseInt(up.receipt.result.chain.slice(0, 8), 16)) & 0x7fffffff;

/** refine/1 over an upstream { addr, receipt }: the same training run on a task only that upstream gives, committed to its address */
export function refineRun(up, t) {
  const o = LEARN.run({ ...t, seed: seedFrom(up, t) });
  return { result: o.result, inputCommit: hex(sha256(ascii(`${REFINE}|${up.addr}|${o.inputCommit}`))), held: o.held };
}

const UPS = [{ addr: 'lt1-' + '0'.repeat(64), receipt: { result: { chain: '0f'.repeat(32) } } }, { addr: 'lt1-' + '1'.repeat(64), receipt: { result: { chain: 'a5'.repeat(32) } } }];
const TASKS = [{ seed: 1, n: 8, dim: 2, epochs: 2 }, { seed: 2147483647, n: 12, dim: 3, epochs: 3 }];
/** what refine/1 computes on a fixed battery, so a copy that computes anything else has another identity */
export const fingerprint = () => hex(sha256(ascii(UPS.flatMap((u) => TASKS.map((t) => { const o = refineRun(u, t); return JSON.stringify(o.result) + o.inputCommit; })).join('\n'))));
const FP = fingerprint();
export const refineSha = (addr) => hex(sha256(ascii(`nodeweld/refine/1\0${FP}\0${addr}`)));
export const refineFor = (up) => Object.freeze({ name: REFINE, sha: refineSha(up.addr), run: (t) => refineRun(up, t), cost: LEARN.cost, wellFormed: LEARN.wellFormed });

/** a hash-chained append-only memory of its own, for what a node does that the node's journal does not record (its audits) */
export function createLedger(store = null) {
  const saved = store ? store.load('ledger') : undefined;
  if (saved !== undefined && !chainOk(saved)) throw new Error('memory damaged: the ledger does not chain');
  const entries = saved ?? [];
  return {
    entries: () => entries.slice(),
    chainOk: () => chainOk(entries),
    append(kind, fields) {
      const e = { seq: entries.length, prev: entries.length ? entries[entries.length - 1].h : ZERO, kind, ...fields };
      entries.push({ ...e, h: hex(sha256(ascii(canon(e)))) });
      if (store) store.save('ledger', entries);
    },
  };
}

export function createLink({ name, seedText = name, cap = DEFAULT_CAP, note = '', store = null } = {}) {
  const node = createNode({ name, seedText, cap, note, store, kernels: { [LEARN.name]: LEARN } });
  const ledger = createLedger(store);
  const ups = (store && store.load('ups')) || {}, bound = (store && store.load('bound')) || {};
  const keep = (addr, receipt) => { ups[addr] = receipt; if (store) store.save('ups', ups); };
  // refine/1 is registered for one upstream at a time: the one this call is about, or none
  const bindTo = (addr) => {
    const receipt = ups[addr];
    if (receipt) node.kernels[REFINE] = refineFor({ addr, receipt }); else delete node.kernels[REFINE];
  };

  const ask = (p = {}) => node.ask({ ...p, kernel: LEARN.name });

  function work(bytes) {
    const f = parseFrame(bytes), p = f.kind === 'ask' ? parseCanonical(f.text) : null;
    const a = p && p.ok && isAsk(p.value) && p.value.kernel === REFINE ? p.value : null;
    bindTo(a ? Object.keys(ups).find((x) => refineSha(x) === a.kernelSha) : undefined);
    return node.work(bytes);
  }

  function take(bytes) {
    const v = node.verify(bytes);
    if (v.accept) { const f = parseFrame(bytes); keep(f.addr, openReceipt(f.addr, f.body).receipt); }
    return v;
  }

  function audit(bytes) {
    const no = (stage, why, addr = '') => { ledger.append('audit-reject', { stage, addr }); return { accept: false, stage, why }; };
    const f = parseFrame(bytes);
    if (!f.ok || f.kind !== 'deliver') return no('wire', f.ok ? 'not a delivery' : f.why);
    const o = openReceipt(f.addr, f.body);
    if (!o.ok) return no(o.stage, o.why, f.addr);
    const r = o.receipt, k = r.ask.kernel === LEARN.name ? node.kernels[LEARN.name] : undefined;
    if (!k || k.sha !== r.ask.kernelSha) return no('kernel', 'C cannot re-run this kernel', f.addr);
    if (k.cost(r.ask) > node.policy.cap) return no('cap', 'over C\'s own cap', f.addr);
    const again = k.run(r.ask);
    if (again.inputCommit !== r.inputCommit) return no('inputs', 'not the inputs C derived', f.addr);
    if (canon(again.result) !== canon(r.result)) return no('rerun', 'C\'s re-run gave other bytes', f.addr);
    keep(f.addr, r);
    ledger.append('audit', { addr: f.addr, steps: again.result.steps });
    return { accept: true, addr: f.addr, steps: again.result.steps };
  }

  function askOn(addr, p = {}) {
    if (!Object.hasOwn(ups, addr)) return { ok: false, why: 'upstream' };
    bindTo(addr);
    const r = node.ask({ ...p, kernel: REFINE });
    if (r.ok) { bound[r.ask.nonce] = addr; if (store) store.save('bound', bound); }
    return r;
  }

  function verify(bytes) {
    const f = parseFrame(bytes), o = f.kind === 'deliver' ? openReceipt(f.addr, f.body) : null;
    bindTo(o && o.ok ? bound[o.receipt.ask.nonce] : undefined);
    return node.verify(bytes);
  }

  const audited = () => ledger.entries().filter((e) => e.kind === 'audit').map((e) => e.addr);

  function handle(c) {
    if (!c || typeof c !== 'object') return { ok: false, why: 'command' };
    const frame = (r) => (r.ok ? { ok: true, frame: toHex(r.bytes), ask: r.ask, addr: r.addr, steps: r.steps } : r);
    if (c.cmd === 'ask') return frame(ask(c.params));
    if (c.cmd === 'askOn') return frame(askOn(c.addr, c.params));
    if (c.cmd === 'work') return frame(work(fromHex(c.frame)));
    if (c.cmd === 'take') return take(fromHex(c.frame));
    if (c.cmd === 'audit') return audit(fromHex(c.frame));
    if (c.cmd === 'verify') return verify(fromHex(c.frame));
    if (c.cmd === 'accepted') return { ok: true, accepted: node.accepted(), audited: audited() };
    return { ok: false, why: 'command' };
  }

  return { name, node, kernels: node.kernels, ups, ledger, ask, askOn, work, take, audit, verify, accepted: () => node.accepted(), audited, handle };
}
export default createLink;
