// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Every number it writes is worked out here from data/run.json by src/claims.mjs. With no run, it says "sealing now".
// The weld you press is the sealed run's own code: two nodes made here, each with its own memory and data, joined only
// by the wire list this script keeps and shows.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const getJSON = async (p) => { try { const r = await fetch(p); return r.ok ? await r.json() : null; } catch { return null; } };
const SEALING = '<span class="tag gd">sealing now</span>';
const S = { run: null, verdicts: [], crystal: null };
const W = { A: null, B: null, C: null, wire: [], ask: null, sent: null, last: null };

const LABELS = {
  'edit-resealed': 'Edit the result, then recompute the address so it looks consistent',
  'edit-stale-address': 'Edit the result and keep the old address',
  'unasked-task': 'Send a real receipt for a task B never asked',
  'swap-relabelled': 'Swap in the work of other inputs and relabel it as the answer',
  'stale-nonce-rewritten': 'Take an old receipt and put the new ask\'s label on it',
  'replay-twice': 'Deliver the same good receipt twice',
  'wrong-address': 'Change one character of the address',
  'wrong-kernel': 'Name a different program',
  'wrong-model': 'Claim a different model',
  'wrong-inputs': 'Claim different inputs',
  'wrong-chain': 'Claim a different training chain',
  'assertion-only': 'Send only an assertion that it is valid',
  'carries-verdict': 'Add "verdict: accept" to the receipt',
  'carries-rows': 'Smuggle the raw rows and weights inside the receipt',
  'empty-body': 'Send an address with nothing behind it',
  'truncated-frame': 'Cut the message short',
};
const salt = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, '0')).join('');
const short = (a) => (a ? `${a.slice(0, 12)}…${a.slice(-6)}` : '');
const bytesOf = (n) => `${n} bytes`;

function fresh() {
  const t = salt();
  W.A = M_NODE.createNode({ name: 'A', seedText: `page|A|${t}`, note: M_RUN.NOTE });
  W.B = M_NODE.createNode({ name: 'B', seedText: `page|B|${t}` });
  W.C = M_NODE.createNode({ name: 'C', seedText: `page|C|${t}` });
  W.wire = []; W.ask = null; W.sent = null; W.last = null;
}
const put = (from, to, bytes) => W.wire.push({ from, to, bytes: Uint8Array.from(bytes) });
const kindOf = (b) => { const f = M_WIRE.parseFrame(b); return f.ok ? f.kind : 'bytes'; };
function drawNodes() {
  const heldA = Object.values(W.A.held), priv = heldA.reduce((s, h) => s + h.rows.length + h.model.length * 4, 0);
  $('nodeA').innerHTML = `memory: <b>${W.A.journal().length}</b> entries, chained<br>holds privately: <b>${heldA.length}</b> job${heldA.length === 1 ? '' : 's'}, <b>${priv}</b> bytes of rows and weights<br><span class="warnc">none of it has been sent</span>`;
  const acc = W.B.accepted();
  $('nodeB').innerHTML = `memory: <b>${W.B.journal().length}</b> entries, chained<br>accepted after its own re-run: <b>${acc.length}</b>${acc.length ? `<br><span class="tick">${esc(short(acc[acc.length - 1]))}</span>` : ''}<br>refusals written down: <b>${W.B.journal().filter((e) => e.kind === 'reject').length}</b>`;
  $('wireLog').innerHTML = W.wire.length ? W.wire.map((m) => `<div>${m.from} → ${m.to} · <b>${kindOf(m.bytes)}</b> · ${bytesOf(m.bytes.length)} · ${esc(M_WIRE.toHex(m.bytes.slice(0, 6)))}…</div>`).join('') : 'Nothing has crossed yet.';
}
function resetDemo() {
  fresh(); drawNodes();
  $('askBtn').disabled = false; $('workBtn').disabled = true; $('verifyBtn').disabled = true;
  $('weldOut').textContent = 'Press step 1.'; $('forgeOut').textContent = 'Pick a forgery and press the button.'; $('scanOut').textContent = 'Run the weld first, then press the button.';
}
function stepAsk() {
  const a = W.B.ask({ seed: crypto.getRandomValues(new Uint32Array(1))[0] >>> 1, n: 24, dim: 6, epochs: 3 });
  W.ask = a; put('B', 'A', a.bytes); drawNodes();
  $('weldOut').innerHTML = `B asked A for work: <b>train a tiny model on ${a.ask.n} made-up rows</b>. The ask is a public recipe with the fresh label <code>${esc(a.ask.nonce.slice(0, 8))}…</code>. It is ${bytesOf(a.bytes.length)} and it is all that crossed.`;
  $('askBtn').disabled = true; $('workBtn').disabled = false;
}
function stepWork() {
  const w = W.A.work(W.ask.bytes);
  W.sent = w; put('A', 'B', w.bytes); drawNodes();
  $('weldOut').innerHTML = `A did the work twice, got the same bytes both times, and sealed a receipt.<br>On the wire: the address <code>${esc(short(w.addr))}</code> and a receipt, ${bytesOf(w.bytes.length)} in all.<br><span class="warnc">A keeps its rows and weights.</span> They are not in the receipt and not on the wire.`;
  $('workBtn').disabled = true; $('verifyBtn').disabled = false;
}
function stepVerify() {
  const v = W.B.verify(W.sent.bytes);
  drawNodes();
  $('weldOut').innerHTML = v.accept
    ? `<span class="verdict ok">B ACCEPTS</span><br>B ran the recipe itself and got address <code>${esc(short(v.addr))}</code>: the same bytes as A's receipt, ${v.steps} steps of work.<br>B did not use A's data or A's say-so. It is now written in B's memory.`
    : `<span class="verdict no">B REFUSES</span> at <b>${esc(v.stage)}</b>: ${esc(v.why)}.`;
  $('verifyBtn').disabled = true; $('askBtn').disabled = false;
}

function made(node, params) {
  const a = node.ask(params), w = W.A.work(a.bytes);
  put(node === W.B ? 'B' : 'C', 'A', a.bytes);
  return M_RUN.contextOf(a.ask, w.bytes);
}
function forge() {
  const id = $('forgery').value, cls = M_RUN.FORGERIES.find((f) => f.id === id), seed = () => crypto.getRandomValues(new Uint32Array(1))[0] >>> 1;
  const c = made(W.B, { seed: seed(), n: 24, dim: 6, epochs: 3 });
  if (cls.needs === 'other') c.other = made(W.B, { seed: seed(), n: 24, dim: 6, epochs: 3 });
  if (cls.needs === 'stranger') c.stranger = made(W.C, { seed: seed(), n: 24, dim: 6, epochs: 3 });
  put('A', '·', c.bytes);
  let pre = '';
  if (cls.first) { const first = W.B.verify(c.bytes); pre = `First delivery: <span class="verdict ${first.accept ? 'ok' : 'no'}">${first.accept ? 'ACCEPTED' : 'REFUSED'}</span> (it is a real receipt).<br>Second delivery of the same bytes: `; }
  const bytes = cls.make(c, 3), v = W.B.verify(bytes);
  put('A', 'B', bytes); W.last = { c, bytes }; drawNodes();
  $('forgeOut').innerHTML = `${esc(LABELS[id])}<br>${pre}${v.accept ? '<span class="verdict ok">B ACCEPTED</span> This should not happen. It is a finding.' : `<span class="verdict no">B REFUSES</span> at <b>${esc(v.stage)}</b> (expected: ${esc(cls.expect)}): ${esc(v.why)}.`}<br><span class="muted">B's accepted list is unchanged by the forgery: ${W.B.accepted().length} accepted so far.</span>`;
}
function scan() {
  if (!W.sent) { $('scanOut').textContent = 'Run the weld first (steps 1 and 2), then press the button.'; return; }
  const held = W.A.held[W.sent.addr], ask = W.ask.ask, needles = M_WIRE.needlesFor({ rows: M_LEARN.rows(ask), model: held.model }, M_RUN.NOTE);
  const seen = M_WIRE.audit(W.wire.map((m) => m.bytes), needles);
  const leaky = M_RUN.leakyFrame(M_RUN.contextOf(ask, W.sent.bytes), M_RUN.NOTE), control = M_WIRE.audit([leaky], needles);
  $('scanOut').innerHTML = `Looked for ${needles.length} kinds of private data (${esc(needles.map((n) => n.name).join(', '))}) in ${W.wire.length} frames, ${seen.bytes} bytes.<br>Found on the wire: <b class="${seen.hits ? 'cross' : 'tick'}">${seen.hits}</b>.<br>Control, a frame built to leak: found <b>${control.hitNames.length} of ${needles.length}</b>, so the scanner can see.`;
}
async function same() {
  const run = S.run, mine = M_RUN.honestLeg(3).honest.first;
  $('sameOut').innerHTML = run && run.honest ? run.honest.first.map((a, i) => `${i + 1}. recorded <code>${esc(short(a))}</code><br>   here     <code>${esc(short(mine[i]))}</code> ${a === mine[i] ? '<span class="tick">identical</span>' : '<span class="cross">DIFFERENT</span>'}`).join('<br>') : 'There is no recorded run yet.';
}

// the buyer's own arithmetic: nothing in it is ours
function calc() {
  const vals = ['calcN', 'calcMin', 'calcRate', 'calcRerun'].map((id) => $(id).value), nums = vals.map((v) => (String(v).trim() === '' ? NaN : Number(v)));
  if (nums.some((x) => !Number.isFinite(x) || x < 0)) { $('calcOut').textContent = 'Fill in all four numbers, each zero or more.'; return; }
  const [n, min, rate, rerun] = nums, today = (n * min * rate) / 60, receipts = n * rerun, saving = today - receipts, even = n > 0 ? today / n : 0;
  const fmt = (x) => (Math.round(x * 100) / 100).toLocaleString('en-GB');
  $('calcOut').innerHTML = `Checking by hand today: <b>${fmt(today)}</b> a month.<br>Re-running every result: <b>${fmt(receipts)}</b> a month.<br>${saving >= 0 ? `Difference in your favour: <b class="tick">${fmt(saving)}</b> a month.` : `Re-running costs <b class="cross">${fmt(-saving)}</b> a month more than checking by hand.`}<br><span class="muted">Re-running is cheaper than a person only while one re-run costs less than ${fmt(even)}.</span>`;
}

function render() {
  S.verdicts = CLAIMS.verdicts(S.run);
  const rc = CLAIMS.receipts(S.run);
  $('receipts').innerHTML = rc.length ? rc.map((r) => `<div class="stat reveal"><div class="n"><span class="was">${esc(r.was)}</span><span class="arrow">→</span><span class="now">${esc(r.now)}</span></div><div class="lab">${esc(r.label)}</div><a class="src" href="data/run.json">receipt: the recorded run ↗</a></div>`).join('') : `<div class="stat reveal"><div class="n"><span class="wait">—</span></div><div class="lab">The first sealed run. ${SEALING}</div></div>`;
  $('claimStack').innerHTML = S.verdicts.map((v) => `<div class="srow ${v.pass === false ? 'red' : v.pass === null ? 'gold' : ''}"><div class="d">${v.id}</div><div class="nm"><b>${esc(v.name)}</b><span>${esc(v.result)}</span>${v.pass === true ? '<span class="tag cy">pass</span>' : v.pass === false ? '<span class="tag rd">fail · kept</span>' : SEALING}<details class="bar"><summary>the bar, fixed before the run</summary><span>${esc(v.bar)}</span></details></div></div>`).join('');
  const n = (p) => S.verdicts.filter((v) => v.pass === p).length;
  $('facet').innerHTML = S.run ? `${n(true)} claims passed · ${n(false)} failed and kept · point at a face` : 'Sealing now · the gold faces are its claims';
  if (S.crystal) S.crystal.setFaces(Array.from({ length: 32 }, (_, i) => (S.verdicts[i] ? (S.verdicts[i].pass === true ? 1 : S.verdicts[i].pass === false ? 3 : 2) : 0)));
}
function rejudge() {
  const again = CLAIMS.verdicts(S.run);
  $('rejudgeOut').innerHTML = S.run ? `<span class="tick">Judged again here.</span> ${again.map((v) => `${v.id} ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL' : 'pending'}`).join(', ')}` : 'There is no recorded run yet: every claim is pending.';
}
const ready = (async () => {
  const published = await getJSON('data/published.json');
  S.run = published && published.run ? await getJSON('data/run.json') : null;   // asked for only when it is on file
  $('forgery').innerHTML = M_RUN.FORGERIES.map((f) => `<option value="${esc(f.id)}">${esc(LABELS[f.id])}</option>`).join('');
  render(); resetDemo();
  $('askBtn').addEventListener('click', stepAsk); $('workBtn').addEventListener('click', stepWork); $('verifyBtn').addEventListener('click', stepVerify); $('resetBtn').addEventListener('click', resetDemo);
  $('forgeBtn').addEventListener('click', forge); $('scanBtn').addEventListener('click', scan); $('sameBtn').addEventListener('click', same); $('rejudge').addEventListener('click', rejudge); $('calcBtn').addEventListener('click', calc);
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) { render(); S.crystal.onHover((i) => { const v = S.verdicts[i]; if (v) $('facet').innerHTML = `<b>${v.id} ${esc(v.name)}</b> · ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL, kept' : 'sealing now'} · ${esc(v.result)}`; }); HOUSE.bindScroll(S.crystal, 0.9); }
  HOUSE.reveal(document); HOUSE.light(document);
})();
window.__build = { ready, S, W, render, rejudge, calc, stepAsk, stepWork, stepVerify, forge, scan, same, resetDemo };
