// app.js — the page. The kernels above it are this build's gated code, inlined byte for byte; the house kit draws.
// Every number it writes is worked out here from data/run.json by src/claims.mjs. With no run, it says "sealing now".
// The weld you press is the sealed run's own code: two nodes made here, each with its own memory and data, joined only
// by the wire list this script keeps and shows.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const getJSON = async (p) => { try { const r = await fetch(p); return r.ok ? await r.json() : null; } catch { return null; } };
const SEALING = '<span class="tag gd">sealing now</span>';
const S = { run: null, chain: null, spot: null, verdicts: [], chainVerdicts: [], spotVerdicts: [], crystal: null };
const W = { A: null, B: null, C: null, wire: [], ask: null, sent: null, last: null };
const K = { A: null, B: null, C: null, wire: [], last: null };   // the second edge: three links, each with its own memory and data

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
  'unknown-kernel': 'Name a program C has never heard of',
  'swap-upstream': 'B works on a different, valid upstream',
  'forged-upstream': 'B works on a forged upstream',
  'ignore-upstream': 'B ignores the upstream and trains plain',
  'splice-edge1': 'B hands C the first edge\'s receipt as its work',
};
const P = { A: null, B: null };   // round two: a prover and a spotter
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
// the second edge: A, B and C are three links in this tab. C trusts nobody: it re-runs A's receipt, asks B for work on it, re-runs that.
function freshChain() {
  const t = salt();
  K.A = M_CHAIN.createLink({ name: 'A', seedText: `page|cA|${t}`, note: M_RUN.NOTE });
  K.B = M_CHAIN.createLink({ name: 'B', seedText: `page|cB|${t}`, note: M_CHAINRUN.NOTE_B });
  K.C = M_CHAIN.createLink({ name: 'C', seedText: `page|cC|${t}` });
  K.wire = []; K.last = null;
}
const stream = () => M_LEARN.rng(crypto.getRandomValues(new Uint32Array(1))[0] >>> 1);
const tap = (from, to, bytes) => K.wire.push({ from, to, bytes: Uint8Array.from(bytes) });
function runChain() {
  freshChain();
  const k = M_CHAINRUN.chainTo(K.A, K.B, K.C, stream(), stream());
  tap('B', 'A', k.e.a.bytes); tap('A', 'B', k.e.w.bytes); tap('B', 'C', k.e.w.bytes); tap('C', 'B', k.c.bytes); tap('B', 'C', k.wb.bytes);
  const v = K.C.verify(k.wb.bytes);
  K.last = k; k.v = v;
  $('chainOut').innerHTML = `1. B asked A and re-ran its receipt: <b>${k.e.take.accept ? 'accepted' : 'REFUSED'}</b>.<br>2. B passed A's receipt to C. C took nobody's word and re-ran A itself: <b>${k.au.accept ? 'same bytes' : 'REFUSED at ' + esc(k.au.stage)}</b>.<br>3. C asked B for more work on A's result, and re-ran that too: ${v.accept ? `<span class="verdict ok">C ACCEPTS</span> <code>${esc(short(v.addr))}</code>` : `<span class="verdict no">C REFUSES</span> at <b>${esc(v.stage)}</b>`}.<br><span class="muted">${K.wire.length} frames crossed: ${K.wire.reduce((n, m) => n + m.bytes.length, 0)} bytes. A's rows and weights, and B's, stayed where they were made.</span>`;
}
function chainForge() {
  const [where, id] = $('chainForgery').value.split('|'), cls = M_CHAINRUN.CLASSES.find((c) => c.where === where && c.id === id);
  freshChain();
  let pre = '', v, bytes;
  if (where === 'up') { const e = M_CHAINRUN.edgeOne(K.A, K.B, stream()); bytes = cls.make(e.up, 3); v = K.C.audit(bytes); }
  else {
    const k = M_CHAINRUN.chainTo(K.A, K.B, K.C, stream(), stream()), c = k.down;
    c.upBytes = k.e.w.bytes;
    if (cls.needs === 'other') c.other = M_CHAINRUN.chainTo(K.A, K.B, K.C, stream(), stream()).down;
    if (cls.first) { const first = K.C.verify(c.bytes); pre = `First delivery: <span class="verdict ${first.accept ? 'ok' : 'no'}">${first.accept ? 'ACCEPTED' : 'REFUSED'}</span> (it is a real receipt).<br>Second delivery of the same bytes: `; }
    bytes = cls.make(c, 3); v = K.C.verify(bytes);
  }
  $('chainForgeOut').innerHTML = `${where === 'up' ? 'Sent to C as A\'s receipt' : 'Sent to C as B\'s work'}: ${esc(LABELS[id])}<br>${pre}${v.accept ? '<span class="verdict ok">C ACCEPTED</span> This should not happen. It is a finding.' : `<span class="verdict no">C REFUSES</span> at <b>${esc(v.stage)}</b> (expected: ${esc(cls.expect)}): ${esc(v.why)}.`}<br><span class="muted">C's accepted list holds ${K.C.accepted().length} and its audited list ${K.C.audited().length}.</span>`;
}
function chainScan() {
  const k = K.last;
  if (!k) { $('chainScanOut').textContent = 'Run the chain first, then press the button.'; return; }
  const a = M_WIRE.needlesFor({ rows: M_LEARN.rows(k.e.a.ask), model: K.A.node.held[k.e.w.addr].model }, M_RUN.NOTE);
  const b = M_WIRE.needlesFor({ rows: M_LEARN.rows({ ...k.c.ask, seed: M_CHAIN.seedFrom(k.e.upstream, k.c.ask) }), model: K.B.node.held[k.wb.addr].model }, M_CHAINRUN.NOTE_B);
  const needles = [...a, ...b], seen = M_WIRE.audit(K.wire.map((m) => m.bytes), needles), control = M_WIRE.audit([M_RUN.leakyFrame(k.down, M_CHAINRUN.NOTE_B)], b);
  $('chainScanOut').innerHTML = `Looked for ${needles.length} items of private data of A and B in ${K.wire.length} frames, ${seen.bytes} bytes.<br>Found on either wire: <b class="${seen.hits ? 'cross' : 'tick'}">${seen.hits}</b>.<br>Control, a frame built to leak B's: found <b>${control.hitNames.length} of ${b.length}</b>, so the scanner can see.`;
}
// round two: A commits to a trace, B checks 8 leaves of it. Cost in ops, the same unit for the check and for a re-run.
const SPOTSIZE = { n: 448, dim: 14, epochs: 10 };
function spotCheckDemo() {
  P.A = M_SPOTRUN.createProver('A', `page|sA|${salt()}`); P.B = M_SPOT.createSpotter({ seedText: `page|sB|${salt()}` });
  const a = P.B.ask({ seed: crypto.getRandomValues(new Uint32Array(1))[0] >>> 1, ...SPOTSIZE }), w = P.A.work(a.bytes), frames = [];
  const v = P.B.check(w.bytes, P.A.provide, (from, b) => frames.push([from, b.length])), plain = M_SPOT.plainOps(a.ask), L = M_SPOT.leaves(a.ask);
  $('spotOut').innerHTML = v.accept
    ? `A did the work as ${L} leaves and committed to all of them with one root.<br>B drew <b>${v.idxs.length}</b> of them (${esc(v.idxs.join(', '))}) from its own secret, and recomputed just those.<br><span class="verdict ok">B ACCEPTS</span> for <b>${v.ops}</b> ops. A full re-run is <b>${plain}</b>: the check cost <b class="tick">${Math.round((100 * v.ops) / plain)}%</b>.<br><span class="muted">${frames.map((f) => `${f[0]} ${f[1]} bytes`).join(', ')}. B saw the model at ${v.revealed} checkpoints, and no more of it.</span>`
    : `<span class="verdict no">B REFUSES</span> at <b>${esc(v.stage)}</b>: ${esc(v.why)}.`;
}
function spotForgeDemo() {
  const trials = 30, size = M_SPOTRUN.SIZES.tamper, cell = M_SPOTRUN.tamperCell('inflate', 1, trials, `page|${salt()}`, size);
  $('spotForgeOut').innerHTML = `A claimed more steps than it did, in <b>one</b> leaf of ${cell.L}. ${trials} times.<br>B caught it <b>${trials - cell.accepted}</b> times and let it through <b class="cross">${cell.accepted}</b>. The bound says ${cell.k} in ${cell.L}, about ${Math.round((trials * cell.k) / cell.L)} caught.<br><span class="muted">That is the price of checking less. Raise k, or fall back to the full re-run, when one wrong step matters.</span>`;
}
function scan() {
  if (!W.sent) { $('scanOut').textContent = 'Run the weld first (steps 1 and 2), then press the button.'; return; }
  const held = W.A.held[W.sent.addr], ask = W.ask.ask, needles = M_WIRE.needlesFor({ rows: M_LEARN.rows(ask), model: held.model }, M_RUN.NOTE);
  const seen = M_WIRE.audit(W.wire.map((m) => m.bytes), needles);
  const leaky = M_RUN.leakyFrame(M_RUN.contextOf(ask, W.sent.bytes), M_RUN.NOTE), control = M_WIRE.audit([leaky], needles);
  $('scanOut').innerHTML = `Looked for ${needles.length} kinds of private data (${esc(needles.map((n) => n.name).join(', '))}) in ${W.wire.length} frames, ${seen.bytes} bytes.<br>Found on the wire: <b class="${seen.hits ? 'cross' : 'tick'}">${seen.hits}</b>.<br>Control, a frame built to leak: found <b>${control.hitNames.length} of ${needles.length}</b>, so the scanner can see.`;
}
async function same() {
  const run = S.run, mine = M_RUN.honestLeg(3).honest.first, chain = S.chain && S.chain.honest ? M_CHAINRUN.honestLeg(3).honest.first : null;
  const line = (a, b, i) => `${i + 1}. recorded <code>${esc(short(a))}</code><br>   here     <code>${esc(short(b))}</code> ${a === b ? '<span class="tick">identical</span>' : '<span class="cross">DIFFERENT</span>'}`;
  $('sameOut').innerHTML = run && run.honest ? run.honest.first.map((a, i) => line(a, mine[i], i)).join('<br>') + (chain ? '<br>Second edge, the work B did for C:<br>' + S.chain.honest.first.map((a, i) => line(a, chain[i], i)).join('<br>') : '') : 'There is no recorded run yet.';
}

// the buyer's own arithmetic: nothing in it is ours
function calc() {
  const vals = ['calcN', 'calcMin', 'calcRate', 'calcRerun'].map((id) => $(id).value), nums = vals.map((v) => (String(v).trim() === '' ? NaN : Number(v)));
  if (nums.some((x) => !Number.isFinite(x) || x < 0)) { $('calcOut').textContent = 'Fill in all four numbers, each zero or more.'; return; }
  const [n, min, rate, rerun] = nums, today = (n * min * rate) / 60, receipts = n * rerun, saving = today - receipts, even = n > 0 ? today / n : 0;
  const fmt = (x) => (Math.round(x * 100) / 100).toLocaleString('en-GB');
  $('calcOut').innerHTML = `Checking by hand today: <b>${fmt(today)}</b> a month.<br>Re-running every result: <b>${fmt(receipts)}</b> a month.<br>${saving >= 0 ? `Difference in your favour: <b class="tick">${fmt(saving)}</b> a month.` : `Re-running costs <b class="cross">${fmt(-saving)}</b> a month more than checking by hand.`}<br><span class="muted">Re-running is cheaper than a person only while one re-run costs less than ${fmt(even)}.</span>`;
}

const statsHtml = (rc, file, what) => (rc.length ? rc.map((r) => `<div class="stat reveal"><div class="n"><span class="was">${esc(r.was)}</span><span class="arrow">→</span><span class="now">${esc(r.now)}</span></div><div class="lab">${esc(r.label)}</div><a class="src" href="${file}">receipt: the recorded run ↗</a></div>`).join('') : `<div class="stat reveal"><div class="n"><span class="wait">—</span></div><div class="lab">${what} ${SEALING}</div></div>`);
const stackHtml = (verdicts) => verdicts.map((v) => `<div class="srow ${v.pass === false ? 'red' : v.pass === null ? 'gold' : ''}"><div class="d">${v.id}</div><div class="nm"><b>${esc(v.name)}</b><span>${esc(v.result)}</span>${v.pass === true ? '<span class="tag cy">pass</span>' : v.pass === false ? '<span class="tag rd">fail · kept</span>' : SEALING}<details class="bar"><summary>the bar, fixed before the run</summary><span>${esc(v.bar)}</span></details></div></div>`).join('');
function render() {
  S.verdicts = CLAIMS.verdicts(S.run); S.chainVerdicts = CHAINCLAIMS.verdicts(S.chain);
  $('receipts').innerHTML = statsHtml(CLAIMS.receipts(S.run), 'data/run.json', 'The first sealed run.');
  $('claimStack').innerHTML = stackHtml(S.verdicts);
  $('chainReceipts').innerHTML = statsHtml(CHAINCLAIMS.receipts(S.chain), 'data/chain.json', 'The first sealed chain run.');
  $('chainStack').innerHTML = stackHtml(S.chainVerdicts);
  S.spotVerdicts = SPOTCLAIMS.verdicts(S.spot);
  $('spotReceipts').innerHTML = statsHtml(SPOTCLAIMS.receipts(S.spot), 'data/spot.json', 'The first sealed spot-check run.');
  $('spotStack').innerHTML = stackHtml(S.spotVerdicts);
  const all = [...S.verdicts, ...S.chainVerdicts, ...S.spotVerdicts], n = (p) => all.filter((v) => v.pass === p).length, m = (p) => S.chainVerdicts.filter((v) => v.pass === p).length;
  $('facet').innerHTML = S.run ? 'Each lit face is a tested claim · point at one' : 'Sealing now · the gold faces are its claims';
  $('tally').innerHTML = S.run ? `${n(true)} claims passed · ${n(false)} failed and kept` : 'Sealing now.';
  $('spotFacet').innerHTML = S.spot ? `Sealed: ${S.spotVerdicts.filter((v) => v.pass === true).length} of ${S.spotVerdicts.length} claims passed. W8 stays red as round one.` : 'Sealing now.';
  $('chainFacet').innerHTML = S.chain ? `Sealed: ${m(true)} of ${S.chainVerdicts.length} claims passed, ${m(false)} failed and kept.` : 'Sealing now.';
  if (S.crystal) S.crystal.setFaces(Array.from({ length: 32 }, (_, i) => (all[i] ? (all[i].pass === true ? 1 : all[i].pass === false ? 3 : 2) : 0)));
}
function rejudge() {
  const again = [...CLAIMS.verdicts(S.run), ...CHAINCLAIMS.verdicts(S.chain), ...SPOTCLAIMS.verdicts(S.spot)];
  $('rejudgeOut').innerHTML = S.run ? `<span class="tick">Judged again here.</span> ${again.map((v) => `${v.id} ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL' : 'pending'}`).join(', ')}` : 'There is no recorded run yet: every claim is pending.';
}
const ready = (async () => {
  const published = await getJSON('data/published.json');
  S.run = published && published.run ? await getJSON('data/run.json') : null;   // asked for only when it is on file
  const chainPublished = await getJSON('data/chain-published.json');
  S.chain = chainPublished && chainPublished.run ? await getJSON('data/chain.json') : null;
  const spotPublished = await getJSON('data/spot-published.json');
  S.spot = spotPublished && spotPublished.run ? await getJSON('data/spot.json') : null;
  $('forgery').innerHTML = M_RUN.FORGERIES.map((f) => `<option value="${esc(f.id)}">${esc(LABELS[f.id])}</option>`).join('');
  $('chainForgery').innerHTML = ['up', 'down'].map((w) => `<optgroup label="${w === 'up' ? 'Against A\'s receipt, as C audits it' : 'Against B\'s work, as C verifies it'}">${M_CHAINRUN.CLASSES.filter((c) => c.where === w).map((c) => `<option value="${w}|${esc(c.id)}">${esc(LABELS[c.id])}</option>`).join('')}</optgroup>`).join('');
  render(); resetDemo();
  $('saveResult').addEventListener('click', saveResult);
  $('askBtn').addEventListener('click', stepAsk); $('workBtn').addEventListener('click', stepWork); $('verifyBtn').addEventListener('click', stepVerify); $('resetBtn').addEventListener('click', resetDemo);
  $('forgeBtn').addEventListener('click', forge); $('scanBtn').addEventListener('click', scan); $('sameBtn').addEventListener('click', same); $('rejudge').addEventListener('click', rejudge); $('calcBtn').addEventListener('click', calc);
  $('chainBtn').addEventListener('click', runChain); $('chainForgeBtn').addEventListener('click', chainForge); $('chainScanBtn').addEventListener('click', chainScan);
  $('spotBtn').addEventListener('click', spotCheckDemo); $('spotForgeBtn').addEventListener('click', spotForgeDemo);
  S.crystal = CRYSTAL.mount($('crystal'), { energy: 0.9 });
  if (S.crystal) { render(); S.crystal.onHover((i) => { const v = [...S.verdicts, ...S.chainVerdicts, ...S.spotVerdicts][i]; if (v) $('facet').innerHTML = `<b>${v.id} ${esc(v.name)}</b> · ${v.pass === true ? 'pass' : v.pass === false ? 'FAIL, kept' : 'sealing now'} · ${esc(v.result)}`; }); HOUSE.bindScroll(S.crystal, 0.9); }
  HOUSE.reveal(document); HOUSE.light(document);
})();
window.__build = { ready, S, W, K, render, rejudge, calc, stepAsk, stepWork, stepVerify, forge, scan, same, resetDemo, runChain, chainForge, chainScan, spotCheckDemo, spotForgeDemo, P };

// save what is on the glass, as it stands: every answer, and what the visitor typed
function saveResult() {
  const lines = [document.title, location.href.split('#')[0], new Date().toISOString(), ''];
  for (const g of document.querySelectorAll('.glass')) {
    lines.push(g.innerText.trim());
    for (const el of g.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=password]),select,textarea')) if (el.value) lines.push((el.getAttribute('aria-label') || (el.labels && el.labels[0] && el.labels[0].innerText.split('\n')[0].trim()) || el.id) + ': ' + el.value);
    lines.push('', '---', '');
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/plain' }));
  a.download = 'node-weld-result.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
