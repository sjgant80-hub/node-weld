import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { page, KERNELS, body } from '../scripts/make-page.mjs';
import STANDARD from '../vendor/house/standard.mjs';
import { judge, inLane } from '../genome/cell.mjs';

const root = new URL('..', import.meta.url), ROOT = fileURLToPath(root).replace(/[\\/]$/, '');
const read = (p) => readFileSync(new URL(p, root), 'utf8').split('\r\n').join('\n');
const html = read('index.html'), seed = JSON.parse(read('seed.json'));

test('index.html is exactly the build of page/ and the kernels, baked from the recorded run', async () => {
  assert.equal(html, await page(ROOT), 'run node scripts/make-page.mjs');
});

test('every kernel is inlined byte for byte', () => {
  for (const [ns, file] of KERNELS) assert.ok(html.includes(`const ${ns} = (() => {\n${body(read(file), file).code}\n`), `${file} is not inlined as built`);
});

test('the page meets the house standard: the ship gate', () => {
  const r = STANDARD.check(html);
  assert.equal(r.pass, true, r.rules.filter((x) => !x.pass).map((x) => `${x.id} ${x.name}: ${x.why}`).join(' | '));
});

test('nothing on the page is dead: every button is wired, every link on the page has somewhere to go', () => {
  const template = read('page/template.html'), app = read('page/app.js'), ids = [...template.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  for (const m of template.matchAll(/<button[^>]*\sid="([^"]+)"/g)) assert.ok(app.includes(`$('${m[1]}').addEventListener('click'`), `the button #${m[1]} does nothing`);
  for (const m of template.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(m[1]), `a link goes to #${m[1]}, which is not on the page`);
  const visible = html.slice(html.indexOf('<body>'), html.indexOf('<script type="module">'));
  for (const m of visible.matchAll(/href="([^"#][^"]*)"/g)) if (!/^https?:/.test(m[1])) assert.ok(existsSync(new URL(m[1], root)), `a link goes to ${m[1]}, which is not in the repository`);
});

test('the genome cell tells the seed\'s good run from its bad one', async () => {
  assert.equal(await judge(seed.judge.cases.good), 'verified'); assert.equal(await judge(seed.judge.cases.bad), 'unverified');
  assert.equal(await judge(null), 'refused'); assert.equal(await inLane(seed.boundary.inLane), true); assert.equal(await inLane(seed.boundary.outOfLane), false);
  assert.ok(seed.purpose.length >= 20 && seed.purpose.length <= 400);
});

// the page's own script, run here over a stand-in for the page: press the buttons and read what it writes
async function demo(use, run) {
  const store = {}, el = (id) => (store[id] ??= { id, innerHTML: '', value: '', disabled: false, style: {}, dataset: {}, handlers: {}, addEventListener(t, f) { this.handlers[t] = f; }, click() { return this.handlers.click(); }, set textContent(v) { this.innerHTML = String(v); }, get textContent() { return this.innerHTML; } });
  const els = new Proxy(store, { get: (s, id) => el(id) });
  const doc = { documentElement: { dataset: {} }, getElementById: el, addEventListener() {}, createElement: () => el('created'), querySelectorAll: () => [] };
  const g = globalThis, keep = { document: g.document, window: g.window, fetch: g.fetch };
  g.document = doc; g.window = g;
  g.fetch = async (p) => { try { const text = readFileSync(`${ROOT}/${p}`, 'utf8'); return { ok: run !== false || !p.endsWith('run.json'), json: async () => JSON.parse(text) }; } catch { return { ok: false, json: async () => null }; } };
  try {
    const code = html.slice(html.indexOf('<script type="module">') + 22, html.lastIndexOf('</script>'));
    await import('data:text/javascript;base64,' + Buffer.from(`${code}\n// demo ${Math.random()}`).toString('base64'));
    await g.__build.ready;
    await use({ els, build: g.__build });
  } finally { g.document = keep.document; g.window = keep.window; g.fetch = keep.fetch; }
}

test('the weld demo on the page: B accepts the real receipt, and each of the sixteen forgeries is refused at its stage', () => demo(async ({ els, build }) => {
  assert.equal(els.askBtn.disabled, false); assert.equal(els.workBtn.disabled, true);
  await els.askBtn.click(); assert.equal(els.workBtn.disabled, false); assert.match(els.weldOut.innerHTML, /B asked A for work/);
  await els.workBtn.click(); assert.match(els.weldOut.innerHTML, /A keeps its rows and weights/); assert.match(els.nodeA.innerHTML, /none of it has been sent/);
  await els.verifyBtn.click(); assert.match(els.weldOut.innerHTML, /B ACCEPTS/); assert.match(els.nodeB.innerHTML, /accepted after its own re-run: <b>1<\/b>/);
  assert.equal(els.askBtn.disabled, false);
  await els.scanBtn.click(); assert.match(els.scanOut.innerHTML, /Found on the wire: <b class="tick">0<\/b>/); assert.match(els.scanOut.innerHTML, /found <b>6 of 6<\/b>/);
  const ids = [...els.forgery.innerHTML.matchAll(/value="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(ids.length, 16);
  for (const id of ids) {
    els.forgery.value = id; await els.forgeBtn.click();
    assert.match(els.forgeOut.innerHTML, /B REFUSES/, id); assert.doesNotMatch(els.forgeOut.innerHTML, /B ACCEPTED<\/span> This should not happen/, id);
    const expect = els.forgeOut.innerHTML.match(/expected: (\w+)/)[1], stage = els.forgeOut.innerHTML.match(/at <b>(\w+)<\/b>/)[1];
    assert.equal(stage, expect, id);
  }
  assert.equal(build.W.B.accepted().length, 1 + 1, 'only the honest receipt and the first delivery of the replay were ever accepted');
  els.resetBtn.click(); assert.equal(els.askBtn.disabled, false); assert.equal(els.workBtn.disabled, true); assert.match(els.wireLog.innerHTML, /Nothing has crossed yet/);
}), { timeout: 120000 });

test('the page shows the claims as pending with no run, and as ruled once a run is on file', () => demo(async ({ els }) => {
  const published = JSON.parse(read('data/published.json'));
  if (!published.run) { assert.match(els.receipts.innerHTML, /sealing now/); assert.match(els.facet.innerHTML, /Sealing now/); }
  else { assert.match(els.receipts.innerHTML, /receipt: the recorded run/); assert.match(els.claimStack.innerHTML, /W8/); }
}));

test('the buyer\'s calculator does the buyer\'s arithmetic and nothing else', () => demo(async ({ els }) => {
  const set = (n, m, r, k) => { els.calcN.value = n; els.calcMin.value = m; els.calcRate.value = r; els.calcRerun.value = k; return els.calcBtn.click(); };
  await set('400', '20', '60', '3.5'); const o = els.calcOut.innerHTML;
  assert.match(o, /Checking by hand today: <b>8,000<\/b>/); assert.match(o, /Re-running every result: <b>1,400<\/b>/); assert.match(o, /in your favour: <b class="tick">6,600<\/b>/); assert.match(o, /less than 20\./);
  await set('400', '20', '60', '30'); assert.match(els.calcOut.innerHTML, /Re-running costs <b class="cross">4,000<\/b> a month more/);
  await set('0', '20', '60', '3'); assert.match(els.calcOut.innerHTML, /Difference in your favour: <b class="tick">0<\/b>/);
  for (const bad of [['', '1', '1', '1'], ['1', '', '1', '1'], ['-1', '1', '1', '1'], ['x', '1', '1', '1'], ['1', '1', '1', '']]) { await set(...bad); assert.match(els.calcOut.innerHTML, /Fill in all four numbers/, JSON.stringify(bad)); }
}));

test('the chain demo on the page: C re-runs A and B and accepts, and each of the twenty-four forgeries is refused at its stage', () => demo(async ({ els, build }) => {
  await els.chainScanBtn.click(); assert.match(els.chainScanOut.innerHTML, /Run the chain first, then press the button/);
  await els.chainBtn.click();
  const out = els.chainOut.innerHTML;
  assert.match(out, /1\. B asked A and re-ran its receipt: <b>accepted<\/b>/); assert.match(out, /C took nobody's word and re-ran A itself: <b>same bytes<\/b>/); assert.match(out, /<span class="verdict ok">C ACCEPTS<\/span>/); assert.match(out, /5 frames crossed/);
  assert.equal(build.K.last.v.accept, true); assert.equal(build.K.C.accepted().length, 1); assert.equal(build.K.C.audited().length, 1);
  await els.chainScanBtn.click(); assert.match(els.chainScanOut.innerHTML, /Found on either wire: <b class="tick">0<\/b>/); { const f = els.chainScanOut.innerHTML.match(/found <b>(\d+) of (\d+)<\/b>/), looked = els.chainScanOut.innerHTML.match(/Looked for (\d+) items/); assert.equal(f[1], f[2]); assert.ok(Number(f[1]) >= 4 && Number(looked[1]) > Number(f[1]), 'the control finds every kind of B\'s data, and A\'s are looked for too'); }
  const opts = [...els.chainForgery.innerHTML.matchAll(/value="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(opts.length, 24); assert.equal(opts.filter((o) => o.startsWith('up|')).length, 9); assert.match(els.chainForgery.innerHTML, /<optgroup label="Against A's receipt/);
  for (const o of opts) {
    els.chainForgery.value = o; await els.chainForgeBtn.click();
    const f = els.chainForgeOut.innerHTML;
    assert.match(f, /C REFUSES/, o); assert.doesNotMatch(f, /C ACCEPTED<\/span> This should not happen/, o);
    assert.equal(f.match(/at <b>(\w+)<\/b>/)[1], f.match(/expected: (\w+)/)[1], o);
    assert.match(f, o.startsWith('up|') ? /Sent to C as A's receipt/ : /Sent to C as B's work/, o);
  }
  assert.match(els.chainForgeOut.innerHTML, /First delivery|Sent to C/);
  els.chainForgery.value = 'down|replay-twice'; await els.chainForgeBtn.click(); assert.match(els.chainForgeOut.innerHTML, /First delivery: <span class="verdict ok">ACCEPTED<\/span>[\s\S]*REFUSES<\/span> at <b>replay<\/b>/);
}), { timeout: 900000 });

test('the page shows the second edge as pending with no chain run, and as ruled once one is on file; both edges feed the crystal and the judge', () => demo(async ({ els, build }) => {
  const published = JSON.parse(read('data/chain-published.json'));
  if (!published.run) { assert.match(els.chainReceipts.innerHTML, /sealing now/); assert.match(els.chainFacet.innerHTML, /Sealing now/); assert.equal(build.S.chain, null); }
  else {
    assert.match(els.chainReceipts.innerHTML, /receipt: the recorded run/); assert.match(els.chainReceipts.innerHTML, /data\/chain\.json/); assert.match(els.chainStack.innerHTML, /C8/); assert.match(els.chainFacet.innerHTML, /^Sealed: \d of 8 claims passed, \d failed and kept\.$/);
    assert.equal(build.S.chainVerdicts.length, 8); assert.equal(build.S.verdicts.length, 8);
    els.rejudge.click(); assert.match(els.rejudgeOut.innerHTML, /C1 pass/); assert.match(els.rejudgeOut.innerHTML, /W1 pass/); assert.match(els.rejudgeOut.innerHTML, /C8 FAIL/);
    const n = (p) => [...build.S.verdicts, ...build.S.chainVerdicts, ...build.S.spotVerdicts].filter((v) => v.pass === p).length; assert.ok(els.facet.innerHTML.startsWith(`${n(true)} claims passed · ${n(false)} failed and kept`));
  }
}));

test('the spot-check demo on the page: B draws eight leaves, accepts for a fraction of a re-run, and one wrong step often slips through', () => demo(async ({ els, build }) => {
  await els.spotBtn.click();
  const o = els.spotOut.innerHTML; assert.match(o, /A did the work as \d+ leaves/); assert.match(o, /B drew <b>8<\/b> of them/); assert.match(o, /<span class="verdict ok">B ACCEPTS<\/span>/);
  const pct = Number(o.match(/the check cost <b class="tick">(\d+)%<\/b>/)[1]); assert.ok(pct > 0 && pct < 40, `the check cost ${pct}% of a re-run`);
  assert.match(o, /B saw the model at \d checkpoints/); assert.equal(build.P.B.accepted().length, 1);
  await els.spotForgeBtn.click();
  const f = els.spotForgeOut.innerHTML; assert.match(f, /in <b>one<\/b> leaf of 28\. 30 times/); const caught = Number(f.match(/B caught it <b>(\d+)<\/b> times/)[1]), through = Number(f.match(/let it through <b class="cross">(\d+)<\/b>/)[1]);
  assert.equal(caught + through, 30); assert.ok(caught >= 1 && caught <= 20, 'the bound says about 9 of 30'); assert.match(f, /8 in 28, about 9 caught/);
}), { timeout: 300000 });

test('the page shows round two as pending with no spot run, and as ruled once one is on file', () => demo(async ({ els, build }) => {
  const published = JSON.parse(read('data/spot-published.json'));
  if (!published.run) { assert.match(els.spotReceipts.innerHTML, /sealing now/); assert.match(els.spotFacet.innerHTML, /Sealing now/); assert.equal(build.S.spot, null); }
  else {
    assert.match(els.spotReceipts.innerHTML, /data\/spot\.json/); assert.match(els.spotStack.innerHTML, /S6/); assert.match(els.spotFacet.innerHTML, /^Sealed: \d of 6 claims passed\. W8 stays red as round one\.$/);
    assert.equal(build.S.spotVerdicts.length, 6); assert.match(els.claimStack.innerHTML, /W8/); assert.match(els.claimStack.innerHTML, /fail · kept/, 'round one\'s W8 is still on the page, red');
    els.rejudge.click(); assert.match(els.rejudgeOut.innerHTML, /S1 pass/); assert.match(els.rejudgeOut.innerHTML, /W8 FAIL/);
  }
}));
