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
