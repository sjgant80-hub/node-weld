// threeproc.mjs — the three-real-processes leg of the sealed chain run. A, B and C are separate operating-system
// processes with their own folders; the only thing between them is this relay, which keeps every frame it carries.
// B asks A and re-runs it (edge one); B relays A's receipt to C, who re-runs it; C asks B for refine/1 on it and B works
// (edge two). Then A and B are stopped and BOTH folders are DELETED, and only then does C verify B's work. Every frame,
// and C's own folder, is scanned (raw, and with each LIGHT body opened) for A's and B's rows, weights (as text, as bytes,
// as hex) and private notes. The same asks and frames are given to a twin of C in this process and the verdicts compared.
//   node scripts/threeproc.mjs        prints the record
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { rows } from '../src/learn.mjs';
import { seedFrom, createLink } from '../src/chain.mjs';
import { fromHex, toHex, needlesFor, audit, makeTap, scan } from '../src/wire.mjs';
import { ascii } from '../src/receipt.mjs';
import { paramsFor, contextOf, leakyFrame } from '../src/run.mjs';
import { SEED2, NOTE_A, NOTE_B, stream, refineContext, CLASSES } from '../src/chainrun.mjs';
import { loadStore } from '../vendor/light/light-store.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const DOWN = ['edit-resealed', 'wrong-address', 'wrong-kernel', 'ignore-upstream', 'splice-edge1', 'carries-verdict', 'carries-rows', 'empty-body'];
const UP = ['edit-resealed', 'wrong-address', 'wrong-kernel', 'carries-verdict', 'empty-body'];
const cls = (where, id) => CLASSES.find((c) => c.where === where && c.id === id);

function start(name, dir, seedText, note) {
  const p = spawn(process.execPath, [join(here, 'linkproc.mjs'), name, dir, seedText, note], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = [], rl = createInterface({ input: p.stdout });
  rl.on('line', (l) => waiting.shift()(JSON.parse(l)));
  return {
    call: (c) => new Promise((ok) => { waiting.push(ok); p.stdin.write(JSON.stringify(c) + '\n'); }),
    stop: () => new Promise((ok) => { p.on('close', ok); p.stdin.write('{"cmd":"quit"}\n'); }),
  };
}
/** a folder as a scanner reads it: every file's raw bytes and, for a LIGHT store, what it holds once opened */
const folderHits = (dir, needles) => {
  const hits = [];
  for (const f of readdirSync(dir)) {
    hits.push(...scan(readFileSync(join(dir, f)), needles), ...scan(ascii(JSON.stringify(loadStore(join(dir, f), null))), needles));
  }
  return [...new Set(hits)].sort();
};

export async function threeProcLeg({ honest = 4, folder = mkdtempSync(join(tmpdir(), 'node-weld-chain-')) } = {}) {
  const [dirA, dirB, dirC] = ['A', 'B', 'C'].map((n) => join(folder, n)), seedC = `${SEED2}|C|proc`;
  const A = start('A', dirA, `${SEED2}|A|proc`, NOTE_A), B = start('B', dirB, `${SEED2}|B|proc`, NOTE_B), C = start('C', dirC, seedC, '');
  const tap = makeTap(), ra = stream('proc|a'), rb = stream('proc|b'), cases = [], total = honest + DOWN.length, audits = [];
  // 1. edge one (B asks A, A works, B re-runs), the relay of A's receipt to C (C re-runs it), edge two (C asks B on that upstream, B works)
  for (let i = 0; i < total; i++) {
    const pa = paramsFor(ra, 6, 8), pb = paramsFor(rb, 6, 8);
    const asked = await B.call({ cmd: 'ask', params: pa }); tap.push('B>A', fromHex(asked.frame));
    const worked = await A.call({ cmd: 'work', frame: asked.frame }); tap.push('A>B', fromHex(worked.frame));
    const took = await B.call({ cmd: 'take', frame: worked.frame });
    tap.push('B>C', fromHex(worked.frame));
    const au = await C.call({ cmd: 'audit', frame: worked.frame }); audits.push(au);
    const c = await C.call({ cmd: 'askOn', addr: worked.addr, params: pb }); tap.push('C>B', fromHex(c.frame));
    const wb = await B.call({ cmd: 'work', frame: c.frame }); tap.push('B>C', fromHex(wb.frame));
    cases.push({ pa, pb, askA: asked.ask, askC: c.ask, aFrame: fromHex(worked.frame), aAddr: worked.addr, bFrame: fromHex(wb.frame), bAddr: wb.addr, took: took.accept, audited: au.accept });
  }
  // 2. what A and B hold, read from their own folders while they are there (and the scanner shown to see inside a folder); then both are stopped and both folders deleted
  const heldA = loadStore(join(dirA, 'held.store'), {}), heldB = loadStore(join(dirB, 'held.store'), {}), needlesA = [], needlesB = [];
  let dataBytes = 0;
  const ctxOf = (c) => { const up = { addr: c.aAddr, receipt: contextOf(c.askA, c.aFrame).r() }; return { up, down: refineContext(c.askC, c.bFrame, up) }; };
  for (const c of cases) {
    const { up } = ctxOf(c);
    needlesA.push(...needlesFor({ rows: rows(c.askA), model: heldA[c.aAddr].model }, NOTE_A));
    needlesB.push(...needlesFor({ rows: rows({ ...c.askC, seed: seedFrom(up, c.askC) }), model: heldB[c.bAddr].model }, NOTE_B));
    dataBytes += heldA[c.aAddr].rows.length + heldA[c.aAddr].model.length * 4 + heldB[c.bAddr].rows.length + heldB[c.bAddr].model.length * 4;
  }
  const needles = [...needlesA, ...needlesB], folderControl = folderHits(dirB, needlesB);
  await A.stop(); await B.stop();
  rmSync(dirA, { recursive: true, force: true }); rmSync(dirB, { recursive: true, force: true });
  const gone = [!existsSync(dirA), !existsSync(dirB)];
  // 3. C verifies, with A and B gone: the first `honest` deliveries as B shipped them, the rest as a forger altered them; then the forged upstreams
  const forgedDown = DOWN.map((id, j) => { const c = cases[honest + j], x = ctxOf(c); x.down.upBytes = c.aFrame; return cls('down', id).make(x.down, j); });
  const frames = cases.map((c, i) => (i < honest ? c.bFrame : forgedDown[i - honest]));
  const forgedUp = UP.map((id, j) => cls('up', id).make(contextOf(cases[j].askA, cases[j].aFrame), j));
  const verdicts = [], upVerdicts = [];
  for (const f of frames) verdicts.push(await C.call({ cmd: 'verify', frame: toHex(f) }));
  for (const f of forgedUp) upVerdicts.push(await C.call({ cmd: 'audit', frame: toHex(f) }));
  const cHits = folderHits(dirC, needles);
  await C.stop();
  // 4. the twin of C: the same upstreams audited and asked in the same order, then the same frames, in this process
  const twin = createLink({ name: 'C', seedText: seedC }), twinAudits = [];
  for (const c of cases) { twinAudits.push(twin.audit(c.aFrame)); twin.askOn(c.aAddr, c.pb); }
  const mine = [...audits, ...verdicts, ...upVerdicts], theirs = [...twinAudits, ...frames.map((f) => twin.verify(f)), ...forgedUp.map((f) => twin.audit(f))];
  // 5. the scan of what the three really sent each other, and the controls that prove the scanner can see
  const seen = audit(tap.frames.map((f) => f.bytes), needles), names = [...new Set(needles.map((n) => n.name))].sort();
  const c0 = cases[0], x0 = ctxOf(c0);
  const control = audit([leakyFrame(contextOf(c0.askA, c0.aFrame), NOTE_A)], needlesA.slice(0, 6)), controlB = audit([leakyFrame(x0.down, NOTE_B)], needlesB.slice(0, 6));
  const rowsLeak = verdicts[honest + DOWN.indexOf('carries-rows')];
  return {
    honest, forged: DOWN.length + UP.length, frames: seen.frames, bytes: seen.bytes, hits: seen.hits, needles: names, dataBytes,
    control: { found: control.hitNames, foundB: controlB.hitNames, refusedAt: rowsLeak.stage }, folderControl, cHits, aFolderGone: gone[0], bFolderGone: gone[1],
    afterDelete: verdicts.slice(0, honest).filter((v) => v.accept).length, edgeOne: cases.filter((c) => c.took).length, audited: cases.filter((c) => c.audited).length,
    forgedAccepted: verdicts.slice(honest).filter((v) => v.accept).length + upVerdicts.filter((v) => v.accept).length,
    verdictsMatch: mine.filter((v, i) => JSON.stringify(v) === JSON.stringify(theirs[i])).length, verdictsTotal: mine.length,
    stages: [...verdicts, ...upVerdicts].map((v) => v.stage ?? 'accept'),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(JSON.stringify(await threeProcLeg(), null, 1));
