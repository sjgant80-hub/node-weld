// twoproc.mjs — the two-real-processes leg of the sealed run. A and B are separate operating-system processes with their
// own folders; the only thing between them is this relay, which keeps every frame it carries. A makes the work and is
// then stopped and its folder DELETED; B verifies afterwards. The relay's frames are scanned, raw and with the LIGHT
// body opened, for A's rows, A's weights (as text, as bytes, as hex) and A's private note. The same asks and frames are
// then given to a twin of B in this process, and the two verdicts are compared. The record it returns is the run's `wire`.
//   node scripts/twoproc.mjs        prints the record
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { createNode } from '../src/node.mjs';
import { rows } from '../src/learn.mjs';
import { fromHex, toHex, needlesFor, audit, makeTap } from '../src/wire.mjs';
import { SEED, NOTE, streamOf, paramsFor, contextOf, leakyFrame, FORGERIES } from '../src/run.mjs';
import { loadStore } from '../vendor/light/light-store.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const CLASSES = ['edit-resealed', 'wrong-address', 'wrong-kernel', 'carries-verdict', 'empty-body', 'carries-rows'];

function start(name, dir, seedText, note) {
  const p = spawn(process.execPath, [join(here, 'proc.mjs'), name, dir, seedText, note], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = [], rl = createInterface({ input: p.stdout });
  rl.on('line', (l) => waiting.shift()(JSON.parse(l)));
  return {
    call: (c) => new Promise((ok) => { waiting.push(ok); p.stdin.write(JSON.stringify(c) + '\n'); }),
    stop: () => new Promise((ok) => { p.on('close', ok); p.stdin.write('{"cmd":"quit"}\n'); }),
  };
}

export async function twoProcLeg({ honest = 6, folder = mkdtempSync(join(tmpdir(), 'node-weld-')) } = {}) {
  const dirA = join(folder, 'A'), dirB = join(folder, 'B'), seedB = `${SEED}|B|proc`;
  const A = start('A', dirA, `${SEED}|A|proc`, NOTE), B = start('B', dirB, seedB, ''), tap = makeTap(), r = streamOf('proc');
  const cases = [], total = honest + CLASSES.length;
  // 1. B asks, A works: every frame goes through the relay and is kept
  for (let i = 0; i < total; i++) {
    const params = paramsFor(r, 6, 8), asked = await B.call({ cmd: 'ask', params });
    tap.push('B>A', fromHex(asked.frame));
    const worked = await A.call({ cmd: 'work', frame: asked.frame });
    tap.push('A>B', fromHex(worked.frame));   // what A put on the wire
    cases.push({ params, ask: asked.ask, askFrame: asked.frame, deliver: fromHex(worked.frame), addr: worked.addr });
  }
  // 2. what A holds, read from A's own folder while it is there; then A is stopped and its folder is deleted
  const held = loadStore(join(dirA, 'held.store'), {}), needles = [];
  let dataBytes = 0;
  for (const c of cases) {
    const m = held[c.addr].model, d = rows(c.ask);
    needles.push(...needlesFor({ rows: d, model: m }, NOTE));
    dataBytes += held[c.addr].rows.length + m.length * 4;
  }
  await A.stop();
  rmSync(dirA, { recursive: true, force: true });
  const gone = !existsSync(dirA);
  // 3. B verifies, with A gone: the first `honest` cases as A delivered them, the rest as a forger altered them
  const frames = cases.map((c, i) => (i < honest ? c.deliver : FORGERIES.find((f) => f.id === CLASSES[i - honest]).make(contextOf(c.ask, c.deliver), i)));
  const verdicts = [], forged = frames.slice(honest);
  for (const f of frames) verdicts.push(await B.call({ cmd: 'verify', frame: toHex(f) }));
  await B.stop();
  // 4. the twin of B: the same asks in the same order, the same frames, in this process
  const twin = createNode({ name: 'B', seedText: seedB });
  for (const c of cases) twin.ask(c.params);
  const twinVerdicts = frames.map((f) => twin.verify(f));
  // 5. the scan of what A and B really sent each other, and the control that proves the scanner can see
  const seen = audit(tap.frames.map((f) => f.bytes), needles), names = [...new Set(needles.map((n) => n.name))].sort();
  const control = audit([leakyFrame(contextOf(cases[0].ask, cases[0].deliver), NOTE)], needlesFor({ rows: rows(cases[0].ask), model: held[cases[0].addr].model }, NOTE));
  const rowsLeak = verdicts[honest + CLASSES.indexOf('carries-rows')];
  return {
    honest, forged: CLASSES.length, frames: seen.frames, bytes: seen.bytes, hits: seen.hits, needles: names, dataBytes,
    control: { found: control.hitNames, refusedAt: rowsLeak.stage }, afterDelete: verdicts.slice(0, honest).filter((v) => v.accept).length, aFolderGone: gone,
    forgedAccepted: verdicts.slice(honest).filter((v) => v.accept).length,
    verdictsMatch: verdicts.filter((v, i) => JSON.stringify(v) === JSON.stringify(twinVerdicts[i])).length,
    forgedLeakSeen: audit(forged, needles).hitNames.length > 0,
    stages: verdicts.map((v) => v.stage ?? 'accept'),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(JSON.stringify(await twoProcLeg(), null, 1));
