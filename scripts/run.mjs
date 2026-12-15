// run.mjs — make the sealed run, or check it. The run is made from nothing (every nonce, size and forgery follows from
// the seed) and records the SHA-256 of SEAL.json it was made under; a run made under another seal does not count.
//   node scripts/run.mjs            make data/run.json (and mark it published)
//   node scripts/run.mjs --check    CI: make it again and require the same bytes as the committed file
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { makeRun } from '../src/run.mjs';
import { twoProcLeg } from './twoproc.mjs';

if (!existsSync('SEAL.json')) { console.error('no SEAL.json: seal first (node scripts/seal.mjs)'); process.exit(2); }
const seal = createHash('sha256').update(readFileSync('SEAL.json')).digest('hex');
const started = Date.now(), base = makeRun();
const run = { ...base, wire: await twoProcLeg(), seal };
const text = JSON.stringify(run, null, 1) + '\n';
console.log(`made in ${Math.round((Date.now() - started) / 1000)} s under seal ${seal.slice(0, 12)}`);
if (process.argv[2] === '--check') {
  const same = existsSync('data/run.json') && readFileSync('data/run.json', 'utf8') === text;
  console.log(same ? 'the run, made again from nothing, is the committed run' : 'the run made again differs from data/run.json');
  process.exit(same ? 0 : 1);
}
writeFileSync('data/run.json', text);
writeFileSync('data/published.json', JSON.stringify({ v: 'node-weld-published/1', run: true }, null, 1) + '\n');
console.log('data/run.json written');
