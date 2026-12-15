// run3.mjs — make the sealed spot-check run (round two of W8), or check it. The run is made from nothing (every ask, every
// forged trace and every draw follows from the seed) and records the SHA-256 of SEAL3.json it was made under.
//   node scripts/run3.mjs            make data/spot.json (and mark it published)
//   node scripts/run3.mjs --check    CI: make it again and require the same bytes as the committed file
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { makeSpotRun } from '../src/spotrun.mjs';

if (!existsSync('SEAL3.json')) { console.error('no SEAL3.json: seal first (node scripts/seal3.mjs)'); process.exit(2); }
const seal = createHash('sha256').update(readFileSync('SEAL3.json')).digest('hex');
const started = Date.now(), run = { ...makeSpotRun(), seal };
const text = JSON.stringify(run, null, 1) + '\n';
console.log(`made in ${Math.round((Date.now() - started) / 1000)} s under seal ${seal.slice(0, 12)}`);
if (process.argv[2] === '--check') {
  const same = existsSync('data/spot.json') && readFileSync('data/spot.json', 'utf8') === text;
  console.log(same ? 'the spot run, made again from nothing, is the committed spot run' : 'the spot run made again differs from data/spot.json');
  process.exit(same ? 0 : 1);
}
writeFileSync('data/spot.json', text);
writeFileSync('data/spot-published.json', JSON.stringify({ v: 'node-weld-spot-published/1', run: true }, null, 1) + '\n');
console.log('data/spot.json written');
