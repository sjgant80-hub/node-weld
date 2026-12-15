// run2.mjs — make the sealed chain run, or check it. The run is made from nothing (every nonce, size and forgery follows
// from the seed) and records the SHA-256 of SEAL2.json it was made under; a run made under another seal does not count.
//   node scripts/run2.mjs            make data/chain.json (and mark it published)
//   node scripts/run2.mjs --check    CI: make it again and require the same bytes as the committed file
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { makeChainRun } from '../src/chainrun.mjs';
import { threeProcLeg } from './threeproc.mjs';

if (!existsSync('SEAL2.json')) { console.error('no SEAL2.json: seal first (node scripts/seal2.mjs)'); process.exit(2); }
const seal = createHash('sha256').update(readFileSync('SEAL2.json')).digest('hex');
const started = Date.now(), base = makeChainRun();
const run = { ...base, wire: await threeProcLeg(), seal };
const text = JSON.stringify(run, null, 1) + '\n';
console.log(`made in ${Math.round((Date.now() - started) / 1000)} s under seal ${seal.slice(0, 12)}`);
if (process.argv[2] === '--check') {
  const same = existsSync('data/chain.json') && readFileSync('data/chain.json', 'utf8') === text;
  console.log(same ? 'the chain run, made again from nothing, is the committed chain run' : 'the chain run made again differs from data/chain.json');
  process.exit(same ? 0 : 1);
}
writeFileSync('data/chain.json', text);
writeFileSync('data/chain-published.json', JSON.stringify({ v: 'node-weld-chain-published/1', run: true }, null, 1) + '\n');
console.log('data/chain.json written');
