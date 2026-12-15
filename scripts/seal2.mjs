// seal2.mjs — freeze everything that can change a chain result before the sealed chain run is made: the three chain
// kernels, the two chain process harnesses and the second claims file. Writes SEAL2.json (a SHA-256 of each file's
// bytes). The first edge's seal (SEAL.json) is a different file and is not touched. A chain run counts only when it
// records this seal's own hash.
//   node scripts/seal2.mjs            make the seal
//   node scripts/seal2.mjs --check    CI: every sealed file still has the bytes it froze
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(b).digest('hex');
export const sealed = () => ['src/chain.mjs', 'src/chainrun.mjs', 'src/chainclaims.mjs', 'scripts/linkproc.mjs', 'scripts/threeproc.mjs', 'CLAIMS2.md'];
if (process.argv[1] && process.argv[1].endsWith('seal2.mjs')) {
  if (process.argv[2] === '--check') {
    if (!existsSync('SEAL2.json')) { console.log('no second seal yet: nothing sealed can have changed'); process.exit(0); }
    const seal = JSON.parse(readFileSync('SEAL2.json', 'utf8')), changed = Object.entries(seal.files).filter(([f, h]) => !existsSync(f) || sha(readFileSync(f)) !== h).map(([f]) => f);
    console.log(changed.length ? `changed after the second seal: ${changed.join(', ')}` : `every sealed file has the bytes it froze (${Object.keys(seal.files).length} files)`);
    process.exit(changed.length ? 1 : 0);
  }
  const files = Object.fromEntries(sealed().map((f) => { const b = readFileSync(f); if (b.includes(13)) throw new Error(`${f} has a carriage return: the seal hashes LF bytes only`); return [f, sha(b)]; }));
  writeFileSync('SEAL2.json', JSON.stringify({ v: 'node-weld-seal/2', note: 'every file that can change a chain result, frozen before the sealed chain run', files }, null, 1) + '\n');
  console.log(`SEAL2.json: ${Object.keys(files).length} files · seal sha256 ${sha(readFileSync('SEAL2.json')).slice(0, 12)}`);
}
