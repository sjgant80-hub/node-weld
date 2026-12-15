// seal3.mjs — freeze everything that can change a spot-check result before the sealed spot run is made: the three
// round-two kernels and the third claims file. Writes SEAL3.json (a SHA-256 of each file's bytes). The first edge's seal
// and the chain's are different files and are not touched. A spot run counts only when it records this seal's hash.
//   node scripts/seal3.mjs            make the seal
//   node scripts/seal3.mjs --check    CI: every sealed file still has the bytes it froze
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';

const sha = (b) => createHash('sha256').update(b).digest('hex');
export const sealed = () => ['src/spot.mjs', 'src/spotrun.mjs', 'src/spotclaims.mjs', 'CLAIMS3.md'];
if (process.argv[1] && process.argv[1].endsWith('seal3.mjs')) {
  if (process.argv[2] === '--check') {
    if (!existsSync('SEAL3.json')) { console.log('no third seal yet: nothing sealed can have changed'); process.exit(0); }
    const seal = JSON.parse(readFileSync('SEAL3.json', 'utf8')), changed = Object.entries(seal.files).filter(([f, h]) => !existsSync(f) || sha(readFileSync(f)) !== h).map(([f]) => f);
    console.log(changed.length ? `changed after the third seal: ${changed.join(', ')}` : `every sealed file has the bytes it froze (${Object.keys(seal.files).length} files)`);
    process.exit(changed.length ? 1 : 0);
  }
  const files = Object.fromEntries(sealed().map((f) => { const b = readFileSync(f); if (b.includes(13)) throw new Error(`${f} has a carriage return: the seal hashes LF bytes only`); return [f, sha(b)]; }));
  writeFileSync('SEAL3.json', JSON.stringify({ v: 'node-weld-seal/3', note: 'every file that can change a spot-check result, frozen before the sealed spot run', files }, null, 1) + '\n');
  console.log(`SEAL3.json: ${Object.keys(files).length} files · seal sha256 ${sha(readFileSync('SEAL3.json')).slice(0, 12)}`);
}
