// gates.mjs (node-weld) — run the witness mutation gate on every gated file and record the result in data/gates.json.
//   node scripts/gates.mjs --witness <path to witness.mjs> [--check] [--only <file>]
// --check (CI): every gate must be CLEAN and match the committed counts, or this exits 1. Nothing is exempted:
// a file listed under "nothing to mutate" is listed with its reason, and is never counted as a pass.
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

export const GATED = [
  ['src/learn.mjs', ['test/learn.test.mjs']],
  ['src/receipt.mjs', ['test/receipt.test.mjs']],
  ['src/wire.mjs', ['test/wire.test.mjs']],
  ['src/node.mjs', ['test/node.test.mjs']],
  ['src/run.mjs', ['test/run.test.mjs']],
  ['src/claims.mjs', ['test/claims.test.mjs']],
  ['src/chain.mjs', ['test/chain.test.mjs']],
  ['src/chainrun.mjs', ['test/chainrun.test.mjs']],
  ['src/chainclaims.mjs', ['test/chainclaims.test.mjs']],
  ['src/spot.mjs', ['test/spot.test.mjs']],
  ['src/spotrun.mjs', ['test/spotrun.test.mjs']],
  ['src/spotclaims.mjs', ['test/spotclaims.test.mjs']],
  ['genome/cell.mjs', ['test/page.test.mjs']],
];
export const NOTHING_TO_MUTATE = {
  'genome/io.mjs, judge.mjs, lane.mjs, health.mjs, tombstone.mjs': "the estate genome's hook template, byte for byte; gated in estate-genome",
  'vendor/house/**': 'the house kit and its ship gate, byte for byte; gated in house-standard',
  'vendor/light/**': 'LIGHT (pinned by SHA-256 in vendor/light/SOURCE.json, held by test/light.test.mjs) and its store shim, byte for byte; the shim is mutation-gated in house-standard, the codec in konomi-tongue. Its sha256.mjs is the SHA-256 the kernels use, and test/learn.test.mjs and test/receipt.test.mjs check what is built on it against node:crypto',
  'scripts/proc.mjs, scripts/twoproc.mjs': 'the two-real-processes harness: a process wrapper that reads a JSON command a line and calls the gated node.handle(), and the relay that joins two of them and keeps every frame. Their logic is in the gated kernels (node, wire, run); CI runs the whole leg again (scripts/run.mjs --check) and test/proc.test.mjs runs it end to end',
  'scripts/linkproc.mjs, scripts/threeproc.mjs': 'the three-real-processes harness of the second edge: a process wrapper that reads a JSON command a line and calls the gated link.handle(), and the relay that joins three of them, keeps every frame and scans C\'s own folder. Their logic is in the gated kernels (chain, chainrun, wire, node); CI runs the whole leg again (scripts/run2.mjs --check) and test/threeproc.test.mjs runs it end to end',
  'scripts/run.mjs, scripts/run2.mjs, scripts/run3.mjs, scripts/seal2.mjs, scripts/seal3.mjs, scripts/seed.mjs and the other scripts': 'command-line wrappers around the gated kernels (the run, the claims file, the seal, the page build); CI runs run --check, claims-md --check and the seal check',
  'page/app.js': 'the page script: held by test/page.test.mjs (no dead button, no broken link, built exactly from its parts, the demo run end to end) and by reading the page in a browser, not by mutation',
};

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? null : args[i + 1]; };
const witness = opt('--witness'), only = opt('--only'), checkMode = args.includes('--check');
// --list: the gated files as JSON, so CI can gate each in a job of its own (one job for all would run for hours)
if (args.includes('--list')) { console.log(JSON.stringify(GATED.map(([f]) => f))); process.exit(0); }
// --record: the committed record lists exactly the gated files, each CLEAN, and its totals are theirs
if (args.includes('--record')) {
  const g = existsSync('data/gates.json') ? JSON.parse(readFileSync('data/gates.json', 'utf8')) : { files: {} }, rows = Object.values(g.files || {});
  const same = JSON.stringify(Object.keys(g.files || {}).sort()) === JSON.stringify(GATED.map(([f]) => f).sort());
  const ok = same && g.clean === true && rows.every((f) => f.clean === true) && g.total === rows.reduce((a, f) => a + f.total, 0) && g.killed === rows.reduce((a, f) => a + f.killed, 0);
  console.log(ok ? `the gate record lists all ${rows.length} gated files, each CLEAN: ${g.killed}/${g.total}` : 'the gate record is incomplete, not clean, or its totals are not its files\'');
  process.exit(ok ? 0 : 1);
}
if (!witness || !existsSync(witness)) { console.error('usage: node scripts/gates.mjs --witness <witness.mjs> [--check] [--only <file>]'); process.exit(2); }

const committed = existsSync('data/gates.json') ? JSON.parse(readFileSync('data/gates.json', 'utf8')) : { files: {} };
// a file that is no longer gated (renamed or removed) is dropped from the record, never kept as a pass or a fail
const files = Object.fromEntries(Object.entries(committed.files).filter(([f]) => GATED.some(([g]) => g === f)));
let bad = 0;
for (const [file, tests] of GATED) {
  if (only && only !== file) continue;
  const r = spawnSync(process.execPath, [witness, 'mutate', file, '--cap', '100000', '--timeout', '120000', '--test', 'node', '--test', ...tests], { encoding: 'utf8', maxBuffer: 64 << 20 });
  const out = r.stdout || '';
  let j = null;
  try { j = JSON.parse(out.slice(out.indexOf('{'), out.lastIndexOf('}') + 1)); } catch { j = null; }
  const got = j ? { total: j.total, killed: j.killed, ignored: (j.ignored || []).length, clean: j.clean === true } : { total: 0, killed: 0, ignored: 0, clean: false };
  const was = committed.files[file];
  const drift = checkMode && (!was || was.total !== got.total || was.killed !== got.killed || (was.ignored || 0) !== got.ignored);
  if (!got.clean || drift) bad++;
  console.log(`${got.clean ? 'CLEAN' : 'NOT CLEAN'} ${got.killed}/${got.total}  ${file}${drift ? '  (differs from data/gates.json)' : ''}`);
  if (j && !got.clean) for (const s of j.survived || []) console.log('  survivor: ' + JSON.stringify(s).slice(0, 200));
  files[file] = got;
}
if (!checkMode) {
  const total = Object.values(files).reduce((a, f) => a + f.total, 0), killed = Object.values(files).reduce((a, f) => a + f.killed, 0);
  writeFileSync('data/gates.json', JSON.stringify({ witness: 'v0.6', total, killed, clean: Object.values(files).every((f) => f.clean), files, nothingToMutate: NOTHING_TO_MUTATE }, null, 1) + '\n');
}
process.exit(bad ? 1 : 0);
