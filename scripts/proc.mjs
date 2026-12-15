// proc.mjs — one node as its own operating-system process, with its own folder. It reads one JSON command a line on its
// standard input and writes one JSON answer a line on its standard output; the logic is src/node.mjs's handle(). The
// node's memory (journal) and data (what it made) are kept in its folder as LIGHT stores; it reads nothing else.
//   node scripts/proc.mjs <name> <folder> <seedText> [note]
import { createInterface } from 'node:readline';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createNode } from '../src/node.mjs';
import { loadStore, writeStore } from '../vendor/light/light-store.mjs';

const [name, dir, seedText, note = ''] = process.argv.slice(2);
mkdirSync(dir, { recursive: true });
const node = createNode({ name, seedText, note, store: { load: (k) => loadStore(join(dir, `${k}.store`), undefined), save: (k, v) => writeStore(join(dir, `${k}.store`), v) } });
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  let c = null;
  try { c = JSON.parse(line); } catch { /* answered below */ }
  if (c && c.cmd === 'quit') process.exit(0);
  process.stdout.write(JSON.stringify(node.handle(c)) + '\n');
});
