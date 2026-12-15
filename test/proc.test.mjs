// proc.test.mjs — the two-real-processes leg, end to end at a small size: separate operating-system processes, A's folder
// deleted before B verifies, the relay's frames scanned, B's verdicts equal to a twin's.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { twoProcLeg } from '../scripts/twoproc.mjs';

test('two real processes: only ask and deliver frames cross, nothing private is on the wire, B accepts after A is gone', async () => {
  const w = await twoProcLeg({ honest: 2 });
  assert.equal(w.honest, 2); assert.equal(w.forged, 6); assert.deepEqual(w.frames, { ask: 8, deliver: 8, other: 0 }); assert.equal(w.hits, 0); assert.equal(w.aFolderGone, true);
  assert.deepEqual(w.needles, ['note', 'rows-json', 'rows-text', 'weights-bytes', 'weights-hex', 'weights-json']); assert.deepEqual(w.control.found, w.needles); assert.equal(w.control.refusedAt, 'schema');
  assert.equal(w.afterDelete, 2); assert.equal(w.forgedAccepted, 0); assert.equal(w.verdictsMatch, 8); assert.equal(w.forgedLeakSeen, true); assert.ok(w.dataBytes > 3000);
  assert.deepEqual(w.stages, ['accept', 'accept', 'rerun', 'address', 'bound', 'schema', 'light', 'schema']);
  assert.ok(w.bytes > 0 && w.bytes < w.dataBytes, 'the wire carried less than the data it stands for');
}, { timeout: 180000 });
