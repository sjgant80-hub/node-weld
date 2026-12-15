// threeproc.test.mjs — the three-real-processes leg, end to end at a small size: separate operating-system processes,
// A's and B's folders deleted before C verifies, every frame and C's own folder scanned, C's verdicts equal to a twin's.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { threeProcLeg } from '../scripts/threeproc.mjs';

test('three real processes: only ask and deliver frames cross, nothing private is on the wire or in C\'s folder, C accepts after A and B are gone', async () => {
  const w = await threeProcLeg({ honest: 1 });
  assert.equal(w.honest, 1); assert.equal(w.forged, 13); assert.deepEqual(w.frames, { ask: 18, deliver: 27, other: 0 }); assert.equal(w.hits, 0); assert.deepEqual(w.cHits, []);
  assert.equal(w.aFolderGone, true); assert.equal(w.bFolderGone, true);
  assert.deepEqual(w.needles, ['note', 'rows-json', 'rows-text', 'weights-bytes', 'weights-hex', 'weights-json']); assert.deepEqual(w.control.found, w.needles); assert.deepEqual(w.control.foundB, w.needles); assert.equal(w.control.refusedAt, 'schema');
  assert.deepEqual(w.folderControl, ['note', 'rows-text', 'weights-json'], 'the scanner sees what a node stores in its own folder');
  assert.equal(w.afterDelete, 1); assert.equal(w.edgeOne, 9); assert.equal(w.audited, 9); assert.equal(w.forgedAccepted, 0); assert.equal(w.verdictsTotal, 23); assert.equal(w.verdictsMatch, 23); assert.ok(w.dataBytes > 6000);
  assert.deepEqual(w.stages, ['accept', 'rerun', 'address', 'bound', 'inputs', 'bound', 'schema', 'schema', 'light', 'rerun', 'address', 'kernel', 'schema', 'light']);
  assert.ok(w.bytes > 0 && w.bytes < w.dataBytes, 'the wire carried less than the data it stands for');
}, { timeout: 400000 });
