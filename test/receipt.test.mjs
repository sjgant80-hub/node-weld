// receipt.test.mjs — the receipt, its canonical bytes, its address and its LIGHT body, held to the rules in the header
// of src/receipt.mjs, with SHA-256 from node:crypto as the independent check on the address.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { canon, tryCanon, parseCanonical, isAsk, checkReceipt, address, seal, openReceipt, ascii, RECEIPT_V, ADDRESS, MAX_TEXT, BIG } from '../src/receipt.mjs';
import { encode } from '../vendor/light/codec.mjs';
import { LEARN, run } from '../src/learn.mjs';

const H = (c, n) => c.repeat(n);
const ask = () => ({ dim: 3, epochs: 2, kernel: 'learn/1', kernelSha: H('a', 64), n: 8, nonce: H('b', 32), seed: 5 });
const receipt = () => { const a = { seed: 5, n: 8, dim: 3, epochs: 2 }, o = run(a); return { ask: { ...a, kernel: 'learn/1', kernelSha: LEARN.sha, nonce: H('b', 32) }, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V }; };
const bodyOf = (text) => encode(ascii(text), null).bytes;

test('canon: sorted keys, integers and plain words, nothing that can be written two ways', () => {
  assert.equal(canon({ b: 1, a: [1, -2, 'x'] }), '{"a":[1,-2,"x"],"b":1}');
  assert.equal(canon([]), '[]'); assert.equal(canon({}), '{}'); assert.equal(canon(0), '0'); assert.equal(canon(-0), '0'); assert.equal(canon(''), '""');
  assert.equal(canon('lt1-ab.c/d_e'.replace('_', '-')), '"lt1-ab.c/d-e"');
  assert.equal(canon(BIG), '2147483647'); assert.equal(canon(-BIG), '-2147483647');
  assert.equal(canon({ z: { y: [{ b: 2, a: 1 }] } }), '{"z":{"y":[{"a":1,"b":2}]}}');
  for (const bad of [BIG + 1, -BIG - 1, 1.5, NaN, Infinity, 'a b', 'a"b', 'a\\b', 'é', 'a\nb', 'a,b', 'a;b', 'a|b', 'a#b', null, undefined, true, () => 1, Symbol('x'), new Map(), new Date(0), Object.create(null), { 'a b': 1 }, [1, 'a b'], 10n])
    assert.throws(() => canon(bad));
  class P { constructor() { this.a = 1; } }
  assert.throws(() => canon(new P()));
  assert.equal(tryCanon({ a: 1 }), '{"a":1}'); assert.equal(tryCanon(1.5), null); assert.equal(tryCanon(undefined), null);
});

test('parseCanonical accepts only the canonical text of what it parses to', () => {
  for (const good of ['{"a":1}', '[1,2]', '1', '"x"', '{"a":{"b":[]}}']) assert.deepEqual(parseCanonical(good), { ok: true, value: JSON.parse(good) });
  for (const [bad, why] of [['{"a": 1}', 'not canonical'], [' {"a":1}', 'not canonical'], ['{"b":1,"a":2}', 'not canonical'], ['{"a":1,"a":2}', 'not canonical'], ['1e2', 'not canonical'], ['-0', 'not canonical'], ['1.0', 'not canonical'], ['12345678901', 'not canonical'], ['"a b"', 'not canonical'], ['"\\u0041"', 'not canonical'], ['{', 'not json'], ['', 'not json'], ['nope', 'not json'], ['null', 'not canonical'], ['true', 'not canonical']])
    assert.deepEqual(parseCanonical(bad), { ok: false, why }, JSON.stringify(bad));
  const fits = '"' + 'a'.repeat(MAX_TEXT - 2) + '"', over = '"' + 'a'.repeat(MAX_TEXT - 1) + '"';
  assert.equal(fits.length, MAX_TEXT); assert.equal(parseCanonical(fits).ok, true);
  assert.deepEqual(parseCanonical(over), { ok: false, why: 'size' });
});

test('an ask is exactly seven fields, each in range', () => {
  assert.ok(isAsk(ask()));
  const edge = [['dim', 1, 16], ['epochs', 1, 16], ['n', 4, 512], ['seed', 0, BIG]];
  for (const [k, lo, hi] of edge) { assert.ok(isAsk({ ...ask(), [k]: lo })); assert.ok(isAsk({ ...ask(), [k]: hi })); assert.ok(!isAsk({ ...ask(), [k]: lo - 1 })); assert.ok(!isAsk({ ...ask(), [k]: hi + 1 })); assert.ok(!isAsk({ ...ask(), [k]: 1.5 })); assert.ok(!isAsk({ ...ask(), [k]: String(lo) })); }
  for (const k of Object.keys(ask())) { const a = ask(); delete a[k]; assert.ok(!isAsk(a), `missing ${k}`); }
  assert.ok(!isAsk({ ...ask(), extra: 1 }));
  for (const bad of [{ kernelSha: H('a', 63) }, { kernelSha: H('a', 65) }, { kernelSha: H('A', 64) }, { kernelSha: H('g', 64) }, { nonce: H('b', 31) }, { nonce: H('b', 33) }, { nonce: H('B', 32) }, { kernel: 'Learn/1' }, { kernel: 'learn' }, { kernel: 'learn/x' }, { kernel: 'learn/1 ' }, { kernel: ' learn/1' }, { kernel: 7 }, { kernelSha: [H('a', 64)] }, { nonce: [H('b', 32)] }])
    assert.ok(!isAsk({ ...ask(), ...bad }), JSON.stringify(bad));
  assert.ok(isAsk({ ...ask(), kernel: 'abc/12' }));
  for (const bad of [null, undefined, 3, 'x', [], Object.create(null)]) assert.ok(!isAsk(bad));
});

test('a receipt is exactly its four fields, every field in range, and the result agrees with the ask', () => {
  const r = receipt();
  assert.equal(checkReceipt(r), null);
  assert.equal(RECEIPT_V, 'nodeweld-receipt/1');
  for (const k of ['ask', 'inputCommit', 'result', 'v']) { const x = receipt(); delete x[k]; assert.equal(checkReceipt(x), 'shape', k); }
  assert.equal(checkReceipt({ ...receipt(), extra: 1 }), 'shape'); assert.equal(checkReceipt({ ...receipt(), v: 'nodeweld-receipt/2' }), 'shape');
  for (const k of ['chain', 'modelCommit', 'steps', 'testCorrect', 'testN', 'trainErrors']) { const x = receipt(); delete x.result[k]; assert.equal(checkReceipt(x), 'shape', k); }
  const mut = (f) => { const x = receipt(); f(x); return checkReceipt(x); };
  assert.equal(mut((x) => { x.result.extra = 1; }), 'shape');
  assert.equal(mut((x) => { x.inputCommit = H('c', 63); }), 'shape');
  assert.equal(mut((x) => { x.result.chain = H('c', 65); }), 'shape');
  assert.equal(mut((x) => { x.result.modelCommit = 'zz'; }), 'shape');
  assert.equal(mut((x) => { x.result.steps = -1; }), 'shape'); assert.equal(mut((x) => { x.result.steps = BIG + 1; }), 'shape'); assert.equal(mut((x) => { x.result.steps = BIG; }), null); assert.equal(mut((x) => { x.result.steps = 0; }), null);
  assert.equal(mut((x) => { x.result.testCorrect = -1; }), 'shape'); assert.equal(mut((x) => { x.result.testCorrect = 513; }), 'shape');
  assert.equal(mut((x) => { x.result.testCorrect = x.result.testN + 1; }), 'inconsistent'); assert.equal(mut((x) => { x.result.testCorrect = x.result.testN; }), null);
  assert.equal(mut((x) => { x.result.testN = 9; }), 'inconsistent');
  assert.equal(mut((x) => { x.result.trainErrors = x.result.trainErrors.slice(1); }), 'inconsistent');
  assert.equal(mut((x) => { x.result.trainErrors = []; }), 'shape'); assert.equal(mut((x) => { x.result.trainErrors = 'nope'; }), 'shape');
  assert.equal(mut((x) => { x.result.trainErrors = [1, -1]; }), 'shape'); assert.equal(mut((x) => { x.result.trainErrors = [1, 513]; }), 'shape'); assert.equal(mut((x) => { x.result.trainErrors = [0, 512]; }), null);
  assert.equal(mut((x) => { x.ask.epochs = 16; x.result.trainErrors = Array(16).fill(0); }), null); assert.equal(mut((x) => { x.ask.epochs = 17; x.result.trainErrors = Array(17).fill(0); }), 'shape');
  assert.equal(mut((x) => { x.ask.n = 512; x.result.testN = 512; x.result.testCorrect = 512; }), null);
  for (const bad of [null, 3, 'x', []]) assert.equal(checkReceipt(bad), 'shape');
});

test('the address is the SHA-256 of the canonical bytes under its own domain label, and moves with any byte', () => {
  const r = receipt(), want = 'lt1-' + createHash('sha256').update('nodeweld/address/1\0' + canon(r)).digest('hex');
  assert.equal(address(r), want); assert.match(address(r), ADDRESS);
  assert.notEqual(address(r), 'lt1-' + createHash('sha256').update(canon(r)).digest('hex'), 'a domain label, not the bare hash');
  assert.equal(address({ ...r }), address(r));
  assert.equal(address({ v: r.v, result: r.result, inputCommit: r.inputCommit, ask: r.ask }), address(r), 'the order the keys were written in does not matter');
  const x = receipt(); x.result.steps += 1; assert.notEqual(address(x), address(r));
  assert.ok(ADDRESS.test('lt1-' + H('0', 64))); for (const bad of ['lt1-' + H('0', 63), 'lt1-' + H('0', 65), 'lt2-' + H('0', 64), 'lt1-' + H('G', 64), ' lt1-' + H('0', 64), 'lt1-' + H('0', 64) + '\n']) assert.ok(!ADDRESS.test(bad), bad);
});

test('seal gives the address, the canonical text and the LIGHT body; openReceipt gives the receipt back', () => {
  const r = receipt(), s = seal(r);
  assert.equal(s.addr, address(r)); assert.equal(s.text, canon(r)); assert.ok(s.body instanceof Uint8Array); assert.ok(s.body.length < s.text.length);
  assert.deepEqual(s.body, encode(ascii(s.text), null).bytes);
  assert.deepEqual(openReceipt(s.addr, s.body), { ok: true, receipt: r, text: s.text });
  assert.deepEqual(seal(r), seal(receipt()), 'sealing is deterministic');
});

test('openReceipt refuses in order: LIGHT, then schema, then address; and says which', () => {
  const r = receipt(), s = seal(r);
  for (const body of [new Uint8Array(0), Uint8Array.of(1, 2, 3), 'not bytes', null, s.body.slice(0, s.body.length - 3)]) assert.equal(openReceipt(s.addr, body).stage, 'light');
  const flipped = Uint8Array.from(s.body); flipped[10] ^= 4; assert.equal(openReceipt(s.addr, flipped).stage, 'light', 'the codec\'s own check refuses a changed stream');
  const text = (t, addr = s.addr) => openReceipt(addr, bodyOf(t));
  assert.deepEqual(text('{"a": 1}'), { ok: false, stage: 'schema', why: 'not canonical' });
  assert.deepEqual(text('{{'), { ok: false, stage: 'schema', why: 'not json' });
  assert.deepEqual(text(canon({ attested: 1, verdict: 'valid' })), { ok: false, stage: 'schema', why: 'shape' });
  assert.deepEqual(text(canon({ ...r, verdict: 'accept' })), { ok: false, stage: 'schema', why: 'shape' });
  const bad = receipt(); bad.result.testN = 9;
  assert.deepEqual(text(canon(bad)), { ok: false, stage: 'schema', why: 'inconsistent' });
  assert.deepEqual(text(canon(r), 'lt1-' + H('0', 64)), { ok: false, stage: 'address', why: 'the address is not this receipt\'s' });
  assert.deepEqual(text(canon(bad), 'lt1-' + H('0', 64)).stage, 'schema', 'schema is read before the address');
  const big = bodyOf('"' + 'a'.repeat(MAX_TEXT) + '"');
  assert.equal(openReceipt(s.addr, big).stage, 'light', 'a body that says it holds more than the receipt limit is refused at the codec');
});
