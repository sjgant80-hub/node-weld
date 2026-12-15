// wire.test.mjs — the two frames that may cross, what a frame must be to be read at all, and the scanner that watches
// the wire for what must never cross.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MAGIC, KIND, ADDR_LEN, MAX_FRAME, MIN_NEEDLE, toHex, fromHex, frameAsk, frameDeliver, parseFrame, makeTap, find, needlesFor, scan, view, audit } from '../src/wire.mjs';
import { ascii, seal, canon, RECEIPT_V } from '../src/receipt.mjs';
import { LEARN, run, le, rowsText } from '../src/learn.mjs';
import { encode } from '../vendor/light/codec.mjs';

const ADDR = 'lt1-' + 'ab'.repeat(32);
const ask = { dim: 3, epochs: 2, kernel: 'learn/1', kernelSha: 'a'.repeat(64), n: 8, nonce: 'b'.repeat(32), seed: 5 };
const delivery = () => { const t = { seed: 5, n: 8, dim: 6, epochs: 2 }, o = run(t), r = { ask: { ...t, kernel: 'learn/1', kernelSha: LEARN.sha, nonce: 'b'.repeat(32) }, inputCommit: o.inputCommit, result: o.result, v: RECEIPT_V }, s = seal(r); return { o, r, s, frame: frameDeliver(s.addr, s.body) }; };

test('the constants: a four-byte magic, two kinds, a 68-byte address', () => {
  assert.deepEqual([...MAGIC], [0x4e, 0x57, 0x52, 0x31]); assert.equal(String.fromCharCode(...MAGIC), 'NWR1');
  assert.deepEqual({ ...KIND }, { ask: 1, deliver: 2 }); assert.equal(ADDR_LEN, ADDR.length); assert.equal(ADDR_LEN, 68); assert.equal(MAX_FRAME, 8192); assert.equal(MIN_NEEDLE, 12);
});

test('an ask frame is the magic, kind 1 and the canonical ask; it reads back', () => {
  const f = frameAsk(ask);
  assert.deepEqual([...f.subarray(0, 5)], [0x4e, 0x57, 0x52, 0x31, 1]); assert.equal(String.fromCharCode(...f.subarray(5)), canon(ask)); assert.equal(f.length, 5 + canon(ask).length);
  assert.deepEqual(parseFrame(f), { ok: true, kind: 'ask', text: canon(ask) });
});

test('a deliver frame is the magic, kind 2, the address, a four-byte big-endian length, then the body; it reads back', () => {
  const body = Uint8Array.of(9, 8, 7), f = frameDeliver(ADDR, body);
  assert.equal(f.length, 5 + 68 + 4 + 3); assert.equal(f[4], 2); assert.equal(String.fromCharCode(...f.subarray(5, 73)), ADDR); assert.deepEqual([...f.subarray(73, 77)], [0, 0, 0, 3]); assert.deepEqual([...f.subarray(77)], [9, 8, 7]);
  const p = parseFrame(f);
  assert.equal(p.ok, true); assert.equal(p.kind, 'deliver'); assert.equal(p.addr, ADDR); assert.deepEqual([...p.body], [9, 8, 7]);
  const big = frameDeliver(ADDR, new Uint8Array(300));
  assert.deepEqual([...big.subarray(73, 77)], [0, 0, 1, 44]); assert.equal(parseFrame(big).body.length, 300);
  assert.equal(parseFrame(frameDeliver(ADDR, new Uint8Array(0))).body.length, 0);
});

test('parseFrame reads a frame only when it is exactly one of the two; every refusal says why', () => {
  const good = frameDeliver(ADDR, Uint8Array.of(1, 2, 3)), why = (b) => parseFrame(b).why;
  for (const nope of [null, undefined, 'x', [1, 2, 3], {}]) assert.equal(why(nope), 'size');
  assert.equal(why(new Uint8Array(4)), 'size');
  assert.deepEqual(parseFrame(Uint8Array.of(0x4e, 0x57, 0x52, 0x31, 1)), { ok: true, kind: 'ask', text: '' }, 'five bytes are the shortest frame there is');
  assert.equal(why(Uint8Array.of(0x4e, 0x57, 0x52, 0x31, 2)), 'short'); assert.equal(why(new Uint8Array(MAX_FRAME + 1)), 'size');
  for (let i = 0; i < 4; i++) { const b = Uint8Array.from(good); b[i] ^= 1; assert.equal(why(b), 'magic'); }
  const kind = (k) => { const b = Uint8Array.from(good); b[4] = k; return b; };
  assert.equal(why(kind(0)), 'kind'); assert.equal(why(kind(3)), 'kind'); assert.equal(why(kind(255)), 'kind');
  assert.equal(why(good.slice(0, 5 + 68 + 3)), 'short'); assert.equal(why(good.slice(0, 5 + 68 + 4 - 1)), 'short');
  assert.equal(why(good.slice(0, good.length - 1)), 'length'); assert.equal(why(Uint8Array.from([...good, 0])), 'length');
  assert.equal(parseFrame(good.slice(0, 5 + 68 + 4 + 0).fill(0, 73, 77)).ok, true, 'a zero-length body is a frame');
  const badAddr = (s) => frameDeliver(s, Uint8Array.of(1));
  assert.equal(why(badAddr('lt2-' + 'ab'.repeat(32))), 'address form'); assert.equal(why(badAddr('lt1-' + 'AB'.repeat(32))), 'address form'); assert.equal(why(badAddr('lt1-' + 'zz'.repeat(32))), 'address form');
  const max = new Uint8Array(MAX_FRAME); max.set(frameAsk(ask)); assert.equal(parseFrame(new Uint8Array(5)).ok, false);
  assert.equal(parseFrame(frameDeliver(ADDR, new Uint8Array(MAX_FRAME - 77))).ok, true, 'a frame of exactly the largest size is read');
  assert.equal(why(frameDeliver(ADDR, new Uint8Array(MAX_FRAME - 76))), 'size');
  const sub = Uint8Array.from([7, 7, 7, ...good]).subarray(3); assert.equal(parseFrame(sub).ok, true, 'a view into a larger buffer reads the same');
  assert.deepEqual([...parseFrame(sub).body], [1, 2, 3]);
});

test('toHex and fromHex: bytes as text and back, and anything that is not hex is null', () => {
  assert.equal(toHex(Uint8Array.of(0, 15, 16, 255)), '000f10ff'); assert.deepEqual([...fromHex('000f10ff')], [0, 15, 16, 255]); assert.deepEqual([...fromHex('')], []);
  for (const bad of ['abc', 'zz', 'AB', ' 00', '0g', null, undefined, 5, []]) assert.equal(fromHex(bad), null);
});

test('the tap keeps its own copy of every frame, in order, and counts the bytes', () => {
  const t = makeTap(), a = Uint8Array.of(1, 2, 3), b = Uint8Array.of(4, 5);
  t.push('A>B', a); t.push('B>A', b); a[0] = 99;
  assert.equal(t.frames.length, 2); assert.deepEqual(t.frames.map((f) => f.from), ['A>B', 'B>A']); assert.deepEqual([...t.frames[0].bytes], [1, 2, 3]); assert.equal(t.total(), 5);
  assert.equal(makeTap().total(), 0);
});

test('find: the first place a needle is in a pile of bytes, at both ends and in the middle, or -1', () => {
  const hay = Uint8Array.of(1, 2, 3, 4, 5, 6);
  assert.equal(find(hay, Uint8Array.of(1, 2)), 0); assert.equal(find(hay, Uint8Array.of(3, 4)), 2); assert.equal(find(hay, Uint8Array.of(5, 6)), 4); assert.equal(find(hay, hay), 0);
  assert.equal(find(hay, Uint8Array.of(2, 4)), -1); assert.equal(find(hay, Uint8Array.of(6, 7)), -1); assert.equal(find(hay, Uint8Array.of(1, 2, 3, 4, 5, 6, 7)), -1); assert.equal(find(Uint8Array.of(1, 1, 2), Uint8Array.of(1, 2)), 1);
  assert.equal(find(new Uint8Array(0), Uint8Array.of(1)), -1);
});

test('needlesFor: the rows, the weights in every shape and the note; a needle too short to mean anything is left out', () => {
  const held = run({ seed: 5, n: 8, dim: 6, epochs: 2 }).held, n = needlesFor(held, 'a-private-note-0123456789');
  assert.deepEqual(n.map((x) => x.name), ['rows-text', 'rows-json', 'weights-json', 'weights-bytes', 'weights-hex', 'note']);
  const by = Object.fromEntries(n.map((x) => [x.name, x.bytes]));
  assert.equal(String.fromCharCode(...by['rows-text']), rowsText(held.rows));
  assert.equal(String.fromCharCode(...by['rows-json']), canon(held.rows.train.map((r) => [...r.x, r.y])));
  assert.equal(String.fromCharCode(...by['weights-json']), canon(held.model)); assert.deepEqual(by['weights-bytes'], le(held.model));
  assert.equal(String.fromCharCode(...by['weights-hex']), toHex(le(held.model))); assert.equal(String.fromCharCode(...by['note']), 'a-private-note-0123456789');
  const small = needlesFor({ rows: { train: [{ x: [1], y: 1 }], test: [] }, model: [1] }, 'short');
  assert.deepEqual(small.map((x) => x.name), [], 'one weight and a short note are too short to look for');
  assert.deepEqual(needlesFor({ rows: { train: [{ x: [1], y: 1 }], test: [] }, model: [1, 2, 3] }, '').map((x) => x.name), ['weights-bytes', 'weights-hex'], 'twelve bytes is long enough');
  assert.deepEqual(needlesFor({ rows: { train: [{ x: [1], y: 1 }], test: [] }, model: [1, 2] }, '').map((x) => x.name), ['weights-hex'], 'eight bytes are too short; their hex (sixteen) is not');
  assert.ok(n.every((x) => x.bytes.length >= MIN_NEEDLE));
});

test('scan names what is found and nothing else', () => {
  const needles = [{ name: 'a', bytes: ascii('hello world!') }, { name: 'b', bytes: ascii('goodbye now!!') }];
  assert.deepEqual(scan(ascii('xx hello world! yy'), needles), ['a']); assert.deepEqual(scan(ascii('goodbye now!! and hello world!'), needles), ['a', 'b']); assert.deepEqual(scan(ascii('hello world'), needles), []);
});

test('view: a delivery as a scanner must read it, with the LIGHT body opened; anything else as it is', () => {
  const d = delivery(), v = view(d.frame);
  assert.equal(v.length, d.frame.length + d.s.text.length); assert.deepEqual(v.subarray(0, d.frame.length), d.frame); assert.equal(String.fromCharCode(...v.subarray(d.frame.length)), d.s.text);
  const ask1 = frameAsk(ask); assert.equal(view(ask1), ask1);
  const junk = frameDeliver(ADDR, Uint8Array.of(1, 2, 3)); assert.equal(view(junk), junk);
  assert.equal(view(Uint8Array.of(1)).length, 1);
  const body = encode(new Uint8Array(70000), null).bytes;
  assert.equal(view(frameDeliver(ADDR, body)).length, 5 + 68 + 4 + body.length + 70000, 'a body larger than a receipt is still opened for the scan');
});

test('audit: the frames counted by kind, the bytes, and every hit — in the raw frame or in the opened body', () => {
  const d = delivery(), needles = needlesFor(d.o.held, 'a-private-note-0123456789');
  const clean = audit([frameAsk(ask), d.frame], needles);
  assert.deepEqual(clean, { frames: { ask: 1, deliver: 1, other: 0 }, bytes: frameAsk(ask).length + d.frame.length, hits: 0, hitNames: [] });
  const leaky = frameDeliver(d.s.addr, encode(Uint8Array.from([...ascii(d.s.text), ...ascii(canon(d.o.held.model)), ...ascii('a-private-note-0123456789')]), null).bytes);
  const out = audit([leaky, Uint8Array.of(1, 2, 3), leaky], needles);
  assert.deepEqual(out.frames, { ask: 0, deliver: 2, other: 1 }); assert.equal(out.hits, 4); assert.deepEqual(out.hitNames, ['note', 'weights-json']); assert.equal(out.bytes, leaky.length * 2 + 3);
  const askWith = frameAsk(ask); askWith.set(ascii('a-private-note-0123456789'), 5);
  assert.deepEqual(audit([askWith], needles).hitNames, ['note'], 'the raw bytes of any frame are scanned too');
  assert.equal(audit([], needles).bytes, 0);
});
