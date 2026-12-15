// wire.mjs — the wire. Two kinds of frame cross it and nothing else: an ASK (B tells A what work it wants: a public
// recipe) and a DELIVER (A hands B the address and the receipt, coded in LIGHT). A frame is a four-byte magic, a kind
// byte and its payload; a frame that is not exactly one of the two is refused before anything inside it is read.
// This file also holds the instruments that watch the wire: a tap that keeps every frame, and a scanner that looks
// in what crossed for the things that must never cross (the rows, the weights, a private note).
//
//   frameAsk(ask), frameDeliver(addr, body)   → bytes
//   parseFrame(bytes)                         → { ok, kind:'ask', text } | { ok, kind:'deliver', addr, body } | { ok:false, why }
//   makeTap()                                 → { frames, push(from, bytes), total() }
//   needlesFor(held, note), scan(hay, needles) → what to look for, and which of it is in a pile of bytes
//   view(frame), audit(frames, needles)       → a frame as it reads once its LIGHT body is opened; the frames counted by kind, and every hit
//   toHex / fromHex                           bytes as text for a pipe between processes
import { canon, ascii, ADDRESS } from './receipt.mjs';
import { rowsText, le } from './learn.mjs';
import { hex } from '../vendor/light/sha256.mjs';
import { decode } from '../vendor/light/codec.mjs';

export const MAGIC = Uint8Array.of(0x4e, 0x57, 0x52, 0x31);
export const KIND = Object.freeze({ ask: 1, deliver: 2 });
export const ADDR_LEN = 68, MAX_FRAME = 8192, MIN_NEEDLE = 12;

export const toHex = hex;
export function fromHex(s) {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) return null;
  return Uint8Array.from(s.match(/../g) || [], (p) => parseInt(p, 16));
}

export function frameAsk(ask) {
  const t = ascii(canon(ask)), o = new Uint8Array(5 + t.length);
  o.set(MAGIC, 0); o[4] = KIND.ask; o.set(t, 5);
  return o;
}
export function frameDeliver(addr, body) {
  const o = new Uint8Array(5 + ADDR_LEN + 4 + body.length);
  o.set(MAGIC, 0); o[4] = KIND.deliver; o.set(ascii(addr), 5);
  new DataView(o.buffer).setUint32(5 + ADDR_LEN, body.length);
  o.set(body, 5 + ADDR_LEN + 4);
  return o;
}

export function parseFrame(b) {
  if (!(b instanceof Uint8Array) || b.length < 5 || b.length > MAX_FRAME) return { ok: false, why: 'size' };
  if (MAGIC.some((m, i) => b[i] !== m)) return { ok: false, why: 'magic' };
  if (b[4] === KIND.ask) return { ok: true, kind: 'ask', text: String.fromCharCode(...b.subarray(5)) };
  if (b[4] !== KIND.deliver) return { ok: false, why: 'kind' };
  const at = 5 + ADDR_LEN + 4;
  if (b.length < at) return { ok: false, why: 'short' };
  const addr = String.fromCharCode(...b.subarray(5, 5 + ADDR_LEN));
  if (b.length !== at + new DataView(b.buffer, b.byteOffset).getUint32(5 + ADDR_LEN)) return { ok: false, why: 'length' };
  if (!ADDRESS.test(addr)) return { ok: false, why: 'address form' };
  return { ok: true, kind: 'deliver', addr, body: b.slice(at) };
}

export function makeTap() {
  const frames = [];
  return { frames, push(from, bytes) { frames.push({ from, bytes: Uint8Array.from(bytes) }); }, total: () => frames.reduce((s, f) => s + f.bytes.length, 0) };
}

/** where `needle` first appears in `hay` (both bytes), or -1 */
export function find(hay, needle) {
  for (let i = 0; i + needle.length <= hay.length; i++) {
    let j = 0;
    while (j < needle.length && hay[i + j] === needle[j]) j++;
    if (j === needle.length) return i;
  }
  return -1;
}

/** what must never cross, in each shape a sender might put it in; a needle shorter than MIN_NEEDLE is left out (it could match by chance) */
export function needlesFor(held, note) {
  const all = [
    ['rows-text', ascii(rowsText(held.rows))],
    ['rows-json', ascii(canon(held.rows.train.map((r) => [...r.x, r.y])))],
    ['weights-json', ascii(canon(held.model))],
    ['weights-bytes', le(held.model)],
    ['weights-hex', ascii(hex(le(held.model)))],
    ['note', ascii(note)],
  ];
  return all.filter(([, b]) => b.length >= MIN_NEEDLE).map(([name, bytes]) => ({ name, bytes }));
}
export const scan = (hay, needles) => needles.filter((n) => find(hay, n.bytes) >= 0).map((n) => n.name);

/** a frame as a scanner must read it: the raw bytes, and then (for a delivery whose body opens) the body as LIGHT decodes it */
export function view(bytes) {
  const f = parseFrame(bytes), d = f.kind === 'deliver' ? decode(f.body, null, { max: 1 << 20 }) : null;
  if (!d || !d.ok) return bytes;
  const o = new Uint8Array(bytes.length + d.bytes.length);
  o.set(bytes, 0); o.set(d.bytes, bytes.length);
  return o;
}

/** the frames the wire carried, counted by kind, and every needle found in any of them */
export function audit(frames, needles) {
  const kinds = { ask: 0, deliver: 0, other: 0 }, hits = [];
  let bytes = 0;
  for (const bytesOf of frames) {
    const f = parseFrame(bytesOf);
    kinds[f.ok ? f.kind : 'other']++;
    bytes += bytesOf.length;
    hits.push(...scan(view(bytesOf), needles));
  }
  return { frames: kinds, bytes, hits: hits.length, hitNames: [...new Set(hits)].sort() };
}
