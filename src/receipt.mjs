// receipt.mjs — the receipt and its address. A receipt is the ask, the result and a commitment to the inputs, in one
// canonical byte string (sorted keys, integers and plain words only, nothing that can be written two ways). Its address
// is the SHA-256 of those bytes under a domain label: "lt1-" and 64 hex digits. It crosses the wire coded in LIGHT
// (the estate's codec, created by Thomas Frumkin), and whoever opens it decodes it, checks its shape, and checks that
// the address is the receipt's own, before anything else is believed.
//
//   canon(v) / tryCanon(v)        the canonical text of a value, or a throw / null
//   parseCanonical(text)          { ok, value } only when the text IS the canonical text of what it parses to
//   isAsk(a), checkReceipt(r)     the exact shapes: no field missing, none extra, every number in range
//   address(r)                    "lt1-…"
//   seal(r)                       { addr, text, body }   body = the LIGHT bytes of the canonical text
//   openReceipt(addr, body)       { ok, receipt, text } or { ok:false, stage: light | schema | address, why }
import { encode, decode } from '../vendor/light/codec.mjs';
import { sha256, hex } from '../vendor/light/sha256.mjs';

export const RECEIPT_V = 'nodeweld-receipt/1';
export const ADDRESS = /^lt1-[0-9a-f]{64}$/;
export const MAX_TEXT = 4096;
export const BIG = 2147483647;
export const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0));

const WORD = /^[A-Za-z0-9._/-]*$/;
const plain = (o) => !!o && typeof o === 'object' && Object.getPrototypeOf(o) === Object.prototype;

export function canon(v) {
  if (Number.isInteger(v)) { if (Math.abs(v) > BIG) throw new Error('number out of range'); return String(v); }
  if (typeof v === 'string') { if (!WORD.test(v)) throw new Error('not a plain word'); return `"${v}"`; }
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (plain(v)) return `{${Object.keys(v).sort().map((k) => `${canon(k)}:${canon(v[k])}`).join(',')}}`;
  throw new Error('not canonical');
}
export function tryCanon(v) { try { return canon(v); } catch { return null; } }

export function parseCanonical(text) {
  if (text.length > MAX_TEXT) return { ok: false, why: 'size' };
  let value;
  try { value = JSON.parse(text); } catch { return { ok: false, why: 'not json' }; }
  return tryCanon(value) === text ? { ok: true, value } : { ok: false, why: 'not canonical' };
}

const int = (lo, hi) => (v) => Number.isInteger(v) && v >= lo && v <= hi;
const str = (re) => (s) => typeof s === 'string' && re.test(s);
const hex64 = str(/^[0-9a-f]{64}$/), hex32 = str(/^[0-9a-f]{32}$/);
const shape = (spec) => { const want = Object.keys(spec).sort().join(','); return (o) => plain(o) && Object.keys(o).sort().join(',') === want && Object.entries(spec).every(([k, f]) => f(o[k])); };

export const isAsk = shape({ dim: int(1, 16), epochs: int(1, 16), kernel: str(/^[a-z]+\/[0-9]+$/), kernelSha: hex64, n: int(4, 512), nonce: hex32, seed: int(0, BIG) });
const isResult = shape({ chain: hex64, modelCommit: hex64, steps: int(0, BIG), testCorrect: int(0, 512), testN: int(4, 512), trainErrors: (a) => Array.isArray(a) && a.length >= 1 && a.length <= 16 && a.every(int(0, 512)) });
const isReceipt = shape({ ask: isAsk, inputCommit: hex64, result: isResult, v: (s) => s === RECEIPT_V });

/** null when the receipt is exactly a receipt; otherwise the reason it is not */
export function checkReceipt(r) {
  if (!isReceipt(r)) return 'shape';
  if (r.result.testN !== r.ask.n || r.result.trainErrors.length !== r.ask.epochs || r.result.testCorrect > r.result.testN) return 'inconsistent';
  return null;
}

export const address = (r) => 'lt1-' + hex(sha256(ascii('nodeweld/address/1\0' + canon(r))));

export function seal(r) {
  const text = canon(r);
  return { addr: address(r), text, body: encode(ascii(text), null).bytes };
}

export function openReceipt(addr, body) {
  const d = decode(body, null, { max: MAX_TEXT });
  if (!d.ok) return { ok: false, stage: 'light', why: d.why };
  const text = String.fromCharCode(...d.bytes), p = parseCanonical(text);
  if (!p.ok) return { ok: false, stage: 'schema', why: p.why };
  const bad = checkReceipt(p.value);
  if (bad) return { ok: false, stage: 'schema', why: bad };
  if (address(p.value) !== addr) return { ok: false, stage: 'address', why: 'the address is not this receipt\'s' };
  return { ok: true, receipt: p.value, text };
}
