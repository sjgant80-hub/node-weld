// claims.mjs — this build's claims, each a verdict worked out from the recorded run (data/run.json) and nothing else.
// The bars are the ones in CLAIMS.md, written before the run and frozen by the seal. A claim with no run behind it, or
// whose leg has not been made, is PENDING (pass: null): never passed, never failed, by default. A run smaller than the
// registered battery cannot pass: the sizes below are the registered ones.
//
//   CLAIMS             the claims, each with its bar in words and the test that rules on a run
//   verdicts(run)      → [{ id, name, bar, pass, result }]
//   receipts(run)      → the page's receipts: [{ was, now, label }], or [] while nothing is measured
// Pure and total: it never throws, whatever it is given.
const get = (o, k) => { try { return o == null ? undefined : o[k]; } catch { return undefined; } };
const list = (x) => (Array.isArray(x) ? x : []);

export const REG = Object.freeze({ honest: 200, per: 20, classes: 16, flipReceipts: 2, cannotClasses: 4, cannotPer: 10, liars: 20, edits: 20, procHonest: 6, procForged: 6 });
const PENDING_WIRE = { pass: null, result: 'the two-process leg has not been made' };
const caught = (sec, count, per) => { const c = list(get(sec, 'classes')); return c.length === count && c.every((x) => get(x, 'n') === per && get(x, 'rejected') === per && get(x, 'accepted') === 0 && get(x, 'atStage') === per); };
const forgedClass = (run, id) => list(get(get(run, 'forged'), 'classes')).find((c) => get(c, 'id') === id);
const atSchema = (run, id) => { const c = forgedClass(run, id); return !!c && get(c, 'expect') === 'schema' && get(c, 'atStage') === REG.per; };

export const CLAIMS = [
  { id: 'W1', name: 'It accepts what re-runs', bar: 'B accepts all 200 honest asks, and each address B worked out is the address A shipped',
    test: (run) => { const h = get(run, 'honest'); return { pass: get(h, 'n') === REG.honest && get(h, 'accepted') === REG.honest && get(h, 'rederived') === REG.honest, result: `${get(h, 'accepted')} of ${get(h, 'n')} honest asks accepted; ${get(h, 'rederived')} addresses re-derived` }; } },
  { id: 'W2', name: 'It accepts if and only if the bytes are identical', bar: 'on every case B\'s verdict equals an independent oracle\'s: accept exactly when the delivery is the honest bytes for an ask B made and B can re-run it',
    test: (run) => {
      const o = get(run, 'oracle'), want = get(get(run, 'honest'), 'n') + get(get(run, 'forged'), 'total') + get(get(run, 'flips'), 'tried') + get(get(run, 'cannot'), 'total');
      return { pass: get(o, 'cases') === want && get(o, 'cases') > 0 && get(o, 'agree') === get(o, 'cases'), result: `${get(o, 'agree')} of ${get(o, 'cases')} verdicts agree with the oracle` };
    } },
  { id: 'W3', name: 'It rejects every forgery, at the stage that should catch it', bar: 'none of the 320 forged receipts accepted; each of the 16 classes rejected at its named stage in all 20 cases; every bit flip rejected unless the decoded receipt is byte-identical (counted)',
    test: (run) => {
      const f = get(run, 'forged'), fl = get(run, 'flips'), tried = get(fl, 'tried');
      const ok = get(f, 'total') === REG.classes * REG.per && get(f, 'accepted') === 0 && caught(f, REG.classes, REG.per) && get(fl, 'receipts') === REG.flipReceipts && tried > 0 && get(fl, 'rejected') + get(fl, 'benign') === tried;
      return { pass: ok, result: `${get(f, 'accepted')} of ${get(f, 'total')} forged accepted; ${list(get(f, 'classes')).filter((c) => get(c, 'atStage') === REG.per).length} of ${list(get(f, 'classes')).length} classes caught at the named stage; ${get(fl, 'rejected')} of ${tried} bit flips rejected, ${get(fl, 'benign')} left the receipt identical` };
    } },
  { id: 'W4', name: 'Only the address and the receipt cross the wire', bar: 'two real processes: only ask and deliver frames cross; no row, weight or private note found in them, raw or decoded; the scanner finds all of them in a leaking control and B refuses the leak; B accepts every honest ask after A\'s folder is gone',
    test: (run) => {
      const w = get(run, 'wire');
      if (!w) return PENDING_WIRE;
      const found = list(get(get(w, 'control'), 'found')), needles = list(get(w, 'needles'));
      const ok = get(w, 'honest') === REG.procHonest && get(get(w, 'frames'), 'other') === 0 && get(w, 'hits') === 0 && needles.length >= 4 && found.length === needles.length && needles.every((x) => found.includes(x)) && get(get(w, 'control'), 'refusedAt') === 'schema' && get(w, 'afterDelete') === REG.procHonest;
      return { pass: ok, result: `${get(get(w, 'frames'), 'ask')} ask and ${get(get(w, 'frames'), 'deliver')} deliver frames (${get(w, 'bytes')} bytes) carried; ${get(w, 'hits')} hits for ${needles.length} kinds of private data; the scanner found ${found.length} of ${needles.length} in the control; ${get(w, 'afterDelete')} of ${get(w, 'honest')} accepted after A's folder was gone` };
    } },
  { id: 'W5', name: 'Zero shared trust', bar: 'a receipt that carries its own verdict or the raw rows is refused at the schema; an A that approves everything gets none of 20 forgeries accepted; an address alone, a "trust me" and an empty body are refused; B\'s verdict in a fresh process equals its verdict in the test process on all 12 two-process cases',
    test: (run) => {
      const w = get(run, 'wire'), l = get(run, 'liar');
      if (!w) return PENDING_WIRE;
      const say = ['assertion-only', 'empty-body'].every((id) => { const c = forgedClass(run, id); return !!c && get(c, 'atStage') === REG.per; });
      const ok = atSchema(run, 'carries-verdict') && atSchema(run, 'carries-rows') && say && get(l, 'n') === REG.liars && get(l, 'accepted') === 0 && get(l, 'atStage') === REG.liars && get(w, 'verdictsMatch') === REG.procHonest + REG.procForged;
      return { pass: ok, result: `self-verdict and raw-rows refused at schema; ${get(l, 'accepted')} of ${get(l, 'n')} approve-everything forgeries accepted; ${get(w, 'verdictsMatch')} of ${REG.procHonest + REG.procForged} process verdicts match` };
    } },
  { id: 'W6', name: 'A receipt B cannot re-run is rejected', bar: 'none of 40 cannot-re-run cases accepted (kernel withdrawn, kernel version skew, work over B\'s own cap, a task B never asked), each at its named stage',
    test: (run) => { const c = get(run, 'cannot'); return { pass: get(c, 'total') === REG.cannotClasses * REG.cannotPer && get(c, 'accepted') === 0 && caught(c, REG.cannotClasses, REG.cannotPer), result: `${get(c, 'accepted')} of ${get(c, 'total')} accepted` }; } },
  { id: 'W7', name: 'B\'s memory holds only what B re-proved', bar: 'the addresses B\'s journal marks accepted are exactly the honest ones, no forged address among them; the chain verifies; each of 20 single edits to the journal is detected',
    test: (run) => {
      const m = get(run, 'memory'), e = get(m, 'edits');
      const ok = get(m, 'accepted') === REG.honest && get(m, 'missing') === 0 && get(m, 'extra') === 0 && get(m, 'chain') === true && get(m, 'forgedInMemory') === 0 && get(m, 'forgedExtra') === 0 && get(m, 'forgedChain') === true && get(e, 'tried') === REG.edits && get(e, 'detected') === REG.edits;
      return { pass: ok, result: `${get(m, 'accepted')} accepted, ${get(m, 'missing')} missing, ${get(m, 'extra')} extra, ${get(m, 'forgedInMemory')} forged in memory; ${get(e, 'detected')} of ${get(e, 'tried')} journal edits detected` };
    } },
  { id: 'W8', name: 'Checking is cheaper than doing', bar: 'B\'s re-run takes at most half of A\'s work, in kernel steps (a pre-registered risk: a re-run receipt has to redo the work, so this was expected to fail)',
    test: (run) => {
      const h = get(run, 'honest'), a = get(h, 'aSteps'), b = get(h, 'bSteps');
      return { pass: Number.isInteger(a) && Number.isInteger(b) && a > 0 && 2 * b <= a, result: `B re-ran ${b} kernel steps for A's ${a}: ${Math.round((100 * b) / a)}% of the work` };
    } },
];

const whole = (run) => !!run && typeof run === 'object' && get(run, 'v') === 'node-weld-run/1' && !!get(run, 'honest') && !!get(run, 'forged');

export function verdicts(run) {
  return CLAIMS.map((c) => {
    const r = whole(run) ? c.test(run) : { pass: null, result: 'the run has not been made' };
    return { id: c.id, name: c.name, bar: c.bar, pass: r.pass, result: r.result };
  });
}

export function receipts(run) {
  if (!whole(run)) return [];
  const h = get(run, 'honest'), f = get(run, 'forged'), w = get(run, 'wire');
  const out = [
    { was: String(get(h, 'n')), now: String(get(h, 'accepted')), label: 'honest receipts sent, then accepted by B\'s own re-run' },
    { was: String(get(f, 'total')), now: String(get(f, 'accepted')), label: 'forged receipts sent, then accepted' },
  ];
  if (w) out.push({ was: `${get(w, 'dataBytes')} B`, now: `${get(w, 'hits')}`, label: 'bytes of A\'s rows and weights, then found on the wire' });
  out.push({ was: '50%', now: `${Math.round((100 * get(h, 'bSteps')) / get(h, 'aSteps'))}%`, label: 'the most B\'s re-run should cost of A\'s work (the bar), then what it cost' });
  return out;
}

export default { CLAIMS, REG, verdicts, receipts };
