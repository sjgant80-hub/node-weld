// spotclaims.mjs — round two of W8: the spot check's claims, each a verdict worked out from the recorded spot run
// (data/spot.json) and nothing else. The bars are the ones in CLAIMS3.md, written before the kernel existed and frozen by
// SEAL3.json. A claim with no run behind it is PENDING (pass: null): never passed, never failed, by default. A run smaller
// than the registered battery cannot pass: the sizes below are the registered ones.
//
//   CLAIMS             the claims, each with its bar in words and the test that rules on a run
//   verdicts(run)      → [{ id, name, bar, pass, result }]
//   receipts(run)      → the page's receipts: [{ was, now, label }], or [] while nothing is measured
// Pure and total: it never throws, whatever it is given.
const get = (o, k) => { try { return o == null ? undefined : o[k]; } catch { return undefined; } };
const list = (x) => (Array.isArray(x) ? x : []);

export const REG = Object.freeze({ honest: 100, per: 20, classes: 16, k: 8, L: 28, kinds: 3, sizes: 3, trials: 300, one: 600, small: 20, wire: 20, costPct: 40, worstPermille: 600 });
// the stage each of the sixteen classes is written to be caught at
export const STAGES = Object.freeze({ 'edit-resealed': 'spot', 'edit-stale-address': 'address', 'unasked-task': 'bound', 'swap-relabelled': 'inputs', 'stale-nonce-rewritten': 'bound', 'replay-twice': 'replay', 'wrong-address': 'address', 'wrong-kernel': 'bound', 'wrong-model': 'spot', 'wrong-inputs': 'inputs', 'wrong-chain': 'spot', 'assertion-only': 'schema', 'carries-verdict': 'schema', 'carries-rows': 'schema', 'empty-body': 'light', 'truncated-frame': 'wire' });
const pct = (a, b) => Math.round((100 * a) / b);
/** the most forged traces B may accept out of `trials`, with t of the L leaves wrong and k drawn: the bound plus three standard errors */
export const allowed = (t, L, k, trials) => { const b = Math.pow(1 - t / L, k); return trials * b + 3 * Math.sqrt(trials * b * (1 - b)); };

export const CLAIMS = [
  { id: 'S1', name: 'It accepts what is true', bar: 'B\'s spot check accepts all 100 honest asks, and for each the model, steps, test hits and training errors in the receipt are exactly what learn/1 gives for the same ask',
    test: (run) => { const h = get(run, 'honest'); return { pass: get(h, 'n') === REG.honest && get(h, 'accepted') === REG.honest && get(h, 'sameAsLearn') === REG.honest && get(h, 'k') === REG.k, result: `${get(h, 'accepted')} of ${get(h, 'n')} honest asks accepted; ${get(h, 'sameAsLearn')} give learn/1's model, steps, hits and errors exactly` }; } },
  { id: 'S2', name: 'Checking is cheaper than doing', bar: 'over the 100 honest asks B\'s spot check costs at most 40% of the re-run, in ops with every hash counted, and no single ask costs more than 60%',
    test: (run) => {
      const h = get(run, 'honest'), c = get(h, 'checkOps'), d = get(h, 'doOps'), worst = get(h, 'maxPermille');
      const ok = get(h, 'n') === REG.honest && Number.isInteger(c) && Number.isInteger(d) && d > 0 && c >= 0 && 100 * c <= REG.costPct * d && Number.isInteger(worst) && worst <= REG.worstPermille;
      return { pass: ok, result: `the check cost ${c} ops for the ${d} of a re-run: ${pct(c, d)}%; the dearest single ask ${Math.round(worst / 10)}%; A paid ${pct(get(h, 'aOps'), d)}% of a plain run to build the tree` };
    } },
  { id: 'S3', name: 'It is sound to its stated bound', bar: 'for each of nine cells (diverge, inflate, splice × 4, 7 and 14 wrong leaves of 28) B accepts at most (1 − t/L)^8 of the 300 forged traces, plus three standard errors; every trace is really a forgery',
    test: (run) => {
      const cells = list(get(get(run, 'tamper'), 'cells'));
      const seen = new Set(cells.map((c) => `${get(c, 'kind')}|${get(c, 't')}`));
      const ok = cells.length === REG.kinds * REG.sizes && seen.size === cells.length && cells.every((c) => get(c, 'trials') === REG.trials && get(c, 'forged') === REG.trials && get(c, 'L') === REG.L && get(c, 'k') === REG.k && Number.isInteger(get(c, 'accepted')) && get(c, 'accepted') <= Math.floor(allowed(get(c, 't'), REG.L, REG.k, REG.trials)));
      return { pass: ok, result: cells.map((c) => `${get(c, 'kind')} ${get(c, 't')}/${get(c, 'L')}: ${get(c, 'accepted')} of ${get(c, 'trials')} accepted (at most ${Math.floor(allowed(get(c, 't'), REG.L, REG.k, REG.trials))})`).join('; ') };
    } },
  { id: 'S4', name: 'The sixteen forgery classes are refused, each at its stage', bar: 'none of the 320 forged receipts accepted; each of the 16 classes rejected at its named stage in all 20 cases; B\'s verdict equals an independent oracle\'s on every case',
    test: (run) => {
      const f = get(run, 'forged'), cls = list(get(f, 'classes')), o = get(run, 'oracle');
      const ok = get(f, 'total') === REG.classes * REG.per && get(f, 'accepted') === 0 && cls.length === REG.classes && cls.every((c) => get(c, 'n') === REG.per && get(c, 'rejected') === REG.per && get(c, 'accepted') === 0 && get(c, 'atStage') === REG.per && STAGES[get(c, 'id')] === get(c, 'expect')) && new Set(cls.map((c) => get(c, 'id'))).size === REG.classes && get(o, 'cases') === REG.honest + REG.classes * REG.per && get(o, 'agree') === get(o, 'cases');
      return { pass: ok, result: `${get(f, 'accepted')} of ${get(f, 'total')} forged accepted; ${cls.filter((c) => get(c, 'atStage') === REG.per).length} of ${cls.length} classes caught at the named stage; ${get(o, 'agree')} of ${get(o, 'cases')} verdicts agree with the oracle` };
    } },
  { id: 'S5', name: 'Only the sampled checkpoints cross', bar: 'across 20 honest asks no row of A\'s and no model state of the trace is on the wire except the states entering the sampled leaves; the scanner finds those, finds nothing else, and at most 8 distinct states are shown per ask',
    test: (run) => {
      const w = get(run, 'wire'), shown = get(w, 'revealed');
      const ok = get(w, 'asks') === REG.wire && get(w, 'k') === REG.k && get(w, 'rowHits') === 0 && get(w, 'seenUnrevealed') === 0 && get(w, 'missedRevealed') === 0 && Number.isInteger(shown) && shown > 0 && get(w, 'seenRevealed') === shown && get(w, 'distinctMax') <= REG.k;
      return { pass: ok, result: `${get(w, 'seenRevealed')} states shown in ${get(w, 'asks')} asks, all of them sampled; ${get(w, 'seenUnrevealed')} other states and ${get(w, 'rowHits')} rows on the wire; at most ${get(w, 'distinctMax')} distinct states in one ask` };
    } },
  { id: 'S6', name: 'Where it does not pay or protect (measured, registered)', bar: 'a single wrong leaf of 28 is detected with a frequency within three standard errors of 8/28 (the bound is tight); on work too small to pay (3 leaves, all checked) the check costs more than the re-run',
    test: (run) => {
      const o = get(run, 'oneLeaf'), s = get(run, 'small'), p = REG.k / REG.L, want = REG.one * p, tol = 3 * Math.sqrt(REG.one * p * (1 - p)), lo = Math.ceil(want - tol), hi = Math.floor(want + tol);
      const tight = get(o, 'trials') === REG.one && get(o, 'forged') === REG.one && get(o, 'L') === REG.L && get(o, 'k') === REG.k && Number.isInteger(get(o, 'detected')) && get(o, 'detected') >= lo && get(o, 'detected') <= hi;
      const small = get(s, 'n') === REG.small && get(s, 'accepted') === REG.small && get(s, 'L') <= REG.k && Number.isInteger(get(s, 'checkOps')) && Number.isInteger(get(s, 'doOps')) && get(s, 'doOps') > 0 && get(s, 'checkOps') > get(s, 'doOps');
      return { pass: tight && small, result: `one wrong leaf of ${get(o, 'L')} was caught ${get(o, 'detected')} times in ${get(o, 'trials')} (${Math.round(want)} expected, ${REG.k} in ${REG.L}); on ${get(s, 'L')}-leaf work the check cost ${get(s, 'doOps') > 0 ? pct(get(s, 'checkOps'), get(s, 'doOps')) : '?'}% of a re-run` };
    } },
];

const whole = (run) => !!run && typeof run === 'object' && get(run, 'v') === 'node-weld-spot-run/1' && !!get(run, 'honest') && !!get(run, 'forged');

export function verdicts(run) {
  return CLAIMS.map((c) => {
    const r = whole(run) ? c.test(run) : { pass: null, result: 'the run has not been made' };
    return { id: c.id, name: c.name, bar: c.bar, pass: r.pass, result: r.result };
  });
}

export function receipts(run) {
  if (!whole(run)) return [];
  const h = get(run, 'honest'), f = get(run, 'forged'), o = get(run, 'oneLeaf');
  return [
    { was: '100%', now: `${pct(get(h, 'checkOps'), get(h, 'doOps'))}%`, label: 'of a re-run: what round one cost, then what the spot check costs' },
    { was: String(get(f, 'total')), now: String(get(f, 'accepted')), label: 'forged receipts sent, then accepted' },
    { was: `${get(o, 'trials')}`, now: `${get(o, 'trials') - get(o, 'detected')}`, label: 'receipts with one wrong leaf of 28 sent, then accepted: it is a spot check' },
  ];
}

export default { CLAIMS, REG, STAGES, allowed, verdicts, receipts };
