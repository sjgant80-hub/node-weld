// chainclaims.mjs — the second edge's claims (A to B to C), each a verdict worked out from the recorded chain run
// (data/chain.json) and nothing else. The bars are the ones in CLAIMS2.md, written before the run and frozen by SEAL2.json.
// A claim with no run behind it, or whose leg has not been made, is PENDING (pass: null): never passed, never failed, by
// default. A run smaller than the registered battery cannot pass: the sizes below are the registered ones.
//
//   CLAIMS             the claims, each with its bar in words and the test that rules on a run
//   verdicts(run)      → [{ id, name, bar, pass, result }]
//   receipts(run)      → the page's receipts: [{ was, now, label }], or [] while nothing is measured
// Pure and total: it never throws, whatever it is given.
const get = (o, k) => { try { return o == null ? undefined : o[k]; } catch { return undefined; } };
const list = (x) => (Array.isArray(x) ? x : []);

export const REG = Object.freeze({ honest: 100, per: 20, up: 9, down: 15, classes: 24, flipReceipts: 2, cannotClasses: 7, cannotPer: 10, liars: 20, edits: 40, procHonest: 4, procForged: 13, procVerdicts: 29 });
const PENDING_WIRE = { pass: null, result: 'the three-process leg has not been made' };
const caught = (sec, count, per) => { const c = list(get(sec, 'classes')); return c.length === count && c.every((x) => get(x, 'n') === per && get(x, 'rejected') === per && get(x, 'accepted') === 0 && get(x, 'atStage') === per); };
const forgedClass = (run, where, id) => list(get(get(run, 'forged'), 'classes')).find((c) => get(c, 'where') === where && get(c, 'id') === id);
const atStage = (run, where, id, stage) => { const c = forgedClass(run, where, id); return !!c && get(c, 'expect') === stage && get(c, 'atStage') === REG.per; };
const count = (run, where) => list(get(get(run, 'forged'), 'classes')).filter((c) => get(c, 'where') === where).length;

export const CLAIMS = [
  { id: 'C1', name: 'It accepts what re-runs, end to end', bar: 'all 100 honest chains: B accepts A by its own re-run, C accepts A\'s receipt by its own re-run, and C accepts B\'s delivery by its own re-run; the address C worked out for B\'s delivery is the one B shipped and the one an independent reference works out',
    test: (run) => { const h = get(run, 'honest'); return { pass: get(h, 'n') === REG.honest && get(h, 'take') === REG.honest && get(h, 'audited') === REG.honest && get(h, 'accepted') === REG.honest && get(h, 'rederived') === REG.honest, result: `${get(h, 'accepted')} of ${get(h, 'n')} chains accepted by C (B accepted ${get(h, 'take')} upstreams, C re-ran ${get(h, 'audited')}); ${get(h, 'rederived')} addresses re-derived` }; } },
  { id: 'C2', name: 'It accepts if and only if the bytes are identical, at both stages', bar: 'on every case C\'s verdict, at the audit and at the delivery, equals an independent oracle\'s: accept exactly when the bytes are the honest bytes, for an ask C made, that C can re-run',
    test: (run) => {
      const o = get(run, 'oracle'), want = 2 * get(get(run, 'honest'), 'n') + get(get(run, 'forged'), 'total') + get(get(run, 'flips'), 'tried') + get(get(run, 'cannot'), 'total');
      return { pass: get(o, 'cases') === want && get(o, 'cases') > 0 && get(o, 'agree') === get(o, 'cases'), result: `${get(o, 'agree')} of ${get(o, 'cases')} verdicts agree with the oracle` };
    } },
  { id: 'C3', name: 'It rejects every forgery, at the stage that should catch it', bar: 'none of the 480 forged receipts accepted (9 classes against the upstream, 15 against B\'s delivery); each of the 24 classes rejected at its named stage in all 20 cases; every bit flip of either body rejected unless the decoded receipt is byte-identical (counted)',
    test: (run) => {
      const f = get(run, 'forged'), fl = get(run, 'flips'), tried = get(fl, 'tried');
      const ok = get(f, 'total') === REG.classes * REG.per && get(f, 'accepted') === 0 && caught(f, REG.classes, REG.per) && count(run, 'up') === REG.up && count(run, 'down') === REG.down && get(fl, 'receipts') === REG.flipReceipts && tried > 0 && get(fl, 'rejected') + get(fl, 'benign') === tried;
      return { pass: ok, result: `${get(f, 'accepted')} of ${get(f, 'total')} forged accepted; ${list(get(f, 'classes')).filter((c) => get(c, 'atStage') === REG.per).length} of ${list(get(f, 'classes')).length} classes caught at the named stage; ${get(fl, 'rejected')} of ${tried} bit flips rejected, ${get(fl, 'benign')} left the receipt identical` };
    } },
  { id: 'C4', name: 'Only addresses and receipts cross, across both edges', bar: 'three real processes: only ask and deliver frames cross; no row, weight or private note of A or B found in any frame or in C\'s own folder, raw or decoded; the scanner finds all of them in a leaking control and in B\'s own folder, and C refuses the leak; C accepts every honest chain after A\'s and B\'s folders are gone',
    test: (run) => {
      const w = get(run, 'wire');
      if (!w) return PENDING_WIRE;
      const found = list(get(get(w, 'control'), 'found')), foundB = list(get(get(w, 'control'), 'foundB')), needles = list(get(w, 'needles')), inside = list(get(w, 'folderControl'));
      const ok = get(w, 'honest') === REG.procHonest && get(get(w, 'frames'), 'other') === 0 && get(w, 'hits') === 0 && list(get(w, 'cHits')).length === 0 && needles.length >= 4 && needles.every((x) => found.includes(x) && foundB.includes(x)) && ['rows-text', 'weights-json', 'note'].every((x) => inside.includes(x)) && get(get(w, 'control'), 'refusedAt') === 'schema' && get(w, 'afterDelete') === REG.procHonest && get(w, 'aFolderGone') === true && get(w, 'bFolderGone') === true;
      return { pass: ok, result: `${get(get(w, 'frames'), 'ask')} ask and ${get(get(w, 'frames'), 'deliver')} deliver frames (${get(w, 'bytes')} bytes) carried; ${get(w, 'hits')} hits in them and ${list(get(w, 'cHits')).length} in C's folder for ${needles.length} kinds of private data; the scanner found ${found.length} of ${needles.length} in the control; ${get(w, 'afterDelete')} of ${get(w, 'honest')} accepted after A's and B's folders were gone` };
    } },
  { id: 'C5', name: 'Zero shared trust across the chain', bar: 'a delivery or an upstream that carries its own verdict or the raw rows is refused at the schema; none of 20 chains with an upstream fabricated by an approve-everything A is accepted, each refused at C\'s own re-run of A; work done on a different valid upstream, a forged upstream or no upstream is refused at the inputs; C\'s verdicts in a fresh process equal its verdicts in the test process on every three-process case',
    test: (run) => {
      const w = get(run, 'wire'), l = get(run, 'liar');
      if (!w) return PENDING_WIRE;
      const inputs = ['swap-upstream', 'forged-upstream', 'ignore-upstream'].every((id) => atStage(run, 'down', id, 'inputs'));
      const ok = atStage(run, 'down', 'carries-verdict', 'schema') && atStage(run, 'down', 'carries-rows', 'schema') && atStage(run, 'up', 'carries-verdict', 'schema') && inputs && get(l, 'n') === REG.liars && get(l, 'accepted') === 0 && get(l, 'atStage') === REG.liars && get(l, 'upstreamsKept') === 0 && get(w, 'verdictsTotal') === REG.procVerdicts && get(w, 'verdictsMatch') === REG.procVerdicts && get(w, 'forgedAccepted') === 0;
      return { pass: ok, result: `verdict and raw-rows refused at schema; swap, forged and ignored upstreams refused at inputs; ${get(l, 'accepted')} of ${get(l, 'n')} fabricated upstreams accepted; ${get(w, 'verdictsMatch')} of ${get(w, 'verdictsTotal')} process verdicts match` };
    } },
  { id: 'C6', name: 'What C cannot re-run is rejected', bar: 'none of 70 cannot-re-run cases accepted (no learn/1, another learn/1, an upstream over C\'s cap, an upstream never audited, a delivery over C\'s cap, an upstream lost, a task C never asked), each at its named stage',
    test: (run) => { const c = get(run, 'cannot'); return { pass: get(c, 'total') === REG.cannotClasses * REG.cannotPer && get(c, 'accepted') === 0 && caught(c, REG.cannotClasses, REG.cannotPer), result: `${get(c, 'accepted')} of ${get(c, 'total')} accepted` }; } },
  { id: 'C7', name: 'C\'s memory holds only what C re-proved', bar: 'the addresses C\'s journal marks accepted are exactly the honest deliveries and the upstreams its ledger marks audited are exactly the honest ones, no forged address in either; both hash chains verify; each of 40 single edits (20 to each) is detected',
    test: (run) => {
      const m = get(run, 'memory'), e = get(m, 'edits');
      const ok = get(m, 'accepted') === REG.honest && get(m, 'missing') === 0 && get(m, 'extra') === 0 && get(m, 'audited') === REG.honest && get(m, 'auditedMissing') === 0 && get(m, 'auditedExtra') === 0 && get(m, 'chain') === true && get(m, 'forgedInMemory') === 0 && get(m, 'forgedExtra') === 0 && get(m, 'upAudited') === 0 && get(m, 'downAuditedExtra') === 0 && get(m, 'forgedChain') === true && get(e, 'tried') === REG.edits && get(e, 'detected') === REG.edits;
      return { pass: ok, result: `${get(m, 'accepted')} accepted and ${get(m, 'audited')} audited, ${get(m, 'missing') + get(m, 'auditedMissing')} missing, ${get(m, 'extra') + get(m, 'auditedExtra')} extra, ${get(m, 'forgedInMemory') + get(m, 'upAudited')} forged in memory; ${get(e, 'detected')} of ${get(e, 'tried')} edits detected` };
    } },
  { id: 'C8', name: 'Checking a chain is cheaper than doing it', bar: 'C\'s two re-runs together (A\'s work and B\'s) take at most half of the work A and B did, in kernel steps (a pre-registered risk: C cannot take B\'s word for A\'s half, so it redoes both and this was expected to fail)',
    test: (run) => {
      const h = get(run, 'honest'), done = get(h, 'aSteps') + get(h, 'bSteps'), redone = get(h, 'auditSteps') + get(h, 'verifySteps');
      return { pass: Number.isInteger(done) && Number.isInteger(redone) && done > 0 && 2 * redone <= done, result: `C re-ran ${redone} kernel steps for the ${done} A and B did: ${Math.round((100 * redone) / done)}% of the work` };
    } },
];

const whole = (run) => !!run && typeof run === 'object' && get(run, 'v') === 'node-weld-chain-run/1' && !!get(run, 'honest') && !!get(run, 'forged');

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
    { was: String(get(h, 'n')), now: String(get(h, 'accepted')), label: 'honest chains sent, then accepted by C\'s own two re-runs' },
    { was: String(get(f, 'total')), now: String(get(f, 'accepted')), label: 'forged receipts sent along the chain, then accepted' },
  ];
  if (w) out.push({ was: `${get(w, 'dataBytes')} B`, now: `${get(w, 'hits')}`, label: 'bytes of A\'s and B\'s rows and weights, then found on the wire' });
  out.push({ was: '50%', now: `${Math.round((100 * (get(h, 'auditSteps') + get(h, 'verifySteps'))) / (get(h, 'aSteps') + get(h, 'bSteps')))}%`, label: 'the most C\'s two re-runs should cost of the work done (the bar), then what they cost' });
  return out;
}

export default { CLAIMS, REG, verdicts, receipts };
