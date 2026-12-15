# Node Weld, the second edge: A to B to C. The claims, registered before the sealed run

This file is committed, with the second seal (`SEAL2.json`), before the chain run is made. The first edge (A→B,
`CLAIMS.md`, `SEAL.json`, `data/run.json`) is untouched and still sealed. The verdicts below are worked out by
`src/chainclaims.mjs` from the recorded chain run (`data/chain.json`), and the bars in that file are the bars below.
A claim that fails stays on the page, failed, in red. No bar is moved after the run.

## What is being tested

Three sovereign nodes: A (does the work), B (asks A, re-runs A's receipt, accepts it, then does more work **on top of
A's result**) and C (the end consumer, who asks B for that second piece of work). C trusts nobody in the chain.

* **Edge 1** is the weld already proven: B asks A, A ships a receipt, B re-runs it and accepts only identical bytes.
* **The relay.** B passes A's receipt on to C. C does not read B's journal or B's word that it accepted it. C
  **audits** the receipt: opens it, checks its shape and address, and re-runs A's work itself. Only then does C keep
  it. (An audit is a verify by someone who did not ask: it has no ask to be bound to, so it has no replay stage; it has
  every other check.)
* **Edge 2.** C asks B for `refine/1`, a kernel that is *bound to the address of one audited upstream receipt*: the
  work is a training run whose task is derived from A's result, and the receipt's input commitment commits to A's
  address. B can serve it only if B holds that exact upstream. B ships a receipt. C re-runs `refine/1` itself, on the
  upstream C audited, and accepts only identical bytes.

So C's accept is `(C's own re-run of A's work was identical) AND (C's own re-run of B's work, on that upstream, was
identical)`. Neither half is B's say-so. The run (`scripts/run2.mjs`, seed `node-weld/chain/1`, made again from
nothing by CI and required to match `data/chain.json` byte for byte):

* **honest chains:** 100 chains; every ask, size and nonce follows from the seed;
* **forged chains:** 24 forgery classes × 20 cases: 9 against the upstream receipt C audits (an edited result
  re-sealed, an edited result with a stale address, a wrong address, a wrong kernel, a kernel C has never heard of,
  wrong inputs, a receipt that carries its own verdict, an empty body, a truncated frame) and 15 against B's delivery
  (an edited result re-sealed, a wrong address, a relabelled upstream, wrong inputs, a wrong chain, a stale nonce
  rewritten, the same delivery twice, a delivery that carries its own verdict, one that carries the raw rows, an empty
  body, a truncated frame, work done on a *different valid upstream*, work done on a *forged upstream*, work that
  *ignores the upstream*, and the first edge's receipt spliced in as the second), each with the stage that should
  catch it written down first, in `src/chainrun.mjs`, sealed;
* **bit flips:** every bit of the wire body of one upstream receipt (flipped, then audited) and of one delivery
  (flipped, then verified);
* **cannot-re-run battery:** 7 classes × 10 cases (C holds no `learn/1`; C holds a `learn/1` of another version; the
  upstream is over C's own cap; C asks for an upstream it never audited; the delivery is over C's cap; C has lost the
  upstream; a delivery for a task C never asked);
* **liars:** 20 chains in which an approve-everything A fabricates an upstream result, seals it properly, and a B
  that never re-ran it hands it straight to C;
* **three real processes:** A, B and C as separate operating-system processes with their own folders, joined only by a
  relay that records every frame; 4 honest chains, 8 forged deliveries and 5 forged upstreams; **A's and B's
  folders are deleted before C verifies**; every frame and C's own folder are scanned, raw and LIGHT-decoded, for A's and
  B's rows, weights (as JSON text, as bytes, as hex) and private notes; a deliberately leaking sender is the control.

## The claims

**C1 · It accepts what re-runs, end to end.** All 100 honest chains are accepted: B accepts A, C audits A's receipt,
C accepts B's delivery, each time by C's own re-run, and the address C worked out for B's delivery is the one B shipped
and the one an independent reference works out.

**C2 · It accepts if and only if the bytes are identical, at both stages.** On every case of the run (honest, forged,
bit-flipped, cannot-re-run) C's verdict, at the audit and at the delivery, equals an independent oracle's: accept
exactly when the bytes are the honest bytes, for an ask C made, that C can re-run. Zero disagreements.

**C3 · It rejects every forgery, at the stage that should catch it.** None of the 480 forged receipts is accepted;
each of the 24 classes is rejected at its named stage in all 20 cases; every bit flip of either body is rejected unless
the decoded receipt is byte-identical (counted and reported).

**C4 · Only addresses and receipts cross, across both edges.** In the three-process run the relay carried only `ask`
and `deliver` frames; the scan found zero hits for A's or B's rows, weights and private notes, in any frame and in C's
own folder; the scanner finds all of them in leaking controls (A's data and B's), and finds what a node stores
in B's own folder (so it can see inside a folder), and C's schema refuses the leaking delivery; C accepted every honest chain after A's and B's folders and processes were gone.

**C5 · Zero shared trust across the chain.** A vouching B changes nothing: a delivery or an upstream that carries a
verdict or the raw rows is refused at the schema; none of 20 chains whose upstream was fabricated by an
approve-everything A and handed to C by a B that never re-ran it is accepted (all refused at C's own re-run of A); a B that works on a different valid upstream, a
forged upstream, or no upstream at all is refused at the inputs; and C's verdicts in a fresh process equal its
verdicts in the test process on every three-process case.

**C6 · What C cannot re-run is rejected.** None of 70 cannot-re-run cases accepted, each at its named stage.

**C7 · C's memory holds only what C re-proved.** The addresses C's journal marks accepted are exactly the honest
deliveries; the upstream receipts C's ledger marks audited are exactly the honest ones; neither holds a forged
address; both hash chains verify; and each of 40 single edits (20 to each) is detected.

**C8 · Checking a chain is cheaper than doing it.** (A pre-registered risk, expected to FAIL.) C's two re-runs
together (A's work and B's) take at most half of the work A and B did, counted in kernel steps. C cannot take B's
word for A's half, so it redoes both: the ratio is expected to be about 1.0 and this claim to be red. It stays red on
the page if it is.

## What is not claimed

* One sealed run is one sealed run. The work is synthetic and re-derivable; `refine/1` makes B's work depend on A's
  *result* through the upstream's address and chain hash, not through A's private weights (which never leave A).
* A chain is depth two here. An upstream must be a `learn/1` receipt: a receipt C cannot re-run alone is refused. A
  node serves one upstream's refinement at a time (the binding is swapped per call); there is no scheduling.
* Verification cost is the **sum** of the work in the chain. This build does not make a long chain cheap to check.
* Three nodes on one laptop are not three strangers on a network. There is no network, no identity and no rate limit,
  and a hostile B can still make C spend compute (an audit and a re-run cost what the work cost).
* The cube-law (the estate's 67/67 conservation test) has **not** been re-proven on the welded trio.

## How the run was developed, said plainly

The kernels and tests were developed against small runs before this file was sealed; the bars above were written
before any chain run, and are unchanged. The mutation gate (witness v0.7, nothing baselined) is run on the three new
kernels before `SEAL2.json` is made, and anything it finds is fixed before the seal. The committed run
(`data/chain.json`) is made after the seal, from nothing, and CI makes it again and requires the same bytes.
