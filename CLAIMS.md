# Node Weld: the claims, registered before the sealed run

This file is committed, with the seal (`SEAL.json`), before the run is made. The verdicts are worked out by
`src/claims.mjs` from the recorded run (`data/run.json`), and the bars in that file are the bars below. A claim that
fails stays on the page, failed, in red. No bar is moved after the run.

## What is being tested

Two sovereign nodes, A and B, each with its own gate, memory and data. B asks A for a piece of work (a public,
deterministic training run of a tiny integer model on synthetic data that both sides can regenerate from the ask).
A does the work, seals a **receipt** (the ask, the result, a commitment to the inputs), folds it to an **address**
(a SHA-256 content address of the receipt's canonical bytes, `lt1-…`) and ships B the address and the receipt, coded
in LIGHT, and nothing else. B decodes it, **re-runs the work itself** and accepts only when its own re-run gives the
same bytes. B never reads A's say-so, A's data or A's weights.

The run (`scripts/run.mjs`, seed `node-weld/run/1`, made again from nothing by CI and required to match
`data/run.json` byte for byte):

* **honest battery:** 200 asks, sizes drawn from n 16–64 rows, dim 3–8, epochs 2–5; A does the work, B verifies;
* **forged battery:** 16 forgery classes × 20 cases (edited result with the address recomputed, edited result with a
  stale address, swapped inputs two ways, a stale receipt replayed to a new ask, the same receipt delivered twice, a
  wrong address, a wrong kernel name, a wrong model commit, a wrong input commit, a wrong chain, an assertion with no
  receipt, a receipt that carries its own verdict, a receipt that carries the raw rows, an empty body, a truncated
  frame), each with the stage that should catch it written down first (in `src/run.mjs`, sealed);
* **bit flips:** every single bit of the wire body of 2 honest receipts flipped one at a time (all of them tried);
* **cannot-re-run battery:** 4 classes × 10 cases (kernel B does not hold, kernel version skew, work over B's own
  cap, a task B never asked);
* **two real processes:** A and B as separate operating-system processes with their own folders, joined only by a
  relay that records every frame; 6 honest asks and 6 forged ones; A's folder is deleted before B verifies; the
  relay's frames are scanned, raw and LIGHT-decoded, for A's rows, A's weights (as JSON text, as bytes, as hex) and
  A's private note; a deliberately leaking sender is run as the control for the scanner.

## The claims

**W1 · It accepts what re-runs.** B accepts all 200 honest asks, and for each B's own re-run derived the same
address A shipped.

**W2 · It accepts if and only if the bytes are identical.** On every case of the run (honest, forged, bit-flipped,
cannot-re-run) B's verdict equals an independent oracle's: accept exactly when the receipt is bound to the ask B
made and a fresh re-run gives byte-identical output and the same input commitment. Zero disagreements.

**W3 · It rejects every forgery, at the stage that should catch it.** Zero of the 320 forged receipts and zero of the
bit flips are accepted, and each of the 16 named classes is rejected at the stage written down for it, in all 20
cases of the class. (A bit flip may be caught at any stage; it only has to be rejected unless the flip leaves the
decoded receipt byte-identical, which is counted and reported.)

**W4 · Only the address and the receipt cross the wire.** In the two-process run the relay carried only `ask`
frames and `deliver` frames; the scan found zero hits for A's rows, weights and private note; the scanner finds all
of them in the leaking control (so it can see) and B's schema refuses the leaking receipt; B accepted every honest
ask after A's folder and process were gone.

**W5 · Zero shared trust.** A receipt that carries any assertion of its own validity is refused; an A that approves
everything and seals anything gets zero forged receipts accepted; frames that are only an address or only a "trust
me" are refused; and B's verdict, taken in a fresh process from the frame bytes alone, equals B's verdict in the
test process on all 12 two-process cases.

**W6 · A receipt B cannot re-run is rejected.** Zero of 40 cannot-re-run cases accepted (kernel unknown to B, kernel
version skew, over B's own cap, a task B never asked).

**W7 · B's memory holds only what B re-proved.** The addresses B's journal marks accepted are exactly the honest
asks' addresses, no forged address among them; the journal's hash chain verifies; and each of 20 single edits to the
journal is detected.

**W8 · Checking is cheaper than doing.** (A pre-registered risk, expected to FAIL.) Over the honest asks B's
re-run takes at most half of A's work, counted in kernel steps (not time, so the run is reproducible). A re-run
receipt has to redo the work, so we expect the ratio to be about 1.0 and this claim to be red. It stays red on the
page if it is.

## What is not claimed

* One sealed run is one sealed run. It says nothing about other inputs, other kernels or other machines.
* The work is **synthetic and re-derivable from the public ask**; that is why B can re-run it with A's data
  withheld. For work on *private* data a re-run receipt can only commit to the data (a hash) and B can re-run it only
  on data it holds; proving a result about data B cannot see would need zero-knowledge proofs, which this does not do.
* A receipt proves "this kernel, on this ask, gives this output". It does not prove A is honest about anything else.
* The kernel is identified by what it computes on a fixed battery (a behavioural fingerprint); B only re-runs its
  *own* copy, so a receipt cannot bring code with it.
* Two nodes on one laptop are not two strangers on a network. The transport here is a relay on one machine.
* B has no defence against an A that never answers, and no scheme here for who is allowed to ask whom.

## How the run was developed, said plainly

The kernels and tests were developed against small runs (3 to 12 asks) before this file was sealed; the bars above
were written before any run, and are unchanged. The mutation gate (witness v0.7, nothing baselined) was run on the
kernels before the seal, and it made two of them simpler and added tests; every change was made before the seal, so the
sealed kernels are the gated kernels. The committed run (`data/run.json`) is made after the seal, from nothing, and
CI makes it again and requires the same bytes.
