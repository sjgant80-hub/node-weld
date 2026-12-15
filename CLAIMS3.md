# Node Weld, round two of W8: check a trace, do not re-run it. The claims, registered before the kernel is built

Round one (`CLAIMS.md`, `data/run.json`) asked whether B's check could cost at most half of A's work. A re-run receipt has
to redo the work, so the answer was 100%, **W8 failed, and it stays on the page, red, as round one.** This file is round
two. It is committed before `src/spot.mjs` exists. Nothing below is moved after the run.

## The idea, and what it costs

A does the work as a sequence of **leaves**: the training run cut into chunks of 64 rows (one leaf per chunk per epoch),
then the test rows in chunks of 64. Every leaf records the model after it (committed by hash) and its own sums (steps,
mistakes in its epoch, test hits). The leaves are folded into a **Merkle sum tree**. The root is the receipt's `chain`
field; the totals the root commits to must equal the totals in the receipt. A ships the receipt and nothing else.

B then draws **k = 8 leaves** at random (from B's own secret and A's root, so A cannot know them when it commits),
asks A to open them, and checks each one: B takes the model that entered the leaf, regenerates that chunk's rows from the
public ask, recomputes the leaf, and requires that it is the very leaf the root commits to. B also always checks that the
receipt's model commitment is the last training leaf's. B does the work of 8 leaves, not of all of them.

This is **not** a proof. It is a spot check. If t of the L leaves are wrong, B accepts with probability at most
(1 − t/L)^k. **A single wrong leaf in 28 is caught only 8 times in 28.** That is the price of checking less, and it is
registered (S6) so it is measured, not hidden. It also means B sees the model as it stood at the sampled checkpoints
(S5): the check cannot be made without them.

**The unit.** Cost is counted in `ops`: one for each multiply-add, one for each random draw that makes a row, and 64 for each
SHA-256 compression. Hashing is not free and is counted on both sides. "Do" is what B would spend re-running the work
(`learn/1`'s work, the same training, in the same ops, no hashing). "Check" is what B spends on the spot check, hashes
included.

## What is run (`scripts/run3.mjs`, seed `node-weld/spot/1`, made again from nothing by CI, byte for byte)

* **honest battery:** 100 asks of the size where a spot check can pay: n 384–512 rows, dim 12–16, epochs 8–12 (54–104
  leaves). A does the work and seals; B spot-checks.
* **forgery battery:** the sixteen forgery classes of the first edge × 20 cases, made on spot-check receipts, run through
  B's gates and the spot check.
* **tamper battery:** three kinds of forged trace, each at three sizes, 300 trials each, on 28 leaves (n 256, dim 8,
  epochs 6): *diverge* (a step is computed wrongly and A carries on honestly from the wrong model), *inflate* (A claims
  better sums in some leaves), *splice* (some leaves are another task's). The wrong leaves are 4, 7 and 14 of 28
  (f = 1/7, 1/4, 1/2), fixed before B draws.
* **one wrong leaf:** 600 trials of *inflate* on a single leaf of 28.
* **small work:** 20 asks too small to pay (n 64, dim 4, epochs 2: 3 leaves).
* **the wire:** 20 honest asks, every frame kept, scanned for A's rows and for every model state of the trace.

## The claims

**S1 · It accepts what is true.** All 100 honest asks are accepted by B's spot check, and for every one the model, step
count, test hits and training errors in the receipt are exactly what `learn/1`, the first edge's sealed work, gives for the
same ask. The trace is the same computation, folded.

**S2 · Checking is cheaper than doing.** Over the 100 honest asks B's spot check costs at most **40%** of the re-run, in
ops, hashes counted (total check ops over total do ops), and no single ask costs more than **60%**. (Round one's bar
was half and the result was 100%.)

**S3 · It is sound to its stated bound.** For each of the nine cells (three kinds of forged trace × three sizes), the
fraction of the 300 forged traces B accepts is at most (1 − t/L)^8 plus three standard errors. Every forged trace really
is a forgery: its model commitment differs from the honest one.

**S4 · The sixteen forgery classes are refused, each at its stage.** None of the 320 forged receipts is accepted, and each of
the 16 classes is rejected at the stage written down for it, in all 20 cases: the ten checks of the first edge stand
(wire, light, schema, address, bound, replay, kernel, cap, inputs), and the re-run is replaced by the spot check, which
catches an edited result, an edited model commitment and an edited root every time.

**S5 · Only the sampled checkpoints cross.** Across 20 honest asks, no row of A's and no model state of the trace is on
the wire except the states entering the sampled leaves. The scanner finds those (so it can see), finds nothing else, and
the number of distinct states disclosed is at most 8 per ask. This claim is about disclosure: the weld of round one sent
no weights at all; a spot check cannot.

**S6 · Where it does not pay or protect (measured, registered).** (a) A single wrong leaf of 28 is detected with a
frequency within three standard errors of 8/28, so the bound is tight and the weakness is real. (b) On work too small to
pay (3 leaves, so B checks every one), the check costs more than the re-run: its cost over do is above 100%.

## What is not claimed

* **Not a proof.** B can be fooled: a forgery of one leaf in 28 passes about 71 times in 100. Use it where the stakes are
  priced by repetition (a fraud proof, an audit, a staked claim), or raise k (cost rises with it), or fall back to the full
  re-run of round one. No claim here says the forged result is impossible, only how often it passes.
* **The work is still synthetic and re-derivable.** B needs the rows of the sampled leaves, which it regenerates from the public
  ask. For private data this does not apply.
* **Cost is in ops, as defined above.** A larger or a smaller hash cost moves the cost (the 40% bar). The break-even size is
  measured (S6b), and below it round one's full re-run is the cheaper check.
* **A pays more.** A builds a tree. Its overhead against plain work is reported, not barred.
* **One process, in memory.** Round two is run in one process with every frame kept; there is no three-process leg, no
  network and no identity. The chain of edge two (A to B to C) is a separate result (`CLAIMS2.md`).
* **The cube-law** has not been re-proven here.

## How the run was developed, said plainly

The bars above were written before `src/spot.mjs` existed. Their numbers (k = 8, 64-row leaves, the 40% and 60% costs,
the three sizes and 300 trials) were fixed from a back-of-envelope count of ops and hashes, not from a run. The kernel is
mutation-gated (witness v0.7, nothing baselined) before `SEAL3.json` is made; the sealed run is made after the seal.
