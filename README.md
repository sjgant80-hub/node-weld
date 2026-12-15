**Live: https://sjgant80-hub.github.io/node-weld/**

# Node Weld

Two sovereign nodes join by receipt. Node B asks Node A for work. A does it, and ships B only an address and a receipt
(coded in LIGHT), never its data or weights. B does not believe it: B re-runs the work itself and accepts only if its own
run gives the same bytes. A forged receipt is refused at a named stage. The page lets you watch an honest weld, forge
sixteen ways, and scan the wire for anything private.

This is the seed of a verified commons: sovereign nodes that combine by proof, not by trust. The first edge between two
nodes is the hard part; this builds and attacks that one. Two more results stand on it, each with its own claims written
first and its own seal: **the second edge** (A to B to C: C trusts neither, re-runs A and then B's work on it) and **round
two of the red claim W8** (a spot check of a Merkle-committed trace, in place of a full re-run).

| | |
| --- | --- |
| **the sealed run** | seal `8a16d1a5fad6`, [data/run.json](data/run.json): **W1–W7 pass, W8 fails (pre-registered, kept red)** |
| **what held** | 200/200 honest asks accepted · 0 of 320 forgeries accepted, each at its named stage · 0 of 40 cannot-re-run accepted · 5,430 of 5,432 bit flips rejected (2 left the receipt identical) · 0 private bytes on the wire across two real processes, A's folder deleted first |
| **what did not** | W8: B's re-run costs exactly what A's work cost (165,575 kernel steps each, 100%). A re-run receipt is not cheaper to check |
| **claims, written first** | [CLAIMS.md](CLAIMS.md) (eight; W8 is a pre-registered risk) |
| **second edge: A to B to C** | seal `d1abcd5b02d2`, [data/chain.json](data/chain.json), claims [CLAIMS2.md](CLAIMS2.md): **C1–C7 pass, C8 fails (kept red)**. 100/100 chains accepted by C's own two re-runs · 0 of 480 forgeries (24 classes, against the upstream and against B's work) · 0 private bytes of A's or B's on the wire or in C's folder across three real processes, A's and B's folders deleted first · C8: checking a chain costs 100% of the work in it |
| **round two of W8: a spot check** | seal `ff6b3c5a7048`, [data/spot.json](data/spot.json), claims [CLAIMS3.md](CLAIMS3.md), written before the kernel: **S1–S6 pass; W8 round one stays red**. B draws 8 leaves of a Merkle sum tree and recomputes only those: **22% of a re-run's ops** (dearest single ask 33%), the same work as learn/1 on all 100 asks · 0 of 320 forgeries · nine forged-trace cells within (1 − t/L)^8 · **but one wrong leaf of 28 is caught only 178 times in 600 (8 in 28 expected)**, and on work too small to pay the check costs 227% of a re-run · B sees the model at the sampled checkpoints (S5) |
| **mutation gate** | witness v0.7, 13 files CLEAN, 668/668, nothing baselined: [data/gates.json](data/gates.json) |

```
node --test test/*.test.mjs     # the kernels, the run, two real processes, the page, the house standard
node scripts/seal.mjs --check   # nothing sealed has changed since the seal
node scripts/run.mjs --check    # the sealed run, made again from nothing, is the committed run
node scripts/seal2.mjs --check && node scripts/run2.mjs --check   # the same for the second edge (about 12 minutes)
node scripts/seal3.mjs --check && node scripts/run3.mjs --check   # and for round two of W8 (about 5 minutes)
node scripts/make-page.mjs      # build index.html from page/ and the kernels
```

<details><summary>How it is built</summary>

`src/learn.mjs` the work (a tiny integer perceptron on synthetic rows) · `src/receipt.mjs` the receipt, its address
`lt1-…` and LIGHT body · `src/wire.mjs` the two frames and the scanner · `src/node.mjs` a node: hash-chained memory, the
ten-stage gate, the right to say no · `src/run.mjs` the battery (honest, sixteen forgeries, every bit flipped, receipts B
cannot re-run, a liar, an oracle) · `src/claims.mjs` the eight claims · `scripts/twoproc.mjs` two real processes.

The second edge: `src/chain.mjs` (`refine/1`, bound to one upstream receipt; the audit, a verify by a node that did not ask;
the link) · `src/chainrun.mjs` (24 forgeries, flips, a liar, an oracle) · `src/chainclaims.mjs` · `scripts/threeproc.mjs`
three real processes. Round two of W8: `src/spot.mjs` (the leaves, the Merkle sum tree, the opening, the spot check, the
spotter) · `src/spotrun.mjs` (honest, the sixteen forgeries, three kinds of forged trace, one wrong leaf, small work, the wire)
· `src/spotclaims.mjs`.

Built from [the house standard](https://github.com/sjgant80-hub/house-standard): claims registered before the run, a seal
that freezes everything that can change a result, every kernel mutation-gated, the page re-deriving every number in your
browser.

**What the spot check does not claim**: it is not a proof. If t of the L leaves are wrong, B accepts with probability at most
(1 − t/L)^k, and one wrong leaf in 28 gets through about 7 times in 10. It pays only on work with enough leaves (below that
the full re-run is cheaper), and it shows B the model at the sampled checkpoints, which round one never did.

**What it does not claim** is on the page and in CLAIMS.md: the work is synthetic and re-derivable from the public ask
(that is why B can re-run it with A's data withheld); it does not prove a result about data B cannot see; one sealed run
is one sealed run; two nodes on one laptop are not two strangers on a network.

</details>

**Credit.** Powered by the Konomi architecture, created by Thomas Frumkin (the cube, and LIGHT, the codec every receipt
crosses in). The rule that a part is kept only when a verifier who is not its maker checks it is after Gary W. Floyd of
ThunderStruck Service, LLC (DSI, NEXUS).

MIT licence (holder Simon Gant). Built by Kar. Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com).
