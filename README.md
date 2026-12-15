**Live: https://sjgant80-hub.github.io/node-weld/**

# Node Weld

Two sovereign nodes join by receipt. Node B asks Node A for work. A does it, and ships B only an address and a receipt
(coded in LIGHT), never its data or weights. B does not believe it: B re-runs the work itself and accepts only if its own
run gives the same bytes. A forged receipt is refused at a named stage. The page lets you watch an honest weld, forge
sixteen ways, and scan the wire for anything private.

This is the seed of a verified commons: sovereign nodes that combine by proof, not by trust. The first edge between two
nodes is the hard part; this builds and attacks that one.

| | |
| --- | --- |
| **the sealed run** | seal `8a16d1a5fad6`, [data/run.json](data/run.json): **W1–W7 pass, W8 fails (pre-registered, kept red)** |
| **what held** | 200/200 honest asks accepted · 0 of 320 forgeries accepted, each at its named stage · 0 of 40 cannot-re-run accepted · 5,430 of 5,432 bit flips rejected (2 left the receipt identical) · 0 private bytes on the wire across two real processes, A's folder deleted first |
| **what did not** | W8: B's re-run costs exactly what A's work cost (165,575 kernel steps each, 100%). A re-run receipt is not cheaper to check |
| **claims, written first** | [CLAIMS.md](CLAIMS.md) (eight; W8 is a pre-registered risk) |
| **mutation gate** | witness v0.7, 7 files CLEAN, 245/245, nothing baselined: [data/gates.json](data/gates.json) |

```
node --test test/*.test.mjs     # the kernels, the run, two real processes, the page, the house standard
node scripts/seal.mjs --check   # nothing sealed has changed since the seal
node scripts/run.mjs --check    # the sealed run, made again from nothing, is the committed run
node scripts/make-page.mjs      # build index.html from page/ and the kernels
```

<details><summary>How it is built</summary>

`src/learn.mjs` the work (a tiny integer perceptron on synthetic rows) · `src/receipt.mjs` the receipt, its address
`lt1-…` and LIGHT body · `src/wire.mjs` the two frames and the scanner · `src/node.mjs` a node: hash-chained memory, the
ten-stage gate, the right to say no · `src/run.mjs` the battery (honest, sixteen forgeries, every bit flipped, receipts B
cannot re-run, a liar, an oracle) · `src/claims.mjs` the eight claims · `scripts/twoproc.mjs` two real processes.

Built from [the house standard](https://github.com/sjgant80-hub/house-standard): claims registered before the run, a seal
that freezes everything that can change a result, every kernel mutation-gated, the page re-deriving every number in your
browser.

**What it does not claim** is on the page and in CLAIMS.md: the work is synthetic and re-derivable from the public ask
(that is why B can re-run it with A's data withheld); it does not prove a result about data B cannot see; one sealed run
is one sealed run; two nodes on one laptop are not two strangers on a network.

</details>

**Credit.** Powered by the Konomi architecture, created by Thomas Frumkin (the cube, and LIGHT, the codec every receipt
crosses in). The rule that a part is kept only when a verifier who is not its maker checks it is after Gary W. Floyd of
ThunderStruck Service, LLC (DSI, NEXUS).

MIT licence (holder Simon Gant). Built by Kar. Supplied by [AI Native Solutions](https://www.ai-nativesolutions.com).
