# Historical PR #1 consolidation review of `bfe6c2d`

This retained report describes the historical checkpoint, including the discarded
opt-in lazy variant and its then-outstanding gates. It does not describe current
source materialization or qualify the current candidate. Receipt identities and
hashes below are retained.

The stacked PR #2 (`de4d4407ed1feb24d4dbf1e6def39f1c194b3cbb`) and PR #3
(`493c8f8f960bf3c5c69fb4be8dce0db4db7c4dee`) are preserved as ancestors.
The read-pool checkpoint `bde07d5be6879269e62d9c4d76ec7e8a5adae889`, its
[matched measurement record](../pr3-read-pool.md) (`c65b5ff`), and opt-in
verified lazy NAR checkpoint `7255892b591a3de62feb83c55f332e766cbb6bac`
are also preserved as ancestors. The later rejected buffer experiments
`18408b3` and `b232e09` are not ancestors.

The complete Astra report (review session `01a26099-4473-7b71-aa59-bae0c46cffb2`)
was read against the source and hosted receipts, followed by an independent
source verification of integration `bfe6c2d`. Its high-severity Darwin compile
blocker was addressed using the existing non-Linux cache-read function, with
the same native settings and streaming callback. Linux retains the approved
pooling path. The lazy merge keeps both helpers and the newer transport-settings
FFI. The Rust crates, FFI header, dependency pins, and transport derivation
are unchanged from the read-pool candidate. Eager is still the default;
the lazy variant retains full native NAR verification before admission.

Historical [lazy validation run 48613074970](https://github.com/strata-nix/strata/actions/runs/48613074970)
tested the implementation commit `7fb1842`, not this combined candidate.
All four downloaded result files were independently matched to the recorded
SHA-256s and identified the expected implementation and passing run:

| Variant | Receipt | SHA-256 |
|---|---|---|
| Upstream | smoke | `d60392bb358c014b90bef96894cb8e1fa80af169268b4b16d2bc034c463b39de` |
| Upstream | benchmark | `fd0ffc839b90a40362d667da3c65eb07b9ce6d93882e09641bbc380f983583b2` |
| Determinate | smoke | `52549f71a52340620e8a2055c7172a047a6e0ef14e3510564b26f7ca08ba3088` |
| Determinate | benchmark | `ad0747c26026aa2a295b5bfddd2941f3c88cb65a2d517fa6cbdcdba3c096babd` |

The 72 upstream and 98 Determinate benchmark samples and the pooling
measurements remain historical evidence. In particular, the combined head
must pass ordinary CI, both Darwin plugin builds (including opt-in builds),
and positive paired CLI smoke on Linux for both Nix variants before claiming
combined qualification. No new timing comparison, Darwin lazy runtime
qualification, simultaneous GC qualification, or production/WAN qualification
is implied by this integration.
