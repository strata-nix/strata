# Warm verified NAR prototype

Baseline: `437b976811dd21ee179018c6f09b743e3097e7c7`. Candidate: `7fb1842fe8abcf817f4c624767fbf5850dab2674`. Independent source review cleared the candidate after correction of copied fingerprint invalidation. [Hosted comparison](https://github.com/strata-nix/strata/actions/runs/48613074970) passed both standard public Ubuntu x86-64 jobs.

The candidate retains native listing parsing, strict EOF, full native `hashPath` canonical serialization, comparison with the flat object's SHA-256 content address, requested-lock checking and existing store/cache associations. A 1 MiB read-ahead buffer serves the canonical hash from the same owned descriptor as the parser. The buffer is cleared before returning the accessor, and evaluation uses native positional reads. No persisted listing or verification receipt substitutes for the whole-tree hash.

The source scheme also supplies a native fingerprint tied to the immutable URL and NAR hash. Registered store objects can use Nix's existing hash-cache contract when the native final-input shortcut obtains a store accessor. Strata's verified fetch path invalidates a copied cached fingerprint before recomputing it after resolution. The original OCI manifest and backing associations, native trust model, and whole-tree verification of an unmaterialized backing are unchanged.

## Measured comparison

The [existing nixpkgs harness](lazy_nar_nixpkgs.md) gained two optional baseline plugin inputs. Exact baseline and candidate DSOs ran in one job per variant. The baseline binary hashes matched the previous benchmark receipts. Six upstream trials and seven Determinate trials rotated all routes, using fresh rooted stores/caches on each cold invocation and fresh processes for warm evaluation. The ordinary native Git and tarball comparison remained present. The workflow rejected changes to the runtime pins, package definitions, and Rust transport.

Same exact source revision `f13cc2263db2091fb4650f8029eb334455cbde33`, NAR `sha256-MUOpxIfAgUwK21CCfOOVW5fUuVQZp0NF0aIqd5iCPYA=`, same scalar output `hello-2.12.3`, `27.05pre-git`, `x86_64-linux`. All 170 timing samples matched the expected output and post-timing native NAR hash. Each cold OCI measurement used six requests and 52,080,340 response-body bytes; every warm OCI measurement used zero.

Median seconds, baseline → candidate:

| Runtime | Route | Cold | Warm | Median paired warm ratio |
|---|---|---:|---:|---:|
| Nix 2.36.0 | OCI eager | 4.526 → 4.592 | 0.1354 → 0.1353 | 0.995 |
| Nix 2.36.0 | OCI lazy | 1.541 → 1.471 | 0.4509 → 0.3874 | 0.860 |
| Determinate 3.24.5 | OCI eager | 6.087 → 6.047 | 1.4177 → 0.1319 | 0.095 |
| Determinate 3.24.5 | OCI lazy | 1.633 → 1.547 | 0.4707 → 0.4045 | 0.855 |

Native-route medians in the same jobs:

| Runtime | Route | Cold s | Warm s |
|---|---|---:|---:|
| Nix 2.36.0 | Native tarball | 12.266 | 0.1399 |
| Nix 2.36.0 | Native Git NAR-locked | 3.890 | 0.1427 |
| Determinate 3.24.5 | Native tarball | 3.927 | 0.5715 |
| Determinate 3.24.5 | Native Git NAR-locked | 3.368 | 0.1397 |
| Determinate 3.24.5 | Native Git commit-only | 2.215 | 0.1398 |

All six upstream and seven Determinate paired lazy warm trials improved. Candidate/baseline lazy warm ratios by trial were upstream `0.865, 0.860, 0.860, 0.859, 0.845, 0.865` and Determinate `0.855, 0.865, 0.854, 0.886, 0.886, 0.837, 0.840`. Determinate's eager warm improvements were consistent across all seven trials, supporting the prior fingerprint diagnosis. Eager cold median changes were small, with one slower candidate trial per runtime. These results support the combined candidate. They do not isolate the read-ahead optimization from fingerprint reuse by an additional ablation run.

## Integrity qualification

The candidate passed the expanded synthetic source experiment on both runtimes, including flake and non-flake reads, mode/symlink preservation, original locked NAR mismatch rejection, matching derivation bytes/references and archive identity, raw/xz codec smoke, offline cache reuse and digest-only reuse after native deletion of the backing with the canonical source retained. The expanded fixture includes a >3 MiB file spanning multiple windows, empty file and case-colliding names. Both effective case-hack modes returned the same canonical identity. Tag resolution before a NAR hash was known worked, followed by offline digest-only reuse. Modifying an otherwise unread payload byte in a disposable backing with the registry stopped failed canonical verification; appending a byte failed the strict EOF check. Restoring the original bytes permitted offline reuse. No full canonical verification was removed from backing-only reuse.

| Variant | Artifact | Smoke receipt SHA-256 | Benchmark receipt SHA-256 |
|---|---:|---|---|
| upstream | 16437442507 | `d60392bb358c014b90bef96894cb8e1fa80af169268b4b16d2bc034c463b39de` | `fd0ffc839b90a40362d667da3c65eb07b9ce6d93882e09641bbc380f983583b2` |
| determinate | 16439629381 | `52549f71a52340620e8a2055c7172a047a6e0ef14e3510564b26f7ca08ba3088` | `ad0747c26026aa2a295b5bfddd2941f3c88cb65a2d517fa6cbdcdba3c096babd` |

Both receipts were independently checked in memory for exact candidate identity, source pin, binary identities, sample counts, output, hash, expected root materialization, transfer equality and median recalculation. The hosted smoke and measurements qualify these two native x86-64 Linux variants and rooted stores. ARM/macOS candidate builds, daemon runtime, concurrent GC, WAN and package-build operation remain outside this checkpoint. Eager remains the default and the lazy package remains opt-in. Native object-backed cache alternatives remain a separate design question. No local build or benchmark ran.
