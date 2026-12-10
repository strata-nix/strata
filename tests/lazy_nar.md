# Verified NAR accessor experiment

The opt-in packages `plugin-upstream-lazy-nar` and `plugin-determinate-lazy-nar` use the same Rust transport and OCI source artifacts as the default plugins. A local-filesystem store admits the verified, decoded NAR as one native flat content-addressed file. The evaluator reads a native `NarListing` through `makeLazyNarAccessor`. Each construction checks that the parser consumed the entire file and that serializing the accessor yields the backing file’s SHA-256. A supplied lock hash must match. The backing file’s own Nix `narHash` includes a regular-file wrapper and is a different identity.

The fetcher records the backing path and the computed canonical source path under the immutable manifest reference. Nix checks store validity and temporarily roots paths on lookup. This lets an offline consumer use the retained backing before materialization and use the canonical tree after the backing is collected. Non-local-filesystem stores use the eager path. Castore could supply a different backing behind the same `SourceAccessor` boundary in a future experiment. It would need to preserve the same canonical tree and materialization contract. This implementation adds no Castore code, protocol or dependency.

## Hosted experiment

The synthetic comparison used the eager and experimental plugins built from `ced046111854570cb82f989e9da98c5a35ef6deb`, based on transport checkpoint `59a997a4c7c9aeece1a75448eb14c4110f59e735`. Each trial used fresh rooted stores and caches, a loopback Distribution registry, zstd and a fresh Nix CLI process per phase. The two routes alternated order across three paired trials on each runner. Determinate ran with `lazy-trees = true` and `lazy-locks = false`. The source contained 1,024 deterministic 16 KiB payload files plus a small flake, an import, an executable, a symlink and an empty directory. Its native NAR was 16,969,960 bytes with hash `sha256-8ehs9HBh7oK1iGvdapu8UGjIUTRAJosdNWYHoFPjI2E=`. [Hosted workflow and raw artifacts](https://github.com/strata-nix/strata/actions/runs/48560982226)

The measured evaluation imported scalars through both a flake and `builtins.fetchTree` and enumerated the root. The offline phase repeated it after stopping the registry. The archive phase timed `nix flake archive` after a separate non-flake lock and read. Native path, hash, size, references, executable mode and symlink target were checked after timing. A separate consumer instantiated a derivation depending on the complete source and compared the derivation bytes, path and input references. The harness also checked locked-hash rejection, uncompressed and xz v2 inputs, and digest-only reuse after native deletion of the flat backing.

Elapsed times below are medians in milliseconds. Each cell shows eager → lazy on the same runner. Cold refers to the consumer’s Nix store and fetcher cache. The trials shared the runner, registry and OS page cache.

| Platform | Runtime | Cold eval | Warm eval | Offline eval | Archive |
|---|---|---:|---:|---:|---:|
| x86-64 Linux | Nix 2.36.0 | 228.9 → 232.2 | 40.3 → 51.5 | 41.9 → 54.9 | 41.8 → 119.3 |
| x86-64 Linux | Determinate 3.24.5 | 273.2 → 235.1 | 62.6 → 68.2 | 55.0 → 63.3 | 41.3 → 149.9 |
| ARM64 Linux | Nix 2.36.0 | 244.0 → 229.2 | 30.9 → 42.1 | 28.4 → 40.6 | 28.5 → 86.3 |
| ARM64 Linux | Determinate 3.24.5 | 255.8 → 285.3 | 48.7 → 59.0 | 44.8 → 53.9 | 24.4 → 114.3 |
| ARM64 macOS | Nix 2.36.0 | 346.3 → 247.7 | 52.3 → 72.4 | 50.7 → 62.5 | 48.0 → 187.9 |
| ARM64 macOS | Determinate 3.24.5 | 323.9 → 255.0 | 87.6 → 87.7 | 86.3 → 84.3 | 60.2 → 220.2 |

All six jobs passed. Each cold evaluation made 6 requests and received 16,958,163 HTTP response-body bytes on both routes. Every warm, offline and archive trial made zero requests. After evaluation, the eager store contained 1,048 entries and the experimental store contained 2. Across the six jobs, the archive medians were 2.9–4.7 times the eager medians. The 144 individual samples, plugin identities and full receipt hashes are [retained in Git](results/verified-nar-48560982226.json).

The flat file reduced the number of store entries during evaluation. Its allocated size was comparable to that of the extracted tree for this largely incompressible fixture. After full materialization, the experimental store held both representations and used about twice the space until the backing could be collected. Allocation sums are per-entry blocks on the rooted store volume. They exclude the fetcher cache, database, transport spools and process memory.

## Decision

Keep eager import as the default. The measured reason to select the opt-in plugin is to reduce the number of store entries created during evaluation. It still retrieves the complete NAR, and it rehashes the tree when reopening the backing. Whole-source builds and archives eventually pay the extraction cost. Three trials per runner bound the timing conclusion to these workloads. The hosted checks covered rooted local stores and v2 artifacts. Daemon execution, concurrent garbage collection, malformed-NAR rejection and legacy v1 input remain unqualified here.

A separate x86-64 Linux workflow targeted the repository’s locked nixpkgs `f13cc2263db2091fb4650f8029eb334455cbde33` using paired pure evaluations and the same plugin source. GitHub initially refused runner allocation. Attempt 2 subsequently passed on both runtimes at `08bedf290f96554f65274a19c99d66c51a850b1d`. The earlier OCI-only comparison fetched 52,080,340 body bytes in six cold requests and zero warm requests, producing `hello-2.12.3`. Cold medians in seconds were 4.835 → 1.605 on upstream and 2.652 → 1.443 on Determinate. Warm medians were 0.144 → 0.471 and 0.717 → 0.397 respectively. These are historical same-runner OCI comparisons. The native-route comparison has its own methodology and receipts. The first synthetic candidate stopped during compilation at its EOF check. The successful synthetic receipts use the corrected implementation. [OCI-only nixpkgs attempt 2](https://github.com/strata-nix/strata/actions/runs/48563279479/attempts/2) · [Superseded compile attempt](https://github.com/strata-nix/strata/actions/runs/48560098954)
