# Matched native and OCI source evaluation

Run the [hosted comparison workflow](../.github/workflows/lazy-nar-nixpkgs.yml) on the experiment branch. Both jobs use the standard public `ubuntu-24.04` runner. Setup builds the exact SDK-matched runtime and plugins, shallow-fetches the locked Git revision once, and resolves the repository's pinned nixpkgs source. Setup and publication are excluded from timing.

## Content and workload

The source identity comes from the root nixpkgs input in `flake.lock`, including its Git revision and native NAR hash. The harness verifies the native hash of the publisher's tree, then independently asks the native Git fetcher for the full NAR hash of the same pinned revision. Each timed route must return the same scalar JSON as a direct evaluation of the verified filesystem source: `pkgs.hello.name`, host platform system and `pkgs.lib.version`, with explicit empty config and overlays. The native hash is checked after timing for every trial. A mismatch fails the job.

| Route | Source transport on runner | Timed input contract |
|---|---|---|
| Native tarball | Local HTTP, gzip tar archive of verified tree | Expected NAR hash |
| Native Git | Local Git protocol, shallow repository at pinned revision | Git revision and expected NAR hash |
| Strata eager | Local OCI Distribution registry, zstd NAR | Manifest digest and expected NAR hash |
| Strata lazy | Same OCI artifact | Manifest digest and expected NAR hash |
| Determinate native Git lazy | Same Git protocol and revision | Git revision only, lazy locks enabled |

The final route exists only for Determinate. Its full native NAR hash is verified outside the timing window, including independently before trials begin. This measures the native lazy lock contract, which can defer full-tree hashing. Forcing `tree.narHash` inside the timed expression would defeat that distinction. Nix 2.36 always computes the NAR hash during mounting on a cold hash-cache miss. Determinate can skip that computation for a locked revision with lazy trees and lazy locks enabled. [Upstream 2.36 mount](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libexpr/paths.cc#L63-L89) · [Determinate 3.24.5 mount](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libexpr/paths.cc#L77-L115)

## Measurement boundaries

- Each runtime compares all routes within one runner job. The trial order rotates, and each route starts a fresh rooted store, home and fetch cache. Native routes load no Strata plugin. Pure evaluation excludes ambient host-store source files.
- Cold times include native source acquisition and evaluation. Warm times use the same client cache and store in a new process. The server and OS page cache may be warm. Setup GitHub downloads, source publication and extra hash validation are outside timing.
- Report median wall time separately by phase and route, OCI and tarball request/response-body counts, Git protocol measurements where available, canonical root materialization, store entry counts and allocated bytes, and fetch-cache entries and allocated bytes. A missing network measurement is recorded as null.
- Git pack negotiation and compression, gzip tarball decoding, and OCI zstd decoding and descriptor verification are distinct costs. All endpoints are loopback. The measurements do not establish WAN performance or savings from partial Git clone. Compare within the same run and runtime first.
- Store/cache allocations are measured separately, exclude temporary spools and are distinct from process peak memory. Full package builds and archive materialization are outside this workload. The earlier [synthetic experiment](lazy_nar.md) covers archive and offline behavior.

The JSON artifact records runtime, plugin, harness and lock identities, the source pin, commands, per-route input contract, raw samples and medians. A failed or incomplete job supplies no complete comparison.

## Hosted results

Run [48583321207](https://github.com/strata-nix/strata/actions/runs/48583321207) passed both native x86-64 Linux jobs at `8a7e06b6904570e258cdb8979cb226e1d622d1f2`. All 82 timed samples (32 upstream and 50 Determinate) were independently checked against the lock and direct scalar result, and the medians were recalculated. The source revision is `f13cc2263db2091fb4650f8029eb334455cbde33`, the NAR hash is `sha256-MUOpxIfAgUwK21CCfOOVW5fUuVQZp0NF0aIqd5iCPYA=`, and both runtimes returned `hello-2.12.3`, `27.05pre-git` and `x86_64-linux`. The Git preflight and every post-timing hash check matched exactly. [Samples and receipt identities](results/matched-nixpkgs-48583321207.json)

Wall times are median seconds. Store and fetch-cache columns are median cold allocated MiB (2²⁰ bytes) measured separately. Each runtime's rows share one runner.

| Runtime | Route | Cold s | Warm s | Store entries | Store MiB | Fetch-cache MiB |
|---|---|---:|---:|---:|---:|---:|
| Nix 2.36.0 | Native tarball | 12.862 | 0.146 | 1 | 0.004 | 70.6 |
| Nix 2.36.0 | Native Git, NAR-locked | 4.105 | 0.145 | 1 | 0.004 | 69.2 |
| Nix 2.36.0 | OCI eager | 4.745 | 0.145 | 95,627 | 499.2 | 0.020 |
| Nix 2.36.0 | OCI lazy | 1.599 | 0.462 | 2 | 211.9 | 0.020 |
| Determinate 3.24.5 | Native tarball | 4.185 | 0.325 | 1 | 0.004 | 182.0 |
| Determinate 3.24.5 | Native Git, NAR-locked | 3.918 | 0.170 | 1 | 0.004 | 69.3 |
| Determinate 3.24.5 | OCI eager | 6.232 | 1.670 | 95,627 | 499.2 | 0.074 |
| Determinate 3.24.5 | OCI lazy | 2.031 | 0.623 | 2 | 211.9 | 0.082 |
| Determinate 3.24.5 | Native Git, commit-only lazy | 2.423 | 0.180 | 1 | 0.004 | 69.3 |

Both HTTP transports made zero warm requests. Cold tarball medians were one request and 55,139,184 body bytes, and both OCI routes were six requests and 52,080,340 bytes. The tarball SHA-256 matched across both runners. Git recorded a median of one cold connection and zero warm connections, with unmetered Git wire bytes.

On this selective workload OCI lazy reduced cold evaluation time relative to every other measured route in each runtime. Native Git retained much less source data in its fetch cache and was faster warm than OCI lazy. Determinate's commit-only Git route deferred whole-NAR verification within the timing window, while both OCI routes required the expected NAR hash. The earlier synthetic results also show the cost of eventual source materialization. Keep eager import as the default while assessing the opt-in choice by workload. The results establish a local-replay source-evaluation comparison with this pin and these runtimes.
