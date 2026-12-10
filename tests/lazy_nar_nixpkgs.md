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
