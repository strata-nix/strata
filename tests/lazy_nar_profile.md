# Warm source evaluation profile

The earlier [matched source benchmark](lazy_nar_nixpkgs.md) found that native Git and tarball were warmer than the experimental OCI lazy accessor despite the latter's cold advantage. This profile uses the same pinned nixpkgs tree and scalar workload, matched runtime/DSO and rooted stores. Product source and package definitions are unchanged from the earlier experiment.

After the last timed warm sample for each route, the harness runs five fresh evaluator processes per diagnostic expression: context-free startup, fetch-only (force the fetcher's outPath but discard its string context), the original scalar evaluation, and the native NAR hash. The commit-only Git route remains free of hash forcing until the final diagnostic. Every diagnostic checks its expected scalar/JSON output and zero endpoint activity. Process elapsed, user/system CPU, RSS, faults and block I/O come from the child process. Optional perf and strace diagnostics are separated from these timings and retain their failures. The diagnostic sequence runs on the last warmed consumer for each route; earlier matched benchmark runs remain the uncontaminated paired comparison.

A separate SDK-linked native probe on the actual retained flat backing object measures open, listing parse including EOF, accessor construction, native canonical hash and a direct sequential native file hash. Every trial verifies both identities against the same lock. The probe isolates these operations outside the evaluator; its wall times and evaluator phase medians are not exact additive profiled spans. The direct hash is an experimental cost comparison and does not change the product verification path.

## Results

[Hosted run 48601824875](https://github.com/strata-nix/strata/actions/runs/48601824875) passed both standard x86-64 Linux jobs at `ea8225b4198c5438b972be4b8e8b74af8248d93b`. The 82 matched evaluation rows and 180 diagnostic process rows were checked against their expected outputs, zero diagnostic network activity and the source pin. All 10 standalone phase-probe trials verified the same 222,173,824-byte NAR. The two receipt hashes below bind the original hosted JSON bytes.

| Runtime | Artifact ID | Receipt SHA-256 |
|---|---:|---|
| Nix 2.36.0 | 16432785724 | `8f9a2ca9a8fc522ce514fed8e73726e5dd0f8f238862cdf3b78521e4dc1e0e15` |
| Determinate 3.24.5 | 16436501261 | `118d100b5dd2a8a7a9cfe0d873ae38576884bad29d1369be29a926a551ec729a` |

Median elapsed milliseconds, five fresh diagnostic processes per cell.

| Runtime | Route | Startup | Fetch only | Scalar eval | Hash forced |
|---|---|---:|---:|---:|---:|
| Nix 2.36.0 | Native tarball | 22.493 | 27.012 | 129.188 | 27.854 |
| Nix 2.36.0 | Native Git | 22.103 | 27.286 | 124.172 | 27.472 |
| Nix 2.36.0 | OCI eager | 27.207 | 26.439 | 113.980 | 27.708 |
| Nix 2.36.0 | OCI lazy | 27.679 | 326.704 | 407.429 | 327.112 |
| Determinate 3.24.5 | Native tarball | 39.293 | 38.830 | 155.918 | 39.159 |
| Determinate 3.24.5 | Native Git | 37.851 | 46.551 | 169.852 | 48.353 |
| Determinate 3.24.5 | Native Git, commit-only | 38.723 | 47.164 | 166.660 | 46.070 |
| Determinate 3.24.5 | OCI eager | 47.833 | 1279.413 | 1387.467 | 1264.661 |
| Determinate 3.24.5 | OCI lazy | 39.581 | 458.520 | 551.085 | 452.679 |

Standalone probe medians in milliseconds on the actual warm backing file:

| Runtime | Listing + EOF | Accessor construction | Canonical rehash | Direct file SHA-256 |
|---|---:|---:|---:|---:|
| Nix 2.36.0 | 58.940 | 0.020 | 236.306 | 176.081 |
| Determinate 3.24.5 | 77.106 | 0.021 | 315.125 | 150.108 |

Upstream OCI lazy scalar evaluation consumed median 325 ms user CPU and 81 ms system CPU; native Git consumed 99 ms and 25 ms. Determinate OCI lazy consumed 425 ms and 121 ms, versus NAR-locked Git's 122 ms and 47 ms. Traced scalar evaluations corroborate repeated per-file reads: upstream OCI lazy issued 57,513 `pread64` calls versus native Git's 12. Determinate OCI lazy issued 57,586 versus 21. OCI eager on Determinate issued 685,420 total syscalls, including 96,773 `newfstatat` and 57,506 `pread64`. The traced counts are diagnostic runs with instrumentation overhead. CPU sampling via perf was denied by the hosted kernel on both runners; strace recorded every route. No kernel permissions were changed.

## Source attribution

The dominant extra warm operation is full interpreted-tree hashing at each OCI lazy accessor construction. The measured listing and canonical-hash medians together are 295 ms upstream and 392 ms Determinate. This is consistent with the independently observed fetch-only gap of about 299 ms and 412 ms respectively.

- Strata finds the cached flat store object, checks its flat content address, builds a listing with strict EOF and hashes the reconstructed tree. A successful result is compared with the supplied lock and installed in the native hash cache. The backing constructor repeats its canonical check even if the native hash cache already has a value. [Strata code](https://github.com/strata-nix/strata/blob/ced046111854570cb82f989e9da98c5a35ef6deb/plugin/strata.cc#L217-L254)
- Native listing parsing skips the payload where seeking is possible. Canonical hashing serializes the entire tree and calls the lazy accessor's offset reader for every regular file. [Listing](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libutil/nar-listing.cc#L85-L125) · [Seek behavior](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libutil/serialise.cc#L320-L353) · [Tree serialization](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libutil/archive.cc#L41-L115) · [Accessor reads](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libutil/nar-accessor.cc#L123-L132)
- Native Git reuses existing pinned objects. Native tarball holds a cached object tree. Native fingerprint/hash memoization can satisfy dry-run hashing without traversing the complete tree. [Git reuse](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libfetchers/git.cc#L872-L875) · [Upstream hash cache](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libfetchers/fetch-to-store.cc#L63-L88) · [Determinate hash cache](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libfetchers/fetch-to-store.cc#L67-L91)

Determinate has a separate eager-path cost. Its public fetchTree marks NAR-locked inputs final, so a valid canonical tree can be returned by the native store shortcut, bypassing Strata's own cache/fingerprint installation. The shortcut asks the scheme for a fingerprint. Strata currently supplies a fingerprint in its own `getAccessor` and has no `getFingerprint` override. Native lazy mounting can therefore encounter an uncacheable accessor and compute the tree hash using its dry-run path. This source explanation is consistent with the measured eager syscall counts and fetch-only time, pending a targeted candidate measurement. [Final flag](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libexpr/primops/fetchTree.cc#L312-L320) · [Store shortcut](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libfetchers/fetchers.cc#L310-L350) · [Mount](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libexpr/paths.cc#L84-L115)

## Candidate follow-up, source assessment only

1. Prioritize native eager/canonical reuse. A valid canonical source association needs its immutable manifest pin, native validity/temp root, registered NAR hash and requested-lock comparison. The existing Strata cache path already provides that when invoked. Investigate the native final-input shortcut and a scheme fingerprint keyed by verified immutable reference and NAR hash so a contradictory lock cannot share a fingerprint. Preserve native admission and existing tag/GC/offline fallbacks. Measure the actual optimization before claiming improvement.
2. While unmaterialized, assess same-file sequential verification with native parser/EOF and byte-for-byte canonical equivalence under both SDKs and effective case-hack settings. A raw sequential hash alone is insufficient to establish the interpreted tree; it took 176/150 ms in this probe. A strict candidate could bind a successful canonical check to the exact immutable backing identity and interpretation version, then verify the complete bytes on reuse. Any unproven binding retains native rehash. Skipping rehash solely from native store validity would remove the present per-access corruption detection, as database validity alone does not reread bytes. Loose listing offsets and generic fingerprint SQL hits do not establish canonical equivalence.
3. Assess native object-backed caches independently if Git-like unmaterialized fresh-process latency remains the target. Upstream exposes a Git-backed tarball cache and writer pool, with a native Merkle sink, tree accessor and memoized tree-to-NAR hash. Determinate exposes a SQLite-backed TarballCache with a filesystem-object sink, tree accessor and memoized tree-to-NAR hash. The native tarball paths import via these sinks, then dereference singleton directories for archive semantics. Strata must preserve the exact NAR root without applying tarball root stripping. Either alternative requires verified import from the existing OCI NAR, exact tree-to-SHA256 verification and manifest-to-tree binding, native lock semantics, cache trust/lifetime/GC and offline checks. These are separate SDK integration candidates; the native Git/tarball timings do not measure a Strata object-cache implementation. [Upstream GitRepo API](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libfetchers/include/nix/fetchers/git-utils.hh#L104-L146) · [Upstream import](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libfetchers/tarball.cc#L192-L210) · [Determinate cache API](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libfetchers/include/nix/fetchers/tarball-cache.hh#L16-L56) · [Determinate import](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libfetchers/tarball.cc#L207-L225)

Keep the product unchanged at this checkpoint. The current results quantify the cost of preserving the stricter repeated canonical verification; the above alternatives have no new measured speedup.
