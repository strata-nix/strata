# Historical embedded metadata qualification plan

Archived candidate plan; the request counts below are projections, not measured
results or qualification of the current source. Current format requirements are
documented in [the project README](../../../README.md#streaming-and-resource-limits).

The candidate starts at `20c4754ef7c77b6d68b5dc39e6998621fda97ad7` and adds
standard OCI descriptor `data` for configs up to 32 KiB. The descriptor still
identifies the complete published config blob. Larger configs retain the
ordinary blob path and the existing 16 MiB metadata budget. Embedding changes
the manifest's bytes and digest; it does not change the config or layer digest.

This document is a qualification plan, not an executed qualification receipt.
Do not dispatch hosted work until the existing qualification queue is clear.
Use standard runners, serialize both Nix variants, and retain the existing
capacity gates. No local heavy builds or benchmarks are needed to review the
candidate.

## Ordinary functional fixtures

`tests/functional.sh upstream` and `tests/functional.sh determinate` retain their
separate producer/consumer stores, loopback Distribution registry, native
`require-sigs`, complete metadata comparison, and fresh consumer signature
verification. The added positive fixtures in `functional.py`:

- Fetch new source and native narinfo manifests and verify the SHA-256 of their
  exact received bytes, plus the digest header when present.
- Independently GET each config blob from the registry, verify its digest and
  size, and require strict Base64 decoding of `config.data` to match those bytes.
- Publish a normal source manifest without `data` under its own new digest,
  retaining the config/layer descriptors and blobs, and fetch the same native
  source NAR through the legacy config path.
- Check applicable native `CA` metadata on the existing fixed-output fixture.
- Sign the existing native closure with two disposable native keys, compare
  complete embedded narinfo bytes with the CLI read, and require both `Sig`
  lines. Existing native path-info comparisons and the fresh consumer's
  `nix store verify --sigs-needed 1` remain the admission checks.

Before runtime qualification, require unit coverage for threshold and large
config behavior: 32 KiB embeds; 32 KiB + 1 does not; metadata up to the existing
16 MiB budget still uses the same checked blob path; exceeding that budget still
fails. These limits concern metadata, not encoded or decoded NAR payloads.
Also retain exact manifest pin/header validation, strict descriptor SHA-256 and
size checks, and tests for malformed present data. Invalid data must not become a
cache miss or silently switch to another representation.

Run the existing `tests/registry_compat.sh` fixtures on both Nix variants against
the exact candidate to cover Basic and private-CA HTTPS Bearer source and signed
cache flows. A previous run qualifies its recorded binary only. Do not infer
hosted-registry or identity-provider compatibility from loopback Distribution.

## Matched request-profile plan

Freeze a controller with the exact candidate commit and baseline
`20c4754ef7c77b6d68b5dc39e6998621fda97ad7`. Preserve one identical
`http11-keepalive-v1` meter and benchmark harness for both phases, and record
their hashes, both product commits, clean source diffs, binary hashes, native
runtime versions, Distribution version, workload pin, and runner identity.
The checked-in `hosted_benchmark.py` still names an older comparison; it must
not be dispatched unchanged as qualification for this candidate.

Use the existing locked `gitMinimal` workload and zstd encoding. Match the
31-path closure, 11 initially absent paths, 20 preseeded paths, raw missing NAR
bytes, encoded payload digest/size set, native metadata/signatures and final
results. Run 20 cold trials per route and phase on each Nix variant, using the
same standard runner for each baseline/candidate pair. Retain the existing warm
and source routes as controls. Setup inspection GETs and fixture publication
belong outside the measured region.

Historical request classes from `tests/results/pr3-read-pool.md` and its JSON
are the projection basis, not a fresh matched measurement of `20c4754`:

| Cold package-cache class | Upstream control | Upstream projected | Determinate control | Determinate projected |
|---|---:|---:|---:|---:|
| Manifest GET | 33 | 33 | 31 | 31 |
| Config GET | 33 | 0 | 31 | 0 |
| NAR GET | 11 | 11 | 11 | 11 |
| Registry discovery | 88 | 88 | 84 | 84 |
| Total | 165 | 132 | 157 | 126 |

Accept request reduction only when the new baseline reproduces the relevant
class counts or the report explains a source-bound difference. Every eligible
config resolution should remove one config GET, including independently repeated
lookups. Preserve those lookups; do not combine this work with discovery/auth
changes. Large-config and legacy-manifest control reads must retain config GETs.
The source route projects six to five cold requests, with unchanged zero-request
warm reads, only when its config is eligible.

Compare the full request/status/body-byte receipts. NAR requests and bytes,
payload identities, native signatures and final results must match. Manifest
bytes and manifest digests necessarily differ; reconcile their increase with
`4 * ceil(config_bytes / 3) + 10` added compact JSON bytes per embedded config.
Do not demand the old equal-entire-wire multiset assertion: this change intends
to remove config requests. Discovery and other request classes should remain
equal, unless a measured difference is explained without changing authorization.
Report median/p95 timing, request classes, body bytes and connection counts
separately. A projected count is not latency or WAN/TLS qualification.

Publish review receipts with exact source and post-test identities, all failures,
retries and unavailable results. Do not push this candidate to PR #1 as part of
qualification preparation.
