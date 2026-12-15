# Matched cold package-cache results

Exact PR #3: `493c8f8f960bf3c5c69fb4be8dce0db4db7c4dee`
Pool experiment: `bde07d5be6879269e62d9c4d76ec7e8a5adae889`
Prior verified-spool baseline: `3fe8391d8bb3528eb15a4790909aae7523e85e5d`

Each pair below ran both commits on the same standard public Linux runner,
20 cold trials per route and phase. The locked gitMinimal closure, signed
native metadata, zstd payload digests/sizes, initially missing paths, and
results were verified. There are 31 package closure paths (11 absent,
20 preseeded), with 89,704,432 initially missing raw NAR bytes. All p95s use
nearest rank. Raw and class-count receipts are in the linked artifacts;
`pr3-read-pool.json` preserves the cold summaries and individual samples.

## Prior checkpoint versus exact PR #3

| Nix variant | Prior OCI median / p95 (s) | PR3 OCI median / p95 (s) | PR3 HTTP median / p95 (s) |
|---|---:|---:|---:|
| Upstream | 1.168 / 1.357 | 0.966 / 1.259 | 0.397 / 0.433 |
| Determinate | 1.899 / 2.040 | 1.789 / 2.064 | 0.421 / 0.722 |

[Upstream receipt](https://github.com/strata-nix/strata/actions/runs/48618459520)
and [Determinate receipt](https://github.com/strata-nix/strata/actions/runs/48626532321).
This is a combined checkpoint comparison, not isolated fork attribution.
The older three-trial [historical run](https://github.com/strata-nix/strata/actions/runs/48553875187)
used different runner conditions and is context only.

## Exact PR #3 versus read-pool candidate

| Nix variant | PR3 OCI median / p95 (s) | Pooled OCI median / p95 (s) | Pooled HTTP median / p95 (s) | OCI sockets before / after |
|---|---:|---:|---:|---:|
| Upstream | 1.834 / 1.914 | 0.556 / 0.565 | 0.412 / 0.447 | 94 / 83 |
| Determinate | 1.755 / 1.786 | 0.505 / 0.516 | 0.369 / 0.397 | 89 / 85.5 |

[Upstream receipt](https://github.com/strata-nix/strata/actions/runs/48629475611)
and [Determinate receipt, attempt 2](https://github.com/strata-nix/strata/actions/runs/48634336750/attempts/2).
The complete request/status/response-body-byte multiset is unchanged for every
matched row. Native signature verification passed. Unit and positive CA-verified
HTTPS reads passed in [candidate validation](https://github.com/strata-nix/strata/actions/runs/48626078927).
The candidate remains a separate performance checkpoint; PR #3 is unchanged.

| Cold request class | Upstream OCI | Determinate OCI |
|---|---:|---:|
| Manifest GET | 33 (31 distinct) | 31 |
| Config blob GET | 33 (31 distinct) | 31 |
| NAR blob GET | 11 | 11 |
| Registry discovery | 88 | 84 |
| Total | 165 | 157 |

HTTP uses 45 upstream / 43 Determinate requests; response body bytes are
31,672,620 versus OCI 31,689,903 / 31,686,595. Matched NAR body bytes are
31,648,914 across all routes. The present separate manifest/config layout
requires two metadata object reads instead of one narinfo read. The two
repeated manifest/config pairs on upstream are not proven eliminable while
preserving validation of independent existence/retrieval calls. No requests
were eliminated; OCI authentication and all integrity controls remain intact.

The HTTP-only loopback meter measures accepted downstream TCP sockets and
proxy upstream connection receipts; it does not measure TLS handshakes, WAN
or production registry costs. Median improvements (69.7% upstream, 71.2%
Determinate) reflect the complete HTTP client/runtime lifetime change, not
solely connection-count reduction. Remaining pooled OCI median gap is 35%
upstream and 37% Determinate relative to matched HTTP.

The initial Determinate preparation timeouts, unchanged cache-file unit test
EAGAIN on the first upstream pool run, and pinned boehm-gc test failure on the
first extended Determinate pool run are retained as failed/unavailable receipts.
The successful retries did not skip or change tests, payloads or measured regions.
