# Source-bound evidence

- [Read-pool measurements and limits](pr3-read-pool.md), with [raw samples](pr3-read-pool.json),
  support the retained read-pool implementation at the recorded checkpoint.
  The report retains failures, unavailable attempts and retries.
- [Historical evidence](historical/README.md) retains discarded experiment receipts,
  old comparisons and qualification plans.

These records are not performance or runtime qualification of a newer commit.
Use the [current test entry points](../README.md) and [reproducible benchmark](../benchmark.md)
for new candidates.
