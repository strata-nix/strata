# Hosted transport comparison

The separate `Hosted cache benchmark` workflow compares immutable commits
`19fe133b1e9c5c3fe21f6869543950ff033355df` and
`3fe8391d8bb3528eb15a4790909aae7523e85e5d`. The product change removes a redundant
encoded-blob spool reread after the pinned OCI client has verified its digest;
completed-file size checking and rewind remain. The reviewed Rust source blob is
checked explicitly. The only other differences are the corrected meter and its
documentation/regression test. Runtime, SDKs, dependencies, package recipes and
lock are identical; the plugin and CLI must have distinct binary hashes.
Both phases use copies of the controller checkout's same `benchmark.sh` and
`benchmark.py`, saved before either product checkout. Receipts require exact
phase commits, an empty checkout diff, `http11-keepalive-v1`, and matching meter
hashes. `result.json` records both product paths/hashes and the controller/meter
identity. Check the candidate binary hashes against the exact product CI receipts
before treating the measurements as qualification.
The input manifest projects only `rev` and `narHash` into a plain pin object,
avoiding Nix's `outPath` coercion when serializing the complete source-info value.

Each private Ubuntu runner executes one Nix variant and three trials per phase:
60 cold/warm measurements across the same locked nixpkgs source and `gitMinimal`
closure, HTTP cache, OCI cache and source-artifact routes. Variants run sequentially.
Preparation uses the same pinned Hestia action as ordinary CI, in read-only mode
with upstream cache filtering. Cached build outputs can avoid compilation on the
standard runner; preparation may still use the existing bounded one-job/two-core
fallback when an output is unavailable. Hestia never publishes cache outputs from
this workflow. Preparation remains outside measured regions, and measured trials
use only the fixture's loopback endpoints.
The helper rejects local invocation and tmpfs scratch. It uses `$RUNNER_TEMP`,
limits Nix preparation to one job/two cores, and monitors available memory, disk
and inodes throughout preparation and measurement. It retains only allowlisted
JSON receipts and benchmark scripts; fixture stores, caches and signing keys are
excluded from uploaded artifacts. Each completed phase is removed before the
next phase starts. The runner is disposable; no broad cleanup or Nix GC is used.

Admission requires at least 4 GiB available RAM and 6 GiB disk. After realization,
disk must also cover three seed-closure allocations plus 2 GiB, and free inodes
must cover three seed counts plus 50,000 (minimum 200,000). The monitor aborts
the owned process group below 1.5 GiB available RAM, 2 GiB disk or 50,000 inodes.
These conservative margins are a capacity policy, not proof that a runner will
fit the workload; the monitor is a soft safeguard and daemon cancellation can
lag client termination. Each preparation has a 25-minute limit and each measured
phase 20 minutes (90 minutes total). A 95-minute global helper deadline finalizes
`result.json`, leaving a reserve within the 120-minute job for setup and artifact
upload. The helper requires `$RUNNER_TEMP`, `/nix/store`, `/nix/var/nix`, `/tmp`
and Nix's resolved `build-dir` (its existing parent if not created yet) to share
a filesystem; otherwise it reports `unavailable` before realization.
The hosted installer explicitly sets `build-dir` to
`/nix/var/nix/strata-hosted-nix-build`. A hosted step creates that directory with
mode `0755`, so native build users can traverse its Nix-owned parent path without
depending on runner-home permissions. Fixtures remain under disk-backed
`$RUNNER_TEMP`, and the helper still requires both paths to share a filesystem.
Native Nix otherwise permits an empty global setting and uses its configured state
directory's `builds` subdirectory, with the daemon's setting applying to daemon
builds ([Nix 2.36 local-store documentation](https://nix.dev/manual/nix/2.36/store/types/local-store#opt-build-dir)).
An unexpectedly empty setting is recorded as unavailable rather than treated as
an absolute-path assertion failure or replaced with the client's `TMPDIR`.
Every closure root is counted with `lstat`, including top-level files/symlinks;
directory walks count children once without following symlinks.
Preparation resource samples and post-realization seed allocations, inode counts,
required reserves and available resources are written before each admission gate.
Thus a capacity rejection retains the measured reason in `result.json` as well as
the final unavailable verdict, without beginning a smaller workload.

If capacity is insufficient, `result.json` and the job summary say `unavailable`;
that successful bookkeeping result does not qualify the benchmark. Other command
or assertion failures fail the job. The helper never shrinks the fixture or trial
count to obtain a pass. Compare `passed` results only after checking input/script
identity, equal initially absent and preseeded dependency sets, equal per-row
results/raw missing bytes, and all native verification results.

The workflow runs when its own workflow/helper changes in a same-repository PR,
or by manual dispatch after registration. A cheap gate before Nix installation
compares each synchronization event's previous head with its new head. An opened
PR compares base to head; missing previous commits and reopened events skip the
heavy job safely and request deliberate manual dispatch. Thus unrelated pushes
do not repeat a fixed benchmark merely because the PR's cumulative diff still
contains its workflow. Ordinary CI skips heavy jobs only for verified same-repo
forward event deltas containing benchmark controls; the initial routing change
has an exact previous-commit exception. Unknown history and other changes run
full CI. This is resource routing and supplies no product, merge or security
qualification.
A gated stdlib meter regression test runs on the hosted runner before Nix
installation. Runner measurements use disk-backed loopback replay and the same
HTTP/1.1 keepalive meter in both phases. Connection IDs/counts describe observed
reuse; the controller does not assert that OCI pooling exists. Absolute times
must not be compared with previous connection-closing-meter or Tempest tmpfs
results. All limits in `tests/benchmark.md` still apply.
