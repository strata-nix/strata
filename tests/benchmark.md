# Native cache and source benchmark

Run `tests/benchmark.sh upstream 3` and `tests/benchmark.sh determinate 3` after
functional qualification. The script builds and selects each flake-packaged Nix
runtime and matching plugin; it never replaces installed tools. The benchmark
contains no Nix version numbers. The repository's existing `flake.lock` selects
nixpkgs, including the default `nodejs` package closure. Default setup resolves the
canonical Git checkout once (including tracked modifications, excluding ignored build
outputs) and builds one JSON manifest whose string contexts depend on all
selected runtime, fixture and source paths. Subsequent input selection reads the
materialized manifest without another checkout snapshot. Set
`STRATA_BENCH_PACKAGE` to another top-level nixpkgs attribute for a separately
identified workload. Do not compare reports from different workload pins.

To reuse already-built exact outputs, set `STRATA_BENCH_INPUTS_JSON` to an existing
JSON map with `variant`, `plugin`, `runtime`, `strata`, `tools`, `source`, `output`
and `pin` fields plus a `package` attribute name. The package output is independently
evaluated from that locked source inside the disposable producer and must match
the selected `output`. The six package/tree
fields normally name realized `/nix/store` paths; `plugin` is the package root containing
`lib/strata/libstrata-nix.so`, and `pin` contains the locked nixpkgs source metadata.
An optional `source_tree` field can name an already unpacked external source tree
when the expected `source` store path is absent from the host. In that case the
benchmark adds the tree only to its disposable producer store and requires both
the resulting store path and NAR hash to match the locked identity before
publishing or measuring. This supports host-store capacity limits without
changing the measured workload. The optional `seed_root` field selects a retained local-store root when its
packages have disappeared from the host store. A host `bwrap` (or
`STRATA_BENCH_BWRAP`) mounts that seed store and database read-only for a copy into
the new producer. The benchmark neither rebuilds host tools nor writes the
qualification store. Measured commands continue to use the selected Nix runtime
and packaged tools. The requested variant must match the map. The run retains the exact input map
and its hash. This skips flake resolution and package builds entirely. Record which setup
route completed: an explicit-input run does not prove that default flake-manifest
setup succeeded, and setup failures belong in the report separately from samples.

The source and package closure are seeded once per variant into a disposable producer store.
Host substituters may populate that setup. All measured operations then run in
an unprivileged namespace with only loopback networking, against a local
Distribution registry and an ordinary HTTP binary cache. There is no external
fetch or build during a trial. Each trial seeds an identical Nix runtime and test
tool closure into a new store; package dependencies shared with those tools are
recorded as preseeded. The target source/package root must initially be absent,
and missing path identities must match across transports.

The source workload imports the locked nixpkgs tree and evaluates
`pkgs.hello.name`. Its routes are:

- HTTP binary cache: copy the signed source store path, then evaluate it.
- OCI binary cache: copy the same signed source store path, then run the same
  evaluation expression.
- OCI source artifact: fetch the published, immutable source artifact through
  native `builtins.fetchTree`, then import and evaluate its tree. The resulting
  store path and evaluation result must equal the other routes.

The package workload copies the signed, recursive package closure from the
ordinary HTTP cache or OCI binary cache. Both caches are written by the selected
native Nix runtime with zstd, and native NAR identities, signatures and reference
metadata are compared before measurements. After each cache trial, native Nix
verifies content and signatures outside the timed operation. Source artifacts
instead use native NAR hash admission; their lookup and trust protocol differs
from signed binary caches, so their results are a separate route comparison.

For each route, three fresh-store trials run a cold command followed by the same
command with its store and native Nix caches warm. Route order rotates by trial.
Warm commands are separate processes. Evaluation uses `--expr`, so each process
performs the expression evaluation rather than reusing a flake output evaluation
cache. Cold does not mean cold kernel page cache: the benchmark never drops host
caches. There is no claim about WAN, TLS, authentication, CDN behavior, server
resource use, or general performance parity.

All measured endpoints pass through the same read-only streaming HTTP meter.
Counters include GET and HEAD requests and response body bytes, excluding HTTP
headers, request bodies and transport overhead. Instrumentation series
`http11-keepalive-v1` supports HTTP/1.1 persistence on both transports: each
client connection owns one serially reused upstream connection until the backend
closes it. Fixed-length responses retain their length; decoded chunked or
close-delimited responses are streamed with new chunk framing. Payload counters
exclude that framing. Hop-by-hop headers and headers named by `Connection` are
removed in each direction; end-to-end authentication and digest headers remain.
Each request records downstream and upstream connection IDs, and each measured
row counts distinct IDs used by its requests. Repeated IDs prove reuse within
that row; zero-request warm rows have zero connection counts. IDs describe proxy
connections, not a claim about native connection reuse without those receipts.
Proxy errors, including truncated fixed-length bodies, invalidate a sample;
read/connect timeouts are bounded to 60 seconds. No failed proxy sample can
produce a successful benchmark receipt.

This is a new timing series. Earlier receipts used a forced-close meter and
cannot establish connection-pooling performance or be used as a timing baseline
for this series. Run both baseline and candidate with the identical revised
harness and workload before comparing timings. Times still include Python
forwarding and loopback overhead, so they are not direct endpoint throughput.
The registry remains an ordinary Distribution server. GNU time reports elapsed time and Linux maximum RSS,
including waited children but not a concurrent process-tree sum. Parent wall time
is also recorded. Server processes and setup/seeding are outside measurement.

The printed evidence directory defaults to
`${XDG_CACHE_HOME:-$HOME/.cache}/strata-benchmark` and can be selected with
`STRATA_BENCH_ROOT`. Keep it outside the checkout. It retains `work/metadata.json`,
`work/measurements.json` and `work/summary.json`, the exact script and candidate
diff, the producer store, fixture caches and a disposable signing key. Per-trial
stores are removed after verification to bound disk use. The signing key is not
an uploadable receipt. Metadata binds the source pin, source/package paths,
selected Nix version, binary hashes, script hash and candidate diff hash.

A report should present medians with trial counts, workload NAR sizes, bytes and
requests beside elapsed time and maximum RSS. Retain raw samples and state these
measurement limits when interpreting any ratio. Re-run both variants if product
code or package inputs change; a prior receipt does not qualify a new candidate.
