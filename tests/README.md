# Functional qualification

The flake's per-system `nix-unit` check evaluates package aliases, native SDK
selection, platform fixtures, check outputs and test-tool configuration.
In a Git checkout, run it with `nix build --no-link .#checks.x86_64-linux.nix-unit`
(substitute the local supported system). Use the normal Git flake reference so
the source passed to nix-unit excludes `.git`. The `scripts` check validates script syntax,
and `workflow` lints the retained workflows. The native portable launcher also
runs the loopback benchmark meter regression outside the Nix build sandbox.

Run `tests/functional.sh upstream` and `tests/functional.sh determinate` on
x86-64 Linux with Nix and working unprivileged user/network namespaces. CI
runs both variants outside the Nix build sandbox on a disposable runner.

Each run creates two independent stores before the producer begins, with
separate state, home and cache directories. Only the chosen Nix runtime,
plugin, publisher and explicit test tools are seeded from trusted local
packages. `--no-check-sigs` applies exclusively to that local fixture setup.
OCI consumers use `require-sigs=true`, the generated native public key, and
normal Nix admission. No artifact is imported with that flag.

The producer builds an OCI flake graph with a nested flake, `follows`, and
non-flake source; substitutes a declared fixed-output input whose original
URL is unavailable through a separate `strata cache publish` translation repository;
runs `nix develop -c`; and signs and publishes a three-path closure using
native `nix copy --to oci+http://…` with default zstd. Source/flake publication also defaults to zstd; explicit source none remains a positive control. Native package writes with xz/none are refused. Encoded descriptors and physical fixture blobs are hashed independently. Native metadata queries compare NAR
identities, references, content addresses, deriver and signatures. Repeating
the native copy must reuse the same complete OCI blobs. Companion cache
publication from a temporary directory containing reserved URL characters is
also checked by admitting and verifying the signed closure in a fresh store. Native
`nix flake archive --json --no-update-lock-file` provides the locked root's
snapshot path used by `strata flake publish`. The local tree, archived snapshot,
and published tree must share the native NAR hash and lock graph. The returned metadata-qualified URI must remain fetchable as a NAR. The harness also exercises `source publish/fetch`, `cache import/get`, and local registry login/status/logout. Help and usage errors run with a Nix-call canary to prove parsing precedes configuration lookup. A canonical
HTTPS reference is parsed without a network request.

A fresh consumer checks the closure is absent, then runs ordinary `nix build`
through an isolated native daemon with an untrusted client and builders
disabled. Registry reads and publishing use native Nix `netrc-file`
credentials against a disposable authenticated Distribution registry, with
only loopback routes available. Determinate explicitly enables its
`daemon-trust-override` feature to run the daemon with `--force-untrusted`;
this removes client trust while leaving native signature requirements
enabled. After registry shutdown, native content/signature verification and
archived offline source evaluation follow. The producer also checks stock
Git and file-cache coexistence after explicitly enabling Git; the OCI-only
consumer has no Git on PATH. Static Bash and BusyBox build tools are declared
through the OCI non-flake input.

The test prints its disposable evidence directory and retains command
receipts, registry logs, stores and generated fixture keys for diagnosis.
Passwords are disposable fixture values passed to login through stdin. Client login/logout preserves an unrelated machine entry in a dedicated private directory; the administrator file remains unchanged. Client and daemon administrator
configurations name separate mode-0600 netrc files and separate registry
accounts. Native `nix config show netrc-file` confirms selection, and sanitized
receipt counts confirm the daemon account performed registry reads. The test
creates no Docker credential configuration. Credential files and signing
secrets are excluded from CI artifacts. HTTP is explicitly selected for this
loopback test; production references default to HTTPS.

The integration source smoke uses the single ordinary plugin on both pinned
variants. It publishes a locked source present only in a rooted producer store
and compares the fetched NAR against the native store export. On Determinate it
runs with the native global `lazy-trees` option off
and on, in separate rooted stores and cache directories. It checks OCI
materialization before archive, canonical NAR bytes and path, and a mixed
Git/OCI flake with unchanged native lock data. The upstream pin has no
`lazy-trees` option and runs its native default. Historical experiment
receipts are indexed under [historical evidence](results/historical/README.md);
they are not current source qualification.

The full functional suite qualifies the executed x86-64 Linux variant and workflows.
The separate [portability smoke](portable.md) covers native linking and selected
rooted-store workflows on x86-64 Linux, ARM64 Linux and ARM64 macOS, without
the untrusted daemon or sandboxed build coverage above. Neither suite qualifies
production TLS policy, bearer identity providers, administrator deployment,
container runtime integration or performance parity. See the [companion CLI
documentation](../README.md#publish-and-consume-sources) for native command-loading limits.

A native floating CA derivation supplies a signed mapping, a build log and a small build-ID fixture. The producer compares native file-cache listing, index and mapping bytes with the OCI keys and follows the index to its archive. A fresh consumer admits the build through the daemon with builders disabled and reads the log through the OCI store.

The producer imports a signed ordinary xz file cache and uses an ordinary
HTTP binary cache with native `nix copy` to transcode xz to OCI zstd. A bounded
32/64 MiB mixed-data fixture records encoded/raw bytes and GNU time peak RSS
(KiB, Linux waited-child maximum rather than concurrent process-tree sum) for
source publish/fetch, native copy, and xz import. Measurements and limits are
embedded in receipts; no throughput or performance parity is claimed.

`tests/metadata_cache.py` checks native narinfo caching against an already
populated disposable Distribution registry. Run it with the matching Nix/plugin
configuration, an isolated `XDG_CACHE_HOME`, and a signed fixture path:

```sh
python3 tests/metadata_cache.py --registry http://127.0.0.1:15001 \
  --repository cache --store-path /nix/store/HASH-fixture --receipt /scratch/metadata.json
```

It compares native metadata across a first query, a separate-process warm query
with zero registry requests, a `narinfo-cache-positive-ttl=0` refresh, and a
second repository populated through ordinary `nix copy`. It records request
counts and verifies that metadata reuse and repository isolation follow native
Nix cache behavior. The caller owns the registry, plugin selection and disposable
store; this script does not install or configure host services.

`tests/source_mirrors.py` exercises the native source-mirror setting using tiny
OCI source artifacts, loopback HTTPS registries, a disposable CA and host-scoped
netrc entries. Each case uses a fresh rooted store, home and cache, with
substituters and builders disabled. Supply an already-built matching runtime and
plugin, so this check performs no package builds:

```sh
python3 tests/source_mirrors.py --root /scratch/empty-mirror-check \
  --runtime /nix/store/HASH-nix --plugin /nix/store/HASH-strata-nix \
  --openssl /path/to/openssl
```

The retained `result.json` records commands and registry requests for longest
path-segment prefix matching, declared mirror order, origin fallback, corrupt
manifest/layer rejection, TLS trust and host credentials. Native root flake,
flake-input and `flake = false` reads check origin lock identity and byte-stable
lock replay in fresh stores. Tag resolution remains at the origin. This bounded
check qualifies the supplied runtime/plugin pair on the executing host.
