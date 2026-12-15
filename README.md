# Strata

Strata uses an OCI Distribution registry for Nix source trees and binary caches. One version-specific plugin registers a source input scheme and a binary-cache store. Rust handles registry transport and publishing; native Nix evaluates flakes, builds derivations, checks signatures, admits NARs, and manages its store.

The prototype targets **Linux x86-64**, upstream **Nix 2.36.0** and **Determinate Nix 3.24.5**. Each variant requires its own plugin, built against its matching development outputs. The Determinate plugin checks both the vendor version 3.24.5 and the base ABI version 2.35.6 at load time. Native ARM64 Linux and macOS have a narrower rooted-store portability smoke. The full daemon and sandbox suite runs on x86-64 Linux.

## Build and configure

With this checkout as a flake input named `strata`, import **one** module. This example assumes the NixOS host already uses upstream Nix 2.36.0.

```nix
# In nixpkgs.lib.nixosSystem, with strata in scope
modules = [ ./configuration.nix strata.nixosModules.default ];
```

Use `darwinModules.default` for standard nix-darwin. Both defaults build against the host's `nix.package` (including its `dev` output). For Determinate Nix 3.24.5 on NixOS, use `nixosModules.determinate` with the host's Determinate package. Each module adds the CLI and appends to the native `plugin-files` list. Choose the matching variant explicitly. The modules leave Nix and registry policy alone.

On Apple silicon with Determinate's nix-darwin module enabled, use `darwinModules.determinate`. It appends the pinned 3.24.5 plugin through `determinateNix.customSettings` in `/etc/nix/nix.custom.conf`. The installer manages Nix separately. Confirm the installed version before enabling or upgrading because evaluation cannot verify it.

For manual use, `nix-plugin` and `determinate-plugin` alias the pinned plugins below, paired with `nix-upstream` and `nix-determinate` respectively.

```sh
nix build .#strata .#plugin-upstream
# Or: nix build .#strata .#plugin-determinate
```

The CLI is in `bin/strata`; the plugin is in `lib/strata/libstrata-nix.so`. Load the matching plugin in both the evaluating CLI and any substituting daemon. Administrator-owned Nix configuration controls daemon plugins; a client cannot enable a daemon plugin by passing `--plugin-files`.

```ini
experimental-features = nix-command flakes
plugin-files = /absolute/path/to/lib/strata/libstrata-nix.so
extra-substituters = oci://registry.example/team/cache
extra-trusted-public-keys = your-cache-key:BASE64_PUBLIC_KEY
require-sigs = true
netrc-file = /absolute/private/registry.netrc
```

Restart the daemon using the normal service manager after changing its configuration. Keep plugin and Nix upgrades together. On NixOS use `nix.settings`; for a vendor-managed daemon use its supported custom Nix configuration.

## Registry authentication

By default, authentication follows Nix's `netrc-file` setting. Use a dedicated private netrc file with standard host, login, and password entries:

```netrc
machine registry.example
login your-username
password your-password-or-PAT
```

Supported netrc syntax is explicit `machine` entries with `login` and `password`, optional `account`, whitespace/comments, and double-quoted or backslash-escaped values. Strata selects the exact hostname and does not apply `default` entries to arbitrary registries. A missing file or no matching host selects anonymous access; a malformed or unreadable configured file returns an error.

Keep the file private (mode `0600`). The `machine` field is the registry hostname, without its port. Username/password or personal access token (PAT) credentials support standard Basic authentication and the registry's challenge-based Bearer token exchange. Strata does not discover Docker credentials or search `PATH` for helpers.

Transfers may fail if a registry requires different authentication schemes for manifests and blobs.

The native plugin reads Nix's `fileTransferSettings.netrcFile`. The companion CLI reads transfer settings together with `nix config show --json`. Credential management reads only `nix config show netrc-file`. A substituting daemon uses its administrator-owned Nix configuration; an untrusted client's `netrc-file` override cannot replace this restricted daemon setting. Give the daemon its own read-only registry identity. Never put a personal token in a shared or world-readable netrc file.

The companion CLI can manage a dedicated **user-owned** credential file. First create a private directory and configure its absolute file path as `netrc-file` in your user Nix configuration:

```sh
install -d -m 700 "$HOME/.config/strata"
# In your user nix.conf: netrc-file = /absolute/home/.config/strata/registry.netrc
strata registry login oci://registry.example \
  --netrc-file "$HOME/.config/strata/registry.netrc" \
  --username your-username
strata registry status oci://registry.example
strata registry logout oci://registry.example \
  --netrc-file "$HOME/.config/strata/registry.netrc"
```

Login prompts for the password or PAT without terminal echo. For automation, use `--password-stdin` and supply the credential through stdin from your approved secret source; do not put it in command arguments or environment variables.

Login and logout require an explicit path matching your selected native setting. They preserve unrelated machine entries and comments, write mode `0600`, and require a private, user-owned parent directory. They refuse root execution, symlinked paths, and files owned by another user. They are not tools for editing daemon, vendor, or system credential files. `registry status` reports local credential presence only; login does not claim that registry access has been verified. Passwords and tokens are not printed. Help and usage errors do not resolve Nix configuration or read credentials.

Native `nix oci login`, `logout`, and `status` commands cannot be registered through normal plugin loading on these exact releases. Use the companion commands above for your own dedicated file, and normal administrator tooling for daemon credentials.

### Registry credential helpers

For rotating credentials, set `strata-credential-helpers` in **nix.conf**. Each entry matches one exact HTTPS registry host, including any explicit port. Use a space between entries and an absolute path for each helper:

```ini
strata-credential-helpers = 123456789012.dkr.ecr.us-east-1.amazonaws.com=/usr/local/bin/docker-credential-ecr-login ghcr.io=/usr/local/bin/docker-credential-secretspec
```

- **User:** put the mapping in `~/.config/nix/nix.conf` for native OCI flake fetches, direct store operations and the non-root `strata` CLI. The CLI reads the loaded plugin's mapping from the same Nix configuration snapshot.
- **Multi-user daemon:** configure the mapping separately in `/etc/nix/nix.conf` or an administrator-controlled include such as Determinate's `/etc/nix/nix.custom.conf`. Restart the daemon. Use a read-only machine identity with access limited to the shared cache. The daemon never borrows a client's helper, login or environment. The privileged helper and its parent directories must be root-owned, without symlinks or untrusted write access. Use the real executable path in the Nix store, not a profile symlink.

The plugin reads only the invoking account's active file at startup, using Nix's `include` and `!include` syntax. Protect included files like the main configuration. A flake's `nixConfig`, a store URL, `--option`, `NIX_CONFIG` and alternate config paths cannot select an executable. Root uses only the system file, never a user's configuration. The standalone CLI run as root stays on netrc.

Helpers run with only the account's `HOME` set. Use the default [ECR](https://github.com/awslabs/amazon-ecr-credential-helper#aws-credentials) account profile, or [SecretSpec's Docker integration](https://secretspec.dev/integrations/docker/) with its default Docker config directory. Specify any SecretSpec provider override on both `docker configure` and `docker login`. Providers that depend on the caller's `PATH`, `AWS_PROFILE`, web-identity variables or desktop session are not supported.

A mapping replaces netrc for that registry. Strata uses [Docker's `get` protocol](https://docs.docker.com/reference/cli/docker/login/#credential-helper-protocol), requesting a username and password or PAT once per operation or store session and refreshing on the first access after five minutes. A failed lookup, 15-second timeout, reply over 64 KiB, or Docker identity token fails the transfer without fallback. Strata will not send helper credentials to a different token-service origin. Unmapped registries and `strata registry login`, `logout` and `status` keep using netrc.

### Transfer settings and failures

The account opening a registry connection supplies its settings. Evaluator fetches and client-side source stores can use your configuration even when the destination is a daemon. Daemon-side substitution uses the daemon's configuration. Concurrent reads in one store can share a lookup with the same repository, account and transport settings. Later reads recheck netrc and explicit CA contents. Helpers retain their separate refresh interval.

- HTTPS registries use `ssl-cert-file`. Both protocols use `connect-timeout` and `stalled-download-timeout`. Timeouts are in seconds and zero disables the corresponding timeout. A stalled read uses a network deadline. Curl's low-speed rules, HTTP version selection and per-store client certificate and key options do not carry over.
- The plugin applies `user-agent-suffix` and `download-speed` (KiB/s per response). `http-connections` limits asynchronous metadata jobs per store, up to 64 active jobs. Zero selects that ceiling. At 256 queued jobs, normal native submissions wait for capacity. Synchronous callback re-entry follows the native fallback. Source and package bodies run separately. The CLI has no shared curl connection pool or plugin pacing.
- Native reads, `strata source fetch` and `strata cache get` use the Nix `filetransfer-retry-*` settings. The native cache URI can override `retry-attempts`, `retry-delay`, `retry-delay-rate-limited` and `retry-max-delay`. Delays are in milliseconds. Transient connection failures, HTTP 408, 429 and most 5xx responses can be retried. Valid `Retry-After` seconds or dates set a minimum delay. Invalid hints are ignored. OCI publication does not automatically replay a sequence of writes.
- Native NAR streams and source layers resume after partial delivery when the server advertised byte ranges. Determinate also permits retrying timeouts and replaying a checked prefix when ranges were unavailable. The CLI uses the conservative source policy and can retry complete cache reads before returning bytes.
- A plain 404 or 410, or one reporting only missing OCI objects, can signal absence. A 401, 403, mixed registry error or incomplete existing metadata artifact is a failure. Final registry or connection failures can disable the native cache for 60 seconds on upstream Nix, and on Determinate when fallback is enabled. Descriptor and decoding errors remain fatal for the affected read.

## Publish and consume sources

```sh
# Publish dependencies first, and lock the root without changing its graph.
nix flake lock ./my-flake
published=$(strata flake publish --to oci://registry.example/team/source:prototype ./my-flake)

nix flake metadata "$published"
nix build "$published"
nix develop "$published"
```

The CLI and native Nix commands use `oci://` references. `oci+http://` explicitly enables plaintext transport for disposable registries. An HTTPS registry uses verified HTTPS throughout, including its Bearer token service and redirects. Strata retrieves descriptor blobs by digest from the selected repository.

`nix flake publish` is unavailable on these pinned runtimes because native command validation precedes plugin loading. Use `strata flake publish`: it selects native metadata, replays the locked reference, prefetches only the locked root through the native fetcher, exports that root through the selected native store, verifies its reported NAR hash, and publishes the snapshot. `nix flake archive --to oci://...` copies store paths into the binary cache rather than publishing source artifact tags.

Source publication is root-only: publish dependencies first and retain the existing lock graph. It does not recursively mirror inputs. The source artifact type remains `application/vnd.strata.source.v1`; its version is separate from the config schema. New publications use a v2 config binding the raw NAR hash and size. Revision and timestamp metadata are not stored in that config. `strata flake publish` appends the prefetched root’s exact `narHash` to the returned immutable URI. It appends optional revision/timestamp fields only when native metadata is bound to the exact source: replay of the clean native Git revision and its options for Git history, or exact tree identity for declared non-Git metadata. Unbound or unavailable optional metadata is omitted; applications depending on those fields require explicit qualification. Retain the complete returned URI when evaluation depends on that metadata. The generic `source publish` command publishes a tree without inventing revision metadata. Native subdirectory flake references retain their decoded `dir=` selector on the returned immutable OCI URI, with the complete root tree preserved (including any parent or sibling files). The companion replays the native locked reference and checks the source hash even when native paths match. It reports unsupported native URL projections before publication rather than dropping supplied fetch or verification options. This conservative check can also reject equivalent representations such as explicit false Git options a singleton key list rewritten to a scalar key, or explicit declared tarball metadata omitted by the native URL writer; use a replayable native reference. Explicit lock constraints are never silently discarded. For an unbound mutable observation with no native path/hash or clean immutable revision, the actual prefetched root is published with its measured NAR hash but without optional metadata; it is not claimed identical to the earlier observation. Determinate's opt-in `nix-219-compat` mode is not supported for subdirectory publication. `strata source fetch` accepts the returned selector-qualified URI and emits the entire root NAR; the native flake parser owns subdirectory selection.

For an ordinary non-flake tree, use `strata source publish --to oci://registry.example/team/source:tag DIRECTORY`. This companion command publishes the directory as a native NAR, including its files without Git filtering. Source tags resolve to immutable manifest digests and native SHA-256 `narHash` lock attributes. New source artifacts use a v2 source config with the raw SHA-256 NAR hash and size, and one complete NAR layer compressed with zstd by default. `--compression none` and `--compression xz` select the other supported encodings; raw v1 source artifacts remain readable. OCI descriptors identify encoded transport bytes, while native `narHash` identifies the decoded tree. A source artifact contains one native NAR tree; Nix decides whether it is a flake or a non-flake input:

```nix
inputs.source = {
  url = "oci://registry.example/team/source@sha256:...";
  flake = false;
};
```

Publish dependencies before the root and retain the original lock edges, including `follows`. All declared OCI inputs must already exist at the registry. Strata does not rewrite arbitrary Git flakes or discover undeclared builder downloads. Optional `rev`, `revCount`, and `lastModified` source attributes preserve evaluation-visible metadata when supplied explicitly.

Both `plugin-upstream` and `plugin-determinate` materialize OCI sources as ordinary native Nix store objects. Determinate's global `lazy-trees` setting does not change OCI materialization; native Git and other fetchers retain their own native behavior.

When a mutable source reaches the plugin, Strata resolves the current manifest before looking up its digest. An unchanged digest with a live store object avoids fetching the config and layer again. Verified immutable source mappings use Nix's fetcher cache and remain reusable while their store objects exist. Hydrate the complete graph with `nix flake archive`, retain its store paths with normal Nix GC roots, and verify your intended offline workflow before disconnecting. After GC removes a source, its digest alone cannot reconstruct it offline.

## Publish native package closures

Use native Nix signing before publishing input-addressed outputs:

```sh
nix store sign --recursive --key-file /secure/cache-key ./result
nix copy --to oci://registry.example/team/cache /nix/store/HASH-package
```

`nix copy --to` uses Nix's binary-cache implementation to upload NARs, validate references, and publish path metadata in dependency order. Existing native signatures are preserved. Alternatively, the ordinary `secret-key` store parameter lets Nix sign destination metadata with a configured key: `nix copy --to 'oci://registry.example/team/cache?secret-key=/secure/cache-key' /nix/store/HASH-package`. The CLI `strata cache publish --to oci://registry.example/team/cache STORE_PATH...` accepts a repository without a tag or digest. With the plugin loaded it resolves the requested roots, records the native closure, and sends the frozen paths to `nix copy --no-recursive --stdin`. It resolves up to four tags at a time and prints immutable references only after every path, NAR hash, size, reference set and content address matches and each NAR is available. For plain NARs the layer digest and length must equal the native hash and size. For compressed NARs these receipts describe observed metadata and availability, including skipped paths. They do not verify the decoded body again. Nix does not report which manifests it wrote. Without the plugin it verifies a private native file-cache export and uploads directly from its finalized zstd files. External `cache import` stages independent snapshots before publication. Each cache artifact carries native NAR metadata and one complete encoded NAR blob. New package artifacts use one complete zstd-encoded NAR. Different zstd settings can produce different transport digests for the same NAR. Existing plain and xz package artifacts remain readable, including through their original store URIs. To migrate an existing path, use native copy into a fresh zstd repository. Native copy can skip paths already present at the destination. Package and narinfo writes require zstd, including in-place signature updates. Ancillary files such as realisation mappings are independent of that setting. Native signatures, references, content addresses, hashes, and sizes remain available to Nix's ordinary admission checks. Registry credentials do not replace trusted Nix signing keys. Source publication, source retrieval, native store uploads, and file-cache import use bounded copying/codec buffers and temporary files rather than complete NAR byte vectors. Native Nix also spools its compressed cache output before upload. Multiple uploads can run concurrently. Multi-path reference cycles are unsupported; self-references are supported. The plugin supports the logical store directory `/nix/store` only; physical rooted Nix stores can still use that logical directory.

When Nix chooses to upload a NAR, Strata reuses a rewound anonymous native spool when available and verifies the encoded and decoded identities together. The SDK upload callback supplies no verified raw hash paired with that file. A streaming input needs a private spool. An SDK repair request that reaches this upload path sends the body even for an existing digest. A registry can still deduplicate it. Ordinary `nix copy` can skip existing paths. Each store keeps up to 256 reusable or in-flight proofs in one credential scope. Overlapping native publications share up to 65,536 additional zstd identities in memory (5 MiB plus map overhead). These survive repeated metadata consumers until the last active publication returns or unwinds. A credential change clears both caches. A missing proof requires a checked registry read. Concurrent misses share verification. Reuse requires a fresh availability check and validation of the individual narinfo.

Native signing can reuse the current verified OCI manifest and narinfo when the descriptor and all non-signature fields match and all existing signatures are retained by key name and decoded bytes. Signing preserves the original lines, including unpadded Base64. Strata checks blob availability without downloading the NAR in that case. Missing targets and conflicting metadata stop signing. Concurrent writes after this check still require registry coordination. This operation does not revalidate the stored body. Other writes need a matching upload proof or a checked read of the body.

OCI binary-cache metadata uses Nix's ordinary narinfo disk cache and TTL settings, with the same cache-URI key handling as its HTTP binary cache. Hash-only validity queries populate those caches. Repeated commands can reuse cached metadata without another registry lookup. Strata supplies priority 40 and disables mass queries locally. Auxiliary probes verify the typed metadata and issue a fresh payload HEAD. Reads verify the complete payload. Set `narinfo-cache-positive-ttl = 0` when a fresh metadata query is required. Native signature and content admission remain unchanged; source-tag resolution does not use this binary-cache metadata cache.

Use native Nix to transcode a conventional HTTP or file cache into OCI. The source store decodes its supported codec, and the destination writes zstd.

```sh
nix copy --from https://cache.example --to oci://registry.example/team/cache /nix/store/HASH-package
```

For a checked directory import, use `strata cache import --to oci://registry.example/team/cache /absolute/cache`. It verifies the complete closure before publishing, matching every dependency by its full native store-path identity (including self-references), the original encoded hash and size when supplied, and each decoded NAR hash and size. Inputs may be zstd, plain or xz. Existing zstd bytes are retained. For plain and xz inputs, the importer verifies the zstd output against the original NAR identity and rewrites the transport URL, compression and any present encoded hash/size. Signatures, store paths, references, content address and optional field presence are preserved. Imports open regular files within the selected directory and accept symlinks resolving inside it. Linux requires `openat2` (5.6 or newer).

### Native cache metadata

With `ca-derivations` enabled, copy a built derivation output such as `/nix/store/…-example.drv^out` to publish its native realisation mapping. Upstream Nix 2.36 checks mapping trust during floating CA substitution and requests signature checks on daemon registration. Determinate 3.24.5 has no equivalent substitution gate and uses its one-argument daemon registration API. Direct local copy honors the requested signature checks on both SDKs. Output paths undergo separate native admission checks. Strata transports the mapping unchanged. Copying a bare output path carries path metadata alone. Use `nix store copy-log --to OCI_STORE DRV_PATH` and `nix log --store OCI_STORE DRV_PATH` for build logs. The native destination options `write-nar-listing=true` and `index-debug-info=true` generate JSON listings and build-ID indexes when a package is uploaded.

The store carries these native files as OCI artifacts. Each uses the tag `cache-file-<hex SHA-256 of native key>`, an exact-key config and one descriptor for the native bytes. `strata cache get OCI_STORE KEY` reads a native key, including the NAR referenced by a build-ID index. The pinned SDKs' remote filesystem accessors read the verified NAR for file operations. Generic HTTP debug clients require an HTTP endpoint. The checked directory import handles package closure entries; use native entry points to publish ancillary files. Keep package and auxiliary tags reachable under the registry's retention policy.

## Streaming and resource limits

Rust verifies encoded OCI bytes against their digest and size, decodes source compression, and checks the v2 config’s raw NAR hash and size. It hands the verified raw NAR to native Nix, which materializes the store object and checks the locked source hash. Native Nix also owns package signature and content-address admission. Checked imports preserve native NAR identity and signatures across transport encodings. There is no custom pack, chunk store, lazy filesystem, or additional daemon.

Native binary-cache reads stream zstd, xz and plain NARs into Nix as they download. Nix schedules the reads. Body transfers share the read session’s Tokio driver. Each active read uses a 256 KiB pipe and a 64 KiB transfer buffer. Strata holds back up to eight bytes from the last read of the parsed NAR until the encoded digest and any declared size are verified, the native decoder finishes and exactly one complete NAR has been parsed. Legacy Nix32 keys without `FileSize` use the same bounded stream and require digest verification at transfer EOF. Nix still checks signatures, NAR hash, size and content address as applicable before store admission.

Raw output such as `nix store dump-path` can contain an unverified prefix if the command subsequently fails. Check the exit status and discard output on failure. A failed download cannot complete the NAR used for import.

Published configs up to 32 KiB are also embedded as standard Base64 OCI descriptor `data`; the descriptor still identifies the complete config blob. Larger configs use the ordinary blob path. Reads validate embedded data against the declared size and SHA-256, and malformed present data is an error. Manifests without embedded data remain readable through the checked blob path.

The OCI narinfo profile requires UTF-8, explicit supported compression, a canonical NAR key matching the descriptor, and unique fields except for `Sig`, including extension fields. The checked directory importer validates `Provenance` whenever present. Native interpretation of vendor fields depends on the SDK and enabled features.

### What a cache hit proves

Each package must contain one complete encoded NAR. A registered path can still have a missing or unusable payload. Both pinned Nix HTTP caches can answer an uncached validity query with a HEAD on the narinfo alone. Strata reads the manifest and narinfo on that lookup and lets Nix parse the record. Neither lookup reads the NAR.

| Operation | What Strata checks |
| --- | --- |
| Narinfo lookup | Manifest and config identity, store hash, codec, canonical URL, declared sizes and any encoded hash. For plain layers the descriptor also binds `NarHash` and `NarSize`. Standalone reads require a valid store name and digest data. Nix parses the native name and compressed NAR hash on plugin reads. |
| NAR key probe or standalone `cache get` | A probe checks blob availability. A read verifies the encoded digest and any known length through EOF and returns the encoded bytes. |
| Copy receipt or signature update | The matching closure identity or equivalent signing metadata, plus blob availability. A successful check can still be followed by a decoding failure. |
| Native substitution or checked directory import | The consuming path verifies the bytes and parses one complete archive. Nix owns trust and local store admission. |

The size filter rejects decoded lengths outside the NAR grammar and applies conservative lower bounds to compressed layers. It counts mandatory literals for dictionary-free zstd and checks XZ framing and alignment. Rust's auto decoder also recognizes LZMA-Alone. Strata still requires four-byte alignment and at least the size of a nonempty XZ container on those routes, so some non-XZ inputs may fail before decoding. Passing these checks does not establish that a compressed length can encode the declared NAR. Only consuming the bytes can verify the payload.

### Size limits

Strata accepts up to 16 MiB per manifest, config, narinfo or auxiliary JSON file. This is an implementation limit for metadata. NAR payloads and build logs have no Strata size ceiling. When the encoded size is declared, Strata enforces it during transfer. A missing store-path tag signals a cache miss. A side-file manifest referencing a missing config or payload signals an incomplete artifact.

Temporary disk can hold both encoded and decoded NARs, and native cache writes may have an additional Nix-owned spool. Provision scratch space for complete NARs and concurrent transfers. Checked import shares one normalized snapshot per unchanged input file and codec, spools the original admitted metadata, and rewrites each record at publication. It releases each snapshot after its last use. It budgets actual staging bytes against available space in `TMPDIR`, leaving 10% of initially free space up to 1 GiB in reserve. This budget excludes the native file-cache export and other processes. Filesystem quotas and concurrent writers can still exhaust storage. Streaming avoids payload-sized Strata byte buffers; codec working sets, HTTP/TLS buffers, metadata, native Nix behavior, and concurrency still consume memory. This is not a fixed total-process RSS guarantee.

The functional harness measures benign mixed compressible/incompressible 32 MiB and 64 MiB trees. It records raw/encoded byte counts and Linux GNU `time -f %M` peak RSS in KiB for source publish/fetch, native copy, and xz cache import. That value includes waited children but is not the aggregate simultaneous RSS of a process tree; daemon RSS is outside these measurements. Receipts describe only those exact runs and do not establish throughput or performance parity.

## Companion commands

```text
strata source publish --to REF [--compression zstd|none|xz] PATH
strata source fetch REF
strata flake publish --to REF [--compression zstd|none|xz] [FLAKE]
strata cache import --to REPO DIRECTORY
strata cache publish --to REPO STORE_PATH...
strata cache get REPO KEY
strata registry login OCI_HOST --netrc-file PATH --username USER --password-stdin
strata registry logout OCI_HOST --netrc-file PATH
strata registry status OCI_HOST
```

`flake publish` defaults to the current directory and requires an already locked root. `source fetch` writes the native NAR to stdout and accepts the complete metadata-qualified URI returned by `flake publish`. `cache get` writes the selected cache file to stdout. Use `strata --help` or a command group's `--help` for arguments and options.

## OCI-only and connected profiles

For a strict profile, configure only the approved registry substituter, empty `flake-registry` and `builders`, and OCI references for every declared source. Set `substitute = true` when operating on a network with only a reachable private registry; Nix may otherwise disable substitution when it detects no Internet. Publish the development shell, runtime closure, fixed-output sources, and any build-time dependencies needed for allowed cache misses.

For a connected profile, ordinary Git sources and stock binary caches remain available through their normal Nix configuration. Missing cache entries permit native build/fallback behavior; authentication and transport failures remain visible.

## Verification

```sh
nix flake check
bash tests/functional.sh upstream
bash tests/functional.sh determinate
```

The x86-64 Linux [functional harness](tests/README.md) uses disposable producer/consumer stores and an authenticated loopback registry for source graphs, sandboxed builds, signed closure copying, untrusted daemon substitution and offline source reuse. It requires Linux user/network namespaces and runs outside the Nix build sandbox. The separate [portability smoke](tests/portable.md) covers native linking and selected rooted-store source/cache workflows on x86-64 Linux, ARM64 Linux and ARM64 macOS. Receipts qualify only their recorded source, platforms and workflows. Historical evidence is indexed in [tests/results](tests/results/README.md).
