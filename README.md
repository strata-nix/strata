# Strata

Strata uses an OCI Distribution registry for Nix source trees and binary caches. One version-specific plugin registers a source input scheme and a binary-cache store. Rust handles registry transport and publishing; native Nix evaluates flakes, builds derivations, checks signatures, admits NARs, and manages its store.

The prototype targets **Linux x86-64**, upstream **Nix 2.36.0** and **Determinate Nix 3.24.5**. Each variant requires its own plugin, built against its matching development outputs. The plugin checks the running Nix version when loaded; Determinate 3.24.5 reports the base ABI version 2.35.6 internally. Native macOS, ARM, and performance parity are unqualified.

## Build and configure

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

## Publish and consume sources

Authentication follows Nix's `netrc-file` setting. Use a dedicated private netrc file with standard host, login, and password entries:

```netrc
machine registry.example
login your-username
password your-password-or-PAT
```

Supported netrc syntax is explicit `machine` entries with `login` and `password`, optional `account`, whitespace/comments, and double-quoted or backslash-escaped values. Strata selects the exact hostname and does not apply `default` entries to arbitrary registries. A missing file or no matching host selects anonymous access; a malformed or unreadable configured file returns an error.

Keep the file private (mode `0600`). The `machine` field is the registry hostname, without its port. Username/password or personal access token (PAT) credentials support standard Basic authentication and the registry's challenge-based Bearer token exchange. The Rust transport reads only the netrc path supplied by the current Nix process; it does not discover Docker credentials, vendor files, or credential helpers.

The evaluating CLI passes its native `fileTransferSettings.netrcFile` value into every transport call. The companion publisher resolves the same setting through `nix config show netrc-file`. A substituting daemon uses its administrator-owned Nix configuration and a file readable by the daemon; an untrusted client's `netrc-file` override cannot replace this restricted daemon setting. Configure the evaluator, publisher, and daemon separately as needed. This prototype reads credential files and does not edit them.

Native `nix oci login`, `logout`, and `status` commands cannot be registered through normal plugin loading on these exact releases, for the same parser-before-loader reason described below. Credential management is planned through companion `strata` commands or ordinary Nix configuration editing; these commands and credential-file mutations are not implemented.

```sh
# Lock inputs, then obtain Nix's own fetched root snapshot.
nix flake lock ./my-flake
source_path=$(nix flake archive --json --no-update-lock-file ./my-flake | jq -r .path)
published=$(strata publish-source oci://registry.example/team/source:prototype "$source_path")

nix flake metadata "$published"
nix build "$published"
nix develop "$published"
```

The CLI and native Nix commands use `oci://` references. `oci+http://` explicitly enables plaintext transport for disposable registries. HTTPS certificate verification remains enabled for normal registries.

`nix flake publish` is unavailable through normal plugin loading on these exact releases. Both native runtimes rejected the proposed subcommand before loading the configured plugin. Upstream's [argument parser](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libutil/args.cc#L270-L364) processes positional subcommands before calling `initialFlagsProcessed()`, which then [loads plugins](https://github.com/NixOS/nix/blob/88907193c54fcd5184cf59d14b693188e2875168/src/libmain/common-args.cc#L96-L99). The [Determinate parser](https://github.com/DeterminateSystems/nix-src/blob/90aa86e46c7837286517eb40248b9dd0f8803459/src/libutil/args.cc) has the same ordering. The supported workflow is native locking/archive plus the companion publisher shown above (the shell example uses `jq` to select the root path). `nix flake archive --to oci://...` copies store paths into the binary cache; it does not publish source artifact tags. No launcher, preload hook, or Nix patch is provided.

Source publication is root-only: publish dependencies first and retain the existing lock graph. It does not recursively mirror inputs. The v1 source artifact binds tree bytes; revision and timestamp metadata are not stored in its config. If evaluation depends on `rev`, `revCount`, or `lastModified`, preserve the native metadata explicitly in the source URI attributes. Publishing an archived subdirectory flake requires retaining its original directory selection; the companion publisher does not rewrite lock graphs or select subdirectories automatically.

For an ordinary non-flake tree, use `strata publish-source oci://registry.example/team/source:tag DIRECTORY`. This companion command publishes the directory as a native NAR, including its files without Git filtering. Source tags resolve to immutable manifest digests and native SHA-256 `narHash` lock attributes. A source artifact contains one native NAR tree; Nix decides whether it is a flake or a non-flake input:

```nix
inputs.source = {
  url = "oci://registry.example/team/source@sha256:...";
  flake = false;
};
```

Publish dependencies before the root and retain the original lock edges, including `follows`. All declared OCI inputs must already exist at the registry. Strata does not rewrite arbitrary Git flakes or discover undeclared builder downloads. Optional `rev`, `revCount`, and `lastModified` source attributes preserve evaluation-visible metadata when supplied explicitly.

Verified immutable source mappings use Nix's fetcher cache and remain reusable while their store objects exist. Hydrate the complete graph with `nix flake archive`, retain its store paths with normal Nix GC roots, and verify your intended offline workflow before disconnecting. After GC removes a source, its digest alone cannot reconstruct it offline.

## Publish native package closures

Use native Nix signing before publishing input-addressed outputs:

```sh
nix store sign --recursive --key-file /secure/cache-key ./result
nix copy --to oci://registry.example/team/cache /nix/store/HASH-package
```

`nix copy --to` uses Nix's binary-cache implementation to upload NARs, validate references, and publish path metadata in dependency order. Existing native signatures are preserved. Alternatively, the ordinary `secret-key` store parameter lets Nix sign destination metadata with a configured key: `nix copy --to 'oci://registry.example/team/cache?secret-key=/secure/cache-key' /nix/store/HASH-package`. The CLI `strata publish-path oci://registry.example/team/cache STORE_PATH...` remains available to export and translate a native file-cache closure. Each cache artifact carries native NAR metadata and one complete uncompressed NAR blob. OCI content addressing deduplicates identical whole NARs. Native signatures, references, content addresses, hashes, and sizes remain available to Nix's ordinary admission checks. Registry credentials do not replace trusted Nix signing keys. The CLI publisher buffers one complete NAR at a time, while retaining only metadata and file paths for the remaining closure. Native copy can upload concurrently and buffers each active NAR upload. Multi-path reference cycles are unsupported; self-references are supported.

To translate an existing standard file cache, export its selected closure without compression and import it:

```sh
nix copy --from https://cache.example --to 'file:///absolute/cache?compression=none' /nix/store/HASH-package
strata publish-cache oci://registry.example/team/cache /absolute/cache
```

The CLI import is the initial cache bridge; there is no bridge server in this prototype. Native OCI writes use uncompressed NARs (`compression=none`, the default). Other compression, ancillary NAR listings, debug indexes, build logs, and floating content-addressed realisation writes are rejected explicitly. Keep per-path cache tags reachable: generic registry garbage collection and image copying do not interpret Nix references inside metadata. Floating content-addressed derivation realisation mappings are outside the initial contract; declared fixed-output paths use native expected-hash admission.

## OCI-only and connected profiles

For a strict profile, configure only the approved registry substituter, empty `flake-registry` and `builders`, and OCI references for every declared source. Set `substitute = true` when operating on a network with only a reachable private registry; Nix may otherwise disable substitution when it detects no Internet. Publish the development shell, runtime closure, fixed-output sources, and any build-time dependencies needed for allowed cache misses.

For a connected profile, ordinary Git sources and stock binary caches remain available through their normal Nix configuration. Missing cache entries permit native build/fallback behavior; authentication and transport failures remain visible.

## Verification

```sh
nix flake check
bash tests/functional.sh upstream
bash tests/functional.sh determinate
```

The functional harness creates disposable producer/consumer stores and an authenticated loopback registry, exercises source graphs and real sandboxed builds, native signed closure copying, fresh substitution and offline source reuse. It requires Linux user/network namespaces and runs outside the Nix build sandbox. Hosted CI and local runtime receipts establish only the exact platforms and variants they execute.
