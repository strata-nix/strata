# Strata

Strata uses an OCI Distribution registry for Nix source trees and binary caches. One version-specific plugin registers a source input scheme and a read-only binary-cache store. Rust handles registry transport and publishing; native Nix evaluates flakes, builds derivations, checks signatures, admits NARs, and manages its store.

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
```

Restart the daemon using the normal service manager after changing its configuration. Keep plugin and Nix upgrades together. On NixOS use `nix.settings`; for a vendor-managed daemon use its supported custom Nix configuration.

## Publish and consume sources

Authenticate using an ordinary registry login tool such as Docker or ORAS. Strata reads Docker's credential configuration and configured credential helpers. Username/password and personal access token (PAT) credentials support standard Basic authentication or the registry's challenge-based Bearer token exchange. Docker identity/refresh token exchange is unsupported and unqualified; Strata reports an actionable error for these credentials instead of treating them as access tokens or falling back to anonymous access. The publishing process, evaluating process, and daemon each need access to their own appropriate credentials. Credential-helper failures are reported rather than silently falling back to anonymous access.

```sh
# Lock every declared flake input before publishing the root tree.
nix flake lock ./my-flake
strata publish-source https://registry.example/team/source:prototype ./my-flake
# Prints https://registry.example/team/source@sha256:...

nix flake metadata 'oci://registry.example/team/source@sha256:...'
nix build 'oci://registry.example/team/source@sha256:...'
nix develop 'oci://registry.example/team/source@sha256:...'
```

CLI transport references use `https://`; Nix source and cache references use `oci://`. `oci+http://` and CLI `http://` explicitly enable plaintext transport for disposable registries. HTTPS certificate verification remains enabled for normal registries.

Source tags resolve to immutable manifest digests and native SHA-256 `narHash` lock attributes. A source artifact contains one native NAR tree; Nix decides whether it is a flake or a non-flake input:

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
strata publish-path https://registry.example/team/cache /nix/store/HASH-package
```

`publish-path` uses native `nix copy` to export a reference closure, then publishes dependencies before their dependants. Each cache artifact carries native NAR metadata and one complete uncompressed NAR blob. OCI content addressing deduplicates identical whole NARs. Native signatures, references, content addresses, hashes, and sizes remain available to Nix's ordinary admission checks. Registry credentials do not replace trusted Nix signing keys. The publisher buffers one complete NAR at a time, while retaining only metadata and file paths for the remaining closure. Multi-path reference cycles are unsupported; self-references are supported.

To translate an existing standard file cache, export its selected closure without compression and import it:

```sh
nix copy --from https://cache.example --to 'file:///absolute/cache?compression=none' /nix/store/HASH-package
strata publish-cache https://registry.example/team/cache /absolute/cache
```

The CLI import is the initial cache bridge; there is no bridge server in this prototype. `nix copy --to oci://...` is unsupported by the read-only plugin. Keep per-path cache tags reachable: generic registry garbage collection and image copying do not interpret Nix references inside metadata. Floating content-addressed derivation realisation mappings are outside the initial contract; declared fixed-output paths use native expected-hash admission.

## OCI-only and connected profiles

For a strict profile, configure only the approved registry substituter, empty `flake-registry` and `builders`, and OCI references for every declared source. Set `substitute = true` when operating on a network with only a reachable private registry; Nix may otherwise disable substitution when it detects no Internet. Publish the development shell, runtime closure, fixed-output sources, and any build-time dependencies needed for allowed cache misses.

For a connected profile, ordinary Git sources and stock binary caches remain available through their normal Nix configuration. Missing cache entries permit native build/fallback behavior; authentication and transport failures remain visible.

## Verification

```sh
nix flake check
bash tests/functional.sh upstream
bash tests/functional.sh determinate
```

The functional harness creates disposable producer/consumer stores and an authenticated loopback registry, exercises source graphs and real sandboxed builds, publishes signed native closures, and checks fresh substitution and offline source reuse. It requires Linux user/network namespaces and runs outside the Nix build sandbox. Hosted CI and local runtime receipts establish only the exact platforms and variants they execute.
