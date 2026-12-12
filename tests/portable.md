# Native portability qualification

`tests/portable.sh upstream` and `tests/portable.sh determinate` build the matching
native Nix runtime, Strata plugin and CLI, then run the same positive smoke on
`x86_64-linux`, `aarch64-linux` and `aarch64-darwin`. The selected Nix system and
`platform.machine()` must agree, and receipts retain executable hashes and the
native OS identity. A cross build alone does not satisfy this check.

The flake uses the existing `nix-github-actions` matrix idiom for all three
systems, with `macos-15` selected for ARM64 macOS. Dedicated portable workflow
jobs run on `ubuntu-24.04-arm` and `macos-15` for both Nix variants. GitHub's
[current runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
and [ARM64 private repository announcement](https://blog.github.com/changelog/2026-01-29-arm64-standard-runners-are-now-available-in-private-repositories/)
list these native runners for private repositories. Availability and success are
established by the actual workflow run, not by the matrix declaration.

Each smoke starts a disposable loopback-only Distribution registry with a
fixture account. Native `netrc-file` configuration selects a private fixture
file; normal CLI login/status/logout must preserve an unrelated entry and file
mode. No host configuration or installed tools are modified. Source publication,
fetching and native `builtins.fetchTree` run with zstd, none and xz. The flake builds a small ordinary input-addressed `portable-fixture` on the
selected native platform, then seeds it only into the disposable producer;
its metadata must have `ca = null` and a native signature. Conventional plain, xz and zstd file caches feed checked imports and native
`nix copy` into zstd OCI repositories. Previous-format fixtures retain their native
signatures and codec settings. Each route is copied into a fresh rooted store. Native
content and signature verification runs before and after registry shutdown.

Receipts record the commands, source NAR identity, native platform, plugin and
CLI hashes. The printed temporary directory retains diagnosis fixtures; only
`receipts.json` and the registry log are uploaded. Signing keys and credential
files stay outside artifacts.

This smoke qualifies native linking and these source/cache/credential workflows.
It does not exercise an untrusted daemon, namespace isolation, general package
builds, or the full Linux flake graph/fixed-output/development-shell harness.
The existing x86-64 Linux functional jobs retain that broader coverage. macOS
uses rooted local stores because the Linux namespace harness is unavailable
there. TLS and registry token-service qualification are separate fixture tests.
