# Functional qualification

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
URL is unavailable; runs `nix develop -c`, and signs and publishes a three-path native closure. A fresh
consumer first checks the closure is absent, then runs ordinary `nix build`
through an isolated native daemon with an untrusted client and builders disabled. Registry reads and publishing use standard Docker
credentials against a disposable authenticated Distribution registry, with
only loopback routes available. Determinate explicitly enables its `daemon-trust-override` feature to run the daemon with `--force-untrusted`; this removes client trust while leaving native signature requirements enabled. After registry shutdown, native content/signature verification and
archived offline source evaluation follow. The connected producer also
checks stock Git and file-cache coexistence after explicitly enabling Git; the OCI-only consumer has no Git on PATH. Static Bash and BusyBox build tools are declared through the OCI non-flake input.

The test prints its disposable evidence directory and retains command receipts,
registry logs, stores and generated fixture keys for diagnosis. The password
is a test fixture value. HTTP is explicitly selected for this loopback test;
production references default to HTTPS.

These tests qualify the executed Linux variant and workflows. They do not
qualify TLS deployment policy, remote credential helpers, bearer identity
providers, host daemon administrator deployment, macOS, ARM, floating CA
realisations, container runtime integration or performance parity.
