# Hosted internal timing for the combined prototype

This controller compares native HTTP with staged OCI at exact product `6a4fea37ef2a2e02c9fc4056a3b0d4aab16a2ef5` using the signed `gitMinimal` closure from run 48919048406 attempt 2. It verifies and exports the archived meter at `aad20daf70b3b1415464b3203adfe13e24af959d`. The proxy and fixed delay remain unchanged. Native signature verification follows each cold/warm copy pair. One disposable signing key is shared across the 0 and 12 ms conditions, and the controller verifies signed fixture fingerprints across both. Fresh signatures are identified separately from the historical signature fingerprint.

## Run

Use the archived benchmark's standard x86_64 Ubuntu hosted setup with Nix, a `build-dir` on the `/nix/store` device, disk-backed `RUNNER_TEMP`, and working user and network namespaces for bwrap. Both Git objects above must be available on the runner. Start from a clean controller checkout on a dedicated GitHub Actions runner. Retain the output directory as an artifact. Preparation uses a serial Nix build with import-from-derivation enabled. `replaceDependencies` puts the rebuilt `nix-store` component into the upstream runtime closure without recompiling other SDK components.

```bash
python3 -B tests/internal-profile/controller.py
```

The default results path is `$RUNNER_TEMP/strata-combined-internal-profile`. `--results` selects an unused directory. `--trials 2` gives a smaller smoke run. The default `--trials 10` produces 120 cold and 120 warm copies across the two delays. Each condition runs exact uninstrumented, probe build with collection off, and the same probe build with collection on. Mode order rotates within blocks and route order alternates. Every cold copy gets its immediate warm follow-up. Only cold probe-on copies emit markers.

This lightweight local command verifies archived sources and materializes the meter and Strata patches.

```bash
python3 -B tests/internal-profile/controller.py --prepare-only /tmp/strata-profile-source-check
```

## Read the receipts

- `result.json` binds product, controller, patch, launcher, plugin and libnixstore identities and the signed stage-gate results.
- `delay-*/measurements.json` preserves trial order, timestamps relative to the outer monotonic origin, Nix child lifetime, child CPU and exact proxy request counters. The collector retains fixed marker labels, fixture tokens and clock values from Nix stderr. Failure receipts include a bounded diagnostic category.
- `delay-*/internal-timing.json` reports worker completion for all 11 missing paths and the actual last direct predecessor to root-worker start. It includes destination add, restore and registration intervals for curl, gettext and gitMinimal, plus staged OCI wire-to-verification and parser completion intervals. It measures paired wall and child CPU overhead for probe compilation and observer activation, and the shift in the OCI–HTTP gap.

The HTTP download-return marker includes buffered sink delivery. Proxy write completion is a server observation, and the OCI pull-to-verified span includes transport, backpressure, digest and size validation. Native restore and stage intervals can overlap. Child user/system CPU is process-level evidence. Exclusive codec, hashing and filesystem CPU, and blocked I/O remain open. Attribute a residual only when matched observer overhead is small relative to that interval.
