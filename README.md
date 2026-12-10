# Strata

Strata is restarting with an OCI registry as the sole required remote for Nix sources and package closures. Consumers will be able to pin flake and non-flake inputs by OCI digest and use the native Nix CLI for evaluation, builds and development shells.

The planned integration uses native C++ Nix extensions for input resolution and store substitution, with shared Rust code for OCI transport and publishing. Package artifacts will carry ordinary NARs and Nix path metadata so Nix can apply its own identity and trust checks. An optional Rust bridge can import an existing Nix binary cache into OCI.
