# Pinned transport policy patch

Source: crates.io oci-client 0.18.0, crate SHA-256
`ddc7848d781053285280fcd35aab24c9c0a677e26db4aa4209bd5db57467de0f`.
Upstream: https://github.com/oras-project/rust-oci-client
License: Apache-2.0 (LICENSE retained).

Changes to upstream library: ClientConfig::protocol == Https enables reqwest
0.13.5 ClientBuilder::https_only. This rejects HTTP token realms and HTTP
redirect destinations, while allowing external HTTPS authentication servers.
Explicit Http keeps ordinary HTTP registry/auth/redirect behavior.
The application uses Client::try_from so configuration failures cannot fall
back to an unconfigured client. The application's exact-version direct path
dependency retains this vetted source for ordinary Cargo library consumers as
well as the Nix package; it does not depend on a root-only Cargo patch table.

Raw manifests and non-success pull_blob response bodies use one bounded
response reader: at most 16 MiB, checked before appending each received chunk.
Successful blobs remain streamed with their declared-size sink enforcement.
RegistryError retains the HTTP status code alongside a parsed OCI envelope,
so missing-code envelopes are cache misses only when HTTP status is 404.
The compact strata-policy.patch records both changed library source files.
The normalized manifest omits example/test targets and dev dependencies;
only library sources, manifests, README and license are retained.
No dependency cache is modified. Unneeded upstream project tooling is omitted.
