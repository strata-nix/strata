# OCI transport

Workspace library for ordinary OCI Distribution manifest and blob operations.
It uses the existing pinned `oci-client` implementation and re-exports the
OCI reference, descriptor, manifest, configuration and credential types used
by its public interface.

- `Transport` delegates raw manifest and blob operations, including explicit
  standard authentication, to that client.
- Blob downloads verify content identity through the client, enforce known
  descriptor sizes, and return a rewound temporary file.
- The identity helpers support SHA-256 digests, descriptor construction,
  manifest identity checks, and file-backed spooling.

This crate does not resolve credentials, configure Nix transport policy,
interpret Strata artifact schemas, compress NARs, or implement Nix cache
admission. Strata retains those responsibilities. The pinned OCI client fork
retains upstream authentication and adds the
generic metadata/error fixes. This is a wrapper, not a replacement registry
client. The standard reqwest transport enforces the application TLS policy.

Native cache reads can use a store-owned read pool with a retained I/O runtime.
This reuses only the standard HTTP client and only for exactly matching resolved
explicit CA policy on Linux without ambient or configured proxies. Other
configurations use fresh standard client construction. The upstream OCI client
and credential resolution remain per operation; no metadata results are cached.
