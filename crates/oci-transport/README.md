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

Strata's native cache read session retains one OCI client and its I/O runtime.
It resolves credentials and CA settings on each read. Reuse requires the same user,
registry origin, repository, credentials, configuration paths and resolved
transport policy. Only explicit CA policy on Linux without ambient or configured
proxies qualifies. Other configurations use fresh clients. Writes and standalone
reads stay separate. The library's HTTP-only `Transport::new_pooled` still
constructs a fresh OCI client for each call. Neither path caches metadata results.
