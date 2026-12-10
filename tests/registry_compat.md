# Disposable authenticated registry qualification

`tests/registry_compat.sh upstream` and `tests/registry_compat.sh determinate`
qualify ordinary positive source publication/fetching and signed native OCI
binary-cache copy/query/restore against a real CNCF Distribution registry. The
Linux wrapper creates a producer store and fresh consumer store for each auth
mechanism. The cache fixture is a native input-addressed derivation output
(`ca = null`) built by declared Bash; native signatures must be present. Consumer
fixture paths start absent, native metadata must match the publisher, and `nix store verify --sigs-needed 1` checks signatures and content.
The namespace has only loopback networking.

The Basic-auth flow also runs `metadata_cache.py` against the already-published
signed fixture while its registry remains live. It checks first lookup,
separate-process warm reuse with zero requests, native positive-TTL-zero refresh,
and repository isolation with identical metadata. This reuses the tiny fixture
and producer; it creates no additional store or payload. The wrapper copies the
regression and its shared `benchmark.py` meter alongside the registry script.
Its four sanitized check records and both script hashes are embedded in the
existing `work/receipts.json`, so the current CI receipt upload captures them
even when the separate full benchmark reports insufficient runner capacity.

The fixture runs two Distribution servers:

- Basic authentication uses Distribution's native bcrypt `htpasswd` provider.
- Bearer authentication uses Distribution's native `token` provider. A small
  disposable issuer checks Basic credentials, answers ordinary registry token
  requests, and signs the requested repository access scopes in RS256 JWTs.
  The registry and token service use a private fixture CA selected through native
  `ssl-cert-file`. Both endpoints use HTTPS with hostname verification. The Basic fixture
  retains explicit loopback HTTP. Distribution validates the signature, issuer, audience, expiry and access
  claims using a one-day self-signed certificate in its `rootcertbundle`.

The issuer is test-only scaffolding. It follows the [Distribution token
protocol](https://distribution.github.io/distribution/spec/auth/token/) and
[native registry auth configuration](https://distribution.github.io/distribution/about/configuration/#token).
This qualifies these standard mechanisms against the executed Distribution
version; it does not qualify a particular hosted registry, external identity
provider, TLS deployment policy, or refresh-token workflow.

All account passwords, signing keys, token certificates, registry contents,
netrc files and stores are disposable under the printed evidence root. The
mode-0600 netrc path is selected through native Nix `netrc-file`. Host credential
files are not used or edited. OpenSSL is an existing executable used only to
create/sign disposable fixture tokens; the harness installs no tools.

Set `STRATA_REGISTRY_INPUTS_JSON` to a JSON file containing `variant`, `runtime`,
`plugin`, `strata`, `tools`, and `seed_root`. The first four package fields are
realized `/nix/store/...` package roots (`tools` includes Distribution,
`htpasswd`, Python and bubblewrap); `seed_root` is an existing retained rooted
store containing those closures. The wrapper mounts that seed store and its DB
read-only and copies only the trusted harness packages into its new producer.
The local seeding `--no-check-sigs` does not apply to published registry data.
`STRATA_REGISTRY_ROOT` selects an external writable directory (default
`TMPDIR`/`tmp`); keep this outside the checkout. `STRATA_REGISTRY_OPENSSL` and
`STRATA_REGISTRY_BWRAP` can select existing executables explicitly.

CI can set `STRATA_REGISTRY_PRODUCER_STORE` to the same `seed_root` from its
just-completed functional fixture. This skips producer seeding and reuses that
disposable store read/write; use it only for a fixture owned by the current run.
The default continues to keep the retained seed store read-only. Fresh consumer
stores and registry credentials remain separate for each authentication mode.

`work/receipts.json` records exact runtime, plugin/CLI/script/registry/OpenSSL
identities, positive workflow results, granted scopes and request counts. Copy
that file to retain a sanitized receipt. The other files include disposable
secrets and should not be uploaded as qualification artifacts. Each run is
independent; rerun after changing product binaries or fixture code. Native ARM64
and macOS claims require separate executions; this Linux wrapper alone proves
nothing about those platforms.
