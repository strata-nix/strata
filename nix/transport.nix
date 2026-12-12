{
  lib,
  craneLib,
  pkg-config,
  aws-lc,
  cacert,
  zstd,
  xz,
}:
let
  ociClientRev = "12f5e43128709b9547f46c08631c0e49331d8361";
  commonArgs = {
    pname = "strata";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../src
        ../crates/oci-transport
        ../include
      ];
    };
    nativeBuildInputs = [ pkg-config ];
    buildInputs = [
      aws-lc
      zstd
      xz
    ];
    env.ZSTD_SYS_USE_PKG_CONFIG = "1";
    strictDeps = true;
    outputHashes."git+https://github.com/strata-nix/rust-oci-client.git?rev=${ociClientRev}#${ociClientRev}" =
      "sha256-NQxjg8NpZI/OIJBhJ9INqTpnwIJDbhT3H4kng0b07wA=";
  };
in
craneLib.buildPackage (
  commonArgs
  // {
    cargoArtifacts = craneLib.buildDepsOnly commonArgs;
    # The loopback registry regression constructs the regular TLS-capable client.
    preCheck = ''
      export SSL_CERT_FILE=${cacert}/etc/ssl/certs/ca-bundle.crt
    '';
    postInstall = ''
      install -Dm644 include/strata.h $out/include/strata.h
    '';
    meta = {
      description = "OCI transport and publisher for native Nix";
      mainProgram = "strata";
      platforms = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
    };
  }
)
