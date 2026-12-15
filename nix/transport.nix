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
  ociClientRev = "ee2a1536d51dec608db0e4e7a9136523bfd92e6f";
  commonArgs = {
    pname = "strata";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../build.rs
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
      "sha256-jci02GEBcSN9XAlXNEwt9LQmsx/Ffn2kQbWuTFFCfSI=";
  };
in
craneLib.buildPackage (
  commonArgs
  // {
    cargoArtifacts = craneLib.buildDepsOnly commonArgs;
    # cxx-build exposes its generated headers under an absolute target directory.
    preBuild = ''
      export CARGO_TARGET_DIR="$(realpath -m "''${CARGO_TARGET_DIR:-target}")"
    '';
    # The loopback registry regression constructs the regular TLS-capable client.
    preCheck = ''
      export SSL_CERT_FILE=${cacert}/etc/ssl/certs/ca-bundle.crt
    '';
    postInstall = ''
      install -Dm644 include/strata.h $out/include/strata.h
      install -Dm644 include/callbacks.hh $out/include/strata/include/callbacks.hh
      for header in rust/cxx.h strata/src/bridge.rs.h; do
        install -Dm644 "$CARGO_TARGET_DIR/cxxbridge/$header" "$out/include/$header"
      done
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
