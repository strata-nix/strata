{
  lib,
  craneLib,
  pkg-config,
  aws-lc,
  zstd,
  xz,
}:
let
  ociClientRev = "82643c044289e045ea64999a6c98a734fa5d6dfe";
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
      "sha256-P6vMCmeoxidrZIdY5xDL9tJdFhytOWdr9RwTRNZX/kw=";
  };
in
craneLib.buildPackage (
  commonArgs
  // {
    cargoArtifacts = craneLib.buildDepsOnly commonArgs;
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
