{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  aws-lc,
  zstd,
  xz,
}:
rustPlatform.buildRustPackage {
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
  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes."oci-client-0.19.0" = "sha256-P6vMCmeoxidrZIdY5xDL9tJdFhytOWdr9RwTRNZX/kw=";
  };
  postInstall = ''
    install -Dm644 target/${stdenv.hostPlatform.rust.rustcTarget}/release/libstrata.a $out/lib/libstrata.a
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
