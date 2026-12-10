{
  lib,
  stdenv,
  pkg-config,
  aws-lc,
  zstd,
  xz,
  nix,
  transport,
  variant,
  lazyNar ? false,
}:
stdenv.mkDerivation {
  pname = "strata-nix-${variant}${lib.optionalString lazyNar "-lazy-nar"}";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [ ../plugin ];
  };
  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    nix.dev
    aws-lc
    zstd
    xz
  ];
  dontConfigure = true;
  buildPhase = ''
    runHook preBuild
    $CXX ${
      if stdenv.hostPlatform.isDarwin then "-dynamiclib -undefined dynamic_lookup" else "-shared"
    } -fPIC -O2 -Wall -Wextra \
      ${lib.optionalString (variant == "determinate") "-DSTRATA_DETERMINATE"} \
      ${lib.optionalString lazyNar "-DSTRATA_LAZY_NAR"} \
      -DSTRATA_NIX_VERSION='"${if variant == "determinate" then "2.35.6" else nix.version}"' \
      $(pkg-config --cflags nix-store nix-fetchers) -I${transport}/include \
      plugin/strata.cc ${transport}/lib/libstrata.a \
      ${lib.optionalString (variant == "upstream") "$(pkg-config --libs aws-lc)"} \
      $(pkg-config --libs libzstd liblzma) -lpthread -lm \
      ${lib.optionalString stdenv.hostPlatform.isLinux "-ldl"} \
      ${lib.optionalString stdenv.hostPlatform.isDarwin "-framework Security -framework CoreFoundation -framework SystemConfiguration"} \
      -o libstrata-nix.so
    runHook postBuild
  '';
  installPhase = ''
    install -Dm755 libstrata-nix.so $out/lib/strata/libstrata-nix.so
    mkdir -p $out/nix-support
    printf '%s\n' '${nix}' > $out/nix-support/nix-package
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    export HOME=$TMPDIR/home
    mkdir -p "$HOME"
    NIX_CONFIG='experimental-features = nix-command flakes' \
      ${nix}/bin/nix --option plugin-files $out/lib/strata/libstrata-nix.so \
      store info --store dummy://
  '';
  passthru = { inherit nix transport; };
  meta = {
    description = "Strata plugin for ${variant} ${nix.version}";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "aarch64-darwin"
    ];
  };
}
