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
}:
stdenv.mkDerivation {
  pname = "strata-nix-${variant}";
  version = "0.1.0";
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../plugin
      ../tests/bridge.cc
    ];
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
    # Only the upstream SDK provides aws-lc.pc. Resolve the static archive's
    # dependencies once and fail here if pkg-config cannot supply the flags.
    transportLibs="$(pkg-config --libs ${lib.optionalString (variant == "upstream") "aws-lc"} libzstd liblzma)"
    $CXX ${
      if stdenv.hostPlatform.isDarwin then "-dynamiclib -undefined dynamic_lookup" else "-shared"
    } -fPIC -O2 -Wall -Wextra \
      ${lib.optionalString (variant == "determinate") "-DSTRATA_DETERMINATE"} \
      -DSTRATA_NIX_VERSION='"${if variant == "determinate" then "2.35.6" else nix.version}"' \
      $(pkg-config --cflags nix-store nix-fetchers) -I${transport}/include \
      plugin/strata.cc plugin/source.cc plugin/store.cc ${transport}/lib/libstrata.a \
      $transportLibs -lpthread -lm \
      ${lib.optionalString stdenv.hostPlatform.isLinux "-ldl"} \
      ${lib.optionalString stdenv.hostPlatform.isDarwin "-framework Security -framework CoreFoundation -framework SystemConfiguration"} \
      -o libstrata-nix.so
    $CXX -std=c++17 -UNDEBUG -I${transport}/include tests/bridge.cc ${transport}/lib/libstrata.a \
      $transportLibs -lpthread -lm \
      ${lib.optionalString stdenv.hostPlatform.isLinux "-ldl"} \
      ${lib.optionalString stdenv.hostPlatform.isDarwin "-framework Security -framework CoreFoundation -framework SystemConfiguration"} \
      -o bridge-check
    runHook postBuild
  '';
  installPhase = ''
    install -Dm755 libstrata-nix.so $out/lib/strata/libstrata-nix.so
    mkdir -p $out/nix-support
    printf '%s\n' '${nix}' > $out/nix-support/nix-package
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    ./bridge-check
    export HOME=$TMPDIR/home
    export NIX_CONF_DIR=$TMPDIR/conf NIX_USER_CONF_FILES=/dev/null
    mkdir -p "$HOME" "$NIX_CONF_DIR"
    export NIX_CONFIG="experimental-features = nix-command flakes
    plugin-files = $out/lib/strata/libstrata-nix.so
    store = dummy://"
    ${nix}/bin/nix store info --store dummy://
    ${nix}/bin/nix store info --store oci://registry.example.invalid/install-check
    ${nix}/bin/nix store info --store oci+http://registry.example.invalid/install-check
    test "$(${nix}/bin/nix eval --json --expr '
      let url = "oci://registry.example.invalid/source@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
          input = builtins.parseFlakeRef url;
      in input.type == "oci" && input.url == url
    ')" = true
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
