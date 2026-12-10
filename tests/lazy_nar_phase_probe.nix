{
  variant,
  system ? builtins.currentSystem,
}:
let
  project = builtins.getFlake (toString ../.);
  input = builtins.getAttr ("nix-" + variant) project.inputs;
  pkgs = input.inputs.nixpkgs.legacyPackages.${system};
  nix = input.packages.${system}.nix;
in
assert builtins.elem variant [
  "upstream"
  "determinate"
];
pkgs.stdenv.mkDerivation {
  pname = "strata-lazy-nar-phase-probe-${variant}";
  version = "0.1.0";
  src = ./lazy_nar_phase_probe.cc;
  dontUnpack = true;
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ nix.dev ];
  dontConfigure = true;
  buildPhase = ''
    $CXX -std=c++23 -O2 -Wall -Wextra \
      $(pkg-config --cflags nix-main nix-util) -x c++ "$src" -x none \
      $(pkg-config --libs nix-main nix-util) \
      -o strata-lazy-nar-phase-probe
  '';
  installPhase = ''
    install -Dm755 strata-lazy-nar-phase-probe "$out/bin/strata-lazy-nar-phase-probe"
  '';
}
