{ repo, variant, package }:
let
  flake = builtins.getFlake ("git+file://" + repo);
  packages = flake.packages.x86_64-linux;
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  inputs = {
    inherit variant package;
    plugin = packages."plugin-${variant}".outPath;
    runtime = packages."nix-${variant}".outPath;
    strata = packages.strata.outPath;
    tools = packages.test-tools.outPath;
    source = flake.inputs.nixpkgs.outPath;
    output = pkgs.${package}.outPath;
    pin = { inherit (flake.inputs.nixpkgs.sourceInfo) rev narHash; };
  };
in
{
  inherit inputs;
  manifest = pkgs.writeText "strata-benchmark-inputs.json" (builtins.toJSON inputs);
}
