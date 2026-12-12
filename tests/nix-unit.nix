{
  config,
  inputs,
  pkgs,
  self,
  system,
}:
let
  inherit (config) packages checks;
  paths = builtins.map toString;
in
{
  testTransportAliases = {
    expr = paths [
      packages.default
      packages.strata
      checks.transport
    ];
    expected = paths [
      packages.strata
      packages.strata
      packages.strata
    ];
  };
  testNativeSdkWiring = {
    expr =
      builtins.map
        (variant: {
          package = toString packages."nix-${variant}";
          pluginSdk = toString packages."plugin-${variant}".nix;
          check = toString checks."plugin-${variant}";
        })
        [
          "upstream"
          "determinate"
        ];
    expected =
      builtins.map
        (variant: {
          package = toString inputs."nix-${variant}".packages.${system}.nix;
          pluginSdk = toString inputs."nix-${variant}".packages.${system}.nix;
          check = toString packages."plugin-${variant}";
        })
        [
          "upstream"
          "determinate"
        ];
  };
  testChecksRemainExposed = {
    expr = builtins.attrNames checks;
    expected = [
      "nix-unit"
      "plugin-determinate"
      "plugin-upstream"
      "scripts"
      "transport"
      "workflow"
    ];
  };
  testPlatformFixtures = {
    expr = packages ? fixture-tools;
    expected = pkgs.stdenv.hostPlatform.isLinux;
  };
  testPortableTools = {
    expr = paths packages.portable-tools.paths;
    expected = paths (
      with pkgs;
      [
        bash
        coreutils
        python3
        distribution
        apacheHttpd
      ]
    );
  };
  testFunctionalTools = {
    expr = paths packages.test-tools.paths;
    expected = paths (
      packages.portable-tools.paths
      ++ [ pkgs.time ]
      ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.bubblewrap
    );
  };
  testPortableChecksIncludeMeter = {
    expr = pkgs.lib.hasInfix ''"$python" -B tests/benchmark_meter_test.py'' (builtins.readFile ./portable.sh);
    expected = true;
  };
  testAllWorkflowsAreLinted = {
    expr = pkgs.lib.hasInfix "actionlint $src/*.yml" checks.workflow.buildCommand;
    expected = true;
  };
  testNativeSdkSourcesAvailableOffline = {
    expr = paths (
      map (name: config.nix-unit.inputs.${name}) [
        "nix-upstream/nixpkgs"
        "nix-determinate/nixpkgs"
        "nix-determinate/bdwgc"
      ]
    );
    expected = paths [
      inputs.nix-upstream.inputs.nixpkgs
      inputs.nix-determinate.inputs.nixpkgs
      inputs.nix-determinate.inputs.bdwgc
    ];
  };
  testSupportedSystems = {
    expr = builtins.attrNames self.packages;
    expected = [
      "aarch64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
}
