{
  description = "OCI sources and binary caching for native Nix";

  inputs = {
    crane.url = "github:ipetkov/crane/v0.24.0";
    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    # nix-unit 2.35.1, with its Nix 2.35-compatible runner and flake-parts module.
    nix-unit.url = "github:nix-community/nix-unit/b3d16367c54621fd073aa8c1dd510042f771f624";
    nix-unit.inputs.nixpkgs.follows = "nixpkgs";
    nix-unit.inputs.nix-github-actions.follows = "nix-github-actions";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-upstream.url = "github:NixOS/nix/88907193c54fcd5184cf59d14b693188e2875168";
    nix-determinate.url = "github:DeterminateSystems/nix-src/90aa86e46c7837286517eb40248b9dd0f8803459";
    nix-github-actions.url = "github:nix-community/nix-github-actions/f4158fa080ef4503c8f4c820967d946c2af31ec9";
    nix-github-actions.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    inputs@{ self, flake-parts, ... }:
    let
      modules = import ./nix/modules.nix self.packages;
    in
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.nix-unit.modules.flake.default ];
      flake.nixosModules = modules.nixosModules;
      flake.darwinModules = modules.darwinModules;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      perSystem =
        {
          system,
          pkgs,
          config,
          ...
        }:
        let
          mkTransport =
            packageSet:
            packageSet.callPackage ./nix/transport.nix {
              craneLib = inputs.crane.mkLib packageSet;
            };
          variants = {
            upstream = inputs.nix-upstream;
            determinate = inputs.nix-determinate;
          };
          packages = pkgs.lib.mapAttrs (
            variant: input:
            let
              sdkPkgs = input.inputs.nixpkgs.legacyPackages.${system};
              transport = mkTransport sdkPkgs;
            in
            sdkPkgs.callPackage ./nix/plugin.nix {
              inherit transport variant;
              nix = input.packages.${system}.nix;
            }
          ) variants;
          transport = mkTransport pkgs;
          testTools = with pkgs; [
            bash
            coreutils
            python3
            distribution
            apacheHttpd
          ];
          checks = {
            scripts =
              pkgs.runCommand "strata-script-checks"
                {
                  nativeBuildInputs = [
                    pkgs.shellcheck
                    pkgs.python3
                  ];
                  src = ./tests;
                }
                ''
                  shellcheck $src/*.sh
                  python -c 'import ast, pathlib; [ast.parse(p.read_text()) for p in pathlib.Path("'"$src"'").glob("*.py")]'
                  touch $out
                '';
            workflow =
              pkgs.runCommand "strata-workflow-check"
                {
                  nativeBuildInputs = [ pkgs.actionlint ];
                  src = ./.github/workflows;
                }
                ''
                  actionlint $src/*.yml
                  touch $out
                '';
            inherit transport;
            plugin-upstream = packages.upstream;
            plugin-determinate = packages.determinate;
          };
        in
        {
          packages = {
            default = transport;
            strata = transport;
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            fixture-tools = pkgs.runCommand "strata-static-source-tools" { } ''
              mkdir -p $out/bin
              cp ${pkgs.pkgsStatic.bash}/bin/bash $out/bin/bash
              cp ${pkgs.pkgsStatic.busybox}/bin/busybox $out/bin/busybox
            '';
          }
          // {
            test-git = pkgs.gitMinimal;
            portable-fixture = pkgs.runCommand "strata-portable-cache-fixture" { } ''
              printf STRATA_PORTABLE_CACHE > "$out"
            '';
            portable-tools = pkgs.buildEnv {
              name = "strata-portable-test-tools";
              paths = testTools;
            };
            test-tools = pkgs.buildEnv {
              name = "strata-test-tools";
              paths =
                testTools ++ [ pkgs.time ] ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.bubblewrap;
            };
            inherit (checks) plugin-upstream plugin-determinate;
            nix-plugin = packages.upstream;
            determinate-plugin = packages.determinate;
            nix-upstream = inputs.nix-upstream.packages.${system}.nix;
            nix-determinate = inputs.nix-determinate.packages.${system}.nix;
          };
          inherit checks;
          nix-unit = {
            # Package outputs use the SDKs' own nixpkgs and Determinate GC source.
            # Supply them to the sandbox without changing either SDK's inputs.
            inputs = builtins.removeAttrs inputs [ "self" ] // {
              "nix-upstream/nixpkgs" = inputs.nix-upstream.inputs.nixpkgs;
              "nix-determinate/nixpkgs" = inputs.nix-determinate.inputs.nixpkgs;
              "nix-determinate/bdwgc" = inputs.nix-determinate.inputs.bdwgc;
            };
            tests = import ./tests/nix-unit.nix {
              inherit
                config
                inputs
                pkgs
                self
                system
                ;
            };
          };
          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              pkg-config
              clang-tools
              actionlint
              nixfmt
              shellcheck
              python3
              distribution
            ];
          };
        };
      flake.githubActions = inputs.nix-github-actions.lib.mkGithubMatrix {
        checks = self.checks;
        attrPrefix = "checks";
        platforms = inputs.nix-github-actions.lib.githubPlatforms // {
          aarch64-darwin = "macos-15";
        };
      };
    };
}
