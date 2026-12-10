{
  description = "OCI sources and binary caching for native Nix";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-upstream.url = "github:NixOS/nix/88907193c54fcd5184cf59d14b693188e2875168";
    nix-determinate.url = "github:DeterminateSystems/nix-src/90aa86e46c7837286517eb40248b9dd0f8803459";
    nix-github-actions.url = "github:nix-community/nix-github-actions/f4158fa080ef4503c8f4c820967d946c2af31ec9";
    nix-github-actions.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    inputs@{ self, nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      perSystem =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          variants = {
            upstream = inputs.nix-upstream;
            determinate = inputs.nix-determinate;
          };
          packages = pkgs.lib.mapAttrs (
            variant: input:
            let
              sdkPkgs = input.inputs.nixpkgs.legacyPackages.${system};
              transport = sdkPkgs.callPackage ./nix/transport.nix { };
            in
            sdkPkgs.callPackage ./nix/plugin.nix {
              inherit transport variant;
              nix = input.packages.${system}.nix;
            }
          ) variants;
          transport = pkgs.callPackage ./nix/transport.nix { };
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
                  actionlint $src/ci.yml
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
              paths = with pkgs; [
                bash
                coreutils
                python3
                distribution
                apacheHttpd
              ];
            };
            test-tools = pkgs.buildEnv {
              name = "strata-test-tools";
              paths =
                with pkgs;
                [
                  bash
                  coreutils
                  python3
                  distribution
                  apacheHttpd
                  time
                ]
                ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.bubblewrap;
            };
            inherit (checks) plugin-upstream plugin-determinate;
            plugin-upstream-lazy-nar = packages.upstream.override { lazyNar = true; };
            plugin-determinate-lazy-nar = packages.determinate.override { lazyNar = true; };
            nix-upstream = inputs.nix-upstream.packages.${system}.nix;
            nix-determinate = inputs.nix-determinate.packages.${system}.nix;
          };
          inherit checks;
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
      evaluated = forAllSystems perSystem;
    in
    {
      packages = forAllSystems (system: evaluated.${system}.packages);
      checks = forAllSystems (system: evaluated.${system}.checks);
      devShells = forAllSystems (system: evaluated.${system}.devShells);
      githubActions = inputs.nix-github-actions.lib.mkGithubMatrix {
        checks = self.checks;
        attrPrefix = "checks";
        platforms = inputs.nix-github-actions.lib.githubPlatforms // {
          aarch64-darwin = "macos-15";
        };
      };
    };
}
