{
  pkgs,
  self,
  system,
}:
let
  inherit (pkgs) lib;
  inherit (lib) mkOption types;
  packages = self.packages.${system};
  darwin = pkgs.stdenv.hostPlatform.isDarwin;
  modules = if darwin then self.darwinModules else self.nixosModules;
  existing = {
    plugin-files = [ "/existing.so" ];
    substituters = [ "https://cache.example" ];
  };
  settingsOption = mkOption {
    type = types.submodule { freeformType = types.attrsOf (types.listOf types.str); };
    default = { };
  };

  # Model only the host options we touch. An unmanaged host has no usable nix.package.
  eval =
    module: settings:
    (lib.evalModules {
      class = if darwin then "darwin" else "nixos";
      specialArgs = { inherit pkgs; };
      modules = [
        module
        {
          options = {
            assertions = mkOption { type = types.listOf types.attrs; };
            environment.systemPackages = mkOption { type = types.listOf types.package; };
            nix.enable = mkOption {
              type = types.bool;
              default = true;
            };
            nix.package = mkOption { type = types.package; };
            nix.settings = settingsOption;
            determinateNix.enable = mkOption {
              type = types.bool;
              default = false;
            };
            determinateNix.customSettings = settingsOption;
          };
          config = settings;
        }
      ];
    }).config;

  valid = cfg: lib.all (a: a.assertion) cfg.assertions;
  check = cfg: settings: plugin: {
    expr = {
      inherit settings;
      enabled = valid cfg;
      cli = map toString cfg.environment.systemPackages;
      retained = builtins.hasContext (lib.last settings.plugin-files);
    };
    expected = {
      settings = existing // {
        plugin-files = existing.plugin-files ++ [ "${plugin}/lib/strata/libstrata-nix.so" ];
      };
      enabled = true;
      cli = [ (toString packages.strata) ];
      retained = true;
    };
  };
  upstream = eval modules.default {
    nix.package = pkgs.nixVersions.nix_2_36;
    nix.settings = existing;
  };
  # Distinguish a host build of the same release from the flake's manual package.
  hostDeterminate = packages.nix-determinate.overrideAttrs { name = "host-determinate-nix"; };
  determinate = eval modules.determinate (
    if darwin then
      {
        nix.enable = false;
        determinateNix.enable = true;
        determinateNix.customSettings = existing;
      }
    else
      {
        nix.package = hostDeterminate;
        nix.settings = existing;
      }
  );
in
{
  testManagedPlugin = check upstream upstream.nix.settings (
    packages.plugin-upstream.override { nix = pkgs.nixVersions.nix_2_36; }
  );
  testDeterminatePlugin =
    check determinate
      (if darwin then determinate.determinateNix.customSettings else determinate.nix.settings)
      (
        if darwin then
          packages.plugin-determinate
        else
          packages.plugin-determinate.override { nix = hostDeterminate; }
      );
  testUnmanagedNixRejected = {
    expr =
      let
        unmanaged = eval modules.default {
          nix.enable = false;
          determinateNix.enable = darwin;
        };
      in
      [
        (valid unmanaged)
        unmanaged.nix.settings
      ];
    expected = [
      false
      { }
    ];
  };
  testPluginAliases = {
    expr = map toString [
      packages.nix-plugin
      packages.determinate-plugin
    ];
    expected = map toString [
      packages.plugin-upstream
      packages.plugin-determinate
    ];
  };
}
// lib.optionalAttrs darwin {
  testVendorModuleRequired = {
    expr = [
      (valid (eval modules.determinate { nix.enable = false; }))
      (valid (eval modules.determinate { determinateNix.enable = true; }))
    ];
    expected = [
      false
      false
    ];
  };
}
