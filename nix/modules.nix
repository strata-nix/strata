packages:
let
  pluginFiles = lib: plugin: lib.mkAfter [ "${plugin}/lib/strata/libstrata-nix.so" ];

  managed =
    name:
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      host = packages.${pkgs.stdenv.hostPlatform.system};
      plugin = host.${name}.override { nix = config.nix.package; };
    in
    {
      assertions = [
        {
          assertion = config.nix.enable;
          message = "Strata requires managed Nix here. For Determinate on macOS use darwinModules.determinate.";
        }
      ];
      environment.systemPackages = [ host.strata ];
      nix.settings = lib.mkIf config.nix.enable {
        plugin-files = pluginFiles lib plugin;
      };
    };
in
{
  nixosModules = {
    default = managed "nix-plugin";
    determinate = managed "determinate-plugin";
  };

  darwinModules = {
    default = managed "nix-plugin";

    # The vendor module owns nix.custom.conf and disables nix.package.
    determinate =
      {
        config,
        lib,
        pkgs,
        ...
      }:
      let
        host = packages.${pkgs.stdenv.hostPlatform.system};
      in
      {
        assertions = [
          {
            assertion = config.determinateNix.enable && !config.nix.enable;
            message = "Strata needs Determinate's nix-darwin module enabled for darwinModules.determinate.";
          }
        ];
        environment.systemPackages = [ host.strata ];
        determinateNix.customSettings.plugin-files = pluginFiles lib host.determinate-plugin;
      };
  };
}
