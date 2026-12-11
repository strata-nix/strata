{ config, lib, ... }:
{
  options.strata.sourceMirrors = lib.mkOption {
    type = with lib.types; attrsOf (listOf str);
    default = { };
    example = {
      "ghcr.io/acme" = [ "mirror.example/acme" ];
    };
    description = ''
      OCI registry or registry/repository prefixes mapped to ordered mirror prefixes
      for digest-pinned sources. Strata uses the longest matching path-segment prefix,
      keeps the remaining path and digest, and falls back to the origin after the mirrors.
    '';
  };

  config = lib.mkIf (config.strata.sourceMirrors != { }) {
    nix.settings.strata-source-mirrors = builtins.toJSON config.strata.sourceMirrors;
  };
}
