{
  repo,
  tracedSource,
  nixPatch ? ./nix-markers.patch,
  flake ? builtins.getFlake ("git+file://" + repo),
}:
let
  system = "x86_64-linux";
  packages = flake.packages.${system};
  pin = flake.inputs.nixpkgs;
  pkgs = pin.legacyPackages.${system};
  sdk = flake.inputs.nix-upstream;
  sdkPkgs = sdk.inputs.nixpkgs.legacyPackages.${system};
  exactRuntime = packages.nix-upstream;
  exactStore = sdk.packages.${system}.nix-store;
  probeStore = exactStore.overrideAttrs (previous: {
    # The component build starts inside src/libstore. Keep its release flags and ABI.
    postPatch = (previous.postPatch or "") + ''
      ${sdkPkgs.patch}/bin/patch --batch --forward --fuzz=0 -p3 < ${nixPatch}
    '';
  });
  probeRuntime = sdkPkgs.replaceDependencies {
    drv = exactRuntime;
    replacements = [{ oldDependency = exactStore; newDependency = probeStore; }];
  };
  probeTransport = sdkPkgs.callPackage (tracedSource + "/nix/transport.nix") {
    craneLib = flake.inputs.crane.mkLib sdkPkgs;
  };
  probePlugin = sdkPkgs.callPackage (tracedSource + "/nix/plugin.nix") {
    nix = exactRuntime;
    transport = probeTransport;
    variant = "upstream";
  };
  exact = {
    variant = "upstream";
    package = "gitMinimal";
    plugin = packages.plugin-upstream.outPath;
    runtime = exactRuntime.outPath;
    strata = packages.strata.outPath;
    tools = packages.test-tools.outPath;
    source = pin.outPath;
    output = pkgs.gitMinimal.outPath;
    pin = { inherit (pin.sourceInfo) rev narHash; };
  };
  modes = {
    exact = { inherit (exact) runtime plugin strata; };
    probe = {
      plugin = probePlugin.outPath;
      runtime = probeRuntime.outPath;
      strata = exact.strata;
    };
  };
in
assert sdk.rev == "88907193c54fcd5184cf59d14b693188e2875168";
assert sdk.sourceInfo.narHash == "sha256-dAZ9r19Uly7v21BFV4oZvHo3cLCXIRlkDCzVhQJ+M+A=";
{
  inherit exact probeStore probePlugin;
  manifests = pkgs.runCommand "strata-internal-profile-inputs" { } ''
    mkdir -p "$out"
    cp ${pkgs.writeText "profile-exact.json" (builtins.toJSON exact)} "$out/exact.json"
    cp ${pkgs.writeText "profile-modes.json" (builtins.toJSON modes)} "$out/modes.json"
    cp ${pkgs.writeText "profile-nix-store.json" (builtins.toJSON {
      exact = exactStore.outPath;
      probe = probeStore.outPath;
      exactDrv = exactStore.drvPath;
      probeDrv = probeStore.drvPath;
    })} "$out/nix-store.json"
  '';
}
