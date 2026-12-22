# What a switch compares between two versions of Epitaph's modules, for the
# machines of the tests. See test_restarts.py. `base` has the configuration
# of the machines and `modules` the version to look at.
{ base, modules, machine }:
let
  flake = builtins.getFlake "path:${base}";
  inherit (flake.inputs.nixpkgs) lib;
  home = flake.inputs.home-manager.nixosModules.home-manager;
  file = name: "${flake}/nixos/${name}.nix";
  inherit (flake.lib.nixos {
    system = "x86_64-linux";
    target = "x86_64-linux";
    modules = [ (file "configuration") (file "tests") "${/. + modules}/nixos/epitaph.nix" ] ++ {
      server = [ (file "server") (file "compiled-tests") ];
      desktop = [ home (file "home-tests") (file "test-esp") (file "agenix-tests") (file "compiled-tests") ];
      mixed = [ home (file "mixed-tests") { _module.args.bashAccounts = true; } ];
    }.${machine};
  }) config;
  # A switch leaves a service with this key as it is.
  restarts = unit: !lib.hasInfix "\nX-RestartIfChanged=false\n" unit.text;
  units = all: lib.mapAttrs (_: unit: unit.unit.outPath) (lib.filterAttrs (_: restarts) all);
in
{
  system = units config.systemd.units;
  user = units config.systemd.user.units;
  # Units can also come from a package, foremost systemd's own.
  other = lib.listToAttrs (map (package: lib.nameValuePair package.name package.outPath)
    ([ config.systemd.package ] ++ config.systemd.packages))
  // { settings = config.environment.etc."systemd/system.conf".source.outPath; };
}
