{ config, lib, pkgs, ... }:
let
  cfg = config.boot.epitaph.compiled;
  python = pkgs.buildPackages.python3.withPackages (p: [ p.pyelftools ]);
in
{
  options.boot.epitaph.compiled.prefetch = lib.mkOption {
    type = lib.types.bool;
    default = false;
    description = "Read executable segments in the background during compiled activation.";
  };

  config = lib.mkIf (cfg.enable && !cfg.stage2 && cfg.prefetch) {
    # Wait for the activation, firewall and unit links. Record the actual
    # generation in the header so PID 1 can discard a misplaced plan.
    system.systemBuilderCommands = lib.mkAfter ''
      ${python}/bin/python3 ${./prefetch.py} "$out" ${config.boot.epitaph.barriers} > "$out/epitaph-prefetch"
    '';
  };
}
