# Rewrite the output of generateUnits once, before /etc, the snapshot and
# the dependency check consume it. Leave user and initrd units alone.
{ config, lib, pkgs, ... }:
let
  enabled = config.boot.epitaph.compiled.enable;
  compile = source:
    let
      closure = pkgs.closureInfo { rootPaths = [ source ]; };
    in
    pkgs.runCommandLocal "compiled-system-units" {
      nativeBuildInputs = [ pkgs.buildPackages.python3 ];
      outputs = [ "out" "report" ];
    } ''
      cp -R ${source} "$out"
      chmod -R u+w "$out"
      python3 ${./unit_scripts.py} "$out" ${pkgs.runtimeShell} \
        ${closure}/store-paths ${pkgs.coreutils}/bin/true "$report"
    '';
in
{
  options.environment.etc = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule ({ name, ... }: {
      options.source = lib.mkOption {
        apply = source: if name == "systemd/system" && enabled then compile source else source;
      };
    }));
  };

  config.system.systemBuilderCommands = lib.mkIf enabled ''
    ln -s ${config.environment.etc."systemd/system".source.report} "$out/epitaph-unit-scripts"
  '';
}
