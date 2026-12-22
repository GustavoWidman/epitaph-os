# Add service programs to the output of generateUnits once, before /etc, the
# snapshot and the dependency check consume it. The units themselves stay
# byte for byte as NixOS wrote them, because a switch restarts a service
# whose unit has changed. Leave user and initrd units alone.
{ config, lib, pkgs, ... }:
let
  enabled = with config.boot.epitaph.compiled; enable && serviceScripts;
  compile = source:
    let
      closure = pkgs.closureInfo { rootPaths = [ source ]; };
    in
    pkgs.runCommandLocal "compiled-system-units" {
      nativeBuildInputs = with pkgs.buildPackages; [ python3 shfmt ];
      outputs = [ "out" "report" ];
    } ''
      cp -R ${source} "$out"
      chmod u+w "$out"
      ${lib.concatMapStrings (name: ''
        cp ${./. + "/${name}.py"} ${name}.py
      '') (import ./script-modules.nix)}
      python3 unit_scripts.py ${source} "$out" ${pkgs.runtimeShell} \
        ${closure}/store-paths ${pkgs.coreutils}/bin "$report"
    '';
in
{
  options.boot.epitaph.compiled.serviceScripts = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Whether the manager runs the shell scripts of services as programs of its own, where it can, instead of in Bash.";
  };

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
