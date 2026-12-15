# Boots a configuration under Epitaph's service manager, which the image
# carries at a fixed path beside the store. Everything else, the activation
# and the unit files included, is what NixOS makes of the configuration.
{ pkgs, ... }:
let
  manager = "/usr/lib/epitaph/init";

  tools = [
    "halt"
    "journalctl"
    "poweroff"
    "reboot"
    "systemctl"
    "systemd-notify"
    "systemd-tmpfiles"
  ];

  # systemd with the manager in place of the programs that only talk to
  # systemd as the first process. Its unit files and settings, under
  # `example`, name the package they are in.
  systemd = pkgs.runCommandLocal "systemd-without-manager" { } ''
    mkdir -p $out/bin
    for entry in ${pkgs.systemd}/{*,bin/*}; do
      [ "$entry" = ${pkgs.systemd}/bin ] || ln -s $entry $out/''${entry#${pkgs.systemd}/}
    done
    for tool in ${toString tools}; do
      ln -sf ${manager} $out/bin/$tool
    done

    rm $out/example
    cp -r ${pkgs.systemd}/example $out/example
    chmod -R u+w $out/example
    grep -rl ${pkgs.systemd} $out/example | while read -r file; do
      substituteInPlace $file --replace-fail ${pkgs.systemd} $out
    done
  '';
in
{
  imports = [ ./without-bus.nix ];

  boot.systemdExecutable = manager;
  # With the attributes by which modules ask what systemd was built with.
  systemd.package = pkgs.systemd // {
    inherit (systemd) drvPath outPath type;
    out = systemd;
    outputs = [ "out" ];
  };
}
