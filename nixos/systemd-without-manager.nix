# systemd with the manager in place of the programs that only talk to
# systemd as the first process. Its unit files and settings, under
# `example`, name the package they are in.
#
# Most units on a system name this package, so a change to its builder, even
# to a space in it, restarts almost every service at the next switch. Change
# it only when the list of tools must change.
{ pkgs, manager }:
let
  tools = [
    "halt"
    "journalctl"
    "poweroff"
    "reboot"
    "systemctl"
    "systemd-notify"
    "systemd-tmpfiles"
  ];
in
pkgs.runCommandLocal "systemd-without-manager" { } ''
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
''
