# Fixed identities for the two machines that boot the manager directly.
{ config, extendModules, lib, pkgs, ... }:
let
  # Only build the two unit directories. Evaluating another toplevel
  # would include this check again. Keep the fixtures independent of
  # any units the booted test machine itself asks to keep.
  units = keepUnits: extra:
    let
      machine = extendModules {
        modules = [ { boot.epitaph.compiled.keepUnits = lib.mkForce keepUnits; } extra ];
      };
    in machine.config.environment.etc."systemd/system".source;

  server = config.virtualisation.podman.enable;
  accounts = {
    nscd = 901;
    sshd = 902;
    systemd-oom = 903;
  } // lib.optionalAttrs server {
    dhcpcd = 904;
    loki = 905;
    node-exporter = 906;
    redis-cache = 907;
  };
in
{
  boot.epitaph.compiled.enable = true;
  system.checks = lib.mkIf config.boot.epitaph.compiled.enable [
    (pkgs.runCommandLocal "test-unit-scripts" { } ''
      cp ${./unit_scripts.py} unit_scripts.py
      cp ${./test_unit_scripts.py} test_unit_scripts.py
      ${pkgs.buildPackages.python3}/bin/python3 test_unit_scripts.py
      touch "$out"
    '')
    (pkgs.runCommandLocal "test-compiled-units" { } ''
      cd ${units [ ] { }}
      for unit in systemd-repart.socket systemd-repart@.service systemd-pcrlock.socket \
        systemd-tpm2-setup.service systemd-ask-password-console.path systemd-factory-reset.socket \
        sockets.target.wants/systemd-repart.socket sysinit.target.wants/systemd-tpm2-setup.service
      do
        test ! -e "$unit" && test ! -L "$unit" || { echo "unexpected $unit"; exit 1; }
      done
      test -f systemd-journal-flush.service
      test -f systemd-machined.service
      cd ${units [ "systemd-repart.socket" ] { systemd.tpm2.enable = true; }}
      test -f sockets.target.wants/systemd-repart.socket
      test -f systemd-repart@.service
      test -f sysinit.target.wants/systemd-tpm2-setup.service
      test -f systemd-pcrlock.socket
      touch "$out"
    '')
  ];

  # Exercise both ways to declare the scratch tmpfs on direct boots.
  boot.tmp.useTmpfs = lib.mkDefault (!server);
  fileSystems."/tmp" = lib.mkIf (!config.boot.tmp.useTmpfs) {
    device = "tmpfs";
    fsType = "tmpfs";
    options = [ "mode=1777" ];
  };
  users.mutableUsers = false;
  # The test machines have no password login.
  users.allowNoPasswordLogin = true;
  users.users = lib.mapAttrs (_: uid: { inherit uid; }) accounts;
  users.groups = lib.mapAttrs (_: gid: { inherit gid; }) (accounts // {
    systemd-coredump = 908;
  } // lib.optionalAttrs server {
    podman = 909;
    resolvconf = 910;
  });
}
