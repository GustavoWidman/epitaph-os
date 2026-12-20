# Fixed identities for the two machines that boot the manager directly.
{ config, lib, ... }:
let
  accounts = {
    nscd = 901;
    sshd = 902;
    systemd-oom = 903;
  } // lib.optionalAttrs config.virtualisation.podman.enable {
    dhcpcd = 904;
    loki = 905;
    node-exporter = 906;
    redis-cache = 907;
  };
in
{
  boot.epitaph.compiled.enable = true;
  users.mutableUsers = false;
  # The test machines have no password login.
  users.allowNoPasswordLogin = true;
  users.users = lib.mapAttrs (_: uid: { inherit uid; }) accounts;
  users.groups = lib.mapAttrs (_: gid: { inherit gid; }) (accounts // {
    systemd-coredump = 908;
  } // lib.optionalAttrs config.virtualisation.podman.enable {
    podman = 909;
    resolvconf = 910;
  });
}
