# Leaves out the daemons that ask the service manager for things over D-Bus,
# an interface Epitaph's does not have: logind, which would have it make a
# scope for each login and keep the login waiting for an answer, and oomd.
{ lib, ... }:
{
  systemd.services.systemd-logind.enable = false;
  systemd.oomd.enable = false;
  users.manageLingering = lib.mkDefault false;
}
