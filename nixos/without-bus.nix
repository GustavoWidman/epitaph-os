# Leaves out logind, which asks the service manager for a scope for each
# login, and lingering users, which need user managers. systemd-oomd stays
# enabled: it subscribes to PID 1 over the io.systemd.ManagedOOM Varlink
# socket, and its ConditionPathExists=/proc/pressure/* checks keep it off on
# Epitaph, whose kernel has no pressure stall information.
{ lib, ... }:
{
  systemd.services.systemd-logind.enable = false;
  users.manageLingering = lib.mkDefault false;
}
