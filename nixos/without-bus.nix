# Leave lingering off until the manager can start user@.service.
# systemd-oomd stays enabled. It subscribes to PID 1 over the ManagedOOM
# socket, and its ConditionPathExists=/proc/pressure/* checks keep it off on
# Epitaph, whose kernel has no pressure stall information.
{ lib, ... }:
{
  users.manageLingering = lib.mkDefault false;
}
