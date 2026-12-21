# What dhcpcd holds network-online.target back for.
{ lib, ... }:
{
  # Without this dhcpcd waits up to two seconds, at random, before it asks
  # for a lease. Options after an `interface` line hold for that interface
  # alone, so this one goes first.
  networking.dhcpcd.extraConfig = lib.mkBefore "nodelay";
}
