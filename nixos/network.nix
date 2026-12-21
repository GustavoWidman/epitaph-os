# What dhcpcd holds network-online.target back for.
{ config, lib, ... }:
let
  cfg = config.networking;
  interfaces = lib.attrValues cfg.interfaces;
  # NixOS keeps dhcpcd off an interface with a static address unless its
  # useDHCP says otherwise. With a gateway and name servers declared as well,
  # a lease on some other interface adds nothing that network-online.target
  # stands for, and there may be no other interface.
  static = cfg.defaultGateway != null && cfg.defaultGateway.address != "" && cfg.nameservers != [ ]
    && lib.any (i: i.name != "lo" && i.ipv4.addresses != [ ]) interfaces
    && !(lib.any (i: i.useDHCP == true) interfaces);
in
{
  networking.dhcpcd = {
    # Without this dhcpcd waits up to two seconds, at random, before it asks
    # for a lease. Options after an `interface` line hold for that interface
    # alone, so this one goes first.
    extraConfig = lib.mkBefore "nodelay";
    wait = lib.mkIf static (lib.mkDefault "background");
  };
}
