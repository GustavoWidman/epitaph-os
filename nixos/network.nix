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
  options.boot.epitaph.dhcpAddressCheck = lib.mkOption {
    type = lib.types.bool;
    default = false;
    description = "Whether dhcpcd asks the network for several seconds if another machine has a leased address before it uses it.";
  };

  config.networking.dhcpcd = {
    # Without the first line dhcpcd waits up to two seconds, at random, before
    # it asks for a lease. The second one leaves out the ARP probes for an
    # address the server has just confirmed. Options after an `interface` line
    # hold for that interface alone, so these go first.
    extraConfig = lib.mkBefore ("nodelay"
      + lib.optionalString (!config.boot.epitaph.dhcpAddressCheck) "\nnoarp");
    wait = lib.mkIf static (lib.mkDefault "background");
  };
}
