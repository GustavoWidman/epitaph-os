# A listener independent of network-pre.target can be reachable before
# the firewall service finishes. Probe it from inside the start script.
{ extendModules, lib, pkgs, ... }:
let
  policy = module: (extendModules {
    modules = [ { networking.nftables.enable = false; } module ];
  }).config.boot.epitaph;
  narrow = policy { boot.epitaph.barriers = "narrow"; };
in
{
  assertions = [
    {
      assertion = !narrow.compiled.stage2 && narrow.barriers == "narrow";
      message = "The iptables service must respect an explicit barrier policy.";
    }
    {
      assertion = lib.all (module: (policy module).compiled.stage2) [
        { networking.firewall.package = pkgs.iptables-legacy; }
        { systemd.services.firewall.serviceConfig.ExecReload = lib.mkForce "/bin/false"; }
        { boot.epitaph.compiled.strict = true; }
      ];
      message = "Only the stock nft-backed iptables service can use mixed activation.";
    }
  ];

  systemd.sockets.early = {
    wantedBy = [ "sysinit.target" ];
    before = [ "firewall.service" ];
    unitConfig.DefaultDependencies = false;
    socketConfig.ListenStream = [ "0.0.0.0:9123" "[::]:9124" "0.0.0.0:9125" ];
  };
  systemd.services.early.serviceConfig.ExecStart = "${pkgs.coreutils}/bin/sleep infinity";

  networking.firewall = {
    extraPackages = [ pkgs.ipset pkgs.nftables ];
    logRefusedConnections = false;
    extraCommands = ''
      nft list table inet epitaph-fallback
      if ! test -e /run/early-checked; then
        /bin/sh /etc/test-iptables early
        touch /run/early-checked
      fi
      if test -e /run/fail-firewall; then exit 1; fi

      iptables -A nixos-fw -i wire -s 10.92.0.2 -p tcp --dport 9123 -j ACCEPT
      ipset create peers hash:net,iface family inet6 timeout 180 -exist
      ipset add peers 2001:db8:92::/64,wire -exist
      ip6tables -A nixos-fw -p tcp --dport 9124 -m set --match-set peers src,src -j ACCEPT
      ip46tables -A OUTPUT -p tcp -m owner --uid-owner visitor -m conntrack --ctdir ORIGINAL \
        -m multiport --dports 9122:9124,9126 -j REJECT --reject-with tcp-reset
    '';
    extraStopCommands = ''
      if test -e /run/check-reload; then nft list table inet epitaph-fallback; fi
      ip46tables -D OUTPUT -p tcp -m owner --uid-owner visitor -m conntrack --ctdir ORIGINAL \
        -m multiport --dports 9122:9124,9126 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    '';
  };
  environment.etc."test-iptables".source = ../tests/nixos/iptables.sh;
  systemd.services.tests.after = [ "network-pre.target" ];
}
