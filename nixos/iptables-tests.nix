# A listener independent of network-pre.target can be reachable before
# the firewall service finishes. Probe it from inside the start script.
{ extendModules, lib, modulesPath, pkgs, ... }:
let
  policy = module: (extendModules {
    modules = [ { networking.nftables.enable = false; } module ];
  }).config.boot.epitaph;
  narrow = policy { boot.epitaph.barriers = "narrow"; };

  # The start and stop scripts of the stock service with some settings.
  scripts = settings:
    let
      service = (import "${modulesPath}/../lib/eval-config.nix" {
        system = null;
        modules = [
          { nixpkgs.pkgs = pkgs; networking.nftables.enable = false; }
          settings
        ];
      }).config.systemd.services.firewall.serviceConfig;
      script = command: lib.head (lib.splitString " " (lib.removePrefix "@" command));
    in
    [ (script service.ExecStart) (script service.ExecStop) ];
  firewalls = lib.mapAttrs (_: scripts) {
    plain = { };
    # Two extra commands which end a batch, with one that has no program.
    commands.networking.firewall = {
      checkReversePath = "loose";
      rejectPackets = true;
      pingLimit = "--limit 1/minute --limit-burst 5";
      extraCommands = ''
        ipset create peers hash:net -exist
        ip46tables -A nixos-fw -m addrtype --dst-type MULTICAST -j RETURN
        iptables -A nixos-fw -m set --match-set peers src -j nixos-fw-accept
        nft list tables
      '';
      extraStopCommands = "iptables -D FORWARD -j nixos-fw 2>/dev/null || true";
    };
    ports.networking.firewall = {
      checkReversePath = false;
      logRefusedPackets = true;
      logRefusedUnicastsOnly = false;
      logReversePathDrops = true;
      allowPing = false;
      allowedTCPPorts = [ 22 80 443 ];
      allowedTCPPortRanges = [ { from = 6000; to = 6010; } ];
      allowedUDPPorts = [ 53 ];
      trustedInterfaces = [ "wg+" ];
      interfaces.wire = {
        allowedTCPPorts = [ 8080 ];
        allowedUDPPortRanges = [ { from = 60000; to = 61000; } ];
      };
    };
    router.networking = {
      firewall = {
        filterForward = false;
        logReversePathDrops = true;
      };
      nat = {
        enable = true;
        enableIPv6 = true;
        externalInterface = "wire";
        internalInterfaces = [ "wg0" ];
        internalIPs = [ "10.92.0.0/24" ];
        forwardPorts = [
          { sourcePort = 8080; destination = "10.92.0.2:80"; proto = "tcp"; }
          { sourcePort = "5000:5010"; destination = "10.92.0.3:5000-5010"; proto = "udp"; }
          { sourcePort = 443; destination = "10.92.0.2:443"; loopbackIPs = [ "192.0.2.1" ]; }
        ];
        dmzHost = "10.92.0.4";
      };
    };
  };
  batches = pkgs.runCommandLocal "iptables-scripts" {
    nativeBuildInputs = with pkgs.buildPackages; [ python3 shfmt ];
    firewalls = builtins.toJSON firewalls;
  } ''
    ${lib.concatMapStrings (name: ''
      cp ${./. + "/${name}.py"} ${name}.py
    '') (import ./script-modules.nix ++ [ "iptables_cases" ])}
    python3 iptables_cases.py "$out" ${pkgs.runtimeShell} \
      ${lib.concatStringsSep ":" [ pkgs.iptables pkgs.ipset pkgs.nftables pkgs.coreutils ]} \
      "$firewalls" 1 40
  '';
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
  # The service manager applies the rules of this script in one batch.
  systemd.services.iptables-batch = {
    path = [ pkgs.iptables ];
    serviceConfig = {
      Type = "oneshot";
      PrivateNetwork = true;
      ExecStart = "@${pkgs.writeTextFile {
        name = "iptables-batch";
        executable = true;
        destination = "/bin/iptables-batch";
        text = ''
          #! ${pkgs.runtimeShell} -e
          before=$(${pkgs.runtimeShell} -c 'echo $$')
          for port in ${toString (lib.range 1 40)}; do
            iptables -A INPUT -p tcp --dport "$port" -j ACCEPT
          done
          after=$(${pkgs.runtimeShell} -c 'echo $$')
          echo $((after - before)) $(iptables -S INPUT | grep -c dport) >/run/iptables-batch
        '';
      }}/bin/iptables-batch iptables-batch";
    };
  };
  environment.etc."test-iptables".source = ../tests/nixos/iptables.sh;
  environment.etc."test-iptables-batches".source = ../tests/nixos/iptables-batches.sh;
  environment.etc."iptables-scripts".source = batches;
  systemd.services.tests.after = [ "network-pre.target" ];
}
