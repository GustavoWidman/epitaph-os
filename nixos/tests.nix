# What the `nixos` boot adds to the machine it tests: a user to log in as, a
# port the firewall keeps closed, and the tests, which run once the system is
# up and then switch it off.
{ config, extendModules, foreignPkgs, lib, pkgs, ... }:
let
  # The same machine with a firewall of nftables, not of iptables.
  # Checking its rules takes a Linux to run them in.
  other = extendModules {
    modules = [
      {
        networking.nftables.enable = true;
        networking.nftables.checkRuleset = false;
      }
    ];
  };
in
{
  # Exercise broker activation even on machines without logind to pull in the socket.
  services.dbus.implementation = "broker";
  systemd.sockets.dbus.wantedBy = [ "sockets.target" ];

  services.nginx.virtualHosts.hidden = {
    listen = [
      {
        addr = "0.0.0.0";
        port = 8081;
      }
    ];
    locations."/".return = ''200 "hidden\n"'';
  };
  # The programs that start it, a line each.
  environment.etc."reference-tmpfiles".source = "${pkgs.systemd}/bin/systemd-tmpfiles";
  environment.etc."firewall-nftables".text =
    lib.concatLines other.config.systemd.services.nftables.serviceConfig.ExecStart;

  # Keep the other architecture's loader and libc with its uname, off PATH.
  environment.etc."foreign/uname" = lib.mkIf (config.boot.epitaph.translator.enable or false) {
    source = "${foreignPkgs.coreutils}/bin/uname";
  };

  users.users.visitor = {
    isNormalUser = true;
    uid = 1000;
  };

  systemd.services.journal-reader = {
    requires = [ "systemd-journald.socket" ];
    after = [ "systemd-journald.socket" ];
    serviceConfig = {
      Type = "oneshot";
      DynamicUser = true;
      SupplementaryGroups = "systemd-journal";
    };
    script = ''
      journalctl --no-pager -u sshd -o cat | grep -q 'Server listening'
      echo journal-reader-ready
    '';
  };

  systemd.services.tests = {
    description = "Tests of the running system";
    wantedBy = [ "multi-user.target" ];
    after = [ "multi-user.target" ];
    unitConfig = {
      ConditionPathExists = "/tests";
      # A target comes after what it wants, unless that says otherwise.
      DefaultDependencies = false;
    };
    path = [ pkgs.attr pkgs.e2fsprogs pkgs.nftables pkgs.openssh ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "/usr/lib/epitaph/runner";
      ExecStopPost = "/run/current-system/sw/bin/systemctl poweroff";
      StandardOutput = "tty";
      TimeoutStartSec = "infinity";
    };
  };

  # A login on the serial line hangs it up first, and Linux then drops what
  # the line has yet to send, which may be a result of the tests.
  systemd.services."serial-getty@".serviceConfig.TTYVHangup = false;

  # Says when nginx takes connections, in time since the kernel started.
  systemd.services.listening = {
    wantedBy = [ "multi-user.target" ];
    wants = [ "nginx.service" ];
    after = [ "nginx.service" ];
    unitConfig.ConditionPathExists = "/tests";
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "/usr/lib/epitaph/listening 80 /run/listening";
      # It starts after nginx, so a longer wait means that nginx failed.
      TimeoutStartSec = "20s";
      RemainAfterExit = true;
    };
  };
}
