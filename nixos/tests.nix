# What the `nixos` boot adds to the machine it tests: a user to log in as, a
# port the firewall keeps closed, and the tests, which run once the system is
# up and then switch it off.
{ config, extendModules, foreignPkgs, lib, pkgs, ... }:
let
  # Exercise both backends regardless of which one protected the boot.
  compiled = config.boot.epitaph.compiled.enable or false;
  nativeFirewall = compiled && config.networking.nftables.enable;
  iptables = extendModules {
    modules = [ { boot.epitaph.compiled.enable = lib.mkForce false; } ];
  };
  other = extendModules {
    modules = [
      {
        networking.nftables.enable = true;
        networking.nftables.checkRuleset = false;
      }
    ];
  };

  # Distinguish a folded wrapper from an unnoticed fallback to Bash.
  parentProgram = pkgs.writeShellScript "parent-program" ''
    ${pkgs.coreutils}/bin/ls -1 /proc/$PPID/fd > /run/program-fds
    exec ${pkgs.coreutils}/bin/readlink /proc/$PPID/exe
  '';

  # Run the same checks in an explicit Bash pre-command and in the unit
  # script. The latter can be interpreted by the service child.
  accessScript = lib.concatMapStrings (op: ''
    if test -${op} /run/program-mode; then
      ${pkgs.coreutils}/bin/printf ${op}
    else
      ${pkgs.coreutils}/bin/printf '%s' -
    fi
  '') [ "r" "w" "x" ] + ''
    ${pkgs.coreutils}/bin/echo
  '';
  accessService = user: {
    serviceConfig = {
      Type = "oneshot";
      User = user;
      StandardOutput = "append:/run/program-access-${user}";
      ExecStartPre = "${pkgs.writeShellScript "bash-access" accessScript}";
    };
    script = accessScript;
  };

  interruptService = mode:
    let
      command = pkgs.writeShellScript "interrupt-${mode}" ''
        ${lib.optionalString (mode == "handled") "trap 'exit 0' INT"}
        kill -INT "$PPID"
        kill -INT "$$"
        exit 1
      '';
    in
    {
      serviceConfig.Type = "oneshot";
      script = ''
        if test -d /run; then
          ${command}
        fi
        ${pkgs.coreutils}/bin/touch /run/program-${mode}
      '';
    };

  pamEnvConf = pkgs.writeText "pam-test-env.conf" ''
    EPITAPH_PAM_ENV DEFAULT=from-pam-env
  '';

  pamCloseHook = pkgs.writeShellScript "pam-test-close" ''
    if [ "$PAM_TYPE" = "close_session" ]; then
      printf 'closed %s %s %s\n' "$PAM_SERVICE" "$PAM_USER" "$(${pkgs.coreutils}/bin/id -u)" >> /tmp/pam-test-closed
    fi
  '';

  pamServiceScript = pkgs.writeShellScript "pam-test-service" ''
    printf 'pid=%s uid=%s user=%s pam_env=%s\n' \
      "$$" "$(${pkgs.coreutils}/bin/id -u)" "''${USER:-}" "''${EPITAPH_PAM_ENV:-}" \
      > /tmp/pam-test-started.tmp
    ${pkgs.coreutils}/bin/mv /tmp/pam-test-started.tmp /tmp/pam-test-started
    exec -a sleep ${pkgs.coreutils}/bin/sleep 600
  '';

  pamStopScript = pkgs.writeShellScript "pam-test-stop" ''
    kill -TERM "$MAINPID" 2>/dev/null || true
    while kill -0 "$MAINPID" 2>/dev/null; do
      ${pkgs.coreutils}/bin/sleep 0.01
    done
  '';
in
{
  # Exercise the generated mkswap service on the ext4 root. The server
  # fixture supplies its own swapDevices.
  swapDevices = lib.mkDefault [
    {
      device = "/var/lib/swapfile";
      size = 16;
      priority = 17;
    }
  ];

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
  environment.etc."firewall-nftables" = lib.mkIf (!compiled || nativeFirewall) {
    text = lib.concatLines (if compiled then config else other.config).systemd.services.nftables.serviceConfig.ExecStart;
  };
  # Only the fallback test disk carries a matching file. Its deliberately
  # conflicting commands are added after the ordinary ruleset check.
  networking.nftables.extraDeletions = lib.mkIf nativeFirewall ''
    include "/etc/test-firewall-*.nft"
  '';
  # Install the iptables unit for the test to start by hand, with no
  # sysinit.target.wants link on the compiled disk.
  systemd.units."firewall.service" = lib.mkIf nativeFirewall {
    inherit (iptables.config.systemd.units."firewall.service") text;
  };

  # Keep the other architecture's loader and libc with its uname, off PATH.
  environment.etc."foreign/uname" = lib.mkIf (config.boot.epitaph.translator.enable or false) {
    source = "${foreignPkgs.coreutils}/bin/uname";
  };

  users.users.visitor = {
    isNormalUser = true;
    uid = 1000;
  };

  security.pam.services.pam-test.text = ''
    account required ${pkgs.linux-pam}/lib/security/pam_permit.so
    session required ${pkgs.linux-pam}/lib/security/pam_env.so conffile=${pamEnvConf} readenv=0
    session required ${pkgs.linux-pam}/lib/security/pam_loginuid.so
    session required ${pkgs.linux-pam}/lib/security/pam_exec.so ${pamCloseHook}
  '';

  systemd.services.pam-test = {
    description = "PAM session test service";
    serviceConfig = {
      Type = "exec";
      User = "visitor";
      PAMName = "pam-test";
      NoNewPrivileges = true;
      SystemCallFilter = [ "@system-service" ];
      CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
      ProtectSystem = "strict";
      ReadWritePaths = [ "/tmp" ];
      ExecStart = "${pamServiceScript}";
      ExecStop = "+${pamStopScript}";
    };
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

  systemd.services.program-access-root = accessService "root";
  systemd.services.program-access-visitor = accessService "visitor";
  systemd.services.program-handled = interruptService "handled";
  systemd.services.program-interrupted = interruptService "interrupted";

  systemd.services.program-once = {
    serviceConfig = {
      Type = "oneshot";
      StandardOutput = "append:/run/program-parents";
      NoNewPrivileges = true;
    };
    script = ''
      if [ ! -e /run/program-once/marker ]; then
        ${pkgs.coreutils}/bin/mkdir /run/program-once
        ${parentProgram}
        ${pkgs.coreutils}/bin/touch /run/program-once/marker
      fi
    '';
  };

  systemd.services.program-env = {
    environment.INHERITED = "original";
    serviceConfig = {
      Type = "oneshot";
      StandardOutput = "truncate:/run/program-env";
    };
    script = ''
      local_name="two words"
      INHERITED="changed $local_name"
      exec ${pkgs.coreutils}/bin/env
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
