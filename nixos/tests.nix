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

  # Read the interpreter's descriptors and effective credentials from a
  # child. Its own shell and the tools it calls may have other files open.
  inspectImage = pkgs.writeShellScript "inspect-image" ''
    ${pkgs.coreutils}/bin/readlink /proc/$PPID/exe
    ${pkgs.coreutils}/bin/ls -1 /proc/$PPID/fd
    ${pkgs.gnugrep}/bin/grep -E '^Cap(Eff|Bnd|Amb):' /proc/$PPID/status
  '';
  imageService = name: settings: {
    serviceConfig = {
      Type = "oneshot";
      StandardOutput = "truncate:/run/program-${name}";
    } // settings;
    script = ''
      ${inspectImage}
      echo complete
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
  # Exercise the generated mkswap services on the ext4 root and on the
  # second partition that xtask makes. The server fixture supplies its own
  # swapDevices.
  swapDevices = lib.mkDefault [
    {
      device = "/var/lib/swapfile";
      size = 16;
      priority = 17;
    }
    {
      device = "/dev/vda2";
      randomEncryption.enable = true;
    }
  ];

  # nixos::unit_paths makes it.
  boot.extraSystemdUnitPaths = [ "/etc/systemd-extra/system" ];

  # Exercise broker activation even on machines without logind to pull in the socket.
  services.dbus.implementation = "broker";
  systemd.sockets.dbus.wantedBy = [ "sockets.target" ];

  # The `automount` tests start it. Its maps have names that show before a
  # visit and names that do not, one with mounts only below it, three deep, and
  # one whole path. A mount goes after a second in which nobody uses it, so a
  # test keeps a file open in each one that it looks at.
  services.autofs = {
    enable = true;
    autoMaster =
      let
        names = pkgs.writeText "auto.names" ''
          source -fstype=bind :/run/automount-source
          scratch -fstype=tmpfs,mode=0755 :tmpfs
          broken -fstype=bind :/run/automount-missing
          tree /one -fstype=bind :/run/automount-source /two -fstype=tmpfs,mode=0755 :/tmpfs /two/three -fstype=tmpfs,mode=0755 :/tmpfs /two/three/four -fstype=bind :/run/automount-source
        '';
        paths = pkgs.writeText "auto.paths" ''
          /run/automount-path -fstype=bind :/run/automount-source
        '';
      in
      ''
        /run/automount-hidden file:${names} --timeout=1 nobrowse
        /run/automount-shown file:${names} --timeout=1 browse
        /- file:${paths} --timeout=1
      '';
  };
  systemd.services.autofs.wantedBy = lib.mkForce [ ];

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
    linger = false;
  };

  # Observe each lookup without changing the stock script or its locale.
  systemd.services.linger-users = {
    path = lib.mkBefore [
      (pkgs.writeShellScriptBin "id" ''
        ${pkgs.coreutils}/bin/readlink /proc/$PPID/exe > /run/linger-parent
        printf '%s\n' "$LANG" > /run/linger-locale
        printf '%s\n' "$1" >> /run/linger-order
        exec ${pkgs.coreutils}/bin/id "$@"
      '')
    ];
  };

  systemd.services.program-order.serviceConfig = {
    Type = "oneshot";
    WorkingDirectory = "/var/lib/systemd/linger";
    ExecStart = "${pkgs.writeShellScript "linger-order" ''
      shopt -s dotglob nullglob
      printf '%s\n' * > /run/linger-expected
    ''}";
  };

  systemd.services.program-bounding = imageService "bounding" {
    CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
  };
  systemd.services.program-ambient = imageService "ambient" {
    User = "visitor";
    AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
  };
  systemd.services.program-secure = imageService "secure" {
    SecureBits = "noroot";
  };

  systemd.services.program-root = {
    serviceConfig = {
      Type = "oneshot";
      RootDirectory = "/run/program-root";
      StandardOutput = "truncate:/run/program-root-result";
    };
    script = ''
      if [ ! -e /nix/store ]; then echo isolated; fi
    '';
  };

  # A tunnel to a machine that its test makes. The test starts it too, as the
  # boot must not wait for it. The keys are of no use elsewhere.
  networking.wireguard.interfaces.wg0 = {
    ips = [ "10.90.0.1/24" ];
    listenPort = 51820;
    privateKey = "6JZcGGSVWNtxsFHkDiBFrmXWzOT8tSL8P2F9qBfTR3E=";
    peers = [
      {
        name = "other";
        publicKey = "8S0QIMqkqQ71c3HZjEtZdPRzQKbgA7wlrbiAyv4SkFM=";
        endpoint = "10.91.0.2:51820";
        allowedIPs = [ "10.90.0.2/32" "10.92.0.0/16" ];
        persistentKeepalive = 25;
      }
    ];
  };
  systemd.targets.wireguard-wg0.wantedBy = lib.mkForce [ ];

  security.pam.services.program-test.text = ''
    account required ${pkgs.linux-pam}/lib/security/pam_permit.so
    session required ${pkgs.linux-pam}/lib/security/pam_env.so conffile=${pamEnvConf} readenv=0
  '';
  systemd.services.program-pam = {
    serviceConfig = {
      Type = "oneshot";
      PAMName = "program-test";
      User = "visitor";
      StandardOutput = "truncate:/run/program-pam";
    };
    script = ''
      ${inspectImage}
      echo "$EPITAPH_PAM_ENV"
    '';
  };

  systemd.services.program-file = {
    serviceConfig = {
      Type = "oneshot";
      EnvironmentFile = "/run/program-values";
      PassEnvironment = "VALUE";
      StandardOutput = "truncate:/run/program-file";
    };
    environment.UNIT_NAME = "%n";
    script = ''
      echo "$UNIT_NAME" "$VALUE"
      ${inspectImage}
    '';
  };

  systemd.services.program-notify = {
    serviceConfig = {
      Type = "notify";
      NotifyAccess = "main";
    };
    script = ''
      ${pkgs.systemd}/bin/systemd-notify --ready --pid
      ${pkgs.coreutils}/bin/sleep 600
    '';
  };

  systemd.services.program-expansion = {
    serviceConfig.Type = "oneshot";
    script = ''
      words=$(echo "left right")
      declare -a a=($words)
      case "$words" in
        left*) printf '%s\n' "''${a[@]}" > /run/program-expanded ;;
      esac
    '';
  };

  systemd.services.program-arithmetic = {
    serviceConfig.Type = "oneshot";
    script = ''
      n=$(echo 010)
      ((n += 16#10))
      if [[ n -eq 24 ]]; then
        printf '%s\n' "$((n * 2))" > /run/program-number
      fi
    '';
  };

  systemd.services.program-pipeline = {
    serviceConfig.Type = "oneshot";
    script = ''
      set -o pipefail
      emit() { local line="$1"; echo "$line"; return 0; }
      emit one | ${pkgs.coreutils}/bin/cat | while read -r line; do
        echo "$line"
      done > /run/program-lines
      ${pkgs.coreutils}/bin/ls -1 /proc/self/fd | ${pkgs.coreutils}/bin/cat > /run/program-pipe-fds
      while IFS= read -r line; do
        ${pkgs.coreutils}/bin/ls -1 /proc/self/fd
        echo "$line"
      done < /run/program-lines > /run/program-loop-fds
    '';
  };

  environment.etc."test-flock".source = "${pkgs.util-linux}/bin/flock";
  environment.etc."test-end-logins".source = ../tests/nixos/end-logins.sh;

  # Hold a lock for the life of the service, not just of one command.
  systemd.services.program-lock = {
    serviceConfig.Type = "exec";
    script = ''
      exec {LOCK}> /run/program-lock
      ${pkgs.util-linux}/bin/flock "$LOCK"
      trap 'echo "released $?" >> /run/program-lock-log' EXIT
      readarray -t lines < <(echo one; echo two)
      echo "held ''${#lines[@]} ''${lines[1]}" > /run/program-lock-log
      ${pkgs.coreutils}/bin/sleep 600
    '';
  };

  systemd.services.program-control = {
    serviceConfig.Type = "oneshot";
    script = ''
      result=$(${pkgs.coreutils}/bin/echo captured)
      check() { [ "$1" = captured ]; }
      if ! check "$result"; then exit 2; fi
      (umask 077 && echo "$result" > /run/program-control)
      ${parentProgram} > /run/program-control-parent
    '';
  };

  security.pam.services.pam-test.text = ''
    account required ${pkgs.linux-pam}/lib/security/pam_permit.so
    session required ${pkgs.linux-pam}/lib/security/pam_env.so conffile=${pamEnvConf} readenv=0
    session required ${pkgs.linux-pam}/lib/security/pam_loginuid.so
    session required ${pkgs.linux-pam}/lib/security/pam_exec.so ${pamCloseHook}
  '';

  # The networkd test starts it, with files of its own in /run.
  systemd.network.enable = true;
  systemd.network.wait-online.enable = false;
  services.resolved.enable = false;
  systemd.services.systemd-networkd.wantedBy = lib.mkForce [ ];
  systemd.sockets.systemd-networkd.wantedBy = lib.mkForce [ ];
  systemd.sockets.systemd-networkd-varlink-metrics.wantedBy = lib.mkForce [ ];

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

  systemd.services.program-input = {
    serviceConfig.Type = "oneshot";
    script = ''
      ${pkgs.coreutils}/bin/cat < /run/program-source > /run/program-loaded
      ${pkgs.coreutils}/bin/rm /run/program-source
      ${parentProgram} > /run/program-input-parent
    '';
  };

  systemd.services.program-document = {
    serviceConfig.Type = "oneshot";
    script = ''
      value=expanded
      ${pkgs.writeShellScript "read-document" ''
        if [ -p /dev/stdin ]; then echo pipe; else echo file; fi
        exec ${pkgs.coreutils}/bin/cat
      ''} > /run/program-document <<EOF
      "$value" remains quoted
      EOF
      ${parentProgram} > /run/program-document-parent
    '';
  };

  systemd.services.program-echo = {
    serviceConfig = {
      Type = "oneshot";
      RuntimeDirectory = "program-echo";
      RemainAfterExit = true;
      UMask = "0027";
    };
    script = ''
      echo first > "$RUNTIME_DIRECTORY/result"
      echo second 3>> "$RUNTIME_DIRECTORY/result" >&3
      echo ignored > "$RUNTIME_DIRECTORY/missing/result" || :
      : > "$RUNTIME_DIRECTORY/empty"
      ${parentProgram} > /run/program-echo-parent
    '';
  };

  systemd.services.program-open-failure = {
    serviceConfig.Type = "oneshot";
    script = ''
      ${parentProgram} > /run/program-open-failure-parent
      exec ${pkgs.coreutils}/bin/touch /run/program-unexpected < /run/program-missing
    '';
  };

  systemd.services.program-write-failure = {
    serviceConfig.Type = "oneshot";
    script = ''
      ${parentProgram} > /run/program-write-failure-parent
      echo unwritable 1</dev/null
      ${pkgs.coreutils}/bin/touch /run/program-unexpected
    '';
  };

  systemd.services.program-filtered = {
    serviceConfig = {
      Type = "oneshot";
      # Bash reads its uid on startup. Only the compiled image can skip
      # that call, proving the script was replaced even after final exec.
      SystemCallFilter = [ ("~pipe2" + lib.optionalString compiled " getuid") ];
      StandardOutput = "truncate:/run/program-filtered";
    };
    script = ''
      value="filtered replacement"
      exec ${pkgs.coreutils}/bin/echo "$value"
    '';
  };

  systemd.services.program-fallback = {
    serviceConfig = {
      Type = "oneshot";
      # The interpreter needs a status pipe for a foreground command.
      SystemCallFilter = [ "~pipe2" ];
    };
    script = ''
      ${parentProgram} > /run/program-fallback-parent
      ${pkgs.coreutils}/bin/true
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

  # A login on the serial line drops what the line has yet to send, which may
  # be a result of the tests.
  systemd.services."serial-getty@".unitConfig.ConditionPathExists = "!/tests";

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
