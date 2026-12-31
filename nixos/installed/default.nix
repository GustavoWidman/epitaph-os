# Epitaph on a machine that NixOS runs: each generation gets a second system
# under Epitaph's service manager, and a boot entry for it beside its own.
# See docs/installed.md.
{ config, options, lib, pkgs, extendModules, ... }:
let
  cfg = config.boot.epitaph;
  efi = config.boot.loader.efi.efiSysMountPoint;
  root = config.fileSystems."/" or { };
  # The names of an opened LUKS device, and the devices that NixOS uses.
  volume = name: [ "/dev/mapper/${name}" "/dev/disk/by-id/dm-name-${name}" ];
  used = map (it: toString it.device) (lib.attrValues config.fileSystems ++ config.swapDevices);

  # The machine again, with its units and activation built for Epitaph. It
  # belongs to the generation, so what does not build here fails the whole
  # generation before anything on the machine changes.
  system = extendModules {
    modules = [
      ../epitaph.nix
      ./unsupported.nix
      (import ./restart.nix { inherit kernel; initrd = initramfs; })
      cfg.configuration
      packages
      inner
    ];
  };
  toplevel = system.config.system.build.toplevel;

  # Both halves have the packages of the first one, as nixpkgs takes long to
  # evaluate. A definition of nixpkgs.* that is there for one of them alone
  # gives the second its own.
  packages = inner: {
    _module.args.pkgs = lib.mkIf (definitions inner.options == definitions options)
      # Stronger than what nixpkgs defines and weaker than mkForce.
      (lib.mkOverride 90 pkgs);
  };
  definitions = { nixpkgs, ... }: lib.mapAttrs
    # Some defaults throw where another option has no value.
    (_: option:
      let found = [ option.highestPrio (map (d: d.file) option.definitionsWithLocations) ];
      in builtins.tryEval (builtins.deepSeq found found))
    (lib.filterAttrs (_: lib.isOption) nixpkgs);

  inner = { config, lib, pkgs, ... }: {
    boot.epitaph = {
      enable = lib.mkForce false;
      compiled = {
        enable = true;
        # It has work after a kernel that failed, of either half.
        keepUnits = [ "systemd-pstore.service" ];
      };
    };
    # The Linux half has these.
    boot.kernel.enable = lib.mkForce false;
    boot.initrd.enable = lib.mkForce false;
    boot.loader = {
      grub.enable = lib.mkForce false;
      systemd-boot.enable = lib.mkForce false;
      efi.canTouchEfiVariables = lib.mkForce false;
    };
    environment.systemPackages = [ status (lib.hiPrio nextKernel) ];
    boot.kernelParams =
      lib.optional (!cfg.journal) "epitaph.journal-writer=0"
      # What is on a disk in memory does not get to the next kernel, so an
      # update would need a reboot.
      ++ lib.optional config.services.zram-generator.enable "systemd.zram=0";
    system.systemBuilderCommands = ''
      ln -s ${programs config} "$out/epitaph-programs"
      ln -s ${config.hardware.firmware}/lib/firmware "$out/firmware"
    '';

    systemd.services.epitaph-confirm = {
      description = "Confirm the boot of Epitaph";
      wantedBy = [ "multi-user.target" ];
      after = [ "multi-user.target" ];
      # The boot loader's files are needed at the start and at the stop.
      unitConfig = {
        DefaultDependencies = false;
        RequiresMountsFor = [ efi "/var/lib/epitaph" ];
        ConditionKernelCommandLine = "epitaph.entry";
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      # A switch must not take this for the end of the boot.
      restartIfChanged = false;
      path = [ config.systemd.package pkgs.coreutils pkgs.gnugrep pkgs.iproute2 ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        TimeoutStartSec = "infinity";
        ExecStop = "${entries} ${efi} stop";
      };
      script = ''
        # The kernel's deadline ends this when the check never passes.
        until ${good}; do
          sleep 2
        done
        ${entries} ${efi} confirm ${toString cfg.restarts}
      '';
    };

    # The boot of each kernel has a deadline, also of one that starts under the
    # running units, where the service above has confirmed the last one.
    systemd.services.epitaph-next-kernel.unitConfig = {
      OnSuccess = "epitaph-confirm-next.service";
      OnFailure = "epitaph-confirm-next.service";
    };
    systemd.services.epitaph-confirm-next = {
      description = "Have the boot of another kernel confirmed";
      unitConfig = {
        DefaultDependencies = false;
        # It runs after refused starts as well. However many those were, the
        # kernel that starts in the end has a deadline.
        StartLimitIntervalSec = 0;
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      restartIfChanged = false;
      path = [ config.systemd.package ];
      serviceConfig.Type = "oneshot";
      script = ''
        # Without a change there is no deadline, or the service still runs.
        if [ "$(< /proc/sys/kernel/epitaph_trial)" != 0 ] &&
          systemctl is-active --quiet epitaph-confirm.service; then
          # Its stop counts as the end of the last boot.
          systemctl --no-block restart epitaph-confirm.service
        fi
      '';
    };

    # The script below starts it after a switch, as a unit hears nothing of
    # what kind of switch starts or stops it.
    systemd.services.epitaph-next-kernel-on-switch = lib.mkIf cfg.nextKernelOnSwitch {
      description = "Start the kernel of the last switch under the running services";
      unitConfig = {
        DefaultDependencies = false;
        # Each switch counts, however many there are.
        StartLimitIntervalSec = 0;
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      restartIfChanged = false;
      path = [ config.systemd.package ];
      serviceConfig = {
        Type = "exec";
        # If something is in the way, there is one more try after ten minutes.
        ExecStart = "/run/current-system/sw/bin/epitaph-next-kernel switched 600";
      };
    };

    systemd.services.epitaph-watch = lib.mkIf (cfg.patience != null) {
      description = "Restart the machine when its checks fail for long";
      wantedBy = [ "multi-user.target" ];
      after = [ "epitaph-confirm.service" ];
      unitConfig = {
        DefaultDependencies = false;
        ConditionKernelCommandLine = "epitaph.entry";
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      path = [ config.systemd.package pkgs.coreutils pkgs.gnugrep pkgs.iproute2 ];
      environment.EPITAPH_CONFIRMED = "1";
      serviceConfig = {
        Restart = "on-failure";
        RestartSec = 60;
      };
      script = ''
        # The seconds since the start of the kernel, as the date may jump.
        now() { cut -d . -f 1 /proc/uptime; }
        failing=
        while sleep ${toString (lib.min 120 (cfg.patience / 5))}; do
          start=$(now)
          # Services are down there on purpose.
          if systemctl is-active --quiet rescue.target ||
            systemctl is-active --quiet emergency.target ||
            timeout ${toString cfg.patience} ${check}; then
            failing=
            continue
          fi
          failing=''${failing:-$start}
          failed=$(($(now) - failing))
          echo "the checks have failed for $failed s"
          if [ "$failed" -ge ${toString cfg.patience} ]; then
            echo "this restarts the machine"
            : > /run/epitaph-failed
            systemctl reboot
          fi
        done
      '';
    };
  };
  check = pkgs.writeShellScript "epitaph-check" "set -eu\n${cfg.confirm}";
  # Whether a boot is good. In emergency mode multi-user.target is gone, and
  # what waited for it starts all the same.
  good = pkgs.writeShellScript "epitaph-good" ''
    systemctl is-active --quiet local-fs.target &&
      systemctl is-active --quiet multi-user.target &&
      ! systemctl is-active --quiet emergency.target &&
      ! systemctl is-active --quiet rescue.target &&
      exec ${check}
  '';
  status = pkgs.writeShellScriptBin "epitaph-installed" ''
    if [ "$*" != status ]; then
      echo "usage: epitaph-installed status" >&2
      exit 2
    fi
    exec ${entries} ${efi} status
  '';

  # The command of the generation whose services run, in place of the one that
  # belongs to the service manager, which may be of an older release until the
  # machine restarts. The link is the same in every version of Epitaph, as
  # ../next-kernel.nix wants it.
  nextKernel = pkgs.runCommandLocal "epitaph-next-kernel-command" { }
    "mkdir -p $out/bin && ln -s /run/current-system/epitaph-programs/init $out/bin/epitaph-next-kernel";

  programs = inner: pkgs.runCommandLocal "epitaph-programs" { } ''
    mkdir $out
    for program in init agenix-decrypt home-activate ${
      lib.optionalString inner.boot.epitaph.translator.enable "translator"
    }; do
      ln -s ${cfg.package}/lib/epitaph/$program $out/$program
    done
  '';

  kernel = "${cfg.package}/kernel.elf";
  initramfs = pkgs.runCommandLocal "epitaph-initramfs" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
  } ''
    python3 ${./initramfs.py} ${cfg.package}/lib/epitaph/init ${pkgs.e2fsprogs.bin}/bin/e2fsck programs
    cat ${toString microcode} programs > $out
  '';

  # What NixOS puts in front of its own initrd for the CPU.
  microcode = with system.config.hardware.cpu;
    lib.optional amd.updateMicrocode "${amd.microcodePackage}/amd-ucode.img"
    ++ lib.optional intel.updateMicrocode "${intel.microcodePackage}/intel-ucode.img";

  entries = pkgs.writeShellScript "epitaph-entries" ''
    export PATH=${lib.makeBinPath [ config.systemd.package ]}
    exec ${pkgs.python3}/bin/python3 -B ${./entries.py} "$@"
  '';

  commandLine = lib.concatStringsSep " " (
    system.config.boot.kernelParams
    ++ lib.optional (root.noCheck or false) "fsck.mode=skip"
    ++ [
      "root=${root.device}"
      "rootflags=${lib.concatStringsSep "," (lib.filter (o: !lib.hasPrefix "x-" o) root.options)}"
      "rdinit=/epitaph-root"
      "epitaph.system=${toplevel}"
      "epitaph.trial=${toString cfg.deadline}"
      "panic=5"
    ]
    ++ lib.optional (cfg.watchdog != null) "epitaph.watchdog=${toString cfg.watchdog}"
  );
  spec = pkgs.writeText "epitaph-boot.json" (builtins.toJSON {
    inherit kernel;
    loader = "${cfg.package}/loader.efi";
    initramfs = "${initramfs}";
    # For the boot menu. It is empty for a package whose name has none.
    version = lib.getVersion (builtins.unsafeDiscardStringContext (baseNameOf "${cfg.package}"));
    options = commandLine;
  });

  # On Epitaph the generation's Epitaph half takes the place of the running
  # system, and the boot loader is NixOS's as always.
  switch = pkgs.writeShellScript "switch-to-configuration" ''
    # NixOS's installer fails while this file is there, which a cut leaves.
    case "''${1-}" in
      boot | switch) ${pkgs.coreutils}/bin/rm -f ${efi}/loader/loader.tmp ;;
    esac
    if [ ! -e /proc/sys/kernel/epitaph_trial ]; then
      exec @out@/bin/switch-to-nixos "$@"
    fi
    set -e
    epitaph=@out@/epitaph/bin/switch-to-configuration
    if [ ! -x "$epitaph" ]; then
      echo "epitaph: this generation has nothing to run on Epitaph" >&2
      exit 1
    fi
    # epitaph-next-kernel holds the same lock while it changes the kernel. Only
    # root can open it.
    alone() {
      ${pkgs.coreutils}/bin/mkdir -p /run/epitaph
      mask=$(umask)
      umask 077
      exec 9>> /run/epitaph/switch.lock
      umask "$mask"
      if ! ${pkgs.util-linux}/bin/flock --nonblock 9; then
        echo "epitaph: waiting for the end of another switch or of a change of the kernel" >&2
        ${pkgs.util-linux}/bin/flock 9
      fi
    }
    # Without the lock, which a daemon that an activation starts would keep.
    run() { "$@" 9>&-; }
    case "''${1-}" in
      boot)
        alone
        run @out@/bin/switch-to-nixos boot
        ;;
      switch)
        alone
        run "$epitaph" check
        run @out@/bin/switch-to-nixos boot
        run "$epitaph" test
        ${lib.optionalString cfg.nextKernelOnSwitch ''
          # It waits until this script is over. One of the switch before this
          # one may still wait as well.
          run ${system.config.systemd.package}/bin/systemctl --no-block restart \
            epitaph-next-kernel-on-switch.service ||
            echo "epitaph: the kernel of this generation waits for the next start" >&2
        ''}
        ;;
      test)
        alone
        run "$epitaph" test
        ;;
      *)
        exec "$epitaph" "$@"
        ;;
    esac
  '';

  # What brings the network up says so to this target.
  waiters = lib.attrNames (lib.filterAttrs
    (_: s: s.enable && lib.elem "network-online.target" (s.wantedBy ++ s.requiredBy))
    config.systemd.services);
  sshd = config.services.openssh;

  # greets PORT: that sshd says its name at an address where it listens. If it
  # listens at all of them, that is one which others have for the machine. The
  # kernel accepts connections for an sshd that hangs, so to listen says little.
  greets = pkgs.writeShellScript "epitaph-greets" ''
    set -uf
    for local in $(ss -Hltn "sport = :$1" | tr -s ' ' | cut -d ' ' -f 4 | tr -d '[]'); do
      address=''${local%:*}
      # The interface is a part of link-local addresses alone.
      case $address in
        fe80:*) ;;
        *) address=''${address%\%*} ;;
      esac
      case $address in
        '*' | :: | 0.0.0.0)
          address=$(ip -o addr show scope global | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1)
          ;;
      esac
      for address in $address; do
        if timeout 10 ${pkgs.runtimeShell} -c '
          exec 3<> "/dev/tcp/$0/$1" && read -r greeting <&3 && [[ $greeting == SSH-* ]]
        ' "$address" "$1"; then
          exit 0
        fi
      done
    done
    exit 1
  '';
  sshPorts = lib.unique (
    if sshd.listenAddresses == [ ] then sshd.ports
    else lib.concatMap (a: if a.port != null then [ a.port ] else sshd.ports) sshd.listenAddresses
  );
in
{
  options.boot.epitaph = {
    enable = lib.mkEnableOption ''
      running this machine on Epitaph. NixOS stays in the boot menu, and the
      machine returns to it when Epitaph does not come up'';

    package = lib.mkOption {
      type = lib.types.package;
      defaultText = lib.literalMD "the flake's package `epitaph`";
      description = ''
        The kernel, the loader and the programs of Epitaph. The flake's
        module takes them from the flake, so they are those of its commit.
      '';
    };

    configuration = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      example = lib.literalExpression ''{ boot.epitaph.translator.enable = false; }'';
      description = "NixOS configuration for the machine on Epitaph alone.";
    };

    journal = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether Epitaph writes its journal to files, those that NixOS writes
        too. Without them its log is gone after each boot.
      '';
    };

    deadline = lib.mkOption {
      type = lib.types.ints.between 30 86400;
      default = 300;
      description = ''
        The seconds from the start of the kernel to the reset of a machine whose
        boot was not confirmed, which starts NixOS then. The service manager
        restarts it in order before that, by a third of the time and at most
        90 seconds, which leaves a boot 210 seconds by default.
      '';
    };

    watchdog = lib.mkOption {
      type = lib.types.nullOr (lib.types.ints.between 30 86400);
      default = 300;
      description = ''
        The seconds after which the machine resets once the kernel or the
        service manager hangs, from the confirmation of the boot to the end of
        a shutdown. The machine then starts as after a crash. With `null` it
        stays as it is until somebody turns it off.
      '';
    };

    restarts = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 3;
      description = ''
        How many times in a row the machine starts Epitaph again after a boot
        that was confirmed and then ended in a crash, a hang or a power cut.
        After one more it starts NixOS, so with 0 after the first. A shutdown
        in order starts the count anew. A switch gives the new entry a try
        whatever the count is.
      '';
    };

    patience = lib.mkOption {
      type = lib.types.nullOr (lib.types.ints.between 10 604800);
      default = 1800;
      description = ''
        The seconds that the commands of `boot.epitaph.confirm` may fail in a
        row after the boot was confirmed. Then the machine restarts, which
        counts like a crash. With `null` they do not run again.
      '';
    };

    nextKernelOnSwitch = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether a switch to a generation with another kernel of Epitaph also
        starts that kernel, under the running services, as
        {command}`epitaph-next-kernel start` does it. That comes some seconds
        after the switch, whose result does not depend on it. If something is
        in the way, all units are as before and the machine goes on with its
        kernel. After a second try ten minutes later
        `epitaph-next-kernel-on-switch.service` has failed then.
      '';
    };

    confirm = lib.mkOption {
      type = lib.types.lines;
      description = ''
        Shell commands that check a boot after `multi-user.target`. They run
        until they succeed, which confirms the boot. A boot in rescue or
        emergency mode is never confirmed. The module's own commands wait for
        the network and for the greeting of OpenSSH, if the configuration has
        them. A definition adds commands after those, and one with
        `lib.mkForce` replaces them.

        They go on every two minutes, or more often if `boot.epitaph.patience`
        is short, with `EPITAPH_CONFIRMED=1` in the environment. A command that
        needs another machine should succeed then, or an outage elsewhere
        restarts this one.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.boot.loader.systemd-boot.enable;
        message = "boot.epitaph.enable needs boot.loader.systemd-boot.enable.";
      }
      {
        assertion = !(config.boot.loader.systemd-boot.bootCounting.enable or false);
        message = "boot.epitaph.enable counts boots itself. Disable boot.loader.systemd-boot.bootCounting.";
      }
      {
        assertion = (config.boot.loader.systemd-boot.xbootldrMountPoint or null) == null;
        message = "boot.epitaph.enable does not support boot.loader.systemd-boot.xbootldrMountPoint.";
      }
      {
        # Its installer removes the entries over the limit before it writes the
        # new one.
        assertion =
          let limit = config.boot.loader.systemd-boot.configurationLimit;
          in limit == null || limit >= 2;
        message = "boot.epitaph.enable needs boot.loader.systemd-boot.configurationLimit to be null or at least 2, so that a switch that is cut short leaves an entry of NixOS.";
      }
      {
        assertion = lib.versionAtLeast config.systemd.package.version "260";
        message = "boot.epitaph.enable needs systemd-boot 260 or newer, which can prefer an entry while it has tries.";
      }
      {
        assertion = (root.fsType or null) == "ext4" && lib.hasPrefix "/dev/" (toString (root.device or ""));
        message = "boot.epitaph.enable needs fileSystems.\"/\" to be ext4 on a device under /dev.";
      }
    ] ++ map (name: {
      # What is on it stays closed on Epitaph. unsupported.nix refuses that of
      # a file system that Epitaph's half needs.
      assertion = lib.any (device: lib.elem device (volume name)) used;
      message = ''
        Epitaph cannot open the LUKS device ${name} of boot.initrd.luks.devices, and no file system or swap of this machine says that it is on /dev/mapper/${name}. If it holds nothing that Epitaph needs, name what is on it by that path in fileSystems or swapDevices.'';
    }) (lib.attrNames config.boot.initrd.luks.devices);

    boot.epitaph.confirm = lib.mkBefore (''
      systemctl start network-online.target
      # A lease that ran out takes the default route along.
      if [ -n "$(ip route show default)$(ip -6 route show default)" ]; then
        : > /run/epitaph-routed
      elif [ -e /run/epitaph-routed ]; then
        exit 1
      fi
    '' + lib.concatMapStrings (name: ''
      if systemctl is-failed --quiet ${name}.service; then exit 1; fi
    '') waiters + lib.optionalString sshd.enable (
      lib.concatMapStrings (port: "${greets} ${toString port}\n") sshPorts
    ));

    environment.systemPackages = [ status ];
    systemd.services.epitaph-seen = {
      description = "Have a failed boot of Epitaph return to this NixOS";
      wantedBy = [ "multi-user.target" ];
      after = [ "multi-user.target" ];
      unitConfig = {
        DefaultDependencies = false;
        RequiresMountsFor = [ efi "/var/lib/epitaph" ];
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      restartIfChanged = false;
      path = [ config.systemd.package pkgs.coreutils pkgs.gnugrep pkgs.iproute2 ];
      # No job of the start of NixOS waits for it.
      serviceConfig.Type = "exec";
      script = ''
        until ${good}; do
          sleep 10
        done
        ${entries} ${efi} seen
      '';
    };

    # A switch to a generation without this module stops it. A shutdown does
    # not: the service is in conflict with none and requires no mount.
    systemd.services.epitaph-left = {
      description = "Take back the start of Epitaph when a switch leaves it";
      wantedBy = [ "multi-user.target" ];
      unitConfig.DefaultDependencies = false;
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${pkgs.coreutils}/bin/true";
        ExecStop = "${entries} ${efi} left";
      };
    };

    boot.loader.systemd-boot.extraInstallCommands = lib.mkAfter ''
      ${entries} ${efi} install "$1"
    '';

    system.systemBuilderCommands = ''
      ln -s ${toplevel} "$out/epitaph"
      ln -s ${spec} "$out/epitaph-boot.json"
    '';
    system.activatableSystemBuilderCommands = lib.mkAfter ''
      mv "$out/bin/switch-to-configuration" "$out/bin/switch-to-nixos"
      substitute ${switch} "$out/bin/switch-to-configuration" --subst-var out
      chmod +x "$out/bin/switch-to-configuration"
    '';
  };
}
