# Has a machine run Epitaph from its own disk. NixOS's installer for systemd-boot,
# its boot counting and its limit on generations do here what they do with Linux.
# See docs/installed.md.
{ config, options, lib, pkgs, ... }:
let
  cfg = config.boot.epitaph;
  inherit (config.hardware) cpu;
  root = config.fileSystems."/" or { };
  loader = config.boot.loader.systemd-boot;
  efi = config.boot.loader.efi.efiSysMountPoint;
  trial = "/proc/sys/kernel/epitaph_trial";

  # systemd-boot sets it to the path of the entry that it has taken a try from,
  # so it is not there if the entry has no count.
  counted = "/sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

  # Loader and kernel in one file, as Linux has its EFI stub.
  kernel = "${cfg.package}/kernel";
  initrd = pkgs.runCommandLocal "epitaph-initramfs" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
  } ''
    python3 ${./initramfs.py} ${cfg.package}/lib/epitaph/init ${pkgs.e2fsprogs.bin}/bin/e2fsck programs
    cat ${toString microcode} programs > $out
  '';
  # What NixOS puts in front of its own initrd for the CPU.
  microcode =
    lib.optional cpu.amd.updateMicrocode "${cpu.amd.microcodePackage}/amd-ucode.img"
    ++ lib.optional cpu.intel.updateMicrocode "${cpu.intel.microcodePackage}/intel-ucode.img";

  programs = pkgs.runCommandLocal "epitaph-programs" { } ''
    mkdir $out
    for program in init agenix-decrypt home-activate ${
      lib.optionalString cfg.translator.enable "translator"
    }; do
      ln -s ${cfg.package}/lib/epitaph/$program $out/$program
    done
  '';
  # The command of the generation whose services run, in place of the one that
  # belongs to the service manager, which may be of an older release until the
  # machine restarts. The link is the same in every version of Epitaph, as
  # ../next-kernel.nix wants it.
  nextKernel = pkgs.runCommandLocal "epitaph-next-kernel-command" { }
    "mkdir -p $out/bin && ln -s /run/current-system/epitaph-programs/init $out/bin/epitaph-next-kernel";

  # What brings the network up says so to this target.
  waiters = lib.attrNames (lib.filterAttrs
    (_: s: s.enable && lib.elem "network-online.target" (s.wantedBy ++ s.requiredBy))
    config.systemd.services);
  sshd = config.services.openssh;
  # Where sshd listens, as Bash names it.
  listens = lib.concatMap
    (it: map (port: "${if it.addr == null then "localhost" else lib.replaceStrings [ "[" "]" ] [ "" "" ] it.addr}/${toString port}")
      (if it.port == null then sshd.ports else [ it.port ]))
    (if sshd.listenAddresses == [ ] then [{ addr = null; port = null; }] else sshd.listenAddresses);
  check = pkgs.writeShellScript "epitaph-check" "set -eu\n${cfg.confirm}";
in
{
  imports = [ ../epitaph.nix ./unsupported.nix ];

  options.boot.epitaph = {
    package = lib.mkOption {
      type = lib.types.package;
      defaultText = lib.literalMD "the flake's package `epitaph`";
      description = ''
        The kernel, the loader and the programs of Epitaph. The flake's
        module takes them from the flake, so they are those of its commit.
      '';
    };

    deadline = lib.mkOption {
      type = lib.types.ints.between 30 86400;
      default = 300;
      description = ''
        The seconds from the start of the kernel to the reset of a machine whose
        boot was not confirmed. The boot loader then starts the generation from
        before. The service manager restarts the machine in order before that,
        by a third of the time and at most 90 seconds, which leaves a boot 210
        seconds by default.
      '';
    };

    confirm = lib.mkOption {
      type = lib.types.lines;
      description = ''
        Shell commands that check the first boot of a generation after
        `multi-user.target`. They run until they succeed, which confirms the
        boot. The module's own commands wait for the network and for the
        greeting of OpenSSH, if the configuration has them. A definition adds
        commands after those, and one with `lib.mkForce` replaces them.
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
  };

  config = {
    assertions = [
      {
        assertion = loader.enable;
        message = "Epitaph needs boot.loader.systemd-boot.enable.";
      }
      {
        assertion = loader.xbootldrMountPoint == null;
        message = "Epitaph does not support boot.loader.systemd-boot.xbootldrMountPoint.";
      }
      {
        assertion = loader.configurationLimit == null || loader.configurationLimit >= 2;
        message = "Epitaph needs boot.loader.systemd-boot.configurationLimit to be null or at least 2, so that there is a generation to return to.";
      }
      {
        assertion = (root.fsType or null) == "ext4" && lib.hasPrefix "/dev/" (toString (root.device or ""));
        message = "Epitaph needs fileSystems.\"/\" to be ext4 on a device under /dev.";
      }
    ];

    boot.epitaph.compiled = {
      enable = true;
      # It has work after a kernel that failed.
      keepUnits = [ "systemd-pstore.service" ];
    };
    boot.epitaph.confirm = lib.mkBefore (''
      systemctl start network-online.target
    '' + lib.concatMapStrings (name: ''
      if systemctl is-failed --quiet ${name}.service; then exit 1; fi
    '') waiters + lib.optionalString sshd.enable ''
      # The kernel accepts connections for an sshd that hangs, so to connect
      # says little.
      timeout 10 ${pkgs.runtimeShell} -c '
        for place; do
          exec 3<> "/dev/tcp/$place" && read -r greeting <&3 && [[ $greeting == SSH-* ]] && exit
        done
        exit 1
      ' sshd ${lib.escapeShellArgs listens}
    '');

    boot.kernel.enable = lib.mkForce false;
    boot.initrd.enable = lib.mkForce false;
    # They are for the initrd of NixOS.
    boot.initrd.secrets = lib.mkForce { };
    boot.kernelParams = lib.optional (root.noCheck or false) "fsck.mode=skip" ++ [
      "root=${root.device}"
      "rootflags=${lib.concatStringsSep "," (lib.filter (o: !lib.hasPrefix "x-" o) root.options)}"
      "epitaph.trial=${toString cfg.deadline}"
      "epitaph.watchdog=300"
      "panic=5"
    ];
    # Without `boot.kernel` and `boot.initrd` NixOS names neither here, and takes
    # the kernel for a Linux.
    boot.bootspec.writer = options.boot.bootspec.writer.default + "\n" + ''
      ${lib.getExe pkgs.buildPackages.jq} --argjson epitaph ${lib.escapeShellArg (builtins.toJSON {
        inherit kernel;
        initrd = "${initrd}";
        inherit (config.boot) kernelParams;
        label = with config.system.nixos; "${distroName} ${codeName} ${label} (Epitaph ${
          lib.getVersion (builtins.unsafeDiscardStringContext (baseNameOf "${cfg.package}"))
        })";
      })} '."org.nixos.bootspec.v1" += $epitaph' "$out/boot.json" > boot.json
      mv boot.json "$out/boot.json"
    '';
    boot.loader.systemd-boot = {
      bootCounting = {
        enable = lib.mkDefault true;
        tries = lib.mkDefault 1;
      };
      # The Linux that installs the first generation is there to return to for
      # good. With a count its entry would have no try left after one boot, as
      # nothing in that system takes the count away.
      extraInstallCommands = ''
        if [ ! -e ${trial} ]; then
          system=$(${pkgs.coreutils}/bin/readlink /run/booted-system)
          for entry in ${efi}/loader/entries/nixos-*+*.conf; do
            if ${lib.getExe pkgs.gnugrep} -qs "^options init=$system/init " "$entry"; then
              ${pkgs.coreutils}/bin/mv "$entry" "''${entry%+*}.conf"
            fi
          done
        fi
      '';
    };

    environment.systemPackages = [ (lib.hiPrio nextKernel) ];
    # By `kernel`, `initrd` and `kernel-modules` NixOS's tools tell whether the
    # machine has to restart. Epitaph has no modules, so what looks for some finds
    # what it finds without the link.
    system.systemBuilderCommands = ''
      ln -s ${programs} "$out/epitaph-programs"
      ln -s ${config.hardware.firmware}/lib/firmware "$out/firmware"
      ln -s ${kernel} "$out/kernel"
      ln -s ${initrd} "$out/initrd"
      ln -s ${pkgs.emptyDirectory} "$out/kernel-modules"
    '';
    system.preSwitchChecks.epitaph = ''
      case "''${2-}" in
        switch | test)
          if [ ! -e ${trial} ]; then
            echo "This generation runs on Epitaph and the machine runs Linux, so it takes a restart."
            echo "The machine runs on as before. Run 'nixos-rebuild boot' in place of '$2', or the action"
            echo "'boot' of the tool that deploys this machine, and then restart it."
            exit 1
          fi
          ;;
      esac
    '';

    # Only a boot with a count leads back to another generation, and another
    # kernel under the running units to its own entry. A reset of any other would
    # start the same again, for as long as somebody repairs it in rescue mode.
    systemd.services.epitaph-no-trial = {
      description = "End the deadline of a boot that has nothing to return to";
      wantedBy = [ "sysinit.target" "emergency.target" ];
      unitConfig = {
        DefaultDependencies = false;
        ConditionPathExists = [ "!${counted}" trial ];
        ConditionKernelCommandLine = "!epitaph.kexec";
      };
      restartIfChanged = false;
      serviceConfig.Type = "oneshot";
      script = "echo 0 > ${trial}";
    };
    # Each kernel has a deadline, also one that starts under the running units.
    systemd.services.epitaph-confirm = {
      description = "Confirm the boot of Epitaph";
      wantedBy = [ "multi-user.target" ];
      requiredBy = [ "boot-complete.target" ];
      after = [ "multi-user.target" ];
      conflicts = [ "shutdown.target" ];
      before = [ "boot-complete.target" "shutdown.target" ];
      unitConfig = {
        DefaultDependencies = false;
        # However often a change of the kernel was refused, the kernel that
        # starts in the end is confirmed.
        StartLimitIntervalSec = 0;
      };
      restartIfChanged = false;
      path = [ config.systemd.package pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        # The kernel's deadline ends this when the check never passes.
        TimeoutStartSec = "infinity";
      };
      script = ''
        # Switches and refused changes of the kernel start this as well.
        [ "$(< ${trial})" != 0 ] || exit 0
        # In emergency mode multi-user.target is gone, and what waited for it
        # starts all the same.
        until systemctl is-active --quiet local-fs.target &&
          systemctl is-active --quiet multi-user.target &&
          ! systemctl is-active --quiet emergency.target &&
          ! systemctl is-active --quiet rescue.target &&
          ${check}; do
          sleep 2
        done
        echo 0 > ${trial}
      '';
    };
    systemd.services.epitaph-next-kernel.unitConfig = {
      OnSuccess = "epitaph-confirm.service";
      OnFailure = "epitaph-confirm.service";
    };
    # Has systemd-boot start this generation from here on. The variable stands
    # in for systemd's generator.
    systemd.services.systemd-bless-boot = {
      wantedBy = [ "basic.target" ];
      unitConfig.ConditionPathExists = counted;
      environment.SYSTEMD_ESP_PATH = efi;
    };

    # NixOS starts the units of this list at the end of a switch. This one then
    # waits until the switch is over.
    system.activationScripts.epitaph-next-kernel = lib.mkIf cfg.nextKernelOnSwitch ''
      if [ "''${NIXOS_ACTION-}" = switch ]; then
        echo epitaph-next-kernel-on-switch.service >> /run/nixos/activation-restart-list
      fi
    '';
    systemd.services.epitaph-next-kernel-on-switch = lib.mkIf cfg.nextKernelOnSwitch {
      description = "Start the kernel of the last switch under the running services";
      unitConfig = {
        DefaultDependencies = false;
        # Each switch counts, however many there are.
        StartLimitIntervalSec = 0;
      };
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      path = [ config.systemd.package ];
      serviceConfig = {
        Type = "exec";
        # If something is in the way, there is one more try after ten minutes.
        ExecStart = "/run/current-system/sw/bin/epitaph-next-kernel switched 600";
      };
    };
  };
}
