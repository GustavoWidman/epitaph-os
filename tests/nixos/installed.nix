# The generations of the `nixos-installed` and `nixos-secure-boot` boots, a
# machine with systemd-boot and one that surtr takes over, which are `systems`
# and `secureBoot`.
# `plain` is NixOS on Linux, and the others run on Epitaph. No boot of `hangs` and
# `rejected` is ever confirmed, and `two` has another release of Epitaph. The
# boots are in crates/xtask/src/test/installed.rs.
{
  target,
  # What `cargo xtask package` makes.
  package,
  # The same with a kernel of other bytes.
  release,
  # The directory of an `initrd` for Linux that mounts the root.
  initrd,
}:
let
  epitaph = builtins.getFlake "git+file://${toString ../..}";
  host = epitaph.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  generation = modules: name: more: (epitaph.lib.nixos {
    system = builtins.currentSystem;
    inherit target;
    modules = modules ++ [ ../../nixos/register.nix base report more {
      environment.etc."test-generation".text = name;
    } ];
  }).config.system.build.toplevel;
  machine = generation [ ../../nixos/installed {
    boot.epitaph = {
      package = builtins.storePath package;
      deadline = 900;
    };
    zramSwap.enable = true;
  } ];

  base = { config, lib, pkgs, ... }: {
    boot.loader.systemd-boot.enable = true;
    boot.loader.efi.canTouchEfiVariables = true;
    boot.loader.timeout = 0;
    boot.kernelPackages = pkgs.linuxPackages_latest;
    boot.kernelParams = [
      (if pkgs.stdenv.hostPlatform.isAarch64 then "console=ttyAMA0" else "console=ttyS0,115200")
      "systemd.tty.term.console=dumb"
    ];
    # The usual ones need a builder of the target's.
    system.build.initialRamdisk = lib.mkForce (builtins.storePath initrd);
    system.modulesTree = lib.mkForce [ ];

    fileSystems."/" = {
      device = "/dev/disk/by-label/epitaph-root";
      fsType = "ext4";
    };
    fileSystems."/boot" = {
      device = "/dev/disk/by-label/EPITAPHESP";
      fsType = "vfat";
      # An emulated machine beside others takes longer to find its disks than
      # the 90 seconds that systemd gives them.
      options = [ "umask=0077" "x-systemd.device-timeout=900" ];
    };

    networking.hostName = "installed";
    networking.usePredictableInterfaceNames = false;
    networking.useDHCP = true;
    services.openssh.enable = true;
    # The host asks for the greeting several times a second.
    services.openssh.settings.PerSourcePenalties = false;
    services.nginx.enable = true;
    documentation.enable = false;
    # The steps start it. The machine cannot build, so the generation is there.
    system.autoUpgrade = {
      enable = true;
      allowReboot = true;
      dates = "2100-01-01";
    };
    system.build.nixos-rebuild = lib.mkForce (pkgs.writeShellScriptBin "nixos-rebuild" ''
      set -e
      echo "$1" >> /run/upgraded
      system=$(readlink "/var/lib/installed-test/systems/$(cat /run/upgrade)")
      [ "$1" != boot ] || nix-env -p /nix/var/nix/profiles/system --set "$system"
      "$system/bin/switch-to-configuration" "$1"
    '');
    system.stateVersion = "26.05";

    systemd.services.installed-test = {
      description = "Run the next step of the test";
      wantedBy = [ "multi-user.target" ];
      after = [ "multi-user.target" "epitaph-confirm.service" ];
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      unitConfig.DefaultDependencies = false;
      # The test itself switches.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        StandardOutput = "journal+console";
      };
      path = [
        config.nix.package.out
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.iproute2
        pkgs.util-linux
        "/run/current-system/sw"
      ];
      script = ''
        exec ${pkgs.runtimeShell} ${./installed.sh}
      '';
    };
  };
  # Says what a boot waits for if the step has not started in time.
  report = { pkgs, ... }: {
    systemd.services.installed-report = {
      wantedBy = [ "sysinit.target" ];
      unitConfig.DefaultDependencies = false;
      conflicts = [ "shutdown.target" ];
      before = [ "shutdown.target" ];
      restartIfChanged = false;
      # It counts as up from then on, also for a step that takes longer.
      serviceConfig = { Type = "exec"; RemainAfterExit = true; };
      path = [ "/run/current-system/sw" pkgs.coreutils ];
      script = ''
        sleep 60
        [ -e /run/installed-test ] || {
          systemctl list-jobs --no-pager || :
          systemctl --failed --no-pager || :
          systemctl status --no-pager epitaph-confirm multi-user.target || :
          journalctl --no-pager -b -n 80 || :
        } > /dev/console 2>&1
      '';
    };
  };
  # The module of surtr with the program of its release, which nothing has to
  # compile.
  surtr = { pkgs, ... }: {
    imports = [
      (import "${builtins.storePath (builtins.getEnv "EPITAPH_SURTR_SOURCE")}/nix/modules/nixos.nix" { self = null; })
    ];
    boot.loader.surtr = {
      enable = true;
      secureBoot.enable = true;
      package = pkgs.runCommandLocal "surtr" {
        version = "release";
        meta = { homepage = ""; license = [ ]; };
      } "install -D ${builtins.storePath (builtins.getEnv "EPITAPH_SURTR_X64")} $out/share/surtr/surtrx64.efi";
    };
  };
  # It comes after the module's own checks.
  checked.boot.epitaph.confirm = "touch /run/host-check";
in
rec {
  systems = host.linkFarm "nixos-installed" {
    plain = generation [ ] "plain" { };
    # Its service manager does nothing.
    hangs = machine "hangs" ({ lib, pkgs, ... }: {
      boot.epitaph.deadline = lib.mkForce 30;
      system.systemBuilderCommands = lib.mkAfter ''
        ln -sfn ${pkgs.runCommandLocal "other-programs" { } ''
          mkdir "$out"
          ln -s ${pkgs.writeShellScript "init" "while :; do :; done"} "$out/init"
        ''} "$out/epitaph-programs"
      '';
    });
    one = machine "one" checked;
    # A switch to it starts its kernel.
    two = machine "two" ({ lib, ... }: {
      imports = [ checked ];
      boot.epitaph.package = lib.mkForce (builtins.storePath release);
      boot.epitaph.nextKernelOnSwitch = true;
    });
    rejected = machine "rejected" ({ lib, ... }: {
      boot.epitaph = { confirm = "false"; deadline = lib.mkForce 30; };
    });
  };

  # `unsigned` is the machine before it has keys, and `newer` has another release
  # of Epitaph than `signed`.
  secureBoot = host.linkFarm "nixos-secure-boot" {
    unsigned = machine "unsigned" ({ config, lib, pkgs, ... }: {
      environment.systemPackages = [ pkgs.sbctl ];
      # For its first entry, which xtask writes.
      system.systemBuilderCommands = ''
        echo ${lib.escapeShellArg (toString config.boot.kernelParams)} > "$out/kernel-params"
      '';
    });
    signed = machine "signed" surtr;
    newer = machine "newer" ({ lib, ... }: {
      imports = [ surtr ];
      boot.epitaph.package = lib.mkForce (builtins.storePath release);
    });
  };

  # There would be no generation to return to.
  limited = machine "limited" { boot.loader.systemd-boot.configurationLimit = 1; };
  # LUKS devices that NixOS's initrd opens.
  luks-needed = machine "luks-needed" {
    boot.initrd.luks.devices.data.device = "/dev/sdb";
    fileSystems."/data" = { device = "/dev/mapper/data"; fsType = "ext4"; };
  };
  # Nothing says what is on it, which may be the root.
  luks-unnamed = machine "luks-unnamed" { boot.initrd.luks.devices.data.device = "/dev/sdb"; };

  # The machines of which the module says something else than it should.
  unsupported = import ./unsupported.nix {
    eval = modules: epitaph.lib.nixos {
      system = builtins.currentSystem;
      inherit target modules;
    };
  };
}
