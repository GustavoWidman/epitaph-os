# The generations of the `nixos-installed` boots, a machine with systemd-boot.
# `plain` is NixOS alone. `one`, `two`, `follows` and `overtakes` have Epitaph
# beside it. Epitaph fails in each of the others in a way of its own, while NixOS
# starts from all of them. `newer`, `overtakes`, `brief` and `hangs` have another
# release of Epitaph. `alone`, `swapped` and `rejected` have Epitaph and no Linux.
# The boots are in crates/xtask/src/test/installed.rs.
{
  target,
  # What `cargo xtask package` makes.
  package,
  # The same with a kernel and a loader of other bytes.
  release,
  # The directory of an `initrd` for Linux that mounts the root.
  initrd,
}:
let
  epitaph = builtins.getFlake "git+file://${toString ../..}";
  host = epitaph.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  generation = module: name: more: (epitaph.lib.nixos {
    system = builtins.currentSystem;
    inherit target;
    modules = [ module ../../nixos/register.nix base report more {
      environment.etc."test-generation".text = name;
    } ];
  }).config.system.build.toplevel;
  machine = generation ../../nixos/installed;
  alone = name: more: generation ../../nixos/installed/alone.nix name {
    imports = [ more ];
    zramSwap.enable = true;
  };

  base = { config, lib, pkgs, ... }: {
    boot.epitaph = {
      package = builtins.storePath package;
      deadline = 900;
    };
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
        config.programs.ssh.package
        pkgs.coreutils
        pkgs.diffutils
        pkgs.gnugrep
        pkgs.iproute2
        pkgs.iptables
        pkgs.nftables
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
  installed = {
    imports = [ checked ];
    boot.epitaph.enable = true;
    # The Linux of the test has no zram.
    boot.epitaph.configuration.zramSwap.enable = true;
  };
  # It comes after the module's own checks. The steps hold a boot back with
  # either of the files.
  checked.boot.epitaph.confirm = ''
    touch /run/host-check
    [ ! -e /run/hold ]
    [ ! -e /var/lib/installed-test/hold ]
  '';
  follows = {
    imports = [ installed ];
    boot.epitaph.nextKernelOnSwitch = true;
  };
  other = { lib, ... }: { boot.epitaph.package = lib.mkForce (builtins.storePath release); };
  # Has the script stand in for the service manager.
  init = pkgs: script: ''
    ln -sfn ${pkgs.runCommandLocal "other-programs" { } ''
      mkdir "$out"
      ln -s ${pkgs.writeShellScript "init" script} "$out/init"
    ''} "$out/epitaph-programs"
  '';
  # multi-user.target never comes.
  waits = { lib, pkgs, ... }: {
    imports = [ installed ];
    boot.epitaph.deadline = lib.mkForce 30;
    boot.epitaph.configuration.systemd.services.forever = {
      requiredBy = [ "multi-user.target" ];
      before = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        TimeoutStartSec = "infinity";
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
      };
    };
  };
in
rec {
  systems = host.linkFarm "nixos-installed" {
    plain = machine "plain" { };
    one = machine "one" installed;
    two = machine "two" { imports = [ installed ]; boot.epitaph = { watchdog = null; patience = 15; }; };
    # The first hang after a confirmation leads to NixOS.
    strict = machine "strict" { imports = [ installed ]; boot.epitaph = { watchdog = 30; restarts = 0; }; };
    newer = machine "newer" { imports = [ installed other ]; };
    # A switch to either starts its kernel. Each has one of its own.
    follows = machine "follows" follows;
    overtakes = machine "overtakes" { imports = [ follows other ]; };
    # Its boot has to be confirmed within 40 seconds, or the service manager
    # restarts the machine.
    brief = machine "brief" ({ lib, ... }: {
      imports = [ installed other ];
      boot.epitaph.deadline = lib.mkForce 60;
    });

    # The service manager ends as soon as it starts.
    exits = machine "exits" ({ lib, pkgs, ... }: {
      imports = [ installed ];
      boot.epitaph.configuration.system.systemBuilderCommands = lib.mkAfter (init pkgs "exit 0");
    });

    panics = machine "panics" {
      imports = [ installed ];
      boot.epitaph.configuration.systemd.services.panic = {
        requiredBy = [ "multi-user.target" ];
        before = [ "multi-user.target" ];
        serviceConfig.Type = "oneshot";
        script = "echo c > /proc/sysrq-trigger";
      };
    };

    waits = machine "waits" waits;
    # A filesystem that the machine needs is not there, which ends in emergency
    # mode. No check of the configuration's own notices.
    unmounted = machine "unmounted" ({ lib, ... }: {
      boot.epitaph = {
        enable = true;
        confirm = lib.mkForce "true";
        deadline = lib.mkForce 40;
        configuration.fileSystems."/data" = {
          device = "/dev/disk/by-label/absent";
          fsType = "ext4";
          options = [ "x-systemd.device-timeout=3s" ];
        };
      };
    });
    hangs = machine "hangs" ({ lib, pkgs, ... }: {
      imports = [ installed other ];
      boot.epitaph.deadline = lib.mkForce 30;
      boot.epitaph.configuration.system.systemBuilderCommands = lib.mkAfter (init pkgs "while :; do :; done");
    });

    alone = alone "alone" checked;
    # A switch to it starts its kernel.
    swapped = alone "swapped" {
      imports = [ checked other ];
      boot.epitaph.nextKernelOnSwitch = true;
    };
    rejected = alone "rejected" ({ lib, ... }: {
      boot.epitaph = { confirm = "false"; deadline = lib.mkForce 30; };
    });
  };

  # A switch would have no entry of NixOS for a moment.
  limited = machine "limited" {
    imports = [ installed ];
    boot.loader.systemd-boot.configurationLimit = 1;
  };

  # LUKS devices that NixOS's initrd opens. Epitaph starts without one of which
  # it needs nothing.
  volume = more: {
    imports = [ installed more ];
    boot.initrd.luks.devices.data.device = "/dev/sdb";
  };
  mapped = options: {
    fileSystems."/data" = { inherit options; device = "/dev/mapper/data"; fsType = "ext4"; };
  };
  luks = map (more: (machine "luks" (volume more)).outPath) [
    (mapped [ "nofail" ])
    # Epitaph has no such filesystem and leaves it out.
    ({ lib, ... }: {
      fileSystems."/data" = { device = "/dev/disk/by-id/dm-name-data"; fsType = "xfs"; };
      boot.epitaph.configuration.fileSystems."/data".enable = lib.mkForce false;
    })
    {
      swapDevices = [ { device = "/dev/mapper/data"; } ];
      boot.epitaph.configuration = { lib, ... }: { swapDevices = lib.mkForce [ ]; };
    }
  ];
  luks-needed = machine "luks-needed" (volume (mapped [ "defaults" ]));
  # Nothing says what is on it, which may be the root.
  luks-unnamed = machine "luks-unnamed" (volume { });

  # Evaluates if both halves of a machine have one set of packages, and if
  # Epitaph's has another one with an overlay of its own.
  packages = map (own: (import "${epitaph.inputs.nixpkgs}/nixos/lib/eval-config.nix" {
    system = null;
    modules = [ ../../nixos/installed base installed {
      # The other generations get packages that this host can build.
      nixpkgs.hostPlatform = target;
      nixpkgs.overlays = [ (_: _: { ofMachine = true; }) ];
      boot.epitaph.configuration = { lib, options, pkgs, ... }: {
        nixpkgs.overlays = lib.mkIf own [ (_: _: { ofEpitaph = true; }) ];
        assertions = [
          {
            assertion = own ==
              ((lib.modules.mergeAttrDefinitionsWithPrio options._module.args).pkgs.highestPrio
                == lib.modules.defaultOverridePriority);
            message = "nixpkgs is evaluated ${if own then "once" else "twice"}";
          }
          {
            assertion = pkgs ? ofMachine && pkgs ? ofEpitaph == own;
            message = "the packages lack an overlay or have one too many";
          }
        ];
      };
    } ];
  }).config.system.build.toplevel.drvPath) [ false true ];

  # Evaluates if the service that confirms a boot gets the number of restarts.
  restarts = map ({ expected, set }: (machine "restarts" {
    imports = [ installed ];
    boot.epitaph = set // {
      configuration = { config, lib, ... }: {
        assertions = [ {
          assertion = lib.hasSuffix " confirm ${toString expected}\n"
            config.systemd.services.epitaph-confirm.script;
          message = "the service does not confirm with ${toString expected} restarts";
        } ];
      };
    };
  }).drvPath) [
    { expected = 0; set.restarts = 0; }
    { expected = 1; set.restarts = 1; }
    { expected = 3; set = { }; }
  ];

  # The machines of which the module says something else than it should.
  unsupported = import ./unsupported.nix {
    eval = modules: epitaph.lib.nixos {
      system = builtins.currentSystem;
      inherit target modules;
    };
  };

  # NixOS evaluates and Epitaph's half does not.
  unusable = machine "unusable" {
    imports = [ installed ];
    boot.epitaph.configuration.assertions = [
      { assertion = false; message = "Epitaph's half is unusable"; }
    ];
  };
}
