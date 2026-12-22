# The generations of the `nixos-installed` boot, a machine with systemd-boot.
# `plain` is NixOS alone, `one` and `two` have Epitaph beside it. Epitaph
# fails in each of the others in a way of its own, while NixOS starts from all
# of them. The boots are in crates/xtask/src/test/installed.rs.
{
  target,
  # What `cargo xtask package` makes.
  package,
  # The directory of an `initrd` for Linux that mounts the root.
  initrd,
}:
let
  epitaph = builtins.getFlake "git+file://${toString ../..}";
  host = epitaph.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  machine = name: more: (epitaph.lib.nixos {
    system = builtins.currentSystem;
    inherit target;
    modules = [ ../../nixos/installed ../../nixos/register.nix base report more {
      environment.etc."test-generation".text = name;
    } ];
  }).config.system.build.toplevel;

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
      options = [ "umask=0077" ];
    };

    networking.hostName = "installed";
    networking.useDHCP = false;
    services.openssh.enable = true;
    documentation.enable = false;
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
      serviceConfig.Type = "oneshot";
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
        ${pkgs.runtimeShell} ${./installed.sh} 2>&1 | tee /dev/console
        exit "''${PIPESTATUS[0]}"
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
      serviceConfig.Type = "exec";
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
    boot.epitaph.enable = true;
    # It comes after the module's own checks.
    boot.epitaph.confirm = "touch /run/host-check";
  };
in
rec {
  systems = host.linkFarm "nixos-installed" {
    plain = machine "plain" { };
    one = machine "one" installed;
    two = machine "two" installed;

    # The service manager ends as soon as it starts.
    exits = machine "exits" ({ lib, pkgs, ... }: {
      imports = [ installed ];
      boot.epitaph.configuration.system.systemBuilderCommands = lib.mkAfter ''
        ln -sfn ${pkgs.runCommandLocal "exiting-programs" { } ''
          mkdir "$out"
          ln -s ${pkgs.writeShellScript "init" "exit 0"} "$out/init"
        ''} "$out/epitaph-programs"
      '';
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

    # multi-user.target never comes.
    waits = machine "waits" ({ lib, pkgs, ... }: {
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
    });
  };

  # NixOS evaluates and Epitaph's half does not.
  unusable = machine "unusable" {
    imports = [ installed ];
    boot.epitaph.configuration.assertions = [
      { assertion = false; message = "Epitaph's half is unusable"; }
    ];
  };
}
