# Epitaph on a machine that NixOS runs: each generation gets a second system
# under Epitaph's service manager, and a boot entry for it beside its own.
# ./alone.nix is for a machine without NixOS's kernel. See docs/installed.md.
{ config, options, lib, pkgs, extendModules, ... }:
let
  cfg = config.boot.epitaph;
  common = import ./common.nix { inherit config lib pkgs; };
  efi = config.boot.loader.efi.efiSysMountPoint;

  # The machine again, with its units and activation built for Epitaph. It
  # belongs to the generation, so what does not build here fails the whole
  # generation before anything on the machine changes.
  system = extendModules {
    modules = [
      (import ./system.nix { inherit cfg common kernel; initrd = initramfs; })
      ./restart.nix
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

  inner = { lib, ... }: {
    boot.epitaph.enable = lib.mkForce false;
    # The Linux half has the boot loader.
    boot.loader = {
      grub.enable = lib.mkForce false;
      systemd-boot.enable = lib.mkForce false;
      efi.canTouchEfiVariables = lib.mkForce false;
    };
    environment.systemPackages = [ status ];

    systemd.services.epitaph-confirm = {
      # The boot loader's files are needed at the start and at the stop.
      unitConfig = {
        RequiresMountsFor = [ efi "/var/lib/epitaph" ];
        ConditionKernelCommandLine = "epitaph.entry";
      };
      serviceConfig.ExecStop = "${entries} ${efi} stop";
      script = ''
        # The kernel's deadline ends this when the check never passes.
        until ${common.good}; do
          sleep 2
        done
        ${entries} ${efi} confirm ${toString cfg.restarts}
      '';
    };
    systemd.services.epitaph-watch = lib.mkIf (cfg.patience != null) {
      unitConfig.ConditionKernelCommandLine = "epitaph.entry";
    };
  };
  status = pkgs.writeShellScriptBin "epitaph-installed" ''
    if [ "$*" != status ]; then
      echo "usage: epitaph-installed status" >&2
      exit 2
    fi
    exec ${entries} ${efi} status
  '';

  kernel = "${cfg.package}/kernel.elf";
  initramfs = common.initramfs system.config;

  entries = pkgs.writeShellScript "epitaph-entries" ''
    export PATH=${lib.makeBinPath [ config.systemd.package ]}
    exec ${pkgs.python3}/bin/python3 -B ${./entries.py} "$@"
  '';

  spec = pkgs.writeText "epitaph-boot.json" (builtins.toJSON {
    inherit kernel;
    inherit (common) version;
    loader = "${cfg.package}/loader.efi";
    initramfs = "${initramfs}";
    options = lib.concatStringsSep " " (
      system.config.boot.kernelParams
      ++ common.rootParams
      ++ [ "rdinit=/epitaph-root" "epitaph.system=${toplevel}" ]
      ++ common.trialParams
    );
  });

  # On Epitaph the generation's Epitaph half takes the place of the running
  # system, and the boot loader is NixOS's as always.
  switch = pkgs.writeShellScript "switch-to-configuration" ''
    ${common.removeCut}
    if [ ! -e /proc/sys/kernel/epitaph_trial ]; then
      exec @out@/bin/switch-to-nixos "$@"
    fi
    set -e
    epitaph=@out@/epitaph/bin/switch-to-configuration
    if [ ! -x "$epitaph" ]; then
      echo "epitaph: this generation has nothing to run on Epitaph" >&2
      exit 1
    fi
    ${common.switchFunctions system.config}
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
        follow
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
in
{
  imports = [ ./options.nix ];

  options.boot.epitaph = {
    enable = lib.mkEnableOption ''
      running this machine on Epitaph. NixOS stays in the boot menu, and the
      machine returns to it when Epitaph does not come up'';

    configuration = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
      example = lib.literalExpression ''{ boot.epitaph.translator.enable = false; }'';
      description = "NixOS configuration for the machine on Epitaph alone.";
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
  };

  config = lib.mkIf cfg.enable {
    assertions = common.assertions ++ [
      {
        assertion = !(config.boot.loader.systemd-boot.bootCounting.enable or false);
        message = "boot.epitaph.enable counts boots itself. Disable boot.loader.systemd-boot.bootCounting.";
      }
      {
        # Its installer removes the entries over the limit before it writes the
        # new one.
        assertion =
          let limit = config.boot.loader.systemd-boot.configurationLimit;
          in limit == null || limit >= 2;
        message = "boot.epitaph.enable needs boot.loader.systemd-boot.configurationLimit to be null or at least 2, so that a switch that is cut short leaves an entry of NixOS.";
      }
    ];

    boot.epitaph.confirm = common.confirm;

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
      path = common.tools config;
      # No job of the start of NixOS waits for it.
      serviceConfig.Type = "exec";
      script = ''
        until ${common.good}; do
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
