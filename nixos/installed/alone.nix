# A machine whose generations run Epitaph and nothing else. NixOS's own installer
# for systemd-boot, its boot counting and its limit on generations do here what
# they do with Linux. ./default.nix is for a machine that keeps NixOS's kernel
# beside Epitaph. See docs/installed.md.
{ config, options, lib, pkgs, ... }:
let
  cfg = config.boot.epitaph;
  common = import ./common.nix { inherit config lib pkgs; };
  efi = config.boot.loader.efi.efiSysMountPoint;
  grep = lib.getExe pkgs.gnugrep;

  # Loader and kernel in one file, as Linux has its EFI stub.
  kernel = "${cfg.package}/kernel";
  initrd = common.initramfs config;

  # systemd-boot sets it to the path of the entry that it has taken a try from,
  # so it is not there if the entry has no count, or if the firmware cannot
  # rename files.
  counted = "/sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

  # NixOS's script, under the lock of `epitaph-next-kernel`.
  switch = pkgs.writeShellScript "switch-to-configuration" ''
    ${common.removeCut}
    if [ ! -e /proc/sys/kernel/epitaph_trial ]; then
      exec @out@/bin/switch-to-nixos "$@"
    fi
    set -e
    ${common.switchFunctions config}
    case "''${1-}" in
      boot | switch | test) alone ;;
    esac
    run @out@/bin/switch-to-nixos "$@"
    [ "''${1-}" != switch ] || follow
  '';
in
{
  imports = [
    ./options.nix
    (import ./system.nix { inherit cfg common kernel initrd; })
  ];

  config = {
    assertions = common.assertions ++ [
      {
        assertion = options.boot.loader.systemd-boot ? bootCounting;
        message = "Epitaph needs a release of NixOS that has boot.loader.systemd-boot.bootCounting.";
      }
      {
        assertion =
          let limit = config.boot.loader.systemd-boot.configurationLimit;
          in limit == null || limit >= 2;
        message = "Epitaph needs boot.loader.systemd-boot.configurationLimit to be null or at least 2, so that there is a generation to return to.";
      }
    ];

    boot.epitaph.confirm = common.confirm;

    boot.loader.systemd-boot = lib.optionalAttrs (options.boot.loader.systemd-boot ? bootCounting) {
      bootCounting = {
        enable = lib.mkDefault true;
        tries = lib.mkDefault 1;
      };
    } // {
      extraInstallCommands = lib.mkAfter ''
        # What ./default.nix leaves of its own.
        ${pkgs.coreutils}/bin/rm -rf ${efi}/EFI/epitaph ${efi}/loader/entries/epitaph-*.conf \
          /var/lib/epitaph /nix/var/nix/gcroots/epitaph-nixos
        # The entry of a generation that failed stays as it is.
        for entry in ${efi}/loader/entries/nixos-*+0*.conf; do
          if ${grep} -qs "^options init=$1/init " "$entry"; then
            name=''${entry##*/}
            echo "epitaph: no boot of this generation was confirmed and its entry has no try left," \
              "so the next start is that of another one. This starts it once more:" \
              "bootctl set-oneshot ''${name%+*}.conf" >&2
          fi
        done
      '';
    };

    boot.kernelParams = common.rootParams ++ common.trialParams;
    # They are for the initrd of NixOS.
    boot.initrd.secrets = lib.mkForce { };
    # Without `boot.kernel` and `boot.initrd` NixOS names neither here, and takes
    # the kernel for a Linux.
    boot.bootspec.writer = options.boot.bootspec.writer.default + "\n" + ''
      ${lib.getExe pkgs.buildPackages.jq} --argjson epitaph ${lib.escapeShellArg (builtins.toJSON {
        inherit kernel;
        initrd = "${initrd}";
        inherit (config.boot) kernelParams;
        label = with config.system.nixos; "${distroName} ${codeName} ${label} (Epitaph ${common.version})";
      })} '."org.nixos.bootspec.v1" += $epitaph' "$out/boot.json" > boot.json
      mv boot.json "$out/boot.json"
    '';

    system.preSwitchChecks.epitaph = ''
      case "''${2-}" in
        switch | test)
          if [ ! -e /proc/sys/kernel/epitaph_trial ]; then
            echo "The units of this generation are for Epitaph, and the machine runs Linux."
            echo "Install it with 'nixos-rebuild boot' and restart."
            exit 1
          fi
          ;;
      esac
    '';
    # After ../epitaph.nix has changed the script.
    system.systemBuilderCommands = lib.mkIf config.system.switch.enable (lib.mkOrder 1600 ''
      mv "$out/bin/switch-to-configuration" "$out/bin/switch-to-nixos"
      substitute ${switch} "$out/bin/switch-to-configuration" --subst-var out
      chmod +x "$out/bin/switch-to-configuration"
    '');

    systemd.services.epitaph-confirm = {
      requiredBy = [ "boot-complete.target" ];
      before = [ "boot-complete.target" ];
      unitConfig.RequiresMountsFor = [ efi ];
      script = ''
        ready=${common.up}
        # Only a boot with a count leads back to another generation, and another
        # kernel under the running units to its own entry. A reset of any other
        # would repeat for as long as the network is down.
        if [ -e ${counted} ] || grep -qw epitaph.kexec /proc/cmdline; then
          ready=${common.good}
        elif grep -qs "^options init=$(readlink /run/booted-system)/init " \
          ${efi}/loader/entries/nixos-*+[1-9]*.conf; then
          echo "<4>The firmware did not lower the count of this boot's entry." \
            "If this generation fails, the machine starts it again and again."
        fi
        until $ready; do
          sleep 2
        done
        echo 0 > /proc/sys/kernel/epitaph_trial
      '';
    };

    # Has systemd-boot start this generation from here on. The variable stands
    # in for systemd's generator, and the option is that of an entry that
    # ./default.nix made, which is gone once this is switched to.
    systemd.services.systemd-bless-boot = {
      wantedBy = [ "basic.target" ];
      unitConfig = {
        ConditionPathExists = counted;
        ConditionKernelCommandLine = "!epitaph.entry";
      };
      environment.SYSTEMD_ESP_PATH = efi;
    };
  };
}
