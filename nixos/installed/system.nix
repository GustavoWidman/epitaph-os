# The system of an installed machine on Epitaph: a half of each generation with
# ./default.nix, and all of it with ./alone.nix.
{
  # The options of the machine, and what ./common.nix makes of them.
  cfg, common,
  # The kernel of the generation as the boot loader gets it, and its initrd.
  kernel, initrd,
}:
{ config, lib, pkgs, ... }:
let
  # The command of the generation whose services run, in place of the one that
  # belongs to the service manager, which may be of an older release until the
  # machine restarts. The link is the same in every version of Epitaph, as
  # ../next-kernel.nix wants it.
  nextKernel = pkgs.runCommandLocal "epitaph-next-kernel-command" { }
    "mkdir -p $out/bin && ln -s /run/current-system/epitaph-programs/init $out/bin/epitaph-next-kernel";

  programs = pkgs.runCommandLocal "epitaph-programs" { } ''
    mkdir $out
    for program in init agenix-decrypt home-activate ${
      lib.optionalString config.boot.epitaph.translator.enable "translator"
    }; do
      ln -s ${cfg.package}/lib/epitaph/$program $out/$program
    done
  '';
in
{
  imports = [ ../epitaph.nix ./unsupported.nix ];

  boot.epitaph.compiled = {
    enable = true;
    # It has work after a kernel that failed.
    keepUnits = [ "systemd-pstore.service" ];
  };
  boot.kernel.enable = lib.mkForce false;
  boot.initrd.enable = lib.mkForce false;
  environment.systemPackages = [ (lib.hiPrio nextKernel) ];
  boot.kernelParams = lib.optional (!cfg.journal) "epitaph.journal-writer=0";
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

  systemd.services.epitaph-confirm = {
    description = "Confirm the boot of Epitaph";
    wantedBy = [ "multi-user.target" ];
    after = [ "multi-user.target" ];
    unitConfig.DefaultDependencies = false;
    conflicts = [ "shutdown.target" ];
    before = [ "shutdown.target" ];
    # A switch must not take this for the end of the boot.
    restartIfChanged = false;
    path = common.tools config;
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      # The kernel's deadline ends this when the check never passes.
      TimeoutStartSec = "infinity";
    };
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

  # The machine's `switch-to-configuration` starts it after a switch, as a unit
  # hears nothing of what kind of switch starts or stops it.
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
    unitConfig.DefaultDependencies = false;
    conflicts = [ "shutdown.target" ];
    before = [ "shutdown.target" ];
    path = common.tools config;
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
          timeout ${toString cfg.patience} ${common.check}; then
          failing=
          continue
        fi
        failing=''${failing:-$start}
        failed=$(($(now) - failing))
        echo "the checks have failed for $failed s"
        if [ "$failed" -ge ${toString cfg.patience} ]; then
          echo "this restarts the machine"
          # The shutdown is as good as a crash.
          : > /run/epitaph-failed
          systemctl reboot
        fi
      done
    '';
  };
}
