# The options of ./default.nix and ./alone.nix, for a machine that runs Epitaph.
# See docs/installed.md.
{ lib, ... }:
{
  options.boot.epitaph = {
    package = lib.mkOption {
      type = lib.types.package;
      defaultText = lib.literalMD "the flake's package `epitaph`";
      description = ''
        The kernel, the loader and the programs of Epitaph. The flake's
        module takes them from the flake, so they are those of its commit.
      '';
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
        boot was not confirmed, which starts the system from before then: NixOS
        beside Epitaph, or the last generation that was confirmed. The service
        manager restarts it in order before that, by a third of the time and at
        most 90 seconds, which leaves a boot 210 seconds by default.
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
}
