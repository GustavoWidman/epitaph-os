# Suppress upstream fragments before NixOS copies their wants links. Each
# group includes the listeners and the services they can start.
{ config, lib, options, pkgs, ... }:
let
  cfg = config.boot.epitaph.compiled;
  inherit (config) boot systemd;
  varlink = name: [ "systemd-${name}.socket" "systemd-${name}@.service" ];

  # PID 1 resolves these names even without a fragment. Keep the flush
  # service, which moves the writer to persistent storage.
  provided = [
    "systemd-journald.service"
    "systemd-journald@.service"
    "systemd-journald-sync@.service"
    "systemd-journald.socket"
    "systemd-journald@.socket"
    "systemd-journald-dev-log.socket"
    "systemd-journald-audit.socket"
    "systemd-journald-varlink@.socket"
    "systemd-journalctl.socket"
    "systemd-journal-catalog-update.service"
  ];

  # The upstream default advertises the package's capabilities, even
  # when the machine has no TPM. Respect an explicit request as well.
  explicitTpm = options.systemd.tpm2.enable.highestPrio < (lib.mkOptionDefault null).priority;
  tpm = config.security.tpm2.enable || systemd.tpm2.pcrphases.enable
    || (explicitTpm && systemd.tpm2.enable);
  prompts = boot.initrd.luks.devices != { } || config.environment.etc ? crypttab
    || boot.plymouth.enable || (boot.supportedFilesystems.zfs or false);
  bootLoader = boot.loader.systemd-boot.enable || boot.loader.efi.canTouchEfiVariables;
  update = lib.any (s: s.unitConfig ? ConditionNeedsUpdate || s.unitConfig ? AssertNeedsUpdate)
    (lib.attrValues systemd.services);

  # Keep each activation family intact even if only the template or the
  # path is named. NixOS already gates coredump, oomd and timesyncd.
  omitUnless = enabled: units:
    lib.optionals (!enabled && lib.intersectLists cfg.keepUnits units == [ ]) units;
  removed = lib.concatLists [
    (omitUnless false (provided ++ [ "systemd-journalctl@.service" ]))
    (omitUnless false [ "systemd-machine-id-commit.service" ])
    (omitUnless false (varlink "factory-reset" ++ [
      "factory-reset.target"
      "systemd-factory-reset-request.service"
      "systemd-factory-reset-reboot.service"
    ]))
    (omitUnless tpm (varlink "pcrextend" ++ varlink "pcrlock" ++ [
      "tpm2.target"
      "systemd-tpm2-setup-early.service"
      "systemd-tpm2-setup.service"
      "systemd-tpm2-clear.service"
      "systemd-pcrlogin@.service"
    ]))
    (omitUnless prompts (varlink "ask-password" ++ varlink "mute-console" ++ [
      "systemd-ask-password-console.path"
      "systemd-ask-password-console.service"
      "systemd-ask-password-wall.path"
      "systemd-ask-password-wall.service"
    ]))
    (omitUnless bootLoader (varlink "bootctl" ++ [
      "systemd-boot-random-seed.service"
      "systemd-bless-boot.service"
    ]))
    (omitUnless config.services.udev.enable [
      "systemd-udev-trigger.service"
      "systemd-udevd.service"
      "systemd-udevd-kernel.socket"
      "systemd-udevd-control.socket"
      "systemd-udevd-varlink.socket"
    ])
    (omitUnless boot.kernel.enable [ "kmod-static-nodes.service" ])
    (omitUnless (boot.kernel.enable || bootLoader) [ "systemd-pstore.service" ])
    (omitUnless (bootLoader || boot.resumeDevice != "" || boot.initrd.enable)
      [ "systemd-hibernate-clear.service" ])
    (omitUnless (systemd.repart.enable || boot.initrd.systemd.repart.enable) (varlink "repart"))
    (omitUnless update [ "systemd-update-done.service" ])
  ];

  check = pkgs.runCommandLocal "check-compiled-units" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
    policy = builtins.toJSON {
      removed = lib.subtractLists provided removed;
      inherit (cfg) keepUnits;
      # NixOS drops overrides of suppressed units too. Check for declared
      # dependencies there before they disappear from the final tree.
      overrides = lib.mapAttrs (name: unit: "${unit.unit}/${name}")
        (lib.filterAttrs (name: _: lib.elem name removed) systemd.units);
    };
  } ''
    python3 ${./check-units.py} ${config.system.build.etc}/etc/systemd/system "$policy"
    touch "$out"
  '';
in
{
  options.boot.epitaph.compiled.keepUnits = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [ ];
    example = [ "systemd-repart.socket" ];
    description = "Upstream system units to retain with their activation partners in compiled generations.";
  };

  config = lib.mkIf cfg.enable {
    systemd.suppressedSystemUnits = removed;
    system.checks = [ check ];
  };
}
