# Boots a configuration under Epitaph's service manager, which the image
# carries at a fixed path beside the store. Everything else, the activation
# and the unit files included, is what NixOS makes of the configuration.
{ config, lib, pkgs, ... }:
let
  manager = "/usr/lib/epitaph/init";

  tools = [
    "halt"
    "journalctl"
    "poweroff"
    "reboot"
    "systemctl"
    "systemd-notify"
    "systemd-tmpfiles"
  ];

  # systemd with the manager in place of the programs that only talk to
  # systemd as the first process. Its unit files and settings, under
  # `example`, name the package they are in.
  systemd = pkgs.runCommandLocal "systemd-without-manager" { } ''
    mkdir -p $out/bin
    for entry in ${pkgs.systemd}/{*,bin/*}; do
      [ "$entry" = ${pkgs.systemd}/bin ] || ln -s $entry $out/''${entry#${pkgs.systemd}/}
    done
    for tool in ${toString tools}; do
      ln -sf ${manager} $out/bin/$tool
    done

    rm $out/example
    cp -r ${pkgs.systemd}/example $out/example
    chmod -R u+w $out/example
    grep -rl ${pkgs.systemd} $out/example | while read -r file; do
      substituteInPlace $file --replace-fail ${pkgs.systemd} $out
    done
  '';
in
{
  imports = [ ./without-bus.nix ];

  options.boot.epitaph.translator.enable = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Whether to include the translator for programs of the other architecture.";
  };

  config = {
    # The image builder supplies the translator beside the manager. Only
    # the choice to include it belongs to the NixOS generation.
    system.systemBuilderCommands = lib.mkIf config.boot.epitaph.translator.enable ''
      touch "$out/epitaph-translator"
    '';

    nix.settings = lib.mkIf config.boot.epitaph.translator.enable {
      extra-platforms = [
        (if pkgs.stdenv.hostPlatform.isAarch64 then "x86_64-linux" else "aarch64-linux")
      ];
      # Even small wrappers such as Helix's need a foreign builder when
      # nixpkgs prefers to build them locally. Use the cache for them too.
      always-allow-substitutes = lib.mkDefault true;
    };

    # xtask supplies the registration separately because it includes the
    # generation itself. Populate the store before the daemon can start.
    systemd.services.register-nix-paths = lib.mkIf config.nix.enable {
      description = "Register Nix store paths";
      unitConfig = {
        DefaultDependencies = false;
        ConditionPathExists = "/nix-path-registration";
      };
      requiredBy = [ "sysinit.target" ];
      before = [ "sysinit.target" "nix-daemon.socket" "nix-daemon.service" ];
      after = [ "local-fs.target" "systemd-tmpfiles-setup.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        ${lib.getExe' config.nix.package.out "nix-store"} --load-db < /nix-path-registration
        rm /nix-path-registration
      '';
    };

    # Journal directories supplied by the caller use systemd's disk format.
    environment.etc."epitaph/journalctl".source = "${pkgs.systemd}/bin/journalctl";

    boot.systemdExecutable = manager;
    # With the attributes by which modules ask what systemd was built with.
    systemd.package = pkgs.systemd // {
      inherit (systemd) drvPath outPath type;
      out = systemd;
      outputs = [ "out" ];
    };
  };
}
