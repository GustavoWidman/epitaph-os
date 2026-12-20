{ config, lib, ... }:
{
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
}
