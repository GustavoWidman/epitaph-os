# The machine of docs/assets/session.py.
{ pkgs, ... }:
{
  system.stateVersion = "26.05";
  networking.hostName = "epitaph";
  services.getty.autologinUser = "root";
  users.motd = "";
  environment.systemPackages = [ pkgs.fastfetch ];
  virtualisation.podman.enable = true;
  nix.enable = false;
  # The machine has no partition of a boot loader to keep a seed on.
  systemd.services.systemd-boot-random-seed.enable = false;
}
