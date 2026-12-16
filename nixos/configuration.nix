# The machine the `nixos` boot runs: an ext4 root, the loopback device,
# OpenSSH and nginx behind a firewall.
{ ... }:
{
  networking.hostName = "epitaph";
  networking.useDHCP = false;
  networking.firewall.allowedTCPPorts = [ 80 ];
  # There is no name server to note, and Epitaph's tmpfs lacks the access
  # control lists it shares its notes by.
  networking.resolvconf.enable = false;
  fileSystems."/" = {
    device = "/dev/vda1";
    fsType = "ext4";
  };

  # xtask boots the kernel under test: the generation carries none.
  boot.kernel.enable = false;
  boot.initrd.enable = false;
  boot.loader.grub.enable = false;

  # The early mounts and remounts can fill systemd's default window of
  # five mount events in a second before /run/wrappers can start. Allow
  # the boot burst while keeping a limit on sustained mount activity.
  systemd.managerEnvironment.SYSTEMD_DEFAULT_MOUNT_RATE_LIMIT_BURST = "32";

  services.openssh.enable = true;
  services.nginx = {
    enable = true;
    virtualHosts.localhost.locations."/".return = ''200 "served by nginx\n"'';
  };
  documentation.enable = false;
  nix.enable = false;
  system.stateVersion = "26.05";
}
