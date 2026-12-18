# The host reads the module files in place, including imports outside the flake.
{ target, modules, network }:
let
  # Keep the disk images and cargo outputs out of the flake source.
  epitaph = builtins.getFlake "git+file://${toString ../.}";
  files = builtins.filter builtins.isString (builtins.split "\n" modules);
  disk = { lib, ... }: {
    # The firmware disk supplies the kernel and initramfs. The latter finds
    # the root by label on whichever device QEMU attaches it to.
    boot.kernel.enable = false;
    boot.initrd.enable = false;
    boot.loader.grub.enable = false;
    fileSystems."/" = {
      device = lib.mkDefault "/dev/disk/by-label/epitaph-root";
      fsType = "ext4";
    };

    # Without a network card there is no lease to wait for at boot.
    networking.useDHCP = lib.mkIf (!network) (lib.mkDefault false);

    # QEMU's private link has one client and a fixed lease. Start DHCP
    # immediately and skip the ARP probes for a conflicting address.
    networking.dhcpcd.extraConfig = lib.mkIf network (lib.mkDefault ''
      nodelay
      noarp
    '');

    # The manual needs a target builder.
    documentation.enable = lib.mkDefault false;
  };
in
(epitaph.lib.nixos {
  system = builtins.currentSystem;
  inherit target;
  modules = [ ./epitaph.nix disk ] ++ map (file: /. + file) files;
}).config.system.build.toplevel
