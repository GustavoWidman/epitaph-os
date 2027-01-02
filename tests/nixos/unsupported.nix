# What nixos/installed/unsupported.nix says of some machines. The result lists
# the machines of which it says something else.
{ eval }:
let
  disk = device: fsType: more: { inherit device fsType; } // more;
  part = "/dev/disk/by-uuid/0a";
  on = path: value: { fileSystems.${path} = value; };
  # The part of each message to expect, with `!` before that of a warning.
  machines = {
    plain = [ { } ];
    root-lvm = [ (on "/" (disk "/dev/mapper/vg-root" "ext4" { })) "root filesystem on LVM, RAID or LUKS" ];
    root-raid = [ (on "/" (disk "/dev/md0" "ext4" { })) "root filesystem on LVM, RAID or LUKS" ];
    nix = [ (on "/nix" (disk part "ext4" { })) ''"/nix" only after the system's activation'' ];
    nix-bound = [ (on "/nix" (disk "/data/nix" "none" { options = [ "bind" ]; })) ''"/nix" only after the system's activation'' ];
    var = [ (on "/var" (disk part "ext4" { })) ''"/var" only after the system's activation'' ];
    needed = [ (on "/persist" (disk part "ext4" { neededForBoot = true; })) ''"/persist" only after the system's activation'' ];
    log = [ (on "/var/log" (disk part "ext4" { })) ];
    home = [ (on "/home" (disk part "ext4" { })) ];
    esp = [ (on "/boot" (disk part "vfat" { })) ];
    bound = [ (on "/srv" (disk "/data" "none" { options = [ "bind" ]; })) ];
    memory = [ (on "/scratch" (disk "tmpfs" "tmpfs" { })) ];
    grown = [ (on "/home" (disk part "ext4" { autoResize = true; })) ];
    grown-cairn = [
      (on "/home" (disk part "cairn" { options = [ "x-systemd.growfs" ]; }))
      ''!a mounted cairn, so x-systemd.growfs of fileSystems."/home"''
    ];
    made = [ (on "/home" (disk part "ext4" { autoFormat = true; options = [ "x-systemd.device-timeout=5" ]; })) ];
    measured = [
      (on "/home" (disk part "ext4" { options = [ "x-systemd.pcrfs" "x-systemd.graceful-option=discard" ]; }))
      ''!x-systemd.pcrfs of fileSystems."/home"''
      ''!x-systemd.graceful-option=discard of fileSystems."/home"''
    ];
    xfs = [ (on "/home" (disk part "xfs" { })) ''"/home", as it has no driver for xfs'' ];
    xfs-nofail = [ (on "/home" (disk part "xfs" { options = [ "nofail" ]; })) ];
    xfs-noauto = [ (on "/home" (disk part "xfs" { options = [ "noauto" ]; })) ];
    nfs = [ (on "/net" (disk "host:/x" "nfs" { })) ];
    nfs4 = [ (on "/net" (disk "host:/x" "nfs4" { options = [ "x-systemd.automount" ]; })) ];
    cifs = [ (on "/net" (disk "//host/x" "cifs" { })) ''"/net", as it has no driver for cifs'' ];
    sshfs = [ (on "/net" (disk "user@host:/x" "sshfs" { })) ];
    fuse = [ (on "/net" (disk "remote:x" "fuse.rclone" { })) ];
    data-lvm = [ (on "/data" (disk "/dev/mapper/vg-data" "ext4" { })) "on Epitaph sets up LVM, RAID or LUKS volumes at boot" ];
    crypttab = [ { environment.etc.crypttab.text = "data /dev/sdb1 /key"; } "!/etc/crypttab" ];
    veritytab = [ { environment.etc.veritytab.text = "usr /dev/sdb1 /dev/sdb2 0"; } "!/etc/veritytab" ];
    integritytab = [ { environment.etc.integritytab.text = "data /dev/sdb1"; } "!/etc/integritytab" ];
    clonetab = [ { environment.etc.clonetab.text = "copy /dev/sdb1 /dev/sdb2 /dev/sdb3"; } "!/etc/clonetab" ];
    zram = [ { zramSwap.enable = true; } ];
    zram-writeback = [ { zramSwap = { enable = true; writebackDevice = "/dev/sda3"; }; } "!zramSwap.writebackDevice" ];
    zfs = [
      { boot.supportedFilesystems.zfs = true; networking.hostId = "deadbeef"; boot.zfs.extraPools = [ "tank" ]; }
      "!no ZFS"
    ];
    swap = [ { swapDevices = [ { device = "/dev/sda3"; } ]; } ];
    swap-encrypted = [
      { swapDevices = [ { device = "/dev/sda3"; randomEncryption.enable = true; } ]; }
    ];
    swap-file = [ { swapDevices = [ { device = "/swap"; size = 256; } ]; } ];
    swap-file-encrypted = [
      { swapDevices = [ { device = "/swap"; size = 256; randomEncryption.enable = true; } ]; }
      "encrypted file /swap"
    ];
    swap-lvm = [
      { swapDevices = [ { device = "/dev/mapper/vg-swap"; } ]; }
      "wait in vain for the swap on /dev/mapper/vg-swap"
    ];
    swap-lvm-nofail = [ { swapDevices = [ { device = "/dev/mapper/vg-swap"; options = [ "nofail" ]; } ]; } ];
    nfs-server = [ { services.nfs.server.enable = true; } "!NFS over versions 4.1 and 4.2 alone" ];
    kvm = [ { virtualisation.libvirtd.enable = true; security.polkit.enable = true; } "!no KVM" ];
    bond = [ { networking.bonds.bond0.interfaces = [ "eth0" ]; } "!networking.bonds" ];
    module = [
      ({ config, ... }: { boot.extraModulePackages = [ config.boot.kernelPackages.v4l2loopback ]; })
      "!boot.extraModulePackages"
    ];
  };
  root = { lib, ... }: {
    fileSystems."/" = lib.mkDefault { device = "/dev/disk/by-label/root"; fsType = "ext4"; };
    system.stateVersion = "26.05";
  };
  check = name: machine:
    let
      inherit (eval [ root (builtins.head machine) ]) config lib;
      said = import ../../nixos/installed/unsupported.nix { inherit config lib; };
      messages = map (it: it.message) (lib.filter (it: !it.assertion) said.assertions)
        ++ map (text: "!${text}") said.warnings;
      expected = builtins.tail machine;
      isRight = wanted: message:
        lib.hasPrefix "!" wanted == lib.hasPrefix "!" message
        && lib.hasInfix (lib.removePrefix "!" wanted) message;
    in
    if lib.length messages == lib.length expected && lib.all lib.id (lib.zipListsWith isRight expected messages)
    then [ ]
    else [ { inherit name messages; } ];
in
builtins.concatLists (builtins.attrValues (builtins.mapAttrs check machines))
