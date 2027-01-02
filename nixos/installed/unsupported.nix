# What a machine may have that Epitaph has not. A boot that cannot work is an
# assertion, and what would be missing from one that works is a warning.
{ config, lib, ... }:
let
  types = [
    "auto" "cairn" "cgroup2" "configfs" "debugfs" "devpts" "devtmpfs" "ext4"
    "fuse" "hugetlbfs" "mqueue" "nfs" "nfs4" "overlay" "proc" "ramfs" "rclone" "sshfs"
    "sysfs" "tmpfs" "tracefs" "vfat"
  ];
  # A program serves the files of the types fuse.*, and those of rclone and sshfs.
  isKnown = type: lib.elem type types || lib.hasPrefix "fuse." type;
  # The initramfs mounts the root alone. The programs and the state that
  # activation reads have to be there.
  early = [ "/nix" "/nix/store" "/etc" "/usr" "/var" "/var/lib" "/var/lib/nixos" ];

  has = it: option: lib.elem option it.options;
  filesystems = lib.attrValues config.fileSystems;
  others = lib.filter (fs: fs.mountPoint != "/") filesystems;
  isRequired = it: !has it "noauto" && !has it "nofail";
  required = lib.filter isRequired others;
  isBound = fs: has fs "bind" || has fs "rbind";
  isMapped = it: lib.any (prefix: lib.hasPrefix prefix (toString it.device))
    [ "/dev/mapper/" "/dev/dm-" "/dev/md" "/dev/disk/by-id/dm-" "/dev/disk/by-id/md-" ];
  at = fs: ''fileSystems."${fs.mountPoint}"'';

  # The options for systemd that its service manager carries out.
  carried = map (name: "x-systemd.${name}") [
    "after" "automount" "before" "device-bound" "device-timeout" "growfs" "idle-timeout" "makefs"
    "mount-timeout" "required-by" "requires" "requires-mounts-for" "wanted-by" "wants"
    "wants-mounts-for"
  ];
  isLeft = option: lib.hasPrefix "x-systemd." option
    && !lib.elem (lib.head (lib.splitString "=" option)) carried;

  # NixOS makes a file of that size, under a loop disk for the encryption.
  loops = lib.filter (it: it.size != null && it.randomEncryption.enable) config.swapDevices;

  hasZfs = config.boot.zfs.enabled or false;
  modules = lib.subtractLists
    (lib.optional hasZfs config.boot.zfs.modulePackage)
    config.boot.extraModulePackages;

  # LUKS devices of which nothing says what is on them, which may be the root.
  used = map (it: toString it.device) (filesystems ++ config.swapDevices);
  unnamed = lib.filter
    (name: !lib.any (path: lib.elem path used) [ "/dev/mapper/${name}" "/dev/disk/by-id/dm-name-${name}" ])
    (lib.attrNames config.boot.initrd.luks.devices);

  refuse = found: message: map (fs: { assertion = false; message = message fs; }) found;
  optional = "Give it the option nofail or noauto.";
in
{
  assertions =
    refuse (lib.filter (fs: lib.elem fs.mountPoint early || fs.neededForBoot) others) (fs:
      "Epitaph mounts ${at fs} only after the system's activation, which needs it. Keep ${fs.mountPoint} on the root filesystem.")
    ++ refuse (lib.filter (fs: fs.mountPoint == "/" && isMapped fs) filesystems) (fs:
      "Epitaph cannot have its root filesystem on LVM, RAID or LUKS: nothing sets up ${fs.device} before ${at fs} is mounted.")
    ++ refuse (lib.filter isMapped required) (fs:
      "Nothing on Epitaph sets up LVM, RAID or LUKS volumes at boot, so it cannot mount ${at fs} from ${fs.device}. ${optional}")
    ++ refuse (lib.filter (it: isMapped it && isRequired it) config.swapDevices) (it:
      "Nothing on Epitaph sets up LVM, RAID or LUKS volumes at boot, so the boot would wait in vain for the swap on ${it.device}. ${optional}")
    ++ refuse (lib.filter (fs: !isBound fs && !isKnown fs.fsType) required) (fs:
      "Epitaph cannot mount ${at fs}, as it has no driver for ${fs.fsType}. ${optional}")
    ++ refuse loops (it:
      "Epitaph cannot swap to the encrypted file ${it.device}. Turn its randomEncryption off, or use a partition, which can be encrypted.")
    ++ refuse unnamed (name:
      "Epitaph cannot open the LUKS device ${name} of boot.initrd.luks.devices, and no file system or swap of this machine says that it is on /dev/mapper/${name}. If it holds nothing that Epitaph needs, name what is on it by that path in fileSystems or swapDevices.");

  warnings =
    lib.concatMap (fs: map
      (option: "The option ${option} of ${at fs} has no effect on Epitaph.")
      (lib.filter isLeft fs.options)) filesystems
    ++ map (fs: "Epitaph cannot grow a mounted ${fs.fsType}, so x-systemd.growfs of ${at fs} has no effect on it.")
      (lib.filter (fs: has fs "x-systemd.growfs" && !lib.elem fs.fsType [ "auto" "ext4" ]) filesystems)
    ++ lib.optional hasZfs
      "Epitaph has no ZFS, so the filesystems of the pools are not mounted on it."
    ++ lib.optional (config.environment.etc ? crypttab)
      "Epitaph does not read /etc/crypttab: its volumes stay closed."
    ++ map (table: "Epitaph does not read /etc/${table}: its volumes are not set up.")
      (lib.filter (table: config.environment.etc ? ${table}) [ "veritytab" "integritytab" "clonetab" ])
    ++ lib.optional (config.zramSwap.enable && config.zramSwap.writebackDevice != null)
      "Epitaph keeps compressed swap in memory, so zramSwap.writebackDevice has no effect on it."
    ++ lib.optional (config.networking.bonds != { })
      "Epitaph has no bonded network links: networking.bonds has no effect on it."
    ++ lib.optional config.services.nfs.server.enable
      "Epitaph serves NFS over versions 4.1 and 4.2 alone, without Kerberos."
    ++ lib.optional config.virtualisation.libvirtd.enable
      "Epitaph has no KVM: the virtual machines of virtualisation.libvirtd run without the CPU's help and so much slower, or do not start."
    ++ lib.optional (modules != [ ])
      "Epitaph cannot load modules of Linux, so the drivers of boot.extraModulePackages are missing on it.";
}
