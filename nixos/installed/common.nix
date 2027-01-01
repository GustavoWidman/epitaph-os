# What ./default.nix and ./alone.nix make of the configuration of a machine.
{ config, lib, pkgs }:
let
  cfg = config.boot.epitaph;
  root = config.fileSystems."/" or { };
  # The names of an opened LUKS device, and the devices that NixOS uses.
  volume = name: [ "/dev/mapper/${name}" "/dev/disk/by-id/dm-name-${name}" ];
  used = map (it: toString it.device) (lib.attrValues config.fileSystems ++ config.swapDevices);

  # What brings the network up says so to this target.
  waiters = lib.attrNames (lib.filterAttrs
    (_: s: s.enable && lib.elem "network-online.target" (s.wantedBy ++ s.requiredBy))
    config.systemd.services);
  sshd = config.services.openssh;
  sshPorts = lib.unique (
    if sshd.listenAddresses == [ ] then sshd.ports
    else lib.concatMap (a: if a.port != null then [ a.port ] else sshd.ports) sshd.listenAddresses
  );

  # greets PORT: that sshd says its name at an address where it listens. If it
  # listens at all of them, that is one which others have for the machine. The
  # kernel accepts connections for an sshd that hangs, so to listen says little.
  greets = pkgs.writeShellScript "epitaph-greets" ''
    set -uf
    for local in $(ss -Hltn "sport = :$1" | tr -s ' ' | cut -d ' ' -f 4 | tr -d '[]'); do
      address=''${local%:*}
      # The interface is a part of link-local addresses alone.
      case $address in
        fe80:*) ;;
        *) address=''${address%\%*} ;;
      esac
      case $address in
        '*' | :: | 0.0.0.0)
          address=$(ip -o addr show scope global | tr -s ' ' | cut -d ' ' -f 4 | cut -d / -f 1)
          ;;
      esac
      for address in $address; do
        if timeout 10 ${pkgs.runtimeShell} -c '
          exec 3<> "/dev/tcp/$0/$1" && read -r greeting <&3 && [[ $greeting == SSH-* ]]
        ' "$address" "$1"; then
          exit 0
        fi
      done
    done
    exit 1
  '';
in
rec {
  # The commands of `boot.epitaph.confirm` before those of the configuration.
  confirm = lib.mkBefore (''
    systemctl start network-online.target
    # A lease that ran out takes the default route along.
    if [ -n "$(ip route show default)$(ip -6 route show default)" ]; then
      : > /run/epitaph-routed
    elif [ -e /run/epitaph-routed ]; then
      exit 1
    fi
  '' + lib.concatMapStrings (name: ''
    if systemctl is-failed --quiet ${name}.service; then exit 1; fi
  '') waiters + lib.optionalString sshd.enable (
    lib.concatMapStrings (port: "${greets} ${toString port}\n") sshPorts
  ));
  check = pkgs.writeShellScript "epitaph-check" "set -eu\n${cfg.confirm}";
  # Whether the system is up. In emergency mode multi-user.target is gone, and
  # what waited for it starts all the same.
  up = pkgs.writeShellScript "epitaph-up" ''
    systemctl is-active --quiet local-fs.target &&
      systemctl is-active --quiet multi-user.target &&
      ! systemctl is-active --quiet emergency.target &&
      ! systemctl is-active --quiet rescue.target
  '';
  # Whether a boot is good.
  good = pkgs.writeShellScript "epitaph-good" "${up} && exec ${check}";
  # What these need in their PATH.
  tools = system: [ system.systemd.package pkgs.coreutils pkgs.gnugrep pkgs.iproute2 ];

  # For the boot menu. It is empty for a package whose name has none.
  version = lib.getVersion (builtins.unsafeDiscardStringContext (baseNameOf "${cfg.package}"));

  # The initramfs for the units of `system`.
  initramfs = system: pkgs.runCommandLocal "epitaph-initramfs" {
    nativeBuildInputs = [ pkgs.buildPackages.python3 ];
  } ''
    python3 ${./initramfs.py} ${cfg.package}/lib/epitaph/init ${pkgs.e2fsprogs.bin}/bin/e2fsck programs
    cat ${toString (microcode system.hardware.cpu)} programs > $out
  '';
  # What NixOS puts in front of its own initrd for the CPU.
  microcode = cpu:
    lib.optional cpu.amd.updateMicrocode "${cpu.amd.microcodePackage}/amd-ucode.img"
    ++ lib.optional cpu.intel.updateMicrocode "${cpu.intel.microcodePackage}/intel-ucode.img";

  # What the kernel and the program of the initramfs are told.
  rootParams = lib.optional (root.noCheck or false) "fsck.mode=skip" ++ [
    "root=${root.device}"
    "rootflags=${lib.concatStringsSep "," (lib.filter (o: !lib.hasPrefix "x-" o) root.options)}"
  ];
  trialParams = [ "epitaph.trial=${toString cfg.deadline}" "panic=5" ]
    ++ lib.optional (cfg.watchdog != null) "epitaph.watchdog=${toString cfg.watchdog}";

  # Shell functions for a `switch-to-configuration`.
  #
  # alone: waits for the end of another switch. epitaph-next-kernel holds the
  # same lock while it changes the kernel. Only root can open it.
  #
  # run COMMAND...: without the lock, which a daemon that an activation starts
  # would keep.
  #
  # follow: starts the kernel of a switch once the script is over. One of the
  # switch before this one may still wait as well.
  switchFunctions = system: ''
    alone() {
      ${pkgs.coreutils}/bin/mkdir -p /run/epitaph
      mask=$(umask)
      umask 077
      exec 9>> /run/epitaph/switch.lock
      umask "$mask"
      if ! ${pkgs.util-linux}/bin/flock --nonblock 9; then
        echo "epitaph: waiting for the end of another switch or of a change of the kernel" >&2
        ${pkgs.util-linux}/bin/flock 9
      fi
    }
    run() { "$@" 9>&-; }
    follow() {
      ${if cfg.nextKernelOnSwitch then ''
        run ${system.systemd.package}/bin/systemctl --no-block restart \
            epitaph-next-kernel-on-switch.service ||
            echo "epitaph: the kernel of this generation waits for the next start" >&2'' else ":"}
    }
  '';
  # NixOS's installer fails while this file is there, which a cut leaves.
  removeCut = ''
    case "''${1-}" in
      boot | switch) ${pkgs.coreutils}/bin/rm -f ${config.boot.loader.efi.efiSysMountPoint}/loader/loader.tmp ;;
    esac
  '';

  assertions = [
    {
      assertion = config.boot.loader.systemd-boot.enable;
      message = "Epitaph needs boot.loader.systemd-boot.enable.";
    }
    {
      assertion = (config.boot.loader.systemd-boot.xbootldrMountPoint or null) == null;
      message = "Epitaph does not support boot.loader.systemd-boot.xbootldrMountPoint.";
    }
    {
      assertion = lib.versionAtLeast config.systemd.package.version "260";
      message = "Epitaph needs systemd-boot 260 or newer, which can prefer an entry while it has tries.";
    }
    {
      assertion = (root.fsType or null) == "ext4" && lib.hasPrefix "/dev/" (toString (root.device or ""));
      message = "Epitaph needs fileSystems.\"/\" to be ext4 on a device under /dev.";
    }
  ] ++ map (name: {
    # What is on it stays closed on Epitaph. ./unsupported.nix refuses that of
    # a file system that Epitaph needs.
    assertion = lib.any (device: lib.elem device (volume name)) used;
    message = ''
      Epitaph cannot open the LUKS device ${name} of boot.initrd.luks.devices, and no file system or swap of this machine says that it is on /dev/mapper/${name}. If it holds nothing that Epitaph needs, name what is on it by that path in fileSystems or swapDevices.'';
  }) (lib.attrNames config.boot.initrd.luks.devices);
}
