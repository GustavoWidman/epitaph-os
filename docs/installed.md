# Epitaph on an installed machine

A machine that runs NixOS with systemd-boot can run Epitaph for good, from the same root filesystem. Add the module to its flake:

```nix
{
  inputs.epitaph.url = "github:GustavoWidman/epitaph-os/stable";
  outputs = { nixpkgs, epitaph, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        epitaph.nixosModules.default
      ];
    };
  };
}
```

Then run `nixos-rebuild boot` and restart. [The first start](#the-first-start) has what happens there. Once Epitaph runs, `nixos-rebuild` does all that it does on Linux.

Each generation has Epitaph's kernel and initramfs. No kernel, module or initrd of Linux is built or downloaded for it, and options for these, such as `boot.kernelPackages`, have no effect. The boot entries come from NixOS's own installer for systemd-boot, along with their names, their titles and `configurationLimit`. `/run/current-system` names the generation that the system profile does, so tools that compare the two need nothing special.

## The first start

The units of a generation are for the system that it runs on, so a machine on Linux gets to Epitaph by a restart. On Linux, `switch-to-configuration` refuses `switch` and `test` of such a generation. It leaves the running system alone, ends with status 1 and says to use `boot`. This holds for tools that deploy machines too: the first time they have to install the generation with the action `boot`, as `nixos-rebuild boot`, `colmena apply boot` and `deploy --boot` of deploy-rs do, and then restart the machine. From then on `switch` works.

The generations from before stay in the boot menu with their Linux. If the first boot of Epitaph fails, the machine starts the Linux that installed it, whose entry has no count of tries. [A boot that fails](#a-boot-that-fails) says what a failure is and how long the machine is away. Have another way to reset it the first time, as nothing here can end a hang in the firmware.

To return to Linux, take the module out, run `nixos-rebuild boot` and restart. The link `/nix/var/nix/gcroots/epitaph-programs` is left, which keeps the last service manager of Epitaph in the store. Remove it, and the garbage collector takes the rest along with the generations.

## Updates and the binary cache

The branch `stable` is the last released commit of `main`. `nix flake update epitaph` takes the next release, and nothing else has to change. A machine has booted each release before `stable` moves to it.

A binary cache has the kernel, the loader and the programs of the releases for `x86_64-linux` and `aarch64-linux`, so that no machine has to compile them:

```nix
{
  nix.settings.extra-substituters = [ "https://cache.r3dlust.com" ];
  nix.settings.extra-trusted-public-keys = [
    "cache.r3dlust.com-1:Wdkf9mes2ued0P7C7CL3Jax1b4KPuJwQpM3h4G/Z+yI="
  ];
}
```

These settings work once a generation that has them runs. For the first one, pass them to `nixos-rebuild` as `--option extra-substituters` and `--option extra-trusted-public-keys`, as root.

Leave `inputs.epitaph.inputs.nixpkgs.follows` out of the machine's flake. The input `epitaph` keeps a nixpkgs of its own, for the package alone, and with another one every machine compiles.

Nix compiles the package instead, for some minutes and with a Rust toolchain that it downloads, in these cases:

- The cache does not answer. `fallback = true` in the Nix settings is needed if it fails in the middle of a download.
- The input `epitaph` follows another nixpkgs. The programs then come from another compiler and have another store path.
- The input names a commit that is not a release, such as the head of `main`, or a release with more than three after it.

The result is the same system. The [releases](https://github.com/GustavoWidman/epitaph-os/releases) have the same programs as archives, for `boot.epitaph.package` on a machine that should do neither.

## Options

- `boot.epitaph.package` has the kernel, the loader and the programs. By default it is the package `epitaph` of the flake that the module comes from, so both have the same version. The flake's packages `kernel`, which has the loader in it, and `init` build the parts.
- `boot.epitaph.confirm` has shell commands that say whether the first boot of a generation is good. They run after `multi-user.target`, again and again until they succeed. A boot that ended in rescue or emergency mode, or whose `local-fs.target` or `multi-user.target` is not active, is never confirmed, whatever they say. The module's own wait for `network-online.target` and, if OpenSSH is enabled, for its greeting where it listens. That says nothing about the firewall, the keys or the way to the machine, so a machine that nobody can walk to should also check something that needs them, such as a connection to another machine. A definition adds commands after those. One with `lib.mkForce` replaces them.
- `boot.epitaph.deadline` is after how many seconds the kernel resets a machine that did not get there, 300 by default. The service manager restarts it in order before that, by a third of the time and at most 90 seconds, so by default a boot has 210 seconds to be confirmed.
- `boot.epitaph.nextKernelOnSwitch`, off by default, has a switch also start [the kernel that it brings](#the-kernel-of-a-switch), under the running services.

## Requirements

The machine needs systemd-boot, a release of NixOS that has `boot.loader.systemd-boot.bootCounting`, an ext4 root under `/dev`, and an ESP with room for the kernel, about as much as for one of Linux. The module refuses `xbootldrMountPoint` and a `configurationLimit` of 1, which leaves nothing to return to. It also looks at the configuration for what Epitaph has not:

| Configuration | What the module does |
| --- | --- |
| The root on an LVM, RAID or LUKS volume, `/dev/mapper` or `/dev/md` | Refuses it: nothing in the initramfs sets them up |
| A filesystem of its own for `/nix`, `/etc`, `/usr`, `/var`, `/var/lib` or `/var/lib/nixos`, or one with `neededForBoot` | Refuses it: the initramfs mounts the root alone, and activation reads these before the service manager mounts the others |
| Another filesystem on an LVM, RAID or LUKS volume, which nothing sets up at boot, or of a type other than ext4, vfat, cairn, overlay and those without a disk | Refuses it, unless it has the option `nofail` or `noauto`: a local one that is required ends the boot in [emergency mode](nixos.md#default-boot-ordering) |
| Swap on an LVM, RAID or LUKS volume | Refuses it, unless it has the option `nofail` or `noauto`: the boot would wait for it |
| A LUKS device in `boot.initrd.luks.devices` | Refuses it, unless a filesystem or a swap of the configuration names it by `/dev/mapper`. The rows above then say whether Epitaph can do without what is on it |
| A swap file with a `size` and `randomEncryption` | Refuses it: its volume needs a loop disk, and Epitaph takes no swap on one. The file without encryption works, and so does a partition with it |
| ZFS pools, `/etc/crypttab`, `networking.bonds`, `boot.extraModulePackages`, `virtualisation.libvirtd` | Warns, as the machine runs without them |
| `services.nfs.server` | Warns: it has NFS 4.1 and 4.2 alone and no Kerberos |

The firewall is NixOS's [with nftables](nixos.md#firewall), unless `networking.firewall.extraCommands` needs iptables. Ports that a program opens for itself with rules of iptables are closed there, and belong in `networking.firewall`. The module does that for the port of Tailscale alone.

Epitaph does not guard a CPU with Meltdown, such as an Intel one from before Cascade Lake, so do not run programs you do not trust on such a machine, in a container either. A line at boot says so there, and [the kernel's guards](architecture.md#leaks-of-the-cpu) has the other leaks.

Secure Boot is either off or has [keys of your own](#secure-boot). [What does not work](nixos.md#what-does-not-work) applies as well.

## Secure Boot

With Secure Boot on, the firmware starts only programs that are signed with a key it knows. No release of Epitaph is signed, so the machine signs its own with keys that it makes. [surtr](https://github.com/GustavoWidman/surtr#secure-boot), a boot loader that reads the entries of systemd-boot, does the rest: the firmware checks surtr and the kernels, and surtr checks the entry files with their command lines and the initramfs, which have no signature. All of this works on Linux too, so the first generation of Epitaph can already be signed.

1. See that `bootctl status` names UEFI firmware with Secure Boot, and have the recovery key of every other system at hand that encrypts its disk, such as Windows with BitLocker. It may ask for that after the change.

2. Make the keys, as root. They go to `/var/lib/sbctl`:

   ```sh
   nix-shell -p sbctl --run "sbctl create-keys"
   ```

3. Add surtr to the machine's flake and turn its Secure Boot on:

   ```nix
   {
     inputs.epitaph.url = "github:GustavoWidman/epitaph-os/stable";
     inputs.surtr.url = "github:GustavoWidman/surtr/stable";
     outputs = { nixpkgs, epitaph, surtr, ... }: {
       nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
         modules = [
           ./configuration.nix
           epitaph.nixosModules.default
           surtr.nixosModules.default
           ({ pkgs, ... }: {
             boot.loader.surtr.enable = true;
             boot.loader.surtr.secureBoot.enable = true;
             environment.systemPackages = [ pkgs.sbctl ];
           })
         ];
       };
     };
   }
   ```

   Run `nixos-rebuild boot` and restart. Secure Boot is still off, and surtr starts the generation.

4. Check what is signed, with `sbctl verify`. `EFI/surtr/surtrx64.efi`, `EFI/BOOT/BOOTX64.EFI` and every kernel under `EFI/nixos` have to be. systemd-boot under `EFI/systemd` must not be: it would start any initramfs with any command line. An initramfs is no program and has no signature.

5. In the setup of the firmware, put Secure Boot into setup mode, which takes the keys of its maker out. Some call it "Reset to Setup Mode" or "Clear the platform key". Then give it yours, along with Microsoft's certificates:

   ```sh
   sbctl enroll-keys --microsoft
   ```

   Without those of Microsoft, Windows does not start, and on many machines neither does the firmware of a graphics card, which leaves no picture to repair that with.

6. Restart. Some firmware turns Secure Boot on by itself once it has keys, in others it is a setting. `bootctl status` then says `Secure Boot: enabled (user)`.

Each `nixos-rebuild` signs what it installs. If a kernel, an entry file or an initramfs on the boot partition is not the one that it put there, that generation does not start, and the one before it does. The variable `SurtrReport` says which was passed over and why:

```sh
tail -c +5 /sys/firmware/efi/efivars/SurtrReport-29643a5a-0699-403d-9462-1faa6d78862d | tr -d '\0'
```

`nixos-rebuild boot` puts the right files back. A generation that had its first boot ahead may have [lost its try](#a-new-generation) by then.

What this protects is the boot partition, and no more:

- **The rest of the disk is open.** Epitaph [cannot open an encrypted root](#requirements), so whoever has the disk in their hands can change the system on it, or read the keys in `/var/lib/sbctl` and sign with them.
- **Root can start any kernel.** `epitaph-next-kernel start`, `systemctl kexec` and `kexec_file_load` ask for no signature, as on a Linux without `CONFIG_KEXEC_SIG`.
- **Older files stay valid.** Somebody who kept a whole boot partition of this machine can put it back, as each part of it has its signature.
- **Microsoft's certificates let in what Microsoft signed**, such as the installers of other systems.
- The setup of the firmware needs a password, or anyone at the machine turns Secure Boot off there.

## Generations

A `switch` first installs the boot entry and then starts what has changed, `test` does only the latter, and `boot` only the former. One that begins while another runs, or while [the kernel changes](#another-kernel-without-a-restart), ends at once and says that it could not acquire the lock. The switch may run in an SSH session, as deployment tools have it: the session outlives the restart of sshd and dhcpcd.

A generation with another release of Epitaph waits for the next start, or for [one of its kernel alone](#the-kernel-of-a-switch). The switch starts its services and leaves the running kernel and service manager alone.

To tell whether a restart is due, compare the links `kernel` and `initrd` of `/run/booted-system` and `/run/current-system`, as `system.autoUpgrade` with `allowReboot` does. They change with each release, also with one whose kernel has the same bytes. Once another kernel has started under the running services, `/run/booted-system` names the system of that one. `kernel-modules` is there too and always the same, as Epitaph has no modules.

### A new generation

The module turns on `boot.loader.systemd-boot.bootCounting` with one try, so the entry of a new generation is `nixos-…+1.conf`:

1. systemd-boot takes the try before it starts the kernel, by a new name for the file.
2. The boot has `boot.epitaph.deadline` to be confirmed. `epitaph-confirm.service` runs the commands of `boot.epitaph.confirm` until they succeed, and `boot-complete.target` waits for it.
3. `systemd-bless-boot.service` then takes the count out of the name. From there on the generation starts whenever the machine does, also after a crash or a power cut.

So nothing has to work for the machine to leave a generation that does not come up: not the kernel, not the disk, not the program that would have noticed. systemd-boot then starts the newest entry that has a try left or no count, which is the generation from before. So keep one that works: `nix-collect-garbage -d` leaves only the generation that the profile is at. More tries are for a check that may fail without a fault of the generation, as `boot.loader.systemd-boot.bootCounting.tries = 2;`.

**The entry of a failed generation stays without a try.** NixOS's installer keeps the file of an entry that has not changed, so the same configuration once more does not start by itself. `bootctl set-oneshot nixos-….conf`, with the name of its entry without the count, has it start one more time, and a boot that is confirmed is as good as the first. Any change of the configuration makes a new entry with a try.

systemd-boot needs firmware that can rename a file on the ESP. Without that it starts the entry all the same, so a generation that fails would start again and again. During the first boot of a generation the file of its entry then still has `+1` in its name. On such a machine pick another entry in the menu when a generation fails.

### Another kernel without a restart

`systemctl kexec` starts the kernel of [the entry that systemd-boot would start](nixos.md#a-new-kernel-without-the-firmware), and `epitaph-next-kernel start` starts it [under the running services](nixos.md#a-new-kernel-under-the-running-services), which counts as the end of one boot, in order, and the start of another. The latter does nothing if that kernel runs already.

The new kernel has its own deadline, and `epitaph-confirm.service` runs its checks and confirms it. Until then `epitaph-next-kernel` refuses another change. If the checks do not pass, the service manager restarts the machine before the deadline, and if the kernel panics, it resets after five seconds. The kernel of before does not come back.

systemd-boot has no part in such a start and takes no try, and systemd does not count it as a boot of the entry. So **the generation has its try still ahead**: the next start through the firmware takes it, and leads to the generation from before if it fails.

### The kernel of a switch

With this, a `nixos-rebuild switch` that brings another kernel also starts it under the running services:

```nix
boot.epitaph.nextKernelOnSwitch = true;
```

The switch comes to its end first, and its result does not depend on the kernel. Five seconds later `epitaph-next-kernel-on-switch.service` does what `epitaph-next-kernel start` does. So nothing happens if the kernel is the one that runs, and `journalctl -u epitaph-next-kernel-on-switch` then names the settings that the new generation has for it, if they are others. Nothing starts a kernel after `boot`, `test` or `dry-activate`, or at a boot.

If something is in the way, the machine goes on with the kernel that it has, and all units are there again. The service says why, and tries once more after ten minutes, when a session or a build may be over. If that is refused too, the service has failed, which a monitor of failed units sees, and the kernel waits for the next switch or start of the machine.

A switch right after another is no problem: its kernel starts once the one before it is confirmed.

This needs no restart of the machine first, also not with a service manager from a release without this option. Whether there is something to start is up to the command of the new generation. Only the change itself is done by [the program of the boot](nixos.md#a-new-kernel-under-the-running-services).

## A boot that fails

The kernel resets the machine when the deadline passes, [as in a boot on trial](boot.md#a-boot-on-trial). That covers a program, a driver or a CPU that hangs. A panic resets it after five seconds.

What the kernel said last is in the firmware's variables then, in the form that Linux uses. The next system puts it under `/var/lib/systemd/pstore` as it starts, with the text in `dmesg.txt`. One with Linux does so if its kernel has the module `efi_pstore` and its systemd-pstore is on, as they are by default.

**The machine then runs an older generation than its profile names.** `/nix/var/nix/profiles/system` is the generation whose boot failed, while `/run/current-system` and `/run/booted-system` name the one that runs.

How long the machine is away after a failed boot is a sum:

- The reset. A panic takes five seconds. A service manager that runs restarts the machine in order after two thirds of `boot.epitaph.deadline`, or 90 seconds before it if that is later. Anything else takes until the deadline itself. Both count from the start of the kernel.
- The firmware and the menu of systemd-boot, as at every start.
- The boot of the generation from before until the network is up and OpenSSH listens.

The deadline bounds only the first part, and only once the kernel has its timer. Before the loader takes over from the firmware, the firmware's own watchdog of five minutes applies. Between the two nothing resets the machine, and somebody has to turn it off and on. The generation from before starts then, because the try is spent.

## A confirmed boot that ends badly

The entry of a confirmed generation has no count, so the machine starts it again after a crash, a hang or a power cut, each time. Its boots have nothing to return to, so their deadline ends with the first units, and the checks of `boot.epitaph.confirm` do not run. Rescue and emergency mode stay for as long as somebody works there. If such a generation no longer starts, pick another one in the menu.

From then on, or from the confirmation of a first boot, there is [a watchdog](boot.md#the-watchdog). If the kernel or the service manager hangs, the machine resets after 300 seconds, and if the end of a shutdown hangs, after twice that. The service manager runs on while a service or the network fails, so the watchdog says nothing about those.

The service manager renews the watchdog five times in each period, and the kernel waits half a minute more once it is over. So the reset comes 270 to 330 seconds after the hang. The firmware, the menu and the boot come on top.

The watchdog is a deadline in the kernel. Each CPU looks at it in its timer interrupt and in the kernel's loops that wait with interrupts masked, such as those for a lock, so one CPU that still does either is enough. If every CPU is stuck with interrupts masked outside those loops, or if the timers of all CPUs have stopped, [a timer of the chipset](boot.md#the-hardware-watchdog) resets the machine 10 seconds after the deadline. Many Intel and AMD machines have one. **Nothing resets a machine without one from such a hang**, which includes every aarch64 machine. Then only a reset from outside helps, such as that of a hypervisor or a management controller.

To see a machine come back, have it hang on purpose, as root on Epitaph. This stops the service manager and leaves the rest running:

```sh
mkdir /sys/fs/cgroup/stuck
echo 1 > /sys/fs/cgroup/stuck/cgroup.procs
echo 1 > /sys/fs/cgroup/stuck/cgroup.freeze
```

This has every CPU wait for a lock with interrupts masked, which stops everything:

```sh
mount -t debugfs none /sys/kernel/debug
for cpu in $(seq 0 $(($(nproc) - 1))); do
  taskset -c $cpu sh -c 'sleep 1; echo SPINLOCKUP > /sys/kernel/debug/provoke-crash/DIRECT' &
done
```

[The other ways to fail](architecture.md#looking-into-a-hung-machine) are in the same file. `HARDLOCKUP` on every CPU is the hang that only the timer of the chipset ends.

## Root filesystem

The initramfs has two programs, Epitaph's init under the name `epitaph-root` and the generation's e2fsck. The first waits for the uevent of the device that `fileSystems."/"` names, for at most 90 seconds, and runs e2fsck as NixOS's initrd does. While e2fsck reads, writes or computes, the deadline of the boot stands still, for an hour at most, so a large disk that has to be checked is not reset halfway. If e2fsck corrects errors that need a restart, or leaves some, the boot fails. Then it mounts the root with the configured options and starts the service manager of the generation, which `init=` on the command line names, as on every NixOS. It writes to the kernel's log how long it took.

The service manager mounts the other filesystems, `/boot` among them, from `/etc/fstab`.

## State

Generations with Epitaph and with Linux use the same `/etc`, `/var` and `/nix`.

- Linux points `/etc/static` at the files of its generation on each boot, and so does Epitaph. Epitaph installs its files again whenever it finds those of another generation, and removes the links and copies that only that one had.
- Users and groups keep the numbers in `/var/lib/nixos`, which both read and write.
- `/etc/machine-id` and the SSH host keys are the same on both.
- Epitaph writes [journal files](nixos.md#journal-files) to `/var/log/journal`, and `journalctl` of either system finds the boots of both.
