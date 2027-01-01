# Epitaph on an installed machine

A machine that runs NixOS with systemd-boot can run Epitaph from the same root filesystem, for good. There are two ways, each a module of the flake:

- `nixosModules.alone` has [Epitaph take the place of Linux](#epitaph-alone). A generation is one system, and the machine returns to an older generation when one does not come up.
- `nixosModules.default` runs [Epitaph beside NixOS](#epitaph-beside-nixos). Each generation has both, and the machine returns to NixOS on Linux when Epitaph does not come up.

A machine can go from one to the other by a switch. Both need [the same of the machine](#requirements) and share [most options](#options). To try Epitaph for one boot without writing to the root, see [a one-time boot beside NixOS](boot.md#a-one-time-boot-beside-nixos).

## Epitaph alone

```nix
{
  inputs.epitaph.url = "github:GustavoWidman/epitaph-os/stable";
  outputs = { nixpkgs, epitaph, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        epitaph.nixosModules.alone
      ];
    };
  };
}
```

Then run `nixos-rebuild boot` and restart. On Linux `switch` and `test` refuse such a generation, as its units are for Epitaph. Once Epitaph runs, `nixos-rebuild` does all that it does on Linux.

A generation has Epitaph's kernel and initramfs where others have those of Linux, and no kernel, module or initrd of Linux is built or downloaded for it. Options for these, such as `boot.kernelPackages`, have no effect. The boot entries come from NixOS's own installer for systemd-boot, along with their names, their titles and `configurationLimit`. What `/run/current-system` names is the generation itself, so tools that compare it with the system profile need nothing special.

### A new generation

The module turns on `boot.loader.systemd-boot.bootCounting` with one try, so the entry of a new generation is `nixos-…+1.conf`:

1. systemd-boot takes the try before it starts the kernel, by a new name for the file.
2. The boot has `boot.epitaph.deadline` to be confirmed. `epitaph-confirm.service` runs the commands of `boot.epitaph.confirm` until they succeed, and `boot-complete.target` waits for it.
3. `systemd-bless-boot.service` then takes the count out of the name. From there on the generation starts whenever the machine does, also after a crash or a power cut.

A boot that does not get there ends in a reset, as [the other module's](#a-boot-that-fails) does, and systemd-boot starts the newest entry that has a try left or no count. That is the generation from before, or Linux if there was none. So keep one that works: the module refuses a `configurationLimit` of 1, and `nix-collect-garbage -d` leaves only the generation that the profile is at. More tries are for a check that may fail without a fault of the generation, as `boot.loader.systemd-boot.bootCounting.tries = 2;`.

**The entry of a failed generation stays without a try.** NixOS's installer keeps the file of an entry that has not changed, so the same configuration once more does not start by itself. The switch says so and names the command that starts it one more time, `bootctl set-oneshot nixos-….conf`. A boot of it that is confirmed is as good as the first. Any change of the configuration makes a new entry with a try.

systemd-boot needs firmware that can rename a file on the ESP. Without that it starts the entry all the same, so a generation that fails would start again and again. `epitaph-confirm.service` says in the journal of a good boot if the count is still there. On such a machine pick another entry in the menu when a generation fails.

### A generation that was confirmed

The entry has no count, so its boot has nothing to return to, and the checks of `boot.epitaph.confirm` do not hold it up: the deadline ends once `multi-user.target` is there. From then on [the watchdog](boot.md#the-watchdog) and `boot.epitaph.patience` are there as they are [beside NixOS](#a-confirmed-boot-that-ends-badly), and the machine starts the same generation after both.

A boot that ends in rescue or emergency mode does not get to `multi-user.target`, so the machine restarts at the end of the deadline, each time. To work there, turn the deadline off first:

```sh
echo 0 > /proc/sys/kernel/epitaph_trial
```

### Another kernel without a restart

`systemctl kexec`, `epitaph-next-kernel start` and `boot.epitaph.nextKernelOnSwitch` work as they do [beside NixOS](#the-kernel-of-a-switch), with the kernel of the default entry. systemd-boot has no part in such a start and takes no try, and systemd does not count it as a boot of the entry. So the new kernel has its deadline and its checks, but **the generation has its try still ahead**: the next start through the firmware takes it, and leads to the generation from before if it fails.

### The way there and back

- From Linux, `nixos-rebuild boot` and a restart. The older generations stay in the menu with their Linux. The machine returns to the last of them if the first boot of Epitaph fails.
- From Epitaph beside NixOS, `switch` or `boot`, without `boot.epitaph.enable`, `configuration` and `restarts` in the configuration, which this module has not. It removes the entries, the files on the ESP and the state of the other module. The older generations stay in the menu, each with its Linux.
- To Epitaph beside NixOS, a switch to a generation with the other module, which begins as on a machine that has never had it.
- To Linux, `nixos-rebuild boot` without the module, and a restart.

## Epitaph beside NixOS

```nix
{
  inputs.epitaph.url = "github:GustavoWidman/epitaph-os/stable";
  outputs = { nixpkgs, epitaph, ... }: {
    nixosConfigurations.machine = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        epitaph.nixosModules.default
        { boot.epitaph.enable = true; }
      ];
    };
  };
}
```

Then run `nixos-rebuild switch` or `boot`, and restart. The first boot of Epitaph also finds out whether [the firmware counts boots](#the-count). Later switches work from either system. The sections from [Generations](#generations) to [Removing Epitaph](#removing-epitaph) are about this module.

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

These settings work from the switch after the one that adds them. For the first, pass them to `nixos-rebuild` as `--option extra-substituters` and `--option extra-trusted-public-keys`, as root.

Leave `inputs.epitaph.inputs.nixpkgs.follows` out of the machine's flake. The input `epitaph` keeps a nixpkgs of its own, for the package alone, and with another one every machine compiles.

Nix compiles the package instead, for some minutes and with a Rust toolchain that it downloads, in these cases:

- The cache does not answer. `fallback = true` in the Nix settings is needed if it fails in the middle of a download.
- The input `epitaph` follows another nixpkgs. The programs then come from another compiler and have another store path.
- The input names a commit that is not a release, such as the head of `main`, or a release with more than three after it.

The result is the same system. The [releases](https://github.com/GustavoWidman/epitaph-os/releases) have the same programs as archives, for `boot.epitaph.package` on a machine that should do neither.

## Options

Both modules have these options, but for `configuration` and `restarts`, which only the one beside NixOS has.

- `boot.epitaph.package` has the kernel, the loader and the programs. By default it is the package `epitaph` of the flake that the module comes from, so both have the same version. The flake's packages `kernel`, `loader` and `init` build the parts.
- `boot.epitaph.configuration` is NixOS configuration for the machine on Epitaph alone. The machine is evaluated a second time for Epitaph, with the packages of the first. A definition of `nixpkgs.*` in here gives Epitaph a package set of its own, and an evaluation then takes longer.
- `boot.epitaph.journal`, on by default, keeps Epitaph's journal in the files that NixOS writes too.
- `boot.epitaph.confirm` has shell commands that say whether a boot is good. They run after `multi-user.target`, again and again until they succeed. A boot that ended in rescue or emergency mode, or whose `local-fs.target` or `multi-user.target` is not active, is never confirmed, whatever they say. The module's own wait for `network-online.target` and, if OpenSSH is enabled, for its greeting at an address of the machine. That says nothing about the firewall, the keys or the way to the machine, so a machine that nobody can walk to should also check something that needs them, such as a connection to another machine. A definition adds commands after those. One with `lib.mkForce` replaces them.
- `boot.epitaph.deadline` is after how many seconds the kernel resets a machine that did not get there, 300 by default. The service manager restarts it in order before that, by a third of the time and at most 90 seconds, so by default a boot has 210 seconds to be confirmed.
- `boot.epitaph.patience` is how many seconds those checks may fail in a row on a confirmed machine before it restarts, 1800 by default. `null` turns that off.
- `boot.epitaph.watchdog` is how many seconds after a hang of the kernel or of the service manager a confirmed machine resets, 300 by default. `null` turns that off. A change takes effect at the next start of Epitaph.
- `boot.epitaph.restarts` is how many times in a row the machine starts Epitaph again after a boot that was confirmed and then ended in a crash, a hang or a power cut, 3 by default. After one more it starts NixOS. With 0 [the first such end](#a-confirmed-boot-that-ends-badly) leads to NixOS.
- `boot.epitaph.nextKernelOnSwitch`, off by default, has a switch also start [the kernel that it brings](#the-kernel-of-a-switch), under the running services.

## Requirements

The machine needs systemd-boot 260 or newer, an ext4 root under `/dev`, and an ESP with room for the kernel, about as much as for one of Linux. The modules refuse `xbootldrMountPoint` and a `configurationLimit` of 1, which leaves nothing to return to. Beside NixOS the module counts boots itself and refuses `bootCounting`, which Epitaph alone needs and only newer releases of NixOS have. The modules also look at the configuration, or at Epitaph's half of it, for what Epitaph has not:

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

The firewall of Epitaph's half is NixOS's [with nftables](nixos.md#firewall), unless `networking.firewall.extraCommands` needs iptables. Ports that a program opens for itself with rules of iptables are closed there, and belong in `networking.firewall`. The module does that for the port of Tailscale alone.

Beside NixOS, what only NixOS should have goes into the configuration as always, and `boot.epitaph.configuration` takes it out of Epitaph's half:

```nix
boot.epitaph.configuration.fileSystems."/data".options = [ "noauto" ];
```

Epitaph does not guard a CPU with Meltdown, such as an Intel one from before Cascade Lake, so do not run programs you do not trust on such a machine, in a container either. A line at boot says so there, and [the kernel's guards](architecture.md#leaks-of-the-cpu) has the other leaks.

Epitaph's loader is not signed, so with Secure Boot on the firmware starts no Epitaph. The machine keeps starting NixOS, or the last generation with Linux, and a switch to Epitaph beside NixOS says so. [What does not work](nixos.md#what-does-not-work) applies as well.

## Generations

A generation of the machine is one of NixOS as always, with a second system in it, `epitaph`. That is the same configuration with units and activation built for Epitaph's service manager. Because it is part of the generation, a half for Epitaph that does not evaluate or build fails the whole build, and `nixos-rebuild` stops before it changes the machine.

On NixOS, `switch-to-configuration` does what it always did. It first removes a `loader.tmp` that a power cut left on the ESP, with which the installer of NixOS would fail. On Epitaph, `switch` first installs the boot entries and then starts the Epitaph half in place of the running one, `test` does only the latter, and `boot` only the former. One that begins while another runs, or while [the kernel changes](#without-the-firmware), waits for the end of that.

A generation without the module can be switched to from Epitaph as well, with `switch`, `test` or `boot`. Its `switch` starts its services under the running service manager and kernel of Epitaph, and makes NixOS the default, which the next start then gets. A switch back to a generation with the module works from there and from NixOS. The switch may run in an SSH session, as deployment tools have it. The session outlives the restart of sshd and dhcpcd, but on the way to the generation without the module new connections wait for several seconds: dhcpcd then has NixOS's settings, with which it [checks its address](nixos.md) before it uses it.

A generation with another release of Epitaph waits for the next start, or for [one of its kernel alone](#the-kernel-of-a-switch). The switch starts its services, leaves the running kernel and service manager alone and gives the new entry its one try. If the new release fails, the machine starts [the NixOS that ran last](#the-nixos-to-return-to), not the release that ran before.

To tell whether a restart is due, compare the links `kernel` and `initrd` of `/run/booted-system` and `/run/current-system`. On Epitaph they name its kernel and its initramfs. They change with each release, also with one whose kernel has the same bytes. Once another kernel has started [under the running services](#without-the-firmware), `/run/booted-system` names the system of that one. `kernel-modules` is there too and always the same, as Epitaph has no modules. The links right in a generation, such as those of `/nix/var/nix/profiles/system`, are those of Linux, so on Epitaph a tool has to read them in `/nix/var/nix/profiles/system/epitaph`. The module has `system.autoUpgrade` do that. With `allowReboot` it restarts the machine for another release of Epitaph and for a generation without the module, but not for another kernel of Linux. If a release of NixOS compares in another way, the evaluation fails and names the option to turn off.

The running system on Epitaph is the generation's half, so `/run/current-system` names another store path than the profile, even when nothing is out of date. `epitaph-installed status` says what runs. `nixos-rebuild`, deploy-rs and morph go by the profile and do not notice, but a tool that expects the two paths to be equal is wrong on Epitaph:

- `colmena apply --reboot` waits until the machine is back and then ends with an error, although the restart was good. It leaves out the keys with `uploadAt = "post-activation"`, which `colmena upload-keys` uploads. Without `--reboot` colmena does not compare.
- comin says after a deployment with `boot` that a restart is due, also once the machine has restarted.
- `nh os info` warns that the profile is out of sync and marks no generation as the running one.

A switch goes through the generation, as in `/nix/var/nix/profiles/system/bin/switch-to-configuration`. The half has no boot loader, so `/run/current-system/bin/switch-to-configuration boot` only prints a warning that says so, and `switch` there does what `test` does.

## Boot entries

After NixOS writes its entries, `nixos/installed/entries.py` gives each generation that has a half for Epitaph an entry of its own. Generations with the same system share one, which has the title of the one that the system profile is at, or else of the newest. Before that title stands the version of Epitaph, from the name of `boot.epitaph.package`, and the version of Linux in it is left out. Entries and files go once no generation names them. The kernel, the loader and the initramfs are in `/EFI/epitaph`, named by their contents, so that generations share them. Each of the files is written beside its final name, synced and renamed. A switch reads those that are there and writes a damaged one again. Before a copy the script checks that the ESP has room for it and for a kernel and an initrd of NixOS as large as those of the generation, with 1 MiB to spare, so that the next `nixos-rebuild` does not find a full ESP. If it has none for the new generation, the switch fails and the machine starts NixOS. The same goes for a kernel's command line of more than 3792 characters, which [the loader refuses](boot.md).

### The count

The name of an entry, such as `epitaph-0123+1.conf`, says that it has one try left. systemd-boot renames it to `epitaph-0123+0-1.conf` before it starts the kernel. `preferred` in `loader.conf` selects Epitaph's entry only while it has tries. `default` selects that of [the NixOS to return to](#the-nixos-to-return-to). The sort key puts each entry of Epitaph behind that of its generation, so systemd-boot also starts NixOS if `loader.conf` is lost. The entry names the loader with `linux`, not `efi`, as systemd-boot counts no boots of an entry with `efi`.

1. A switch gives the entry its try.
2. The boot takes it.
3. Once the boot is good, `epitaph-confirm.service` gives it back.

So nothing has to work for the machine to return to NixOS: not the kernel, not the disk, not the program that would have noticed. NixOS then stays until the next `switch` or `boot`.

The exception is an entry that the EFI variable `LoaderEntryDefault` names, as `bootctl set-default` or the key `d` in the menu sets it. It starts whether it has tries or not. A switch warns if that is one of Epitaph.

The second number counts the boots of an entry. That number stays when the entry gets its try back: `epitaph-0123+0-1.conf` becomes `epitaph-0123+1-1.conf`, and the next boot makes that `epitaph-0123+0-2.conf`. The new file is on the disk before the old one goes. If the power goes in between, both are there, and the next boot still takes the try, as it meets no file with the name it needs. The name of an entry also has the hash of its contents, so a file that was cut short is not given a try. The new file needs a free cluster on the ESP. If there is none, the entry stays without a try and the machine starts NixOS next.

This needs firmware that can rename a file on the ESP. systemd-boot starts the entry even if it cannot, and then a boot that fails would repeat for ever. So the first switch leaves NixOS the default and selects Epitaph for one boot with an EFI variable. When that boot is confirmed, the service looks at the entry's name. If the count fell, it notes so in `/var/lib/epitaph/counts` and prefers Epitaph from then on. A switch back to a generation without the module, as after a deployment that failed, takes the variable away: `epitaph-left.service` runs on NixOS for that, as the other generation's installer does not know of it. After such a switch with `boot`, which stops no service, Epitaph does start once, but is not preferred after that. If the count did not fall, NixOS stays the default, and the journal and each switch say so. Epitaph then starts with `bootctl set-oneshot`, which NixOS can do. Remove the file to test again, for example after an update of the firmware.

### The NixOS to return to

A switch on NixOS makes the NixOS of the new generation the default at once, as without the module. After a switch on Epitaph nobody has seen the new NixOS start, so the default stays the one of before. Once the new one runs, for example because somebody picked it in the boot menu or with `bootctl set-oneshot`, and passes the checks of `boot.epitaph.confirm`, `epitaph-seen.service` makes it the default.

That NixOS stays until another takes its place, even if its generation goes, by `nix-collect-garbage -d` or `configurationLimit`:

- `/nix/var/nix/gcroots/epitaph-nixos` keeps it in the store.
- The installer of NixOS removes its entry, kernel and initrd from the ESP. The part of the module that runs right after it writes them again from the store, as `epitaph-nixos-*.conf` and in `/EFI/epitaph`. If the power goes between the two, the default is the new NixOS.
- An initrd with secrets or with files from outside the store cannot be written again. With one, or if the ESP has no room, the switch says so and makes the new NixOS the default.

### Without the firmware

`systemctl kexec` starts the kernel of [the entry that systemd-boot would start](nixos.md#a-new-kernel-without-the-firmware), but systemd-boot has no part in it and takes no try. The boot has its deadline as always. If it fails, the firmware starts the same entry once more, which takes the try, and NixOS after that. A boot that was started like this says nothing about the firmware, so it does not decide whether the firmware counts. While NixOS is the default, `systemctl kexec` refuses and `systemctl reboot` is the way to restart.

`epitaph-next-kernel start` starts the kernel of the same entry [under the running services](nixos.md#a-new-kernel-under-the-running-services). That counts as the end of one boot, in order, and the start of another. The new kernel has its own deadline, and `epitaph-confirm.service` starts again, runs its checks and confirms it. Until then the tool refuses another change. If the checks do not pass, the service manager restarts the machine before the deadline, and if the kernel panics, it resets after five seconds. In both cases the firmware starts the same entry once more, which takes the try, and NixOS after that. The kernel of before does not come back.

Both commands need an entry with a try left, and each switch gives one to the entry that it installs. With `boot.epitaph.restarts = 0` a confirmed boot has none left, so they work after a switch and refuse until the next. `epitaph-next-kernel start` does nothing in either case if the kernel of the last switch runs already.

### The kernel of a switch

With this, a `nixos-rebuild switch` on Epitaph that brings another kernel also starts it under the running services:

```nix
boot.epitaph.nextKernelOnSwitch = true;
```

The switch comes to its end first, and its result does not depend on the kernel. Five seconds later `epitaph-next-kernel-on-switch.service` does what `epitaph-next-kernel start` does. So nothing happens if the kernel is the one that runs, and `journalctl -u epitaph-next-kernel-on-switch` then names the settings that the new generation has for it, if they are others. The new kernel has to be confirmed [as after any start](#without-the-firmware). Nothing starts a kernel after `boot`, `test` or `dry-activate`, at a boot, after a switch from NixOS, or if `switch` ends with an error, also with one about a single unit that failed.

If something is in the way, the machine goes on with the kernel that it has, and all units are there again. The service says why, and tries once more after ten minutes, when a session or a build may be over. If that is refused too, the service has failed, which a monitor of failed units sees, and the kernel waits for the next switch or start of the machine.

A switch that begins while the kernel changes waits for the end of that. One right after another is no problem either: its kernel starts once the one before it is confirmed.

This needs no restart of the machine first, also not with a service manager from a release without this option. Whether there is something to start is up to the command of the new generation. Only the change itself is done by [the program of the boot](nixos.md#a-new-kernel-under-the-running-services).

### A boot that fails

The kernel resets the machine when the deadline passes, [as in a boot on trial](boot.md#a-boot-on-trial). That covers a program, a driver or a CPU that hangs. A panic resets it after five seconds.

What the kernel said last is in the firmware's variables then, in the form that Linux uses. NixOS puts it under `/var/lib/systemd/pstore` as it starts, with the text in `dmesg.txt`, if its kernel has the module `efi_pstore` and its systemd-pstore is on, as they are by default.

After a failed boot the machine starts NixOS on every restart. It does not try Epitaph again until the next `nixos-rebuild switch` or `boot`, even of the same configuration.

**The machine may then run an older generation than its profile names.** A deployment tool that switched on Epitaph sees `/nix/var/nix/profiles/system` name the generation whose boot failed, while `/run/current-system` and `/run/booted-system` name the one that runs. `epitaph-installed status`, as root, names both:

```
runs:       NixOS (Generation 41 …)
            /nix/store/…-nixos-system-machine
installed:  Epitaph 0.252.4 (NixOS (Generation 42 …))
            its boot failed, and it starts again after the next switch
falls back: NixOS (Generation 41 …)
            /nix/store/…-nixos-system-machine
firmware:   counts boots
```

`/var/lib/epitaph/chosen` has the entry of the installed generation, and `/var/lib/epitaph/nixos` the NixOS to return to.

How long the machine is away after a failed boot is a sum:

- The reset. A panic takes five seconds. A service manager that runs restarts the machine in order after two thirds of `boot.epitaph.deadline`, or 90 seconds before it if that is later. Anything else takes until the deadline itself. Both count from the start of the kernel.
- The firmware and the menu of systemd-boot, as at every start.
- The boot of NixOS until the network is up and OpenSSH listens.

The deadline bounds only the first part, and only once the kernel has its timer. Before the loader takes over from the firmware, the firmware's own watchdog of five minutes applies. Between the two nothing resets the machine, and somebody has to turn it off and on. NixOS starts then, because the try is spent.

### A confirmed boot that ends badly

A confirmed boot has no deadline, but [a watchdog](boot.md#the-watchdog). If the kernel or the service manager hangs, the machine resets after `boot.epitaph.watchdog`, and if the end of a shutdown hangs, after twice that. The service manager runs on while a service or the network fails, so the watchdog says nothing about those.

The service manager renews the watchdog five times in each period, and the kernel waits half a minute more once it is over. So by default the reset comes 270 to 330 seconds after the hang. The firmware, the menu and the boot of the next system come on top.

The watchdog is a deadline in the kernel. Each CPU looks at it in its timer interrupt and in the kernel's loops that wait with interrupts masked, such as those for a lock, so one CPU that still does either is enough. If every CPU is stuck with interrupts masked outside those loops, or if the timers of all CPUs have stopped, [a timer of the chipset](boot.md#the-hardware-watchdog) resets the machine 10 seconds after the deadline. Many Intel and AMD machines have one. **Nothing resets a machine without one from such a hang**, which includes every aarch64 machine. Then only a reset from outside helps, such as that of a hypervisor or a management controller.

For these `epitaph-watch.service` runs the commands of `boot.epitaph.confirm` again, every two minutes. When they have failed for `boot.epitaph.patience` in a row, it restarts the machine in order. The module's own commands ask nothing of another machine: they fail when the default route is gone, as after a lease that was not renewed, when a service that brings the network up has failed, or when sshd does not answer. So an outage elsewhere does not restart the machine. A command of your own that needs another machine should succeed if `EPITAPH_CONFIRMED` is set, as it is in these rounds. In rescue and emergency mode the rounds are left out, as sshd is down there on purpose, and the time starts anew.

If a confirmed boot crashes, or the watchdog or failing checks end it, the machine starts Epitaph again, for `boot.epitaph.restarts` times in a row. With the default, after three boots in a row that were confirmed and ended like that, the fourth one does not get its try back, and the next start is NixOS unless that boot shuts down in order. With 0 no boot gets its try back before it shuts down in order, so any other end leads to NixOS.

**A power cut counts too**, and so does a reset from outside: the machine cannot tell them from a crash. With 0 a machine that lost its power starts NixOS and stays there until the next switch. A switch on Epitaph gives the entry that it installs a try whatever the number is, so after a crash that follows it Epitaph starts once more.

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

### Removing Epitaph

Only the module collects its entries and files. A switch to a generation without it makes NixOS the default, but leaves `/EFI/epitaph` and the entries `epitaph-*.conf` on the ESP. The entries stay in the boot menu, and stop working once the garbage collector takes their generations. Remove them from NixOS, here with the ESP at `/boot`:

```sh
rm -rf /boot/EFI/epitaph /boot/loader/entries/epitaph-*.conf /var/lib/epitaph /nix/var/nix/gcroots/epitaph-{nixos,programs}
bootctl set-oneshot ""
```

The second command cancels a first boot of Epitaph that has not happened yet. A generation with the module installs all of it again when it is activated.

## Root filesystem

The initramfs has two programs, Epitaph's init under the name `epitaph-root` and the generation's e2fsck. The first waits for the uevent of the device that `fileSystems."/"` names, for at most 90 seconds, and runs e2fsck as NixOS's initrd does. While e2fsck reads, writes or computes, the deadline of the boot stands still, for an hour at most, so a large disk that has to be checked is not reset halfway. If e2fsck corrects errors that need a restart, or leaves some, the boot fails. Then it mounts the root with the configured options and starts the service manager of the generation, which `epitaph.system=` on the command line names, or `init=` as on every NixOS. It writes to the kernel's log how long it took.

The service manager mounts the other filesystems, `/boot` among them, from `/etc/fstab`.

## State

Epitaph and NixOS on Linux use the same `/etc`, `/var` and `/nix`, beside each other and in one generation after the other.

- NixOS points `/etc/static` at its own files on each boot, and so does Epitaph. Epitaph installs its files again whenever it finds those of NixOS, and removes the links and copies that only NixOS had.
- Users and groups keep the numbers in `/var/lib/nixos`, which both read and write.
- `/etc/machine-id` and the SSH host keys are the same on both.
- Epitaph writes [journal files](nixos.md#journal-files) to `/var/log/journal` unless `boot.epitaph.journal` is off, and `journalctl` of either system finds the boots of both.
