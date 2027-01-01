# NixOS

A NixOS configuration boots on Epitaph, and on Linux, under systemd or under Epitaph's own service manager. The manager reads the unit files NixOS generated. NixOS itself is not patched: the manager goes in through the options `boot.systemdExecutable` and `systemd.package`, and a configuration that does not set them runs the systemd of nixpkgs.

## Boot your own machine

This section boots a configuration in QEMU. To run it on a machine that has NixOS, see [installed.md](installed.md).

Save this as `machine.nix`. Use a throwaway password here because `initialPassword` puts it in the Nix store.

```nix
{ pkgs, foreignPkgs, ... }:
{
  system.stateVersion = "26.05";
  users.users.root.initialPassword = "epitaph";
  environment.systemPackages = [ pkgs.hello pkgs.curl ];
  environment.etc."foreign/uname".source = "${foreignPkgs.coreutils}/bin/uname";
}
```

```sh
nix develop -c cargo xtask run aarch64 --nixos ./machine.nix
nix develop -c cargo xtask run x86_64 --nixos ./machine.nix
```

Add `--disk-size 16G` to `--nixos` or `--with` for a 16 GiB root filesystem. Free space in the sparse image takes no space on the host until written.

Add `--accel native` to require hardware acceleration on a host of the same architecture. The default uses it when available. Log in as `root` with password `epitaph` on this terminal, or add `--screen` to use the console in a window.

```sh
hello
uname -m
/etc/foreign/uname -m
poweroff
```

On aarch64 the two copies of `uname` print `aarch64` and `x86_64`. On x86_64 the order reverses. The flake gives each module `foreignPkgs`, nixpkgs for the other Linux architecture. The link in `/etc` brings the foreign program and its libraries onto the disk while leaving the native `uname` on PATH.

Repeat `--nixos FILE` to combine modules. Paths are relative to the directory you run from. xtask adds `nixos/epitaph.nix` and the disk settings in `nixos/run.nix`. Your modules replace the test configuration. The manual defaults to off.

For a system evaluated by another flake, build its `config.system.build.toplevel` and pass the result link to `--nixos-system ./result` in place of `--nixos FILE`. Before building it, add `nixos/epitaph.nix` from this repository to that configuration's modules, along with the `disk` settings in `nixos/run.nix`. xtask uses the resulting closure as is and makes the same fresh disk.

Nix is on by default, with the NixOS build users, sandbox and socket-activated `nix-daemon`. Set `nix.enable = false;` to leave them out. Every run builds a fresh `build/<arch>/run-nixos.img`, so changes you make in the guest disappear on the next run. The machine defaults to 4 GiB of memory.

QEMU leases 10.0.2.15 to the only guest on its private network.

Set packages and SSH access in the module. `--with` and `--ssh` conflict with `--nixos`. With `--net` or `--card`, QEMU forwards the printed port on 127.0.0.1 to guest port 22. For example, set `services.openssh.enable = true;`, configure a user with an authorized key and connect with `ssh -p 2222 user@127.0.0.1` if the printed port is 2222. A fresh disk also means fresh SSH host keys.

### Fetch and build packages

Use `--net` for network access and `--disk-size` to make room for nixpkgs and the packages it fetches.

```sh
nix develop -c cargo xtask run aarch64 --nixos ./machine.nix --net --disk-size 8G
```

Root and ordinary users can fetch packages from cache.nixos.org. These commands run native Hello and x86_64 Helix on aarch64.

```sh
nix shell --extra-experimental-features 'nix-command flakes' nixpkgs#hello -c hello
nix shell --extra-experimental-features 'nix-command flakes' --system x86_64-linux nixpkgs#helix -c hx --version
```

On x86_64 use `--system aarch64-linux` for the other architecture. With the translator enabled, `nixos/epitaph.nix` adds the other architecture to Nix's `extra-platforms` and defaults `always-allow-substitutes` to true. This lets Nix fetch even small wrappers that nixpkgs normally builds locally.

Builds for either architecture run in Nix's sandbox with its syscall filter on. The filter is the machine's, and it sees a translated builder's calls as the machine's calls; [translators.md](translators.md#calls) says how.

## The configuration

| File | What it holds |
| --- | --- |
| `nixos/configuration.nix` | The machine the `nixos` boot runs: an ext4 root, OpenSSH, nginx and the firewall. An ordinary module. |
| `nixos/epitaph.nix` | Boots a configuration under Epitaph's service manager, registers the store paths and configures Nix for the translator. |
| `nixos/run.nix` | Combines the modules given to `run --nixos` with `epitaph.nix` and the settings for the root disk and network. |
| `nixos/server.nix` | What the `server` and `server-epitaph` boots add: databases, monitoring, logs, a VPN and containers. |
| `nixos/mail.nix` | What the `mail` and `mail-epitaph` boots add: two mail servers, their filter and their names. |
| `nixos/containers.nix` | What the `containers` boot adds: Docker, Podman and containers of NixOS. |
| `nixos/tests.nix` | A user to log in as, and the service that runs the tests of `userspace/tests/nixos`. |
| `nixos/host-builders.nix` | The packages of a Linux system, put together by the host that evaluates it. |

The flake's `lib.nixos` evaluates any module list the same way, on any host:

```nix
(epitaph.lib.nixos {
  system = "aarch64-darwin"; # the host
  target = "aarch64-linux";
  modules = [ ./my-machine.nix "${epitaph}/nixos/epitaph.nix" ];
}).config.system.build.toplevel
```

The manager lives at `/usr/lib/epitaph/init`, outside the store, so a change to it does not change the system. `systemd-without-manager.nix` links `systemctl`, `journalctl`, `poweroff`, `reboot`, `halt`, `systemd-notify` and `systemd-tmpfiles` to it in a copy of the systemd package whose other programs are systemd's own. `epitaph.nix` also builds a small dynamically linked PAM helper against `linux-pam` and installs it at `/etc/epitaph/pam` for units that set `PAMName=`.

## Unit files

Every generation built with `nixos/epitaph.nix` packs the unit directory into `epitaph-units`. At boot and on `systemctl daemon-reload`, the manager reads this file from `/run/current-system`. It uses the snapshot only if its recorded store path matches the resolved `/etc/systemd/system`. A missing, invalid or out-of-date snapshot leaves the manager reading the files from disk.

The snapshot preserves the link names and targets as well as the contents of unit files and drop-ins in the store. A missing name in that tree stays missing until the generation changes. The manager still reads generators, transient units, control directories and links to mutable files from disk.

`boot.extraSystemdUnitPaths` adds directories that come before all others, through `SYSTEMD_UNIT_PATH` in `ManagerEnvironment=`. The manager reads that at boot only. A directory that is not there yet is searched from the moment it is.

A switch reloads the mount units that changed. The manager then remounts them with their new options, so what is on them stays in use.

### Generators

The manager makes the units of `/etc/fstab` and of the consoles itself, and runs the programs that `systemd.generators` and `systemd.packages` put in `/etc/systemd/system-generators`, such as Podman's for [Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html). It runs them at boot and on every `daemon-reload` as systemd does: all at once, with the three output directories, the variables that systemd sets (after those of the environment generators, through which `systemd.generatorPath` and `systemd.generatorEnvironment` arrive), and everything but `/sys`, `/run`, `/proc`, `/dev/shm` and a `/tmp` of their own read-only. What the environment generators print reaches the generators only, not the services, which differs from systemd. They have 90 seconds together. Then they and everything they started are ended, and what they wrote by then counts. The journal has what each printed and how it failed. systemd's own other generators are not run.

A boot waits for them before it loads any unit. A reload does not hold up the manager: it goes on with the units it has, so calls made in between act on the old definitions, where systemd would hold them. `daemon-reload` returns once the new units are in place. One asked for while generators run is answered by another run after that one.

The programs of `systemd.shutdown`, which NixOS puts into `/etc/systemd/system-shutdown`, run at the end of a shutdown, once every process has ended and the filesystems are unmounted or read-only: all at once, each with `poweroff`, `reboot`, `halt` or `kexec` as its argument, and for 90 seconds at most. The manager does not go back to an initramfs after that, so the image of `systemd.shutdownRamfs` and what a configuration adds to it have no effect.

A link to `/dev/null` or an empty file in `/run/systemd/system-generators` or `/etc/systemd/system-generators` masks the generator of that name, the built-in `systemd-fstab-generator`, `systemd-getty-generator`, `systemd-debug-generator` and `systemd-run-generator` included. On the kernel's command line `systemd.mask=`, `systemd.wants=`, `systemd.debug_shell`, `systemd.run=`, `fstab=`, `systemd.swap=` and the runlevel words such as `rescue` or `emergency` do what they do with systemd. `systemd.break=`, `systemd.mount-extra=`, `systemd.swap-extra=` and units from credentials are not read.

### Swap

Set `swapDevices` as usual, for example `swapDevices = [ { device = "/var/lib/swapfile"; size = 256; priority = 10; } ];` for a 256 MiB file on the ext4 root. NixOS supplies a service to create the file. A device given by `label` must already have a swap header. Epitaph puts its link under `/dev/disk/by-label` when it finds the device. On Linux, udev supplies the link. An area with `randomEncryption.enable = true` has to be a partition: a file with a `size` needs a loop disk under the volume, and Epitaph takes no swap on one.

At boot and on `daemon-reload` the manager reads the swap entries in `/etc/fstab` in both activation modes. `swap.target` requires each local area unless it has `nofail`, which makes it wanted, or `noauto`, which leaves it out. Check the example with `systemctl status var-lib-swapfile.swap` and `swapon --show`. Both kernels accept priority and discard flags. Epitaph does not yet issue discards for swap.

### File system checks

A file system in `/etc/fstab` with a pass number above 0, as NixOS writes unless `noCheck` is set, is checked before it is mounted, the ESP too. As with systemd's generator, its mount unit requires `systemd-fsck@.service` for the device and starts after it. `x-systemd.device-timeout=` bounds the wait for its device, 90 seconds without it, and `x-systemd.mount-timeout=` the mount itself. Entries for the root, network and read-only file systems, bind mounts and image files get no check, nor do types without a `fsck.<type>` in the `PATH` of `ManagerEnvironment=`. A check that leaves errors fails its unit and the mount. See `systemctl status 'systemd-fsck@*'` for the results.

### Formatting and growing file systems

`autoFormat = true` of a file system, which is `x-systemd.makefs` in `/etc/fstab`, has `systemd-makefs@.service` make it before the first mount. It runs systemd's `systemd-makefs`, which looks at the device first and leaves it alone if anything is on it. The same option on a swap area runs `mkswap`.

`autoResize = true`, which is `x-systemd.growfs`, has `systemd-growfs@.service` grow the file system to the size of its device after the mount, and `systemd-growfs-root.service` that of the root. Both run systemd's `systemd-growfs`. Epitaph's kernel grows ext4 and no other type, for which the unit fails, and an ext4 only as far as [the blocks reserved for its group descriptors](architecture.md) go. With `boot.growPartition = true`, `growpart` makes the partition of the root longer first.

The log of the boot names each option of `/etc/fstab` that has no effect, and so do the warnings of a build with `boot.epitaph.enable`. Of those for systemd these are left: `x-systemd.graceful-option`, `x-systemd.pcrfs`, `x-systemd.rw-only` and `x-systemd.validatefs`.

### Default boot ordering

`boot.epitaph.barriers` says what units with default dependencies wait for at boot. The default is `"systemd"`, and `"narrow"` lets more of them start early. PID 1 reads `/run/current-system/epitaph-manager` at boot and on `systemctl daemon-reload`. If the file is missing or unreadable, it warns once and uses `"systemd"`. A switch has PID 1 start itself again only if its program or `system.conf` is another one, as with systemd.

With `"systemd"`, services, sockets, timers and paths with default dependencies require and wait for `sysinit.target`. Services also wait for `basic.target`. With `"narrow"`, they still require `sysinit.target`, but wait only for `local-fs.target`, `systemd-tmpfiles-setup.service`, `systemd-sysctl.service` and `systemd-modules-load.service`. A unit waits for whichever of these have jobs and does not pull them in. It can start while udev is still starting or before unrelated sockets are listening. It also does not wait for other units that are ordered before `sysinit.target`, so choose `"narrow"` only if every service that needs one of these names it in `After=`. NixOS modules rely on the full order: a container needs the store paths that `register-nix-paths.service` registers, and nftables rules can name a network card that udev has yet to rename.

With `x-systemd.automount`, a file system is mounted when a program first goes into its directory, and the boot waits neither for its device nor for its server. `x-systemd.idle-timeout=` unmounts it once nobody has used it for that long; without it, or with 0, it stays. `noauto` has no effect beside it, as in systemd's generator. The program waits until the mount is there, or gets an error if it fails, and the next one tries again. `.automount` units work the same way, with `Where=`, `DirectoryMode=`, `TimeoutIdleSec=` and `ExtraOptions=`, as in NixOS's `systemd.automounts`:

```nix
fileSystems."/mnt/backup" = {
  device = "/dev/disk/by-label/backup";
  fsType = "ext4";
  options = [ "x-systemd.automount" "x-systemd.idle-timeout=10min" ];
};
```

`systemctl status mnt-backup.automount` says whether it waits for a visitor or is mounted, and `systemctl stop mnt-backup.automount` unmounts it and leaves the plain directory. `systemd-mount --automount=yes` cannot make one while the system runs.

A boot that cannot mount a filesystem of `/etc/fstab` ends in emergency mode under both, as with systemd. `local-fs.target` fails and starts `emergency.target`, which takes the place of `sysinit.target`. Units that require `sysinit.target` do not start, and those that are up already stop. The option `nofail` lets the boot go on without that filesystem, and `systemd.enableEmergencyMode = false` without any that fails.

`OnCalendar=` goes by the clocks of the zone in `/etc/localtime`, or by those of the zone that ends the expression, as in `12:00 Europe/Berlin`. `@` and seconds since the epoch are that time alone. The rules at a change of the clocks are those of systemd: a time that they skip does not come that day, and one that they show twice comes once. When `/etc/localtime` becomes another zone, the manager works out anew when its timers are due, and so it does when somebody sets the clock. `systemctl show`, `systemctl status` and the `journalctl` of the log in memory print times on the same clocks. That `journalctl` also takes a date after `--since` on them, unless a zone ends it, as in the dates of `systemctl show`. On a machine without `/etc/localtime` it prints UTC.

Explicit dependencies, mount and slice requirements, shutdown order and units with `DefaultDependencies=no` are unchanged. The normal boot still reaches `sysinit.target` and `basic.target`, and `multi-user.target` still waits for the units it orders after.

A service that needs a device node can require and order itself after the corresponding `.device` unit. A node or disk link can be ready before udev runs. To wait for a particular udev rule, use a device alias supplied by that rule. A service that needs an online network should pull in and order itself after `network-online.target` under either policy. To restore the full defaults for one unit, put `X-Epitaph-DefaultBarriers=systemd` in its `[Unit]` section. For example, in NixOS use

```nix
systemd.services.example.unitConfig.X-Epitaph-DefaultBarriers = "systemd";
```

### The hardware clock

The kernel takes the hardware clock for one that shows UTC. With `time.hardwareClockInLocalTime` NixOS writes `LOCAL` to `/etc/adjtime`, and PID 1 then tells the kernel the offset of `/etc/localtime` at boot, which sets the clock to UTC. Otherwise it tells the kernel the zone UTC. The first zone that the kernel hears of moves the clock, as on Linux, and `timedatectl set-timezone` tells it one.

### Ctrl-Alt-Del

PID 1 has the kernel send it `SIGINT` for the keys and starts `ctrl-alt-del.target`, which NixOS makes a link to the unit of `systemd.ctrlAltDelUnit`, `reboot.target` by default. So the units stop and the filesystems are unmounted before the machine restarts. Once the units have stopped, or if PID 1 fails, the kernel restarts the machine for the keys at once. Whoever presses them more than seven times within two seconds gets `CtrlAltDelBurstAction=` of `system.conf`: `reboot-force` unless it says otherwise, which waits for no unit.

### A new kernel without the firmware

While a kernel is loaded with `kexec_file_load`, `systemctl reboot` and `reboot` stop the units as always and then start that kernel instead of the firmware. `systemctl kexec` does the same. If no kernel is loaded, it first loads the one that systemd-boot would start by itself, with the initramfs and the command line of its entry. `systemctl reboot --force` always goes through the firmware. A unit's `SuccessAction=`, `FailureAction=` and similar take `kexec` and `kexec-force`, and PID 1 takes `SIGRTMIN+6` for `kexec.target`. If the kernel is gone by the time the units have stopped, the machine restarts through the firmware. [boot.md](boot.md#starting-another-kernel) says what kernels can be loaded and what happens to the machine.

To find that entry, `systemctl kexec` reads `loader/loader.conf` and `loader/entries` on the first of `/efi`, `/boot` and `/boot/efi` that has them. As in systemd-boot, the entry that `preferred` matches comes first unless its count of tries is at zero, and then the one that `default` matches. The kernel and the initramfs are those that Epitaph's loader would take: the files in `epitaph.kernel=` and `epitaph.initramfs=`, or else [the kernel in the loader's own file](boot.md#loader-and-kernel-in-one-file) and the `initrd` of the entry, or else the loader's own defaults. The command line is that of the entry with `epitaph.kexec` added. The command fails and the machine keeps running if

- neither setting matches an entry, or one matches several, where systemd-boot goes by the order of its menu,
- a setting starts with `@`, such as `@saved`,
- the entry starts another system, such as NixOS on Linux, which needs the firmware,
- the kernel or the initramfs that the entry names is missing, or the entry has more than one `initrd`.

It does not know of a choice in an EFI variable, such as that of `bootctl set-oneshot`.

### A new kernel under the running services

`epitaph-next-kernel start`, as root, starts the kernel of the same entry while the services go on, if it is another one than the one that runs. They keep their processes, files and connections, and see a pause. A unit with something that no kernel takes over stops for that and starts again, and what it holds only in its memory is lost. The areas of `swapDevices` stay on with what is in them, encrypted ones with the key that they have. `epitaph-next-kernel` alone shows which units those are, and what stands in the way. [boot.md](boot.md#the-next-kernel-under-the-units-of-a-service-manager) has all of it: what is refused, what happens if it fails, and what the units see.

The kernel has to be that of the generation whose services run. After `nixos-rebuild switch` it is, and after `nixos-rebuild boot` it is not, which takes a restart. After the start `/run/booted-system` names that generation, so a tool that compares it with `/run/current-system`, such as `system.autoUpgrade` with `allowReboot`, finds that no restart is due. An installed machine can have [each switch start its kernel](installed.md#the-kernel-of-a-switch) by itself.

The service manager and the tools that come with it stay those that the machine booted with until it restarts. The link `epitaph-programs` in `/nix/var/nix/gcroots` keeps them in the store, also once their generation is gone. On an [installed machine](installed.md) the command `epitaph-next-kernel` is that of the generation whose services run, so what it looks at is up to date without a restart. Only the unit that it starts, which stops units and starts the kernel, runs the program of the boot.

### DHCP at boot

dhcpcd waits before its first DHCP request and router solicitation, for a random time of up to two seconds, so that machines that start together do not all ask at once. `network-online.target` and every service behind it wait too. `nixos/network.nix` puts `nodelay` first in `networking.dhcpcd.extraConfig`, which makes dhcpcd ask at once, as systemd-networkd does. NixOS writes an `interface` block for each interface with a static IPv6 address before these lines, so on such a machine `nodelay` and `noarp` hold for the last of those interfaces only.

NixOS keeps dhcpcd off an interface that has a static address, unless that interface sets `useDHCP = true;`. With `networking.useDHCP` still on, as in a generated hardware configuration, and no other interface, dhcpcd gets no lease and holds `network-online.target` back for 30 seconds. `nixos/network.nix` sets `networking.dhcpcd.wait` to `"background"` when an interface has a static IPv4 address, `networking.defaultGateway` and `networking.nameservers` are set and no interface asks for DHCP. The target then waits for the address and the gateway alone. Set `networking.dhcpcd.wait = "any";` if a service needs the lease of another interface.

At boot dhcpcd asks the server to confirm the lease it had before. By default it then asks the network with ARP for about five seconds whether another machine has the address, even if the server has just confirmed it. `nixos/network.nix` adds `noarp`, so the address is in use as soon as the server answers. systemd-networkd leaves this check out by default too. Without it dhcpcd does not notice that another machine uses the address, and it does not fall back to a link-local address when no server answers. Set `boot.epitaph.dhcpAddressCheck = true;` to get both back.

To get dhcpcd's defaults back, set `networking.dhcpcd.extraConfig = lib.mkForce "";`.

## Compiled activation

Set `boot.epitaph.compiled.enable = true;` on a machine that imports `nixos/epitaph.nix`. The build writes a manifest, `epitaph-activation`, and a table, `epitaph-activation-report`, in the system profile. To see how the current generation boots, run

```sh
cat /run/current-system/epitaph-activation-report
```

Each row gives the snippet, Home Manager user or operation, how it runs and why. PID 1 logs the groups which run in Bash and the report path at boot. The generation also keeps its ordinary `activate` for `switch-to-configuration`.

The build walks `system.activationScripts` in NixOS dependency order. Empty and whitespace-only snippets still order their dependants. The manager handles familiar snippets directly. Additional snippets and changes to a familiar snippet run as scripts at their place in that order. The build uses NixOS's own activation header, helper library, per-snippet error handling and exit status. If a command fails, the stock wrapper prints the snippet name and status. The shell normally goes on to the following commands. PID 1 logs a warning for a failed group and continues with the next step.

The build compiles each of these scripts to a program like those of [service scripts](#service-scripts), with the same rules for what a script may contain. The interpreter is part of the manager, so such a group starts no Bash. The commands it names still run as processes. In the report the group has the tier `program`, with the reason it is not native. A script with anything the compiler does not know runs in Bash, and the report gives that reason after `No program:`. Groups compile one by one, so a snippet in Bash does not affect a group that shares no state with it.

The header, the helper library and the `ERR` trap which records a failure compile as ordinary shell code. Commands are found in the packages that the header puts in `PATH`. The header starts the path with `/empty`, and a program runs only while that does not exist. The path of the system is known in the shell variable `systemConfig`, whose value the build cannot use to decide anything.

At boot PID 1 checks the program as it does one of a service, including the environment it needs. It then runs the program in a child with the environment, working directory and descriptors that the script would get. If the program is missing or damaged, or a check fails, PID 1 logs a warning and runs the script in Bash. Once a program has started, the script does not run.

The build parses the snippets with shfmt. A variable assignment or function definition and a later use share a shell if either is not native. So does everything between them. The build repeats this check until no more snippets have to move into a script. An indirect read can reach back to any earlier writer. A write to an unknown variable can reach forward to any later reader. Changes to options, traps, the working directory or umask keep all subsequent snippets in the same shell. Code such as `eval` can do all three. If the parser cannot read a snippet, the whole activation stays one script in Bash.

On releases without `environment.createBinSh`, the build recognizes the exact stock `binsh` snippet with the store path from `environment.binsh`. A different body or target runs as a script. On every boot PID 1 creates `/bin` if missing, applies `chmod 0755` and atomically replaces `/bin/sh` via `/bin/.sh.tmp`. If `/bin` is still a symlink to `usr/bin` after a rollback, both the mode change and the shell installation follow it. A dangling link, a regular file in place of `/bin` or another installation error triggers a warning and a retry of the stock snippet in Bash. Releases with `environment.createBinSh` enabled install `/usr/bin/sh` and link `/bin` to `usr/bin`.

With the stock `users` snippet, PID 1 reads the same `users-groups.json` as a switch. It merges accounts on every boot, including when the activation stamp matches. Existing names keep their IDs. For new names it reserves fixed IDs and IDs in use, including those recorded under `/var/lib/nixos`. It reuses an available previous allocation for the same name. Otherwise system users and groups count down from 999 to 400 and normal users count up from 1000 to 29999. Automatic subordinate ranges start at 100000 and have 65536 IDs each.

The build checks the input fields the stock program reads. Missing fields or unsupported types keep the snippet a script. At boot PID 1 warns about unusable account rows and home directory errors and continues with the other accounts. It follows symlinks to homes and preserves unchanged account files and maps. If an entry replaces a real directory with contents, those stay beside it with `.old`, or `.old.1` and so on if that is taken, added to the name. If the native update fails, PID 1 logs the error and runs the generation's stock `users` snippet in Bash before continuing with the next step.

With `users.mutableUsers = true`, locally created accounts and existing passwords survive a boot. Removing a declarative account removes its entries and leaves its home and allocation history. With `users.mutableUsers = false`, only declared accounts remain and the generation sets passwords again. PID 1 preserves the order of existing shadow entries and appends new entries in name order. It assigns subordinate ranges in declaration order. NixOS's Perl script iterates a hash for both operations, so the order on a fresh installation can differ. A switch can reorder subordinate entries and JSON keys while retaining the allocations.

The manager reads the installed account files for copied `/etc` files, wrappers, secrets, tmpfiles and Home Manager. A changed `users` snippet, an unrecognized upstream command, shared shell state or an account directory on a later mount can keep `users` a script. In that case the agenix and `etc` snippets run as scripts too. Wrappers, tmpfiles and Home Manager use their regular services.

On a direct boot the manager mounts the special filesystems and binds the store with `boot.nixStoreMountOpts`. It makes the links in `/run` after activation. On a fully native boot it installs persistent files when the manifest hash differs from `/.epitaph-activation`, or when NixOS has activated an `/etc` of its own since, whose links and copies it then removes. Removing that stamp requests a fresh installation. Boots with a script or a program repeat the file operations since those can change their results. `/.epitaph-etc` lists managed files so a change can remove obsolete entries and leave other files alone.

When resolvconf is enabled with `networking.useHostResolvConf`, the manager imports the host's `/etc/resolv.conf` after binding the store and before activation. It runs `boot.postBootCommands` after recording `/run/booted-system` and before starting services. These are separate scripts with the generation's stage 2 interpreter and search path, and run as programs where they compile. Strict mode rejects one that does not.

Generations with the NixOS `/etc` overlay, sysusers, userborn, or early mounts that need helpers or propagation changes use NixOS stage 2. The manifest selects that path before the manager changes any files. Stage 2 runs activation and starts the manager with the regular boot services.

Set `boot.epitaph.compiled.strict = true;` to reject automatic fallbacks at build time. An additional snippet is accepted if its group compiles to a program. A changed `users` snippet is not. Strict mode also retains the requirement for immutable accounts and explicit UIDs and GIDs. Explicit service exceptions and valid deferrals remain available.

For a password supplied at boot, set `users.users.<name>.hashedPasswordFile` to the absolute path of a file containing one hash. It must already be readable when the manager starts, unless it is one of the [agenix](#agenix) secrets. The manager reads it on each boot. A missing file produces a warning and leaves any configured hash in effect. Without a hash the default is a locked password. An empty hash enables passwordless login. A file containing extra fields or lines is rejected. An existing mutable password always takes precedence.

For additional snippets with code that can wait until after `multi-user.target`, list their names in `boot.epitaph.compiled.afterBoot`. They run together once in `epitaph-after-boot.service`, in dependency order. Nothing starting before that target can depend on their effects.

If a command fails, the service continues with the rest of the snippet and the snippets that follow, as in NixOS activation. The service logs each failed snippet's name and exit status in the journal and exits with status 1 at the end if any snippet failed.

Only defer a snippet if everything that needs its results can wait for the service. Strict mode rejects dependencies from compiled snippets to these deferrals, including those through an empty anchor.

### agenix

[agenix](https://github.com/ryantm/agenix) works with compiled activation. With sysusers and userborn off, its NixOS module adds the activation snippets `agenixNewGeneration`, `agenixInstall`, `agenixChown` and the anchor `agenix`. The build compiles them when the module that declares `age.secrets` defines them, whatever path it was imported from. It resolves `age.ageBin`, `age.identityPaths`, `age.secretsDir`, `age.secretsMountPoint`, `i18n.defaultLocale` and, for each enabled secret, `name`, `file`, `path`, `symlink`, `mode`, `owner` and `group`. `chmod` turns a symbolic mode into a number as it would act on the freshly decrypted 0400 file. Named owners and groups are resolved after account installation. `age.verbosity` does not apply: the manager logs no progress messages.

Before it installs the accounts, the manager does what agenix's script does on a boot. It makes the mount point with mode 0751 and mounts a tmpfs there with `nodev,nosuid,mode=0751,noswap`, or a ramfs where agenix would, in a container or with a `boot.kernelPackages` kernel older than 6.4. It makes generation 1 with mode 0751. Only identity files that can be read and are not empty are used.

The manager then starts `agenix-decrypt`, which xtask puts beside it in `/usr/lib/epitaph`, once for all the secrets. The helper decrypts them with the [age library](https://github.com/str4d/rage) on as many threads as there are CPUs, armored or binary, trying every X25519 and post-quantum identity, as `age -i <identity>...` would. It writes each secret to `<path>.tmp`, created with mode 0400. The library and its dependencies stay out of the manager. When an identity file holds anything else, such as an SSH key, a plugin identity or an identity protected by a passphrase, a secret that the helper cannot open goes to `age --decrypt -i <identity>... -o <path>.tmp <file>` with all the identities and `LANG` set to the locale, as many at once as there are CPUs. Without the helper every secret goes to age. The output file is created with mode 0400 before age writes to it. Once a secret is decrypted, the manager sets the mode, renames the file into place and makes the secret's link. It points `age.secretsDir` at the generation. After installing accounts, the manager sets the owners of the secrets and gives the mount point and generation the group `keys`. A missing identity or encrypted file, a failed decryption or a failed change of owner goes to the manager's log as a warning, that secret stays absent and the boot goes on, as with agenix. A `hashedPasswordFile` among the secrets is read once they are in place. Epitaph accepts `noswap` without listing it in `/proc/mounts`, since it never swaps the pages of a tmpfs. The manager's log says how many secrets it installed and how long they took, next to the time the rest of the manifest took.

`switch-to-configuration` runs the generation's regular activation script, and with it agenix's own snippets. They make the next generation on the same mount, point the secrets directory at it, remove the boot's generation and change the owners.

An identity can come from another activation snippet. For example,

```nix
{
  system.activationScripts.hostKey = "ssh-keygen -A";
  system.activationScripts.agenixInstall.deps = [ "hostKey" ];
}
```

runs `hostKey` before decryption. If `users` runs in Bash, agenix's three snippets share a Bash invocation with it so that the generation number survives until the final ownership changes. The same fallback handles modified agenix snippets. Keep the mount point, identities and secret paths available during activation. A later mount can hide a secret even when its script succeeds.

#### Identities the machine makes

A machine can keep a post-quantum age identity of its own and give out only its recipient. List it in `boot.epitaph.compiled.agenix.createIdentities`, and in `age.identityPaths`:

```nix
{
  age.identityPaths = [ "/etc/age/host_key" ];
  boot.epitaph.compiled.agenix.createIdentities = [
    { path = "/etc/age/host_key"; }  # publicKey defaults to "/etc/age/host_key.pub"
  ];
}
```

This replaces the usual snippet that runs `age-keygen -pq` when the key is missing and writes `age-keygen -y` of it to `$key.pub`. The build cannot make the key: everything a build makes lands in the store, which every user of the machine can read. It knows the rest, so the operation is data in the manifest. In strict mode the build fails with `boot.epitaph.compiled.agenix.createIdentities: <path> is not in age.identityPaths.` when a path is missing from `age.identityPaths`, since agenix would not decrypt with the key otherwise. Each entry is a set rather than a path so that the public key can live elsewhere.

At boot `agenix-decrypt` opens each key before it decrypts. A key that is there is read once, kept as it is and decrypts along with the other identities; the manager itself does not look at it. When the key is missing or empty, the helper makes its directory with mode 0755 if needed and writes a new identity in the format of `age-keygen -pq`, a `# created:` line in UTC, a `# public key:` line and the secret key, to a temporary file in the same directory, created with mode 0400. It syncs that file, renames it into place and decrypts with the new key in the same run. Then it compares the public key file with the key's recipient and a newline. If the file is missing or differs, the helper writes it through a temporary file with mode 0444 and renames it into place. A key that cannot be made or read, or a public key that cannot be written, goes to the manager's log as a warning, without key material, and the other identities still decrypt. Without the helper no key is made, and the log says so once. These identities need agenix to have secrets on the machine, and they apply only to compiled boots: `switch-to-configuration` runs the regular activation script, where agenix uses the key the boot made. An identity added to the configuration by a switch is made at the next boot.

### Home Manager

Compiled activation also installs homes managed by the [Home Manager NixOS module](https://github.com/nix-community/home-manager). Use `home-manager.useUserPackages = true` and `home-manager.useGlobalPkgs = true`. All inputs must be available before units start. A home directory, current-generation link, profile or bat cache under a later mount keeps that user's regular service and its ordering before login. So does a `home.uid` that is not the account's.

The build compares each activation entry with the text that Home Manager's own modules give it, and that text, with the scripts it calls and without what differs between homes, with the reviewed digests in `nixos/home-texts.nix`. They hold for Home Manager's master branch and its release 26.05. An entry with another text is one that the build does not know, as is every entry of a Home Manager module that asks for an argument besides `config`, `lib` and `pkgs`. Other changes in Home Manager do not matter. When it knows all of them, the activation runs before the first unit starts and needs no Bash. It expands the generation's `home-files` tree, including recursive directories and files with a changed executable bit. It records the link targets, forced paths, backup names, hooks and account names. For `programs.bat` the build runs bat against the generation's configuration and packages the syntax and theme caches with the version in `metadata.yaml`.

Before starting units, PID 1 launches one `home-activate` process per user in parallel, with that user's UID, primary GID and supplementary groups. Each process checks for collisions before changing links. Set `home-manager.backupFileExtension = "bak"` to move conflicting files aside. Without a backup or `force`, a differing file prevents activation for that user. Other homes and the boot continue. The boot waits at most 5 seconds for all helpers together, and one may write at most 1 MiB. PID 1 kills a helper that exceeds either with everything it started, logs the user's name and leaves that home to `home-manager-<user>.service`, which runs Home Manager's own activation. The helper removes obsolete Home Manager links and their empty parent directories, installs new links, updates the current generation under `$XDG_STATE_HOME/home-manager/gcroots` and maintains the numbered profile when `enableLegacyProfileManagement` is set. It does not call Nix. The link `~/.nix-profile` and the links to channels in `~/.nix-defexpr` are therefore not there until the first call of `nix-env`, which makes them.

On a repeat boot the helper checks the links and cache metadata, repairs missing or stale entries and skips the old generation walk. The cache files remain writable for later switches. A changed generation needs a content comparison for each `onChange` hook before linking. The helper also reads Nix profile manifests to find a legacy `home-manager-path`. No user manager can be running during activation, so `reloadSystemd` has nothing to reload.

When there is work to finish, `epitaph-home-manager-<user>.service` runs as the user after `multi-user.target`. It removes legacy profile entries through Nix, runs changed hooks and then runs any extra activation entries listed in `homeAfterBoot`. For example, to run a custom `home.activation.refreshIndex` entry after every boot, set

```nix
boot.epitaph.compiled.homeAfterBoot = [ "refreshIndex" ];
```

The list defaults to empty. For each compiled user, the build ignores names absent from that user's activation and orders the remaining entries by Home Manager's dependency graph. These entries run even on an unchanged boot. Each entry and hook runs in a separate Bash script with Home Manager's shell library, the variables of a live activation without `VERBOSE` such as `VERBOSE_ARG` and `DRY_RUN_CMD`, `HOME`, `USER`, `newGenPath` and, if there was a previous generation, `oldGenPath`. A listed compiled entry or a dependency that would require compiled work to run after a listed entry sends the user to the regular service.

The ordinary `home-manager-<user>.service` stays in the system. Its boot job takes the result for that generation once without executing the activation script. A fully native generation also omits the ordering dependency from login. A restart or a switch to a changed generation runs the original Home Manager command.

An entry that the build does not know or whose text was changed runs in Bash. Such a home is activated by its `home-manager-<user>.service`, before login, with Home Manager's own script. The build puts calls of `home-activate` in place of the entries it knows and leaves out the calls of Nix that only check the store and make garbage collector roots. The other entries stay where they are: they run in the one Bash that Home Manager uses, in the order of its dependency graph, with its functions, variables and options and with whatever an earlier entry left there. A failed entry ends the activation. Checking for collisions and linking files stay together, so if either needs Bash, both do. The hooks of `onChange` run in their place in the script. The report gives the home the tier `mixed` and names each entry in Bash with the reason, and the manager lists them in its log.

The helper takes the home directory, the XDG directories and the backup settings from the build. If an unknown entry assigns one of these variables, `oldGenPath` or `hmDriverVersion`, the ordinary service activates the whole home, and so it does for a home under a later mount. A switch and a restart of the unit always run the unmodified script. Strict mode reports an entry in Bash as a build error. To keep the ordinary service and its ordering for selected users, set

```nix
boot.epitaph.compiled.homeManagerServices = [ "alice" "bob" ];
```

Set the option to `"all"` to use Home Manager's services for everyone. Use this for custom backup commands, the putter file activator or activation at login.

### Executable prefetch

Set `boot.epitaph.compiled.prefetch = true;` to prefetch executables during compiled boot. It defaults to `false` because background reads can delay the first unit start even when they make a service ready sooner.

When enabled, the build writes `epitaph-prefetch` beside the activation manifest. It orders the wrapper copies, firewall program and unit commands by their expected use during boot. When the manifest supplies a sysctl plan, the planner skips the initial `systemd-sysctl.service` command. Other units can still pull in the same executable.

For each ELF the planner follows the interpreter and shared libraries found through `RUNPATH` and `RPATH` and records the file-backed ranges of loadable segments. The plan is an estimate. Conditions can skip commands, and programs can load additional libraries at runtime.

Before activation, PID 1 forks a helper that checks the generation path and issues up to 32 MiB of page-aligned readahead requests with at most four callers. The helper warms the wrapper copies first. It waits for activation writes to finish before reading the firewall and service executables. The manager continues without waiting for the helper. A missing or stale plan and failed hints leave normal demand loading in place. The journal's `boot prefetch` message counts files and bytes accepted for readahead. Cached pages can make actual disk traffic smaller.

### System units

Compiled activation uses `systemd.suppressedSystemUnits` before NixOS builds the unit directory and its dependency links. PID 1 supplies the journal and writes the machine ID itself. The generation omits the upstream journald services and sockets, journal access and catalog units, machine ID commit service and factory reset units. It keeps journal flush for the persistent writer. Programs such as `hostnamectl`, `machinectl`, `importctl` and `systemd-creds` still have their service backends.

Other units depend on the machine configuration.

| Units | Kept when |
| --- | --- |
| TPM setup and clear, TPM target, PCR extension, locking and login | `security.tpm2.enable`, `systemd.tpm2.pcrphases.enable` or an explicit `systemd.tpm2.enable = true` |
| Console and wall password agents, password and console muting sockets | LUKS devices in the initrd, an `environment.etc` entry for `crypttab`, Plymouth or ZFS support |
| Boot loader seed, boot blessing and bootctl socket | `boot.loader.systemd-boot.enable` or `boot.loader.efi.canTouchEfiVariables` |
| udev coldplug, daemon and sockets | `services.udev.enable` (on by default) |
| Static module device list | `boot.kernel.enable` |
| Platform log archival (pstore) | A kernel, either boot loader setting above or [Epitaph on a machine's own disk](installed.md) |
| Stale hibernation record cleanup | An initrd, a resume device or either boot loader setting above |
| Repartitioning socket | `systemd.repart.enable` or `boot.initrd.systemd.repart.enable` |
| Update completion stamp | A NixOS service sets `ConditionNeedsUpdate` or `AssertNeedsUpdate` in `unitConfig` |

For a tool or script that requests a unit at runtime, keep it by name. For example, this also keeps `systemd-repart@.service` and the link that starts the socket.

```nix
boot.epitaph.compiled.keepUnits = [ "systemd-repart.socket" ];
```

Naming any member retains its whole group. Use the template name for an instantiated service. The build checks the installed fragments, drop-ins and dependency links for references to suppressed units and names both ends of a broken dependency. Ordering alone (`Before=` or `After=`) does not require a unit to be installed. The check cannot see runtime requests, such as a program invoking `systemd-ask-password` without a terminal. Keep `systemd-ask-password-console.path` for that case.

### Service scripts

With compiled activation, the build turns the shell scripts of NixOS services into small programs, which the manager runs in place of Bash. The unit files stay byte for byte as NixOS wrote them. The programs are beside them in the directory of the units: `.epitaph-programs/nginx.service/20.json` belongs to the script that line 20 of `nginx.service` runs. The build adds them after NixOS assembles the links of the directory and before it goes into `/etc`. systemd ignores them and runs the scripts. See `/run/current-system/epitaph-unit-scripts` for the scripts the build left to Bash and the reason for each. Set `boot.epitaph.compiled.serviceScripts = false;` to leave all of them to it.

A switch to a system with another version of Epitaph restarts a service only if NixOS itself would, because a program is no part of its unit. The exception is a new version of the package that holds `systemctl` and the other programs of the manager, which most units name. Its text in `nixos/systemd-without-manager.nix` changes only when the list of those programs does, and the release says so. PID 1 itself is never replaced by a switch, only by a boot.

The build parses the plain and strict NixOS wrappers for `script`, `preStart`, `postStart`, `reload`, `preStop` and `postStop` with shfmt. It follows commands across line continuations, comments and semicolons. It evaluates constant shell assignments, references to earlier values and simple string tests in `if` statements. For a test settled at build time, only the selected branch needs to reduce to commands. Quoted expansions keep spaces and empty arguments. Unquoted expansions split on spaces, tabs and newlines and can disappear entirely. When a word may produce filenames or its value is known only at startup, a service program can finish expansion in the working directory.

The build can use literal `Environment=` assignments and the paths from `RuntimeDirectory=`, `StateDirectory=`, `CacheDirectory=`, `LogsDirectory=` and `ConfigurationDirectory=`. An explicit environment assignment takes precedence over a directory variable. A drop-in, environment file, PAM session or conflicting `PassEnvironment=` or `UnsetEnvironment=` can prevent the build from determining a value. Bash preserves the export flag when assigning to a variable inherited from the manager. For example, with `args="one two"` followed by `exec tool $args`, `tool` gets two arguments. The service child checks at startup whether it inherited `args`. If so, it changes the exported value to `one two`.

Executables must be in the unit tree's store closure and start with an ELF header or `#!`. Bash can interpret an executable text file without a shebang when the kernel rejects its format, so those files keep the wrapper. A bare name needs a fixed `PATH` in the unit's `Environment=`, with only store directories through the first match. A single literal argument to the store's coreutils `dirname` or `basename` can be evaluated inside `$(...)`. `source` of a file in the closure, without arguments, includes its commands. Recursive functions, background commands, coprocesses, `eval` and unsupported builtins keep the wrapper.

A program records the full text of the unit it was compiled for and the line of its script. When Epitaph loads a unit, it compares both with the file and checks the program's version, size (at most 64 KiB) and instructions. The loader lists the directory of the programs once, so a unit without any costs no lookup. A missing or invalid program, a changed fragment or a drop-in leaves the wrapper in use. That includes a drop-in that `systemctl edit --runtime` or `systemctl set-property` writes, even if it sets the same command again. When a value depends on a specifier, an environment file, `PassEnvironment=` or a PAM session, the program can read it at run time. The child checks the final environment after loading the files and opening the session. Shell startup controls such as `BASH_ENV` send the script to Bash. So does a changed `PATH` when a command lookup depended on the unit's search path, or a missing late-bound variable under `set -u`.

Before starting the program, the service child checks its native seccomp filter, including `SystemCallFilter=`, against the calls the interpreter needs on both arms of every branch, every loop body and each command substitution. A filter that denies `pipe2` can allow assignments and a final `exec` while sending an ordinary command back to Bash. The service runs under the same filter either way.

Commands can redirect input with `<`, truncate output with `>`, append with `>>` and duplicate descriptors with `2>&1` or `>&2`. An explicit descriptor can precede the file operators. The child applies redirects in order, so `>log 2>&1` sends both streams to the file, as does `&>log`. With `2>&1 >log`, standard error still goes to the original standard output. New files get mode 0666 subject to the service umask. A target that splits or expands to zero or multiple fields is an ambiguous redirect. A failed redirect skips the command and returns status 1. If an `exec` in a condition fails to redirect, the shell restores its previous descriptors and continues. Builtins, groups, function calls and loops save redirected descriptors and restore them on return. An `exec` without a command redirects the shell itself for the rest of the script. `exec {name}>file` stores a free descriptor number of at least 10 in `name`, and `exec {name}>&-` closes it, so a script can hold a lock file open while its commands run. A target can also be a descriptor number known only at run time. Scripts that close standard input, output or error in the shell keep Bash unless only builtins that need no child follow the redirect. So do scripts with a target in `/dev/tcp` or `/dev/udp`, which Bash turns into a connection. If such a path comes from the environment or a file, the program ends with an error.

`<(command)` starts a child that writes into a pipe and expands to its `/dev/fd` path, as an argument or as the target of a redirect. The shell does not wait for the child and closes the pipe at the end of the command that uses it. `>(command)` and process substitutions in assignments, loops and tests keep Bash.

Nested here-documents keep Bash. A quoted here-document delimiter makes the body literal. Otherwise the child can also expand run-time parameters. The compiler expands constants and handles backslash escapes for dollars, backticks, backslashes and line continuations. Double quotes in the body are ordinary text. `<<-` strips leading tabs and `<<<` supplies a single expanded word with a final newline. Like the packaged Bash, the child uses `/dev/null` for an empty document, a pipe for up to 64 KiB that fits in the pipe, and a read-only temporary file otherwise. The size limit on the entire program still applies.

The build folds constant `echo` output when it fits in a program string and is independent of the locale. Otherwise the child processes the expanded arguments, including any options they produce. Arguments are separated by spaces, with a final newline unless `-n` suppresses it. The `-e` option enables Bash escapes, including `\c` to stop output, and `-E` disables them. A plain `echo` writes directly from the service process. Redirecting a builtin requires no child process. A failed write returns status 1. Redirects on `:` and `true` run without writing anything.

A program word is a string or a sequence of literal fragments and variable references. Constants are UTF-8. Captured output, file names, arguments and environment values retain their original bytes. The child retains assignments across commands, including changes to imported variables. The compiler can substitute a constant after a branch when both arms agree. In `value=$(command)`, the child reads the command's stdout through a pipe, removes NUL bytes and strips trailing newlines. The shorthand `$(<file)` reads the file directly with the same handling of NULs and trailing newlines. An assignment takes the last substitution's status. In `echo "$(command)"`, the status comes from `echo`. Only unquoted expansion bytes split arguments on the current `IFS`. Quoted empty strings retain a field, whitespace separators collapse, and adjacent non-whitespace separators can produce empty fields. The shell starts with the default separators even if the manager supplied an `IFS` value. Assignments, here-documents and `[[ ]]` operands do not split words. The shell expands filename patterns after splitting, preserving literal characters from quoted fragments. Constant brace lists and numeric or alphabetic ranges expand at build time.

Parameter expansion supports default and alternative values, assignment with `=` or `:=`, errors with `?` or `:?`, length, substrings with constant or computed offsets, case changes with `^`, `^^`, `,` and `,,`, prefix and suffix removal and replacement of one or all pattern matches. A leading unquoted `#` or `%` anchors a single replacement to the beginning or end, even when it comes from a variable. In the replacement, unquoted `&` inserts the match. Quoting or escaping it inserts a literal ampersand. The child evaluates a default word only when it is needed. A split default with inner quotes retains Bash. Under `set -u`, reading an unset variable aborts the current shell, including in arithmetic and redirects. The default and alternative operators still distinguish an empty value from an unset name. The shell status, original PID, wrapper path and function arguments are available as `$?`, `$$`, `$0` and `$*`. The builtin `printf` reuses a constant format for extra arguments and understands escapes, `%s`, `%d`, `%q` and `%%`. An explicit empty argument for `%d` goes to the wrapper's Bash for formatting. An unquoted `~` at the start of a word expands to `HOME`, unless the script has assigned `HOME`. An arithmetic error in an expansion skips the rest of its line in the script and continues with the next one.

The compiler inlines functions with positional arguments, `"$@"` and `$#`, and expands indexed arrays, including lists of run-time words. A function defined in a branch, loop or child shell can be called there, but not after it. Appending with `+=`, `readarray`, `mapfile` and `read -a` fill an array at run time, and the script can use its length, all of its elements or one with a constant index. Indexed assignments, associative and local arrays keep Bash. It limits nesting to 16 levels and bounds expansion while inlining. A bare array assignment takes the exit status of the last command substitution, if any. The compiler records names assigned in each loop and reads their current values on later iterations. A `for` loop expands its list once, including quoted run-time values and filename patterns in any path component. With `shopt -s dotglob nullglob`, patterns include hidden files and disappear on no match. Otherwise a pattern must start with a dot to match a hidden name, and an unmatched pattern stays literal. The child sorts matches by byte in C, POSIX and C.UTF-8. Other locales need no sorting for zero or one match. For locale-dependent ordering, or when a `?` or bracket pattern may depend on character encoding or locale, the child asks the wrapper's Bash to expand just that pattern. It reads back NUL-separated names without repeating earlier commands. POSIX character classes, collating symbols and equivalence classes keep the wrapper.

Commands, string and integer comparisons, and file tests can control `if`, `elif`, `&&`, `||` and `!`. After splitting and globbing, `test` and `[ ]` interpret the resulting argument vector by its length. They support negation, parentheses, `-a` and `-o`. Short parenthesized expressions use the Bash 5.3 argument-count rules. Invalid tests return status 2. Tests that query shell options, variable attributes, terminal descriptors or access times keep Bash. `[[ ]]` also supports `&&`, `||`, parentheses, the string order of `<` and `>`, and `=~` with a constant expression made of ordinary characters, `.`, bracket expressions, `*`, `+`, `?` and the anchors `^` and `$`. Integer comparisons in `[ ]` accept decimal integers. Numeric operands in `[[ ]]` share a signed 64-bit arithmetic evaluator with `((...))` and `$((...))`. It supports octal, hexadecimal and `base#digits` literals, variable names, assignments and short circuits. Array subscripts and special shell names in arithmetic keep Bash. A variable's value can name an array, which stands for its first element. If the value holds a subscript, or names an empty array under `nounset`, the expression fails. If it names a variable that Bash sets itself, such as `PPID`, that counts as unset. A `case` pattern and an unquoted pattern on the right of `[[ ... == ... ]]` use the same matcher. The compiler marks the commands subject to `set -e`. A condition, a negated command and the left side of a conditional list can fail without ending the script. This also applies inside functions and groups called in these positions. Braces share the current shell. Parentheses start a child, so `cd`, `umask`, variable changes and `exit` inside them affect only that child. A constant `cd` path preserves symlinks in the logical `PWD`. Empty paths and `.` or `..` components keep the wrapper. A subshell or command substitution can run several statements and replace itself with its last external command.

Pipeline members run concurrently in separate processes. An external command replaces its member process. The shell waits for all members and uses the last status, or the rightmost failure with `pipefail`. The `|&` operator duplicates standard output onto standard error after explicit redirects. Negation applies to the whole pipeline.

A `while` or `until` loop tests the condition before each iteration. `break` and `continue` accept a count of enclosing loops. Jumps in a loop condition or across a function, pipeline or subshell boundary keep Bash. `read` consumes one byte at a time through a newline or, with `-d ''`, a NUL. It supports `-r`, multiple names and a temporary `IFS`. Functions can declare local variables and return a status. The arguments of `exit` and `return` can be known only at run time. Inside a function, `declare -x` creates an exported local variable. `export` and `declare -x` mark names for child environments, `unset` removes them, and assignment prefixes on external commands last for that command alone. After an assignment to `PATH`, the build looks bare names up in the new value, which it must know. A command name can come from a variable with a constant value.

`set` can turn `errexit`, `nounset`, `xtrace`, `noglob` and `pipefail` on or off anywhere in the script, and `shopt` does the same for `dotglob`, `nullglob` and `inherit_errexit`. The compiler follows the options along each path. When two paths that meet leave an option in different states, a later command that depends on it keeps Bash. With `set -x`, the program prints the trace of each command to standard error in Bash's format.

`trap 'commands' EXIT` runs the commands when the current shell ends and `trap - EXIT` removes them. The exit status stays the same unless the trap calls `exit`. As in Bash, a shell with this trap also runs it on a fatal signal such as `SIGTERM` and then dies from that signal. A trap keeps Bash if it reads positional parameters or arrays, if an option changes after it, or if the script traces it. So do traps for signals, traps set in a pipeline member other than a parenthesized subshell, and traps in a child shell that an expansion error can end.

`trap 'commands' ERR` runs the commands after a command fails where `set -e` would end the shell, whether or not that option is set, and `trap - ERR` removes them. `$?` holds the status of the command and is restored afterwards. As in Bash, functions, subshells and command substitutions do not have the trap, but it runs for a function call or a subshell that fails. The script stays in Bash with `set -E`, with a trap set in a function or a substitution, when paths that meet differ in whether there is a trap, if an option changes after it, if the script traces it, and with both an `EXIT` and an `ERR` trap.

The loader selects a fresh interpreter image for a separate root, a PAM session, `CapabilityBoundingSet=`, `AmbientCapabilities=` or `SecureBits=`. It also selects one for a non-oneshot `ExecStart=` that can wait without ending in `exec`, so the service never retains a copy of the manager while it waits indefinitely. Before changing roots or dropping privileges, the child opens the manager's static executable and writes the validated program to a sealed memory file. After confinement it replaces itself with that executable using `execveat`. The PID stays the same and the wrapper path remains visible in the command line. The executable descriptor closes at exec and the interpreter closes the program descriptor before the first command.

The scripts of `ExecStartPre=`, `ExecStart=` and `ExecStartPost=` often build a set of rules with one `iptables` or `ip6tables` command after another. The build follows runs of constant commands from empty tables, through functions, loops, conditions and redirects to `/dev/null`. It knows the exit status of each command and what the run leaves in every table. The program then hands the resulting chains, policies and rules to one `iptables-restore --noflush` for each family, and both run at the same time. This takes the nft-backed iptables 1.8.13 and its restore commands from one package. Outside that run a script behaves as before.

A run can use the tables `filter`, `nat`, `mangle`, `raw` and `security` with `-A`, `-I`, `-D`, `-C`, `-N`, `-X`, `-F`, `-P` and `-w`. The build knows addresses, protocols, interfaces, TCP, UDP and ICMP options, and the matches `addrtype`, `comment`, `connmark`, `conntrack`, `iprange`, `length`, `limit`, `mac`, `mark`, `multiport`, `owner`, `pkttype`, `rpfilter`, `set` and `state`. The targets are `ACCEPT`, `DROP`, `RETURN`, `CONNMARK`, `DNAT`, `LOG`, `MARK`, `MASQUERADE`, `NETMAP`, `REDIRECT`, `REJECT`, `SNAT`, `TCPMSS` and chains of the script. A run ends before anything else: another program, a host name as an address, any other option, a listing, a command whose failure would print a message or end the script, and a rule number that depends on how iptables splits a rule. It also ends before a command that removes a rule the kernel might have refused. The next run can only use tables which no earlier command touched.

The result is only correct if the tables were missing, so the program checks that first. It asks the kernel for its tables and the generation of its rules, and creates the empty tables in the order of the script. The kernel refuses this if anyone changed a rule since. If both restore commands then succeed without a message, the program continues after the run. If a table exists or a restore command fails, the program removes the tables it made and runs the original commands one by one, with their usual messages and statuses. It only removes them while the generation shows that no one else has changed a rule. Otherwise the command fails, and the firewall's temporary policy stays in place. A reload or a second start finds its tables and always runs the original commands. The restore commands set the policy of each built-in chain that the script uses, so a program that changes such a policy in the few milliseconds of the batch loses that change.

The program holds the batch as well as the original commands. If both do not fit in the size limit, it holds only the commands.

The service child runs the program directly after applying the unit's mounts, credentials, working directory, descriptors and privilege restrictions. It closes the manager's close-on-exec descriptors just as starting Bash would, retaining the streams and any descriptors passed to the service. It evaluates `[` and `test` on expanded paths with `-e`, `-f`, `-d`, `-h`, `-L`, `-s`, `-r`, `-w` or `-x`, including negation and nested `if`, `elif` and `else` branches. Both arms must compile. A first-boot check can therefore finish without starting another process. Each ordinary command runs in a child of the service process. A signal normally counts as exit status 128 plus its number. If the service process receives `SIGINT` while waiting, it lets the command finish and re-raises the signal only if the command died of `SIGINT` too. A final `exec` replaces the service process. Once the program starts, an execution error never retries the wrapper. A command that cannot be executed has the status 127 if its file is missing and 126 otherwise, and the script can handle it like any other failure.

The program takes the place of the shell in every way a service can see. It is the main process of `ExecStart=`, so `KillMode=`, the startup protocols of `Type=`, the prefixes of the command line and `SuccessExitStatus=` apply to it as they would to Bash. It sets `PWD`, `SHLVL` and `_` like Bash. As with `set -e`, it stops at the first failure, except for a command followed by `|| true` or `|| :`. A final `exec` replaces it with the command.

### Boot-time sysctl

Compiled activation resolves `sysctl.d` files in filename order. For each basename the first file wins in `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d` and the systemd package’s `lib/sysctl.d`. A link to `/dev/null` masks the name. NixOS puts `boot.kernel.sysctl` in `60-nixos.conf`.

PID 1 applies the settings when the first transaction reaches `systemd-sysctl.service`, after the coredump socket and module loading jobs. The last assignment to a key wins. If the first separator is a dot, dots and slashes exchange places. PID 1 expands globs against the current `/proc/sys`. An explicit key or a line such as `-net.ipv4.conf.all.rp_filter` excludes that key from glob writes. Use `[!a]` inside a glob to match a character other than `a`. A leading `-` on an assignment ignores write failures. Missing keys produce warnings, and permission or read-only errors are logged at debug level. Other errors fail the unit after the remaining writes have been tried.

On success the service is active (exited) with `ExecMainPID=0`. A manual restart, a generation switch that changes the files and udev’s per-interface calls use the packaged `systemd-sysctl`. If PID 1 finds a local configuration file or cannot verify the installed inputs, the boot job runs that command too.

An unsupported line sends the whole configuration to the packaged command. Strict mode fails the build with its filename and line number. To defer a file, set `boot.epitaph.compiled.runtimeSysctl = [ "local.conf" ];`. The compiler still checks the other files. A deferred file can override a setting or exclude a glob match in another file, so the boot job runs the packaged command once on the whole configuration.

### Boot-time tmpfiles

The generation compiler reads the system's `tmpfiles.d` files in filename order. For each name the first file wins in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib` and the systemd package's `lib` directory. A link to `/dev/null` masks a lower-priority file. NixOS collects package rules and `systemd.tmpfiles.rules` under `/etc/tmpfiles.d`. Only files supplied by the generation are available at build time. Files written later under `/run` or added by hand do not change the compiled plan.

PID 1 applies these rules on every boot after mounting the special filesystems, installing accounts and selecting the machine ID. This runs while the firewall loads, before the first service transaction. It repeats the two create-only passes for `/dev`, then removes and creates outside `/dev`. Rechecking persistent paths even when the activation stamp matches restores missing state and permissions before services use them. It also runs boot-only removal and truncation rules on every boot.

A rule under a later mount sends the set to the regular tmpfiles services, which can wait for that mount. For globs the compiler checks the literal prefix before the first pattern character. In strict mode such a rule or an activation target hidden by a later mount fails the build.

The compiler resolves architecture, OS release and fixed directory specifiers. PID 1 resolves account names and supplies the boot and machine IDs, hostname and kernel release. If a line's user or group does not exist by then, it logs a warning and leaves out that line, as `systemd-tmpfiles` does. In strict mode an account that the configuration does not declare fails the build. A mixed build leaves the whole configuration to the packaged tool if such an account decides which of two lines makes a path, owns something below `/dev` or appears in an ACL. The compiled rules support directories (including subvolumes as directories), files, writes, copies, links, FIFOs, devices, removal, owner and mode changes, ACLs and inode flags. Exclusions (`x` and `X`) hold for what `D` and `R` remove at boot. Ages stay in the source files for `systemd-tmpfiles-clean`. User tmpfiles and switch-time setup still run separately.

To leave selected files to the original three services, list them by basename, for example `boot.epitaph.compiled.runtimeTmpfiles = [ "provision.conf" ];`. Keep interdependent rules in the same pass. An unsupported rule outside that list sends the whole configuration to the packaged tool. In strict mode it fails the build with the filename and line. When everything is compiled, PID 1 records the services as active (exited) without starting a command.

### Firewall

Compiled activation defaults to nftables. The `firewall` line in `/run/current-system/epitaph-activation-report` identifies the selected path and its reason.

#### iptables

Mixed activation can boot directly with the enabled NixOS firewall, the default nft-backed `pkgs.iptables` and the stock `firewall.service`. Keep `networking.firewall.extraCommands`, `extraStopCommands` and `extraPackages` as usual. Epitaph selects this path when these commands require iptables or when you set `networking.nftables.enable = false;`. Other packages, including iptables-legacy, modified firewall services and unrecognized backends use stage 2. Strict activation still requires nftables.

PID 1 installs the restrictive `inet epitaph-fallback` table described below before dispatching any units. If that fails, it inhibits unit starts. The manager starts `firewall.service` through `sysinit.target` with its regular prerequisites. The service removes the temporary table only after the upstream start script succeeds. A skipped or failed start leaves the temporary policy in place. There is no completed `nftables.service` or saved nftables deletion file on this path.

At boot the start script is a [service program](#service-scripts) which applies its constant rules in one batch. Commands in `extraCommands` that the build does not understand run after the batch in their place, and later rules for the same tables run one by one.

The service reinstalls the temporary policy before each start and reload. A generation switch reloads a changed `firewall.service` because NixOS sets `reloadIfChanged`. This can interrupt new connections. An unsuccessful reload can remove the iptables rules, so the temporary policy stays in place on failure. After repairing the rules, run `systemctl reload firewall` for an active service or `systemctl start firewall` for a failed start.

Stopping an active service runs the upstream stop script and then removes any remaining fallback table. This also applies when a switch drops the service, for example when disabling the firewall or changing to nftables. A service that failed to start at boot has no stop script to run during the switch. In that case the fallback can still block new connections after the switch. Once you have verified the replacement policy or intend to allow inbound traffic, remove the table as root with `/run/booted-system/epitaph-firewall/nft delete table inet epitaph-fallback`.

The default systemd barriers preserve the usual boot ordering at the cost of less parallelism. Neither barrier mode waits for a successful firewall start. Even a listener ordered before the firewall is covered by the temporary policy. Setting `boot.epitaph.barriers = "narrow";` allows more units to run early while retaining the service's explicit ordering before `network-pre.target`.

#### nftables

The generation's `epitaph-firewall/ruleset.nft` comes from the NixOS nftables module. It includes the firewall's `inet nixos-fw` table when the firewall is enabled, the enabled `networking.nftables.tables` and `networking.nftables.ruleset`. On Linux build hosts the usual NixOS ruleset check runs by default. Other hosts can check the structure of the generated file but cannot run the Linux Kernel Library check.

To use this backend, replace iptables shell commands in `networking.firewall.extraCommands` and `extraStopCommands`. Use `networking.firewall.extraInputRules`, `extraForwardRules` or `extraReversePathFilterRules` for rules in the firewall's chains. For separate tables use `networking.nftables.tables` so NixOS removes them on reload and stop.

A program that opens a port with a rule of iptables does not get through this firewall: the table `inet nixos-fw` drops what its own list has not, whatever another table accepts. tailscaled is one of them, so with this backend the module sets `services.tailscale.openFirewall`, unless the configuration does. Without that port other machines of the tailnet reach this one through a relay until it has sent them something itself. tailscaled also accepts all that comes from the tailnet, for which the firewall needs `networking.firewall.trustedInterfaces = [ "tailscale0" ];` or the ports in `networking.firewall.interfaces.tailscale0`.

On every boot, even when the activation stamp matches, PID 1 starts `nft -f` directly after activation. While it runs, the manager prepares its filesystems, sockets and unit dependency graph. Before dispatching any unit the manager collects the exit status and logs both output streams. On success it records `nftables.service` as active (exited). Neither firewall service needs a start job. PID 1 saves the generation's deletion commands in `/run/nftables/deletions.nft` so `systemctl reload nftables` and `nixos-rebuild switch` use the normal NixOS service commands. The usual `networking.nftables.flushRuleset` setting still applies. Leave it off to preserve unrelated tables on reload.

If the configured rules fail, PID 1 logs the error, marks `nftables.service` failed and loads `epitaph-firewall/fallback.nft`. The `inet epitaph-fallback` table drops forwarded traffic and new inbound connections. It accepts loopback and established or related traffic, and leaves outbound traffic unrestricted. Boot continues with local login and logging available. Repair the configuration from the console and run `systemctl start nftables` once the corrected unit is installed. NixOS removes the fallback table in the same transaction that loads the replacement rules, so an unsuccessful retry leaves protection in place.

If neither ruleset can be installed, PID 1 retains its local control sockets and journal but refuses all unit starts for that boot. Even a service with no network dependencies can open a port. This also prevents login services from starting. Boot a working generation to recover.

## Journal files

With Epitaph as PID 1 a NixOS system writes journal files. `epitaph.journal-writer=0` on the kernel command line turns them off and leaves the log in memory, which lasts one boot and whose `journalctl` knows fewer options. A system without `/etc/epitaph/journalctl`, the reader of the files that NixOS provides, keeps the log in memory unless `epitaph.journal-writer=1` asks for files. To read earlier boots, keep the same `/etc/machine-id` and the same filesystem under `/var/log/journal`. The example test disks are disposable.

To forward journal messages to the console from startup, add `systemd.journald.forward_to_console` to the kernel command line. `systemd.journald.max_level_console=info` is the default ceiling. Both options override their `journald.conf` settings even without the writer. `TTYPath=` in `journald.conf` names another terminal for these messages, such as `/dev/ttyS0`, and leaves the manager's status lines on the console. The level accepts names from `emerg` through `debug` or numbers from 0 through 7.

The output of a unit with `StandardOutput=journal+console` or `kmsg+console` goes to the console without that option, under the same ceiling and in journald's format. If only one of `StandardOutput=` and `StandardError=` asks for the console, it gets both. The manager never waits for a slow console: up to 1 MiB of lines waits for it, and a line says how many more only the journal has.

The writer reads the `[Journal]` section of `journald.conf` and the files in `journald.conf.d` under `/etc/systemd`, `/run/systemd`, `/usr/local/lib/systemd` and `/usr/lib/systemd`. It uses the first main file and takes drop-ins in filename order. For equal names the first directory wins. For example, to limit persistent storage, put this in `/etc/systemd/journald.conf.d/limits.conf` before booting.

```ini
[Journal]
Storage=persistent
SystemMaxUse=256M
SystemMaxFileSize=16M
SyncIntervalSec=1min
```

`Storage=persistent` creates the persistent directory. It is the default. `auto` uses it only if it exists, `volatile` keeps files under `/run`, and `none` disables file storage. The `System` and `Runtime` limits each accept `MaxUse`, `KeepFree`, `MaxFileSize` and `MaxFiles`. `MaxFileSec` defaults to one month. Zero disables rotation by age. `MaxRetentionSec=0` disables deletion by age. `SplitMode=uid` gives regular users access to their own persistent files. `SplitMode=none` uses the system file. By default the writer uses LZ4 when a field of at least 512 bytes compresses to a smaller representation. Set `Compress=4K` to raise the threshold or `Compress=no` to disable compression. Files are unsealed. The writer warns on requests to seal them.

Run these controls as root.

| Command | Effect |
| --- | --- |
| `journalctl --writer-state` | Show the child PID, readiness, storage location, queue depth, losses and last error. |
| `journalctl --flush` | Request migration from runtime storage to persistent storage. The flush unit normally does this at boot. |
| `journalctl --sync` | Store and sync all that was written to a unit's output, to syslog or to the journal's sockets before the call. This leaves out what is still in a pipe to another process, such as `tee`. An error can report dropped records since the previous sync. |
| `journalctl --rotate` | Close and archive the active files. |
| `journalctl --relinquish-var` | Switch back to runtime files before unmounting persistent storage. |

For a durable checkpoint check that `storage=persistent`, rotate and sync successfully. A sync under `/run` cannot survive power loss. A later interrupted append can leave the active file with a torn tail. The writer preserves that file for inspection and opens a new one.

With the writer enabled, ordinary `journalctl` queries use the packaged reader. While the writer has failed, because it cannot open its files or has crashed and not yet restarted, they read the log in memory instead, and name `epitaph.journal-writer` when they refuse an option. `journalctl --directory=/var/log/journal` still reads the files, those of earlier boots among them. Use `journalctl --list-boots` to find boot IDs, `journalctl -b -1` for the previous boot, `journalctl -f` to follow entries and `journalctl --verify` to check files. Programs such as `coredumpctl` and Vector can read the same journal.

Entries in the files name the sender as journald does, so `journalctl /path/to/program`, `_COMM=`, `--user-unit=` and `systemctl --user status` find them: `_COMM`, `_EXE`, `_CMDLINE`, the cgroup, the slice, the session, the unit and slice of a user's own manager and the invocation ID. PID 1 looks a process up when it first writes and at most once a second after that. An entry of a program that has ended by then lacks them, apart from the unit and its invocation ID if it came from the output of a service. `_CMDLINE` covers the first 4 KiB of the arguments. Units of a user's own manager have no invocation ID in the journal, because PID 1 does not follow links in a directory of that user. PID 1's own entries have the cgroup `/init.scope`, by which `journalctl -u` of systemd 260 and later finds what PID 1 says of a unit. The in-memory log has none of these fields.

A program that logs waits while the writer is behind, as under systemd-journald, so that a burst reaches the files whole. This concerns every service that writes to its output and every program that uses `/dev/log` or the native socket: PID 1 reads nothing from them until there is room, and their next write waits once the socket is full. A writer that stops or dies holds them up for at most 5 seconds. After that records can be lost. PID 1 itself never waits. It has room of its own in the queue, and a message that finds none is dropped and counted. Once the writer works again, the journal gets an entry with the number of lost records, `journal writer lost or could not confirm`.

For large core dumps, use external storage so the journal holds the metadata and a filename. The manager discards truncated native datagrams. Its receive buffer holds 256 KiB including all fields. The native protocol also supports passing a file descriptor for a larger record.

## No Linux builder

A NixOS system is mostly packages, which the binary cache has, held together by files that exist only for one configuration: unit files, scripts and trees of links. `nixos/host-builders.nix` keeps every package the target's and runs the trivial builders, `writeText`, `runCommand`, `buildEnv` and the like, on the host. So macOS puts an `x86_64-linux` or `aarch64-linux` system together as well as Linux does, and xtask passes `--builders ''` so that nix asks nobody else.

nixpkgs marks some of the small files in its own packages as not worth a download, and those still want a builder of the target. `always-allow-substitutes = true` in the host's `nix.conf` has nix take them from the cache too.

When the host and target differ, the host's Nix checks the generated `nix.conf`. A custom `nix.package` may accept different settings, so its configuration goes unchecked on a cross build.

Two things are lost on a host that is not Linux. Checks that need a Linux program, such as `visudo`'s of the sudoers file, accept what they are given, and udev's hardware database is empty. A configuration that needs a package the cache does not have, or an overlay that changes one, still needs a builder of the target's kind.

## The disk

`cargo xtask test nixos` builds `build/<arch>/nixos.img`, a GPT disk with one ext4 partition. It holds the closure of the system under `/nix/store`, the system profile, `/init`, the manager and its `agenix-decrypt` helper under `/usr/lib/epitaph` and the tests. The `nixos`, `nixos-mixed`, `nixos-mixed-bash`, `server-epitaph` and `containers` test disks use compiled activation. The two systemd disks use the usual NixOS activation script.

On a machine with Nix enabled, xtask also writes the store registration of the whole closure to `/nix-path-registration`. After stage 2 starts the manager, `register-nix-paths.service` imports it with `nix-store --load-db` before the daemon socket opens, then removes the file. The system profile keeps the closure alive across garbage collection. The test machines in `nixos/configuration.nix` disable Nix and skip this step.

The disk carries no kernel. Epitaph starts from its EFI system partition. For `nixos`, `nixos-fallback`, `nixos-mixed`, `server-epitaph` and `containers`, xtask omits the initramfs and supplies these [kernel options](boot.md#root-filesystem-and-pid-1).

```text
root=LABEL=epitaph-root rw init=/usr/lib/epitaph/init -- --epitaph-activation /nix/var/nix/profiles/system/epitaph-activation
```

The kernel mounts the disk and devtmpfs, then runs the manager directly. The manager mounts `/proc` first to discover existing mounts, applies the manifest's special filesystems in dependency order and creates the descriptor links under `/dev`. On a machine that started through UEFI it mounts efivarfs at `/sys/firmware/efi/efivars`, with the options that systemd uses, for `bootctl` and `systemctl reboot --firmware-setup`. PID 1 mounts an automatic tmpfs at `/tmp` before applying tmpfiles, using the options from either `fileSystems."/tmp"` or a `systemd.mounts` entry such as the one from `boot.tmp.useTmpfs`. The manager discovers `tmp.mount` as already active. On other machines the NixOS configuration decides whether `/tmp` has a separate mount.

Linux starts through QEMU's `-kernel` with the disk initramfs. Epitaph also uses that initramfs for the other disk boots. It mounts the partition `root=` names and runs `switch_root` to `/init`. On a NixOS disk the initramfs moves `/proc`, `/sys`, `/dev` and `/run` into the new root before the switch. With compiled activation off, `/init` links to the profile’s stage 2. Stage 2 reads `/proc/cmdline` before it checks for `/proc/1`, whose presence tells it that stage 1 has set up all the early mounts. It then activates the system and starts the service manager.

With `nixos/epitaph.nix`, xtask puts the machine's [translator](translators.md) at `/usr/lib/epitaph/translator` beside the manager. On Epitaph the manager registers it before starting services, so an aarch64 machine can run x86_64 programs and an x86_64 machine can run aarch64 programs. Dynamically linked programs still need their own loader and libraries. On Linux the manager skips registration.

Set `boot.epitaph.translator.enable = false;` in the machine's configuration and rebuild the image to omit the translator. The [persistent translation cache](translation.md#reusing-units-across-exec) stays off unless a program's environment sets `EPITAPH_TRANSLATOR_CACHE`.

### Saved translations

`boot.epitaph.translator.saveForLogins = true;` turns the cache on for login shells and what they start. `/etc/profile` and its counterparts then create `epitaph/translations` below `$XDG_CACHE_HOME`, or `~/.cache` without it, with mode 0700, and set `EPITAPH_TRANSLATOR_CACHE` to it. A user who sets the variable to something else before, also to nothing, keeps that. A symbolic link anywhere in the path keeps the cache off without a message, so the option does nothing for a user whose home directory is behind one or whose `~/.cache` is one. The option is off by default, as any process of a user can put machine code there that the user's other translated programs run.

System services get no directory from it. One that runs programs of the other architecture can name its own, which no other unit should use:

```nix
systemd.services.example = {
  serviceConfig.CacheDirectory = "example-translations";
  serviceConfig.CacheDirectoryMode = "0700";
  environment.EPITAPH_TRANSLATOR_CACHE = "/var/cache/example-translations";
};
```

With `DynamicUser=` that path is a symbolic link, which the translator does not follow. Name `/var/cache/private/example-translations` there. A service that has capabilities without being root does not use the directory.

## Booting and measuring

```sh
nix develop -c cargo xtask test nixos                       # Epitaph and Linux, both arches
nix develop -c cargo xtask test nixos nixos-systemd --release  # with systemd beside it
nix build .#nixos-aarch64                                   # the system alone
```

`nixos::translator` checks that the native and translated copies of `uname -m` from nixpkgs report opposite architectures. It skips on Linux and under systemd.

`nixos::nginx` prints `bench nixos_nginx_listening`, the time from the start of the kernel until nginx takes connections, which the `listening` service of the configuration notes. The `nixos-systemd` boot runs the same configuration and tests under systemd, on both kernels, and runs only when a filter names it. Two more optional boots add `nixos/server.nix` to that configuration. `server` runs under systemd and `server-epitaph` runs the [container and monitoring tests](testing.md#a-server-test) under Epitaph's manager. `nixos/epitaph.nix` gives the Podman wrapper nixpkgs' original systemd package for `systemd-run`, so it is the one of the binary cache under either manager. That is the default of `virtualisation.podman.package`. A machine that sets another package there compiles Podman, unless it is wrapped in the same way. `nixos/test_cached.py` checks that the server has no package that nix would have to compile because of Epitaph.

Best and median of three runs with release kernels, one machine at a time with 4 CPUs under QEMU's emulator on an Apple M6:

| Kernel | Service manager | aarch64 | x86_64 |
| --- | --- | --- | --- |
| Epitaph | Epitaph's | 1.5 s, 1.7 s | 1.8 s, 1.8 s |
| Linux | Epitaph's | 9.6 s, 9.7 s | 3.9 s, 4.2 s |
| Linux | systemd | 16.0 s, 16.2 s | 7.6 s, 7.7 s |

The same on the Mac's own CPUs, under Apple's hypervisor, aarch64, with 4 CPUs and release kernels. The first row is the median of five rounds of `cargo xtask bench nixos::nginx`, which boots the two kernels in turn, with the range. The second is the median of five runs of its own:

| Service manager | Epitaph | Linux 7.3.9 |
| --- | --- | --- |
| Epitaph's | 113 ms (105 to 365) | 422 ms (412 to 428) |
| systemd | 234 ms | 491 ms |

These measurements include the disk initramfs and NixOS activation on both kernels.

Two settings keep systemd from waiting for two more seconds. `SYSTEMD_DEFAULT_MOUNT_RATE_LIMIT_BURST` in `nixos/configuration.nix` lets it handle the mounts of a boot without a pause. `systemd.tty.term.console=dumb`, which xtask puts on the command line of its boots, says that nobody answers on the serial console. Without it systemd asks the terminal for its type and size three times, for a third of a second each.

## The service manager

[architecture.md](architecture.md#the-service-manager) describes how it works. A setting it knows and does not apply is named once for each unit in the log, when the unit first starts, and by `systemctl status` in the line `Not applied`. The sandbox that nixpkgs gives nginx and the rest applies whole. In the unit files of this configuration these are left:

- logins and terminals: `UtmpIdentifier`, `TTYVTDisallocate`
- sockets and messages: `MaxConnectionsPerSource`, `PassSecurity`, `Timestamping`, `DeferTrigger`, `CoredumpReceive`

A unit of another configuration may also name `RestrictFileSystems` and `PrivateBPF`, which need BPF too, `SystemCallLog` and `NUMAPolicy`. One that asks for a disk image as its root or part of it, for encrypted credentials, `PrivateUsers=managed`, `LogNamespace`, or a label of SELinux, AppArmor or Smack does not load.

A mount or swap unit gets nothing of `systemd.exec(5)` and `systemd.kill(5)`: the manager makes the system call itself, in a process of its own that it ends with `SIGKILL` when time runs out. Such a setting is named like the others, unless it asks for what is so anyway. That goes for one that keeps a service from loading, too.

`Type=idle` programs start at once, just like `Type=simple` programs. To keep login prompts clear, the manager keeps status lines in the journal and off the console while a running unit uses it. Journal forwarding still writes there: with `ForwardToConsole=yes` the console gets every message up to its ceiling, the manager's included.

Services can use [systemd's pressure protocol](https://systemd.io/PRESSURE/) with `MemoryPressureWatch=`, `CPUPressureWatch=` and `IOPressureWatch=`. The corresponding `MemoryPressureThresholdSec=`, `CPUPressureThresholdSec=` and `IOPressureThresholdSec=` settings each default to 200 ms per two seconds. Without the first three, a service hears of pressure on what is limited or counted for it: on memory by default, and on disks with `IOAccounting=`, which NixOS turns on for all. A service that needs to arm a trigger with the cgroup tree protected can use `ProtectControlGroups=yes`. With `private` or `strict`, the unit is the root of a cgroup namespace and the kernel's `nsdelegate` restriction prevents trigger writes there.

A socket unit can label three separate objects. `XAttrEntryPoint=` sets attributes on the Unix socket's filesystem node, `XAttrListen=` on the listening descriptor and `XAttrAccept=` on each accepted connection. The connection starts with no user attributes of its own.

The sandbox costs a start little. From the fork to the program, the best of four medians of 15 starts with release kernels on aarch64, under Apple's hypervisor with 4 CPUs:

| Settings | Epitaph | Linux |
| --- | --- | --- |
| none | 60 µs | 90 µs |
| those about files that nginx has | 360 µs | 601 µs |
| those about system calls that nginx has | 97 µs | 250 µs |
| all of nginx's | 387 µs | 641 µs |

`services::bench` measures them.

`cargo test -p unit --test nixos` with `NIXOS_UNITS` set to the `etc/systemd/system` of a built system loads every unit file in it, fails on a key the manager does not know, and prints those it does not apply.

Run `nix develop -c cargo test -p activation --lib accounts` to compare successive account updates with the pinned NixOS Perl program in temporary directories. The `nixos::native_accounts` guest checks the installed owners and replays the generation's stock users step. The `nixos::mixed_activation` guest checks the Bash path with an added users command. The `nixos::users_fallback` guest gives the native update an invalid specification and checks that the stock snippet restores accounts.

Run `bash tests/nixos/sysctl.sh` to check strict sysctl builds and the runtime exception. Set `NIXOS_SYSCTL` to a colon-separated list of compiled test profiles and run `cargo test -p activation --test sysctl -- --nocapture` to compare the resulting scratch trees with the values expected from systemd’s rules.

On Linux, set `NIXOS_TMPFILES` to a colon-separated list of built system profiles and run `cargo test --manifest-path userspace/init/Cargo.toml compiled_tmpfiles -- --nocapture`. The comparison needs root to change owners and `systemd-tmpfiles` on PATH. It runs both implementations twice on separate scratch trees in `/dev/shm` and compares file types, modes, owners, contents and link targets. Run `bash tests/nixos/tmpfiles.sh` to check strict builds and runtime exceptions.

As under systemd on NixOS, a bare command name in an `ExecStart=` or other `Exec` line is looked up only in the systemd package's `bin/` unless the unit sets `ExecSearchPath=`. Use an absolute path for other programs. A command with the `|` prefix runs under `/bin/sh`, where systemd takes the user's shell.

The system bus can start `systemd-machined` on demand. Its unit names `org.freedesktop.machine1` with `BusName=`, so the manager waits for that name before reporting the service active.

`systemctl freeze` and `thaw` differ from systemd 262 in two ways. A unit that ends while frozen, say by `systemctl kill -s KILL`, is thawed and can start again, where systemd leaves it `frozen` and refuses both a start and a thaw. A shutdown thaws every frozen unit before it stops them, so each gets its `SIGTERM` and can save its data; systemd does not thaw them. A forced shutdown (`--force`) stops no units and thaws none.

The systemd package supplies `systemd-run`. It can run a command in a service and wait for the exit status with `--wait`, pass the caller's standard streams with `--pipe` or put the caller in a new scope with `--scope`. Use `systemctl set-environment NAME=value` to set a variable for later services and `systemctl unset-environment NAME` to remove the override.

### Logins and lingering

Log in over SSH and run `loginctl session-status` to see the session. The user manager runs systemd from nixpkgs. Use `systemctl --user` to manage its units and `systemd-run --user` to start a transient service. Epitaph's `systemctl` runs the packaged client at `/etc/epitaph/systemctl` for `--user` and `--machine` (`-M`). User activation reads `user-tmpfiles.d` with `systemd-tmpfiles --user`.

Set `users.users.alice.linger = true;` to start Alice's manager at boot and keep it running after logout. With the option unset, root can use `loginctl enable-linger alice` and `loginctl disable-linger alice`.

`systemd-oomd` stays enabled and subscribes to PID 1 over the ManagedOOM socket. Read `/proc/pressure/{cpu,io,memory}` for machine-wide stall times and `cpu.pressure`, `io.pressure` or `memory.pressure` in a cgroup for that group's stalls. Writing `0` to `cgroup.pressure` hides those three files and stops their counters until you write `1`. Booting with `psi=0` omits the pressure files altogether, so the unit's `ConditionPathExists` checks skip it.

## What does not work

Of systemd's own generators only those for `/etc/fstab`, the gettys and the command line are there: none finds partitions by their GPT type, and none reads `/etc/crypttab` or its like. That of zram-generator runs, so `zramSwap` works and what is swapped out there goes on under the next kernel. `zramSwap.algorithm` may be `zstd`, as it is by default, or `lz4`, which any other name comes to as well. With zstd the next kernel has to know it too: an older one that does not needs a restart through the firmware. `zramSwap.writebackDevice` has no effect. There is no KVM for virtual machines.
