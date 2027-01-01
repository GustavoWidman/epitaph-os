# Boot plan

Both architectures boot through UEFI, in QEMU and on [a machine that runs NixOS](installed.md).

## Run it in QEMU

`nix develop` has the toolchain, QEMU, the UEFI firmware, [surtr](https://github.com/GustavoWidman/surtr) and e2fsprogs. `cargo xtask run <arch>` builds the image and boots it with the serial console on the terminal:

```sh
cargo xtask run x86_64
cargo xtask run aarch64 --smp 2
```

surtr, the boot loader, starts Epitaph's loader, which loads the kernel and the initramfs and jumps to the kernel. The kernel brings up every CPU that the ACPI tables list, unpacks the initramfs into tmpfs, mounts devtmpfs on `/dev` and runs `/init` as PID 1. That is Epitaph's [service manager](architecture.md#the-service-manager). The units of `userspace/console` lease an address if there is a network card, and run busybox `sh` on the console:

```text
Epitaph kernel entered version=0.252.4 entry=0xffffffff806b1cb0 memory_total_kib=497288 memory_free_kib=495216 initrd_bytes=6546716
Epitaph cpu 0 up hardware_id=0x0 clock_hz=1000012718 realtime_s=1798153510
Epitaph random seed_bits=256 cpu_bits=256
Epitaph random seeded ms=2
Epitaph cpu 1 up hardware_id=0x1 clock_skew_ns=0
Epitaph cpu 2 up hardware_id=0x2 clock_skew_ns=0
Epitaph cpu 3 up hardware_id=0x3 clock_skew_ns=0
Epitaph disk vda sectors=147456 sector_size=512 read_only=false flush=true fua=false discard=true write_zeroes=true
Epitaph partition vda1 start=2048 sectors=131072
Epitaph disk sr0 sectors=0 sector_size=2048 read_only=true flush=false fua=false discard=false write_zeroes=false
Epitaph e1000e 82574 0000:00:03.0 eth0 mac=52:54:00:12:34:56 queues=2
Epitaph large stack bytes left=22832
epitaph init started
/ # uname -srm
Linux 6.18.0-epitaph-0.252.4 x86_64
/ # echo hello | tr a-z A-Z
HELLO
```

`exit` powers the machine off, and Ctrl-A X ends QEMU. Ctrl-A B and then T lists [what every task is doing](architecture.md#looking-into-a-hung-machine). If the kernel panics, QEMU ends and xtask prints the names of the functions it was in.

`cargo xtask run --help` has every option. These choose the machine:

```sh
# with the machine's screen in a window
cargo xtask run x86_64 --screen

# with an Intel Ethernet card, or a USB Ethernet adapter on xHCI
cargo xtask run aarch64 --card e1000e
cargo xtask run x86_64 --card igb
cargo xtask run aarch64 --card usb-net

# on an emulated CPU, also where the host has the architecture and a hypervisor
cargo xtask run aarch64 --accel emulated

# with the boot disk on NVMe, virtio-scsi, SATA or USB
cargo xtask run x86_64 --disk nvme
cargo xtask run aarch64 --disk usb
```

On aarch64 with `--disk sata` the firmware reads a copy of the EFI partition on virtio-mmio, and Epitaph sees the boot disk and any `--with` disk on SATA.

`cargo xtask image <arch>` only builds the image, and `cargo xtask flash <arch> <file>` copies it to a file, or to a disk with `--force`.

### With packages of nixpkgs

`--with` takes any attribute of nixpkgs. The binaries are those that NixOS gets, straight from its cache, on an ext4 disk that is made anew for every run. `--net` gives the machine a network card, and `--release` leaves out the kernel's debug assertions:

```sh
cargo xtask run aarch64 --net --release --with python3,curl,git
```

With `nix` the machine can fetch the rest by itself:

```text
$ cargo xtask run aarch64 --net --release --with nix
epitaph:~# nix run nixpkgs#hello
Hello, world!
epitaph:~# nix-shell -p 'python3.withPackages (p: [ p.numpy ])'
```

Binaries that Nix did not build run as well. The disk has [nix-ld](https://github.com/nix-community/nix-ld) where they look for their loader, and the libraries they usually want, so the Pythons that uv downloads and the wheels it installs work as they are:

```text
$ cargo xtask run aarch64 --net --release --with uv
epitaph:~# uv run --with numpy python -c 'import numpy; print(numpy.arange(4).sum())'
6
```

`--ssh` starts an sshd in the machine and has QEMU forward a port of 127.0.0.1 to it. xtask says which one:

```text
$ cargo xtask run aarch64 --release --ssh --with python3
log in with: ssh -p 2222 root@127.0.0.1
epitaph init started
```

`root` has no password, as only the host can reach the port. scp and sftp work too, and the host key stays in `build/`, so ssh knows the machine the next time. A second machine gets 2223.

`--nixos` boots [a NixOS machine from a module](nixos.md#boot-your-own-machine).

### Services

`systemctl` and `journalctl` work in all of these machines, and a unit file in `/etc/systemd/system` is a service after `systemctl daemon-reload`:

```text
/ # systemctl status dhcp
● dhcp.service - The address of eth0
     Loaded: loaded (/etc/systemd/system/dhcp.service)
     Active: active (running) since Wed 2026-12-23 02:44:33 UTC; 1ms ago
   Main PID: 2 (udhcpc)
      Tasks: 1 (limit: 594)
     Memory: 28.0K (peak: 640.0K)
        CPU: 1ms
     CGroup: /system.slice/dhcp.service
             └─2 /bin/udhcpc -f -i eth0 -s /etc/udhcpc.script

[...]
Dec 23 02:44:33 epitaph udhcpc[2]: udhcpc: lease of 10.0.2.15 obtained from 10.0.2.2, lease time 86400
/ # journalctl -u dhcp -n 1
Dec 23 02:44:33 epitaph udhcpc[2]: udhcpc: lease of 10.0.2.15 obtained from 10.0.2.2, lease time 86400
```

## UEFI path

Both `x86_64` and `aarch64` boot from a FAT EFI system partition stored in `build/<arch>/epitaph.img`.

The image layout is:

- `/EFI/BOOT/BOOTX64.EFI` or `/EFI/BOOT/BOOTAA64.EFI`: surtr, which reads the files of systemd-boot
- `/EFI/epitaph/loader-<arch>.efi`: Epitaph loader
- `/EFI/epitaph/initramfs-<arch>.cpio`: the optional initramfs, a `newc` cpio archive built by `cargo xtask initramfs <arch>` from static busybox, the service manager and the files in `userspace/rootfs/` and `userspace/console/`, or the one of the disk boot, as under `cargo xtask run --with`. It may be several archives, one behind the other with zeros between them, of which the later ones replace files of the earlier ones. One in front may have [microcode](architecture.md#microcode) for the CPU, uncompressed as `kernel/x86/microcode/AuthenticAMD.bin` or `GenuineIntel.bin`, which stays out of the root filesystem
- `/loader/loader.conf`
- `/loader/entries/epitaph.conf`

`cargo xtask run <arch> --screen` opens a window on the firmware display and selects `console=tty0`. Headless runs select `console=ttyS0,115200` on x86_64 and `console=ttyAMA0` on aarch64. `console=hvc0` names [the console of a virtual machine's host](architecture.md#the-hosts-console). The kernel writes to each device that is named, and the last one supplies `/dev/console`. With none named, a machine without a screen uses the serial port. One with a screen uses that on x86_64. On aarch64 the serial port that the firmware's tables name supplies `/dev/console` there too, and the screen shows the kernel's messages as well. See `/proc/consoles` and `/sys/class/tty/console/active` for the devices in use.

An `options` line in `epitaph.conf` is the kernel's command line, which `/proc/cmdline` shows. The loader has room for 3792 characters and ends with an error if there are more, so no option at the end is lost. The kernel takes `panic=` from it, the seconds from a panic to a reset, the options of [its log](architecture.md#the-kernels-log), `mitigations=off`, which leaves off [the guards against leaks of the CPU](architecture.md#leaks-of-the-cpu) that cost time, `dis_ucode_ldr`, which leaves the CPU with [the microcode](architecture.md#microcode) of the firmware, and `keep_bootcon`, with which every CPU waits until [the serial port](architecture.md#the-serial-ports-output) has sent what it writes. `vsyscall=none` leaves [old programs](architecture.md#processes) without a page to jump into for the time. `efi=noruntime`, `noefi` and `efi_no_storage_paranoia` are about calls to [the firmware](architecture.md#the-firmware), and `reboot=efi` has it reset the machine. [`epitaph.trial=`](#a-boot-on-trial) sets a time limit on the boot. `epitaph.disk-patience=SECONDS` is how long a restart waits for [a disk that no longer answers](architecture.md#block-devices), 30 seconds without it or with 0. `/init` of the disk boot's initramfs reads `root=` in it, which names the root partition as a device (`/dev/sda1`), by the GUID of its GPT entry (`PARTUUID=`), or by the UUID or label of its filesystem (`UUID=`, `LABEL=`). `/init` of `cargo xtask run`'s images reads `TERM=` and `terminal=ROWSxCOLUMNS`, the type and the size of the terminal xtask runs on.

### A boot on trial

With `epitaph.trial=SECONDS` the machine resets that long after the kernel started, unless someone confirms the boot. Use it with an entry that the boot loader takes for one boot only, as `bootctl set-oneshot` arranges. If the machine cannot be reached, it goes back by itself to the system it ran before.

`/proc/sys/kernel/epitaph_trial` holds the seconds that are left, rounded up, and 0 on a boot without a limit. Write 0 to it to keep the system running, or a number of seconds to start over from there. That takes `CAP_SYS_ADMIN` outside every user namespace.

The timer interrupt resets the machine, so a hung PID 1 or a CPU that never leaves a program does not prevent it. Every CPU sets its timer as soon as it has one, before the kernel looks for devices or starts a task, so a driver that hangs at boot does not prevent it either, nor does one CPU that hangs with interrupts masked. A CPU that waits for a lock or for another CPU with its interrupts masked looks at the time itself, so the reset comes even if all of them wait like that. Another kind of endless loop with interrupts masked, on every CPU at once, takes [a timer of the chipset](#the-hardware-watchdog) to end. The reset syncs no file system, like a power cut. To stop services cleanly, reboot before the time is up.

A panic on such a boot resets the machine after 5 seconds, unless `panic=` says otherwise. Either way the next system finds [the last lines of the log](architecture.md#the-last-lines-of-a-failure) in `/sys/fs/pstore`, on a machine with UEFI.

### The watchdog

Once a number of seconds is written to `/proc/sys/kernel/epitaph_watchdog`, the machine resets that long after, as at the end of a trial, unless a number is written again before. The file holds the seconds that are left. A 0 turns the watchdog off, as it is at first. To write it takes `CAP_SYS_ADMIN` outside every user namespace, and a machine that is told to turn off or halt drops both deadlines at the last step, so it stays down even if the firmware cannot switch it off.

With `epitaph.watchdog=SECONDS` on the command line [PID 1](architecture.md#the-service-manager) writes that number five times as often as it has to, from its main loop, so a hang of the kernel or of PID 1 ends in a reset, even [one of every CPU](installed.md#a-confirmed-boot-that-ends-badly) in which none looks at the time any more, if the machine has [a timer for that](#the-hardware-watchdog). On a boot on trial it begins once the boot is confirmed. While units stop it goes on. After that, twice the seconds are left for the end of the last processes, the sync and the unmounts, and nothing renews them, so a disk that no longer answers does not keep the machine from its restart.

The manager's properties say of this watchdog what systemd's say of one of a device. While PID 1 renews it, `WatchdogDevice` is `/proc/sys/kernel/epitaph_watchdog`, `RuntimeWatchdogUSec` is the time the kernel waits, and `WatchdogLastPingTimestamp` and `WatchdogLastPingTimestampMonotonic` are when it was last told. Otherwise they are those of systemd without a watchdog: an empty device, a time of 0 and no last ping. The time that the end of a restart may take is `RebootWatchdogUSec`. That there is a [hardware watchdog](#the-hardware-watchdog) behind it changes none of this.

`RuntimeWatchdogSec=` under `[Manager]` of `system.conf` or of a drop-in replaces the seconds of the command line, or asks for the watchdog on a machine whose command line does not. PID 1 reads it at boot and at `daemon-reload`, and writes twice as often as it has to, as systemd does. Less than 10 seconds counts as 10. `off`, `0` or no time leaves the command line's, where systemd then has no watchdog. `RebootWatchdogSec=` says how long the end of a restart may take once the units have stopped, in place of twice the seconds. `epitaph.watchdog=0` on the command line turns the watchdog off whatever `system.conf` says.

The clock of a virtual machine that was paused, migrated or resumed from a snapshot may jump past the deadline before PID 1 gets to run. The first look at the time that finds the deadline over therefore grants 30 seconds more, or as many as `epitaph.watchdog-grace=` on the command line says, and only one after those resets the machine.

### The hardware watchdog

The end of a trial and the watchdog are deadlines that CPUs look at. If none does any more, a timer of the chipset resets the machine, if it has one that the kernel knows:

- Intel's TCO timer in the ICH9 and the chipsets up to the 9 series, and in those from Cannon Lake on. QEMU's `q35` has the one of the ICH9. The chipsets between, such as those of Skylake and Kaby Lake, and those of the Atom processors have it in another place and go without.
- The watchdog in AMD's FCH, as Ryzen and EPYC processors and the last ones before them have it.

The kernel says at boot which one it found, and also if the firmware or the board keeps the timer from resetting the machine, which makes it useless. It cannot tell if QEMU runs with `ICH9-LPC.noreboot=on`, where the timer does nothing. No timer has been tried outside QEMU. On aarch64 there is none: the kernel has no driver for the watchdog of SBSA.

The kernel sets the timer 10 seconds past the first of its deadlines each time one changes, so its own reset comes first, which keeps the last lines of the log. A deadline further away than the timer counts, which for Intel's is about 20 minutes, has the CPUs set it again halfway. Some firmware asks Intel's chipsets to tell it when the timer first runs out. There the reset may take up to twice as long, and it counts at most 10 minutes at a time. Without a deadline the timer stands still, and one that the firmware left running is stopped.

It starts once the kernel has found the PCI functions. A hang of every CPU before that lasts until somebody resets the machine.

When a kernel panics, the timer is set to 60 seconds and those of `panic=` on top. So a machine with a deadline resets after a panic even if the report itself hangs, and also if `panic=` is not on the command line. With `panic=0` the timer is stopped and the machine stands still.

After a reset the kernel looks whether the timer ran out before it started, and says in its log that the machine may have hung.

## The image of a release

`nix run github:GustavoWidman/epitaph-os` boots the latest release in QEMU on macOS and Linux, with nothing to build. [`apps/run/run.sh`](../apps/run/run.sh) downloads the release's `epitaph-run-<arch>.img.zst`, compares it with the checksum beside it, and keeps the disk in `~/.cache/epitaph`, or in `$XDG_CACHE_HOME/epitaph`. It asks for the latest release at each start, deletes the image of the one before, and starts the image that it has when there is no network. A tag or a branch in the flake's address picks the script and not the release: for the system of a tag, check that out and use `cargo xtask run`. The machine writes to a temporary file that is gone when QEMU ends, so every start is from the same disk.

`nix run github:GustavoWidman/epitaph-os -- x86_64` or `-- aarch64` picks an architecture. Without KVM or Apple's hypervisor, or with the architecture that the host has not, QEMU emulates the CPUs. The firmware is the edk2 that QEMU brings along. The type and the size of the terminal reach the kernel's command line through [systemd-boot](https://www.freedesktop.org/software/systemd/man/latest/smbios-type-11.html), which adds what a string of SMBIOS says.

This makes the same disk from the current tree, as `build/<arch>/root.img`:

```sh
cargo xtask image aarch64 --with nix
```

It holds the root of `cargo xtask run --with nix` and an EFI system partition. In the machine, `nix run nixpkgs#python3` and the like fetch the rest of nixpkgs. `--package DIR` takes the kernel, the loader and the service manager from `cargo xtask package <arch> DIR`, or from an unpacked archive of a release, and builds none of them. The same inputs give the same bytes, but for a counter in ext4's superblocks and their checksums, which macOS and Linux leave at different values.

## Root filesystem and PID 1

The kernel looks for an executable `rdinit=` path in the initramfs, then for `/init`. If it finds one, that program runs as PID 1 and decides what to mount. The disk initramfs uses this path for machines that need modules or have to wait for a device.

Without an executable in the archive, including when the archive is absent, the kernel mounts a disk directly. For example, a loader entry can use this line.

```text
options root=LABEL=epitaph-root rootfstype=ext4 rw init=/sbin/init -- --verbose
```

- `root=` names a block device such as `/dev/vda1`, a GPT partition by `PARTUUID=`, or an ext4 filesystem or [Cairn](cairn.md) volume by `LABEL=` or `UUID=`. Labels are case-sensitive. UUIDs accept either case.
- `rootfstype=` is `ext4`, the default, or `cairn`. `rootflags=` accepts the same comma-separated options as a mount of that filesystem, and Cairn has none of its own. An ext4 root that needs journal recovery on a disk that takes no writes boots only with `rootflags=noload`.
- `ro` mounts the root read-only and `rw` mounts it read-write. The last one wins. The default is `ro`.
- `init=` selects the executable on the disk, defaulting to `/sbin/init`. Each word after the first standalone `--` becomes one argument. The line above runs `/sbin/init --verbose`.

The PCI drivers for virtio-blk, virtio-scsi, NVMe and AHCI publish their disks and partitions before root lookup. The kernel checks once. If no device matches, it lists the block devices and their identifiers, reports the requested root and stops. The disk must have a `/dev` directory. The kernel mounts devtmpfs there before opening `/dev/console` for descriptors 0, 1 and 2. PID 1 mounts the other filesystems.

The kernel sets up no LUKS or LVM volume by itself, so an encrypted root takes an `/init` in the initramfs that opens it with `cryptsetup`. None of the initramfs that this repository builds does that. They mount an ext4 root, and [the module for installed machines](installed.md#requirements) takes a plain ext4 root alone and refuses LUKS devices in the initrd. Other filesystems may be on a volume that is open by the time somebody mounts them.

## Loader handoff

The loader takes the kernel from the file of the boot volume that `epitaph.kernel=` in the entry's `options` names. Without that option it takes the one in [its own file](#loader-and-kernel-in-one-file), and if that has none, `/EFI/epitaph/kernel-<arch>.elf`. It copies the kernel's `PT_LOAD` segments into one physically contiguous allocation, and builds fresh four-level page tables:

- the kernel image at its link address, `0xffff_ffff_8000_0000`, with each segment's permissions;
- every RAM range of the firmware memory map at `PHYS_OFFSET` (`0xffff_8000_0000_0000`), read-write and never executable, with 1 GiB or 2 MiB blocks where alignment allows;
- an identity map of the same RAM, read-only and executable, used only by the instructions that switch tables and jump.

On `x86_64` the loader enables `EFER.NXE` and loads `CR3`. On `aarch64` it runs at EL1, or at EL2, where the firmware of a machine that may have a hypervisor runs. From EL2 it goes to EL1 for good and leaves no traps behind, as every further CPU does that PSCI starts there. A CPU whose EL2 cannot be without the registers of EL1 is refused. The loader programs `MAIR_EL1` (attribute 0 normal write-back, attribute 1 Device-nGnRE, attribute 2 normal uncached), `TCR_EL1` (48-bit halves, 4 KiB granules), `TTBR0_EL1` with the identity map and `TTBR1_EL1` with the kernel tables, with translation off for the switch.

The loader tags its own allocations with OS-loader memory types so the kernel can read ownership off the memory map:

| Type | Contents |
| --- | --- |
| `0x8000_0000` | Kernel image |
| `0x8000_0001` | Page tables built by the loader |
| `0x8000_0002` | `BootInfo`, the command line, the random seed, the SMBIOS table and the final memory map |
| `0x8000_0003` | The initramfs |
| `0x8000_0004` | Tables that an interrupt controller goes on using, which a kernel leaves to [the next one](#starting-another-kernel). The loader makes none. |
| `0x8000_0005` | The page that leads to what the last kernel left of its programs. The loader makes none, nor does any kernel. |
| `0x8000_0006` | Where the last kernel had its notes on frames, beside `0x8000_0005` only |

The initramfs is the file that `epitaph.initramfs=` names. Without that option it is what the boot manager has in memory for the `initrd` lines of the entry, which the loader gets as Linux does, by `LoadFile2` at the device path of `LINUX_EFI_INITRD_MEDIA_GUID`. Without either it is `/EFI/epitaph/initramfs-<arch>.cpio`, or none for a kernel in the loader's own file. With both options, entries with different kernels fit on one boot volume. A file that an option names has to be there, and only the default initramfs may be missing.

`initrd_ranges_phys` and `initrd_ranges_count` list the pieces of memory that the initramfs lies in, of which there are none without one. The loader has one piece; a kernel that starts another may have several, and the kernel maps those side by side to read them. It hands their frames to the allocator once nothing reads the archive. The kernel image, too, is in one piece only at its link address: `kernel_phys_base` is where its first page is.

`memory_map_phys` describes the memory with what was loaded into it. `firmware_map_phys` describes it without, and is what a kernel starts from when it makes the map for the next one. After the loader both are the same.

The kernel's file has a `PT_NOTE` segment with the version of `BootInfo` that the kernel takes, in a note of the name `Epitaph`. The loader starts only a kernel whose note has its own version, and a kernel too starts no other one. For any other file the loader says on the screen which version the kernel takes and which one it has, and returns `EFI_INCOMPATIBLE_VERSION` to the boot manager. So a loader and the kernels it starts must be updated together: a kernel from before a change of `BootInfo` needs the loader from before it, too.

`framebuffer` in `BootInfo` describes the screen that the firmware set up, or is all zero.

`smbios_phys` and `smbios_len` name a copy of what the firmware says of the machine: the SMBIOS entry point, `_SM3_` where there is one and `_SM_` otherwise, padded to 32 bytes, and the table up to its last structure. The firmware's own may be in memory that the kernel gives to programs. Both are zero without a table.

For calls to the firmware's runtime services the loader passes on the address of the EFI system table, the services that `EFI_RT_PROPERTIES_TABLE` says work after the start, and a copy of the memory attributes table, since the firmware keeps that in memory that the kernel takes. The loader does not call `SetVirtualAddressMap`: the kernel maps the firmware's ranges at their physical addresses, which any UEFI has to allow for, as Linux does on `aarch64`. Linux calls it on `x86_64` and maps the ranges at their physical addresses all the same, for firmware that goes on using those. The exceptions are Ampere's eMAG, Altra and Altra Max, whose `SetTime` stops with an exception if the call was never made. On these, which the loader knows by the processor in the SMBIOS tables, it makes the call with virtual addresses that are the physical ones.

The loader gathers a seed for the kernel's random number generator: 32 bytes from the firmware's `EFI_RNG_PROTOCOL`, and up to 32 that a boot loader before it, such as surtr or systemd-boot, left in the `LINUX_EFI_RANDOM_SEED_TABLE` configuration table, which it wipes. The kernel wipes the seed in turn once it is mixed in. `seed_len` is zero when neither is there. OVMF has the protocol on a CPU with RDRAND; edk2 for QEMU's `virt` machine has it with a virtio entropy device. The device tree's `/chosen/rng-seed` is out of reach, since that firmware describes the machine with ACPI and passes on no device tree.

It then exits boot services and jumps to the kernel entry with the direct-map address of `BootInfo` in the first argument register. `BootInfo` fields that name loader buffers hold physical addresses.

The kernel hands conventional, boot-services and loader memory to its frame allocator. Once it can allocate frames it removes the identity map and frees the identity tables; the kernel tables stay reserved.

### Loader and kernel in one file

`cargo xtask package` also writes `kernel`, an EFI program with both: the loader, with the kernel's ELF file in a section `.kernel` behind its own sections. The firmware loads the whole file, and the loader finds the section there. A boot entry starts it with `linux` and `initrd` as it does a Linux with an EFI stub, so a program that installs kernels needs to know nothing of Epitaph:

```text
title NixOS
linux /EFI/nixos/…-kernel.efi
initrd /EFI/nixos/…-initramfs.efi
options init=/nix/store/…-nixos-system-machine/init root=/dev/disk/by-label/root
```

`kexec_file_load` takes the ELF file alone. `systemctl kexec` and `epitaph-next-kernel` get it out of the section.

## Starting another kernel

`kexec_file_load` and `reboot` with `LINUX_REBOOT_CMD_KEXEC` start another Epitaph kernel in place of the running one, without the firmware. `systemctl kexec` does so after stopping the units, and so does `systemctl reboot` while a kernel is loaded, as with systemd; [nixos.md](nixos.md#a-new-kernel-without-the-firmware) shows both.

`kexec_file_load` does the loader's work while everything still runs. It takes an Epitaph kernel for the same architecture whose note names the same version of `BootInfo`, and answers every other file with `ENOEXEC`, as Linux does one that is no kernel. It copies the kernel and the initramfs into free frames, wherever they are, and builds page tables, `BootInfo`, a random seed and the memory map for them. The next kernel gets the framebuffer, the firmware's runtime services and copies of its SMBIOS and memory attributes tables as this one did. All that can fail fails here, and leaves what was loaded before in place. A kernel for a crash (`KEXEC_FILE_ON_CRASH`) is refused with `EINVAL`. **The kernel does not check a signature**: whoever has `CAP_SYS_BOOT` in the first user namespace can start any kernel, as on a Linux without `CONFIG_KEXEC_SIG`. `/sys/kernel/kexec_loaded` tells whether one is loaded. A 1 in `/proc/sys/kernel/kexec_load_disabled`, which nobody can take back, has every later call fail with `EPERM`, also one that unloads. `kexec_load`, which takes segments and not files, is not there.

Two things have to be in one piece, which free memory may not have. `BootInfo` and what it points at grows with the number of pieces that the kernel and the initramfs are in, as each takes up to two lines of the memory map. It waits in single pages and goes to its place last, over the 16 bytes that the running kernel notes on every frame, which are always in one piece and which it needs no more by then. The next kernel needs such a place for its own notes, a 256th of the memory. The load chooses it first, with the 1 MiB that a kernel keeps behind its notes, and for twice as many notes where there is room, as a later kernel may note more, and keeps the kernel, the initramfs and the page tables out of it. What else is there does not matter, as nothing of it is needed after the start.

`reboot` then goes on on the CPU that the firmware started:

1. Every disk is flushed and every device that can write to memory is stopped. Each PCI driver says how its device stops, by a reset of the device or of its queues, and the kernel takes the right to write to memory from the device right after that. A device that no driver has taken loses that right as well, and so do the bridges, after the devices behind them, as with Linux. The next kernel turns the bridges on again when it looks for devices. The flushes and the stops have [the limits of a restart](architecture.md#block-devices). If a disk does not answer its flush or a device does not stop, the machine restarts through the firmware instead.
2. The other CPUs stop. On `aarch64` they turn themselves off through PSCI, which the kernel waits for. On `x86_64` the kernel first masks the lines of the I/O APICs, and the CPUs then halt with interrupts off until the next kernel sends them an INIT.
3. The interrupt controllers stop: on `x86_64` the local APICs and what KVM writes to memory for the guest; on `aarch64` the GIC's CPU interfaces, distributor and ITS.
4. `BootInfo` goes to its place. A failure from here on is only named on the console, without the calls on the stack, and the machine resets.
5. A page of code that is mapped at its physical address loads the next kernel's page tables and jumps to it, with the registers as the loader leaves them.

If a device, a CPU or an interrupt controller does not come to rest, memory is not safe from it, and the machine resets through the firmware.

A GIC need not let go of the tables of its message interrupts (LPIs) once they are on. The next kernel therefore gets them in the memory map as `0x8000_0004`, reads their addresses and their size from the GIC's registers and uses the same ones, with as many interrupts as the kernel before had. If the memory map does not have all of a table and the GIC does not let go of it, the CPU gets no message interrupts, which the log says. A kernel passes on every table it was left, even those it does not use. Everything else in the machine the next kernel sets up from the start, whatever state it is in.

The next kernel checks the first step. When it finds the PCI functions, before any of its drivers starts, it reads which of them may write to memory (the bus master bit of the command register), and logs an error with the address of each one: `Epitaph 0000:00:04.0: may still write to memory`. It does not stop the device, as memory may be damaged by then. A device that lost only that right may still be at work, with the addresses of the last kernel, and gets the right back from its driver. So the drivers for virtio, NVMe, AHCI, xHCI and Intel's network cards also look whether their device runs before they reset it, and log `Epitaph 0000:00:04.0: was not reset`. After a start by the firmware, which leaves devices on, nobody looks.

The first check covers the PCI functions on the buses that the ACPI MCFG lists, also those behind bridges, but not:

- host and ISA bridges (class `06` without a bus behind them), whose bit many chipsets tie to on;
- devices that are no PCI functions, such as a virtio-mmio device or a USB controller of the chip itself;
- the tables that the GIC writes, which stay reserved from one kernel to the next;
- what a device wrote before the last kernel stopped it.

The filesystems are not unmounted by the kernel. PID 1 does that before the call; without it the next kernel replays the journal of an ext4 root, as after a crash. A start that keeps programs brings them to rest instead, as below.

### Programs that go on under the next kernel

With the flag `0x80000000` for `kexec_file_load` the programs go on under the next kernel: `reboot` returns 0 there. This works for processes and threads that have no more open than files, directories, a few devices, serial lines, pipes, timers, sockets of TCP and UDP and the like, as the last paragraphs say. Linux has no such flag and answers `EINVAL`. A load that keeps programs fails with `EOPNOTSUPP` if the kernel in the file cannot go on with those of this one, says why in the log, and leaves what was loaded before in place. A load without the flag may then still work. With the flag for an unload or for a kernel after a crash it is `EINVAL`, as neither has programs to keep. If something stands in the way when `reboot` is called, the call fails with `EBUSY`, the log names it, and all goes on as before. It fails with `ENOMEM` if there is no memory for what is to be left, and with `EIO` if that comes out as something that the next kernel would refuse. The log then says what.

Any thread with `CAP_SYS_BOOT` may call `reboot`, and gets the 0 under the next kernel. The first process goes on like every other. All other threads come to rest first, each where it is about to go back to user mode, as in a control group that is frozen. A call that waits is cut short for that and made again when the thread goes on, with the time that is left of its timeout or until the same time. One that has moved a part of its data goes on with the rest. A seccomp filter is not asked a second time. So a program sees no `EINTR`, no short count and no signal that it would not have seen, under the next kernel as well as under this one if the change is given up. That happens if a thread does not come to rest within 5 seconds, or if all that are missing sleep for 1 second without a switch, as nothing then says that they will come soon. It happens at once if all that is missing is a process that ends only once others have waited, as those rest already: the first process of a PID namespace, while somebody outside has a zombie in there or traces one, or a process with a thread that its tracer has yet to collect. The call then fails with `EBUSY`, and the log names those threads, with the call that each sleeps in, and how long the others rested.

A few things can be seen of a rest all the same. Threads that wait for the same futex may be woken in another order. A real-time thread may lose its CPU to another one of the same priority. A call that waits looks its descriptor up again, so it fails with `EBADF`, or goes on with another file, if a thread closed that descriptor meanwhile, as on Linux after a stop. `futex_waitv` may return `EAGAIN` if the value changed meanwhile, as if it was called just then. A wait on a futex in a file fails with `EFAULT` if the file ends before the word meanwhile. `sendfile` and its like from the position of a file that another program moves meanwhile go on from the new one. `close` of a serial line does not wait for the rest of the output to leave. While the kernel looks for what stands in the way it holds each open file for a moment, so the address of a socket that a program closes just then is free only after that, also if the kernel then refuses.

Before it stops anything for good, the kernel counts what the next one needs to take the programs: the stacks and the notes on threads, processes, mappings, descriptors and what those lead to, the bytes that wait in pipes, tables of pages for all that they have, a list of the pages that they share, and 32 MiB for itself with 1 MiB more for each CPU. What a kernel keeps free from programs has to be there as well: a 128th of the memory, but at least 2 MiB and at most 32 MiB. If less is free, the call fails with `ENOMEM`, and the log says how much there is and how much there has to be.

The two kernels need not be the same build. A kernel says in a second note `Epitaph` of its file, of the type 2, which versions it reads of each part of the record that a kernel leaves of its programs, which it can write of the vDSO's data page, which revisions it has of the [calls of Epitaph's own](native.md), and how many bytes it notes on a frame, as it has no room for more than the kernel before it. The running kernel compares that with what it would write, with the vDSOs that its programs have and with its own revision of the calls, and names the first part that does not fit. A kernel without this note takes no programs.

A kernel that finds `0x8000_0005` in its memory map takes the frames that are free from a bitmap instead of the map alone, as the map does not know the memory of programs. It checks the bitmap before it writes to any page, puts its notes on frames where the last kernel had them, and expects its `BootInfo` in the 1 MiB behind them. If anything of that does not fit, it names what and stops the boot. Once it has read the record, the pages of the record and of the bitmap are free memory again, so `MemTotal` does not shrink from start to start. Those of the record are wiped before that, as it has secrets: the payloads of keys, the keys of WireGuard interfaces, what sequence numbers of connections and addresses of IPv6 are made from, and what programs sent to each other. If the change is given up, the last kernel wipes them. The payloads that it has itself and the keys of encrypted disks and of WireGuard interfaces it wipes in any case, just before the next kernel gets control, as nobody clears the memory that a kernel leaves behind.

With a program in the record, that kernel starts no `/init`. It checks the whole record first: each frame must be RAM, free of anything of its own, and named once. Then those frames count as memory in use, and the processes are made from the record, with their threads, parents, sessions and process groups. Children that ended and that nobody waited for are there with their status, and threads that a signal stopped stay so. What several had together, such as descriptors, handlers of signals, memory, or pages that nobody stored to since `fork`, they have together again. Their pages stay where they are. The program that each runs and the files that it maps are those of the filesystems, which go on as well. A program may still make the calls of Epitaph's own if it could, and the [translator](translators.md) is the one that was installed. A program keeps the vDSO that it looked its functions up in, and the kernel writes the time and the generation of random keys into the data page of that one, too. In a time namespace it gets a copy of the same vDSO, whose clock is the system call. The clocks go on from the numbers of the last kernel, and the firmware's clock is not read into them. What `adjtimex` and `adjtime` made of the clock stays: its frequency, what it has left to gain and what it gained while the machine stood still, a leap second to come, the seconds that `CLOCK_TAI` is ahead, and how right a time daemon said that it is. The first `settimeofday` with only a time zone moves the wall clock after a start, as the hardware clock may have been in local time, but not one that goes on. The zone that `gettimeofday` returns is UTC until somebody says another. Serial lines stay open under the names that they were opened by. What one has yet to send goes out before the next kernel starts, also if its output is stopped, which it stays.

Open files go on with their flags and their positions. A directory that is half read goes on with the next name, and a file that is deleted has its data. Descriptors that led to one open file do so again, also those of several processes. Who has a file open for writing still keeps others from running it, and from making its mount read-only. Locks of `flock` and `fcntl` stay with the file or the process that has them, and so do leases, also one that somebody waits to see gone, with the time that is left for that. A program that waits for a lock or a lease waits on. A file still signals whom `F_SETOWN` named, unless that one has ended, with the signal of `F_SETSIG` and by the rights of who chose it. An instance of `inotify` still has the events that nobody read, its watches keep their numbers, and none of them misses a change or hears of the start of the kernel. Who is in the middle of a file that the kernel writes as it is read, as in `/proc`, `/sys` and a `cgroup2`, gets the rest of the same text, and a read from the start gets what the next kernel says. `poll` still tells once of what changed in a table of mounts or in the name of the machine before. An opening of `/proc/<pid>/mem` or of another file about memory stays with the memory that the process had when it was opened, and shows where in the machine the pages are only to who could see that then. What programs stored to a file through a shared mapping is on its disk before the next kernel starts, and what they store afterwards gets there in the same way. A mapping keeps its file open under the next kernel as well, with a lock on it, for stores or for none, though no descriptor leads there any more. Pages of files that `mlock` keeps in memory are read again before the programs run. If data was lost and one program heard of that from `fsync`, the others still hear of it under the next kernel, and the same holds for `syncfs`.

Before the last kernel gives up the machine it reads the whole record back as the next one will. It looks whether each number stands for something, such as a state, an option or an error, and whether all parts fit together, and `reboot` fails with `EIO` otherwise. It cannot know what the next kernel finds outside the record: other devices, another file under a name, less free memory. If the kernel cannot go on with something in the record, programs or filesystems, it says with what and stops, as there is no way back. Unless `panic=` says otherwise the machine resets 5 seconds later, for an ordinary start.

Every ext4 filesystem comes to rest before the record is made: on its disk it is as if it were unmounted, with all that was written to it, synced or not, so the next kernel replays no journal. Files that are deleted and open stay on the list of orphans, which an ordinary mount frees. The kernel first writes everything out while the programs still run, and what the journal has to its places as well. It does so again until that takes no more than 20 ms, five times at most. A disk may take as long as it likes for it unless it finishes no request for ten seconds. Only then does the kernel hold changes off as `FIFREEZE` does. A filesystem on a loop disk or a mapped one comes to rest before the one below it; those that do not lie on each other do so at the same time, up to 16 of them. At the end the kernel reads each superblock and journal back from the disk and compares them with what it holds. If one does not come to rest within ten seconds, or the start fails later, all of them go on as before. The log says for how many microseconds the programs were held, whether the next kernel starts or not.

The record names each of these filesystems: the name and number of its disk and of the partition it is on, and whether `BLKROSET` made them read-only, their length, a checksum of its superblock and the sequence of its journal, whether it is read-only or frozen, its options, and the files without a name that are open, each with its inode number and its generation. The kernel tries to go on with each disk as the next one will before it writes the record, since that one cannot refuse any more. The next kernel goes on with all of them before it mounts its root, and writes nothing for that. So the `root=` on one of those disks is the same filesystem, not a new mount. It stays read-only or read-write as programs had it, and `ro` and `rw` are only about the mount. A deleted file that was open keeps its data, and one from `O_TMPFILE` can still get a name; both are freed once nobody uses them. If the machine loses power before the first change, the disk is as after an unmount, and the next mount frees them. If no disk is as it was left, or one has another file under one of the inode numbers, the kernel says which disk and why, and stops without a write to it. A filesystem that nobody has mounted once the root is there is unmounted.

A FAT volume, such as an ESP at `/boot`, comes to rest in the same way: what programs stored to mappings of its files is written, all copies of its table are written and it is marked as unmounted, in the boot sector and in the table. The record knows it by checksums of the boot sector and of the first table. FAT has no inode numbers on the disk: a file gets one when somebody looks for it. The record therefore has the numbers of all files in memory, each with the place of its short name, and the last number that a file got, so that a file that somebody has open keeps its number and no new one gets it. A removed file that is still open is nowhere on the disk, so a start is refused with `EBUSY` until it is closed. The first change under the next kernel marks the volume as in use before anything else is written.

A volume of [Cairn](cairn.md) comes to rest with a checkpoint that both superblocks have, and an empty log. The record knows it by a checksum of its superblock and the number of that checkpoint. An `fsync` leaves both superblocks as they are, so the next kernel also makes sure that the log has no later record. The record has the inode numbers of the files without a name, and which of them can still get one. The next kernel reads the index of the tree and the bitmaps, as a mount does, but does not free those files. Programs stand still for that, the longer the larger the volume is. A checkpoint needs memory, and nobody gives any back while programs rest, so the kernel makes sure first that there is enough. If there is not, `reboot` fails with `ENOMEM` and the volume goes on as before.

To find out how long the regions of a PCI function are, a kernel takes the function off its addresses and puts it back, and the host of a virtual machine lays out all addresses anew each time. So the record has the length of each region, and the next kernel only reads where they are. If it finds another function there, or a region at another address, it finds the lengths out itself.

The next kernel knows a disk by what is on it, since a USB disk may come late or be plugged in elsewhere. It holds back the disks that its drivers find until all are there that were from the start, and looks on each for the filesystems of the record, by the checksums and sequences: first on the one that would get the recorded name anyway, then on the others. Then all disks get their names and numbers, that one the recorded ones, with those of its partitions, and the others what is left. A disk that is not there yet is waited for, up to 10 seconds, whether it has a filesystem or others are made of it. Programs stand still for that time, and if it does not come, such as a USB disk that somebody took meanwhile, the kernel stops and the machine resets, as the last one could not know. A disk or partition may be longer than before, but not shorter. If that first one is not it and several others have the same on them, the kernel stops. A disk or partition without a mounted filesystem may have another name or number under the next kernel.

What `BLKROSET` made read-only stays so, and the read-ahead of a disk stays what somebody chose, with or without a filesystem on it. For these two the next kernel knows a disk by its place in `/sys`, without the numbers that depend on which device is found first. Its log names a disk that it does not find there. If that comes later, it gets them then.

Loop disks and those of the device mapper go on with what is on them, such as a root on LUKS or LVM, a volume that is made of two disks, or a filesystem in a file. The next kernel makes each again after those below it and before what is on it, with no `cryptsetup`, no initramfs and nobody to type a passphrase. The record has all that `dmsetup table`, `dmsetup info` and `losetup --list` say: the tables of a mapped disk with their keys, also a table that waits for a resume, and the file of a loop disk with the offset, the limit, the block size and the flags. A key that came from a keyring is in the record too, as the keyring may have lost it by then, and `dmsetup table --showkeys` still shows its name alone. A disk that is suspended stays so. One that goes with its last close goes when a program closes it, not before. A program that has a disk or a partition open itself, also one that a driver finds, has it open again, at the same place in it, and one that opened it with `O_EXCL` still keeps others out. The disks and partitions at the bottom, and those that programs have open, are known by a checksum of their first 4 KiB and by their length. While programs still run, a start asks for these from all disks at once, and looks again while they rest only at a disk that somebody may have written to since. The next kernel asks all of them at once too.

The mounts go on with their numbers, options, sources and propagation, and an ID-mapped one shows its files with the same owners: where a mount appeared before, it appears under the next kernel, and `/proc/self/mountinfo` says the same. That holds for the mounts of every namespace that somebody is in or has the file of, also between namespaces, and those that came from one with more rights stay locked. It holds as well for mounts that are in no namespace, as `open_tree` with `OPEN_TREE_CLONE` and `fsmount` make them: they go with the descriptor that has them, also with one on its way through a socket, and `move_mount` puts them somewhere under the next kernel as it would have under the last. A program is still in the directory and has the root that it had, also in a directory that is removed, in a mount that `umount -l` took out of the tree, or in one that another covers. The record names a file by its filesystem, its directories and its name, with the inode number as the judge: if the next kernel finds another file there, it stops with the reason. On ext4 and in an overlay it looks for no name, and finds each file by its number. For every one on ext4 that somebody has or watches the record has the bytes of its inode as they are in the inode table, so the next kernel makes the programs without a read of those disks. While it does, nothing runs, and a machine may have thousands of such files in as many directories, each some reads away on a disk that takes a millisecond for one. The files of a tmpfs, a ramfs and a hugetlbfs, those of the initramfs and the nodes in `/dev` are in the record themselves, with their bytes in the pages where they were. `proc`, `sysfs`, `cgroup2`, `devpts`, `mqueue`, `debugfs`, `tracefs`, `configfs`, `efivarfs`, `pstore`, `fusectl`, `rpc_pipefs` and `nfsd` are made anew with their options and device numbers, so a program that is in one of their directories is in the one of the same name. A file of a firmware variable keeps an owner, a mode or a mark against changes that somebody gave it. A file of debugfs or pstore does not, so one with another owner or mode is in the way. A file or directory there can be gone, because its process has ended, its control group is removed or the next kernel does not find the device. Whoever is in such a directory or has such a file open keeps it, with its name and its attributes, and gets what one that was removed gives: `ESRCH` for a process and `ENODEV` for anything else. A mount on one that the next kernel does not have goes with the mounts on it, which the log names. The initramfs that is loaded with the next kernel is not unpacked then. A device that is there again keeps the node that it had, with its owner and mode, and the log names one whose number is another. The kernel adds nodes for new devices.

Control groups go on with their numbers, names, owners and attributes, with all that somebody set, and with what was counted so far: the time that `cpu.stat` has, the events, the peaks, the averages and totals of pressure, and what `io.stat` has of each disk. A disk that the next kernel has not found by the time that programs go on, on which nothing of the last one was, begins without a line in it. The `io.stat` of the root begins with nothing for all disks, as it shows the counts of `/proc/diskstats`. A kernel without the `io` controller cannot take over from one with it, and is refused when it is loaded. A group that ran out of time gets more when its period ends, as if no kernel had come between. A frozen group stays frozen, and `cgroup.events` tells of no change. Whoever waits for news of a file in `poll` or by `inotify` hears of what happens under the next kernel, and of what happened under the last one and nobody read. A trigger on pressure goes on with its window. A group that was removed while somebody in it has not been waited for is there until that happens.

A page stays charged to the group whose process used it first, even if that process has moved on or ended. Caches of files on disks do not come along, so `memory.current` is lower by as much as that. What the next kernel takes for itself to make the programs is charged to their groups as long as that leaves 1 MiB below each `memory.max`: nobody pays for the rest, and the log says how much it was. So a full group does not lose a process to a kernel that takes a little more than the last one, or to the first page of a program that comes from the disk again.

BPF programs and maps go on with their numbers, names and entries, whether a control group has them or only a descriptor. So a service with `IPAddressDeny=` or `DevicePolicy=` is confined from the first packet and the first `open` under the next kernel, and its counters go on. The next kernel checks each program again as it does one that somebody loads. The last one tries that before the programs rest, so one that would not pass keeps the start from happening. A map whose entries take more than 1 MiB stands in the way, and so does a link of `BPF_LINK_CREATE`. A socket keeps its filter, with its place in the maps that others read, also one that `SO_ATTACH_BPF` put there and that has no descriptor any more. A socket that outlives its control group obeys the programs of that still, which no record names, so it stands in the way if there are any. Nobody pays for the memory of maps after a start.

An `autofs` goes on with its daemon, as those of systemd and `automount` have to: the kernel still writes to the same pipe, for the same process group, and what the daemon has made there is in the record with its inode numbers, places, owners and times. A request that the daemon has read, or that waits in the pipe, keeps its token, so the daemon can answer it under the next kernel. Whoever waits makes the call again and joins that request, and so does the daemon where it waits for a mount to go away. The daemon hears of nobody twice, unless its answer was that there is nothing to mount and came just before the start. How long each mount has been idle and for whom it was mounted stay as they were. An autofs that was mounted in another PID or mount namespace stands in the way.

An overlay goes on with its layers, also with those that are mounted nowhere else, and one may be a layer of another. The record has each file of it that somebody uses, with the files of the layers that it stands for, by their inode numbers, so the next kernel looks nothing up in the layers and writes nothing to them. A file that was copied while it was open is read from the copy and mapped from below, as before, and one that has not been copied is copied under the next kernel when somebody changes it. Each open file and each directory that somebody uses keeps its number. A directory that nobody uses may get another number if the layers are on several filesystems and `xino` is off, as it may whenever the kernel forgets it. An overlay with `volatile` goes on, and still cannot be mounted a second time. One stands in the way if a layer is on a filesystem whose files each kernel makes itself, such as `sysfs`, or that does not go on. Layers below may be on NFS or FUSE. The next kernel finds their files by the numbers in the record and asks the server for no name before the programs go on, and what an open file of the overlay has open there stays open. One whose upper layer is on NFS or FUSE stands in the way, and so does one on another overlay that has a layer there. A copy ends before the programs rest; one that waits for a disk that does not go on keeps the start from happening, and ends as if nobody had tried.

A mount of NFS goes on with its server, to which the next kernel is the same client: files stay open, locks stay taken, and nobody else gets one in between. While the programs still run, the kernel writes what they changed until no more than 1 MiB is left or it gets no less for a second, and for ten seconds at most. Once they rest it writes that, waits for all answers that matter and resets the connection, as the next one may come from the same port. The next kernel connects as soon as the programs go on, and a file that has no name any more is still removed when the last program closes it. An instance of `inotify` that watches a file there still does, also if nobody else has that file, and hears of what this machine does with it and of nothing that others do, as on Linux. Pages that were read are read again. A server that says nothing keeps the start from happening only if it owes something: a write, an open, a lock or another change. `reboot` fails with `EIO` if it is silent for two seconds while the programs run, or with `EBUSY` after 500 ms in which they rest, and the log names the mount and what is missing. Nobody waits for a server that is switched off as long as nothing is on its way to it: the next kernel goes on with the files and locks once the server is back. A call that only reads rests in the middle of its wait for a server: `stat` and its like, `access`, `readlink`, `statfs`, `getdents64`, `getxattr`, `listxattr`, `chdir`, `read` and `pread64` in all their forms, `sendfile`, and an `open` that only reads and creates nothing. So does a program that misses a page of a mapped file. The server has 100 ms from the beginning of the rest for its answer; after that the call is made again when the program goes on, with what it has moved and with the time that a mount with `soft` has left for it. Nobody has to answer what was on its way for that. Any other call has its answer first. If a program waits for a server in one, in a request of `io_uring` or while the kernel reads a page for a call that stores or sends it, the start fails as for a change that the server owes. The way to a server may lead through a program, as that of a VPN. So if there is any such mount, a process with a queue of a TUN or TAP device rests last: the others come to rest while it still carries packets, then the servers get what is left and answer, and only then does it rest as well. If a server owes something again by then, the start fails with `EBUSY` and the log names the mount. A process that has files of an NFS server open or mapped itself, like a virtual machine with its disk there, rests with all others, so a server that is reached only through that one keeps the start from happening while something is on its way. If the server took a file or a lock away on which a program still relies, that is in the way until the program lets go of it.

The NFS server of a machine goes on too, and its clients notice no more than a pause. Their connections, sessions, open files and locks are in the record, so nobody has to say again what it had, and there is no time of grace in which others get nothing new. A request of which only a part has come is carried out once the rest is there, and a client that asks again for an answer that it lost gets the same one. The server comes to rest after the programs and after the NFS mounts of the machine itself, which may be mounts of its own files. It finishes what it is at and reads no further request. A client that takes no answer for 100 ms then loses its connection, and one whose request waits for `rpc.mountd` or `nfsdcld`, which rest already, is told to ask again. What `rpc.mountd` said is not in the record: the next kernel asks it anew. If the server lost data of which a client has yet to hear, the next kernel tells it, and the client sends that data again. Connections without a session are reset, and clients that have only introduced themselves do so again. A server that is still at a request after five seconds keeps the start from happening, and so does one that is about to end.

A filesystem of FUSE goes on with the program that serves it, which has its device open as before and hears nothing of the change: no `INIT`, no `LOOKUP` and no `OPEN` again. The kernel sees to it that no server owes an answer or has something to read, as the paragraph on the gate in [the architecture](architecture.md#filesystems-that-a-program-serves) says, so the record has no requests. It has what the server and the kernel know of each other: what they agreed on in `INIT`, each file by the number that the server gave it with how often it was looked up, its attributes, what is open with the handle and the flags that the server chose, who waits for a file to be ready, and the devices, also those of `FUSE_DEV_IOC_CLONE`. The next kernel asks for attributes when somebody wants them, looks names up again, and sends a `FORGET` for each file that nobody uses. A device whose filesystem is over still says so, and one that no filesystem was mounted with yet can still be used for one. Locks that a server keeps itself stay taken, as the record has the number by which it knows each owner. Only a `fcntl` or `flock` that waits for one loses its place in the row: the server gives it up, and it is made again under the next kernel. A mount of `fuseblk` keeps its disk, which the server has open as before and nobody else can open with `O_EXCL`. In the way are a `fuseblk` whose disk is gone, a server in a PID namespace that nobody is in or has the file of, and a server that does not answer. In the last case `reboot` fails with `EBUSY` and the log names the server and the request.

These filesystems keep the start from happening, with `EBUSY` or the error of the disk, and a line in the log that names the disk and the reason: one that failed or was shut down, one mounted with `noload`, a volume of Cairn mounted read-only that has changes in its log, one on another that a program has frozen, one with a file that lost data of which no `fsync` has told yet, as the next kernel could not tell either, one on a partition that the table on the disk has at another place, with less room or not at all, as a program may write the table while the partition is in use, and one with a copy of itself on another disk, unless its own gets its name at each start. The line on lost data has the name of the file. A filesystem that a program has frozen is at rest already and stays frozen, but one on a mapped disk that is suspended stands in the way, as nobody would resume that.

These loop disks and mapped disks do so too, whether something on them is mounted or not, again with a line that names the disk: one with a `log-writes` target, a suspended one with requests that wait for its resume, one on a disk that is gone, a loop disk whose file is on anything but ext4, vfat, Cairn, tmpfs or a block device, or in a mount that is in no place, and one whose file lost data of which no flush has told yet. The file may be one of an overlay if the layer that has its data is on one of these. One on NFS or FUSE stands in the way because a filesystem on the disk has to go on before there is a network and before any server runs, and has its last changes written after all servers rest. No kernel starts either if two whole disks, or two partitions of the same number, start with the same 4 KiB and something is made of one of them or a program has it open, such as both halves of a mirror or a copy of a LUKS volume: the log names both, and it does not matter which of the two the next kernel would find first. A program with a disk open stands in the way if the disk is gone, if it lost data of which no `fsync` has told that program yet, or if the program shares the descriptor, opened with `O_EXCL`, with a loop disk on it. A disk that still has a request on its way after 10 seconds ends the start with `EBUSY` and its name.

A [disk in memory](architecture.md#disks-in-memory) goes on with its number, its size, its limit and its counters, and what is on it stays in the frames where it is: the record has the number of each frame and no copy of what is in there. So a program that has the disk open, a filesystem on it and a swap area there go on too. Nothing is written to it from the moment on in which the kernel makes the record until the start is given up or the programs run again. How the frames are laid out has the version of that part of the record, so a next kernel that lays them out in another way is refused like any other that does not read it. With 1 GiB of text on one, in 147,000 frames, programs stood still for 288 ms, and for 277 ms with nothing there. These are single starts of an optimized kernel in which no device took longer than usual, on an x86_64 machine under KVM with 4 CPUs and 3 GiB of memory.

The network comes to rest after the files. First nothing comes in by a card any more, as other machines may send without an end. Then packets on their way inside the machine arrive, as nobody would send them again. From then on nothing comes in by `lo` either and no socket sends, while all interfaces stay up and no program is told of a change. Only what the kernel itself asks or tells its neighbors, such as the address of one, may still leave by a card. Once no CPU works with a packet that came before that, no socket changes, and the kernel writes them down. If the packets do not get fewer for 100 ms, as in a loop of interfaces, or somebody works with one for that long, the call fails with `EBUSY`. If the start is given up, the network goes on at once, and other machines see a pause. The connections then ask at once for an answer to what they had sent, as under a next kernel, so that none waits for a timeout. The log of the last kernel says how long it took to come to rest, and that of the next one for how long no packet passed.

Once the programs run, the next kernel logs each step of the way to there, those of the last one first, as `Epitaph took 1462 us for "network at rest", with 0 reads and 0 writes of disks`, and then for how long the programs stood still. The steps have the level of debug messages, so they are in the log and on no console. The reads and writes are those that a disk was done with during the step, whoever asked for them. Both kernels read the same counter of the CPU, and the last one leaves its steps in the page that leads to the record. One that does not know them leaves none, and then the log has those of the next kernel alone.

The record says of each file that a program has whether its name still leads to it, so the last kernel looks all of these names up. It makes programs again without a look at a directory, and has none of theirs in memory if it came to the machine this way. So it looks the names up once more before that, while the programs still run, and the disks are read then: those of open and mapped files, of the directories that programs are in, and of what mounts show and are on, with the layers of overlays. Names on a server are not among them, as no record asks for these. The log says how many names there were and how long it took. A directory that a program comes to later is read with all programs at rest.

The first thing that the next kernel writes is 16 bytes about each page of memory, 4 MiB for each GiB, where the last one had the same. The host of a virtual machine may have moved much of that to a disk, as most of it is hardly ever used, and brings each page back at the first store. So the last kernel stores to all of them while the programs still run, for two seconds at most. If any took longer than 10 µs, its log says how many did and how long it waited for them. A machine with 12 GiB under KVM, whose host had moved its memory to compressed memory, took 223 and 927 ms in two starts to write them. If the last kernel had stored to them before, which took it 0.6 and 1.7 s, it was 19 and 18 ms.

How long programs stand still depends on the devices more than on the programs. These are medians of 3 starts each, in milliseconds, of optimized kernels under KVM on an x86_64 host with other work, with 4 CPUs, 3 GiB of memory, 5 disks and 4 network cards. No filesystem of a disk is mounted; one that is comes to rest between the look and the record, and the log says how long that took. Each process but the first has 1 MiB of its own beside what is named:

| Programs | Rest | Look | Record | Stop, start of the next kernel | Its devices | Make the programs | All |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 process | 0.0 | 0.0 | 3 | 242 | 1081 | 5 | 1343 |
| 10 processes | 0.3 | 0.1 | 7 | 244 | 778 | 7 | 1037 |
| 200 processes | 1.3 | 2.4 | 59 | 238 | 681 | 239 | 1224 |
| 1 process with 1 GiB | 0.0 | 0.2 | 12 | 219 | 695 | 56 | 978 |
| 200 processes with the same 1 GiB since `fork` | 1.4 | 59 | 2143 | 451 | 805 | 7919 | 11349 |

The last row is slow because the record names each page of each address space, and the next kernel fills 200 times the page tables for 1 GiB.

Changed pages of files hardly add to that, as the kernel writes them out while the programs still run. With 1 GiB of them in one file, the last kernel held the programs for 2.4 to 5.3 ms in 9 starts, and for 1.8 to 4.3 ms in 9 with none, on x86_64 machines under KVM with 4 CPUs. A program that writes all the time leaves some for the end: beside one it was 67 to 539 ms.

A program that has read part of a file such as `/proc/<pid>/smaps` reads the rest of the same text under the next kernel, so the last one makes that text while the programs stand still, and looks at every page of the process for it. On an x86_64 host under KVM, the longest of 3 rounds took 0.08 ms for a process with 4 MiB, 0.24 ms for 64 MiB and 0.63 ms for 256 MiB. That is about 2 µs for each MiB, at which rate a process with 50 GiB would hold everybody up for 0.1 s.

The bytes that wait in pipes are copied into the record and out of it again. One process with 64 MiB in 64 pipes stood still for 5.8 s on that host, and for 1.7 s with nothing in pipes. These are medians of 5 starts each, which took from 3.9 to 10.1 s and from 1.2 to 2.8 s. On an Apple M6 under HVF it was 0.76 s and 0.26 s. The copies go to memory that the machine may not have used before, and a virtual machine gets such memory from its host only at the first store: for 400 MiB that took from 4.6 to 19.9 s on the x86_64 host.

Connections of TCP are in the record as well, with copies of their bytes. This is what they cost on a Ryzen 7 5800U without other work, of optimized kernels under KVM with 4 CPUs and 3 GiB of memory. For each row, the last kernel held the programs in 180 starts, 170 of which it gave up once the record was there, and no packet passed in each of the 10 others until the next kernel let the network go on:

| Connections | Programs held, median | Longest | No packet passed, median | Longest |
| --- | --- | --- | --- | --- |
| 16 ends with 5 MiB | 8 ms | 10 ms | 0.31 s | 1.32 s |
| 10,000 more that are idle, with both ends in the machine | 167 ms | 181 ms | 0.54 s | 1.58 s |
| 64 MiB more that no program has read yet | 48 ms | 52 ms | 0.40 s | 1.41 s |

The keys of `add_key` go on with whoever has them: a session, a user, a process or a thread. A key keeps its serial number, its owner and permissions, the time of its end and its place in each keyring, and says as before that it was revoked or that nobody could make it. A key that nobody has does not go on. Each counts against its user's quota again, also where that is lower by then than what the user has.

A thread keeps the filters of `seccomp` that it has, or its strict mode. The record has the instructions of each filter as the program gave them, and the next kernel checks and decodes them again before any thread has them. Threads with the same list of filters have one under that kernel too, so that `SECCOMP_FILTER_FLAG_TSYNC` still works. No thread runs before it has its filters. A call that a thread was waiting in goes on without asking them again, as they let it through before. A filter whose listener is closed goes on without it, and what it would have left to a supervisor fails with `ENOSYS`, as before. While somebody has the listener open, the change is refused.

`/sys/kernel/epitaph_handover`, which only root reads, names what would stand in the way: it has a line for each thing about each process, such as `1 init: descriptor 5 leads to socket:[27]`, or `7 worker, thread 9: a supervisor answers for its calls` for one that only another thread than the first has, and is empty if there is nothing. After those of the processes come lines on filesystems, such as `files: vda: srv/db lost data, which no fsync has told of yet` or, for a server of FUSE that has owed an answer for 2 seconds, `files: fuse.sshfs: 812 sshfs has yet to answer WRITE`, and on disks, such as `disks: loop0 is made of a file on nfs4, which is neither on a disk nor in memory` or `disks: /dev/loop1 is a swap area that is on a disk that is made of a file`, which `swapoff` ends. A read keeps what it looks at for a moment, as one of `/proc/<pid>/fdinfo` does, so a file that its program closes just then may be closed a little later. A start looks at all that only while programs rest, and before that at no more than what would keep them from it, such as a tracer or a server of FUSE. What can go on are native processes that have no open files but the kinds below, and no memory but their own, anonymous memory that they share, and mappings of files, shared or private. None may have a timer of `timer_create` on the CPU time of a process or thread that is gone, a tracer, or a filter of `seccomp` that leaves calls to a supervisor. What stands in the way as well is a swap area on a loop disk, on a suspended disk or on one that is in the way itself, a semaphore set with more than 65,536 semaphores, a queue of `msgget` with more than 65,536 messages, a queue of `mq_open` that tells of messages by `SIGEV_THREAD`, the queues of an IPC namespace that nobody is in or has the file of, and mounts of any filesystem but ext4, vfat, Cairn, NFS, FUSE and those that the paragraph on mounts names, a mount in the directory of a process in `/proc`, a `cgroup2` that shows the groups below one that is gone, and a `configfs` where somebody changed an owner or a mode. Such a mount is also in the way if nobody sees it any more but a descriptor leads to a file or to a UNIX socket with a name on it.

So does an interface, in any network namespace, that is neither a card, a TUN or TAP device, a WireGuard interface, a bridge, a VLAN, a macvlan, a veth nor a dummy, and so does what somebody set up in the network besides its interfaces: a WireGuard interface whose sockets are in a namespace that is gone, and ports for tunnels in UDP.

User, UTS, mount, PID, control group, IPC, network and time namespaces go on with whoever is in them. A user namespace keeps its ID maps, or has none yet and gets them under any later kernel, and keeps its answer in `setgroups`, its owner, the user namespaces around it and its limits in `/proc/sys/user`. Whoever is in one has the same IDs and capabilities, and a program that others may not look into is still the affair of the namespace that it started in. A user has its keyring of each user namespace again, and a session keyring is found by its name in the one that it was made in. Threads that share a UTS, a mount or an IPC namespace share it again, and nobody else sees its names, its mounts or its objects. Each namespace has its inode number again, which no later one gets. It counts for the user who made it also where a limit is lower than what that user has by now. One that nobody is in goes on as long as somebody has its file from `/proc/<pid>/ns` open, and whoever has that can enter it with `setns` as before. The file is still in the mount whose ID `statx` told. A mount of such a file, as `unshare --uts=<file>` makes, keeps the namespace as well, and shows the same one again, also if nothing but a mount in yet another namespace keeps that. The clocks of a time namespace stay as far ahead as `timens_offsets` says, by the system call and by the vDSO, also for a program that moved its vDSO, and one that nobody has been in yet still takes other offsets. So a container of `crun` goes on, and `crun` still knows it, if the interfaces in its network do.

A network namespace goes on with all that the paragraphs below say of the network: its `lo`, the cards that somebody moved there, its other interfaces, addresses, routes, packet filter and sockets. Two of them may have the same addresses, ports and names of interfaces, and each connection stays in its own. One goes on as long as anything keeps it, also if that is only a socket, as when a service manager keeps a listener in the network of a service with `PrivateNetwork=yes`. The files below `/proc/sys/net` have the values that somebody gave them there, and the numbers by which messages of `NETLINK_ROUTE` name other namespaces stay. What stands in the way there is named with the inode number of the namespace. One that nothing keeps any more gives its cards back to the first one, and a start waits until it has.

A process keeps its number in its PID namespace and in each one around that, and so does a session or a job whose leader is gone, so nobody else can have that number. The next new process gets the number after the last one. Whoever has the number 1 is still the one that takes the orphans, that no signal from inside ends, and with which all others end. A namespace that a thread has only for its children goes on too: another one that runs, one in which nobody has started yet, and one whose first process has ended, where no other can start. A pidfd, the peer of a UNIX socket and the sender of a message that waits in one say the number that the asking process knows somebody by, also of one who is gone. Each mount of `proc` shows the processes of the same namespace as before, with its options. While the first process of a namespace ends and others in there have ended whom somebody outside has yet to wait for, the change is refused at once.

A control group namespace begins at the same group again, also if that is removed. Whoever is in it sees the same paths in `/proc/<pid>/cgroup`, a `cgroup2` that was mounted from it shows the groups below, and with `nsdelegate` a file that somebody in it has opened lets nobody out.

The objects of System V IPC go on with their namespace: shared memory, semaphores and message queues have their IDs, keys, owners, modes and times again, and each namespace its limits. A segment stays attached where it was and as often, and one that `IPC_RMID` has marked goes with the last who has it. Whoever waits in `semop` or `semtimedop` stays in the line of its set all the time, so the first change of a semaphore under the next kernel finds it there. Whoever waits in `msgsnd` or `msgrcv` waits on too, though not always in the order in which they came. What `SEM_UNDO` promised is taken back when the last thread that shares it ends, under whichever kernel that is. The IDs of new objects go on from those of the last kernel, so nobody finds another object under an old ID.

Message queues of `mq_open` go on with their messages, priorities, room, owners, modes, times and inode numbers, also one that has lost its name and that somebody has open. Who waits in `mq_timedsend` or `mq_timedreceive` waits on, and the process that asked by `mq_notify` hears of the next message, unless it closes the queue first.

What Landlock keeps from a thread stays out of its reach, and a thread can take further limits on itself under any later kernel. A rule stays with the file or directory that it was made on, whatever that is called by then, and also if it has lost its name. An open file has the rights that whoever opened it had, and a UNIX socket is in the domain of whoever made it. Domains that have their first layers in common share those again. Three things are in the way: a rule on the directory of a process in `/proc`, or on anything in there, while that process is there, a rule that still counts though the mount that it was made at is gone, as one on a file of a second `devtmpfs` does, and an overlay that somebody within a domain mounted. A rule on a file that nobody can reach any more says nothing and is left out.

The record has room for 23,017 mappings of one process, and one with more keeps the next kernel from starting.

These open files go on: files and directories of the filesystems named above, `/dev/null`, `zero`, `full`, `random`, `urandom` and `/dev/kmsg`, `/dev/loop-control`, `/dev/mapper/control` and a `/dev/kvm` that has no machine, places from `O_PATH`, `open_tree` and `fsmount`, serial lines, virtual consoles, both ends of pseudo-terminals, pipes with and without a name, instances of `inotify`, epolls, pidfds, UNIX sockets, sockets of TCP and UDP, raw, packet and netlink sockets, sockets for echo requests of ICMP, those of `/dev/net/tun`, BPF programs and maps, files of namespaces, and descriptors of `mq_open`, `eventfd`, `timerfd_create`, `signalfd`, `io_uring_setup` and of queues of Epitaph's own. A pipe keeps its bytes, its size, its inode number, owner and mode, and an end that nobody has open is as closed as before. Of a page that `vmsplice` put in it, it has a copy from then on, so what the program stores there under the next kernel does not reach the pipe. Whoever opens a FIFO by its name meets those that have had it open since an earlier kernel, and whoever waits in `open` for the other side waits on. An eventfd keeps its count. A timer runs on, by the same clock and for the time that was left, and a read has the expirations of the time in which the machine stood still. A context of `io_setup` keeps its ring where it is, with the events that nobody has taken. A program rests once the transfers of its requests are over, and with a disk that takes longer than 5 seconds for them no start begins. A request that waits for a file with `IOCB_CMD_POLL` waits on, also if no descriptor leads to that file any more. One that waits for the signals of a thread that has ended stands in the way, and so does a context in which more than 32,766 requests wait. An epoll watches the same files with the same events and data, and one that `EPOLLONESHOT` has turned off stays so. Of a file that it watches with `EPOLLET` and that is ready it tells once more, also if it did before. A pidfd names the same process or thread, also if that has ended or is gone, and has the same inode number. `PIDFD_GET_INFO` says how it ended and of its core dump. A pseudo-terminal keeps its number, its file in `/dev/pts` with owner, mode and times, its settings and its size, what was typed and not read yet, also a line that nobody finished, what programs wrote that its master has not read, and its session with the job in the foreground. One whose master is closed stays hung up, and its number stays taken until nobody has it open. A UNIX socket keeps its peer, its options, its extended attributes, its abstract name or the file that it is bound to, also if that has another name by then or none, and the messages that wait in it, with their files and the locks on those, who sent them and when. A listener keeps the connections that nobody has accepted yet. Who waits at one of all these, but a queue of Epitaph's own, in `read`, `write`, `splice`, `accept`, `connect`, `poll`, `epoll_wait`, `io_getevents`, `io_uring_enter` or `waitid`, waits on under the next kernel and is woken there. Files that the kernel writes as they are read go on too, such as most in `/proc`, `/sys` and a `cgroup2`. Of those, some stand in the way: those about memory that its process has left to another one, or about a network namespace that nothing keeps any more, a table that a program with another root is in the middle of, and the lists of the `recent` match of packet filters. So does a watch on any file that the kernel writes but those of a `cgroup2`. So do all other sockets and all other files, such as a ruleset of `landlock_create_ruleset` that is still open and a filesystem that `fsopen` has begun. What is on its way through a socket counts as if somebody had it open.

A socket of TCP keeps its options, its extended attributes, its filter, its address and port, its inode number, owner and mode, and the user and groups that opened it. Several sockets at one port with `SO_REUSEPORT` or `SO_REUSEADDR` keep their order, and nobody else can take a port meanwhile. A connection goes on in any state, with the bytes that the other end has not acknowledged and those that no program has read, an urgent byte, the end of the stream, an error that no call has told yet, and its counters. So neither end sees more than a pause, and no timeout of the connection counts the time in which no packet passed. A listener keeps the connections that wait for `accept`, in their order, and those whose handshake is under way. Connections that all programs closed go on as well, until the other end has everything and their ports have been held for the usual minute.

The last kernel makes every connection from its record once before it starts the next one, so that whatever the next one would refuse is found while the call can still fail, with `EIO`. Its log says how many connections it leaves, and with how many bytes. Those bytes are copied, so the memory for them has to be free. A connection whose handshake is under way as its listener ends stands in the way. That is over in a moment, so a second call may do. The first sequence numbers of new connections go on from those of the last kernel, by the same secret, so the other end takes none for an old one.

A ring of `io_uring` keeps its memory where it is, whether that is the ring's own or the program's, with the entries that nobody has submitted and the results that nobody has taken, those that found no place among them. It keeps its flags and says the same of itself in `/proc/<pid>/fdinfo`, and with `IORING_SETUP_SINGLE_ISSUER` no other thread can submit to it than before. A program rests once what a disk does for its requests is over, and so are calls that a worker makes on files, with the requests linked to those. Each has its result then, and none is made twice. A ring with a request that waits for anything else stands in the way until that ends or somebody cancels it, such as a poll, a timeout, or a `recv` for which nothing has come. So does one that has more than its memory: registered files, buffers, credentials or restrictions, buffers for it to choose from, an eventfd, or a thread that submits for it. A thread that registered a ring for itself with `IORING_REGISTER_RING_FDS` stands in the way as well, and so do a program that chose how many workers its rings may have, a ring that is closed and still mapped while a request of it is under way, and one in memory that its program gave back or that is a file's.

A [queue of Epitaph's own](native.md#queues) goes on with all that it serves, whoever else has a descriptor of that. Its handles stay, and so does the memory where its program has what the queue lent: those bytes are where they were, and the program can send them on or give them back. A block of which it has nothing has no memory until something arrives there. Each connection keeps its credit, and a program that was told to send no more to one hears once there is room. An event that no turn could write comes first under the next kernel, and none comes twice, but a file that the queue watches and that is ready is told of once more, as by an epoll with `EPOLLET`. Every op of a turn has been carried out before the turn waits, so nothing that a program sent is lost or sent again: a turn that waits returns 0 under the next kernel, and whoever waits for the queue in `poll` or `epoll_wait` is woken once. Two things stand in the way: a queue that watches a file that no descriptor leads to, and one whose program gave back what the queue had not told it of yet.

A socket of UDP keeps its options, its extended attributes, its filter, its address, its port and its peer, its inode number, owner and mode, and the user and groups that opened it. The datagrams that no program has read wait on in their order, each with all that a program can ask of it, such as its sender, its time and how many were lost before it. So does what `MSG_ERRQUEUE` has yet to tell. Several sockets at one port with `SO_REUSEPORT` keep their order, and each peer goes on with the socket that it had among them. A socket stays in its multicast groups with their sources, and routers are told of that once more, each in the version of IGMP or MLD that it speaks. They are also told what they have yet to hear of a group that somebody left. A datagram of which `MSG_MORE` or `UDP_CORK` holds back a part stands in the way.

A raw socket of the Internet keeps the same, and with it the header or checksum that a program leaves to the kernel and the types of ICMP that do not get to it. One for echo requests keeps the number that these carry, so the reply to a request from before the start gets to it.

A packet socket keeps its options, its extended attributes, its filter, the protocol and the interface that it is bound to, its frames with all that is told of them, its statistics, and what it asked interfaces to receive. If its interface was up, it gets frames again once that is, and no call fails with `ENETDOWN` meanwhile. If the interface is gone, the socket gets nothing any more. A [ring](architecture.md#tcpip-with-interfaces) stays in its memory with the frames in it and the mappings of it. The next frame goes where it would have gone, and a block that has frames and room gets more. The time after which such a block goes to its program starts again.

A netlink socket keeps its port, its peer, its groups, its options, its extended attributes, its filter, and the messages that wait in it, with who sent them. It hears nothing of what the next kernel does to have interfaces, addresses and routes as they were. If an interface is gone or new, a socket in a group of `NETLINK_ROUTE` gets `ENOBUFS`, as if it had missed messages, and its program reads everything again. Ten seconds after the start it hears of each interface that is up and has no carrier. The numbers of the events in `NETLINK_KOBJECT_UEVENT` go on, but of devices that came or went during the start there are none. A socket stands in the way whose program has read a part of a list and not the rest, one that gets what packet filters log, and one that a [queue of packets](architecture.md#the-packet-filter) is bound to.

The timers of `timer_create` go on as well, with their ids, on every clock that they can have. A signal that a timer sent and that nobody took yet waits on, and `si_overrun` has the periods of the time in which the machine stood still. One whose signal is ignored tells of all of them once it is not. CPU time stands still with the machine, and so do the timers on it.

A card keeps its number and its name, whether it is up, its other flags, its MTU, the hardware address that somebody chose, its group, alias and queue length, whether it merges segments, the addresses of `SIOCADDMULTI`, its settings under `net/ipv4/conf` and `net/ipv6/conf`, and its counters. So does `lo`. The next kernel knows a card by its place on the bus and by the address that it was made with. One that is at the place of another, or that nobody had, is a new card with the next number and a name that is free. A card may take 10 seconds to show up. If one that was up does not, the next kernel stops and names it, and the machine resets. One that was down is named in the log. No card comes up before the programs and their sockets are there.

What an interface sends by stays too: the queueing disciplines that somebody set with `tc`, each in its class, with its handle, its options and what it counted, the queues that a card got before somebody changed `net.core.default_qdisc`, and the bounds and the time in `byte_queue_limits`. The packets that wait in a queue are lost, as on a cable, and the interface counts them as dropped. What a discipline knows of single flows it learns anew. A token bucket has as many tokens as before, and gets none for the time without a kernel. The queues that a card would get by itself are new ones, and count from zero. If a card with other queues than those has another number of rings under the next kernel, each ring keeps what it had, and one that is new gets the kinds, the options and the bounds that the last one had, without a handle, and counts from zero. What a ring had that is gone is gone as well. The log names the card and both numbers.

A TUN or TAP device keeps all that a card keeps, and its hardware address, its owner and group, whether it lasts without a program, its carrier and its speed. The length of its virtio header, the offloads of its program and its send buffer stay too. It is there before any program is. Each file that has it open is the same queue as before, or one that rests, and has the packets that nobody read, in their order and with what is left to do for them. So a program reads a packet that is longer than the MTU as one, with the header that says how to cut it. A packet for a full queue is dropped and counted, as always. Which queue the packets of a connection come from is learned anew. An opening that has no device keeps the number that `TUNSETIFINDEX` chose.

Bridges, VLANs, macvlans, veths and dummies go on with their settings and their numbers, also where one is on top of another, and an address or an MTU that somebody chose does not follow the ports any more, as before. A bridge keeps its table: what an administrator put in, and each station that it learned, with its port, its VLAN and its age. So it sends a frame to one port right away and not to all. Its spanning tree goes on where it was, with the state and the timers of each port. A port that forwarded does so again as soon as its link is there, and does not wait twice the forward delay first, for which its link has 10 seconds. No hello leaves during the start, and what the neighbors said last counts for three hellos longer, so that silence alone changes no root and opens no port. The bridge does not learn who is in a multicast group and sends to all ports what is for one, so nothing of that is lost. The two ends of a veth go on together, each in its own network namespace, and neither loses its link. So a container behind a bridge and masquerading keeps its connections.

A WireGuard interface keeps all that `wg` shows of it, and the sessions with its peers, so that none of them has to shake hands again. Two messages sealed with one key and one counter would give the key away. So the last kernel takes the counter of each key in one step as it writes the key down, and has none afterwards: whatever it still seals has a lower counter than all that the next one does. If the change is given up, it gets the counters back, as no other kernel has them then. What came before does not count again: the next kernel knows the highest counter that came with each key, and the time of the last handshake that a peer began. Of the messages below that counter, those that the network held up until after the start are lost. A session ends when it would have, and keepalives and handshakes are due when they were. A handshake that is under way is not written down, and the next kernel begins another one at once. Packets that wait for one are dropped and counted. The interface is there with its sockets before any program is, which may be in another network namespace than itself.

Where packets go stays as well: the addresses of the interfaces, the routes in all tables, the rules that choose one, nexthop objects, the neighbors that somebody set, and those that the machine answers for. All are listed in the same order, a new nexthop object gets a number that none had, and what lasts for some time ends when it would have ended, also what a router advertised. Neighbors that the kernel found itself are looked for again. If the last kernel was still asking whether another machine has an address of IPv6, the next one begins anew with that. It also asks the routers on each card that is up, as nobody hears what they say during the start. If a card is gone that was down, its addresses, routes and neighbors are gone as well.

The packet filter goes on as a whole or the machine does not. The next kernel makes the rules, the tables of `iptables-legacy`, the sets and the lists of the match `recent` before it looks for its first card, so no packet comes in, goes out or is passed on without them. If any of it cannot be made, that kernel stops, and the machine resets. The last one makes sure beforehand: it makes a second filter of what it is about to leave, and compares what that one would leave, byte for byte. This takes as long as the rules did when somebody loaded them, and about as much memory, so it happens while programs run. Only if somebody changes a rule or a set just then does it happen again while they rest. Tables, chains, rules, sets, elements and objects keep their handles, names, order, comments and user data, and the ruleset its generation. Counters and quotas count on, and a limit has as many tokens as it had. What is left of the time of an element is by the clock that goes on through the start, so one whose time ran out meanwhile is gone at the first look, and nobody is told, as nobody is without a start. `nft -a list ruleset`, `iptables-save -c`, `iptables-legacy-save -c` and `ipset save` say what they said before. A table that belongs to a netlink socket goes with that one. The log of the last kernel says how many bytes this takes in the record and how long it took to write them, and that of the next one how long it took to make the filter. With 10,000 rules and a set of 100,000 elements, the record has 3.7 MB more, and the next kernel sets 60 MB aside. On an x86_64 machine with 4 CPUs under KVM, whose host had other work, six starts held the programs for 26 to 32 ms, of which writing the filter took 18 to 20, and for 122 to 138 ms if somebody had changed a rule just then. The next kernel made the filter in 52 to 59 ms, before the 0.5 s for which the network stood still were over.

The connections that the packet filter tracks go on with it, so a rule that lets in what belongs to one still does, and nothing gets in that belongs to none. Each keeps its number, state, mark, zone, counters, what was seen of the sequence numbers of TCP, and the time that is left, by the clock that goes on: one whose time ran out meanwhile is gone at the first look, and `conntrack -E` hears of it from the next kernel. A rule with `ct count` and the match `connlimit` know the ones that they have counted. No kind of connection stands in the way. Only one whose first packet was still on its way through the rules is forgotten. That packet is lost, as any may be, and the next one of that sender begins the connection anew if the rules allow it. Connections come and go until the last packet, so they are written while the programs rest. If there is no memory for that, the start fails with `ENOMEM` and everything goes on under the last kernel. The logs of both kernels say how many there were and how long they took. A connection of UDP takes 59 bytes of the record and one of TCP about twice that, and the next kernel sets 512 bytes aside for each. `net/netfilter/nf_conntrack_max` allows 65,536 unless somebody changes it. In three starts of the machine above with 65,095 connections, nearly all of UDP, the record had 3.8 MB more for them, writing them took 33, 33 and 72 ms while the programs were held, and the next kernel made them in 33, 33 and 114 ms.

Rules that translate addresses go on like all others, whether `nft` or `iptables` loaded them: `snat`, `dnat`, `masquerade`, `redirect` and the translation of whole networks. A connection keeps the address and port that it was given, by which its packets go on both ways, and so do the errors of ICMP about them. `SO_ORIGINAL_DST` says where a redirected one went at first. A new connection gets no port that one from before has with the same peer, also not while that one is closed and only waits for its time, and out of a range of addresses a host gets the same one as under the last kernel. A masqueraded connection is forgotten when its address is gone from the interface. This is looked at only once the interfaces are up again with all their addresses, also those of IPv6 that the machine still asks about, so a start alone ends none. A kernel that does not know tracked connections is refused as it is loaded, even if there are no such rules, as it would take the packets of old connections for new ones.

Files under `/proc/sys` have no line either, but keep their values: what somebody changed goes into the record, and the next kernel sets it before a program runs. A file that nobody changed has what the next kernel starts with, even if that is something else than under the last one. The seconds of `epitaph_watchdog` run on from what was left, and so do those of an `epitaph_trial` that nobody confirmed, while a trial of the next kernel itself is not taken as confirmed. A kernel's file lists the settings that it takes, and `reboot` fails with `EBUSY` if one that somebody changed is not among them, which the log names. If the next kernel knows a setting but not the value, it keeps its own and names both in its log. The settings of all network interfaces, `net/ipv4/ip_forward` among them, go on with the interfaces, whether somebody changed them or not. So does what `reboot` chose for Ctrl+Alt+Delete, which `kernel/ctrl-alt-del` shows. After `SYSLOG_ACTION_CONSOLE_OFF` the console stays as quiet, but `SYSLOG_ACTION_CONSOLE_ON` no longer knows the level from before.

Swap stays on. Each area on a disk, also one in memory, on a partition or in a file has its place in `/proc/swaps`, its priority and its pages again, so whatever is there need not go back into memory first, and a program reads a page from the disk once it needs it. The record names the slots of the pages alone, 28 bytes for each run of them, and `memory.swap.current` of a control group counts them as before, but for pages that were in memory at the same time: the next kernel has those there alone. It knows a disk or a partition by the checksum of the header that `mkswap` wrote, wherever it is found, and a file by its place. So the last kernel reads each header once more from the disk while programs rest, and the call fails with `EBUSY` if anybody changed it since `swapon`, or if another disk has the same one. A disk in memory is known by its number. No page goes to swap from then on until all programs are there under the next kernel. An area on an encrypted disk stays on with the key that the disk has, so what is there can still be read, also if the key was a random one that no program knows.

The virtual consoles keep what programs changed of them, as `loadkeys`, `kbdrate`, `setfont`, `setleds` and `kbd_mode` do: the keymap, how held keys repeat, and of each console the font, the colors, the mode of its keyboard, its locks and its lamps. The same one is in front, and the screen is still dark if `setterm --blank force` made it so.

A login on a virtual console goes on, and so does a `getty` that waits for a name. The console is still the terminal of the session, with its settings, its job in the foreground and what somebody typed that no program has read. Its screen shows what it did, with the colors, the cursor, the second page that editors use, up to 256 lines that have scrolled out of sight, and a sequence or an accent of which only the first part has come. If the screen of the machine has another size than before, lines are cut off or get more room, and the programs in the foreground get `SIGWINCH`. A program that set a console to `VT_PROCESS` is still asked before that leaves the front, also about a switch that it has yet to answer, and whoever polls `/sys/class/tty/tty0/active` hears of a switch that they have not read. If a program reads the numbers of keys, each key that was down comes up. Kernel messages appear on the console that shows them from the moment programs run again: what the next kernel says before that is in its log and on a serial console.

A console in graphics mode is in the way if a program has it open, as its terminal, or decides when it leaves the front, since the next kernel would show text there. So a display server has to stop. An open `/dev/vcs1` is in the way too, and so are the devices below `/dev/input`.

The kernel's log goes on with its messages and their numbers. After them comes what the next kernel said before it read the record, with the time 0 until its clock runs. If there is no room for all, the oldest are gone. An opening of `/dev/kmsg` goes on with the message after the last one that it read, and gets `EPIPE` if that is gone. The reader of `/proc/kmsg` and `syslog` goes on in the middle of a line, and what somebody cleared stays hidden. What the last kernel says once the record is made, such as for how long it held the programs, is on its console alone.

These begin anew, and nothing says so:

- The kernel's counts: the load averages, the times of the CPUs, the interrupts and the started threads in `/proc/stat`, and what `/proc/vmstat`, `/proc/schedstat`, `/proc/diskstats`, `/proc/net/snmp` and `/proc/net/netstat` have. Those of interfaces, control groups, processes and connections go on.
- What is on the screens of virtual consoles that no program has open or as its terminal.

### The next kernel under the units of a service manager

`epitaph-next-kernel` starts the kernel of the default boot entry under the running programs. NixOS [has it on every Epitaph system](nixos.md#a-new-kernel-under-the-running-services). It asks the service manager through `systemctl` alone. A unit that cannot go on stops for that and starts again.

```console
# epitaph-next-kernel                  # what would stop, what goes on, what stands in the way
# epitaph-next-kernel start            # does it if there is another kernel
# epitaph-next-kernel start --again    # does it in any case
```

If the kernel of that entry is the one that runs, `start` says so, stops nothing and ends with 0. The look says it as well. What counts is the GNU build ID, a checksum of the whole kernel: the one in `/sys/kernel/notes` and the one in the entry's file. `file` and `readelf --notes` show the latter. Where either is missing, the kernel is another one. The initramfs and the service manager in it do not count, as the running manager stays under any kernel. The entry may have other settings for the same kernel on its command line, apart from the names of its system and files. `start` names them, and they need a restart of the machine or `start --again`.

`/sys/kernel/epitaph_handover` has a line for all that stands in the way of a start. The tool gives each line to the unit of its process. A kernel under which a network namespace cannot go on says of PID 1 that it holds those of units with `PrivateNetwork=`, so a line about that is the unit's. What stops along with such a unit by its dependencies is named as well. A line about a swap area belongs to the swap unit that leads to it, and the one about a disk that is there for such an area to the service that makes the disk before that unit starts. So both stop, the area first, and are back after the start. An encrypted area, as with `randomEncryption` or in `/etc/crypttab`, is in the way only under a kernel that leaves no mapped disks to the next, and then has a new key afterwards. That holds for one from `/etc/fstab` or with a file of its own, but not for one that the service manager made up for an area that somebody else switched on, as nothing would switch that on again. Before anything stops, `start` refuses for all of these reasons at once, and the look tells the same ones:

- Nobody has confirmed yet that the running kernel works. Wait for the confirmation, or give it.
- The boot entry starts another system (`epitaph.system=`) than the one whose units run, `/run/current-system`. The boot of the next kernel would be confirmed for units that never ran. Switch to that system first.
- The entry or a file of it cannot be read.
- A swap area has to go off, and what is in it needs more room than there is in memory and in the areas that stay on.
- Something in the way belongs to no unit, or to one that a start does not bring back: a session, the manager of a user with all that runs in it, a transient unit, one that may not be stopped or started by hand. End that program or that session, and switch off a swap area of no unit with `swapoff`.
- A network namespace cannot go on under the running kernel, and a unit with one of its own has descriptors in the manager's store that stay there after a stop (`FileDescriptorStorePreserve=yes`). Stop it and run `systemctl clean --what=fdstore` on it, which throws away what is in there, and start it again afterwards.
- A job is in the middle of its work, for longer than the 10 seconds that `start` waits for it.
- Programs have something in the way again and again, each time only for a moment, for longer than 10 seconds in all. Try again once they do less, or stop their units by hand.

Some of what stands in the way ends by itself within milliseconds. Whoever starts a container has filesystems that `fsopen` has begun and that are not mounted yet, and a file such as `/proc/self/mountinfo` is read in several pieces. No unit stops for that, unless the same descriptor of the same process is there for 2 seconds. The tool looks again until nothing of the kind is there, and starts the kernel then. If the kernel finds one with all programs at rest, they run again at once and the tool looks again too. A daemon that starts containers all the time may always have one. The tool cannot tell whether that daemon may stop, so it names the unit after 10 seconds and leaves all as it is. A look at the units without a start waits in the same way.

The tool has one line for each process and reason, and says how many more like it there are. The file has all of them.

A restart of the machine with `systemctl reboot` needs none of this. Only `start` finds out whether the kernel in the file takes the programs, and says what the kernel's log has on it.

`start` has `epitaph-next-kernel.service` do the work, prints what that says and ends with its status. It first waits for the end of a [switch to another generation](installed.md#generations) that runs, for up to 10 minutes, and then starts what that has made the default. A switch that begins meanwhile waits for the unit. Only one of a system without `boot.epitaph.enable` ends at once and says that it could not acquire the lock. Whoever types it over SSH may lose the connection or press Ctrl-C, and the unit goes on. A session is in the way only if a program in it is. The unit loads the kernel, stops units, and starts the kernel, up to four times if a unit is back or something else came up. Swap units stop first. What is in their areas has to go back into memory, which may take long, and if there is no room for it the change ends there, while all other units still run. A connection that all programs have closed may take a minute to end if the other end does not answer, and it waits for that. If the change fails, all that it stopped starts again. The same happens if the unit is killed, under either kernel, as its `ExecStopPost=` finds the list of them in `/run/epitaph/next-kernel`.

At the end it says for how long programs stood still, by a thread that sleeps for a millisecond at a time, and for each unit that it stopped how long that was away, which is longer. Epitaph's manager does not kill a service whose `WatchdogSec=` ran out meanwhile. It looks halfway to the end and at the end, and if a look comes more than 100 ms late, it gives the service its whole time again.

After the start it has the service manager read its files again. Epitaph's also reads again what it knows of the kernel: the command line and the release, for the conditions of units and for `%v`, the end of a trial, the watchdog and the devices that are gone. With `epitaph.trial=` in the entry the machine restarts through the firmware if nobody confirms the next kernel, and PID 1 stops the units in order before the time is over.

The end of a trial and the watchdog are looked at by the kernel itself, which none does between the last look of the one kernel and the first of the next. [The hardware watchdog](#the-hardware-watchdog) goes on over that time, if the kernel that starts the next has a deadline or the command line of the next sets one with `epitaph.trial=` or `epitaph.watchdog=`. From when the kernel stops the devices it has 60 seconds, or more if the deadline is later, and a next kernel that hangs in them ends in a reset. The next kernel leaves the timer alone until it knows its own deadlines, and sets it by those. If the next kernel does not know the timer, which its file says, the kernel stops it first and says so in the log. **Without such a timer nothing resets a machine whose next kernel hangs before its timers run.**

## Real hardware

Every test boots in QEMU. Outside of it Epitaph has run on one kind of machine, a small aarch64 cloud server, where a hypervisor is between the kernel and the hardware. No Intel, USB, SATA or NVMe device has met its driver outside QEMU. The only way in is UEFI, on real hardware as well.

## A one-time boot beside NixOS

To run Epitaph for good from the root of NixOS, see [installed.md](installed.md).

Use a disposable UEFI machine first. The two systems can share service
data. Back up the disk before allowing a new kernel or service version to
write to it. Have an independent way to reset the machine. The trial
deadline starts in the kernel, so it cannot recover a firmware or EFI
loader hang.

Build a second NixOS configuration from the installed configuration,
with the same architecture, account declarations and service versions.
Import [epitaph.nix](../nixos/epitaph.nix), set
`boot.epitaph.compiled.enable = true;` and disable the distribution
kernel, initrd, boot loader and EFI variable writes in this configuration.
Keep the ext4 root declaration. Give other persistent filesystems,
including the ESP, the `noauto` mount option. Check the generation's
`epitaph-activation-report` as described in [NixOS](nixos.md).
Stage 2 fallback is unsupported.

From the checkout on the build host, with the second system's toplevel
at `./result`, run

```sh
nix develop -c nixos/beside/build aarch64 ./result ./trial
```

Use `x86_64` for an x86 machine. Start with the command above. With
no shared directories Epitaph mounts the installed root read-only.
Reboot Linux normally after selection. A writable ext4 mount normally
has `needs_recovery` set until shutdown, so the installer cannot use it
to predict the state at boot. After an abrupt reset even a read-only
mount can replay a pending journal on a writable device. The one-shot
EFI variable, boot loader random seed on the ESP and any enabled swap
partition are separate from the root filesystem and can still change.

For a later trial, append one or more existing directories directly
under `/var/lib` or `/srv`, for example `/var/lib/example`. This requests
a writable root and makes changes in the named directories persistent.
Choose only data that both generations can use. A schema migration, for
example, could make the old version unusable.

The bundle contains executable code and an unsigned Nix store export.
Transfer it over a trusted channel. On the installed NixOS machine run

```sh
sudo bash ./trial install
sudo bash ./trial once
sudo systemctl reboot
```

Installation requires root, the matching architecture, systemd-boot with
Secure Boot off, writable EFI variables and a FAT ESP at `/boot` with
room for the loader and kernel. The loader configuration must select an
existing NixOS generation as its default, without an EFI default override
or another pending one-shot choice. The root must be a GPT partition on
a supported PCI controller with a journaled ext4 filesystem, 4 KiB blocks
and the store on the same filesystem. The installer checks the feature
list and controller type. These checks cannot establish firmware, CPU
or network compatibility.

The installer imports the closure and the static runtime, roots both
under `/nix/var/nix/gcroots/epitaph`, copies the kernel and loader to
`/boot/EFI/epitaph` and publishes `/boot/loader/entries/epitaph.conf`
last. Selection uses `bootctl set-oneshot`. Neither operation changes the
system profile or the default boot entry.

The trial mounts a temporary overlay over the installed disk and binds
the requested state directories into it. A read-only bind mount supplies
`/usr/lib/epitaph` from the store. It keeps the disk visible to PID 1 at
shutdown even when there are no shared directories. Before unmounting,
PID 1 remounts each disk filesystem read-only to close its journal.

The bootstrap moves the overlay to the root of the mount namespace
before starting the manager in it. Changes to account files, the
machine configuration, homes, journals and the Nix database normally
disappear at reset. This protects against ordinary activation writes.
Privileged software can still mount or write the underlying disks.
The journal also goes to the serial port, where a recording of it shows
why a trial failed.

Log in and confirm as root within the first three minutes.

```sh
sudo /usr/lib/epitaph/confirm
```

Confirmation is idempotent and cancels the deadline for this boot only.
Without confirmation PID 1 starts an orderly reboot with 90 seconds
left. It reserves a third of the initial deadline, at most 90 seconds,
for shutdown. The kernel resets the machine at the deadline even if the
manager hangs. A panic or the death of PID 1 triggers a reset after five
seconds. The next boot selects NixOS in all cases.

Keep the same bundle to cancel a pending selection and remove the
installation from Linux, including after an interrupted import. Removal
requires the mounted FAT ESP at `/boot` and the matching ownership
record. It also works when the ESP is full or the default changes.
It leaves another entry's pending selection alone.

```sh
sudo bash ./trial remove
```

Removal leaves the copied bundle, shared application data and unrooted
store objects. Delete the bundle when finished. Normal Nix garbage
collection can reclaim objects that no other root uses.

### Disposable VM check

Import [beside.nix](../tests/nixos/beside.nix) in both generations of a
test VM with the layout above. In the Linux initrd include `dumpe2fs`,
`e2fsck` and [beside-fsck.sh](../tests/nixos/beside-fsck.sh). Run
`sh beside-fsck.sh "$device"` on the ext4 root partition before any
mount or repair and fail the test if the script fails. Even a read-only
mount can replay the journal. Require `beside-test clean` on each Linux
boot, including both returns from the overlay with a busy runtime bind.
Build the bundle with
`/var/lib/beside-test` as its shared directory. On Linux run

```sh
sudo install -Dm600 ./trial /var/lib/beside-test/bundle
echo begin | sudo tee /var/lib/beside-test/phase
sudo systemctl start beside-test
```

The test reboots through a confirmed trial and a second trial that nobody
confirms. It verifies a persistent write and a discarded write, checks
the profile, machine ID and boot files, removes the installation and
leaves `/var/lib/beside-test/passed` on Linux.
