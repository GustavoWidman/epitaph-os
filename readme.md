# epitaph

a kernel in rust that speaks linux's system call abi, so linux programs never find out.

epitaph boots on x86_64 and aarch64 under uefi and runs unmodified linux binaries: static
busybox, rust programs built for musl, and dynamically linked glibc programs (bash, coreutils,
python3) pulled straight from the nixpkgs binary cache. one kernel source tree serves both
architectures, and its tests run headlessly in qemu next to a real linux kernel running the same
programs.

an epitaph is what gets carved on a tombstone. this one is still deciding whose.

## why

my machines run nixos. nixos is a good way to describe a machine and linux is the part of it i
can't describe at all: a scheduler, a page cache, cgroups and decades of compatibility knobs i
inherit whether i want them or not. epitaph keeps the nixpkgs binaries and the abi they were
built against, and replaces the kernel underneath with one small enough to read, written in
rust and measured against linux at every step.

one of my hosts, a small aarch64 vm, runs epitaph from its own disk. nixos is still in its boot
menu, and the machine goes back to it by itself when epitaph doesn't come up. `docs/roadmap.md`
has the milestones on the way to a whole fleet.

## how it boots

`cargo xtask image <arch>` writes `build/<arch>/epitaph.img`, a fat disk image with
systemd-boot as the firmware's boot entry. systemd-boot starts `/EFI/epitaph/loader-<arch>.efi`,
epitaph's own uefi loader. the loader reads the kernel elf and the initramfs, builds the kernel's
page tables, takes the memory map as it exits boot services, and jumps to the kernel at its
high-half address. the kernel brings up every cpu the acpi tables list, unpacks the
initramfs into tmpfs, mounts devtmpfs on `/dev`, and runs `/init` as pid 1. that is epitaph's own
service manager, which reads systemd's unit files. in the default image the units of
`userspace/console` lease an address and run busybox `sh` on the serial console, and the machine
powers off when that exits.

`systemctl kexec` goes from one kernel to the next without the firmware, which takes most of the time
of a restart on a server. it stops the services and starts what systemd-boot would start by itself.

## how linux programs run on it

a program's system calls go through a personality: the `abi` crate decodes the raw call number
and arguments for `x86_64` or `aarch64` linux into one canonical call, and the kernel implements
each call once. the tables come from the linux 7.3 uapi headers through `cargo xtask gen-abi`.
structures that differ between architectures (`stat`, signal frames, `sigaction`) are encoded
back per personality.

behind that sit the pieces a linux program expects to find:

- **processes** with copy-on-write `fork`, `vfork`, `clone` threads, `execve` of static elf
  files and of dynamic ones through ld-linux, `wait4`, futexes, process groups and sessions, and
  signals delivered with the exact frame layout linux uses.
- **users** with linux's ids, groups and capabilities, checked wherever linux checks them,
  set-user-id programs, resource limits, and `seccomp` filters run by a small bpf interpreter.
- **debugging**: `ptrace` with hardware breakpoints and watchpoints, core dumps to a file or a
  program, and seccomp supervisors. nixpkgs' gdb and strace work on it unmodified.
- **supervision**: pidfds that never name the wrong process, cgroup v2 with cpu weights and
  quotas, memory limits that kill nobody outside the group, process limits, a freezer and a kill
  file that ends a fork bomb in one write, inotify and fanotify.
- **terminals** on the firmware display with usb and ps/2 keyboards, on the serial port, on
  the virtio console of a hypervisor or as pseudo-terminals from `/dev/ptmx`, with job control.
  nixpkgs' `sshd` logs an ordinary user in over loopback, privilege separation and sandbox on.
- **files** through a vfs with tmpfs, procfs, devtmpfs, devpts, cgroup2, overlayfs, vfat and ext4.
  ext4 is read-write through a jbd2 journal that replays what linux leaves behind. file data lives
  in a page cache that `read`, `mmap` and `execve` share, so mapping a library or starting a program
  maps cache pages instead of copying them. blocks are picked only when a flusher or an `fsync` writes the data back, and
  `O_DIRECT` skips the cache. an overlay has no page cache of its own: it maps the pages of the
  layer a file is in, and what it writes down about its layers is what linux writes down.
- **[cairn](docs/cairn.md)**, a copy-on-write filesystem of epitaph's own that keeps a checksum of
  every block. a system can have its root on it, but the module for nixos machines wants ext4.
- **swap** on partitions, disks and files, and **encrypted disks** through a device mapper that knows
  `linear` and `crypt`, enough for `cryptsetup` to open luks1 and luks2 volumes.
- **loop devices** turn files into disks for `losetup` and `mount -o loop`, including files on tmpfs
  and on another loop mount.
- **nixos**: a configuration with openssh and nginx boots off an ext4 disk under epitaph's own pid 1,
  which reads the unit files nixos generated for systemd and gives each service the sandbox it asks
  for. logind starts a systemd user manager on login or at boot for a lingering user.
  the same pid 1 boots the same disk on linux, and systemd itself boots it on epitaph.
- **nix**, the one from nixpkgs, evaluates, builds, pulls from a binary cache, serves ordinary users
  through `nix-daemon` and collects its garbage on an ext4 root. it builds gnu hello from source, bit
  for bit what cache.nixos.org has. its sandbox hides the machine from a build.
- **namespaces**: mount, user, pid, network, uts, ipc, cgroup and time, with propagation, id maps,
  id-mapped mounts and `veth` pairs. `unshare`, `bubblewrap` and `iproute2` run unmodified.
- **containers**: `crun`, `runc` and `podman` from nixpkgs run them, as root and rootless, on the overlay
  driver, with limits, seccomp profiles, device filters, `exec`, volumes and `podman build`. podman's
  default network works too: containers find each other by name, get out through nat and publish ports.
- **a firewall**: nftables with sets, maps, connection tracking and nat, for each network namespace.
  `nft`, `iptables`, `ipset` and `conntrack` from nixpkgs run unmodified and list their rules as linux does,
  and the nixos firewall runs on either backend.
- **programs of the other architecture**, x86_64 on aarch64 and the other way round, through a
  [translator](docs/translation.md) that the service manager registers at boot on nixos.
- **event loops** get `epoll`, `poll`, `select`, `eventfd`, `timerfd`, `signalfd`, posix timers, pipes and unix
  sockets with descriptor passing. python's asyncio runs on them unmodified.
- **asynchronous i/o** through `io_uring` and linux's older aio. what can finish at once does so in
  the submitting call, sockets and disks call back when they are ready, and a thread is only
  used for what has to sleep. liburing's own tests and qemu's block layer run on it.
- **tcp/ip** over loopback, virtio-net, intel ethernet and usb ethernet. tcp, udp, icmp and raw sockets for ipv4 and
  ipv6, with arp, neighbor discovery, slaac and duplicate address detection, and no lock shared by every packet. it routes
  between interfaces by tables and rules, bridges them, and gives programs tun and tap devices.
  `ip`, `bridge` and `ss` set it up and look at it. python's `http.server` answers `urllib` over `127.0.0.1`, `::1` and `localhost`
  unmodified, busybox `udhcpc` leases an address for `eth0` and `ip` shows it, and nixpkgs' `curl`
  fetches through it.
- **tunnels**: ipip, sit, gre and their kin over ipv6, also inside udp, and wireguard in the kernel. `wg` and
  `wg-quick` set a wireguard interface up, and every cpu seals and opens its packets. its sockets stay in the
  network namespace it was made in, so a container can have the tunnel and no other way out.
- **a vdso**, so glibc and musl read the clock without entering the kernel.
- **hardware** means every cpu, with per-cpu run queues and tlb shootdown, pci with msi-x,
  virtio-blk, virtio-scsi, sata and nvme disks and network cards with a queue per cpu when the device
  offers several, gpt partitions, and a 16550, pl011 or virtio console. usb ethernet on xhci covers
  cdc ecm, ncm and rndis. the experimental rtl8152, rtl8153 and rtl8156 driver has only host tests.
  on aarch64 the serial port is the one the firmware's tables name. a watchdog in the kernel resets a
  machine whose kernel or pid 1 hangs. `/sys` lays it all out as linux does and the kernel announces
  each device, so the stock udev names disks and network cards as usual.

how fast is it? these are linux 7.3.9 and epitaph as guests on the same apple m6, release builds with
four cpus and the same binaries, the median of five rounds in turn. in each group the faster rows come
first, then those where the rounds of the two overlap, then the slower ones:

<!-- table: speed -->

| | linux | epitaph |
| --- | --- | --- |
| **processes and threads** | | |
| round trip through a pipe between two cpus | 11.2 µs | 2.3 µs |
| start a thread and join it | 24.7 µs | 6.7 µs |
| null system call | 101 ns | 54 ns |
| fork, exit and wait | 35 µs | 20 µs |
| spawn `true` and wait for it | 44 µs | 32 µs |
| switch between two processes | 0.6 µs | 0.5 µs |
| pipe throughput | 4.3 GiB/s | 4.5 GiB/s |
| start python and quit | 6.0 ms | 5.8 ms |
| take and release a futex lock that four threads want | 28 million/s | 25 million/s |
| signal round trip | 0.4 µs | 0.6 µs |
| **memory** | | |
| touch fresh memory, per page | 320 ns | 46 ns |
| map a page and unmap it | 593 ns | 247 ns |
| memory an idle nixos with nginx has touched | 352 MiB | 200 MiB |
| write to a page shared by a fork | 606 ns | 437 ns |
| memory of an idle tcp connection | 6.4 KiB | 5.6 KiB |
| memory of an epoll instance | 0.3 KiB | 0.6 KiB |
| **files on ext4** | | |
| list a directory of 10,000 files | 0.71 ms | 0.49 ms |
| `open` and `close` | 0.4 µs | 0.3 µs |
| copy 64 MiB with `copy_file_range` | 4.1 ms | 3.4 ms |
| append 4 KiB and `fsync` | 166 µs | 149 µs |
| `stat` 10,000 files | 2.2 ms | 2.0 ms |
| create a file of 64 KiB | 15 µs | 14 µs |
| unpack coreutils and its libraries | 45 ms | 40 ms |
| read from the disk, nothing cached in the guest | 11.3 GiB/s | 7.6 GiB/s |
| `find` over an overlay of 20 layers, nothing cached in the guest | 48 ms | 81 ms |
| overwrite 4 KiB and `fsync` | 33 µs | 77 µs |
| create a file of 4 KiB, four threads in a directory each | 4.0 µs | 10.2 µs |
| `stat` through a symlink, four threads in one directory | 278 ns | 727 ns |
| rename a file, four threads in a directory each | 3.6 µs | 12.2 µs |
| **network** | | |
| udp round trip over loopback | 12.7 µs | 3.0 µs |
| tcp over loopback, one stream | 15.8 GiB/s | 38.8 GiB/s |
| python's http server, a new connection each time | 15,000 requests/s | 23,900 requests/s |
| open and close a tcp connection | 220,000/s | 274,000/s |
| download from the host with curl | 1,377 MiB/s | 1,290 MiB/s |
| send 100 bytes to a unix socket by its path | 540 ns | 711 ns |
| upload to the host with curl | 514 MiB/s | 465 MiB/s |
| tcp through a tunnel in user space | 992 MiB/s | 752 MiB/s |
| **boot, services and containers** | | |
| from the start of the kernel to a dhcp address | 220 ms | 10 ms |
| `ssh localhost true` | 132 ms | 29 ms |
| `podman run` of a small image | 46 ms | 13 ms |
| from the start of the kernel to nginx on nixos | 483 ms | 156 ms |
| memory of a network namespace | 259 KiB | 107 KiB |
| start a sandboxed systemd service | 470 µs | 403 µs |
| **nix** | | |
| evaluate a sum over 300,000 numbers | 23 ms | 19 ms |
| `nix-build` of ten derivations | 54 ms | 54 ms |
| `nix-build` with nothing to do | 7 ms | 7 ms |

<!-- end -->

of 667 results that the benches print, epitaph is better in 351 and worse in 211, and in the other 105
the rounds overlap. most of the slower ones are files, and 135 of them are four threads that look up
paths at once. an ext4 filesystem has one lock for every change of its names, so four threads that
create or rename files get less done than one does alone. linux runs with its default options, which
guard against more [side channels of the cpu](docs/architecture.md#leaks-of-the-cpu) than epitaph does.
`cargo xtask bench` times both kernels on your machine, and
[docs/testing.md](docs/testing.md#comparing-kernels) says what the tests measure.

## a reverse proxy on it

a program that knows it runs on epitaph can make a few [calls that linux doesn't have](docs/native.md).
one of them serves all connections of a thread at once: it sends what the program wrote to any of them,
brings what arrived for any of them, and waits if nothing did. what arrived stays in memory that the
kernel lends to the program, and a proxy sends it on from there without copying it. an elf note says
that the program is one of these, and everything else in it is an ordinary linux program.

[upstreamer](https://github.com/GustavoWidman/upstreamer) is my reverse proxy. its linux package, as
released, runs on both kernels here. the build for epitaph makes these calls, and is the same code with
another way to wait, read and write. requests per second:

<!-- table: proxy -->

| | linux | epitaph |
| --- | --- | --- |
| **answers of 1 KiB** | | |
| upstreamer 0.12.0 for epitaph | | 698,000 |
| upstreamer 0.11.0 | 282,000 | 479,000 |
| nginx 1.30.9 | 220,000 | 356,000 |
| haproxy 3.5.0 | 203,000 | 319,000 |
| **answers of 1 MiB** | | |
| upstreamer 0.12.0 for epitaph | | at least 34,100 |
| upstreamer 0.11.0 | 8,230 | 18,500 |
| haproxy 3.5.0 | 5,940 | 10,300 |
| nginx 1.30.9 | 3,000 | 7,100 |

<!-- end -->

both kernels are guests with four cpus on an apple m6. the proxy has one worker on one of the cpus, the
origin has another, and 64 clients on the other two ask over http/1.1 and keep their connections. these
are medians of five rounds, in turn, and in no row do the rounds of the two kernels overlap. at 1 MiB the
origin ran out of cpu while the build for epitaph still had 64% of its own to spare, so it can do at
least that much.

a version of upstreamer that uses io_uring answers 447,000 requests of 1 KiB per second on epitaph and
260,000 on linux. with `IORING_SETUP_DEFER_TASKRUN` it's 426,000 and 252,000. all of this stays inside one
machine, so it says nothing about a network card.

```bash
# nginx and haproxy on both kernels. leave the computer alone while it runs
EPITAPH_TIMEOUT_SCALE=5 nix develop -c cargo xtask bench apps::bench_proxy --kernel both --rounds 5
```

`nix build github:GustavoWidman/upstreamer/v0.12.0#epitaph` makes the build for epitaph on linux. on a mac
with a linux builder, the part after the `#` is `packages.aarch64-linux.epitaph`.
[docs/testing.md](docs/testing.md#reverse-proxies) says how to add an upstreamer to the bench. the 0.12.0
in the table is the released code compiled for the instructions of an apple m1. the package is for any arm
cpu, so it may not give the same numbers. the version with io_uring isn't in a release, so for that one
you have to take my word for it.

## programs of the other architecture

with the [translator](docs/translation.md) installed, an x86_64 program runs on an aarch64 machine, and
the other way round. over fourteen workloads, without their start, it takes 1.5 times as long as the
same program built for the machine. fex and box64 on linux are close behind, and qemu is far. a program
with a second thread takes 2.0 times as long, because the threads must see each other's writes in the
order x86 promises, and arm only does that when every access asks for it. fex keeps that order from the
start for everything but vector accesses, `rep movs` and `rep stos`, and still needs only 1.6.

long computations are fast: ten of the fourteen take less than twice the native time, and the slowest,
openssl's sha-256, 3.3 times. starting a program is slow, because its code has to be translated first,
and a script that starts hundreds of small programs feels it. set `EPITAPH_TRANSLATOR_CACHE` to a
directory that only you can use (mode 700) and translations are kept there, which is off by default.
aarch64 programs on x86_64 take 5 times as long, and 30 times in openssl's sha-256, because they see a
cpu without instructions for it.

the second number of a cell is with saved translations. every program and library has a file of its own
for them, and a start reads only the files of what it runs:

| x86_64 on aarch64 | native | epitaph | fex | box64 | qemu |
| --- | --- | --- | --- | --- | --- |
| fourteen workloads, mean | 1 | 1.5 | 1.6 | 1.6 | 6.3 |
| the same, with x86's memory order kept | 1 | 2.0 | 1.6 | 3.0, one crashes | cannot be switched on |
| `true` | 0.12 ms | 9.6 ms (2.4) | 12.3 ms | 4.7 ms | 11.5 ms |
| bash running `true` 200 times | 27 ms | 2.1 s (0.6) | 2.6 s | 0.9 s | 2.3 s |
| python3 compiling five packages | 89 ms | 0.47 s (0.30) | 0.39 s | 0.20 s | 1.0 s |
| node sorting and parsing records | 53 ms | 0.61 s (0.55) | 0.72 s | does not finish | 1.3 s |

the machine is the same apple m6 with four cpus, and the medians are of three boots. box64 saves its
code by default, fex and qemu don't. [docs/translation.md](docs/translation.md#timings) has each
workload, the versions and the command.

## commands

```bash
# the toolchain, qemu, uefi firmware, systemd-boot and e2fsprogs
nix develop

# build the image and boot it, serial console on this terminal.
# `exit` powers it off, ctrl-a x kills qemu, and ctrl-a b then t lists
# what every task is doing. if the kernel panics, qemu ends and you get the
# names of the functions it was in
cargo xtask run x86_64
cargo xtask run aarch64 --smp 2

# with the machine's screen in a window
cargo xtask run x86_64 --screen

# the same with packages from nixpkgs, network, and no debug assertions
cargo xtask run aarch64 --net --release --with python3,curl,git

# a fresh nixos machine from your module, with the translator (docs/nixos.md)
cargo xtask run aarch64 --nixos ./machine.nix
cargo xtask run aarch64 --nixos ./machine.nix --disk-size 16G

# with an intel ethernet card
cargo xtask run aarch64 --card e1000e
cargo xtask run x86_64 --card igb

# with a usb ethernet adapter on xhci
cargo xtask run aarch64 --card usb-net

# on the host's own cpu if it has the architecture and a hypervisor, which is
# the default, or on an emulated one
cargo xtask run aarch64 --accel emulated

# the boot disk on nvme, virtio-scsi, sata or usb
cargo xtask run x86_64 --disk nvme
cargo xtask run aarch64 --disk usb

# the aarch64 firmware reads a copy of the efi partition on virtio-mmio.
# epitaph sees the boot disk and any --with disk on sata
cargo xtask run aarch64 --disk sata

# just the image, to boot somewhere else
cargo xtask image aarch64

# copy an image to a file, or to a disk with --force
cargo xtask flash x86_64 /tmp/epitaph.img

# every test, both architectures, epitaph and linux
cargo xtask test

# nixos with sshd and nginx, on both kernels
cargo xtask test nixos

# five rounds of a test that prints timings, epitaph and linux in turn
cargo xtask bench user::bench
```

a session on the default image looks like this:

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

yes, `uname` says linux. programs ask, and lying is the polite thing to do. the end of the release
is the honest part: that's the version of epitaph.

`--with` takes any attribute of nixpkgs. the binaries are the ones nixos gets, straight from its
cache, on an ext4 disk that is made anew for every run. give it `nix` and the machine can fetch
the rest by itself:

```text
$ cargo xtask run aarch64 --net --release --with nix
epitaph:~# nix run nixpkgs#hello
Hello, world!
epitaph:~# nix-shell -p 'python3.withPackages (p: [ p.numpy ])'
```

binaries that nix did not build run as well. the disk has [nix-ld] where they look for their loader,
and the libraries they usually want, so the pythons that uv downloads and the wheels it installs
work as they are:

```text
$ cargo xtask run aarch64 --net --release --with uv
epitaph:~# uv run --with numpy python -c 'import numpy; print(numpy.arange(4).sum())'
6
```

[nix-ld]: https://github.com/nix-community/nix-ld

`--ssh` starts an sshd in the machine and has qemu forward a port of 127.0.0.1 to it. the boot says
which one:

```text
$ cargo xtask run aarch64 --release --ssh --with python3
log in with: ssh -p 2222 root@127.0.0.1
epitaph init started
```

root has no password, since only your own computer can knock. scp and sftp work too, and the host
key stays in `build/`, so ssh knows the machine the next time. a second machine gets 2223.

pid 1 of all these is epitaph's service manager, so `systemctl` and `journalctl` do what your fingers
expect, and a unit file in `/etc/systemd/system` is a service after `systemctl daemon-reload`:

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

## on a nixos machine

a machine that runs nixos with systemd-boot can run epitaph from the same root filesystem. add the
module to its flake:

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

`stable` is the last release. [a binary cache](docs/installed.md#updates-and-the-binary-cache) has it
built, and without the cache nix compiles it, which takes a few minutes.

then switch and restart:

```bash
nixos-rebuild switch
reboot

# as root: which system runs, which one is installed and which one it falls back to
epitaph-installed status
```

each generation then holds two systems, the nixos you had and a second half built for epitaph's
service manager, and each half gets its own entry in systemd-boot. epitaph's entry has one try.
systemd-boot takes the try before it starts the kernel, and `epitaph-confirm.service` gives it back
once `multi-user.target` is up, the network is online and sshd answers, if you have one. the
service manager restarts a boot that doesn't get there, and the kernel resets it after 300 seconds
if even that fails. with no try left the machine starts nixos and stays there until the next
switch. if the firmware can't count tries, which the first boot finds out, epitaph starts only when
you ask for it with `bootctl set-oneshot`. `/etc`, `/var` and `/nix` are the same on both sides.

it needs systemd-boot 260 or newer and a plain ext4 root, without lvm, raid or luks below it and
with `/nix`, `/etc`, `/usr` and `/var` on it. while secure boot is on, the machine keeps starting
nixos. have another way to reset the machine the first time, since nothing here can end a hang in the
firmware.
[docs/installed.md](docs/installed.md) has the options, the ways a boot can fail and how to remove
it again.

## building rust programs for epitaph

`nix develop .#epitaph` gives cargo a standard library for each architecture.
`cargo build --target aarch64-unknown-epitaph` and `cargo build --target x86_64-unknown-epitaph`
link static musl programs with an elf note identifying their abi. [docs/rust.md](docs/rust.md)
shows how to run one.

## testing

`cargo xtask test` builds every image it needs, boots them in qemu in parallel and prints one
line per test. nothing needs a display or a person at the keyboard. macos works as well as
linux, because the nixpkgs closures the tests use for both architectures come from the binary
cache and no linux builder is involved.

```bash
# kernel tests only, one architecture
cargo xtask test ktest --arch aarch64

# the userspace suite on the real linux kernel, to check a test before blaming epitaph
cargo xtask test user --kernel linux

# what would run, and every result as json
cargo xtask test --list
cargo xtask test --json build/results.json
```

a boot is one qemu machine with one image on one kernel. the kernel tests run inside a `ktest`
build of the kernel. the userspace tests, busybox scripts and rust programs in `userspace/tests`,
run under a small runner that is `/init` of their image and powers the machine off when it's done.
the `nix` image adds the glibc bash, coreutils, python3 and openssh closure, and the `disk` image
puts that closure on an ext4 partition of a virtio disk, switches root into it read-write, and has
`e2fsck` look at what's left once the machine is off. the `scsi`, `sata` and `nvme` boots do it again on
those disks, beside one with sectors that fail on purpose. the `store` boot gives nix a disk of its
own and has it build things. the `services` boot puts epitaph's service manager through its units,
and the `nixos` boot has it run a whole nixos. the `net` boot has a virtio network card, leases an
address over dhcp, fetches files from the host and serves the host one through a forwarded port.
the `usbnet` boot checks [usb ethernet](docs/architecture.md#usb-ethernet) and unplug during a download.
the `e1000e` and `igb` boots check transfers, link changes and driver settings on
[intel cards](docs/architecture.md#intel-ethernet). the
crash tests pull the plug on qemu mid-write, on either kernel, and boot the other one to check that
every fsync'd file is still there. console scripts in `tests/console` type into the serial console
and wait for regexes. every userspace test, and every console script not marked `kernel epitaph`,
also runs on the nixpkgs `linuxPackages_latest` kernel, so a test that fails on linux is a broken
test, not an epitaph bug. the time of a `boot::` row runs until the machine is off, tests included.

```text
running 2 boots, 2 at a time
pass   linux   x86_64  smp4  console::shell                           2 ms
pass   linux   x86_64  smp4  boot::default                         3431 ms
pass   epitaph x86_64  smp4  console::shell                           8 ms
pass   epitaph x86_64  smp4  boot::default                         3955 ms

linux vs epitaph                     arch     linux smp4    epitaph smp4
boot::default                        x86_64   pass          pass
console::shell                       x86_64   pass          pass

4 passed, 0 failed, 0 skipped, 0 xfail, 0 xpass; 2 boots in 4.1 s
```

guest tests report through line records on the console (`\x1eEPT test <name> pass ms=...`), and
every boot's full log lands in `build/test-logs/`. a test that fails today goes in
`tests/expected-failures`, and a listed test that starts passing fails the run until its line is
deleted, so the list only shrinks. `docs/testing.md` has the protocol, the timeouts and how to
add each kind of test.

## sharp edges

- **most drivers have only met qemu.** the intel, usb, sata and nvme ones have never seen the
  hardware they are written for, and the realtek one has only host tests.
- **the network has gaps.** bridges don't look into igmp, so multicast goes out of every port.
- **the firewall has no flowtables.** it filters ip, arp, bridges and individual devices.
  `nfnetlink_queue`, connection helpers (so active ftp) and all of `iptables-legacy` are missing.
  `docs/architecture.md` has the whole list.
- **ext4 runs its journal in ordered mode only.** it reads and writes 1, 2 and 4 KiB blocks
  on disks whose logical sectors fit them. it refuses encryption and casefold, and mounts
  filesystems with quota, `meta_bg` or verity read-only. xfs, btrfs, zfs and nfs aren't there.
- **foreign programs require a [translator](docs/translation.md).** without one registered, as in
  the images that boot into a shell, the kernel returns `ENOEXEC`. the [kernel interface](docs/translators.md) describes
  what tracing and core dumps can see.
- **old cpus leak, and it lets them.** on a cpu with meltdown (intel before cascade lake,
  cortex-a75) any program can read all memory, containers included, so don't run anything
  there that you don't trust. a line at boot says so, and `docs/architecture.md` lists the
  other leaks and what is guarded.
- **some of a unit file is only read.** under epitaph's own pid 1 services run in their sandbox,
  but a few settings, such as `IOWeight`, `IPAccounting` and `NUMAPolicy`, are named in
  `systemctl status` as not applied, and a service that wants a disk image for its root doesn't
  start.
- **one kind of real machine has booted it.** that is a cloud vm on an arm server, with a hypervisor
  between epitaph and the metal. everything else was qemu, on aarch64 its `virt` and `sbsa-ref`
  machines.

## file structure

```text
.
├── crates/
│   ├── kernel/        # the kernel, with arch/x86_64 and arch/aarch64 beside the shared code
│   ├── loader/        # the uefi loader systemd-boot starts
│   ├── boot/          # what the loader hands the kernel
│   ├── efi/           # uefi's runtime services, and the variables of `efivarfs`
│   ├── smbios/        # what the firmware says the machine is
│   ├── kexec/         # which files another kernel may start from, and what memory it finds
│   ├── handover/      # what a kernel leaves to the next one, so that a program goes on under it
│   ├── abi/           # the linux abi as personalities, tables generated from the headers
│   ├── cred/          # users, groups and capabilities, and linux's rules for changing them
│   ├── errata/        # which cpus leak or misbehave, by linux's lists
│   ├── keys/          # keys and keyrings, and who may use them
│   ├── clock/         # the arithmetic of timers, and how ntp steers the clock
│   ├── sched/         # which thread runs next, and who may ask to be it
│   ├── pi/            # locks that lend their owner the rank of whoever waits for them
│   ├── pids/          # the numbers of processes in nested pid namespaces
│   ├── cgroup/        # the tree of control groups and linux's rules for it
│   ├── pressure/      # how long tasks wait for a cpu, memory or a disk, counted as linux does
│   ├── refault/       # when a machine with full swap is out of memory rather than slow
│   ├── bpf/           # checks and runs classic bpf filters and the programs that limit devices
│   ├── landlock/      # what a program gives up for itself and its children
│   ├── ptrace/        # stops, register sets and hardware breakpoints, as a debugger sees them
│   ├── coredump/      # what a core dump holds and where it goes
│   ├── backtrace/     # the calls on a stack, found without frame pointers
│   ├── translate/     # x86_64 and arm instructions turned into each other
│   ├── klog/          # the kernel's log as a ring of bytes
│   ├── buffer/        # bytes that one owner fills and many share
│   ├── order/         # a store that the other cpus see before this one looks elsewhere
│   ├── lock/          # the lock under every spinlock
│   ├── ram/           # where a machine has memory, and the holes between
│   ├── swap/          # swap areas, their slots and the entries that stand for a page
│   ├── random/        # the random number generator behind getrandom and the vdso
│   ├── vfs/           # inodes, dentries, mounts, path resolution and tmpfs
│   ├── places/        # things with a path in one tree, such as the devices in sysfs
│   ├── overlay/       # several directories shown as one, with linux's layout on disk
│   ├── fuse/          # the protocol of filesystems that a program serves
│   ├── autofs/        # directories that a daemon mounts something on once somebody goes there
│   ├── keymap/        # keyboard tables, modifiers and console keys
│   ├── screen/        # console cells, scrollback, fonts and rendering
│   ├── tty/           # the linux tty line discipline as a pure state machine
│   ├── ext4/          # ext4 and its jbd2 journal, tested against e2fsck and linux
│   ├── fat/           # fat12, fat16 and fat32
│   ├── cairn/         # the copy-on-write filesystem, without a disk, a lock or a clock
│   ├── cairn-check/   # reads a cairn volume and says what is wrong with it
│   ├── cairn-device/  # what cairn asks of a disk
│   ├── checksum/      # crc-32c, on the cpu's instructions where it has them
│   ├── ipc/           # system v objects and posix message queues
│   ├── uring/         # the rings of io_uring, and the order its requests run in
│   ├── gpt/           # gpt partition tables
│   ├── mapper/        # the tables and ioctls of the device mapper
│   ├── aes/           # aes-xts for encrypted disks
│   ├── virtio/        # virtqueues
│   ├── scsi/          # scsi disk commands and the answers to them
│   ├── spcr/          # the serial port that acpi names
│   ├── ata/           # sata commands, identify data and ahci descriptors
│   ├── nvme/          # nvme queue pairs, commands and identify data
│   ├── usb/           # xHCI rings, USB descriptors, bulk storage and HID reports
│   ├── uevent/        # the events that tell udev of devices, and the requests for one
│   ├── net/           # tcp/ip as pure state machines, tested over simulated lossy links
│   ├── queue/         # the queues in front of a network card: fq, fq_codel and their kind
│   ├── wireguard/     # wireguard's handshakes, keys and packets, without a socket or a clock
│   ├── intel-net/     # the registers and descriptors of intel's ethernet controllers
│   ├── filter/        # nftables, iptables' extensions, connection tracking and nat
│   ├── cpio/          # the initramfs format
│   ├── unit/          # systemd's unit files and the state machine that runs them, without i/o
│   ├── dbus/          # the wire format of d-bus
│   ├── activation/    # the files, users and secrets that a nixos generation puts in place
│   ├── service-script/ # runs the shell wrappers of services without a shell
│   └── xtask/         # images, qemu, the test runner and the abi generator
├── userspace/
│   ├── rootfs/        # files laid over busybox in every image
│   ├── console/       # the units of the images that boot into a shell
│   ├── disk-initramfs/ # the init that mounts the disk and switches root
│   ├── epitaph/       # the calls of epitaph's own, for programs made for it
│   ├── init/          # the service manager, pid 1 of the shell's images and of nixos, and its systemctl
│   ├── journal/       # writes the journal files that `journalctl` reads
│   ├── translator/    # the program that runs binaries of the other architecture
│   ├── cairn/         # makes, fills and checks cairn volumes
│   └── tests/         # the userspace tests, their runner, and the suites of the other images
├── nixos/             # the nixos system the tests boot, how any host evaluates one, and in
│                      # `installed/` the module for a machine that has nixos
├── tests/
│   ├── console/       # console scripts
│   ├── journal/       # what the journal's writer and reader do, on both kernels
│   ├── nixos/         # nixos systems, and the life of an installed machine
│   ├── translate/     # the programs that try the translator
│   └── expected-failures
├── loader/            # systemd-boot configuration
├── targets/           # custom target specs, kept for reference
└── docs/              # architecture, boot, native calls, nixos, testing, the roadmap, cairn
```

## hacking on it

`nix develop` has everything: the rust toolchain with the kernel, uefi and musl targets, qemu,
the uefi firmware for both architectures, systemd-boot, e2fsprogs, and the linux kernel the
tests compare against. `docs/architecture.md` explains how the kernel is put together, from the
memory layout to the lock order.

every pull request runs `cargo fmt --check`, the host tests of the pure crates and the whole
qemu suite on epitaph for both architectures and on linux for x86_64. linux on aarch64 has its turn on
`main`, since github emulates it and it takes its time. a pull request has to raise the workspace
version in `Cargo.toml` and `Cargo.lock` unless it's labeled `no-release`.

## license

mit or apache-2.0, whichever you prefer: `LICENSE-MIT` and `LICENSE-APACHE`. anything you send in
is licensed the same way unless you say otherwise.

---

it isn't linux, but it's been asked to impersonate it so often that it's starting to believe it.
