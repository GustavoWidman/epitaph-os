<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/planet-dark.webp">
  <img src="docs/assets/planet.webp" width="400" alt="a worn gray planet drawn in characters, with a wedge cut out of it. the cut goes through three shells of stone, down to a bright rust-colored core">
</picture>

# epitaph

a kernel in rust that speaks linux's system call abi, so linux programs never find out.

[![check](https://github.com/GustavoWidman/epitaph-os/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/GustavoWidman/epitaph-os/actions/workflows/check.yml?query=branch%3Amain)
[![release](https://img.shields.io/github/v/release/GustavoWidman/epitaph-os?label=release&color=d9602a)](https://github.com/GustavoWidman/epitaph-os/releases/latest)
[![x86_64 and aarch64](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-d9602a)](docs/boot.md)
[![license: mit or apache-2.0](https://img.shields.io/badge/license-mit%20or%20apache--2.0-d9602a)](#license)

</div>

![nixos boots on epitaph to a root shell. `uname -srm` says linux with epitaph's version in the release, fastfetch shows nixos on that kernel, and podman pulls alpine and prints its /etc/os-release](docs/assets/session.gif)

that is a whole nixos in qemu on a mac, recorded from `cargo xtask run` at its true speed. a script does
the typing. what comes before epitaph's loader is cut, the build and the firmware.

epitaph boots on x86_64 and aarch64 under uefi and runs unmodified linux binaries, straight from
the nixpkgs binary cache: bash and python, nix, podman and its containers, and a whole nixos with
sshd and nginx. there is no linux kernel underneath. a program makes a linux system call, and
epitaph's own code answers it. that's the planet up there: linux on the surface, rust all the way
down.

an epitaph is what gets carved on a tombstone. this one is still deciding whose.

## why

my machines run nixos. nixos is a good way to describe a machine and linux is the part of it i
can't describe at all: a scheduler, a page cache, cgroups and decades of compatibility knobs i
inherit whether i want them or not. epitaph keeps the nixpkgs binaries and the abi they were
built against, and replaces the kernel underneath with one small enough to read, written in
rust and measured against linux at every step.

each architecture of linux has its own call numbers, flags and structures. epitaph decodes them into
one canonical call and implements each call once, so one source tree serves both. pid 1 is its own
too. it reads the unit files that nixos generates for systemd.

## how fast is it?

these are linux 7.3.9 and epitaph 0.252 as guests on the same apple m6, release builds with four cpus
and the same binaries. every number is the median of five rounds, in turn. first, a few things that
somebody waits for:

<!-- chart: wait -->

<p>
<picture>
  <source media="(min-width: 501px) and (prefers-color-scheme: dark)" srcset="docs/assets/wait-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wait-narrow-dark.svg">
  <source media="(max-width: 500px)" srcset="docs/assets/wait-narrow.svg">
  <img src="docs/assets/wait.svg" alt="the time until each is done. kernel to nginx, on nixos: linux 483 ms, epitaph 156 ms; kernel to a dhcp address: linux 220 ms, epitaph 10 ms; ssh localhost true: linux 132 ms, epitaph 29 ms; podman run, small image: linux 46 ms, epitaph 13 ms.">
</picture>
</p>

<!-- end -->

and this is the rest of it, with the slow parts left in. a bar to the right is faster than linux and
one to the left is slower:

<!-- chart: speed -->

<p>
<picture>
  <source media="(min-width: 501px) and (prefers-color-scheme: dark)" srcset="docs/assets/speed-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/speed-narrow-dark.svg">
  <source media="(max-width: 500px)" srcset="docs/assets/speed-narrow.svg">
  <img src="docs/assets/speed.svg" alt="how many times as fast epitaph is as linux. touch fresh memory 7.0×, round trip through a pipe 4.9×, tcp over loopback 2.5×, null system call 1.9×, fork, exit and wait 1.8×, python's http server 1.6×, list 10,000 files 1.4×, evaluate a sum with nix 1.2×, start a sandboxed service 1.2×, start python and quit 1.0×, nix-build ten derivations 1.0×, tcp through a user tunnel 0.76×, read the disk, not cached 0.67×, signal round trip 0.67×, find over 20 overlay layers 0.59×, overwrite 4 KiB and fsync 0.43×, stat by symlink, 4 threads 0.38×, rename files, 4 threads 0.30×.">
</picture>
</p>

<!-- end -->

of 667 results that the benches print, epitaph is better in 351 and worse in 211, and in the other 105
the rounds of the two overlap. the chart has them in the same proportion. most of the slower ones are
files, above all when four threads work in one filesystem: ext4 has one lock here for every change of
its names, so four threads that rename files get less done than one does alone. linux also pays for
guards against more [side channels of the cpu](docs/architecture.md#leaks-of-the-cpu) than epitaph has.
[docs/performance.md](docs/performance.md) has the whole table.

these are requests per second through a reverse proxy that has one worker on one cpu, for answers
of 1 KiB:

<!-- chart: proxy -->

<p>
<picture>
  <source media="(min-width: 501px) and (prefers-color-scheme: dark)" srcset="docs/assets/proxy-dark.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/proxy-narrow-dark.svg">
  <source media="(max-width: 500px)" srcset="docs/assets/proxy-narrow.svg">
  <img src="docs/assets/proxy.svg" alt="requests per second through a reverse proxy, answers of 1 KiB. upstreamer for epitaph: epitaph 698,000; upstreamer: linux 282,000, epitaph 479,000; nginx: linux 220,000, epitaph 356,000; haproxy: linux 203,000, epitaph 319,000.">
</picture>
</p>

<!-- end -->

nginx is 1.30.9 and haproxy 3.5.0. [upstreamer](https://github.com/GustavoWidman/upstreamer) 0.11.0 is my
own reverse proxy, in its linux package. the build for epitaph is 0.12.0 and makes a few
[calls that linux doesn't have](docs/native.md): one call serves every connection of a thread, and a body
goes on from the memory it arrived in. all of it stays inside one machine, so it says nothing about
a network card.

## what runs on it

- **programs** from nixpkgs, with glibc or static: shells, python, node, postgresql, git, gdb, strace.
- **nixos**, under epitaph's service manager or under systemd itself.
- **nix**, which builds gnu hello from source, bit for bit what cache.nixos.org has.
- **containers** with podman, crun and runc, as root and rootless.
- **ext4, vfat, overlayfs and [cairn](docs/cairn.md)**, a copy-on-write filesystem of epitaph's own.
  `cryptsetup` opens luks volumes.
- **networks** with ipv4 and ipv6, nftables and iptables, bridges, tunnels and wireguard.
- **`io_uring`**, `epoll`, `seccomp`, `ptrace`, cgroup v2 and every kind of namespace.
- **programs of the other architecture**, x86_64 on aarch64 and the other way round, through a
  [translator](docs/translation.md) of its own. over fourteen workloads an x86_64 program takes 1.5 times
  the native time without its start, and 2.0 times once it has a second thread.

[docs/compatibility.md](docs/compatibility.md) has the long list, down to the disks and network cards.

## try it

this takes nix with flakes, on linux or macos. the machine runs in qemu, needs no root and is gone when
you leave it:

```bash
nix run github:GustavoWidman/epitaph-os
```

that downloads the latest release, about 50 MiB. the first time nix also gets qemu and nixpkgs, about
190 MiB on a mac and 330 on linux. then there is a shell on your terminal, and `nix run nixpkgs#hello`
in it fetches hello by itself. the rest of nixpkgs works the same way. `exit` powers the machine off, and
the disk stays in `~/.cache/epitaph`, so the next start needs no network. that disk and qemu take about
1.5 GiB.

`nix run github:GustavoWidman/epitaph-os -- x86_64` or `-- aarch64` picks the other architecture, on an
emulated cpu, which is a good deal slower.

to build it yourself:

```bash
git clone https://github.com/GustavoWidman/epitaph-os && cd epitaph-os
nix develop
cargo xtask run aarch64 --net --release --with nix,python3   # or x86_64
```

the first time downloads about 1 GB, most of it the toolchain, and compiles for some minutes. `--with`
takes any package of nixpkgs, and `--ssh` lets you log in from another terminal.
[docs/boot.md](docs/boot.md#run-it-in-qemu) has the other options and
[docs/nixos.md](docs/nixos.md#boot-your-own-machine) boots a nixos configuration of yours.

`uname` says linux there. programs ask, and lying is the polite thing to do. the end of the release is
the honest part: that's the version of epitaph.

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

then switch and restart:

```bash
nixos-rebuild switch
reboot

# as root: which system runs, which one is installed and which one it falls back to
epitaph-installed status
```

`stable` is the last release, and [a binary cache](docs/installed.md#updates-and-the-binary-cache) has it
built. each generation holds two systems, the nixos you had and a second half for epitaph, with an entry
each in systemd-boot. `/etc`, `/var` and `/nix` are the same on both sides.

epitaph's entry has one try. systemd-boot takes it before it starts the kernel, and
`epitaph-confirm.service` gives it back once `multi-user.target` is up, the network is online and sshd
answers, if you have one. the service manager restarts a boot that doesn't get there, and the kernel
resets it after 300 seconds if even that fails. with no try left the machine starts nixos and stays there
until the next switch. if the firmware can't count tries, epitaph starts only when you ask for it with
`bootctl set-oneshot`.

`nixosModules.alone` leaves linux out. a generation is then epitaph and nothing else, installed by nixos's
own systemd-boot module, and a new one that doesn't come up leads back to the generation before it.

it needs systemd-boot 260 or newer and a plain ext4 root, without lvm, raid or luks below it and
with `/nix`, `/etc`, `/usr` and `/var` on it. while secure boot is on, the machine keeps starting
nixos. have another way to reset the machine the first time, since nothing here can end a hang in the
firmware. [docs/installed.md](docs/installed.md) has the options, the ways a boot can fail and how to
remove it again.

## sharp edges

- **one kind of real machine has booted it.** that is a cloud vm on an arm server, with a hypervisor
  between epitaph and the metal. everything else was qemu. the intel, usb, sata and nvme drivers have
  never seen the hardware they are written for, and the realtek one has only host tests.
- **old cpus leak, and it lets them.** on a cpu with meltdown (intel before cascade lake,
  cortex-a75) any program can read all memory, containers included, so don't run anything
  there that you don't trust. a line at boot says so, and
  [docs/architecture.md](docs/architecture.md#leaks-of-the-cpu) lists the other leaks and what is guarded.
- **ext4 runs its journal in ordered mode only.** it reads and writes 1, 2 and 4 KiB blocks
  on disks whose logical sectors fit them. it refuses encryption and casefold, and mounts
  filesystems with quota, `meta_bg` or verity read-only. xfs, btrfs and zfs aren't there.
- **nfs is 4.1 and 4.2 with `sec=sys`.** kerberos, access control lists, extended attributes and
  `fallocate` on a server's files are missing, and so is every version before 4.1.
  as a server, it only reads.
- **the firewall has no flowtables.** `nfnetlink_queue`, connection helpers (so active ftp) and all of
  `iptables-legacy` are missing too. [docs/architecture.md](docs/architecture.md#the-packet-filter) has
  the whole list.
- **bridges don't look into igmp**, so multicast goes out of every port.
- **foreign programs need the translator installed.** without one, as in the images that boot into a
  shell, the kernel returns `ENOEXEC`. the first start of a program is slow, because its code has to
  be translated.
- **some of a unit file is only read.** a few settings, such as `IOWeight`, `IPAccounting` and
  `NUMAPolicy`, are named in `systemctl status` as not applied, and a service that wants a disk image
  for its root doesn't start.

## testing

`cargo xtask test` builds every image, boots them in qemu in parallel and prints one line per test. the
userspace tests also run on the linux kernel of nixpkgs, so a test that fails there is a broken test and
not an epitaph bug. some boots pull the plug in the middle of a write and check that every fsync'd file
is still there. nothing needs a display or a person at the keyboard, and macos works as well as linux.
every pull request runs all of it on epitaph for both architectures. [docs/testing.md](docs/testing.md) says how
to run a part of it, how to add a test and how to time both kernels on your machine.

## where to read on

- [docs/compatibility.md](docs/compatibility.md): what runs, part by part
- [docs/performance.md](docs/performance.md): the timings, faster and slower
- [docs/architecture.md](docs/architecture.md): how the kernel is put together, and where things are
- [docs/boot.md](docs/boot.md): from the firmware to pid 1, in qemu and beside nixos
- [docs/nixos.md](docs/nixos.md) and [docs/installed.md](docs/installed.md): nixos in qemu, and on a machine
- [docs/native.md](docs/native.md) and [docs/rust.md](docs/rust.md): the calls linux doesn't have, and rust
  programs built for epitaph
- [docs/translation.md](docs/translation.md): the translator, next to fex, box64 and qemu
- [docs/cairn.md](docs/cairn.md): the filesystem
- [docs/roadmap.md](docs/roadmap.md): the milestones on the way to a whole fleet

## license

mit or apache-2.0, whichever you prefer: [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE). anything you send in is licensed the same way unless you say
otherwise.

---

it isn't linux, but it's been asked to impersonate it so often that it's starting to believe it.
