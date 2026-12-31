# What runs on Epitaph

Epitaph runs the binaries that nixpkgs builds for Linux, for `x86_64` and `aarch64`, without a change to them. This page lists what they find there. [architecture.md](architecture.md) says how each part works, and the readme has [what is missing](../readme.md#sharp-edges).

## Processes

- **Processes** have copy-on-write `fork`, `vfork`, `clone` threads, `execve` of static ELF files and of dynamic ones through ld-linux, `wait4`, futexes, process groups and sessions. Signals arrive with the exact frame layout of Linux.
- **Users** have Linux's IDs, groups and capabilities, checked wherever Linux checks them. There are set-user-ID programs, resource limits, and `seccomp` filters that a small BPF interpreter runs.
- **Debugging** works through `ptrace` with hardware breakpoints and watchpoints, core dumps to a file or a program, and seccomp supervisors. gdb and strace from nixpkgs run on it.
- **Supervision** has pidfds that never name the wrong process, inotify, fanotify and cgroup v2. A group has CPU weights and quotas, memory limits that kill nobody outside it, process limits, counts of what it reads from each disk and writes there, a freezer and a kill file that ends a fork bomb in one write.
- **Event loops** get `epoll`, `poll`, `select`, `eventfd`, `timerfd`, `signalfd`, POSIX timers, pipes, and Unix sockets that pass descriptors. Python's asyncio runs on them.
- **Asynchronous I/O** goes through `io_uring` and Linux's older AIO. What can finish at once does so in the submitting call. Sockets and disks call back when they are ready, and only what has to sleep takes a thread. liburing's own tests and QEMU's block layer run on it.
- **A vDSO** lets glibc and musl read the clock without entering the kernel.
- **Programs of the other architecture**, x86_64 on aarch64 and the other way round, run through a [translator](translation.md) that the service manager registers at boot on NixOS.

## Files and disks

- **Filesystems** are tmpfs, procfs, devtmpfs, devpts, cgroup2, overlayfs, vfat, ext4 and NFS 4.1 and 4.2. An overlay has no page cache of its own: it maps the pages of the layer a file is in, and what it writes down about its layers is what Linux writes down.
- **ext4** is read-write, with a jbd2 journal that replays what Linux leaves behind. `read`, `mmap` and `execve` share one page cache, so a program that starts or maps a library gets cache pages and no copies. Blocks are picked only when a flusher or an `fsync` writes the data back, and `O_DIRECT` skips the cache.
- **An NFS server** exports directories of ext4, Cairn and tmpfs with NFS 4.1 and 4.2 and the programs of `nfs-utils`. Clients read, change and lock files. Clients keep their files and locks when `epitaph-next-kernel` starts another kernel. There is no Kerberos, and NFS 3 is missing.
- **[Cairn](cairn.md)** is a copy-on-write filesystem of Epitaph's own that keeps a checksum of every block. A system can have its root on it, but the module for NixOS machines wants ext4.
- **Swap** goes to partitions, disks and files.
- **Encrypted disks** go through a device mapper that knows `linear` and `crypt`, enough for `cryptsetup` to open LUKS1 and LUKS2 volumes.
- **Loop devices** turn files into disks for `losetup` and `mount -o loop`, including files on tmpfs and on another loop mount.
- **Disks in memory** (`zram`) keep what is written to them compressed with lz4 or zstd, also as swap.

## Network

- **TCP/IP** runs over loopback, virtio-net, Intel Ethernet and USB Ethernet. There are TCP, UDP, ICMP and raw sockets for IPv4 and IPv6, with ARP, neighbor discovery, SLAAC and duplicate address detection, and no lock that every packet shares. The kernel routes between interfaces by tables and rules, bridges them, and gives programs TUN and TAP devices. `ip`, `bridge`, `ss`, `curl` and busybox `udhcpc` work with it.
- **A firewall**: nftables with sets, maps, connection tracking and NAT, for each network namespace. `nft`, `iptables`, `ipset` and `conntrack` from nixpkgs list their rules as on Linux, `iptables-legacy` has its tables beside those, and the NixOS firewall runs on either backend. Programs decide about packets through `nfnetlink_queue`.
- **Tunnels** are IPIP, SIT, GRE and their kin over IPv6, also inside UDP, and WireGuard in the kernel. `wg` and `wg-quick` set up a WireGuard interface, and every CPU seals and opens its packets. Its sockets stay in the network namespace it was made in, so a container can have the tunnel and no other way out.

## Systems

- **NixOS** with OpenSSH and nginx boots off an ext4 disk under Epitaph's own PID 1. That reads the unit files NixOS generated for systemd and gives each service the sandbox it asks for. logind starts a systemd user manager on login, or at boot for a lingering user. The same PID 1 boots the same disk on Linux, and systemd itself boots it on Epitaph. See [nixos.md](nixos.md).
- **Nix** from nixpkgs evaluates, builds, pulls from a binary cache, serves ordinary users through `nix-daemon` and collects its garbage on an ext4 root. It builds GNU hello from source, bit for bit what cache.nixos.org has. Its sandbox hides the machine from a build.
- **Namespaces** are mount, user, PID, network, UTS, IPC, cgroup and time, with propagation, ID maps, ID-mapped mounts and `veth` pairs. `unshare`, `bubblewrap` and `iproute2` use them.
- **Containers** run with `crun`, `runc` and `podman` from nixpkgs, as root and rootless, on the overlay driver, with limits, seccomp profiles, device filters, `exec`, volumes and `podman build`. In podman's default network they find each other by name, get out through NAT and publish ports.

## Hardware

- **CPUs** all run, each with its own run queue.
- **Terminals** are on the firmware's display with USB and PS/2 keyboards, on the serial port, on the virtio console of a hypervisor, and pseudo-terminals from `/dev/ptmx`, all with job control. `sshd` from nixpkgs logs an ordinary user in, privilege separation and sandbox on.
- **Disks** are virtio-blk, virtio-scsi, SATA, NVMe and USB storage, with GPT partitions.
- **Network cards** are virtio-net, Intel's and USB adapters that speak CDC ECM, NCM or RNDIS. The driver for Realtek's RTL8152, RTL8153 and RTL8156 is experimental and has only host tests. Disks and cards get a queue for each CPU where the device offers several, and interrupts come through MSI-X.
- **Serial consoles** are a 16550, a PL011 or virtio. On aarch64 the serial port is the one that the firmware's tables name.
- **A watchdog** in the kernel resets a machine whose kernel or PID 1 hangs.
- **`/sys`** lays all of it out as on Linux, and the kernel announces each device, so the stock udev names disks and network cards as usual.
