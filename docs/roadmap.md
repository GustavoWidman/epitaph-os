# Roadmap

Epitaph's target is concrete: replace NixOS on a real fleet host, starting with a small aarch64 cloud server. That host is a UEFI virtual machine with virtio-pci devices, a virtio-scsi disk, an ext4 root, and a NixOS configuration that runs PostgreSQL, a JVM service, Podman, a Rust reverse proxy, Tailscale, and a handful of small daemons. Every milestone below moves toward booting that configuration on Epitaph, faster than Linux boots it, with every program taken unmodified from nixpkgs.

Each milestone ends in a test that runs in `cargo xtask test`. A milestone is done when its test passes on both architectures in CI.

## Milestones

### 1. Shell

Static busybox from nixpkgs boots as `/init` and serves an interactive shell on the serial console.

Done when the QEMU test runs `echo`, `ls /`, a pipe, and `sh -c 'exit 3'; echo $?` and reads `3`.

Needs user mode, syscall dispatch through the `abi` personalities, `fork`, `execve`, `wait4`, pipes, signals, the console tty, and tmpfs from the initramfs.

Status: reached. `console::shell`, `user::ls_root`, `user::pipe_echo` and `user::sh_exit_status` pass on both architectures in CI, on Epitaph and on Linux.

### 2. Nixpkgs userland

Dynamically linked glibc programs run from a real `/nix/store`. xtask copies a closure of nixpkgs packages for the target system (bash, coreutils, python3) out of the binary cache into the boot image, so no Linux builder is involved.

Done when the test runs `bash -c 'ls --color=never /nix/store | wc -l'` with GNU coreutils and `python3 -c 'print(sum(range(10**6)))'`, both from the store.

Needs `PT_INTERP` loading of `ld-linux`, file-backed `mmap` that shares tmpfs pages, `futex`, threads through `clone`, `/proc/self`, `epoll`, Unix sockets, and the vDSO.

Status: reached. The `nix` boot runs glibc bash, coreutils and python3 from the store, python's asyncio over Unix sockets included (`nix::*`), on both architectures in CI, on Epitaph and on Linux.

### 3. Hardware a fleet host has

All CPUs run, and the kernel drives the devices of a small aarch64 cloud server and of an x86_64 machine with an NVMe disk.

Done when a QEMU test boots with a disk and a network card, mounts an ext4 root, gets an address over DHCP, and fetches a page with `curl` from nixpkgs.

Needs SMP bring-up and TLB shootdown, virtio-pci, virtio-blk, virtio-scsi, NVMe, ext4 read and write, virtio-net, a TCP/IP stack, `AF_INET`, `AF_INET6`, `AF_NETLINK` for address and route setup, and `io_uring`.

Status: SMP with TLB shootdown, PCI with MSI-X, virtio-blk, virtio-scsi and NVMe disks (`scsi::*`, `nvme::*`), a read-write ext4 root with a jbd2 journal that survives power cuts and replays Linux's (`disk::*`, `crash::*`), TCP/IP with `AF_INET` and `AF_INET6` over loopback (`user::tcp_*`, `user::udp_datagrams`, `nix::python_http`), and virtio-net with ARP, neighbor discovery, SLAAC, routing, the interface ioctls, packet sockets and `NETLINK_ROUTE`, so busybox `udhcpc` leases `eth0` an address and nixpkgs `curl` fetches a file through it (`net::*`), run. So does `io_uring`, with liburing's own tests (`user::uring_*`, `disk::uring`, `store::liburing`). Reached, on both architectures, on Epitaph and on Linux.

### 4. NixOS services

An init and service manager reads the systemd unit files that NixOS modules already generate and runs them: `ExecStart`, `Environment`, `User`, `Restart`, ordering, `Type=simple`, `notify`, and `oneshot`, then socket activation. Logs go to a kernel ring buffer that `journalctl`-style tools can read.

Done when a NixOS configuration with `sshd`, Tailscale, and the reverse proxy boots on Epitaph in QEMU and the proxy answers a request, with time from firmware handoff to the proxy listening reported by the test.

Status: what `sshd` needs from the kernel exists. Started by hand, the nixpkgs build logs an ordinary user in over the loopback device with its privilege separation and sandbox on (`nix::ssh`), which takes users, capabilities, `seccomp` filters and pseudo-terminals (`user::ids`, `user::capabilities`, `user::permissions`, `user::seccomp`, `user::pty`, `user::job_control`). So does what a service manager supervises with: pidfds, cgroup v2 with the `cpu`, `memory` and `pids` controllers, the freezer and `cgroup.kill`, and inotify (`user::pidfd`, `user::cgroup*`, `user::inotify`, `disk::cgroup_cache`, `disk::watches`). Epitaph's own service manager reads the unit files of a NixOS system, starts its services, sockets, timers and mounts in order and in parallel, keeps each service in a cgroup, and keeps their log (`services::*`). A NixOS configuration with OpenSSH and nginx boots under it from an ext4 disk: sshd logs a user in, nginx answers a request, and the test reports the time from the start of the kernel until nginx listens (`nixos::*`), on both architectures, on Epitaph and on Linux. [nixos.md](nixos.md) describes it. The kernel has the namespaces that sandboxing settings need (`user::*_namespaces`, `store::{unshare,bubblewrap,container}`), and the service manager gives each service the sandbox that its unit asks for (`nixos::sandbox`).

Programs reach the service manager over D-Bus. It owns the name `org.freedesktop.systemd1` on the system bus, tells an ordinary user about units but lets nobody without the right start one, and does what hostnamed, timedated and localed ask of it (`nixos::bus`, `nixos::bus_access`, `nixos::bus_services`). The bus has it start machined on demand (`nixos::machined`). These pass on both architectures, on Epitaph and on Linux. logind gives a user who logs in over SSH a session and a systemd of their own (`server-epitaph::session`), which CI checks on `aarch64`.

Tailscale joins a tailnet that a local Headscale runs, over a TUN interface and with a network stack in user space (`server::tailnet`), and Caddy answers an HTTPS request with what nginx gave it (`server::caddy`). Both tests have systemd as the service manager and run only on request. The `server-epitaph` boot has the same services under Epitaph's own, but no test there asks anything of Tailscale or the proxy, and none reports the time until a proxy listens.

### 5. Nix on Epitaph

`nix-daemon` runs and `nix build` works inside its sandbox. An Epitaph system switches generations the way `nixos-rebuild switch` does.

Done when Epitaph builds GNU hello from source with its own `nix build`.

Status: the nixpkgs nix runs on an ext4 root. It evaluates, builds derivations side by side, fills a store from a binary cache over HTTP, builds for ordinary users through `nix-daemon` and collects garbage (`store::*`), on both architectures. It builds GNU hello from source with the stdenv of nixpkgs, to the same bytes as the binary cache's (`hello::build`). Its sandbox works, and keeps a build from the files, the network and the processes of the machine (`store::sandbox`).

### 6. Fleet

A small aarch64 cloud server runs Epitaph with its full configuration, PostgreSQL and the JVM service included, and stays up under the monitoring it already has.

Status: the calls that PostgreSQL, the JVM, Valkey and a time daemon make besides those of the services above exist: System V and POSIX IPC, POSIX timers, setting and steering the clock, and scheduling policies (`user::sysv_*`, `user::mqueue`, `user::posix_timers`, `user::clock_setting`, `user::sched_*`), on both architectures, on Epitaph and on Linux.

PostgreSQL, a JVM and Valkey run from nixpkgs (`apps::postgres`, `apps::java`, `apps::valkey`), in tests that run only on request. PostgreSQL also runs as a service of the `server-epitaph` boot and keeps its process through a switch of generations (`server-epitaph::switch`). No test runs a JVM service, or the whole configuration of such a server at once.

Podman runs containers, as root and as a user, on its overlay driver with `crun` and `runc` (`apps::podman`, `store::crun`): overlayfs, ID-mapped mounts, unnamed files, keyrings and the BPF programs that limit devices are there. Its default network works, with containers that reach each other by name, the machine and what lies beyond, and published ports. On a NixOS machine under Epitaph's service manager, Docker runs containers on overlayfs, with a network of their own and published ports. Podman runs them there as root and as a user, and each container of either engine has a scope that goes when it stops (`server-epitaph::docker`, `server-epitaph::podman`, `server-epitaph::scopes`). NixOS's firewall runs on iptables and on nftables (`nixos::firewall`), and `nft`, `iptables` and `conntrack` agree with Linux on what they set and list (`store::filter`).

A machine that runs NixOS can have Epitaph installed on its own disk, from the same configuration and beside NixOS ([installed.md](installed.md)). Each new entry gets one try. A boot that ends in a panic, hangs, misses a filesystem or never reaches `multi-user.target` leads back to NixOS, and so does a machine that hangs after its boot was confirmed, once its restarts are used up (`boot::nixos-installed-failed`, `boot::nixos-installed-stuck`, `boot::nixos-installed-hang`). A switch works from either system, and the module can be taken away and brought back (`boot::nixos-installed-confirmed`, `boot::nixos-installed-leave`). Another kernel can start under its services, which keep their processes and connections (`boot::nixos-installed-onward`). Such a machine can also do without Linux: each generation is then Epitaph alone, NixOS's own boot counting starts the last good one after a boot that fails, and the way there and back is a switch (`boot::nixos-installed-alone`). CI runs these on `x86_64`, and a release has to pass them on both architectures.

NixOS boots under systemd itself, with udev naming its disks and network cards (the `nixos-systemd` boot), on both architectures.

## Performance rules

Speed claims come from one harness. It boots the same nixpkgs binaries in the same virtual machine, once on the nixpkgs Linux kernel and once on Epitaph, with identical CPU count, memory, and devices, and reports both numbers side by side.

The harness measures:

- the time from the start of the kernel to a DHCP lease (`net::dhcp`) and to nginx listening on NixOS (`nixos::nginx`)
- null syscall latency (`user::call_bench`) and that of `clock_gettime` (`user::bench`)
- `fork` plus `exit`, and starting a program and waiting for it (`user::bench`)
- page faults on anonymous memory (`user::touch_bench`) and on mapped files (`disk::bench_faults`)
- pipe and Unix socket latency and bandwidth (`user::bench`, `user::smp_bench`, `nixos::unix_ipc`)
- file create, `stat` and unlink on ext4 (`nixos::fs_ops`), and path lookups on tmpfs and ext4 (`nixos::path_walk`)
- TCP loopback bandwidth and connections per second, and the UDP round trip (`user::net_bench`)
- whole programs: the start of bash and Python (`nix::bench`), nix evaluating an expression and building ten derivations (`store::bench`), and `podman run` (`apps::podman_start`)

A number without the Linux number next to it is not reported.

## What Epitaph does differently from Linux

- **One ABI layer.** Linux syscalls are a translation at the boundary. Inside, the kernel has one set of typed calls, so a second personality, such as `x86_64` binaries on an `aarch64` host, adds a decoder, not a second implementation.
- **Boot is a function call, not a pipeline.** Drivers for the hardware we target are built in, so there is no initramfs stage that loads modules to find the root disk. The kernel mounts the root and starts the service manager directly.
- **Configuration is the Nix closure.** The system generation is the only source of configuration. There is no mutable `/etc` to drift from it.
- **Tracing is always on.** Every task can be traced at syscall granularity with no setup and no extra privileges for its owner, and the kernel log is structured.
- **Asynchronous I/O is the default path.** `io_uring` is a first-class interface, and the blocking calls run on the same machinery.
- **Unsafe code lives in two places.** Architecture code and the memory manager hold the `unsafe` blocks. Everything above them, the VFS, the network stack, and the syscall handlers, is safe Rust.
