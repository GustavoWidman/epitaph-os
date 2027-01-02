# Performance

These are timings of the same programs on Linux 7.3.9 and on Epitaph 0.252. Both kernels are release builds and ran as guests with four CPUs on one Apple M6. Each number is the median of five rounds, and the kernels took turns. [testing.md](testing.md#timings) says what the tests measure and how to run them on another machine.

In each group the rows where Epitaph is better come first, then those where the rounds of the two overlap, then those where it is worse.

<!-- table: speed -->

| | Linux | Epitaph |
| --- | --- | --- |
| **Processes and threads** | | |
| Round trip through a pipe between two CPUs | 11.2 µs | 2.3 µs |
| Start a thread and join it | 24.7 µs | 6.7 µs |
| Null system call | 101 ns | 54 ns |
| Fork, exit and wait | 35 µs | 20 µs |
| Spawn `true` and wait for it | 44 µs | 32 µs |
| Switch between two processes | 0.6 µs | 0.5 µs |
| Pipe throughput | 4.3 GiB/s | 4.5 GiB/s |
| Start Python and quit | 6.0 ms | 5.8 ms |
| Take and release a futex lock that four threads want | 28 million/s | 25 million/s |
| Signal round trip | 0.4 µs | 0.6 µs |
| **Memory** | | |
| Touch fresh memory, per page | 320 ns | 46 ns |
| Map a page and unmap it | 593 ns | 247 ns |
| Memory an idle NixOS with nginx has touched | 352 MiB | 200 MiB |
| Write to a page shared by a fork | 606 ns | 437 ns |
| Memory of an idle TCP connection | 6.4 KiB | 5.6 KiB |
| Memory of an epoll instance | 0.3 KiB | 0.6 KiB |
| **Files on ext4** | | |
| List a directory of 10,000 files | 0.71 ms | 0.49 ms |
| `open` and `close` | 0.4 µs | 0.3 µs |
| Copy 64 MiB with `copy_file_range` | 4.1 ms | 3.4 ms |
| Append 4 KiB and `fsync` | 166 µs | 149 µs |
| `stat` 10,000 files | 2.2 ms | 2.0 ms |
| Create a file of 64 KiB | 15 µs | 14 µs |
| Unpack coreutils and its libraries | 45 ms | 40 ms |
| Read from the disk, nothing cached in the guest | 11.3 GiB/s | 7.6 GiB/s |
| `find` over an overlay of 20 layers, nothing cached in the guest | 48 ms | 81 ms |
| Overwrite 4 KiB and `fsync` | 33 µs | 77 µs |
| Create a file of 4 KiB, four threads in a directory each | 4.0 µs | 10.2 µs |
| `stat` through a symlink, four threads in one directory | 278 ns | 727 ns |
| Rename a file, four threads in a directory each | 3.6 µs | 12.2 µs |
| **Network** | | |
| UDP round trip over loopback | 12.7 µs | 3.0 µs |
| TCP over loopback, one stream | 15.8 GiB/s | 38.8 GiB/s |
| Python's HTTP server, a new connection each time | 15,000 requests/s | 23,900 requests/s |
| Open and close a TCP connection | 220,000/s | 274,000/s |
| Download from the host with curl | 1,377 MiB/s | 1,290 MiB/s |
| Send 100 bytes to a Unix socket by its path | 540 ns | 711 ns |
| Upload to the host with curl | 514 MiB/s | 465 MiB/s |
| TCP through a tunnel in user space | 992 MiB/s | 752 MiB/s |
| **Boot, services and containers** | | |
| From the start of the kernel to a DHCP address | 220 ms | 10 ms |
| `ssh localhost true` | 132 ms | 29 ms |
| `podman run` of a small image | 46 ms | 13 ms |
| From the start of the kernel to nginx on NixOS | 483 ms | 156 ms |
| Memory of a network namespace | 259 KiB | 107 KiB |
| Start a sandboxed systemd service | 470 µs | 403 µs |
| **Nix** | | |
| Evaluate a sum over 300,000 numbers | 23 ms | 19 ms |
| `nix-build` of ten derivations | 54 ms | 54 ms |
| `nix-build` with nothing to do | 7 ms | 7 ms |

<!-- end -->

The table is a selection. The benches print 667 results. Epitaph is better in 351 of them and worse in 211, and in the other 105 the rounds overlap.

Most of the slower ones are files. In 135 of them four threads look up paths at once. An ext4 filesystem has one lock for every change of its names, so four threads that create or rename files get less done than one does alone.

Linux ran with its default options, which guard against more [leaks of the CPU](architecture.md#leaks-of-the-cpu) than Epitaph does. That costs it time in every system call and switch.

## Reverse proxies

[Upstreamer](https://github.com/GustavoWidman/upstreamer) is a reverse proxy. Its Linux package, as released, runs on both kernels here. The build for Epitaph is the same code with another way to wait, read and write: it makes [calls that Linux does not have](native.md#queues). The numbers are requests a second.

<!-- table: proxy -->

| | Linux | Epitaph |
| --- | --- | --- |
| **Answers of 1 KiB** | | |
| upstreamer 0.12.0 for Epitaph | | 698,000 |
| upstreamer 0.11.0 | 282,000 | 479,000 |
| nginx 1.30.9 | 220,000 | 356,000 |
| haproxy 3.5.0 | 203,000 | 319,000 |
| **Answers of 1 MiB** | | |
| upstreamer 0.12.0 for Epitaph | | at least 34,100 |
| upstreamer 0.11.0 | 8,230 | 18,500 |
| haproxy 3.5.0 | 5,940 | 10,300 |
| nginx 1.30.9 | 3,000 | 7,100 |

<!-- end -->

The proxy has one worker on one of the four CPUs, and the origin has another. On the other two, 64 clients ask over HTTP/1.1 and keep their connections. In no row do the rounds of the two kernels overlap. At 1 MiB the origin ran out of CPU while the build for Epitaph still had 64% of its own to spare, so it can do at least that much.

A version of upstreamer that uses `io_uring` answers 447,000 requests of 1 KiB a second on Epitaph and 260,000 on Linux. With `IORING_SETUP_DEFER_TASKRUN` it is 426,000 and 252,000. That version is in no release, so nobody else can repeat these four numbers.

All of this stays inside one machine and says nothing about a network card.

The bench runs nginx and haproxy on both kernels. Leave the computer alone while it runs:

```sh
EPITAPH_TIMEOUT_SCALE=5 nix develop -c cargo xtask bench apps::bench_proxy --kernel both --rounds 5
```

`nix build github:GustavoWidman/upstreamer/v0.12.0#epitaph` makes the build for Epitaph on Linux. On a Mac with a Linux builder, the part after the `#` is `packages.aarch64-linux.epitaph`. The head of [bench_proxy.sh](../userspace/tests/apps/bench_proxy.sh) says how to add it to the bench. The 0.12.0 in the table is the released code compiled for the instructions of an Apple M1. The package is for any Arm CPU, so it may not give the same numbers.

## Programs of the other architecture

[translation.md](translation.md#timings) has the timings of x86_64 programs on aarch64 and of aarch64 programs on x86_64, next to FEX, box64 and QEMU.
