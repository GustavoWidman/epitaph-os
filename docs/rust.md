# Rust programs for Epitaph

From this checkout on aarch64 Darwin, aarch64 Linux or x86_64 Linux, open the shell and build a program. Nix shares the pinned compiler and both standard libraries across projects. The shell also provides Clang and musl headers for C dependencies.

```sh
nix develop .#epitaph
cargo new --bin /tmp/greeting
cd /tmp/greeting
cargo build --target aarch64-unknown-epitaph
cargo build --target x86_64-unknown-epitaph
```

To run it, use another terminal at the checkout.

```sh
install -m755 /tmp/greeting/target/aarch64-unknown-epitaph/debug/greeting userspace/rootfs/greeting
nix develop -c cargo xtask run aarch64
```

Enter `/greeting` in the guest, then `exit`. Remove `userspace/rootfs/greeting` afterwards. For x86_64, change the architecture in both commands.

## ABI

Both targets are 64-bit little-endian Unix with static musl. The standard library reports `"epitaph"` in `std::env::consts::OS` and uses the Linux implementations of Unix APIs, including `std::os::linux`.

The flake derives the targets and startup objects from Rust’s Linux musl distribution. Each executable carries the [note](native.md#a-native-program) that makes it an Epitaph program, and the toolchain checks it in a stripped executable for each target. So a program may make Epitaph's own calls next to those of Linux, which its standard library, its C library and its dependencies make. The crate `userspace/epitaph` has them:

```toml
[target.'cfg(target_os = "epitaph")'.dependencies]
epitaph = { path = "<checkout>/userspace/epitaph" }
```

A program with a path for both puts the one for Epitaph under `#[cfg(target_os = "epitaph")]`.

## Dependencies

Cargo evaluates target conditions once for the whole graph. In **every manifest**, including your own, both `cfg(target_os = "epitaph")` and `cfg(target_os = "linux")` match. A dependency under `cfg(not(target_os = "linux"))` is omitted. Use `cfg(all(target_os = "linux", not(target_os = "epitaph")))` for Linux alone.

| Package | Rust `target_os` | Build script `CARGO_CFG_TARGET_OS` | Build script `TARGET` |
| --- | --- | --- | --- |
| Workspace, path or Epitaph-aware dependency | `epitaph` | `epitaph` | `<arch>-unknown-epitaph` |
| Other registry and git packages | `epitaph` and `linux` | `linux` | `<arch>-unknown-linux-musl` |

The compiler wrapper treats a registry or git package as Epitaph-aware if any of its Rust source files contains the literal `"epitaph"`, even in a comment. The rule also applies to `cargo install`. Cargo joins the two OS names as `CARGO_CFG_TARGET_OS=epitaph,linux`. The shell’s Cargo host runner gives each build script a single value and a matching triple so that string comparisons and native configure scripts work. Host tools still compile for the host.

The standard library and its vendored dependencies compile with both OS values. The only patch to `rust-src` sets the value of `std::env::consts::OS`.

## Tokio and mio

To use [queues](native.md) with Tokio, hyper or axum, put this in the workspace root manifest. The patch supplies mio 1.2.6. Check that `cargo tree -i mio` selects the path dependency.

```toml
[patch.crates-io]
mio = { path = "<checkout>/userspace/mio" }
```

On either Epitaph target, each `Poll` creates a queue with a 16 MiB mapping. A timed `turn` waits for readiness and `Waker` sends `WAKE`. If creating the queue returns `ENOSYS` (including on Linux) or `ENOMEM`, that selector uses epoll throughout. Other targets keep their upstream selectors.

The default is `WATCH`, including for TCP. Reads, accepts and writes go through the original descriptor. This preserves the byte stream across `peek`, raw `recv`, `splice`, descriptor conversions and deregistration. Deregister a borrowed `SourceFd` before closing it. The queue has no close notification for a watch and cannot watch an epoll or queue descriptor. Create a new `Poll` after fork. Polling a parent's native selector returns `ECHILD`.

### Exclusive TCP

Set `MIO_EPITAPH_TCP=1` before starting a program **only if it uses mio for all TCP reads and accepts**. The queue serves listeners immediately. A stream starts with a watch and can attach on its first mio read or peek once connected. Accepted connections get descriptors and leave the listener's queue before the next turn so another runtime can register them. The queue can report a child’s first data in the same turn as the accept. Mio saves those bytes before exposing the stream. A short read drains the available pieces. Unread bytes stay with the mio socket across a new token, deregistration, a move to another poller or dropping the poller. The poller copies out unread tails before its next turn to free queue blocks, withholding credit from a slow reader once it has 512 KiB buffered.

Do not switch these sockets to raw reads or accepts, including through `try_io`, `into_std`, `into_raw_fd`, a duplicate descriptor or an inherited socket. A queue can have taken bytes or accepted connections that the descriptor no longer sees. Deferring attachment until the first read still leaves this problem on the second read. A transparent handoff needs an atomic detach that returns unread byte ranges, pending EOF and errors, and unclaimed accepts to the head of the socket's queues, ahead of later arrivals.

Both modes use synchronous descriptor writes, including vectored writes. A short write or `WouldBlock` on a served socket arms a temporary writable watch. This costs another queue handle until the socket is writable. A queue `SEND` has no synchronous per-op result. A successful zero-event turn can report `ERROR` or `REFUSED` later, after `Write` would have reported success. To batch writes safely the caller needs a committed prefix or a synchronous error for each op, including backpressure. The [handoff program](../userspace/tests/rust/src/bin/handoff.rs) demonstrates both limits with two loopback connections.

### Loopback performance

Run from the repository root on a machine that can boot four aarch64 CPUs.

```sh
sh userspace/tests/rust/bench/run.sh build
nix develop -c sh userspace/tests/rust/bench/run.sh 5
```

The [benchmark](../userspace/tests/rust/bench/src/main.rs) runs the same Linux load generator on the other CPUs in every case. One persistent request is in flight per connection. Each connection warms up with one checked response before a 400 ms sample. The single-CPU server uses Tokio's current-thread runtime. The three-CPU server uses three worker threads. HTTP is hyper 1.13.1 over HTTP/1.1.

Medians of five release boots per kernel on aarch64, in thousands of round trips per second except for 64 KiB echo, which is MiB/s in one direction. Parentheses give server process CPU time as a percentage of its assigned CPUs. The first two columns run the same Linux musl executable on Linux 7.3.9 and Epitaph. The last three are Epitaph target builds on Epitaph.

| Server, CPUs, clients | Linux | Linux build on Epitaph | Epitaph epoll | WATCH | Attached TCP |
| --- | ---: | ---: | ---: | ---: | ---: |
| Echo 64 B, 1, 1 | 64 (15%) | 339 (60%) | 342 (60%) | 340 (64%) | 333 (65%) |
| Echo 64 B, 1, 64 | 636 (69%) | 1,459 (100%) | 1,458 (100%) | 1,471 (100%) | 1,526 (100%) |
| Echo 64 B, 1, 1000 | 692 (74%) | 1,431 (100%) | 1,431 (100%) | 1,435 (100%) | 1,339 (100%) |
| Echo 64 KiB, 1, 64 | 9,842 (82%) | 18,434 (100%) | 18,562 (100%) | 18,398 (100%) | 19,603 (100%) |
| HTTP 1 KiB, 1, 64 | 536 (72%) | 1,046 (100%) | 1,059 (100%) | 1,083 (100%) | 1,095 (100%) |
| HTTP 64 KiB, 1, 64 | 238 (77%) | 506 (100%) | 505 (100%) | 502 (100%) | 537 (100%) |
| HTTP 1 KiB, 3, 64 | 642 (55%) | 1,082 (90%) | 1,089 (90%) | 1,078 (90%) | 1,030 (85%) |
| HTTP 64 KiB, 3, 64 | 256 (44%) | 495 (64%) | 485 (63%) | 488 (68%) | 495 (70%) |

The Epitaph target with `WATCH` stayed within 3% of its epoll build in these medians. Attached TCP gained 6.5% for single-threaded HTTP with 64 KiB responses, but lost 5.4% for three-worker HTTP with 1 KiB responses and 6.4% for 1,000-client echo. With large HTTP responses the three-worker server used only 63–70% of the assigned CPUs. Its single load-generator CPU was serving all 64 connections.

A separate `--profile` boot counted both ends of all eight workloads. With epoll there were 8.42 million `recvfrom` calls. Attached TCP had 5.01 million `recvfrom` and 1.28 million `readv` calls, including descriptor reads before the next poll. The two processes together made 3.77 million `sendto` and 1.22 million `writev` calls, taking 2.53 CPU seconds in the kernel. Kernel `memcpy` accounted for 17.3% of kernel samples with attachment and 13.3% with epoll.

Copying records up to 256 bytes on receipt lets a reader use those bytes without checking the process ID for an outstanding loan. Across the eight profiled workloads this reduced `getpid` calls from 3.93 million to 551 thousand and their kernel time from 159 to 20 ms. A mio read must copy bytes into the caller's buffer, and an echo write sends them back through the descriptor. It cannot forward the original loan as a proxy using `SEND | GIVES` can.

## Checks

Run `nix develop -c cargo xtask test rust --jobs 2` to boot the runtime checks and a Tokio echo server on Epitaph and Linux.

The Rust boot builds mio's unit and integration tests for the target. It also exercises TCP with `MIO_EPITAPH_TCP=1`. Four cases have separate results in [expected-failures](../tests/expected-failures). Linux has no default multicast device in this boot (`multicast`). Epitaph rejects TCP `MSG_OOB` (`priority_event_on_oob_data`) and still reports multicast loopback after it was disabled (`set_get_multicast_loop_v4` and `set_get_multicast_loop_v6`).

For a longer run, use `/tests/streams 2367 1800` in the Rust guest. The arguments are the seed and duration in seconds. Each round alternates runtime types and checks both local clients and a second process. To exercise idle sockets, raise the descriptor limit to 65536 and run `MIO_EPITAPH_TCP=1 /tests/mio_epitaph --ignored --exact idle_connections`.

The Rust 1.100.1 library tests ran in Epitaph guests with `--release` and `--test-threads 1`. Each target and its Linux musl counterpart passed 2,815 core tests, 1,490 alloc tests and 476 std tests, with four ignored and no failures.

Use `coretests/tests/lib.rs`, `alloctests/tests/lib.rs` and the 23 std integration harnesses in `rust-src` with vendored rand and rand_xorshift. For std, include sync and thread_local, omit Windows, ambiguous-hash_map and pipe_subprocess, and enable `sync_poison_mod` for sync. For Epitaph, pass `-Aexplicit_builtin_cfgs_in_flags --cfg 'target_os="linux"'` to rustc for these tests.

Optimization matters. Without it, a core test compares `usize::MAX` zero-sized elements one by one. On aarch64, the unoptimized `num::floats::mul_add::test_f16` also fails with both standard libraries (`0x3000` instead of `0x3001`).

### What builds

| Rust 1.100.1 on aarch64 Darwin | aarch64 | x86_64 |
| --- | ---: | ---: |
| Libraries listed below | 78/78 | 78/78 |
| rustls 0.23.49 with ring or aws-lc-rs | 2/2 | 2/2 |
| fd-find 10.5.2, hyperfine 2.0.0, ripgrep 16.0.0 | 3/3 | 3/3 |
| **Compiled and linked** | **83/83** | **83/83** |

A library counts as built when a program that imports it with `extern crate … as _;` links for the target. Tokio, tokio-util, hyper and tower were built with `full`, mio with `net,os-poll`, socket2 with `all`, rustix and nix with `fs,net,process`, clap and serde with `derive`, and uuid with `v4`.

The libraries are aho-corasick, anyhow, async-trait, aws-lc-rs, axum, base64, bincode, bitflags, blake3, bstr, bytes, chrono, clap, crossbeam, crossbeam-channel, csv, dashmap, flate2, futures, futures-util, getrandom, glob, globset, hashbrown, hex, hmac, http, http-body, http-body-util, hyper, hyper-util, idna, ignore, indexmap, itertools, lazy_static, libc, log, memchr, memmap2, mio, nix, notify, once_cell, parking_lot, percent-encoding, pin-project, rand, rand_chacha, rand_core, rayon, regex, reqwest, ring, rustix, semver, serde, serde_json, sha2, smallvec, socket2, subtle, tempfile, thiserror, time, tokio, tokio-util, toml, tower, tower-http, tracing, tracing-subscriber, unicode-segmentation, url, uuid, walkdir, zeroize and zstd.
