# Rust programs for Epitaph

From this checkout on aarch64 Darwin, aarch64 Linux or x86_64 Linux, open the shell and build a program. Nix shares the pinned compiler and both standard libraries across projects. The shell also provides Clang and musl headers for C dependencies.

```sh
nix develop .#epitaph
cargo new --bin /tmp/greeting
cd /tmp/greeting
cargo build --target aarch64-unknown-epitaph
cargo build --target x86_64-unknown-epitaph
```

`cargo check`, `cargo test --no-run` and `cargo clippy` take the same `--target`.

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
| Other registry, git and vendored packages | `epitaph` and `linux` | `linux` | `<arch>-unknown-linux-musl` |

The compiler wrapper treats a registry, git or vendored package as Epitaph-aware if any of its Rust source files contains the literal `"epitaph"`, even in a comment. The rule also applies to `cargo install`. It knows a vendored package, as builds with Nix have them, by the `.cargo-checksum.json` that Cargo puts there. Cargo joins the two OS names as `CARGO_CFG_TARGET_OS=epitaph,linux`. The shell’s Cargo host runner gives each build script a single value and a matching triple so that string comparisons and native configure scripts work. Host tools still compile for the host.

The standard library and its vendored dependencies compile with both OS values. The only patch to `rust-src` sets the value of `std::env::consts::OS`.

## Profiles

`-Cprofile-generate` works for both targets, as the shell's standard library comes with the part of LLVM that counts. A program adds its counts to the file that `LLVM_PROFILE_FILE` names when it ends, on Epitaph as on Linux. `llvm-profdata` of the compiler's LLVM merges such files for `-Cprofile-use`.

## Checks

Run `nix develop -c cargo xtask test rust --jobs 2` to boot the runtime checks, a Tokio echo server and a program with a profile on Epitaph and Linux.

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
