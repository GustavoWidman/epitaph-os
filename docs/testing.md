# Testing

`cargo xtask test` builds every image it needs, boots them in QEMU side by side and prints one line per test. The userspace tests also run on the Linux kernel of nixpkgs, which says whether a test is right. `cargo xtask host` runs the tests that need no machine.

```sh
nix develop -c cargo xtask test                        # all boots, both architectures, both kernels
nix develop -c cargo xtask test ktest --arch aarch64   # the kernel's own tests on one architecture
nix develop -c cargo xtask test user::pipe_echo        # one test
nix develop -c cargo xtask test user --kernel linux    # the userspace tests on Linux
nix develop -c cargo xtask test --list swap            # what would run
nix develop -c cargo xtask host                        # the tests of the crates, the service manager and the NixOS modules
nix develop -c cargo test -p ext4                      # those of one crate
nix develop -c cargo xtask lint                        # the format, clippy, the workflows and the scripts
```

## Choosing what runs

A filter keeps the tests whose name holds its `::` segments in a row: `mm`, `ktest::mm`, `mm::heap_churn`. A boot is one machine with one image, on one kernel, architecture and number of CPUs, and has the name `boot::<image>`. A filter that names it runs all its tests. The guest skips what nobody asked for, so one test takes about a second on the host's own CPUs. The tests that a selected one needs, such as the lease of a network card, run along.

| Option | Meaning |
| --- | --- |
| `--skip FILTER` | Leave out what this matches. May be repeated |
| `--arch`, `--kernel` | `x86_64`, `aarch64` or `all`; `epitaph`, `linux` or `both`. Everything by default |
| `--cpus N` | Only the boots with N CPUs. Every machine has 4, and `ktest`, `user` and some of `console` also run with one |
| `--no-benches` | Leave out the tests that take times to compare, unless a filter names them |
| `--shard I/N` | Part I of N of the selection. Boots with more than 50 tests are divided test by test, the others go whole to one part |
| `--jobs N` | Machines at once, as many as the host has CPUs by default |
| `--accel` | `native` or `emulated` instead of whichever the host can do |
| `--quick` | Kernels and a service manager that compile faster, without line tables |
| `--release` | Kernels without debug assertions and overflow checks, for timings |
| `--check-heap` | Kernels whose heap stops the machine when an object is freed twice or written to while free |
| `--disk DEVICE` | The boots with a data disk, with the disk on another device |
| `--keep` | Leave the disks in `build/test-runs/<boot>/` |
| `--json PATH` | Write the results as JSON |
| `--profile` | Report where the time went, see [Profiles](#profiles) |
| `--repeat N`, `--for 8h` | Run on fresh boots again and again, see [Soak runs](#soak-runs) |
| `--rests` | Have all programs come to rest and go on every few milliseconds |
| `--handover` | Have other kernels take over while the tests run, see the head of `crates/xtask/src/test/handover.rs` |

`cargo xtask test --help` has the rest. A machine of the host's own architecture runs on the host's CPUs through KVM or Apple's hypervisor, and only its times say anything about a kernel. Others are emulated.

## The boots

The images are in `Image` of `crates/xtask/src/test/catalog.rs`. Those marked with a star run only when a filter names them.

| Boot | What it is | Its tests |
| --- | --- | --- |
| `ktest` | The kernel with its own tests in it | `crates/kernel/src/test` |
| `user` | An initramfs with static programs and scripts | `userspace/tests/cases/src/bin`, `userspace/tests/scripts` |
| `rust`* | Programs built for Epitaph with a standard library of its own, see [rust.md](rust.md) | `userspace/tests/rust` |
| `nix` | An initramfs with programs of nixpkgs for glibc | `userspace/tests/nix` |
| `disk` | An ext4 root, on virtio-blk. `e2fsck` checks it from outside after the machine is off | `userspace/tests/disk` |
| `cairn` | The same files in a [Cairn](cairn.md) volume, checked by `cairn-check` | `userspace/tests/disk` |
| `scsi`, `sata`, `nvme`, `usb` | The disk boot on other devices, with the tests that depend on them | `userspace/tests/disk` |
| `pressure`, `swap` | The disk boot with 256 MiB of memory, without and with swap | `userspace/tests/disk/src` |
| `kexec` | A machine whose kernel starts others in its place | `userspace/tests/disk/src/kexec.rs` |
| `net`, `e1000e`, `igb`, `usbnet` | A network card each, against servers that xtask runs on the host | `userspace/tests/net` |
| `store` | Nix, bubblewrap, runc, crun and networking tools on ext4 | `userspace/tests/store` |
| `debug`, `firmware` | gdb and strace; the variables and the clock of UEFI | `userspace/tests/debug`, `userspace/tests/firmware` |
| `services` | The service manager with units of its own | `userspace/tests/services` |
| `nixos`, `nixos-fallback`, `nixos-mixed`, `nixos-mixed-bash` | NixOS under the service manager, with services compiled ahead or started by their scripts | `userspace/tests/nixos`, `nixos/tests.nix` |
| `nixos-installed` | Machines that have Epitaph installed, from the boot menu on | `tests/nixos/installed.nix` |
| `nixos-login`* | The machine of `cargo xtask run --nixos`, on which a script logs in | `tests/console/nixos-login.expect` |
| `server-epitaph`*, `server`* | A NixOS server with monitoring and containers, under this service manager and under systemd | `userspace/tests/server-epitaph`, `userspace/tests/server` |
| `mail-epitaph`*, `mail`* | Mail servers, under either | `userspace/tests/mail` |
| `containers`* | Docker, Podman and NixOS containers | `userspace/tests/containers` |
| `apps`*, `hello`*, `xfstests`* | Databases, language runtimes and LTP; a build of GNU hello; the tests of Linux's filesystem developers | `userspace/tests/apps`, `hello`, `xfstests` |
| `default` | What `cargo xtask run` boots, driven over the serial console | `tests/console` |
| `crash::<writer>-<checker>::<workload>-<seed>` | A power cut while one kernel writes, and a look by another at what had to survive | `userspace/tests/disk/src/crash.rs` |
| `replay::<writer>-<checker>::<workload>`* | Every order in which a disk may have lost the writes of a run | `userspace/tests/disk/src/replay.rs` |
| `exception::<kind>` | A faulting instruction patched into the kernel | `crates/xtask/src/commands/qemu/exception.rs` |

The head of each test says what it checks. `grep -rl NAME userspace/tests tests crates/kernel/src/test` finds the file of a test, which mostly has its name.

## Adding a test

A file in the right directory is enough; no list has to name it, but for the two that are mentioned here. Run it on Linux first: a userspace test that fails there is a broken test.

**A program.** `userspace/tests/cases/src/bin/<name>.rs` is `user::<name>`. It passes if it ends with 0. What several tests need is in the library `cases` beside it.

```rust
//! Files in /tmp keep what was written to them.
fn main() {
    std::fs::write("/tmp/probe", b"data").unwrap();
    assert_eq!(std::fs::read("/tmp/probe").unwrap(), b"data");
}
```

Exit code 77 skips a test, and the last line it printed is the reason.

**A script.** `userspace/tests/scripts/<name>.sh` is `user::<name>`, run by busybox `sh`. The directories `nix`, `store`, `net`, `debug`, `firmware`, `services`, `nixos`, `apps`, `server`, `mail` and `containers` beside it work alike for the boots of these names. Most have a `setup.sh`, which a script reads first.

**A test of the kernel.** A `fn() -> TestResult` in `crates/kernel/src/test/`, which the table `TESTS` of its file has to name:

```rust
pub(super) const TESTS: &[Test] = &[("heap_churn", heap_churn)];
```

The tests run one after another on one thread. A test that waits for a limit of the kernel holds a `skip::idle_time()`, with which the clock leaves out the time in which all CPUs are idle. It must not hold one while it waits for a device.

**A test of a crate.** In the crate's own code, or in `crates/<crate>/tests/all/<name>.rs`, which `main.rs` beside it has to name. All files there are one program, as each program takes seconds to link. Only a file that sets something for its whole program, such as a `#[global_allocator]` or `vfs::set_pause`, is a program of its own, beside `all`. `cargo xtask lint` finds a file that would not run. A test that takes longer than some ten seconds has a name that begins with `long_` and is `#[ignore]`d: the night runs it, and so does `cargo xtask host --long`.

**A console script.** `tests/console/<name>.expect` is `console::<name>`. It types into the serial console and waits for what comes:

```
boot default
expect # $
send echo hello-$((6*7))
expect ^hello-42$
```

`boot <image>` comes first. `kernel`, `arch` and `machine` restrict it, `options <text>` adds to the command line of the kernel and gives the script a machine of its own, `timeout <seconds>` holds for each `expect` after it, `least <seconds>` is the soonest that the next one may match, `sendraw` types without a newline, and `reset` waits for the machine to reset. `crates/xtask/src/test/expect.rs` has them all.

**A new boot.** An `Image` in `catalog.rs`, with the files and disks that it needs in `build.rs` beside it. One that runs without being named is part of every night. To have it in a pull request, or if it runs only when named, add it to the lists in [the workflows](#what-github-runs) and in `.github/actions/build/action.yml`.

## Results

```
pass   epitaph aarch64 smp4  ktest::mm::heap_churn                  164 ms
FAIL   epitaph x86_64  smp1  ktest::sched::sleep                    212 ms  a 50 ms sleep took less than 50 or more than 200 ms
```

The console of each boot is in `build/test-logs/<kernel>-<arch>-smp<N>-<boot>.log`. A boot is a result as well: it fails if the machine panics, hangs or does not power off, and a hung machine is looked into through QEMU's gdbstub before it is killed.

What fails on Linux runs there once more and is `flaky` if it passes. Epitaph never gets a second try: what fails once in a hundred runs is a bug. `tests/expected-failures` lists what fails so far, one line with the kernel, the architecture and the test. Such a test is `xfail`, and `XPASS` fails the run, so the change that repairs it deletes the line.

A boot has one to three minutes, a userspace test 10 seconds, a test of the store 20. `EPITAPH_TIMEOUT_SCALE` multiplies all limits. With `EPITAPH_SHARED_HOST=1` the tests that compare wall-clock times skip, for a host whose CPUs are shared.

### The protocol

A guest reports in lines on the console that start with the byte `0x1e` and `EPT `. Everything else there is for people.

```
\x1eEPT suite ktest start
\x1eEPT test mm::heap_churn start
\x1eEPT test mm::heap_churn pass ms=31 skipped=0
\x1eEPT test sched::sleep fail ms=212 skipped=0 reason=a 50 ms sleep took less than 50 or more than 200 ms
\x1eEPT test fs::xattr skip ms=0 reason=no xattr support
\x1eEPT suite ktest end pass=11 fail=1 skip=1 ms=1840
\x1eEPT suite ktest abort reason=panic in mm::heap_churn
```

Fields are `key=value`, and readers leave out those they do not know. `reason` is the last one and runs to the end of the line. `skipped` has the milliseconds that the clock left out. A test that started and has no result when its suite aborts has failed.

After its suite a runner that is the first process ends what the tests left behind, makes the root read-only and powers off. If the root cannot become read-only, a test left something on it or the kernel holds a file, and the suite aborts.

## Building in one place and booting in another

`cargo xtask products DIR` takes the same options and compiles what the tests need, without booting. `cargo xtask test --products DIR` boots it without a compiler, here or on another machine with the same files. `--boots-on ARCH` names the architecture of that machine.

```sh
cargo xtask products build/products ktest user --arch x86_64
build/products/xtask test ktest user --arch x86_64 --products build/products
```

## Soak runs

`--repeat N` and `--for DURATION` build once and repeat the tests on fresh boots, `--vary-smp` with 1, 2, 4 and 8 CPUs in turn. Each failure leaves its console, its kernel and a description in `build/<arch>/soak/`, and the run ends with a table of the distinct ones. Good candidates are the tests with `stress`, `races`, `threads` or `storm` in their names:

```sh
nix develop -c cargo xtask test --kernel epitaph --for 8h --vary-smp \
  disk::uring_stress user::futex_stress swap::stress user::ptrace_storm user::fork_threads cgroup::races
```

## Timings

`cargo xtask bench FILTER` boots optimized kernels one at a time and in turn, and compares the lines `bench <name> <value> <unit>` that the tests print. Ranges that overlap are no difference.

```sh
nix develop -c cargo xtask bench user::wake_bench                                   # Epitaph and Linux
nix develop -c cargo xtask bench user::call_bench --against old=/tmp/kernel.elf     # and another kernel
nix develop -c cargo xtask bench user::bench --against old=../old --layouts 8       # two checkouts, each linked in 8 random orders
```

`--layouts` is for differences of a few percent, which can come from nothing but where the code lies. `cargo xtask numbers` writes the tables and charts of the documents from `docs/assets/numbers.txt`.

### Profiles

`cargo xtask test FILTER --profile` boots kernels that sample themselves every 97 µs, and prints for each test the share of user mode, kernel and interrupts, the system calls and the kernel's functions by time. The stacks are in `build/profiles/<boot>-<test>.folded`, which [speedscope](https://speedscope.app) and `flamegraph.pl` read. The runner takes each profile from `/proc/profile`, and the kernel prints it as lines that xtask takes out of the log:

```
\x1eEPP start cpus=4 ns=11100000 period=97007
\x1eEPP interrupts <count> <ns>
\x1eEPP work <system call|page-fault|page-read> <count> <ns>
\x1eEPP sample <samples> <task> <work> user
\x1eEPP sample <samples> <task> <work> <link register or 0> <pc> <return address>...
\x1eEPP end
```

### Coverage for a fuzzer

A kernel for x86_64 with the feature `kcov` has `/sys/kernel/debug/kcov` with Linux's interface for `KCOV_TRACE_PC`, as syzkaller uses it:

```sh
cargo build -p kernel --target x86_64-unknown-none --target-dir target/kcov --features kcov \
    --config 'target.x86_64-unknown-none.rustflags=["-Cpasses=sancov-module","-Cllvm-args=-sanitizer-coverage-level=3","-Cllvm-args=-sanitizer-coverage-trace-pc"]'
```

## What GitHub runs

| Workflow | When | What |
| --- | --- | --- |
| `check.yml` | Every pull request that changes more than documents | The lints, the host tests, all suites of x86_64 that end within two minutes, and a look at aarch64: that it starts, and its registers and traps |
| `nightly.yml` | Every night | x86_64 with one CPU, power cuts, the store, containers, mail, servers, xfstests and an installed machine; all of aarch64; the tests on Linux; the `user` and `disk` boots on a release kernel; the long host tests |
| `caches.yml` | Every merge that changes more than documents | Builds on `main` what the jobs of pull requests start from |
| `release.yml` | Every merge that raises the version | Packages, their boots on both architectures, images, the release |
| `version-check.yml` | Every pull request | That it raises the version in `Cargo.toml` and `Cargo.lock`, or has the label `no-release` |

A pull request runs the same jobs whatever it changes. One job compiles for x86_64, with `.github/actions/build`, and the jobs that boot take it from there, with `.github/actions/boot`. One more builds and boots a few tests for aarch64. The list of suites stands in the workflow. A new test of a suite needs no entry. If the jobs that boot take longer than some two minutes, raise the number of parts. GitHub runs 40 jobs at a time over all repositories of an owner, so a pull request should stay below 15.

The tests on Linux run on x86_64, where the runners have KVM: on an emulated CPU its tests of time and memory fail by chance. On aarch64 it has those that differ by the architecture.

A release runs nothing of `check.yml` if a pull request passed it with the same files. Otherwise it runs all of it first.

To run a workflow for a branch, use `gh workflow run check.yml --ref BRANCH`, or `nightly.yml`.

`.github/actions/setup` installs Nix and a dev shell of the flake, in which steps run with `shell: /tmp/enter {0}`, and `.github/actions/save` keeps for it, on `main` alone:

| Entry of the cache | What it holds | Made again |
| --- | --- | --- |
| `shell-*` | A dev shell: `ci`, `ci-unit` for the host tests, `ci-boot` without a compiler | When the flake changes |
| `packages-*` | The NixOS systems and the tests in C | When a file that `.github/actions/setup/packages` lists changes. The night checks that the list is complete |
| `cargo-*` | The builds of crates for one job, with what rustc knows of the kernels | With each merge |

cargo builds again what is newer than its build, and a checkout makes every file new, so `.github/actions/setup/sources` dates the files that are as they were for the cached build.
