# Testing

`cargo xtask test` builds every image it needs, boots them in QEMU in parallel, and reports one result per test. The kernels, the programs with the images that hold them, and the NixOS systems build side by side, which takes some 5 GiB of memory. All the cargos together run as many compilers as the machine has CPUs, or as `CARGO_BUILD_JOBS` says. What each command prints comes in one piece when it is over, below its name. One that fails does not stop those beside it, and after it only failures are printed. The boots that take longest start first, as one of them that starts last would run on alone. Host unit tests for the pure crates still run through `cargo test`, and `cargo xtask host` runs all of them, with the initramfs that one needs, the tests of the service manager and the comparison of the units of two versions beside them. `--part crates` leaves it at the tests of the crates, and `--part services` at the others: those of the service manager and its scripts, of the NixOS systems and of the initramfs. With the names of crates, and of scripts in Python by their paths, as `cargo xtask host ext4 nixos/test_cached.py`, it runs only theirs.

```sh
nix develop -c cargo xtask test                        # everything, both arches, both kernels
nix develop -c cargo xtask test ktest --arch aarch64   # kernel tests on one arch
nix develop -c cargo xtask test rust                  # Rust programs built for Epitaph
nix develop -c cargo xtask test user --kernel linux    # prove the userspace suite on Linux
nix develop -c cargo xtask test nix --release          # glibc programs, with timings
nix develop -c cargo xtask test disk --kernel linux    # the ext4 disk boot on Linux
nix develop -c cargo xtask test crash pressure         # power cuts and memory pressure
nix develop -c cargo xtask test cairn --arch aarch64   # a system whose root is a Cairn volume
nix develop -c cargo xtask test swap --arch aarch64    # more memory than the machine has, on a swap disk
nix develop -c cargo xtask test net --kernel linux     # the network card boot on Linux
nix develop -c cargo xtask test fsbench --release      # ext4 write timings, only on request
nix develop -c cargo xtask test fsbench --release --disk nvme
nix develop -c cargo xtask test sata --jobs 2
nix develop -c cargo xtask bench fsbench::direct_reads --disk sata --rounds 5
nix develop -c cargo xtask test apps --release         # databases and language runtimes, only on request
nix develop -c cargo xtask test services nixos         # the service manager, and NixOS under it
nix develop -c cargo xtask test nixos-login            # log in to the example for run --nixos
nix develop -c cargo xtask test nixos nixos-systemd --release  # time to nginx listening, next to systemd
nix develop -c cargo xtask test server --release       # NixOS as a server, under systemd, only on request
nix develop -c cargo xtask test server-epitaph --arch aarch64 --kernel both --release
nix develop -c cargo xtask test user --cpus 1          # only the boots with one CPU
nix develop -c cargo xtask test --list                 # what would run
nix develop -c cargo xtask test user::call_bench --profile --arch aarch64  # where its time goes
nix develop -c cargo xtask test disk::uring_stress --arch aarch64 --kernel epitaph --repeat 16 --vary-smp
nix develop -c cargo xtask test --json build/results.json
```

| Option | Default | Meaning |
| --- | --- | --- |
| `FILTERS...` | all | Keep tests whose name contains the filter's `::` segments in a row: `mm`, `ktest::mm`, `mm::heap_churn` |
| `--skip FILTER` | none | Use the same matching to leave out boots and tests. Repeat for more |
| `--on-linux FILTER` | as Epitaph | On Linux, keep the tests that this names instead. Repeat for more |
| `--on-one-cpu FILTER` | as with more | On Epitaph with one CPU, keep the tests that this names instead. Repeat for more |
| `--no-benches` | | Leave out the tests that take times to compare, `bench`, `bench_*` and `*_bench`, but for those that a filter names |
| `--shard I/N` | `1/1` | Run part I of N of the selection, numbered from 1 |
| `--arch` | `all` | `x86_64`, `aarch64` or `all` |
| `--kernel` | `both` | `epitaph`, `linux` or `both` |
| `--cpus N` | all | Run only the boots whose machine has N CPUs, and give that many to a boot that runs only on request |
| `--root` | both | `initramfs` or `disk`: run only the boots whose root filesystem is one. Every boot is in one half of the suite |
| `--jobs N` | CPU count | Machines at once. A test with a second machine beside its own, which has half the CPUs, counts as one and a half, and a boot that has room starts before one that waits for more |
| `--accel` | `auto` | Which machines run on the host's own CPUs: `auto` takes those the host can run, `native` fails where it cannot, `emulated` takes none |
| `--disk DEVICE` | none | Run only the boots with a data disk on virtio-blk, with the disk attached as `virtio-blk`, `virtio-scsi`, `sata`, `nvme`, `nvme-4k` or `usb` instead |
| `--json PATH` | none | Write every result as JSON |
| `--list` | | Print the boots and tests that would run, then exit |
| `--quick` | | Boot kernels and a service manager that compile faster. See [Quick builds](#quick-builds) |
| `--products DIR` | none | Boot what `cargo xtask products` made, and run no compiler. See [Products](#products) |
| `--keep` | | Leave the disks of the boots in `build/test-runs/<boot>/`, to look at what the machines wrote: a journal, a core, a database |
| `--profile` | | Report where each test's time went, one machine at a time unless `--jobs` says otherwise. See [Profiles](#profiles) |
| `--check-heap` | | Boot Epitaph kernels whose heap checks its small objects. See [Soak testing](#soak-testing) |
| `--rests` | | Boot only Epitaph, and have all programs come to rest and go on every few milliseconds, as they do before another kernel takes over. No test may see it, but for those that measure times, look at the order of waiters or trace others, which run between two rests |
| `--handover` | | Boot only Epitaph, with the tests in an initramfs, and have another kernel take over up to three times while each test runs. See [Tests under changing kernels](#tests-under-changing-kernels) |
| `--seed N` | random | The seed of the moments at which `--handover` changes the kernel. The run prints it |
| `--repeat N` | none | Repeat the selected tests N rounds on fresh boots. See [Soak testing](#soak-testing) |
| `--for DURATION` | none | Repeat the selected tests on fresh boots until DURATION elapses (`30s`, `30m`, `8h`, `1h30m`). See [Soak testing](#soak-testing) |
| `--vary-smp` | | Rotate each soak round through 1, 2, 4 and 8 CPUs, capped at the host CPU count. Requires `--repeat` or `--for` and conflicts with `--cpus` |
| `--release` | | Boot kernels without debug assertions and overflow checks, for timings such as `user::bench`, `user::call_bench`, `user::wake_bench`, `user::sched_bench`, `user::share_bench`, `user::read_bench`, `user::poll_bench`, `user::inotify_bench`, `user::random_bench`, `user::map_bench`, `user::fuse_bench`, `user::gap_bench`, `user::net_bench`, `user::request_bench`, `nix::bench`, `nix::bench_http`, `store::bench`, the `disk::bench_*` tests, `services::bench`, `nixos::nginx`, `net::dhcp`, `net::curl`, `net::hostfwd_host` and the `fsbench` boot |

The `rust`, `fsbench`, `hello`, `apps`, `xfstests`, `nixos-login`, `nixos-systemd`, `server` and `server-epitaph` boots run only when a filter names them. A boot runs only the tests the filters name: xtask writes the filters to the kernel's command line as `tests=mm,net::curl`, and tests that it leaves out as `without=memory_bench`, and the kernel's suite and the userspace runner skip the rest, so one test takes about a second on a native guest. Every test passes in a machine of its own. The boot also runs what the named tests need: the DHCP lease on the `net` boot, and the guest's end of a test the host takes part in. A filter that names a boot (`ktest-smp4`), or only a check the host makes afterwards (`disk::fsck`), runs all of that boot's tests. xtask learns the kernel test names only when the kernel reports them, so a filter that matches no name it knows, such as `mm`, selects the `ktest` boots. A filter that matches nothing is an error. A filter keeps the boots of every CPU count; `--cpus` narrows them.

`--skip boot::swap` leaves the whole swap boot out. With `swap --skip swap::touch` the boot runs without `swap::touch`. A skipped test that others need still runs, but xtask omits it from the list and the results: the lease of a network card, one of two tests that belong together, and the host's checks after a boot. So does a test of the kernel, as only the guest knows those. A test with a machine of its own goes with its machine. A skip that matches nothing has no effect. An empty selection is an error.

To divide the same selection between two machines, give one `--shard 1/2` and the other `--shard 2/2`. xtask gives the tests to the shards by how long each takes, so that all of them end at about the same time with four guests at once, or as many as `--jobs` says, and divides a boot only where that shortens the longest shard. Every machine comes to the same answer, so the options have to be the same on all of them. The two ends of a test run together. A boot whose tests only the guest knows, such as `ktest`, goes whole to one machine. A shard with no work succeeds.

`crates/xtask/src/test/seconds.txt` has the seconds that each test takes on a runner of GitHub. `.github/scripts/seconds.py RUN` writes it anew from the results that a run of `check` left, and `seconds.py PATH` from files of `--json`. A test that failed keeps the number that it had. A test without a row counts as a short one, so a new test needs none.

Each machine boots only the images it needs. The guest gets the names to run through `tests=`. The `user` list can exceed the kernel command line, so its initramfs holds only that shard's tests and the guest gets `tests=user`. Every shard checks its boots and runs prerequisites such as DHCP. The shard with the first selected test counts the boot result and the checks at shutdown. The other shards still report a failure. Use `--list` on each machine to see the partition.

## Products

`cargo xtask products DIR` takes the options of `cargo xtask test`, and makes what the compilers make for those tests, but no image and no boot. `cargo xtask test --products DIR` with the same options boots from the directory without a compiler, on this machine or on another one with the same files of the repository:

```sh
cargo xtask products build/products ktest user --arch x86_64
build/products/xtask test ktest user --arch x86_64 --products build/products
```

The directory has the kernels as ELF files, the loader, the service manager with its helpers, the translator with the programs that it runs, the programs of the tests, and xtask itself, which a machine without Rust runs. All of it can be made on another architecture than that of the machine that boots, whose name `--boots-on` takes: xtask is then built for Linux there, with all its libraries in it. A NixOS boot adds `<arch>/unit-files/nixos`, the program of `cargo test -p unit --test nixos`. The disks and the archives that hold these are put together where they boot, and what comes from nixpkgs comes from the Nix store there. A second `cargo xtask products` for other tests adds what the directory lacks. The second kernel of the [`kexec` boot](#the-kexec-boot) is compiled beside the first, in `target/other`. Two machines can divide the work: one makes that kernel with `--share second-kernel`, the other all else with `--share rest`, and the files of both directories together are the products.

The file `tree` has the git tree of all files that the repository does not ignore, committed or not, and is the last to be written. A run stops if its own files differ from that, if the file is missing, as after a build that failed, or if a product that a boot needs is. It refuses to start `cargo` and `rustc`, so nothing is compiled on the way.

## Quick builds

`--quick` saves time at the compiler. The kernel is compiled with cargo's profile `quick`, which is `dev` without line tables. A panic still says its file and line, and a backtrace names the functions, but not the lines in them, nor the functions that are inlined into them. The service manager is compiled without link-time optimization, its own crate in a fifth of the time. The optimization level and the checks of both are those of a build without `--quick`. A test that fails with `--quick` alone says something about such a build, and one that measures times says nothing about a release.

The kernel is also compiled incrementally: rustc keeps what it knows of the kernel in `target/<target>/quick/incremental`, and the next build compiles again what changed. It then splits the crate into more parts and inlines less between them. The kernel is 7% larger, and the emulated machines of aarch64 take 2 to 4% longer. On x86_64 with KVM no difference shows.

The kernel's package has the version 0.0.0, as cargo compiles a crate again when its version changes. `crates/kernel/src/main.rs` takes the version of the project from the manifest of the workspace, so a new version alone compiles that file alone. `console::version` checks that the log, `uname` and `/proc` have it.

## Soak testing

`--repeat N` and `--for DURATION` (using `s`, `m`, `h`, `d` or combinations such as `1h30m`) build the selected images once and repeat the selected tests across fresh boots, one machine at a time unless `--jobs` says otherwise. When both are given, the run stops when either limit is reached. Combine them with any filter and with `--arch`, `--kernel`, `--accel`, `--release`, `--cpus` or `--json`. A filter that no test matches ends the run with an error after its first round, before any summary.

`--vary-smp` rotates each round through 1, 2, 4 and 8 CPUs, omitting counts above the host's CPU count, and records the CPU count with every result. Duplicate catalog CPU variants (such as `user` at 4 and 1 CPUs) are collapsed to one boot per round, with `--cpus` too. Boots that differ in anything else, such as the one without a screen for `user::headless_vt`, all run.

Every failure — a kernel panic, an exception, a failed test assertion, or a hang that exceeds a test or boot timeout — is archived in a directory of its own under `build/<arch>/soak/`:

- `console.log`: the full console log, including the symbolized panic backtrace or hung-machine CPU and task report
- `kernel.elf`: a copy of the Epitaph kernel binary that ran, so symbols stay intact across later rebuilds. A `nixos-installed` boot has none, as its kernels are on its disk
- `info.txt`: the test, boot, round, kernel, architecture, build flavor, acceleration, CPU count, UTC timestamp, git revision, failure reason and panic signature

`--check-heap` builds the kernel with its `check-heap` feature. The heap then fills each object of up to 3 KiB that is freed, and stops the machine when one is freed twice, when one is freed in the layout of a larger size and does not lie where that size has its objects, or when one was written to while it was free, which it sees as it hands the object out again. A mistake shows where it is made or soon after, and not as a fault in whoever has the memory next. Larger blocks are not checked. A fuzzer's kernel takes `--features kcov,check-heap`.

Temporary disk copies and logs of passing rounds are removed as each boot ends so long runs do not fill the disk. At the end, and on Ctrl-C (`SIGINT`) or `SIGTERM`, xtask prints a summary table with per-test rounds, failures and skips, followed by each distinct panic or failure grouped by its panic message and first backtrace frames, with its hit count, CPU breakdown and a path to one full console log. Pressing Ctrl-C a second time exits immediately. xtask exits nonzero when any round failed.

### Stress filters

These existing tests exercise concurrency and races across kernel subsystems:

| Area | Filters |
| --- | --- |
| `io_uring` | `disk::uring_stress`, `disk::uring`, `user::uring_ends`, `user::uring_sqpoll`, `store::liburing` |
| Futexes | `user::futex_stress`, `user::futex_pi_stress`, `user::wakeups` |
| Swap | `swap::stress`, `swap::claim`, `swap::racing_off`, `swap::model` |
| Signals and tracing | `user::clone_signals`, `user::signal_handover`, `user::signal_awaited`, `user::signal_unblock`, `user::ptrace_storm`, `user::ptrace_races` |
| Fork, exec, memory and scheduler | `user::fork_threads`, `user::exec_threads`, `user::fault_threads`, `user::munmap_race`, `user::late_writes`, `user::epoll_threads`, `user::leave_while_woken`, `user::cgroup_removed`, `cgroup::races`, `cgroup::memory_races`, `sched::moves_between_groups` |
| Network | `user::local_streams_watched`, `user::native_streams`, `user::native_threads`, `user::tcp_bulk`, `user::connections`, `net::hostfwd_host`, `store::filter`, `user::packet_queues` |
| Filesystem | `disk::name_races`, `disk::remount`, `disk::direct_holes`, `disk::write_tree`, `disk::block_sizes`, `user::overlay_threads`, `user::mounts`, `user::name_changes` |

Run an overnight soak at low scheduling priority with `nice`:

```sh
nice -n 10 nix develop -c cargo xtask test \
  --arch aarch64 --kernel epitaph --accel native \
  --for 8h --vary-smp --jobs 1 \
  disk::uring_stress user::futex_stress swap::stress swap::claim \
  user::clone_signals user::ptrace_storm \
  user::fork_threads user::exec_threads user::munmap_race \
  cgroup::races sched::moves_between_groups \
  user::local_streams_watched user::native_streams \
  disk::name_races disk::remount user::overlay_threads
```

## Comparing kernels

`cargo xtask bench` takes the timings that tests print as lines `bench <name> <value> <unit>`, on optimized kernels and one machine at a time:

```sh
nix develop -c cargo xtask bench user::wake_bench user::smp_bench
nix develop -c cargo xtask bench user::call_bench --linux-options mitigations=off
nix develop -c cargo xtask bench user::call_bench --against old=/tmp/kernel.elf --rounds 9
```

It boots Linux, Epitaph and each kernel named with `--against` in turn for `--rounds` rounds, five by default, with another one first in each round. Then it prints the median and the range of every timing, how many times as good each kernel did as the first one, whichever way the unit goes, and the geometric mean of that. `--against` runs another Epitaph kernel under the same programs; a run of `cargo xtask test --release` leaves the one of its checkout as `build/<arch>/test/kernel-default.elf`, which the next build replaces. The host allocates all of a machine's memory before it starts, so that no timing holds what that takes. `--cpus` says how many CPUs the machines have, and `--json` keeps every value. The run fails if a test does, and leaves its logs in `build/bench-logs`.

A range that overlaps that of the other side is no difference. Linux guards system calls and switches against the side channels of CPUs, which costs it time, and Epitaph has only [those that cost little](architecture.md#leaks-of-the-cpu): `--linux-options mitigations=off` compares like with like.

Two cards of one machine on a QEMU `hubport` are no measure of what a kernel sends again. While the receiving card has no buffers, frames wait both in its queue and at the entrance of the hub, and QEMU empties the entrance first, so some pass others. A stream of Linux has gaps there as well. Cards joined by `-netdev dgram` over two unix sockets keep the order, but take only about 130 MiB/s.

### The numbers in the documents

[docs/assets/numbers.txt](assets/numbers.txt) has the timings that the readme and the other documents show, with what the rounds say of each: better, worse, or the same where they overlap. `cargo xtask numbers` writes the tables between `<!-- table: NAME -->` and `<!-- end -->` from it, the pictures between `<!-- chart: NAME -->` and `<!-- end -->`, and the charts in `docs/assets/`, each for light and dark pages and for wide and narrow ones. A host test fails if a table or a chart is out of date. Another fails if the speed chart shows a better or a worse picture than all results together.

### The recording in the readme

[docs/assets/session.py](assets/session.py) records `docs/assets/session.gif`. It boots the NixOS of `docs/assets/session.nix` with `cargo xtask run`, types a few commands on its console and keeps what comes out with the time it came. Nothing is sped up, but what comes before Epitaph's loader is cut. The container's image comes from Docker Hub, so this needs the internet:

```sh
nix develop -c nix shell --inputs-from . nixpkgs#asciinema-agg -c python3 docs/assets/session.py
```

Beside the picture it leaves the recording as `session.cast`, and as `session.whole.cast` with the build in it, which git ignores.

### The same code in other places

Some code gets slower or faster by where it lies alone: how it falls on cache lines and in the tables that predict branches changes with everything linked before it. So two kernels can differ by a few percent on some CPUs without the change having a part in it, and more rounds don't show that. `--layouts` does:

```sh
git worktree add ../old main
nix develop -c cargo xtask bench user::bench --kernel epitaph --against old=../old --layouts 8 --rounds 5
```

Each kernel named with `--against` is a checkout here, not an ELF file. It and the checkout that runs the command compile their kernels once, and the linker puts the functions, constants and variables of each in as many random orders as `--layouts` says, which a seed fixes. Every one of those kernels boots once a round, and the kernels take turns. A row has the first kernel's mean over its layouts, with their range, and for every other kernel how much more it took on average, in percent, how far off that mean may be (its standard error) and the range over the layouts. A mean that is well beyond its error comes from the change, and a wide range says how much the place of the code matters. More layouts make the mean surer; rounds only make each layout's median so.

### File operations on ext4

```sh
nix develop -c cargo xtask bench nixos::fs_ops --arch aarch64 --kernel both --rounds 7 --json build/fs-ops.json
nix develop -c cargo xtask test nixos::fs_ops --arch aarch64 --profile
nix develop -c cargo xtask test nixos::fs_race --arch aarch64 --kernel both
```

Both workloads run only when named. The host checks every image with
`e2fsck -fn` after shutdown, including the benchmark boots. The race pits
rename, unlink and exclusive creation against one another in one directory.
It also checks for exactly one winner among four exclusive creates of a
fresh name each round.

The benchmark reports nanoseconds. One worker or four in shared or
separate directories time batches of 128 operations per worker. Each
result averages time per call across the workers. Exclusive creation
includes writing the whole file in 4 KiB chunks and closing it. The
replacement case includes a temporary file, a 4 KiB write, fsync, close,
rename and directory fsync. Individual sync calls time only the fence
after changing 4 KiB. Both report the median of 31 operations.

Each directory timing is for a whole warm scan with getdents64 or a
stat of every entry, the median of seven runs. The tree has 3,072 files
in 256 directories. Its read timings include checking the contents.
The 256 MiB write includes the final fsync. Cold reads follow sync and
a write of 3 to `/proc/sys/vm/drop_caches` in the guest. The host may
still cache the disk image. Each copy transfers a warm 64 MiB file.
Checking and syncing the copies runs outside the timers. Use an idle
host and profile separately.

### File descriptors

```sh
nix develop -c cargo xtask bench nixos::fd_table --arch aarch64 --kernel both --rounds 7 --json build/fd-table.json
nix develop -c cargo xtask test nixos::fd_table --arch aarch64 --profile
```

One or four threads use either the same descriptor table or a copy made
with `unshare(CLONE_FILES)`. They time `openat` with `close` on an ext4
file, through a symlink to the same file, and through a symlink in a
separate directory per thread. The other cases time `dup` with `close`,
`fcntl(F_DUPFD_CLOEXEC)` from 64, `close_range` over eight open descriptors,
`fstat`, a zero-byte pipe read and `epoll_ctl` MOD. Both `fstat` and the
pipe read use either one inherited descriptor or a separate file or pipe
per worker. Each worker modifies its own epoll instance.

Each boot reports the median nanoseconds per operation across the workers'
127 batches after one warm-up batch. Most batches have 256 calls. The
`fcntl` case makes 64 copies and closes them outside the timer. The range
case prepares eight disjoint ranges per worker and times eight calls.
Workers synchronize before timing and before cleanup. Profile separately
and collect timings on an idle host.

### Path resolution

```sh
nix develop -c cargo xtask bench nixos::path_walk --arch aarch64 --kernel both --rounds 7 --json build/path-walk.json
nix develop -c cargo xtask test nixos::path_walk --arch aarch64 --profile
```

The guest times warm lookups on tmpfs under `/run` and on the ext4 root.
One thread runs alone, then four use the same directory or separate ones.
Depths 1, 4 and 8 count components from the working directory (`cwd`) or
an open directory (`fd`). Absolute paths (`abs`) add the fixture directory
and worker directory, plus `run` on tmpfs. The calls use `fstatat`,
`faccessat` for read access and `openat` with `close`. They also follow a
symlink or look for a missing last component. The guest times `readlinkat`
on the link itself. Each worker binds its own Unix datagram socket for
pathname `connect` and 100-byte `sendto` calls.

Each boot reports the median time in nanoseconds per call across the
workers' 31 batches of 64 calls after one warm-up batch. Workers start
each batch together. For `sendto` they send eight packets per batch and
drain the queue outside the timer. Use an idle host and profile separately.

### Unix sockets

```sh
nix develop -c cargo xtask bench nixos::unix_ipc --arch aarch64 --kernel both --rounds 7 --json build/unix-ipc.json
nix develop -c cargo xtask test nixos::unix_ipc --arch aarch64 --profile
```

Both commands run the same guest binary. Each boot reports the median of
1,001 batches of 32 messages of 100 bytes. Times are nanoseconds per call,
per complete exchange for the datagram round trip and per 32 messages for
a call to `sendmmsg` or `recvmmsg`. The first two sends use the same bound
pathname, first with `sendto` and then with `send` after connecting. A second
thread drains these and the stream writes, or echoes each round trip.
The other cases fill a socketpair queue and drain it in the same thread,
timing each direction separately. The control case sends explicit
credentials and checks both credentials and a timestamp on receipt.
Use an otherwise idle host for timings and a separate run for the profile.

### Journal files

The `services` fixture asks for the [journal writer](nixos.md#journal-files), and the NixOS fixtures have it by default. Two separate tests use a fresh system disk on each boot and carry a second ext4 volume and a machine ID from one boot to the next.

```sh
nix develop -c cargo xtask test journal-reboot --kernel both
nix develop -c cargo xtask test journal-crash --kernel both
```

`journal-reboot` crosses kernels with Epitaph as PID 1 and crosses managers on each kernel. The second boot checks both boot IDs, the history under `-b -1`, a saved cursor, archive checksums and file verification. `journal-crash` builds the writer with one-shot test hooks. It kills the writer during append, after an archive rename, between the archive data and state fences during automatic rotation, after syncing an unnamed replacement, after linking it but before syncing its directory, while copying a runtime segment, and with the system and a user archive both pending or only the first complete. The guest checks the acknowledged records and verifies the files after restart. The host then cuts power during a stream of uncommitted entries, checks a copy of the filesystem with e2fsck and boots the original. A torn tail may be quarantined. The last synced marker must remain readable. Both commands accept `--arch` and `--list`. Their serial logs are under `build/journal-reboot` and `build/journal-crash`.

To measure the file operations separately, run the following benchmark.

```sh
nix develop -c cargo xtask bench nixos::journal_fences --arch aarch64 --kernel both --rounds 7 --json build/fences.json
```

Each boot mounts a fresh journal volume with no other writers. Each sample is the median of 101 operations in microseconds. `fallocate` extends the file by a fresh 128 KiB. On an initialized shared mapping, `state` and `batch` overwrite one byte and 128 KiB respectively and call `fdatasync`. `notify` calls `ftruncate` at the existing length. `notify-sync` inserts that notification between the one-byte write and its fence. `rename` moves the file within its directory and calls `fsync` on that directory.

To compare the two kernels and the two managers together, select both benchmark tests in one command.

```sh
nix develop -c cargo xtask bench nixos::journal_bench nixos-systemd::journal_bench \
    --arch aarch64 --kernel both --rounds 7 --json build/journal-bench.json
```

Use the host's native architecture and keep other guests idle. If `EPITAPH_VM_QUIET` names a file, the harness waits for it to disappear before starting each VM. Each round starts a different pair first. `linux-systemd` is the reference. `epitaph-init` uses Epitaph for both kernel and manager. `linux-init` and `epitaph-systemd` measure the other combinations. The command rejects an incomplete round.

The same guest program warms and syncs each journal. `volatile` measures runtime files. On a fresh 128 MiB ext4 volume, `plain` disables compression and sealing and `default` uses the installed settings. The number after the transport is the number of concurrent clients. The workload includes native and syslog datagrams, stdout streams, 4 KiB binary messages, an idle-to-burst transition, critical priority, explicit rotation and a live file follower. `send` and `total` are nanoseconds per record through the last send and through privileged sync respectively. `drain` is the entire remaining interval after the last send and includes rotation in that case. After timing, the packaged reader checks every payload against the expected set in the selected directory.

Each workload also reports new archives, socket queue stalls and the sum of the clients’ waits in nanoseconds. Clients first try a nonblocking send. After EAGAIN they time the blocking retry, including the successful send, continuing from the unwritten suffix on a stream. These waits are part of the send interval and can overlap between clients. For systemd the test counts archive names added to the directory and still present after the workload. The Epitaph writer returns cumulative counters with each control reply. The test samples `journalctl --writer-state` outside the timed interval and reports differences in rotations, prepared-file hits and misses, archive joins and time in those joins. A new store or user file does not count as a miss. A join can collect a worker that has already finished. These diagnostics are excluded from the geometric mean. A dash means a manager does not expose that counter.

Use `cargo xtask test nixos::journal_bench --arch aarch64 --profile` to collect a kernel profile of the same workload on a fresh volume.

The unit timings include `systemctl` and the manager's response. They report the median and 99th percentile of 32 starts and stops of an unrelated oneshot unit, first idle and then while a producer logs in the background. `restart.pss` is the writer's proportional set size from `smaps_rollup` after a late restart and a verified synced entry.

After each persistent profile's unit tests the producer sleeps for two seconds. The idle rows give CPU milliseconds per wall second for PID 1, the journal writer or systemd-journald, and their sum. They use the changes in user and system ticks from each process's `/proc/<pid>/stat`. A full CPU is 1,000 ms/s. Compare the combined medians separately from the timing ratios, allowing 10 ms/s above the reference for tick rounding (one 10 ms tick per process over two seconds).

### Cairn

```sh
nix develop -c cargo test --locked -p cairn -p cairn-check -p cairn-tools --all-targets
nix develop -c cargo xtask test ktest::cairn cairn crash::epitaph-epitaph::cairn --arch aarch64
nix develop -c cargo run --locked -p cairn-check -- volume.img
nix develop -c cargo xtask bench cairn --arch aarch64 --rounds 3
```

In the kernel, `ktest::cairn` mounts volumes from a disk in memory that keeps
what a flush made durable apart from what was only written, fails writes on
request and has bits flipped under it. Each test reads the disk back with the
crate alone. That disk also wipes what it is told to discard, and can take its
time with it while files are written to a nearly full volume. One test has a
tree four times as large as its leaves may be, whose leaves go while files are
read and written; it prints how often a reader had to keep the volume for itself
to get what it needs. The `cairn` boot runs a system on a volume, and the crash tests
named `crash::epitaph-epitaph::cairn::<workload>-<n>` cut its power. There
`cairn-check` must find no fault before recovery, but for a record at the end
of the log that is not whole, and none at all after it.

The host test job runs both crates as part of the workspace. The read-only
checker reports every fault it finds with a block, sector, item or object
number. It exits zero only for a clean image. Hand-built images exercise
checksum, record chain, tree, allocation, size and namespace diagnostics.
The Cairn tests run the checker on formatted images and at recovery,
including every simulated cut. They check
tree splits and removal, log wrap, a missing data write, loss of each sector
of an append, a bad superblock beside a good one, and overwrites in place and
in new blocks. All of them run a second time on volumes that lose random
leaves of the tree from memory before each operation and whenever it reads
others, so each finds out whether an operation changes something before it
has what it needs. A sparse device over 1 TiB checks the precise set of bitmap
and index pages written at a checkpoint. The tests also check the size of a database batch and that adjacent
appends go to their final blocks in one request. The power-cut test discards
all writes since the last completed flush at each of the 20,000 writes and
20,001 flushes of the small-file and append loads. It reads both superblocks
and replays up to the cut. To avoid quadratic work it reuses the result for
the identical log prefix in both the mount and the independent checker. The simulated device checks that no flushed sector
changed. The test checks the new durable bytes and names, and tracks every item replaced or
removed during replay to check that earlier changes survive. Every 2,048
writes and after each load it mounts from scratch and checks the entire
durable prefix.

A second simulator mounts each sampled disk image from scratch. It checks
the complete directory and file contents against an in-memory model after
reordering, dropping and tearing writes between flushes. A separate sequence
cuts power during rename, replacement, exchange and changes of length
across the inline boundary, and one mixes hard links, holes, attributes and
files without a name. The same work also runs while a checkpoint goes to the
disk a few requests at a time, with changes between any two of them, some of
which have to wait for its end. Another trims small volumes among writes, removals and
checkpoints, on a disk that wipes what it is told to discard. Only a torn tail or missing direct write may
be discarded. The recovered prefix must pass every consistency check.
The default run
uses seed 7920 and 200 random operations in each of three setups. Run
`nix develop -c cargo test --locked -p cairn power_cut_sweep -- --ignored`
for 40 seeds and 300 operations per setup, and `power_cuts_among_discards_sweep`
for as many with trims.

The damaged-volume test (`damaged_volumes`) mutates copies of clean volumes of
five sizes (176, 320 and 2,048 single-group blocks, a two-group volume of
262,144 + 128 blocks, and a volume with an ignored 12-block fragment) across
empty, partly full and wrapped logs using single-bit flips, zeroed sectors,
random sectors, swapped blocks and superblock rollbacks. It runs 10,000 cases
with a fixed seed during normal host tests, checking `Volume::mount`, full
namespace and byte readback, strict device bounds and `cairn-check`. For a
longer run (100,000 cases by default, configurable with `CAIRN_DAMAGE_CASES`
and `CAIRN_DAMAGE_SEED`), run:

```sh
nix develop -c cargo test --locked -p cairn damaged_volume_sweep -- --ignored --nocapture
```

Parser and checker fuzz targets live in the separate workspace
`crates/cairn/fuzz` (excluded from the root workspace and CI) and cover
`superblock`, `tree_node`, `log_record`, `map_index` and `cairn_check`. Because
CAIRN006 permits a single log record up to the remainder of the 256 MiB log
ring, both replay and `cairn-check` can allocate up to 256 MiB for one record
while verifying its checksum; raise libFuzzer's `-malloc_limit_mb` and
`-rss_limit_mb` limits (to account for those buffers alongside AddressSanitizer
overhead) so valid-sized records are not flagged as out-of-memory crashes. Build
seeds from real test volumes and run a target with a nightly toolchain and
`cargo-fuzz`:

```sh
nix shell --inputs-from . nixpkgs#cargo-fuzz rust-overlay#rust-nightly -c sh -c '
  cargo run --manifest-path crates/cairn/fuzz/Cargo.toml --example seed -- crates/cairn/fuzz/corpus
  nice -n 10 cargo fuzz run --fuzz-dir crates/cairn/fuzz cairn_check -- \
    -max_total_time=1800 -timeout=30 -malloc_limit_mb=1024 -rss_limit_mb=4096
'
```

The benchmark runs only on request. Choose a native guest for timings.
It defaults to the host architecture, four CPUs and three rounds. Each round
runs the release host example twice and boots Linux three times, one at a
time, rotating the order. The initramfs contains the runner, filesystem
modules, the flake's formatters and a NAR of `aarch64-linux.vim.out`. The
guest formats its only disk with `mkfs.ext4`, `mkfs.xfs` or `mkfs.btrfs` and mounts it with defaults.
For ext4 it passes `-E lazy_itable_init=0,lazy_journal_init=0` to finish
initialization before measuring the loads.
Each sample starts with a fresh 2 GiB device. The host uses a file for
`cairn` and a resident vector for `memory`. QEMU forwards virtio-blk flushes.
The comparison requires room for the initramfs, the NAR and one test disk.

`userspace/tests/cairn-loads` supplies the operations and inputs to both
programs. After each load the host reopens the file or reuses the vector,
mounts the device and checks the whole namespace against the NAR and
generated data. Verification and decoding the NAR are outside the timings.
The rows `prepare`, `drain` and `unlink_store` separate database setup,
its final checkpoint and removal
of a second copy of the store path from the five loads. The console logs
in `build/<arch>/cairn/<filesystem>-<round>.log` give operation counts,
writes, bytes written, flushes, wall and process CPU nanoseconds, and reads
in that order. Requests per operation count reads, writes and flushes.
The summary adds `database` and `drain` within each round to give
`with_writeback`, then takes the median of each column. See [Cairn](cairn.md#the-prototype)
for the inputs, accounting and results.

## What runs

Every test runs in a boot. A boot is one QEMU instance of one image on one kernel, arch and CPU count.

A machine of the host's own architecture runs on the host's CPUs, through KVM or Apple's hypervisor, when the host lets it. It has the CPU model of the host, runs several times as fast, and is the only kind whose timings say anything about a kernel. Every other machine is emulated with `-accel tcg,thread=multi`, where each vCPU has a host thread of its own and guest threads on different CPUs run in parallel. `--accel emulated` emulates them all, as for a CPU model the host is not.

Every machine has 4 CPUs, passed to QEMU as `-smp 4`. Epitaph also boots `ktest` and `user` with one CPU, to keep the uniprocessor path tested; Linux boots only with 4. `cargo xtask run` boots 4 CPUs as well, and `--smp N` changes the count.

| Boot | Kernels | CPUs | What it holds |
| --- | --- | --- | --- |
| `ktest` | Epitaph | 4, 1 | The kernel built with the `ktest` feature. It runs every kernel test, once the USB devices are set up and the network cards have their links, then powers off. The machine has virtio-scsi, SATA and NVMe disks and an ATAPI optical drive that read as zeros, a virtio entropy device and a virtio network card that reaches only its gateway, and on `x86_64` a `vmgenid` device. |
| `user` | Epitaph, Linux | 4; Epitaph also 1 | The test initramfs: `/init` is the test runner, which loads the modules under `/lib/modules`, brings the loopback interface up, runs everything under `/tests`, then powers off. Linux's carries what its kernels may build as modules: packet sockets, the interfaces the tests make, the modules that list sockets, those of nftables and `fuse`. |
| `rust` | Epitaph, Linux | 4 | An initramfs with [programs built for Epitaph](rust.md) from `userspace/tests/rust`. `rust::runtime` checks the platform, threads and thread-local destructors, clocks, files, spawning a child, its environment and a panic backtrace. `rust::echo` runs a Tokio TCP server with 32 simultaneous clients and a file containing its address. Only on request. |
| `nix` | Epitaph, Linux | 4 | The test initramfs with a nix store of glibc programs from nixpkgs: bash, coreutils, python3, openssh and curl, the CA certificates, and their runtime closure. Its runner runs the scripts of `userspace/tests/nix`, then powers off. The machine has 2 GiB. |
| `disk` | Epitaph, Linux | 4 | A data disk with an ext4 root that holds the test runner, the scripts and programs of `userspace/tests/disk`, the nix image's store and fixtures, and an initramfs that mounts it read-write and switches to it. The runner then runs the disk tests, [makes the root read-only](#the-end-of-a-boot) and powers off, and xtask checks the disk the boot leaves. The machine has 2 GiB. |
| `cairn` | Epitaph | 4 | The files of the disk boot in a Cairn volume, which the kernel mounts itself as its root, with `rootfstype=cairn` and no initramfs. It runs the disk tests that ask nothing of ext4 in particular. The host makes the volume with the crates behind `mkfs.cairn`. Once the machine is off, `cairn::fsck` has `cairn-check` find no fault and an empty log, and `cairn::written` checks what the tests wrote. |
| `scsi`, `sata`, `nvme` | Epitaph, Linux | 4 | The disk boot with its disks on virtio-scsi, on SATA or on NVMe with 4 KiB logical blocks, running the disk tests that depend on the device. The virtio-scsi controller sits behind a bridge, as described below. |
| `usb` | Epitaph, Linux | 4 | The same device tests on bulk-only storage, with the x86_64 root disk behind a hub. QMP adds a keyboard, holds A for repeat, removes the keyboard and detaches another disk during direct reads. |
| `pressure` | Epitaph, Linux | 4 | The disk boot on a 256 MiB machine. One test takes all but 24 MiB of the free memory and writes, syncs and reads back a 48 MiB file. The other takes more memory than there is, in three ways, while programs write, sync and read files: those that offered to end do, then the one that takes the memory, and nobody else. |
| `swap` | Epitaph, Linux | 4 | The disk boot on a 256 MiB machine with a blank 768 MiB disk after the root's, on which each case of `/libexec/swap` writes a swap header and turns it on; see [the swap boot](#the-swap-boot). |
| `kexec` | Epitaph | 4 | The disk boot on a machine with a disk and a network card for each driver, on which the kernel starts another one five times in a row; see [the kexec boot](#the-kexec-boot). |
| `usbnet` | Epitaph, Linux | 4 | USB Ethernet over xHCI, with QMP removal during a download. Only x86_64 runs by default. |
| `net`, `e1000e`, `igb` | Epitaph, Linux | 4 | The disk boot with a network card on QEMU's user network, running the scripts of `userspace/tests/net` against servers xtask runs on the host; see [the net boot](#the-net-boot). |
| `crash::<writer>-<checker>::<workload>-<n>` | Epitaph, Linux | 4 | Two boots of one disk with a power cut between them; see [crash tests](#crash-tests). |
| `replay::<writer>-<checker>::<workload>` | Epitaph, Linux | 4 | Only when named: every power cut of some runs; see [replay tests](#replay-tests). |
| `store` | Epitaph, Linux | 4 | An ext4 root with nix, bash, coreutils, util-linux, bubblewrap, runc, crun, iproute2, iperf3, wireguard-go, acl and liburing's tests from nixpkgs in its store, and the scripts of `userspace/tests/store`, which have nix evaluate, build, substitute and collect garbage. The machine has 2 GiB. |
| `hello` | Epitaph, Linux | 4 | The store boot's disk with the compiler, the source and the nixpkgs derivation of GNU hello, which nix builds. Only on request. |
| `apps` | Epitaph, Linux | 4 | An ext4 root with git, node, a JDK, podman, PostgreSQL, Valkey, fio and QEMU's disk tools from nixpkgs, and the scripts of `userspace/tests/apps`, which put each to work. The machine has 2 GiB. Only on request. |
| `debug` | Epitaph, Linux | 4 | An ext4 root with gdb and strace from nixpkgs, and the scripts of `userspace/tests/debug`, which debug and trace programs with them. The machine has 2 GiB. |
| `xfstests` | Epitaph, Linux | 4 | A small ext4 root with [xfstests](#xfstests) and three blank disks for its filesystems. The machine has 3 GiB. Only on request. |
| `firmware` | Epitaph, Linux | 4 | An ext4 root with systemd, efibootmgr and util-linux from nixpkgs, and the scripts of `userspace/tests/firmware`, which use the firmware's variables and clock. Both kernels start through the firmware, twice; see [a firmware test](#a-firmware-test). The machine has 2 GiB. |
| `fsbench` | Epitaph, Linux | 4 | The disk boot running the timings of `userspace/tests/fsbench`. Only on request. |
| `services` | Epitaph, Linux | 4 | An initramfs whose `/init` is Epitaph's service manager, with the targets of `userspace/init/units` and the units of `userspace/tests/services/units`. One of them runs the scripts of `userspace/tests/services`, then the manager stops everything and powers off. |
| `nixos` | Epitaph, Linux | 4 | The NixOS system of `nixos/` on an ext4 disk, under Epitaph's service manager; see [nixos.md](nixos.md). A service of it runs the scripts of `userspace/tests/nixos` once the system is up. The machine has 2 GiB and a virtio network card, which gets an address from QEMU and reaches neither the host nor the internet. |
| `nixos-login` | Epitaph | 4 | The [example machine](nixos.md#boot-your-own-machine) built as for `run --nixos`, with Vector reading the journal into a file. The console script logs in, checks both architectures with `uname -m`, stops Vector, logs 24 messages and checks that its journald source resumes at the saved cursor before powering off. Only on request. |
| `nixos-systemd` | Epitaph, Linux | 4 | The same system under systemd. Only on request. |
| `server-epitaph` | Epitaph, Linux | 4 | The server under Epitaph's manager with 3 GiB, running `userspace/tests/server-epitaph`. Only on request. |
| `server` | Epitaph, Linux | 4 | The same system under systemd as a server that watches others and runs containers, with the scripts of `userspace/tests/server`. The machine has 3 GiB. Only on request. |
| `default` | Epitaph, Linux | 4 | The image a user boots, with the normal initramfs. Console scripts drive it, then xtask stops QEMU. |
| `exception::<kind>` | Epitaph | 4 | The `ktest` kernel, which `probe` on its command line has wait. xtask patches a faulting instruction in through the QEMU gdbstub, with the machine stopped, then sets the byte that lets the kernel's loop call it: until then no CPU runs the instructions the patch replaces, so none can resume in the middle of the new one. It checks the exception report on the console. The kernel stands still after any report of a panic or an exception, so another one fails the test as soon as its line is complete, with the calls behind it in the log. The machine has a screen, which must show the report too: xtask has QEMU take a picture and reads the text off it by the glyphs of the kernel's font. |

Linux is the `linuxPackages_latest` kernel from nixpkgs, booted directly with `-kernel` and `-initrd`, without firmware but in the `firmware` boot. A userspace test that fails on Linux is a broken test. Both kernels' emulated `x86_64` machines have a `qemu64` CPU with RDRAND, so Linux seeds its random pool at boot and `getrandom` does not block, with RDTSCP, which Epitaph's clock reads, with SMEP and SMAP, and with the rest of x86-64-v3, which programs are built for; the emulated `aarch64` machines have a `neoverse-n1`, which has PAN. Each kernel turns these on, so neither runs or touches user pages outside its user-access routines.

### The disk boot

xtask builds the disk as `build/<arch>/disk.img`: a protective MBR and a GPT, primary and backup, with one partition, `Epitaph root`, of the Linux filesystem type, from 1 MiB to 1 MiB before the end. It packs the files of the nix image's initramfs and the fixtures into a cpio archive, so no name or mode has to survive a directory of the host, and makes the filesystem from that with `mke2fs -t ext4 -b 4096 -O metadata_csum,64bit,extents,huge_file,dir_index,inline_data -d`. `mke2fs` 1.47.3 with `inline_data` leaves out the blocks of zeros a file ends in and shortens the file, so `debugfs` then restores the sizes. The filesystem has 1 GiB free and 16,384 inodes beyond what the files take, for the tests that write. `debugfs` also sets what the archive does not hold: the owner and nanosecond mtime of a file and `user.*` extended attributes. `e2fsck -D` indexes the large directory, and xtask fails the build if a fixture is not laid out as the tests assume. Every other file belongs to root and has the mtime 0.

The fixtures under `/fixtures` are a 100 MiB file of pseudo-random words, an 8 MiB sparse file with three islands between holes, a directory of 10,000 files, a chain of ten links, a relative link and links whose targets the inode cannot hold, files small enough to keep their data in the inode, files and a directory with extended attributes, a file of known mode, owner and mtime, and `closure.tar`, the coreutils closure for `fsbench::untar`. After building the filesystem xtask records what the tests check in `/etc/fixtures`: `md5` the fixtures' hashes, `stat` the fields `debugfs` reads back (inode number, mode, owner, size, links, blocks as Linux counts them, mtime with nanoseconds) and `disk` the sizes of the disk and the partition. MD5 is the fastest hash busybox has. It hashes the 100 MiB file in about 1.2 s under TCG on x86_64 and 0.3 s on aarch64, where SHA-256 takes 2.0 s and 0.75 s.

Each boot gets a copy of the disk of its own in its run directory, which QEMU attaches writable, `-drive if=none,format=raw,discard=unmap`, on a `virtio-blk-pci`, a `scsi-hd`, an `ide-hd` on AHCI or an `nvme` device. xtask writes the GPT of a copy for `nvme-4k` again in 4 KiB sectors, and `/etc/logical-block` holds the logical block the disk has. In the `disk`, `scsi`, `sata` and `nvme` boots a spare disk comes before it, so the root is on the second disk of its kind. The spare is a 16 MiB ext4 filesystem labelled `spare`, on which QEMU's `blkdebug` fails the reads of one block of `/bad-read` and the writes of one block of `/bad-write`. Epitaph boots the default kernel with the disk boot's initramfs on its ESP; Linux boots it with `-kernel` and `-initrd`. The initramfs's `/init`, `userspace/disk-initramfs/init`, mounts devtmpfs and proc, loads the modules under `/lib/modules` in name order when the kernel has `/proc/modules`, waits up to 5 s for the partition that `root=` on the command line names, mounts it read-write with `mount -t ext4` at `/newroot` with a tmpfs on its `/tmp`, and runs `switch_root` to the runner. Epitaph finds the root by the filesystem's label on virtio-blk, by the partition's GUID on virtio-scsi and by the filesystem's UUID on SATA and NVMe; Linux, which may number disks in any order, always by the UUID. A step that fails aborts the boot's suite with its reason and powers off.

Linux's initramfs carries the modules that read the disk: `virtio_pci`, `virtio_blk`, `virtio_scsi`, `sd_mod`, `ahci`, `sr_mod`, `nvme` and `ext4`, those of the net boot, `virtio_net` and `af_packet`, for the filesystems that tests serve `fuse`, for the xfstests boot `dm_flakey`, `dm_log_writes`, `dm_snapshot`, `dm_thin_pool` and `quota_v2`, for the store boot `veth`, `bridge`, `8021q`, `tun`, `tcp_diag` and `udp_diag`, and for the `store`, `apps` and `nixos` boots what nftables and iptables load on demand, with every module they depend on, from the `modules.dep` of the kernel's modules, decompressed and named so that name order loads each after its dependencies. The aarch64 kernel builds all but `virtio_scsi`, `nvme` and `veth` in. The dev shell names the modules' store path in `EPITAPH_LINUX_MODULES_X86_64` and `EPITAPH_LINUX_MODULES_AARCH64` without fetching it; building the Linux disk boot fetches it with `nix build --max-jobs 0`. Epitaph's initramfs carries no modules.

Before a boot, xtask may put files in the copy's `/etc` with `debugfs`: `test-suite` names the suite, and `test-run`, one `name program args...` line a test, replaces the runner's walk of `/tests`; the `scsi`, `sata`, `nvme`, `pressure`, `swap`, `net` and `fsbench` boots run their tests that way, the scripts of the latter two from `/libexec/net` and `/libexec/fsbench`. Once the machine is off, xtask checks the copy on the host and reports each check as a test. `disk::fsck`, and `fsck` of every other boot with a disk but `net`, pass when `e2fsck -fn` finds nothing to fix. `disk::written`, `scsi::written`, `sata::written` and `nvme::written` dump `/written` with `debugfs rdump` and check every file each test's `MANIFEST` lists, one `hash size path` line a file with the 64-bit FNV-1a of its contents, and that no other file is there. `disk::metadata` checks each inode `/meta/META` lists, one `path mode uid gid mtime nanoseconds extra` line each, against what `debugfs stat` reads: type and mode, owner, mtime and a symlink's target or a device's numbers.

### The USB boot

`cargo xtask test usb` attaches the spare and the root disk to a QEMU xHCI controller. Both kernels skip provisioning discovery for bulk-only disks. The block ioctl test requires `BLKDISCARD` to return `EOPNOTSUPP` and checks that the data and discard counter stay unchanged, and `usb::fitrim` requires the same error from `FITRIM`. The hotplug guest opens the USB event node, asks the host to send a key through the monitor and checks the events, repeat settings and LED state. It mounts a copy of the spare disk read-only, repeatedly reads a file with `O_DIRECT` during unplug and checks that the read fails and the node disappears. `cargo xtask bench usb::sequential` times 1 MiB direct reads of the 100 MiB random fixture.

`cargo xtask test store::usb_tools` runs lsusb, udevadm and evtest from nixpkgs against the same model of keyboard on both kernels. It checks the interface driver, device identifiers, uevent properties and character device descriptors. `cargo test -p usb` exercises the rings, bulk wrappers, USB and HID descriptors, and truncated or malformed input on the host.

### The swap boot

The swap boot gives the disk boot's root a second `virtio-blk` disk, `/dev/vdb`, of 768 MiB that a sparse file on the host holds, on a machine of 256 MiB, and a third, `/dev/vdc`, of 4 MiB, through QEMU's `blkdebug`, which fails every write to its pages 1 to 256 and every read of its pages 257 to 512 with `EIO`. A fourth, `/dev/vdd`, holds a third more than the memory, and QEMU lets it move 100 MiB in a second. `/etc/test-run` runs `/libexec/swap <case> /dev/vdb`, or `/dev/vdd` for `hog`, for each case, which is the test `swap::<case>`; `/libexec/swap` is `userspace/tests/cases/src/bin/swap.rs`, which `user::swap` also runs without arguments to check what holds while no area is on. Each case writes a version 1 swap header to the disk itself, or has util-linux's `mkswap` do it, turns the area on, and turns it off at the end, after turning off what a case that failed left on. Every page a case writes holds words that name the page and a seed, and every word of it is checked when it comes back.

`swap::touch` writes and reads back half again the memory of the machine in a child that then runs `/bin/sh`, and the slots it held must be free afterwards. `swap::fork` shares pages on swap with a child, which `SwapPss` halves, and writes beyond the memory in a parent and its child. `swap::advice` checks `MADV_PAGEOUT`, `MADV_DONTNEED`, `MADV_FREE`, `MADV_COLD` and `MADV_WILLNEED` of pages on swap, their pagemap entries, `Swap` and `SwapPss` of `smaps`, `VmSwap`, locked pages, which `MADV_PAGEOUT` refuses, and `MAP_DROPPABLE` pages, which go without a write. `swap::remap` moves, grows, shrinks, unmaps, protects and maps over pages on swap. `swap::lock` keeps locked pages in memory while others go. `swap::peek` reads and writes the pages on swap of another process with `process_vm_readv`, `process_vm_writev`, `/proc/<pid>/mem` and `PTRACE_PEEKDATA`, and finds them in the core dump of a process that a signal ends. `swap::off` runs `swapoff` while a process holds pages on the area, and prints how long that takes for half the memory as `bench swap_off_<pages>_pages`; `swap::racing_off` turns the area off and on again twenty times while a process writes, pushes out and checks its pages, and prints the longest a step of it took as `bench swap_racing_off_longest`. `swap::short` runs `swapoff` while the pages do not fit in memory, which fails with `ENOMEM` on Epitaph; Linux may kill the process that calls it, which it ends first when out of memory, and either is a pass as long as the area and the pages stay, and as long as three processes that keep mapping and writing a few pages meanwhile go on. `swap::priority` turns on a disk and a file of the ext4 root with priorities, checks that the higher takes pages first, that bad pages of the header stay unused, that a file which is open for writing can be one, and that writes to it, `fallocate`, a shorter length, a shared mapping to write, a store through one from before, another name and its removal are refused until `swapoff`. `swap::cgroup` limits `memory.swap.max` of a group. `swap::tools` has `mkswap`, `blkid`, `swapon --show` and procps's `free` make and report the area. `swap::model` makes 1500 random steps from seed 24301 on 64 MiB, writing, reading, pushing out, dropping, protecting, moving, forking and pressing, and checks every page against a model of what it should hold. `EPITAPH_SWAP_MODEL=<seed>[:<steps>]` runs it from another seed, and for longer with a longer deadline:

```sh
EPITAPH_SWAP_MODEL=7:100000 EPITAPH_TIMEOUT_SCALE=20 nix develop -c cargo xtask test swap::model --arch aarch64 --kernel both --release
```

`swap::small` gives a reclaim an area of 2048 pages, fewer than one look at an area goes through. `swap::reach` has the kernel itself read and write words on pages in swap: `clear_child_tid` at a thread's end, `CLONE_CHILD_SETTID`, futex words that `FUTEX_WAIT` and `FUTEX_CMP_REQUEUE` compare, and `/proc/<pid>/cmdline` and `environ` of a program whose arguments are in swap. `swap::limited` keeps a group at its `memory.max` with `memory.swap.max` at 0 while a process of another group needs swap to finish, which it must. `swap::full` has a process that nobody may end need a page of swap, and one of a file, while its group has all of `memory.swap.max` and more than `memory.max`: it waits without a signal, and goes on once `memory.max` is raised. `swap::small_blocks` makes one on a filesystem with blocks of 1 KiB, between the blocks of another file, which must be whole after swap has used it, and has one with a hole refused. `swap::on_loop` makes a swap file on ext4 on a loop device, which Epitaph refuses with `EINVAL` and Linux takes. `swap::failing` turns on an area on `/dev/vdc`: pages whose writes fail stay in memory and whole, slots of pages unmapped while their writes or reads fail come back, a page that cannot be read gives `EFAULT` to `process_vm_readv` and the others read well, and on Epitaph every slot and every charge of the group is free once the pages are gone; Linux frees the slots of its swap cache later. `swap::claim` brings 256 pages back read-only from swap and has one thread store to each while another drops each with `MADV_DONTNEED`, in the same order, 200 times over; every page ends with the store or with zeros. `swap::stress` runs three threads that write and check their own parts of a region a quarter larger than the memory, while they drop pieces of it with `MADV_DONTNEED` and `MADV_FREE` and a fourth pushes pieces out with `MADV_PAGEOUT` and `MADV_COLD`, in a process and in its forked child at once, and checks every word against what was written, or zero for a page dropped meanwhile. Each thread makes 10000 steps from seed 24301, or 2500 where the CPUs are emulated; `EPITAPH_SWAP_STRESS=<seed>[:<steps>]` runs it from another seed, or longer:

```sh
EPITAPH_SWAP_STRESS=7:200000 EPITAPH_TIMEOUT_SCALE=20 nix develop -c cargo xtask test swap::stress --arch aarch64 --kernel both --release
```

`swap::crowd` has a program take all memory and swap beside 200 others. Each of them has a heap of thousands of small mappings, every one under a page table of its own, runs 40 of 400 files that take a quarter of the memory together, and answers twice a second. The hog must end by itself and be the only one. The case prints when it ended, how long after swap was full, how long the answers took, the pages that went to swap and came back and the time the CPUs spent in the kernel, as `bench swap_crowd_<what>`. Where the CPUs are emulated, a filter has to name it.

`swap::streamed` has a program read through a mapped file of half the memory for eight seconds, while another holds all but a sixteenth of the swap. Both must live. Where the CPUs are emulated, the area of this case and the next two is as large as the memory and not the whole disk.

`swap::beside_idle` fills swap with memory that its program does not use again, and has another write and read a file of twice the memory that is left for eight seconds. Halfway the first takes an eighth of what is left as well, bit by bit. Both must live. Linux ends the first at times, and the case is skipped then.

`swap::crowded_files` has one program take memory and swap until files have little more than an eighth of the memory left and then stand still for eight seconds, while four others read all of a mapped file, over and over, that is a quarter larger than what is left. All of them must live, and every page must hold what the file does. It prints how often the file was read meanwhile.

`swap::crowd_beside_server` does what `swap::crowd` does while 4 MiB of changed pages are on their way to a FUSE server that never answers. The hog must end as well, and the server must live. It prints the same as `bench swap_crowd_beside_server_<what>`.

`swap::crowded_group` does what `swap::crowd` does in a control group with a limit of 32 MiB and 4 MiB of swap, half of the limit in files that 30 processes run. The hog must end by itself. It prints when, and how long after the group's swap was full, as `bench swap_crowded_group_<what>`.

`swap::killed` kills 256 processes whose robust lists are in swap, a few at a time while another takes all memory and most of the swap, and expects the kernel to mark the futexes that they held.

`swap::low` has a program take all memory and a small swap area while another looks at all of its mapped file twice a second. That file must go before what `memory.low` keeps for a third group, which read its own file once. On Linux it turns the multi-generational LRU off meanwhile, which takes from a group within its `memory.low` while others still have memory to give.

`swap::hog` has a program take all memory and the whole of `/dev/vdd` while twenty small ones answer ten times a second, each with memory and a part of a file that it uses each time and five times as much that lies idle. The hog must end by itself, and none of the others may. Fewer than a tenth of the pages that went to swap may come back, as those in use must not go there. A process whose own memory is locked reads a mapped file ten times a second and may wait for a quarter of its pages at most, as those in use must stay. The kernel's log must name the hog as Linux does. The case prints when the hog ended, how long the answers took, how late a locked process woke that has the kernel allocate, the pages that went to swap and came back, the time the CPUs spent in the kernel and the median of `MemAvailable`, as `bench swap_hog_<what>`.

`swap::timings` runs only when a filter names it, with `cargo xtask bench swap::timings`: it prints the time a program takes that writes and reads back half again and three times the memory, the longest that 256 KiB of that took, the pages it wrote to and read from swap, the time of a fault on a page in swap, with `page-cluster` at 0, and how fast pages in swap read in order, with `page-cluster` at 0 and 3. The NixOS `server` boot has a 32 MiB swap file in its `swapDevices`, which systemd makes and turns on: `server::swap` checks it with `swapon` and `free`.

### The kexec boot

The kexec boot has no firmware between its six kernels. Linux does not run it: its `aarch64` machine has no UEFI, without which Linux cannot keep the tables of the GIC's message interrupts out of the next kernel's memory. That one warns of corrupted memory. Beside the virtio-blk root the machine has a blank disk on virtio-scsi, NVMe, SATA and USB each, of 15 to 18 MiB, which tells them apart, and a virtio, e1000e, igb and USB network card, each on a user network of its own that reaches nothing else. xtask puts the kernels, the initramfs and the service manager into `/etc`, and `init=/libexec/kexec` makes `userspace/tests/disk/src/kexec.rs` the first process, which counts the starts with `kexec=<n>` on the command line. Where Apple's hypervisor runs the other machines this one is emulated, as QEMU 11.1 does not give a CPU that was turned off and on again its new registers there.

Each start records the memory, CPUs, disks, cards and firmware it finds, leaves a 3 MiB file it made durable, and loads the next kernel. The first start also tries damaged files and a load that keeps programs under a kernel without its note on them, which must be refused and leave alone what is loaded, and one with the note, which must not. The log must say that the kernel in the file does not take programs. The second loads the next kernel twice with an initramfs of 30 MiB while the free memory is single pages all over the 3 GiB of the machine. The pages between them are in use, so the kernel that starts and its initramfs are in single pages, too. These two, the fourth and the fifth then read and write every disk with `O_DIRECT`, ask the gateway for its address on every card and write files to the root, and call `reboot` half a second later in the midst of it, with the root never unmounted. The third is the same kernel linked again with its functions in another order, and its first process becomes the service manager, one service of which runs `systemctl kexec`. That kernel has the feature `handover`, with which `epitaph.handover=nothing` has it leave a record of no program, as this machine has much that would stand in the way. The fourth and the fifth start are of the same kernel, loaded to keep programs, so each takes its free memory from the bitmap of the one before and reads the record. The sixth is of the first kernel, without a record, and starts the test runner, whose tests look at what is left:

| Test | What must hold |
| --- | --- |
| `kexec::starts` | Each start ran the kernel it should have, and the fourth and the fifth say that they read a record. |
| `kexec::memory` | The second and the sixth start, of the same kernel, have the same `MemTotal`, and so have the fourth and the fifth. The others differ from the second by no more than 4 MiB. A quarter of the free memory keeps a pattern for a second, so no device writes to it for an earlier kernel. |
| `kexec::devices` | No start logs that a PCI function may still write to memory before its drivers run, or that a driver finds its device at work. [boot.md](boot.md) says what that check covers. |
| `kexec::cpus` | Every start has all CPUs, and a thread runs on each. On `x86_64` an NMI that the host sends comes in on the last start. |
| `kexec::disks` | Every start has every disk, and each holds the pattern that the first wrote to it. |
| `kexec::cards` | Every start has every card, and the gateway answers on each. |
| `kexec::firmware` | Every start reads the same SMBIOS table and, through the firmware's runtime services, the same variables. |
| `kexec::files` | The files of all starts are whole, and so are 32 MiB that the fourth wrote just before the call and never synced. The fourth and the fifth start went on with the root's filesystem as the kernel before left it, though the fourth was writing to it; the fifth got a deleted file with it that a program had open. The second and the sixth had to replay the journal. |
| `kexec::fsck` | `e2fsck -fn` finds the root clean. |
| `kexec::damage` | On a machine of its own, where `epitaph.handover=damaged` has the second kernel change a bit of the bitmap that it leaves, the third fails with the reason before it takes any memory, and resets the machine though there is no `panic=`. |
| `kexec::program` | On a machine of its own with 1 GiB, a static program that is the first process goes on under ten kernels of two builds in turn, and then with as much memory in use as the kernel allows. |
| `kexec::family` | On a machine of its own, more than thirty processes, some with several threads, go on under six kernels of two builds in turn. |
| `kexec::disks_again` | On a machine of its own, filesystems on five disks and partitions have the same names, numbers and files under two more kernels, which find the disks changed. `e2fsck -fn` finds each clean at the end. |
| `kexec::pipeline` | On a machine of its own, processes with pipes, eventfds, timers and signalfds between them go on under six kernels of two builds in turn. |
| `kexec::event_loop` | On a machine of its own, processes that wait at epolls, one of them the server of eight others, go on under six kernels of two builds in turn. |
| `kexec::timers` | On a machine of its own, a program with timers of `timer_create` on every clock goes on under four kernels of two builds in turn. |
| `kexec::pidfds` | On a machine of its own, a program with pidfds of what lives, has ended and is gone goes on under four kernels of two builds in turn. |
| `kexec::sockets` | On a machine of its own, processes with UNIX sockets between them, among them a server and its clients, go on under six kernels of two builds in turn. |
| `kexec::memory_files` | On a machine of its own, the files of an initramfs go on under six kernels, whose first processes write to them. |
| `kexec::mounts` | On a machine of its own, the mounts of five kinds of filesystem, 16 programs in odd places of them and three autofs with those who wait there go on under six kernels of two builds in turn. |
| `kexec::network` | On a machine of its own, processes with connections, listeners, tunnels and other sockets of TCP, UDP and ICMP go on under six kernels of two builds in turn, and one of those kernels gives up 300 starts first, or 100 on emulated CPUs. |
| `kexec::opened` | On a machine of its own, 84 programs go on with their open files, FIFOs, requests of `io_submit`, terminals, sockets with a path, mapped files, locks, leases, watches, places in the log, objects of System V IPC, message queues and Landlock domains under six kernels of two builds in turn. |
| `kexec::swap` | On a machine of its own, programs go on with pages in three swap areas, one of them on a slow disk, under six kernels of two builds in turn, and one never stops to send pages out and to bring them back. |
| `kexec::volume` | On a machine of its own, five programs go on with files of a FAT volume under six kernels of two builds in turn. |
| `kexec::groups` | On a machine of its own, control groups with limits of each kind go on under six kernels of two builds in turn, with those in them and whoever waits for news of them. |
| `kexec::interfaces` | On a machine of its own, `lo` and the cards go on under six kernels with all that somebody set of them, the queues that they send by, their addresses, and the routes, rules, nexthop objects and neighbors by them. A bridge with a spanning tree, a VLAN, a macvlan and a dummy carry frames right after each start. |
| `kexec::far_end` | On a machine of its own, connections with another machine, by the cable of a card that loses segments, go on under six kernels. |
| `kexec::filter` | On a machine of its own, a packet filter with rules and sets of many kinds and the connections that it tracks go on under seven kernels, while another machine sends what it drops. |
| `kexec::bpf` | On a machine of its own, BPF maps and the programs of control groups go on under six kernels of two builds in turn, with what they count and what they forbid. |
| `kexec::confined` | On a machine of its own, twelve programs go on with their keys and filters of `seccomp` under six kernels of two builds in turn. |
| `kexec::namespaces` | On a machine of its own, twenty-two programs go on in user, UTS, mount, network and time namespaces of their own under six kernels of two builds in turn. |
| `kexec::pids` | On a machine of its own, seven programs go on with PID namespaces of their own under six kernels of two builds in turn. |
| `kexec::networks` | On a machine of its own, programs with network namespaces of their own, two of which have the same addresses and ports, go on under six kernels of two builds in turn, and so do namespaces that only the first process or a socket keeps. |
| `kexec::wireguard` | On a machine of its own, two network namespaces that reach each other only through a WireGuard tunnel go on under six kernels of two builds in turn, and no message is sealed with a counter that was used. |
| `kexec::overlays` | On a machine of its own, fifteen programs go on with files of overlays, some copied while they were open, under six kernels of two builds in turn, one of which first cannot start as a copy waits for the disk. |
| `kexec::container` | On a machine of its own, a container of `crun` goes on under six kernels of two builds in turn, one of which starts while it is paused. |
| `kexec::tailnet` | On a machine of its own, Headscale and two daemons of Tailscale, one with a TUN interface and one with a network stack in its own memory, go on under six kernels of two builds in turn, with connections through the tunnel in both directions. |
| `kexec::units` | On a machine of its own, the units of Epitaph's service manager go on under five kernels that `epitaph-next-kernel` starts, and those that cannot are back after each. The last one is on trial. |
| `kexec::secrets` | On a machine of its own, the host finds what a kernel has to keep secret in the machine's memory just before the next kernel starts, and nothing of it once that one runs. |

The program of `kexec::program` is `userspace/tests/disk/src/goes_on.rs`. The first kernel starts it from the disk, and it has another one start, with itself in the initramfs. From there on its call of `reboot` returns 0 under each next kernel. Every second one has the feature `handover`, with which the notes on frames, the marks of mappings and the vDSO have another layout, and the functions of the kernel other addresses. It looks for 64 MiB of a pattern, its heap, a page of its data that nobody touched before and one that it changed, its signal handlers, a signal with a value that waits while it is blocked, `ITIMER_REAL` and `ITIMER_PROF`, the vector registers and how they round, on `x86_64` a base of `GS` that lies in the kernel's half, a value of the thread, the settings, the size and the session of the terminal, and `CLOCK_MONOTONIC`, from the vDSO and from the call, without a step back. A child that enters a time namespace and leaves it again has to get the clock of where it is from the vDSO. The wall clock must be as far from it as before. The program steers the clock with `adjtimex` and `adjtime` before it leaves the first kernel, and under each next one the clock has to have gained as much as it says, beside `CLOCK_MONOTONIC_RAW`, which nothing steers. A time zone, told with `settimeofday`, must not move the clock under any of them. What `/proc` has on its mappings and their marks, credentials, signal masks, limits, start time and terminal must be the same, as well as the boot id and the host name. `MemTotal` must be that of the last kernel of the same build. Some values under `/proc/sys`, one of each sort, must be as the program wrote them under the first kernel, and so must the keymap, the repeat rate, the front console and all that a virtual console has of its own (`userspace/tests/disk/src/consoles.rs`). With a tree of mounts that only a descriptor leads to, or a setting changed that the next kernel does not list, the call must fail with `EBUSY` and change nothing. At last it fills the memory of the machine and calls `reboot`, which must fail with `ENOMEM` as long as the kernel has none to write the record, while the program gives back 64 KiB at a time. The kernel after that one has the option `epitaph.handover=tight`, with which it leaves the next one no free page more than it counted as enough. A kernel with that option and the feature `handover` also holds all other memory while it makes the programs, so that they have to do with what was counted for them, without what is there for the kernel and its devices. Under each kernel with the feature `handover`, this program and the next one also look in the log whether the thread that made the programs took more memory than was counted for them. Only such a kernel keeps that count, and it leaves out what other threads and interrupts take meanwhile, such as those that still look for disks, and the pages of a disk that the thread reads to find files: they are in the cache of the disk, from which they go when memory is short.

The first process of `kexec::family` is `userspace/tests/disk/src/family.rs`. Its children wait in one kind of call each for as long as the test runs: a futex without a timeout and with a long one, `read` of the terminal, `pause`, `rt_sigtimedwait`, `wait4` and `clone` with `CLONE_VFORK`. Others lead a session, share their descriptors and umask, lost their parent, or have two threads that `SIGSTOP` stopped. One has ended, and nobody waits for it until the end. Under each kernel five more begin to wait for as long as the next one took to start so far, and some more, by a futex, `nanosleep`, `clock_nanosleep` until a time, `ppoll` and `rt_sigtimedwait`, and each must end after that time by the clock that runs on, not sooner, and not later than if its call had begun anew. Five never wait for long: one computes and compares its registers, the threads of one take turns, and the others start children and threads without a pause. A parent and its child store to some of the pages that they had together at `fork`, others under each kernel, and none may see what the other stored. In every second turn a thread of another process calls `reboot`. What `/proc` has on each process must stay the same.

The first process of `kexec::pipeline` is `userspace/tests/disk/src/pipeline.rs`. Three programs pass a stream of random bytes through two pipes, one of them of a single page, and the last compares all of it. Each of 18 others waits in one call at a pipe, an eventfd, a timer that is off or a signalfd, and what it waits for comes only under the last kernel: a writer or a reader, the end of the other side, a signal, or a timer that is set. A pipe or an eventfd that is not connected with its waiters leaves one of them asleep. Three wait for a timer that runs out under each next kernel. The first process has pipes that are part full, full at 1 MiB, ended and broken, one that it opened again under `/proc/<pid>/fd`, an eventfd that counts down, and timers that ran out, repeat, and are canceled by a change of the clock. It looks at them under each kernel, and that no two of all pipes and eventfds have the same number.

The first process of `kexec::event_loop` is `userspace/tests/disk/src/event_loop.rs`. A server hears of the requests of eight clients by an epoll, of half of them by their edges, and each client waits for its answer before it asks again. Each of 13 others waits in `epoll_wait` or `poll` at an epoll, or in `io_getevents`, for an event that comes only under the last kernel: at a pipe with each kind of `EPOLL` flags, the end of a pipe, an epoll in an epoll in an epoll, a timer that is off, a listener of TCP, a signalfd, and one of 60000 descriptors, which are more than a section of the record has room for. Four have a timeout or a timer that runs out under each next kernel. The epoll of the first process has a file for each state: ready, told of by its edge, turned off by `EPOLLONESHOT`, and one whose first descriptor is closed and names another file. Under each kernel it has to tell of the same ones, to hear of new events of each, and to refuse a circle.

The first process of `kexec::timers` is `userspace/tests/disk/src/timers.rs`. Eight of its timers have a period, of which one has its signal ignored and one tells a thread, and each signal has to tell of exactly the periods that passed by its clock, no matter how many of them passed while the machine stood still. Others run out long after the last kernel, by an absolute or a relative time, on the CPU time of a thread, or without telling anyone, and have to have as much time left as their clock says. Three processes wait for a timer that runs out under the next kernel, in `rt_sigtimedwait`, at a signalfd and with a handler. Under the last one the wall clock is set, which may move only the timer with a time on it.

The first process of `kexec::pidfds` is `userspace/tests/disk/src/pidfds.rs`. It has pidfds of itself, a child, one of its threads, a zombie, and of children and a thread that are gone, one of them killed and one with a core dump. Under each kernel each has to have the same inode number, flags and text under `/proc`, the same answer to `PIDFD_GET_INFO` and to a signal, and the same events. Another process with the number of one that is gone must not come to be named by its pidfd. Three processes wait at a pidfd, in `poll`, `epoll_wait` and `waitid`, for an end that comes only under the last kernel. There a child from `CLONE_PIDFD_AUTOKILL` has to be killed by the close of its pidfd.

The first process of `kexec::sockets` is `userspace/tests/disk/src/sockets.rs`. Two clients connect to a server, ask and read its answer until the end, over and over, while another two pairs send packets back and forth and give pipes away. Nineteen processes wait in a call at a socket that is a stream or for datagrams or packets, to receive, to send into a full one, to accept or to connect, in the call itself, in `poll` or in `epoll_wait`, for what the first process does only under the last kernel. Two more have `SO_RCVTIMEO` and `SO_SNDTIMEO` run out under each kernel, at the time that the first call set. The first process has sockets that it leaves alone, and each has to say the same under each kernel: its file, names, options, events, and how many bytes wait. Under the last one it reads what they have: streams of which a part was read, one longer than a message, files on their way, among them a socket in its own queue and one that is open nowhere else, the credentials, pidfd and time of a datagram whose sender is gone, and connections that nobody accepted, one of a client that is gone. With a socket within a Landlock domain that has a rule on the directory of a process, or a group of `fanotify` on its way through a socket, the call of `reboot` must fail with `EBUSY`.

`userspace/tests/disk/src/disks_again.rs` is the first process of `kexec::disks_again`, whose kernels mount the root themselves and leave each other a record without programs. The second changes what a start would find: xtask makes the SCSI disk larger from outside, and takes the USB stick and puts it back while its name is in use; the partitions of the NVMe disk get their numbers in the reverse order; the SATA disk is read-only by `BLKROSET`, and its table gives the mounted partition more room; so is a partition of the NVMe disk that nobody mounted, and the SCSI disk is read less far ahead. The command line has `ro`, with which the root must be mounted, and go on. Each kernel writes files there and syncs none. The second one also tries what must be refused, with the reason in the log: a table without the partition, one where it starts elsewhere or is shorter, and a copy of the stick on another disk.

The program of `kexec::memory_files` is `userspace/tests/disk/src/files_stay.rs`. Each kernel starts it anew as the first process, as `epitaph.handover=nothing` has a kernel leave its files and no program. It writes down what it sees of every file, and the next one compares: names, inode numbers, modes, owners, links, sizes, blocks, times, among them that of birth, and a sum of the bytes. There are 300 small files, one of 8 MiB with two names and an extended attribute, one of 1 TiB with three pages, a symbolic link, a FIFO, a device, and names that are no text. Each kernel's program also deletes, renames, appends to and makes some, and looks whether `Shmem` in `/proc/meminfo` counts each page once. A file that the first one deleted would be there again if a kernel had unpacked its initramfs.

The first process of `kexec::mounts` is `userspace/tests/disk/src/mounts_stay.rs`. The first kernel starts it from the disk, whose ext4 filesystem stays the root. It mounts `proc`, `sysfs`, `cgroup2`, `devpts`, what else a machine has below `/sys` and `/dev`, some tmpfs, a ramfs and that disk once more, with binds that are shared, a slave, read-only, unbindable, of a part of a filesystem, or below another mount. Its children wait in a directory that is removed, on a tmpfs and on the disk, in a mount that `umount -l` took away, in one below another, with a root of their own and outside of it, in `/sys`, `/dev/pts`, `/proc` and in the directories of a process there and of one that has ended. One runs from the disk, one from a file that is removed, one maps files of which it looks at two more pages under each kernel, one has changed the owners, modes and marks of firmware variables, and one has `/dev/tty` and `/dev/console` open. Each looks whether its directory, its root, their mounts and names are the same. The first process compares `mountinfo`, `mounts`, `maps`, `cwd`, `root` and `exe` of all of them, `statx` and `statfs` of every mount, and every node in `/dev`. Then it uses the mounts: files of all kernels before are there, a new mount appears in the copy and the slave, has a number that none had before and a device number for itself, one in the slave stays there, and a mount for reading and a filesystem that is full refuse a write. It is also the daemon of three autofs (`userspace/tests/disk/src/automounts.rs`). Under each kernel five processes wait there for the next one: for a name that the daemon has read of, for one whose request is still in the pipe, for a mount that will be denied, for an idle mount to go, and for that mount to be there again. The daemon answers them all under the next kernel by the tokens that it had, reads of nobody twice, and finds the names, their attributes, the timeouts, for whom it mounted something last, a mount that is idle by the time that it had before the start, the rest of a directory that it had half read and `/dev/autofs` as they were. The one whose daemon is gone still has none. At the end `vhangup` ends the files of the terminal but not those of `/dev/console`, and the disk can be unmounted, so no kernel lost count of who uses it, and `e2fsck -fn` finds it clean.

The first process of `kexec::network` is `userspace/tests/disk/src/network.rs`. It has a new socket of each family with many options, one with a port, one with an address and no port, a listener that was shut down, listeners of IPv4, of IPv6, of both and of one each at the same port, and five that share a port. Four sockets of UDP are a new one, one with many options, one for IPv6 and IPv4, and one with a peer. Two raw sockets and one for echo requests are there as well. Under each kernel every option that `getsockopt` knows, the address, the inode with its owner and the line in `/proc/net/tcp` or its like must be as before, nobody else may bind the ports, each listener takes a connection and sends bytes both ways, and each of the five gets some of 150. Those that did nothing listen or connect under the last kernel.

Before each start it makes connections in one state each, in `streams.rs` beside it, and has them go on under the next kernel: both ends wrote until there was no room, over IPv4 and IPv6; clients that nobody accepted have sent something; one end has sent its end and the other has read nothing; one is closed with bytes on their way; both are closed; one was reset and its program has not heard of it; an urgent byte waits among others; one still connects, as the listener has no room; bytes wait in a UNIX socket beside all these; an epoll has told of some, by the level or the edge, whose bytes are read or not, and waits for room in the full queue of another; one end has a filter that keeps long segments from it until the filter is gone; and 40 do nothing. Every byte has to come, once and in order, and the errors as they would have come without a start.

So do sockets of UDP, in `datagrams.rs`. Datagrams of 0 to 40,000 bytes wait in one of each family. One tells the time, the addresses, the marks and all else of a datagram that programs can ask for, one how many it had no room for, and one the length of several that came as one. One is in a multicast group, in another for a single source, and in none of a third. One was told twice that nobody has the port it sends to, and one when its datagrams left. Five share a port and take turns, and each of 60 peers has to reach the same one as before. Of five at another port one has a peer, and the last of them gets what everybody else sends. Two have each other as peers, one is shut down, and an epoll watches one by level and one by edge. Two have a filter that lets some datagrams through and a part of each, and only the one that is not locked can lose it. Raw sockets and those for echo requests, in `raw_sockets.rs`, have replies and other datagrams that wait, over both families: two share the number of their requests, one has a filter for types, one has the kernel see to its checksums, and one reads what a socket of UDP gets. Packet sockets at `lo`, in `packet_sockets.rs`, have frames that wait, with and without the header of the link, their times, lengths and offloads, a filter that is locked or not, a count of frames that had no room, requests for all frames of the interface, and frames with a mark and a priority. One of them and a netlink socket have every other option of `SOL_SOCKET`. A process waits in `recv` at one. Netlink sockets, in `netlink_sockets.rs`, have a message on an address, an event of a device and messages of a program that is gone. One has a peer, one a filter, and one had no room for some messages. A process waits in `recv` at another. One that is in the middle of a list has the call of `reboot` fail. One socket of each kind, and both ends of a connection, have an empty attribute and one of 60,000 bytes. Four processes wait at other sockets in `recv`, `poll` or `epoll_wait` for a datagram that comes under the last kernel, one in `recv` with a timeout, and two ask and answer without an end, which a single lost datagram would stop.

And so do TUN devices, in `tunnels.rs`. The test is the far end of each tunnel: it sends a packet back with its addresses in each other's place, which gets it to a listener of the same machine. Packets of 28 to 1,500 bytes wait in one device and have to come once each and in their order. One has a queue of five packets, which is full. One has a header of virtio of 12 bytes, offloads and an MTU of 1,280 bytes, and a packet of a TCP connection waits in it that is longer than two MTUs. One has three queues, one of which rests, and two descriptors for the first. One has an owner and lasts without a program, and one has frames of Ethernet, one of them in a VLAN. A router of IGMPv2 at one device hears of a group that is left or joined later in its own version, and one of IGMPv3 at another hears twice of a group that was left just before the start. One opening has only chosen the number of its device, and the device of another is deleted. An epoll watches one by level, and two by edge. A process waits in `read` for as long as the test runs, at an opening that the first process has as well. Another one passes on the packets of a stream that never stops, as a VPN does.

Four processes wait in `accept` or `poll` at a listener all the while, and somebody connects to them only under the last kernel. Five wait at a connection: in `read`, for its end, for the second half of a `recv` with `MSG_WAITALL`, in `poll`, and in a `write` of 12 MiB. One waits in `accept` with a timeout, which runs out under each next one. Two never stop: a client sends random bytes over one connection after another to a server that sends them back, and none may fail. Neither do three connections that last for the whole test: two carry an endless stream that the reader checks, over IPv4 and IPv6, with short rests at either end so that the queues are full at times and empty at others, and one carries a question and its answer in turn. Two more close something over and over: a socket with an abstract name, which the next one takes, and the last writer of a pipe, whose reader finds the end. Both have to be closed at once, also while a start looks at what programs have open and gives up. With a socket of UDP that has a part of a datagram, `reboot` must fail with `EBUSY`. The third kernel has the option `epitaph.handover=refuses:300`, with which it gives up its first 300 starts once it has written down all, or 40 where the CPUs are emulated. These come at random moments of what all of them do, 20 of them with the connections of one state each, and all must be as before after them.

The first process of `kexec::opened` is `userspace/tests/disk/src/opened_stay.rs`. Most of its children are there twice, with files on the disk and in memory, and eleven a third time, with files of an overlay that has the disk below and memory above. One writes under each kernel to a file with a name, to a deleted one and to one of `O_TMPFILE`, which gets its name at the end, reads each line that it wrote as the next one of another descriptor, and tries to run a program that is open for writing. One reads a directory of 1,000 names in 7 parts and finds each name once. One has locks of `flock`, `F_SETLK` and `F_OFD_SETLK`, asks who has each byte, and lets two others in that waited since before the kernel began; one does the same with a lease, whose signal it finds waiting. One sends itself a file with locks and one with a lease, which nobody else has open, and receives them under the next kernel. One has a FIFO with two names, which others open under each kernel and find what was written under the last, one FIFO that is deleted, and readers that no writer has come to or whose writer has gone; one has children that wait in `open` for the other side of a FIFO, and in `read` for its bytes. One has clients find its UNIX sockets by their paths, one of which it has renamed and one it has removed and bound another socket to, and takes datagrams from one with a path. One reads what `inotify` heard before the last kernel ended, with renames whose cookies no later one may have, and hears of what it does since; it also has a watch on a deleted file that it closes. Another one has a queue that ran over, and a child that waits in `read` for an event, and one has 3,000 watches. Six have files open that the kernel writes as they are read: one reads some bytes of `/proc/self/limits` and its like under each kernel, which has to be the text from before the first, one does so with a table of 2,000 mappings, one asks `poll` for news of its mounts and of the domain name, one sets things through them, one looks into its own memory and into that of a process that has started another program, and one has files and directories about a process that has ended, and a file of a control group that is removed. Four read the log: one finds a gap in no number and one kernel after what programs said under the last, one has a child wait in `read` for a message of the next kernel, one is in the middle of a line of `/proc/kmsg`, and one asks `syslog` for what it did not clear. One stores to every seventh page of a shared mapping right before each kernel starts, without `msync`, and finds that in another mapping and by `read` afterwards. It has a private mapping of the same file, and a shared one of a file without a name. One has files that only a mapping keeps open: nobody takes the lock on the first or runs the second, and `mprotect` allows stores to the third alone. One stores to a file of `memfd_create` that has been sealed against that since it was mapped, and one looks with `mincore` for the pages of a file that it locked. Four have contexts of `io_setup`. One takes events out of a ring that it moved, which were there before the kernel began, and sees requests end that waited since then: one with an eventfd, one whose thread has ended, one whose file it closed, and one that it calls off. One has unmapped its ring, and its request still signals an eventfd. One has threads that wait in `io_getevents` for a pipe and for a signal, and one never stops to write and to read 256 KiB with `O_DIRECT` and without, and compares. Nine have pseudo-terminals: one types half a line of which it erases a letter under the next kernel, before its child gets the line, one has children asleep in `poll` at both ends and an `EPOLLET` watch of each, one has a child in the middle of writing 100,000 bytes and one that waits for its fourth letter, one holds output back and lets it go, one has a master in packet mode that hears of a flush from before, one has terminals that hung up, that everybody left or that nobody opened, one leads a session with a background group that `SIGTTIN` stopped, which reads once it is in the foreground, one has terminals in a `devpts` of its own with free numbers between them, an owner that `chown` set and a limit, and one has one whose `devpts` is unmounted. Eight have objects of System V. One attaches a segment twice, one that `IPC_RMID` has marked, and one that nobody has attached in between. One has children asleep in `semop` for a semaphore to rise and for one to be zero, one in `semtimedop`, and one that is killed under each kernel, after which a semaphore has what `SEM_UNDO` promised. One has a semaphore that is zero for no longer than a call, over and over, which each time has to let go the eight who wait for that, and a child whose `semtimedop` runs out again and again. One has three children at one semaphore, who have to go on in the order in which they came. One removes a set and two queues that somebody waits for, and has signals reach those who wait at another set, one of whom `SIGSTOP` had stopped under the last kernel: the calls have to fail with `EIDRM` and with `EINTR`. One has a process of two threads that share what `SEM_UNDO` promised, and lets one of them end first. One has a child that waits for a message of one kind behind others, and one that waits for room in a full queue. One moves with `setns` between three IPC namespaces with other objects under the same keys and other limits, one of which only a mount keeps, and has a segment of a fourth that nothing but its mapping keeps. Four have message queues of POSIX. One takes the messages of a queue by their priorities, and tells one that lost its name from another one of that name. One has children asleep in `mq_timedreceive`, in `mq_timedsend` on a full queue with a time, and in `poll`, and an `EPOLLET` watch. One hears by `mq_notify` of the first message in a queue, and not of one after it has closed the queue. One moves between two IPC namespaces with other queues of one name, one of which has a mount. One makes calls of Epitaph's own, and one has set a translator, under which a program of the other architecture starts. Four are confined by Landlock. Three of them, on the disk, in memory and on an overlay, may read one directory, which has another name than when the rule was made, list one that is deleted, write to one file, which they also reach by a second name, and bind one port. They try that and what they may not under each kernel, also with files that have lost their names, the size of a terminal, and `ftruncate` of a file that they opened within their limits and of one from before. They take a second layer on themselves under the third kernel. The last has a thread within a domain and one in a domain within that, which reach the sockets with abstract names of their own domains and none outside, and cannot signal the first process. The others share a position with a child, have devices open, one of them under a number above their limit, places from `O_PATH` and `open_tree`, terminals that signal them, a group or nobody, files whose signals go to a thread, a process or a group that is gone, and 900 files with a lock each. The first process compares the links in `/proc/<pid>/fd`, `fdinfo`, `/proc/locks` and `/proc/sysvipc`, and what `stat` says of the queues in `/dev/mqueue`, whose directory has another owner and mode than a new one. At the end no lock is left, the disk can be unmounted, and `e2fsck -fn` finds it clean.

The first process of `kexec::swap` is `userspace/tests/disk/src/swap_stays.rs`. It has swap on a partition, on a whole disk that moves 16 MiB in a second, both with the same priority, and in a file, which gets what they have no room for. `BLKROSET` protects the slow disk once it is on. Five programs have a pattern in memory of which each page differs, and `MADV_PAGEOUT` sends it to swap. One writes to pages that it has had from before `fork`, which another one and the first process still have as they were, and one is in a group with less memory than its pattern takes. Four threads change random pages, send them out and read others all the while, so reads and writes of the slow disk are under way as a kernel starts. Under each kernel `/proc/swaps` has the same areas at the same places with the same priorities, each program finds its whole pattern, and the group has as much in swap as before, but for what was in memory too. The fourth kernel starts with `epitaph.handover=tight`. Before the first one, somebody writes to the label of an area by its whole disk: `reboot` fails with `EBUSY`, the log says why, and all go on. At the end `swapoff` brings every page of the three areas back, and `e2fsck -fn` finds the root clean. `ktest::programs::pages_in_swap_come_back` does the same with one area on a disk in memory, with an entry that no address space of the record has, and with every request for memory failing once.

The first process of `kexec::volume` is `userspace/tests/disk/src/volume_stays.rs`. It mounts a FAT volume with options at `/boot`. One child appends to a file with a long name and reads each line from a descriptor that it got by the name in capitals, one is in a directory of the volume, one reads a directory of 200 names in parts, one has a lock that keeps others out, and one runs from the volume. The first process makes, renames and removes files, and syncs none. It compares `mountinfo`, `maps`, `fdinfo`, the links in `/proc` and what `stat` says of the files behind them. While a removed file is open, `reboot` must fail with `EBUSY`. At the end the volume can be unmounted, a new mount for reading has the same files, and `fsck.fat -n` finds nothing. `cargo test -p fat` has the machine lose power after each write that brings a volume to rest and each that marks it as in use again.

The first process of `kexec::groups` is `userspace/tests/disk/src/groups_stay.rs`. One group has another value than a new one in each file that takes one, and a program that may fork three times more finds out whether it may. One is frozen the whole time, one has two programs that compute in 5 ms of each 100, of which a trigger of the group and one of the machine tell, and one has all the memory that it may have, none of which can go. One pays for the memory of a program that moved to another one, and one is removed and has a program that nobody waited for. Who is in the last one changes before one kernel ends or after the next one starts, for `poll`, `inotify` and a process that waits. The first process compares what each file of each group says before and after each start, and its inode, owner and mode. One is in a control group namespace on a hierarchy with `nsdelegate`, sees and makes its groups by a mount of its own there, and may neither set anything of the group that the namespace begins at nor leave it by a file that it has open. Three such namespaces begin at groups that are removed: one has somebody in it, one is kept by nothing but an open file, and one by a mount of its file. Whoever enters them sees the same path under each kernel. At the end nobody pays for anything any more.

The first process of `kexec::interfaces` is `userspace/tests/disk/src/interfaces.rs`. It gives a card another name, hardware address, MTU, alias, group and queue length, and has two trade their names. It changes settings of one card, of all and of new ones, and brings three up, one of them without IPv6. Two get addresses, among them one with another end, one with a label and one that random addresses stand for, and routes by one gateway and by several, by nexthop objects, with metrics, with an end and in a table of their own, which rules choose. Neighbors are set, and others answered for. `lo` gets a token bucket with bands in it, two cards get an `fq` and an `fq_codel` with options of their own, a bridge gets bands and a VLAN a token bucket, and one card a limit of the bytes on their way, before `net.core.default_qdisc` names another discipline than the cards have. What those that somebody set counted has to go on. Under each kernel all that netlink says of the interfaces and of these, and all files under `/proc/sys/net/*/conf`, have to be as before, but for counters, whether a card has found its link, and the seconds that something still lasts, which run on. Then it changes something for the next one: a card goes down or comes up, one that is down keeps its queues or loses them, an address takes the place of another, and a nexthop object gets the number after the last one.

The same process has a bridge with a spanning tree, whose three ports are tunnels that it holds open, a dummy, and a VLAN and a macvlan on a fourth tunnel. The bridge waits 15 seconds before a new port forwards, so a ping through it passes right after a start only if its ports go on as they were. A frame for a station that the bridge has learned, and one for a station that an administrator put in, may leave by the port of that station alone, and the age of the learned one runs on. The bridge has to send its hellos as well, and the change in its tree that new ports are has to end when it would have without a start. One of the kernels gives up its first start once it has written down all, after which the bridge has to pass the same.

The first process of `kexec::far_end` is `userspace/tests/disk/src/far_end.rs`. The other machine is a part of xtask, `far_end.rs` beside the other tests, with the TCP of `crates/net` at the end of a `stream` network of QEMU. It sends back what it gets, loses one of 50 segments either way, and all to the machine from 150 ms after its last frame, as on a cable while no kernel listens. Five processes send all the while over connections by IPv4, by IPv6 and between addresses of the link, two of which the other machine opened. All five may wait at once for what they sent, so another process sends a datagram every 50 ms, and a silence means that no kernel runs. If one of the five does not go on, both ends of all five say what is on its way, which timer runs and how often it went off. As each kernel starts the next, three connections are full both ways, three were never used, and the other machine asks for the last answer of three that are closed. After it, the other machine connects to a listener that was bound to the card before the first start. A macvlan or a VLAN with a hardware address of its own stands on the card during each start, one at a time, and has to get what the other machine sends to that address, which the card takes only if the kernel asks for it. It looks at each frame, and the test fails if the machine resets a connection, says that something is out of reach, or sends to a connection that is none.

The first process of `kexec::filter` is `userspace/tests/disk/src/filter_stays.rs`, and the rules and sets are in files under `filter` beside it. The other machine is `flood.rs` of xtask. Every 4 ms, for as long as the test runs, it sends a round of UDP datagrams and segments that open connections of TCP, by IPv4 and IPv6: to a port that a rule drops, to one that a set with ranges drops, to one that no rule accepts, to one that a chain of `netdev` drops, to one that is open, and to two machines behind this one, to only one of which it may pass something on. What this one passes on has the number of its round, so the other machine knows how far it is: with 8 rounds on their way, the next waits until one is through, or for 100 ms. So a machine on a busy host is not left with ever more frames in front of the segments of its connections. QEMU holds back what the machine does not take, so frames wait at the card when a kernel starts it. The test fails if the other machine gets an answer or a packet that it must not get, or if a socket at one of the closed ports has a datagram or a connection. After each start all counters of what is dropped have to go up, and a packet has to come to the open port by each family. The rules drop what no rule accepts, and accept what belongs to a connection. Before the first start each machine opens connections to the other by each family, and then the rules go that let them in: one each way without translation, one of this machine to an address that nobody has and `dnat` leads to the other machine, and one of the other machine to a port that `redirect` leads to another. The other machine also opens one to a host behind itself, which this one passes on with `masquerade`. The rules for that are of `iptables` for IPv4 and of `nft` for IPv6. Bytes go around over all ten for as long as the test runs, while the other machine also sends segments that belong to none, such as a lone acknowledgment. What the kernel says of those connections and of 30 that nobody uses has to stay the same, with the numbers, marks and counters and with what is left of their time, and one that ends during a start has to be told of once. The other machine fails the test if a packet leaves with an address that should have been translated. After each start `SO_ORIGINAL_DST` has to say of the redirected connections what it said before, and `dnat` has to lead a new connection to the other machine. The last start has 10,000 rules, a set of 100,000 elements and 10,000 connections.

Around each start the program compares what `nft -a list ruleset`, `iptables-save -c`, `ip6tables-save -c` and `ipset save` say, the file of `recent` and the generation. Only what the other machine sends may count on, and the time that is left may be less by as much as went by. Another program replaces a table all the while, so the rules change after the kernel has looked at them. A table belongs to a socket that goes on, and is gone once that is closed. An element whose time runs out during the start is gone. The seventh kernel gets 10,000 rules and a set of 100,000 elements more, whose lists have to be the same byte for byte.

The first process of `kexec::bpf` is `userspace/tests/disk/src/bpf_stays.rs`. One group has the programs that systemd attaches for `IPAddressAllow=`, which count its packets in maps, one that allows only `/dev/null`, and one that counts new sockets. A child in it answers on the same connection under each kernel, opens a socket and is denied `/dev/zero`. A child in another group may send nothing, and is denied `/dev/zero` before anybody asks the new kernel for the programs of a group. The first process has a hash map, a map of prefixes and a frozen array open, and a program that nobody attached. It compares what `/proc/self/fdinfo`, `BPF_OBJ_GET_INFO_BY_FD` and `BPF_PROG_QUERY` say of all of them before and after each start, with the entries and their order. It makes a program, a map and a link that go before each start, whose numbers no later one may have.

The first process of `kexec::confined` is `userspace/tests/disk/src/confined.rs`. Two children share a session keyring by its name, one has the keyrings of a user, and one those of its process and of two threads. Each finds its keys by name and reads them, changes some, and has children that inherit a part and get nothing of the rest. Others have keys that are revoked, negative, closed or for the kernel alone, one that expires while kernels change, and keyrings that are six deep. Five have filters: one adds a filter under each kernel, of which the newest has to answer, one has a second thread that it gives its filters to, one has a thread that never stops making a call that it may not make, one has a child in strict mode, and one has filters whose listener is closed. With a listener that is open, `reboot` must fail with `EBUSY`. The first process compares `/proc/keys` and `/proc/key-users`, and the instructions and flags of all filters, which it reads as a tracer. `cargo test -p keys` takes 2000 random steps with 20 seeds on two sets of keys, of which one goes through the record now and then, and every answer has to be the same. `ktest::programs::no_secret_stays_behind` looks for the payload of a key in all RAM once its record is gone, with each request for memory refused in turn.

The first process of `kexec::namespaces` is `userspace/tests/disk/src/namespaces.rs`. One child is root of a user namespace: under each kernel it gives a file to other users of that, fails to give it to one without a name and to change the machine's names, and makes a user namespace within its own. One has no maps until it writes them under the third kernel, and none again after that. One may not call `setgroups`. One has the only UTS namespace that its limit lets it have, while another user gets one, too. One has a user's keyring there and a session keyring, which a child finds by its name until it is in another namespace. One opened a terminal and, as only who opened it may, gives it one more name under each kernel. One has set `PR_SET_DUMPABLE` to 0, so its files in `/proc` belong to the root of its namespace. Three share or have names of their own, which one of them changes under each kernel, and one has a thread that sees others than its first one. Seven have mounts of their own. What the first process mounts under each kernel reaches a copy that takes part and one that only hears of it. The first of those mounts something that the others get, with a thread asleep in `poll` on its table, and shares its namespace with a second program; the other's mounts reach nobody. One has let go of the machine's root with `pivot_root`, one is root of a user namespace, where it changes its own filesystem and neither unmounts nor makes writable what came from outside, and one has a mount that only its second thread sees. One has nothing but files of the namespaces of a program that has ended, that of the mounts on its way through a socket, and has a child enter them under each kernel, which finds the name and the files that the last one left there. One keeps those of another such program by nothing but mounts of their files, opens them there under each kernel, and has a child enter them, too. One is in a network namespace of its own and keeps a second one by a descriptor, a mount and a socket. A socket has the same abstract name in both and in that of the machine, and each hears only of who enters its own. Two mounts of `sysfs` show the interfaces of its own. Three have clocks that are ahead. One reads them, enters the time namespace of the machine and comes back, where no clock may have gone back or be less far ahead, and has a timer that runs out when it was to. One is not in the time namespace of its children, and gives that other offsets until the first child is there under the third kernel. One has moved its vDSO and reads the clock there. The first process compares the tables of mounts, the maps, IDs, inode numbers, parents and owners that `/proc` and the calls on files of namespaces tell, the user, UTS and time namespaces that `listns` finds, and the IDs of the mount that these files are in, changes the name of the machine, makes a namespace whose number has to be higher than all before, and has somebody log in, whose audit session gets the number after that of the last login.

The first process of `kexec::pids` is `userspace/tests/disk/src/pids_stay.rs`. One child has three namespaces, one within another, the second of them in a user namespace of its own, and whoever is first in each has the number 1 there, sees one process of each further in, and cannot end itself with `SIGKILL`. In the innermost one a process starts under each kernel and gets the number after the last one. One has a namespace with a session whose leader is gone, whose number nobody can get by `set_tid`, with a zombie that is waited for at the end, with a thread that waits in `wait4` or `waitid` for a child that ends under the next kernel, and with two processes that lose their parent under the second one, which the first process or a subreaper then takes. One has a namespace whose first process ends under the second kernel, of which a thread hears that sleeps at a pidfd, and in which nobody can start after that. One has threads whose children go elsewhere: to a namespace with somebody in it, to one where nobody has started until the third kernel, and to one that has ended. One has a pair of sockets from a process that has ended, with messages in it, and asks for its number inside and outside. One has the mounts of a container in `/proc`: some of its directories and files are bound to themselves for reading only, others are covered by an empty file or an empty filesystem, and `hidepid` hides processes from other users. A mount of the file of its namespace shows the same one. One has 20 namespaces of 10 processes each. The first process compares the numbers of each thread in each namespace, the files of the namespaces in `/proc`, the tables of mounts, and what `listns` finds.

The first process of `kexec::networks` is `userspace/tests/disk/src/networks_stay.rs`. Two children each have a network namespace of their own, both with the same address, ports, interface numbers and name of a TUN device, but with other settings and another rule of the packet filter. Under each kernel each of them finds what waited in its connection, makes a new one to its listener, sends itself datagrams, of which the rule of one drops some, and sends one through its tunnel and back. The bytes tell the two apart, so none may come to the other one. A file of a setting that was open since before the first kernel still tells the value of its own namespace. The first process keeps the network of a service, as a service manager does for `PrivateNetwork=yes`: the service talks to it over a listener there until it ends under the third kernel, after which the listener still takes connections. Another namespace is kept by nothing but a listener in it, which leads there by `SIOCGSKNS`. Two of the cards are in a namespace with addresses, routes, rules, nexthop objects and neighbors of every sort, and that knows the one of the service by a number. `net.core.default_qdisc` names another discipline than a kernel starts with before they come up, so it shows whether the next kernel has the settings before it gives cards their queues. The first process compares all of these, the numbers, MTUs and queues of the interfaces and the settings before and after each start, and changes some under each kernel. With a tunnel of IP in IP there, `reboot` must fail with `EBUSY`. A container has a namespace of its own with one end of a veth, whose other end is a port of a bridge in the namespace of a host, and a second veth leads from there to a server, whom the packet filter of the host shows an address of its own. The connection of the container, a new one under each kernel and the count of the changes of each link have to be as if there had been no start. At the end the cards are back in the first namespace.

The first process of `kexec::wireguard` is `userspace/tests/disk/src/wireguard_stays.rs`. Two children each have a network namespace with one end of a tunnel, whose sockets are in the first namespace, so all their messages pass the `lo` there. Both send datagrams as fast as they can all the while, of which none may come twice or overtake another, and one has a connection to the other that lasts and is in the middle of a message at each start. The first process reads every message on `lo` and fails if one has the index and the counter of an earlier one. As it may be thousands of messages behind, it sends itself a mark whenever it compares what came before with what comes later. Under each kernel it sends the last message with data and the last initiation to each end again, neither of which may have an answer, and compares what `wg` shows: keys, endpoints, addresses, intervals, the times of handshakes and the counts of bytes, which only grow. One end begins the first handshake and both have its key before a kernel starts, and as long as the keys are young, no end begins another. A third interface is down and has 41 peers with more than 5000 addresses. The peer of a fourth never answers: packets for it are counted as dropped, and each kernel begins a handshake with it. The third kernel gives up 20 starts after it has written all down, and the tunnel goes on after each. With an interface whose sockets were in a namespace that has ended, `reboot` must fail with `EBUSY`.

The first process of `kexec::overlays` is `userspace/tests/disk/src/overlays_stay.rs`. Three of its children have an overlay of two layers below and one above, all on the disk, on the disk and in memory, or the other way around, the last two with `index`, `redirect_dir` and `metacopy` and with `xino` on and off. Under each kernel they find every name with the numbers, the owner, the mode, the time and the contents that it had, and then append to a file from below, remove one, make a directory, rename one from below, which fails without `redirect_dir`, write to one of two names of a file, and change the mode of a file whose contents are copied under the next kernel. At the end a new mount shows the same tree. Two have files open and mapped since before the first kernel, one of which somebody copies under each: the descriptor reads what the copy has, while its mappings and new ones show what was below. Two have files from below, from above and copied ones that have lost their names, one with its changes in memory and one with all on the disk, whose list of orphans has them, and copy one of them by its descriptor under the third kernel. One reads a directory of three layers in 7 parts and finds each name once. One runs a program from below, which nobody may open for writing, also once a change of its mode has had it copied. One has an overlay on another one, whose layers are in filesystems that are mounted nowhere any more, in a mount namespace of its own. One is root of a user namespace with an overlay of its own there, whose marks are `user.overlay` attributes, and one has a layer in an ID-mapped mount, whose files are copied with the owners that it shows. One has an overlay with `volatile`, which cannot be mounted again at the end. One never stops to copy a file of 8 MiB in one new overlay after another, and one has 50 overlays of 20 layers each with a file and a directory of each open. The first process compares the tables of mounts, the links in `/proc/<pid>/fd`, `fdinfo` and `maps`. Before the third kernel it freezes the disk, has a child copy a file of 32 MiB to it and calls `reboot`, which fails with `EBUSY` and a line in the log. The copy is whole once the disk goes on, and so does the next start. At the end the disk can be unmounted, and `e2fsck -fn` finds it clean.

The first process of `kexec::container` is `userspace/tests/disk/src/container_stays.rs`. It lays out an image of three layers on the disk, mounts them with the owners that the container's users have and puts an overlay on those mounts, as podman does. `crun` from nixpkgs runs the container with the configuration `userspace/tests/disk/src/container.json`: with namespaces of users, processes, mounts, names, groups and IPC, a group with limits for memory, CPU time and processes, a filter of `seccomp`, few capabilities, masked and read-only paths, a volume and hooks. That configuration has the machine's network. In the container `httpd` of busybox serves files, and a shell never stops to append to a file of the lowest layer and to rename another one. Under each kernel the server gets the second half of a request whose first half came under the last, `crun state` and `crun list` say what they said, and so do `mountinfo`, `cgroup`, `limits` and the like of each process, the shell goes on, and `crun exec` starts a program that sees the same users, name, limits and prohibitions, adds a queue to those in `/dev/mqueue` that the earlier ones made, and one that stays. The third kernel starts while `crun pause` keeps the container still, and `crun resume` ends that. At the end `crun kill` has the shell write its last line, all others end with it, and `crun delete` runs the last hook and removes the group. The file that the shell appended to has every line, the layer below is as it was, the disk can be unmounted, and `e2fsck -fn` finds it clean.

The first process of `kexec::tailnet` is `userspace/tests/disk/src/tailnet_stays.rs`. It starts Headscale from nixpkgs, which is the control server and the relay, and two daemons of Tailscale that join it. The daemon with a TUN interface has its routes, rules, addresses and packet filter in the kernel, and the other one takes connections into the network as a SOCKS5 proxy. A program that sends back what it gets has a connection through the tunnel in each direction, and half a message is on its way in both while a kernel starts. After that the other half goes and the whole message has to come back, over these connections and over new ones. Each daemon has to reach the other one directly by `tailscale ping`, the control server has to have both online, and `ip` and `nft` have to show the same as before. The fifth kernel has the option `epitaph.handover=tight`, so it and the last one make the programs with little memory: what was read of the disk to find their files has to go for that.

The first process of `kexec::units` is Epitaph's service manager, which `userspace/tests/disk/src/units_stay.rs` gives its units. The program of one has a tracer, so that unit stops for each change, and a service and a target that depend on it stop along. So does a swap unit on a disk that `cryptsetup` encrypts, along with the service that makes that disk and the area on it each time, and the disk has another key after each change. The unit of a swap file, which names that by a link, stays active all the time. Five others have to have the same process under every kernel, one of them with `WatchdogSec=1` and two with a network of their own, in which the manager keeps a socket for one of them. The changes are typed as `epitaph-next-kernel start` into a shell on a pseudo-terminal, in the control group of a session, which has to stay the same process and get the status and all that the unit says.

Before the first change, attempts fail, and each time all units have to be there after it and no kernel may be loaded. One has everything in the way at once: a job at work, a traced program in the session, a boot entry of another system and a kernel that is gone. The look and the start have to tell all of it in the same words. A second encrypted disk with a swap area that no unit has is in the way, too, until somebody takes both away. If the swap unit on the first one does not stop, no other unit may have stopped. Then the job is there alone, the file is no kernel, which only the kernel's log says and the tool seven times in a row, a unit starts again whenever it is stopped, and somebody kills the tool between the stop and the start.

The first change is one in which the tool is killed under the next kernel, before the service manager has read its files again. A unit with `ConditionKernelCommandLine=` tells after each whether the manager knows the new command line. A kernel with `epitaph.handover=refuses:3` has the tool give up after four tries, in one of which it stopped units, with the kernel's reason, and the next attempt works. A job with a tracer runs when a change begins, which has to wait for it. The pause that the tool names has to be near the one that a thread of the test saw. A stop may take two seconds there, and the stopped unit takes four to start. It has filters from `IPAddressDeny=` and a connection to the test, whose end hears nothing of the close until the survey has had the connection for a second, and the change has to wait for that. A job that ends while the others are away, and one that the target wants, must not run a second time. The last kernel is on trial for 45 seconds, which are fewer than the machine has run by then, and nobody confirms it: the tool has to refuse another change, and a unit has to say on the console that it was stopped before the machine resets.

The first process of `kexec::secrets` is `userspace/tests/disk/src/secrets.rs`. It makes 16 of each secret from random bytes, which are payloads of keys, keys of an encrypted disk, and private and preshared keys of WireGuard interfaces, and tells the host of them on the console with every bit turned, so that the console's own text is none. Each time it says so, the host stops the machine, which has 512 MiB, reads all of its memory through QEMU's monitor and looks for each eight bytes of a secret, as they are, and each eight digits of it in hexadecimal. As many are in a register of a thread that handles a secret, which an interrupt or a call saves on a stack, and stacks are not wiped. So one such piece for each CPU passes if none lies beside another of its secret; if there are more, the test fails and tells where each lies. A kernel that has them must have each as a whole, as a search that cannot find them says nothing when it finds none. The first kernel starts the second without its programs, and up to the end a thread writes to a disk with 16 keys. The second finds no sector of that disk that is not encrypted, and starts the third with its programs, where the keys and the interfaces go on until the program revokes and removes them. Under the first kernel, an answer of netlink that nobody reads has the keys of each interface too.

`user::whole_waits` has a process in each kind of call that waits, and looks whether the call ends with all that it was to move or at its time. With `--rests`, the whole suite runs while all programs come to rest and go on every few milliseconds, which these calls must not show. `ktest::rests` has threads that do not come to rest, end, are stopped, start others just then, or belong to a group that has used up its `cpu.max`.

The console says how long each start took, from just before the call to the first instruction of the next first process, by the counter of the CPU, which goes on meanwhile:

```sh
grep -h 'kexec: start' build/test-logs/*kexec*.log
```

`user::kexec_refusals` checks the errors of `kexec_file_load`, `user::sysctl_kexec_load_disabled` the setting `kernel.kexec_load_disabled`, which stays for the rest of the boot, and `ktest::disks::every_bus_master_can_stop` that every device that may write to memory, but for the screen, has a driver.

`ktest::programs` has a kernel leave what the next one needs to go on with programs, and reads it again in the same kernel. The frames that the bitmap marks must be those that somebody in it owns, each once. A wrong bit in any page of it must be seen. Every request for memory on the way fails in turn, after which as much memory must be free as before and every page of the program has the owners it had. A process that has changed whatever it can must be in the record with all of it. A number that stands for nothing, such as a policy, a signal or an option that no kernel has, must be refused before the start, with the name of its part. No page of a record may have anything of it once it is gone. Each file under `/proc/sys` whose value goes on is changed, set back and set again from what a record would have of it. One that takes no other value, or loses it, fails the test, so a new file cannot be forgotten. The files of a tmpfs must come back in the same pages, and no page may be of two files. A WireGuard interface with every kind of key must have none left after `wireguard::forget_keys`, which has to wait for whoever is at work with one, and neither may an answer of generic netlink that nobody has read.

### The net boot

The net boot gives the disk boot a `virtio-net-pci` card on QEMU's user network, placed after the disk, with the MAC address `52:54:00:12:34:56` and `mq=on`. The user network has one queue pair and offers no checksum or segmentation offloads, so the card has neither. It leases the guest 10.0.2.15/24 over DHCP, with the host's loopback at 10.0.2.2 as its gateway and its DNS at 10.0.2.3, which asks the host's resolver; QEMU answers a ping of 10.0.2.2 itself.

The `scsi` and `net` boots put each virtio card behind a bridge of its own, where the virtual machines of clouds and hypervisors have them, so that both kernels find cards beyond the root bus and route their interrupts through bridges. On aarch64 each card has a PCIe root port, as on QEMU's `virt` machine of a cloud, and its MSI-X goes through the GICv3 ITS. On x86_64 each has a conventional PCI bridge behind q35's DMI-to-PCI bridge, which makes the virtio cards transitional, with the legacy device IDs `0x1000` to `0x103f`, as a hypervisor's q35 machine often has them. The boot disk of an aarch64 machine is a virtio-mmio device and stays where it is.

The network card of the `net` boot has four more as the other functions of its PCI device, each on a user network of its own. Two have no interrupt vectors and share an interrupt pin, one has a single vector and one has two. `net::vectors` pings the gateway of each, of all at once and with large packets, and has xtask disconnect and reconnect the cable of each. Before that `net::default_qdisc` brings two of them up with different settings of `net.core.default_qdisc`. The other boots that share the scripts have no such cards and leave both out. The `ktest` boot has a card from QEMU's short option `-nic user,model=virtio-net-pci`, which has no vectors, on the root's bus, and `ktest::virtio_net::no_vectors` has it receive.

The `usbnet` boot puts QEMU's `usb-net` on a dedicated xHCI controller. It checks the selected configuration, interface driver and uevent before the shared DHCP test. Linux calls this locally administered interface `usb0`, which the test renames to `eth0`. QEMU has no cable switch for this adapter. The last test starts a rate-limited download and asks QMP to unplug the adapter after data arrives. The interface must disappear and the download must fail. The Linux CDC driver has no private ethtool statistics, so the guest checks its standard packet counters. The host tests in `cargo test -p usb` round-trip both NCM formats and reject overlapping frames, circular pointer tables, invalid lengths and short notifications. QEMU has no NCM or RTL8152 family model. The Realtek host tests check setup packets and byte enables against a scripted register bank, including short reads and a reset that never completes. They check aggregated frames, checksum flags and segmentation fields separately.

```sh
nix develop -c cargo xtask test usbnet --arch aarch64 --jobs 2
nix develop -c cargo xtask test usbnet --arch x86_64 --accel emulated --jobs 2
nix develop -c cargo xtask bench --arch aarch64 --rounds 5 usbnet::traffic usbnet::hostfwd_host usbnet::bql usbnet::ping
```

`usbnet::traffic` downloads 16 MiB, checks the digest and uploads the same bytes. Each direction reports the curl rate and the change in busy guest CPU ticks from `/proc/stat`, in CPU seconds per GiB. The log includes the change in received and transmitted frame counts. The host checks a 1 KiB response on each of 50 connections.

For a separate count of controller operations, run just `usbnet::traffic` with the QEMU trace events `usb_xhci_doorbell_write` and `usb_xhci_runtime_write`. Count doorbell writes and acknowledgements of the event handler busy bit (runtime offset 0x38, bit 3). The latter estimate interrupts serviced. Divide each count by the sum of both frame counts for that boot. The trace includes enumeration and DHCP. Trace I/O affects the rates, so measure throughput with tracing off.

The `e1000e` and `igb` boots run `dhcp`, `bql`, `curl`, `ethtool`, `link` and `mac` on QEMU's Intel 82574 and 82576. Name other scripts explicitly to run them on these cards. For example, `igb::ping` measures a single idle round trip and `igb::hostfwd_host` runs both sides of the HTTP request benchmark. For an interactive boot, `cargo xtask run aarch64 --card e1000e` or `--card igb` selects the card and enables networking. The `ethtool` test checks driver information, offloads and link settings with the default client and its ioctl fallback, then reads statistics. The `link` test keeps ping running while xtask uses QMP `set_link` to disconnect and reconnect the cable. It checks both carrier changes in sysfs and a reply after reconnection.

For a comparison with Linux run each card separately. The host counts HTTP requests per second, curl checks the downloaded file and the byte limit test reports the mean upload rate of four 16 MiB transfers in MiB/s.

```sh
nix develop -c cargo xtask bench --arch aarch64 --rounds 5 e1000e::hostfwd_host e1000e::curl e1000e::bql
nix develop -c cargo xtask bench --arch aarch64 --rounds 5 igb::hostfwd_host igb::curl igb::bql
```

For each boot xtask runs two servers on ephemeral ports of 127.0.0.1, which the guest reaches at 10.0.2.2. The HTTP server answers GETs of `/big`, 16 MiB of seeded pseudo-random words made when the first net boot starts, and `/small`, a line of text, with a `Content-Length`, keeping HTTP/1.1 connections open. The DNS server answers over TCP: QEMU's `guestfwd` forwards the guest's connections to 10.0.2.100:53 to it. It knows one name, `files.epitaph.test`, whose A record is 10.0.2.2; it has no record of another type for it, and any other name is NXDOMAIN. A `hostfwd` forwards one more host port to the guest's port 8000. `/etc/test-net` tells the tests what they need as lines a shell sources: the card's MAC address, the HTTP port, the path and MD5 of the big file, the path and contents of the small one, the DNS server and name, and the guest port.

A script `userspace/tests/net/<name>.sh` is the test `net::<name>`. `net::dhcp` runs first: busybox `udhcpc` leases the address through `/etc/udhcpc.script`, which every image carries and which applies the address, the default route and `/etc/resolv.conf` with busybox `ip`, and busybox `ip` and `/proc/net/route` must show the lease. The others use the lease and run in name order. `net::ping` pings 10.0.2.2. `net::curl` fetches `/big` with nixpkgs curl and checks its MD5 with busybox `md5sum`. `net::dns` points `/etc/resolv.conf` at 10.0.2.100 with `options use-vc`, so that glibc asks over TCP, fetches `/small` from `files.epitaph.test`, and finds no other name. `net::hostfwd` starts python3's `http.server` on port 8000 and prints a line to the console once it answers. `net::mac` changes the card's MAC address while it is up and while it is down and pings 10.0.2.2 after each change, which QEMU answers to the address that the last ARP came from. `net::dhcp` prints `bench lease_boot_ms`, the time from boot to the lease, and `net::curl` prints `bench curl_16mib` in MiB/s.

A boot may carry hooks: host actions that start when a console line holds a given text and that report as tests of their own, run on a thread while the boot goes on. The net boot's hook waits for `net::hostfwd`'s line, GETs the guest's page through the forwarded port 50 times, a connection each, then GETs `/done`, which the guest waits for before it checks that its server saw every request. It reports `net::hostfwd_host` and adds `bench hostfwd_get` in requests per second to the end of the boot's log. A hook whose line never comes fails.

### Transmit queues

`cargo test -p queue` drives the disciplines with a synthetic clock. `cargo bench -p queue` measures a dequeue and enqueue with two packets outstanding per flow. It prints the median of five samples of 100,000 iterations for paced and unpaced `fq` and for `fq_codel`, with 1, 100, 10,000 and 100,000 active flows. `user::pacing` puts `fq` on loopback in a private network namespace. It checks a timed datagram, the rate of a train of datagrams including link and protocol headers, and the pacing fields of `TCP_INFO`. `user::send_buffer` has `fq` hold datagrams until a time of its own, over a veth and over `lo`, and counts how many fit in a send buffer, when `poll`, `epoll` and a waiting sender hear of room, and that a closed socket gives up its port at once. `user::send_buffer_kinds` sends faster than a token bucket lets through on UDP, raw and packet sockets, of which nothing may get lost. In `user::send_buffer_errors` a ping and a UDP socket wait for room when an ICMP error or a shutdown comes, which the waiting send has to return at once, having used hardly any CPU time. `user::tcp_small_queue` reads how many bytes of one TCP stream wait in such a bucket.

`store::qdisc` runs nixpkgs' `tc` on a veth pair and prints the options and statistics to the boot log. It changes a live CoDel queue under a token bucket, checks the backlog and counters after each change, changes individual `fq` options and follows the priority and queue supplied by a firewall rule. `store::qdisc_latency` sends a bulk TCP stream through a 20 Mbit/s token bucket and reports the mean ping time alongside it, first with `pfifo` and then with `fq_codel` below the bucket. `net::bql` uploads 64 MiB through virtio-net while pinging the host and reads the byte limit and the number of bytes in flight from sysfs, then sets its bounds. Run the boots one at a time for timings.

```sh
nix develop -c cargo xtask test net::bql user::pacing store::qdisc store::qdisc_latency --arch aarch64 --kernel both --jobs 1
```

### Crash tests

A crash test boots its writer kernel on a copy of the disk, running `/libexec/crash <seed> <workload> <writer>` alone. The program writes under `/crash` until it is killed and prints `crash: synced <path> <hash> <size>` after each change it made durable, never touching that file again. The `mixed` workload makes new files, overwrites, appends, truncates, renames and removals, some made durable with `fsync` of the file and its directory, or with an `O_SYNC` or `O_DSYNC` write to a file whose name is durable already. On Linux it never grows a file of 256 bytes or less with `truncate`: Linux logs the block it moves inline contents to as metadata and never revokes it, so a checkpoint or a replay, `e2fsck`'s too, can put the old contents over data synced later. `journal` makes batches of small files, renames, mode changes and removals across 32 directories, each batch made durable by `fsync` of one file and the directories it touched or by `syncfs`; xtask gives its disk a journal of 1024 blocks, which the workload fills and has checkpointed several times a second, so a kill finds many commits in the log. `datasync` makes a file's name durable, then appends, overwrites and writes past the end through the page cache or `O_DIRECT`, with `fdatasync` after each change. xtask kills QEMU a seeded time between 0.3 and 3.8 s after `crash: ready`, replays the journal with `e2fsck -fy` on a copy of the partition, failing on any fix but the superblock's free counts, which Linux leaves stale, and boots the checker kernel on the crashed disk, in a machine with a network card. The initramfs mounts the disk, or for `journal` Epitaph itself, and the mount replays the journal. The checker lists every file under `/crash` with its hash, and writes one more. Every synced file must be there with its hash, and `e2fsck -fn` must pass on the disk it leaves. Each thread that starts Epitaph as the checker, one of which finds the devices and mounts the root, must leave 8 KiB of its stack, too: the kernel logs `Epitaph large stack bytes left=<n>` when such a thread ends. `copy_up` goes through the files of an overlay's lower layer and gives each another mode, more at its end or another name, which copies it up, and starts over with another overlay; afterwards every overlay must mount, with each file under one name, with its owner, and with nothing of what it held missing. `trim` is `mixed` while a thread discards the free blocks with `FITRIM` over and over. Epitaph replays its own `mixed` crashes with 3 seeds, its `trim` ones with 3 and one on NVMe, plus one on virtio-scsi and one on NVMe, and its `journal`, `datasync` and `copy_up` ones with 2 each, Epitaph and Linux replay each other's `mixed` crashes with 2 seeds and `journal` ones with 1, Epitaph replays a `copy_up` one of Linux, and Linux's own `mixed` and `trim` crashes run once each as the baseline; a pair that boots Epitaph runs under Epitaph's name. A QEMU kill loses what the guest had not written to the disk; writes QEMU had taken reach the disk image, so these tests do not drop a disk's volatile cache. A checkpoint takes a few milliseconds under QEMU, so a kill rarely lands inside one; the `ext4` crate's host tests cut the power at many points of a recorded run instead, checkpoints included, keeping or losing at random each write since the last flush.

Each boot reports `boot::<image>`. The time beside it runs from the start of QEMU until the machine is off, firmware, tests and power-off included, so it is not how long the system takes to come up. It passes when the boot ended the way it should, a powered-off machine after a finished suite or a finished last script. A boot fails when QEMU exits early, when the kernel prints a fatal line (`Epitaph panic:`, `Epitaph init exited`, `Kernel panic - not syncing` and the like), when the console stays silent for the idle timeout while a suite runs or nothing else waits, when the machine does not power off after its suite, or when the boot outlives its timeout. The summary prints the tail of its log.

An Epitaph boot that fails because nothing moves any more, for the silence, the missing power-off or the timeout, is looked into before it is killed. So is a machine that runs one of the kexec boot's tests alone, once its time is up. xtask stops the machine through QEMU's gdbstub, reads the registers and the stack of each CPU, then lets it run, sends a break and `t` down the serial line, and collects the kernel's [list of its tasks](architecture.md#looking-into-a-hung-machine). The log ends with the report: the calls each CPU was in, innermost first, the calls each task sleeps in, and all registers. The summary adds a line for each CPU to the tail:

Linux is the reference: it says whether a test is right. A test that fails there by chance, on a busy host or through a bug of Linux, would say nothing about Epitaph, so xtask runs what failed on Linux once more in a new boot, when up to three boots had failures, and calls `flaky` what passes then. The second log is `<boot>.again.log`. Epitaph never gets a second boot: what fails on it once in a hundred runs is a bug to find.

With debug assertions Epitaph prints as it powers off what the stack that each CPU serves interrupts on has left, and the boot fails unless that is 16 of the 64 KiB. Before it starts the next kernel it prints what the stack of the thread that asked for that has left, and the tests of the kexec boot with a machine of their own fail unless that is 4 of the 20 KiB. `user::tunnel_behind_rules` sends streams through a WireGuard tunnel that runs by a VLAN of a bridge, with rules of nftables on every hook, to a machine behind the tunnel and back.

One Linux boot in some hundreds on an emulated x86_64 loses a CPU's timer interrupt, after which everything that sleeps on that CPU sleeps for good, and Linux prints `Possible timer handling issue on cpu=`. xtask boots it once more, says so, and keeps the first log as `<boot>.lost-timer.log`.

```
CPU 2 in the kernel with interrupts masked: kernel::test::sched::wedge::hold_forever at crates/kernel/src/test/sched.rs:87:13
CPU 3 in the kernel with interrupts masked: kernel::sync::IrqSpinLock<T>::lock at crates/kernel/src/sync.rs:51:17
```

An idle CPU is in `wait_for_interrupt`, which `aarch64` runs with interrupts masked.

When a panic or an exception stops the kernel, the log ends with the calls it prints, named the same way, and the summary shows the 12 innermost. `cargo xtask run` ends QEMU in that case and prints the calls by name; what its console showed stays in `build/<arch>/console.log`.

### Replay tests

A crash test looks at one moment of a run. A replay test, `replay::<writer>-<checker>::<workload>`, with `cairn::` before the workload for a volume of Cairn, looks at the moment after every flush and every durable write, and at what a power cut between two flushes can leave. No run takes them unless a filter starts with `replay`. One boot takes four seeds, 1 to 4; `EPITAPH_REPLAY=17+8` takes eight from 17 on, and `EPITAPH_REPLAY=17` that one alone:

```bash
EPITAPH_REPLAY=17+8 nix develop -c cargo xtask test replay::epitaph-linux::orders --arch x86_64
```

For each seed the writer mounts a small empty filesystem through the device mapper's `log-writes`, which logs what reaches the disk and in what order, and runs a workload:

- `mixed` or `journal` of the crash tests, with fewer and smaller files;
- `orders`: four threads change durable files. They write over them with `O_DIRECT` and `O_DSYNC`, append to them, rename others over them, link, move and remove them, some while they are open. Each also appends to a file that it never syncs;
- `fsstress`: that of xfstests, beside `orders`.

Linux's `log-writes` logs what a flush covers when that flush ends, so with two at once the log may have a flush before writes that it made durable. A Linux writer therefore flushes from one thread: `orders` has one there and leaves out the file that is never synced, `fsstress` runs before it, and the journal commits only when asked.

The programs mark in the log what each file must be, or may be while it changes. The checker boots with the filesystem as it was before and with the logs. `/libexec/replay` applies a log entry by entry to a copy in memory. After each flush and each durable write it mounts the copy, reads every file that has a mark, writes a new one, unmounts and runs `e2fsck -fn` or the checks of `cairn-check`. Then it takes back what the mount wrote and goes on.

Between two flushes a disk may do the writes in any order and lose any of them. So for the writes before each flush it also looks at up to eight disks: one that has none of them, one that has all but one, and others with an eighth, half or seven eighths of them, picked by the seed, some of them torn between two blocks of 4 KiB. Every durable write of that time is there. A file that was never synced may end anywhere, but Epitaph must not show a byte in it that was not written.

Every CPU has a copy of its own and takes its share. The ext4 filesystem has 64 MiB and a journal of 4 MiB, so that it is checkpointed often. The log of the boot says for each seed how many disks were looked at and how many a minute, and for a fault the seed, the entry of the log, and what blocks the disk had lost. The seed decides what the workload does, but not when the kernel writes, so a fault may take a few runs of its seed to show again.

## Instruction translation

`cargo test -p translate hardware` on an Arm host executes a fixed list
of register-only instructions with seeded inputs under all combinations
of rounding mode, FZ and DN. Set `EPITAPH_ARM_ROUNDS=64` to exercise
more inputs. Set `EPITAPH_RECORD_ARM="$PWD/tests/translate/arm.txt"`
to regenerate the first round of native checksums. The translator
workspace's `cargo test --example vectors` checks generated code,
including the recorded Arm instructions. The boot tests run the same
recordings on the other host architecture.

`cargo test --example vectors advsimd` in that workspace runs every
register-only Advanced SIMD word that translates. `EPITAPH_ARM_ROUNDS`
multiplies the inputs it compares with an Arm CPU, and
`EPITAPH_RECORD_SIMD="$PWD/tests/translate/simd.txt"` records its
digests.

On x86-64 Linux, the translator workspace's `vectors` example writes
native reference data to standard output. Use `native-record` for
`tests/translate/native.txt`, `record 4096` for `x86_64.txt`,
`inventory record` for `v2.txt` and `avx record` for `avx.txt`.
The recorder needs the optional extensions it tests. Its header
identifies the CPU. Replay regenerates the inputs from the seed and
compares results with the stored checksums.

For a longer ordering run in the translator workspace on Arm, use
`EPITAPH_LITMUS_ROUNDS=100000 cargo test --release --example vectors
x86_ordering -- --nocapture`. This also checks that the unfenced
store-buffering test admits a weak result. The [translation
guide](translation.md#timings) describes application and startup
measurements, including the concurrent dispatcher workload.

## Results

Each result prints on one line:

```
pass   epitaph aarch64 smp4  ktest::mm::heap_churn                  164 ms
FAIL   epitaph x86_64  smp1  ktest::sched::sleep                    212 ms  a 50 ms sleep took less than 50 or more than 200 ms
xfail  epitaph x86_64  smp4  user::pipe_echo                          0 ms  could not run: Function not implemented (os error 38)
```

Outcomes are `pass`, `FAIL`, `flaky`, `skip`, `xfail` and `XPASS`, and with `--handover` also `refused` and `short`. The summary lists every failure, and every test that passed on Linux only the second time, with its reason, its log and the last 20 lines on the console while it ran. The `smpN` column is the CPU count of the boot. The time of a `boot::` row runs until the machine is off, its tests included. That of a console script with a boot of its own runs from the start of the boot, and that of any other one from the first step that was met. When both kernels ran, a table puts each test's outcomes side by side, a column per kernel and CPU count: `linux smp4`, `epitaph smp4`, `epitaph smp1`. xtask exits nonzero on any `FAIL` or `XPASS`.

The full console log of every boot is in `build/test-logs/<kernel>-<arch>-smp<N>-<boot>.log`, such as `epitaph-x86_64-smp1-boot-user.log`. `--json` writes an array of objects with `kernel`, `arch`, `cpus`, `name`, `outcome`, `duration_ms`, `reason` and `log`.

### Expected failures

`tests/expected-failures` lists tests that fail today on a kernel, one per line: kernel, arch (`*` for both), test name. A line holds for every CPU count. A listed test that fails reports `xfail`. A listed test that passes reports `XPASS` and fails the run, so the change that makes it pass also deletes its line. The list only shrinks.

### Tests under changing kernels

With `--handover`, the runner calls `reboot` while a test runs, so that the test goes on under another kernel, as `docs/boot.md` has it. Before each start of a test it removes what the tests before left behind: processes, mounts, control groups, message queues, and semaphores and shared memory of System V. No kernel takes all of those over yet, whoever has them, and a test may want the name of a control group that another one left. `/kernel` and `/other-kernel` in the initramfs are two builds that take turns. The second has the feature `handover` and its functions at other addresses. The first try comes at a random moment within 30 ms of the start of the test, and two more follow, each within 30 ms of the last. The name of the test and the seed give the moments, so `--seed` with the number that a run printed repeats them, also for one test alone. A test that passes before the first try starts again, up to five times, each time with half as long until the try. The time that the machine stands still is added to the time that a test may take, and a boot may take twice as long as usual. Where Apple's hypervisor runs the other machines, the one with four CPUs is emulated, for the reason that the kexec boot is. A boot in which a kernel says that it had to do without one of the CPUs fails.

A test that passes counts by what the tries did:

| Outcome | Meaning |
| --- | --- |
| `pass` | It went on under another kernel at least once |
| `refused` | No kernel could take over, for a reason that `userspace/tests/handover.toml` has |
| `short` | It was over before the first try, each time. Or it passes at first and not when it starts again, as it finds what its first run left: without any try, or without another kernel as well |
| `FAIL` | No kernel could take over, for a reason that is not in the list |

A test that fails counts as `FAIL`, or as `xfail` if another kernel took over or was refused and `may_fail` in `userspace/tests/handover.toml` has it. Those tests ask for more than a program can rely on across a change, as `user::epoll_exclusive`, in which each of the waiters looks again after one, or for something that does not go on yet, as the messages of the kernel. They may pass as well. A test that fails after a change or a refusal, for which all programs come to rest as well, runs once more, without another kernel, and its reason says how that went.

A report on a machine that hangs, on a kernel that stops or on a test that takes too long names the functions from the build that ran at that moment.

A reason is what the kernel logs as it refuses, in the words of `/sys/kernel/epitaph_handover`, about something that was not there before the test started. Without such a line it is the first of the others: after `left by <test>:` if an earlier test left it, otherwise after `not its own:`, which is what the runner has itself. The run ends with a table of the reasons, without numbers and names, and of how many tests each one kept.

`refused` in `userspace/tests/handover.toml` lists the reasons, not the tests, as most tests have more than one: what they have open depends on the moment of the try. A change that lets programs go on with something deletes its line, and from then on a test that is refused for it fails.

Only the boots `user`, `rust` and `nix` take part, without four tests: `user::kexec_refusals` and `user::permissions` load kernels themselves, after `user::sysctl_kexec_load_disabled` nobody can load one, and `user::kmsg` reads the messages of the kernel, to which each try adds some.

## Result protocol

Every guest test reports through line records on the console. A record starts with the ASCII record separator `0x1e` and `EPT `, and ends at the end of the line. Everything else on the console is human output that the parser ignores, so a record can follow other text on the same line.

```
\x1eEPT suite ktest start
\x1eEPT test mm::heap_churn start
\x1eEPT test mm::heap_churn pass ms=31 skipped=0
\x1eEPT test sched::sleep fail ms=212 skipped=0 reason=a 50 ms sleep took less than 50 or more than 200 ms
\x1eEPT test fs::xattr skip ms=0 reason=no xattr support
\x1eEPT suite ktest end pass=11 fail=1 skip=1 ms=1840
\x1eEPT suite ktest abort reason=panic in mm::heap_churn
```

Fields are `key=value` and separated by one space. `reason` is always the last field and runs to the end of the line, so it may hold spaces. Parsers skip fields they do not know. A kernel test has the field `skipped`, how many milliseconds the clock left out while it ran, which are not in `ms` ([The clock of the kernel tests](#the-clock-of-the-kernel-tests)). With `--handover`, a test that passed or failed has the fields `kernels`, how many kernels took over while it ran, and `refused`, how often one could not. The `reason` of one that passed says why none did. Names hold letters, digits, `_`, `-`, `.` and `:`. A test's full name is its suite and its name: `ktest::mm::heap_churn`.

A suite starts once, at the latest with its first test, and then ends or aborts once, and an abort counts for the boot's suite whichever one it names. A suite that ended may still abort before the machine is off, which fails the boot and leaves the results of its tests as they are. A test that started and has no result when its suite aborts failed with the abort's reason.

## The end of a boot

Where the runner is the first process of the machine, it ends the boot itself once its suite has ended:

1. It prints a line for each process that a test left behind, `runner: <test> left process <pid> (<name>) behind: <command>`, with the test after which the process was there for the first time. That alone fails nothing.
2. It sends `SIGTERM` to all of them, waits until they are gone, for one second at most, then sends `SIGKILL`.
3. It syncs and remounts the root read-only, which leaves a disk that needs no journal recovery.
4. It powers the machine off.

The suite aborts if a process is still there 5 seconds after `SIGKILL`, or if the root does not become read-only. As no other process is left, `EBUSY` means that the kernel itself still holds a file open for writing. Either a test left a mount, a loop device or a swap area on a file of the root, as one that failed may, or the kernel did not let go of a file. The runner then prints what may hold one: descriptors and shared mappings, mounts, swap areas and loop devices. On Linux the runner prints the reason as `runner: <reason>` and does not abort, since an abort would have the whole boot run a second time for something that says nothing about Epitaph.

These boots end in another way:

- `services`, `server`, `server-epitaph` and every boot whose name starts with `nixos`, in which the service manager stops everything, or the machine crashes on purpose
- `ktest` and `exception::<kind>`, which have no user space
- `default`, which xtask stops with the shell still running
- the first boot of each `crash` test and of `cargo xtask journal --cut`, which end in a power cut
- those with a script of `tests/console` that ends in `reset`, which crash, hang or reset the machine

## Profiles

`cargo xtask test <filters> --profile` boots optimized Epitaph kernels that sample themselves, and prints for each test the share of CPU time in user mode, in the kernel and in interrupts, the tasks, the system calls and page faults with their count, mean duration and CPU time, and the kernel's functions and source lines by time. It also writes every stack to `build/profiles/<boot>-<test>.folded`, one line each with its microseconds, which [speedscope](https://speedscope.app), `inferno` and `flamegraph.pl` draw.

The kernel's `profile` feature, with frame pointers in all of its code, has each CPU that runs a task note every 97 µs what it was doing: the task, the system call it is in, and the calls on its kernel stack. An interrupt takes the samples, so code that runs with interrupts masked shows up where it lets them in again, and what an interrupt handler does is counted and timed as a whole instead. User mode is one entry per task. System calls and page faults are timed from start to end, waiting included, which adds some 30 ns to each; that shows as `kernel::profile::measure` in tests that make many short ones. Percentages of an emulated machine say little about a real one.

The runner starts and stops the kernel's profile around each test through `/proc/profile`, which only these kernels have, and the kernel prints it on the console in lines that xtask takes out of the boot's log:

```
\x1eEPP start cpus=4 ns=11100000 period=97007
\x1eEPP interrupts <count> <ns>
\x1eEPP work <system call|page-fault|page-read> <count> <ns>
\x1eEPP sample <samples> <task> <work> user
\x1eEPP sample <samples> <task> <work> <link register or 0> <pc> <return address>...
\x1eEPP end
```

## Coverage for a fuzzer

A kernel built with the `kcov` feature and the compiler's coverage pass has `/sys/kernel/debug/kcov`, through which a program learns what code its own system calls ran. It has the interface of Linux's `KCOV` for addresses, `KCOV_TRACE_PC`, which [syzkaller](https://github.com/google/syzkaller) uses. It is for `x86_64` alone, and no other build has any of it:

```sh
cargo build -p kernel --target x86_64-unknown-none --target-dir target/kcov --features kcov \
    --config 'target.x86_64-unknown-none.rustflags=["-Cpasses=sancov-module","-Cllvm-args=-sanitizer-coverage-level=3","-Cllvm-args=-sanitizer-coverage-trace-pc"]'
```

The pass puts a call of `__sanitizer_cov_trace_pc` on every edge of the kernel's code. That function is assembly in `crates/kernel/src/kcov.rs`, as the pass would have a Rust function call itself. It writes the address it returns to into the buffer of the running thread, which the scheduler names for the CPU at each switch. Interrupt handlers leave no trace, since they run on another stack than the thread's. With the feature but without the pass the file is there and every trace is empty.

Epitaph has no `/proc/kallsyms`, from which syzkaller takes the range of the kernel's code. It lies between the symbols `__text_start` and `__text_end`.

## Memory

`console::memory_idle` and `nixos::memory_idle` print what a machine uses that does nothing: a shell and no more, and a NixOS system five seconds after it settled. They print fields of `/proc/meminfo` as `bench idle_<boot>_<field>`, and two numbers that the guest has no say in: `_memory`, what QEMU gave the machine, and `_touched`, how much of it holds anything but zeros. `user::memory_bench` makes many of each thing that a program can have, such as processes, pipes, sockets and mounts, and prints how many KiB one takes of `MemFree`, and as `<name>_left` how much is still missing once all of them are gone. These and `disk::bench_memory`, which prints what stays in use after a walk through a file tree, judge nothing and wait for seconds, so they run only when a filter names them, on both kernels:

```
cargo xtask test memory_idle memory_bench --kernel both --release
```

The guest asks for the look from outside with a line on the console, and xtask adds the answer to the boot's log:

```
\x1eEPM <name>
```

The machine stands still while QEMU writes its memory out for xtask to read. The firmware leaves some 60 MiB of what it wrote behind on `aarch64`, which counts as touched under Epitaph alone, as Linux boots without a firmware there.

## Adding tests

### A kernel test

Kernel tests live in `crates/kernel/src/test/`. A test is a `fn() -> TestResult` that returns `Err(reason)` on failure. Add it to its suite's `TESTS` table, or add a suite module and list it in `SUITES` in `test/mod.rs`:

```rust
pub(super) const TESTS: &[Test] = &[
    ("heap_churn", heap_churn),
    ("frame_blocks", frame_blocks),
];
```

The tests run in order on the init thread of one boot. A failing test does not stop the next one. A panic or a fatal exception fails the running test, aborts the suite and powers off. Other CPUs keep running while a test runs: a test that needs threads on given CPUs starts them with `Join::spawn_on` (in `test/sched.rs`), and a test that compares free memory reads `mm::settled_stats`, which first has every CPU empty its allocation caches. The `smp` suite checks that every CPU the MADT lists comes up, that a lock keeps an exact count under threads on every CPU, that a remapped kernel page reads the new frame on every other CPU, and that an idle CPU steals a task queued on a busy one; on one CPU, the tests that need a second pass without checking. The `cgroup` suite stops a fork between counting its child and putting it in the process table, and moves, freezes or kills its group or changes its CPUs there; its `races` then moves, forks, freezes, kills and watches on every CPU at once, which hangs on any two locks taken in both orders, and its `memory_races` charges and frees pages for processes that move while the `memory` controller goes and comes back, and checks that every count ends at zero. The `threads` suite makes and ends thousands of threads on every CPU while others look their numbers up, has clones fail and processes die in the middle, and follows the number of a process whose second thread waits in `execve`, until that goes on or is killed. `sched::moves_between_groups` moves threads between groups and CPUs and changes their policies while they run, wait and sleep, and checks that every group counts none in the end.

#### The clock of the kernel tests

Many tests wait until a limit of the kernel has passed, such as the 3 seconds that a silent disk has before others go on without it. One that holds a `skip::idle_time()` (`crates/kernel/src/time/skip.rs`) has the monotonic clock leave out idle time: once every CPU halts with nothing to run, the clock goes on to the next timer of all of them. On that clock each limit is as long as in any other kernel, and whatever runs takes the time that it takes. The wall clock leaves out nothing. The record of a test says in `skipped` how much that was, and `ms` counts what really passed, by the CPU's counter.

QEMU's devices know nothing of that clock. It leaves out nothing while a disk has a command or the serial port has output, but a test must not hold a `skip::idle_time()` while it waits for a network card or any other device of the machine: the limit for the answer would pass at once. `sched::idle_time_is_left_out`, `sched::busy_time_is_not_left_out` and `disks::a_disk_has_its_time` check the clock itself.

### A userspace test

`user::machine_identity` compares the files of `/sys/class/dmi/id` with the SMBIOS table in `/sys/firmware/dmi/tables`, and checks who may read them and the machine's `modalias`. On a Linux whose firmware has no such table it checks that both directories are absent.

`user::configfs`, `user::debugfs`, `user::tracefs` and `user::hugetlbfs` check mounting, options, owners, permissions and the filesystem magic. `user::debugfs` also checks that `provoke-crash/DIRECT` names its crashes and refuses other names, and refuses every name to the root of a user namespace who has the file by a bind mount or an open descriptor. `user::hugetlbfs` also checks the huge page counters and a failed reservation. `user::sysctl_policy` checks the compatibility address randomization, perf and BPF settings and `user::proc_writes` checks the poweroff command. `user::shared_dumpable` has two processes share their memory, one of which makes it undumpable or changes its user, and checks what others may then read of both. `nixos::units` checks that the four mount units are active and that systemd-sysctl can find its settings.

`user::core_pipe` compares the core pattern, the first register note and the thread marked `PF_DUMPCORE` with the IDs of the task that took the signal, once for the leader and once for another thread. `server::coredump` checks the thread ID recorded by systemd and looks for failures to identify it in the journal.

`user::file_queries` checks descriptor queries and tmpfs attributes. `user::older_calls` makes calls that only `x86_64` has and that its C libraries made until a few years ago, `getdents`, `utime`, `utimes` and `futimesat`. `user::vsyscall` jumps into the page that such programs have for `gettimeofday`, `time` and `getcpu`, also with bad stacks and pointers and under filters and a tracer, and compares the registers that a handler sees. `console::vsyscall_none` and `console::vsyscall_emulate` boot with those options, run a program that asks there for the time, and look for the page in the maps and, for `emulate`, for the line in the log. `user::mount_options` checks option errors and mount expiry, and `user::root_mounts` unmounts the root of a private namespace.

Userspace tests run under any Linux-compatible kernel. They live in the `userspace/tests` workspace, and xtask builds them for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, linked statically by `rust-lld`.

A shell script is `userspace/tests/scripts/<name>.sh`, run by busybox `sh`:

```sh
# userspace/tests/scripts/pipe_echo.sh
[ "$(echo hello | cat)" = hello ]
```

A Rust program is `userspace/tests/cases/src/bin/<name>.rs`:

```rust
fn main() {
    std::fs::write("/tmp/probe", b"data").unwrap();
    assert_eq!(std::fs::read("/tmp/probe").unwrap(), b"data");
}
```

The runner starts a new process for each program at `/tests/<name>`. Most names link to `/test-programs`, which calls the `main` selected by the last component of `argv[0]`. The build script of `userspace/tests/programs` puts each source in a module of its own. Compiler diagnostics for those modules point into Cargo's build directory, with the test's file name and line numbers.

A program that needs its own executable starts with a line such as `// standalone: Executes a copy of itself.` Use one for tests that depend on the identity or layout of their executable, supply an ELF note, export symbols, run constructors or load other modules by relative path. The build also keeps common forms of exported symbols, assembly and linker sections separate automatically. Cargo still accepts `--bin <name>` for an individual test.

Either is the test `user::<name>`. Exit status 0 passes, 77 skips, and anything else fails; the last line of output becomes the reason, so print what went wrong to stderr (`cases::fail` does that for programs). A program that needs several CPUs calls `cases::cpu::need(n)`, which skips it on a smaller machine. The runner gives each test 10 seconds, times `EPITAPH_TIMEOUT_SCALE` (xtask writes the scaled limit to `/etc/test-deadline-ms` in the image), and prints the output of a test that does not pass. At the limit it also prints a line for each thread of the test, with its state, pending signals, the times it ran and waited for a CPU, system call and kernel stack, and on Epitaph the kernel lists what each CPU runs and how many tasks wait there; xtask names the kernel's functions and repeats it all in its own output. Then it kills the test and whatever the test started, so that nothing of it runs beside the next one: as the first process everybody else, and as a service everybody else in its control group. A test that fails after half of its time, by an alarm of its own for one, shows what its threads did at that point. A test runs as root. `cases::identity` gives it up in a child (`isolated`, `become_user`, `become_user_with` for a user who keeps some capabilities) and reads back who a process is, `cases::raw` makes system calls without the C library, which would change every thread's ids, and `cases::pty` opens and drives pseudo-terminals. Every image's `/etc/passwd` names the users `user` (1000), `sshd` (74) and `nobody`. Before the first test the runner mounts devpts at `/dev/pts` and brings `lo` up, which Linux leaves down until asked, and every image's `/etc/hosts` names 127.0.0.1 and ::1 `localhost`, so a test may use either loopback address; `cases::trace` holds and steps tracees and names what `wait4` says of them, `cases::filter` writes seccomp filters, `cases::corefile` reads an ELF core back, and `cases::net`, `cases::netlink` and `cases::packet` hold the socket calls, messages and kernel structures the network tests share. A new test runs on both kernels: if it cannot pass on Epitaph yet, list it in `tests/expected-failures`.

`user::loginuid` checks the login UID and audit session in the process and thread directories, their inheritance through fork and exec, the mapping of UIDs across user namespaces and who may start, change and clear a login.

Programs share what they check with through the `cases` library. `cases::supervise` has what a supervisor calls, pidfds, `clone3` and waits with a deadline, and `cases::groups` mounts cgroup2 and makes a group that takes its members with it when it is dropped; `groups::hog` fills one with work, `groups::used` says what several got in the same time, and `groups::touch` uses memory. Comparisons of CPU time hold on a loaded host, and those with the time that passed skip it. `cases::watch_table` is one table of file operations and the inotify events Linux gives for each, which `user::inotify` goes through in `/tmp` and `disk::watches` on the ext4 root: a new operation that touches files gets a row there. `cases::overlays`, `cases::idmapped_mounts`, `cases::unnamed_files` and `cases::access_lists` work the same way: `user::{overlays,idmapped_mounts,unnamed_files,access_lists}` run them on tmpfs and `disk::{overlays,idmapped,unnamed,access_lists}_on_ext4` on the ext4 root. `user::overlay_mounts` goes through the options of an overlay. `user::mount_rights` checks that an overlay changes its layers with the rights of whoever mounted it, that a mount from a more privileged namespace goes on hiding what is below it, and that `..` leads out of no bind mount. `disk::bench_overlay` times `find` and a start of python3 through 20 layers, beside the same on ext4 itself. `cases::namespaces` has the children, maps and pipes the namespace tests share; `user::{mount,pid,user,net,ipc,other}_namespaces`, `user::mount_descriptors`, `user::mount_ids`, `user::proc_hiding` and `user::veth` each leave the machine's own namespaces as they were. `cases::networks` makes a `Machine` out of a network namespace and joins two of them with a `veth` pair, with calls for addresses, routes, settings and links: `user::{forwarding,routing,links,bridge,tun,udp_segments,net_counters,ping_socket,error_queue,ipv6_mtu,arrival_options,own_address}` build routers, bridges and tunnels from them, and send through what they built. `cases::nftables` writes batches and reads what comes back for `user::nftables`, which is about the messages, their errors, generations and events, and for `user::connections`, which sends TCP, UDP, ICMP and fragments through rules of `ct` and NAT.

The IPv6 interface tests use private network namespaces. `user::ipv6_anycast` checks subnet-router membership and delivery, `user::ipv6_generation` checks address generation on veth and TUN, and `user::ipv6_dad` and `user::ipv6_conflicts` exercise duplicate detection and address notifications. `user::ipv6_probes` reflects DAD probes across a veth pair to check RFC 7527 nonces, `user::ipv6_carrier` checks that probes wait for carrier, and `user::ipv6_noarp` changes `IFF_NOARP` during DAD. `user::link_noarp` checks that such a link sends without ARP and answers none. `user::link_multicast` checks which kinds of links start with `IFF_MULTICAST`, and that a router is in the group of all routers only where it is set. `user::ipv6_privacy` follows a temporary address from creation to expiry. `user::ipv6_adverts` sends router advertisements over a veth pair and checks the source, hop limit and MTU used by a UDP socket. `user::ipv6_routers` checks which of two routers a machine sends by, also when the better one does not answer or says that it is a router no more. `user::loopback_address` checks the IPv4 address the kernel adds to `lo`.

`cases::wireguard` speaks the `wireguard` family of generic netlink as `wg` does, and joins two machines of `cases::networks` with a tunnel. `user::wireguard_settings` checks what a new interface is like, every request that is refused with its error, what a dump shows of the settings, one of 9000 allowed IPs among them and one in the middle of which something changes, and who gets a port. `user::wireguard` sends datagrams and streams of IPv4 and IPv6 through tunnels over each, floods one with numbered datagrams, none of which may overtake another, checks what is refused and dropped, and sends over a slow wire, where a socket has to wait for room, and to a peer without a key, where it must not. `user::wireguard_changes` makes one end anew, moves the other to another address and port, replaces keys under traffic, removes peers and interfaces while their packets are on the way, and points an endpoint into its own tunnel. `user::wireguard_namespaces` gives an interface to another namespace, where its sockets stay behind, and then ends the namespace they are in. `user::wireguard_crowd` has a user who is root in a user namespace do all at once with interfaces there: one with 4000 peers goes up and down and is dumped without end, and a tunnel is filled with datagrams. On Epitaph that interface also changes its key all the time and gets messages that mean nothing, either of which keeps other interfaces of Linux from shaking hands. Root's own tunnel has to shake hands and get its packets through meanwhile. Another interface, on Epitaph with 20000 peers, goes up and down faster than they can follow and has to answer requests. `user::wireguard_bench` prints what one TCP stream moves through a tunnel and over the wire alone, how long a ping takes while the tunnel is idle and while a stream fills it, and how many of the datagrams get through that a program sends as fast as it can.

`cases::tcp_peer` is the other end of a TCP connection over a TUN device, which says what a test has it say, and a router on the way there. `user::tcp_unreachable` checks with it what a connection makes of a router that knows no way, and `user::tcp_path_mtu` of one that takes shorter packets only.

`cases::unix` makes Unix socket pairs and sends and receives files over them. `user::unix_model` compares reads and peeks in both directions with a byte queue for streams and a queue of records for datagram and sequenced-packet sockets. It prints its seed and takes it again from `UNIX_SEED` at build time.

`user::epoll_model` writes and reads pipes, changes their interests and waits for a few events at a time. It checks the bytes and the order of the ready list against a model over ten sequences, prints the seed on the console and takes it again from `EPOLL_SEED` at build time.

`user::sendfile_packets` sends a file over a pair of `veth` interfaces and wants at least 32 KiB in each packet on average, also after a header that `TCP_CORK` holds back. `user::sendfile_ends` compares what `sendfile` returns with what comes, on one machine and over such a pair, when the socket is full, the reader slow or gone, the file cut or grown, and the sender interrupted or killed. `user::sendfile_served` sends a file of a FUSE server, which is asked for its size once at most, not for each packet. While the call waits for room others read and write the file, and it can be killed; where the server fails it returns what went before.

`user::local_streams` checks what both ends of a connection on one machine see of each other: sizes and order, full buffers, a slow reader, half-closed and reset connections, edge-triggered events and counters. `user::local_streams_watched` does so while rules, packet sockets, filters and changes of the addresses come and go, which makes such a connection go by segments and back.

`user::link_down_order` watches a link with a route socket and a packet socket in one epoll set while another thread takes it down, takes its carrier or deletes it, and watches both ends of a pair on one machine when one is deleted. The message that the link is down must be there to read when the packet socket has its error, the error when the message that the link is gone is, and that message when the event of its device is.

`user::packet_marks` goes through the options of `SOL_SOCKET` that packet and netlink sockets share with all others, with the values and the rights of each. It follows the mark and the priority of a frame over `lo`, a pair of `veth` interfaces, a bridge and into another network namespace, by what sockets there are told and what `netdev` rules count, also for a long segment that a discipline cuts. It does the same with packets of IP: datagrams with their fragments, the first one to a neighbor included, both ends of TCP connections, and what rules of IP mark as the machine sends it or sends it on. `fq` has to hold frames until their time and to their rate.

`user::native_streams` checks both directions of random TCP connections over loopback and a pair of `veth` interfaces. Each end uses a socket or one of [Epitaph's queues](native.md), with Linux taking only the socket choices. A packet socket comes and goes on loopback as the streams run. The test prints the seed on the console. In a test image, `/tests/native_streams 42 --seconds 60` runs with seed 42 for a minute. The seed decides the streams and how to serve them. Scheduling and where the kernel splits a stream may vary.

`user::overlay_model` changes an overlay of one lower layer, then two, against a model of its names, files and open descriptors. It checks the merged tree before and after a fresh mount, the whiteouts and opaque directories in the upper layer, and that the counts of descriptors, mounts and free inodes return to where they began. `user::overlay_threads` does the same on two lower layers from three threads, each in a directory of its own, all changing and listing a fourth. Both print their seed on the console and take it again from `OVERLAY_SEED` at build time.

The `fuse` cases mount a filesystem that a thread or a process of the test serves. `cases::served` is that server: it keeps a tree in memory, counts the requests it got, and calls a hook with each one first, which may answer wrongly, late or not at all, or notify the kernel. `user::fuse_files` goes through mounting, names, attributes, what is remembered for how long and what the server hears at the end, `user::fuse_pages` through reading, writing and mapping with and without write-back, `user::fuse_requests` through attributes, access lists, locks, `ioctl`, `io_uring` and copies, `user::fuse_rights` through who may use a mount, and `user::fuse_notices` through notifications and further descriptors of the device. `user::fuse_model` changes files at random through calls and mappings, with write-back and without, against a model and what the server has at the end; it prints its seed and takes it again from `FUSE_SEED` at build time. `user::fuse_servers` answers with everything that a server must not, interrupts, dies and aborts. `user::fuse_memory` has a server and a program that writes far more than their one memory group may hold.

`user::fuse_killed` ends programs, with `SIGKILL` and with `SIGTERM`, that wait for a server which has read their request and never answers, among them one that waits for itself through a mapping of its own file, and syncs with such a server around. Linux cannot kill those, so the case is an expected failure there. `user::fuse_stopped` and `disk::fuse_stopped_ext4` stop a server with an `unlink` waiting for it, give links, renames and unlinks on tmpfs and ext4 a second, and kill a second `unlink` that comes to wait in the same mount. `user::fuse_bench` times reads, writes, `stat`, `open` and listings with that server, and runs only when a filter names it.

`user::nfs_client` and `user::nfs_random` run the part of the NFS client that knows its server, `nfs::client`, in a program with a TCP connection to the NFS server of the same Linux; Epitaph has none and skips them. `cases::nfsd` starts that server in a network of its own without nfs-utils: it writes the one export, a tmpfs, to the caches under `/proc/net/rpc` and keeps the names of clients in the place of `nfsdcld`, so that a client may have its opens back after a restart. `cases::nfs_mount` is the program's side of the connection. The first test cuts the connection, restarts the server with and without those names, ends the client's lease with `expire` in `/proc/fs/nfsd/clients/*/ctl` and takes all opens away with `unlock_filesystem`, once and twice, each on its own while a request is under way. The second does these in any order for three seconds while files are opened and closed, and prints its seed. In the end, and in the first test after each, `/proc/fs/nfsd/clients/*/states` must list what the client has open and nothing else, and there must be no client once it has left. Both do so for versions 4.2 and 4.1.

`user::nfs_files`, `user::nfs_away`, `user::nfs_servers`, `user::nfs_deep` and `user::nfs_requests` mount what the NFS server of a Linux machine beside their own has. `xtask` starts that machine with the same test and the word `serves` on the kernel's command line, connects the network cards of the two, and writes the console of the other to a file that ends in `.beside.log`. `cases::nfs_beside` has the machine beside change files, stop and start the server, take its card down and say what clients have open, over a connection of its own. On Linux the same tests run with Linux's own client. `user::nfs_deep` has calls ask the server for a buffer, a path or a program while they are deep in the kernel's stack. With debug assertions the kernel says what each left of that, which must be a page at least, and it stops when a request leaves less than 1 KiB.

The first goes through names, attributes, listings, what users may do, reads by way of memory and past it, mappings, programs, files that others change or replace, a restart in the middle of a read, and a second filesystem below the first, with versions 4.1 and 4.2. The second waits for a server that refuses connections, for one whose machine says nothing more, and until `umount -f`, and ends programs that wait without an end with `SIGTERM` and `SIGKILL`; on Linux only those that wait for an answer, as nothing ends a wait for pages on their way there. In the third `cases::nfs_between` stands between the client and the server: it holds an answer back until the file has changed and another answer came, has a `COMMIT` say that the server restarted while the machine beside empties the file, calls the client without end and does not listen, and answers without end what nobody asked.

`user::nfs_changes` does the same for changes: files that are made, written in pieces and through mappings, cut, appended to by both sides in turn, with the file open here all the while on Epitaph only, as Linux writes over the lines of the others then, renamed, removed while they are open, and written by many threads at once, a user who may write to a file and not read it, a disk of the server that is full, a restart of the server in the middle of a write, and an unmount with pages that the server does not have. After each the machine beside looks at what it has.

`user::nfs_locks` has programs of both machines lock the same files: ranges that split, meet and change their kind, shared locks, what `F_GETLK` finds, `flock` against `fcntl`, waiting for the other machine with and without a signal, and what ends a lock, which is an unlock, a `close`, the last copy of a descriptor, and the end of a process. With a lock each side reads what the other wrote before, also if both wrote different bytes of one page, and neither puts old bytes in the place of the other's. The forms of `local_lock=` that keep locks on the machine are tested on Epitaph only. `user::nfs_lost_locks` restarts the server, which has to know the locks again before others can have them, and then has it forget its client. Programs that relied on a lock have to hear of that until they let go of it, and nothing that they wrote under it may reach the server after another machine had the lock, not even a write that was already sent. It also kills programs that have locks while the server is silent, and waits for a new lock while the server grants none. The same without a server is in `ktest::locks`, where a file of the test's own plays it.

`user::nfs_losses` has the server away for longer than a `soft` mount waits, and checks that `fsync`, `write`, `close` and `msync` tell of what was lost, each opening once, that the kernel's log does where no program is left, that files are then what the server has, that an unmount ends, and that a mount behind autofs comes back. Each of these is a process of its own, so the server is away once for all of them. A mount that waits for longer loses nothing meanwhile, and neither does one whose server forgot its client. `disk::nfs_silent` fills a mount without `soft` until its writer waits for a silent server, and then times a file on ext4, one on tmpfs and a program that takes most of the memory, against the times of before. It is skipped on Linux, which keeps so much for the silent server that it ends the program that needs memory. `services::nfs_down` has a machine go down while its server is silent and a service writes there: process 1 gives `sync` and the unmount as long as `epitaph.disk-patience=` says, here five seconds each, and then switches the machine off.

`user::nfs_requests` counts what the server was asked: at most three requests for a file that nobody has read, and two once its attributes and contents are known. With 64 threads each may look at the directory by itself besides. It makes, renames and removes directories in one that nobody else changes, with two requests at most for each. It reads files whose size changed at the server since a `stat`. With `cases::nfs_between` it holds the answer to one program back while a file or a directory changes, and whoever opens that then must find the change. It has the server fail the part of a request that asks for rights or reads, and cuts the connection before the answer to an open comes, after which the server must have the file open once, and not at all when it is closed or its opener was killed.

`store::fuse` goes through what programs do with files in mounts of bindfs and sshfs, made by root, by a user with a setuid `fusermount3` and by a user in a namespace, and compares them with the directory behind. `apps::libfuse` runs libfuse's own tests, and `apps::podman` has a user's containers on fuse-overlayfs as well.

`user::schedstat` checks the format of `/proc/schedstat` and `/proc/self/schedstat`, then pins two processes to one CPU, each wanting 400 ms of it, and checks that each waits in the run queue at least half as long as the other runs, over more than one turn, and that the CPU's counts grow to match.

`user::loadavg` checks the format of `/proc/loadavg`, that `sysinfo` gives the same averages and about as many threads, and that `ctxt` in `/proc/stat` grows across a sleep. Then three threads spin until the averages take a sample, and each average has to move at least as far toward three as Linux's arithmetic takes it in one. `sched::io_waits_count` puts a kernel thread to sleep waiting for I/O and checks that it is in the `D` state and counted among the tasks blocked on I/O until it wakes.

`disk::cpu_waits` reads from the disk past the page cache and sleeps for moments, on one processor, until `/proc/stat` has ticks of `iowait` and of `irq` or `softirq` for it, and checks that all its columns together grow as fast as the clock. `sched::disk_wait_time` checks that a CPU's wait for I/O starts and ends with that of a thread, and `sched::interrupt_time` that a kernel timer's work counts as deferred and only once.

`sched::stolen_time` says in the place of the host that it took the CPU from a thread, and checks that neither the clock of the thread nor its group nor the CPU's own times have that, that the group may still run, and that the thread lost nothing else. `sched::stolen_idle_time` does so while the CPU has nothing to run, and `sched::stolen_time_from_outside` while another CPU reads the clock of the thread, which must not go back, and charges it. `user::stolen_time` runs a thread alone on a CPU and checks that its clock and the `steal` of `/proc/stat` together are no more than the time that passed. It sees stolen time only on KVM, on a host with more to run than it has CPUs. `cargo test -p sched` plays a host on Arm that answers, refuses or answers nonsense at each step of the questions for its counter, and `ktest::aarch64::stolen_time_area` reads one from a page in its place and leaves other revisions of the layout alone. No test makes the calls to a host that has a counter.

`user::late_writes` has threads write to memory without pause while another one makes it read-only, unmaps it with its page table, or maps other memory in its place, and checks that nothing is written there once that call has returned. On a host with more to run than it has CPUs, many of these calls find the CPU of a writer taken away, whose TLB KVM then flushes. `smp::flush_left_to_host` says in the place of the host that a CPU is taken away or back, and checks each time whether a change waits for that CPU or has the host flush its TLB, that a program there reads what is mapped afterwards, and that a barrier, a change to the kernel half and the end of an address space wait for it in any case.

`user::cgroup_cpuset` checks the files of the `cpuset` controller and what a list may look like, then which CPUs groups have as those above them get fewer or more. It keeps a process that computes, one that sleeps and one with several threads in a group while its CPUs change, moves them between groups, forks into groups with `CLONE_INTO_CGROUP`, and has three processes fork 25 children each while the CPUs of their group go back and forth, after which every child has to have the last ones. It also checks that `sched_setaffinity` takes only CPUs of the group and is remembered when the group gets others, that a user cannot move a process of root's to other CPUs, and that a ring's poller stays within the group.

`user::psi_cpu` pins two busy tasks in one cgroup to the same CPU for four seconds. It checks the pressure averages and totals, watches thresholds with poll and epoll, and disables and resumes accounting. `disk::psi_stalls` checks the I/O and memory stall totals after direct reads and throttling at `memory.high`.

`disk::cgroup_protection` reads files in one group with `memory.low` or `memory.min` and then in one beside it, below a full group, and checks what is left of each with 4 MiB to spare, as Linux charges pages ahead on each CPU. It also checks that `memory.low` gives way and is counted when nothing else is left, that a process ends before `memory.min` does, and what `memory_recursiveprot` gives a group further down. `pressure::memory_low` has the whole machine run short, in the boot with 256 MiB of memory, and checks that the files of the group without protection go first. On Linux it turns off reclaim by generations of pages meanwhile, which passes over a protected group once and takes from it when it meets it again.

`disk::stores_in_order` and `cairn::stores_in_order` store to the 1024 pages of a shared mapping in order. That may take 128 faults, in one of ten rounds at least, as a writeback that comes by makes the pages read-only. Each store has to be on the disk after `msync`, also while a thread syncs the file all the time, and one after a writeback sets `mtime`, whichever page it is to. `ktest::storage::ext4_stores_in_order` and `ktest::cairn::mapped_stores_in_order` check which pages one fault readies, around a hole and a page that is not in memory, and that a program that stores to every 16th, 17th, 64th or 65th page gets no others.

`disk::starved_sync` and `cairn::starved_sync` have eight processes of a group with a `cpu.max` of 1 ms in each second write and sync files. For four seconds the limit is lifted for 20 ms and set again, over and over, so that the group stops wherever it is, and a process outside syncs a file of its own and one of each of the eight. None of its `fsync` calls may take three periods, as they do when a process can stop with the journal or a lock of the file in hand. The time until the group gets more is much longer than a busy host holds an `fsync` up. `user::cgroup_cpu_max` checks that a quota also holds the thread that polls a ring, and that this one ends without time left.

`user::wake_bench` prints how late a timer fires and how long a request through a pipe takes to be answered, as the median, the 99th percentile and the worst, on a machine that has nothing else to do, one busy thread for each CPU, and two, and how much the busy threads get done meanwhile. Its last line, `wake_messages`, is the time many senders and receivers take to pass their messages.

`user::read_bench` prints what a call costs that copies to the program: reads of 64 bytes to 1 MiB of a file on a tmpfs into a buffer at the start of a page, 16 bytes behind it (`_malloc`) and 1 KiB behind it (`_within`), of a small file with `open` and `close`, of a file too large for the CPU's caches (`_cold`) and into new memory, and a write with the read of it through a pipe and a Unix stream.

`user::share_bench` prints what twenty-one calls cost, from `getppid` to mapping a page and reading memory that nobody wrote to, for one thread alone, for each of four threads that make them at once (`_threads`), and for each of four processes (`_processes`). Every thread has files, sockets and memory of its own, so where the second number is above the first the threads wait for something the kernel keeps for all of them, and where the third is, for something it keeps for the whole system.

`user::gap_bench` prints for how long others wait while a thread frees, protects or forks 1 and 16 GiB: another process on its CPU (`same_cpu_gap`) and another thread that uses other memory (`same_memory_gap`), and how long the call takes. A filter has to name it.

`user::poll_bench` prints what a `poll` of 1, 10 and 1000 event counters costs that finds none ready (`_idle`) and one that finds the last (`_ready`), and what a call costs that names a thread by its number, next to 50 processes of ten threads each: the caller's own, another of its process, and the first and another one of one of those: `sched_getscheduler` and, with `_kill`, `kill` with signal 0.

`user::connections_bench` prints what a connection costs beside 100, 10,000, 60,000 and 500,000 others that wait in `TIME_WAIT`, and beside up to 60,000 open ones: the time to make and end one, the time of a byte there and back over a link, from one CPU and from all at once, and the memory of one of the others. It makes no more others after 8 seconds or with less than 256 MiB free, so a small or slow machine stops earlier. It runs only when a filter names it, on an emulated machine with `EPITAPH_TIMEOUT_SCALE` raised.

`user::inotify_bench` prints what reading, writing and opening a file costs four processes, each with one of its own, while nobody watches anything (`_unwatched`), while a `fanotify` group hears of every event in another filesystem (`_others_filesystem_watched`), and while somebody watches 8192 other files (`_others_watched`).

`user::sched_bench` prints how a machine does whose CPUs all have work: what a thread costs that starts and ends, how soon two and a half jobs for each CPU are done, how many small jobs a second a pool of workers takes off a queue, and how many steps a second a build makes whose every step is a program, with how late a thread wakes meanwhile.

Tests of `io_uring` and AIO make the calls themselves, through `cases::uring` and `cases::aio`, which map the rings and fill in the entries but hide nothing. `user::uring_setup` is about sizes, flags and waiting, `uring_files`, `uring_net`, `uring_buffers`, `uring_poll`, `uring_links` and `uring_wait` about the operations, `uring_register` about what a ring keeps, `uring_sqpoll` about rings with a polling thread, `uring_sqpoll_share` about what that thread gets of a CPU alone and beside a program that never rests, `uring_ends` about rings, threads and programs that go away with requests under way, also when the next program is a set-user-ID one, `uring_exec_fill` about a worker that still fills the memory of a program that ran another and lets go of that address space last, `uring_limits` about programs that submit without end and take no result and about users who take all they get, `aio_memory` about the same for AIO and the sizes of contexts that programs ask for, `aio_called_off` about polls that another thread calls off as they begin, and `uring_many` about what each of tens of thousands of requests costs, those that wait for a worker among them. `disk::uring_stress` submits random entries with random flags from several threads, to rings that others meanwhile close, register files and buffers with, unmap, share with a child and take along when they run a program or are killed, and then looks for descriptors, inodes, blocks and memory that did not come back. It prints its seed; built with `STRESS_SEED` and `STRESS_SECONDS` in the environment it repeats a run or takes longer, with `EPITAPH_TIMEOUT_SCALE` raised to let it. `user::uring_bench` prints what a request costs alone and in batches of 32, next to the same calls made one by one. The index arithmetic, the checks of entries, restrictions, buffer rings and slots are the host's to test, `cargo test -p uring`.

Tests of `ptrace` hold their tracees through `cases::trace`, and tests of core dumps read the files with `cases::corefile`. `user::ptrace_storm` has tracers and tracees do as they like for a second, and looks for what is left of them. It writes its seed and what happened to the console, so both are in the log of the boot. `STORM_SEED` in the program starts it from a seed again, though with several CPUs not everything comes in the same order, and `STORM_SECONDS` makes it go on for longer than CI has time for, within the deadline of a test.

### A nix test

A shell script `userspace/tests/nix/<name>.sh` is the test `nix::<name>`, run by busybox `sh` like any userspace script, in the `nix` boot. The programs' commands are linked from `/nix/profile/bin`, so a script starts with `PATH=/nix/profile/bin:/bin`.

The dev shell names the store paths of bash, coreutils, python3, openssh, curl and cacert from the flake's nixpkgs for each arch, in `EPITAPH_NIX_X86_64` and `EPITAPH_NIX_AARCH64`, without fetching them. Building the `nix` boot runs `nix build --max-jobs 0` on them, which fetches them and their closure from the binary cache and never builds, and packs the closure as it is, modes and links kept, with cacert's bundle linked as `/etc/ssl/certs/ca-certificates.crt`. The closure is about 240 MiB on x86_64 and 260 MiB on aarch64.

`nix::glibc_ipc` calls glibc's `timer_create` with a thread to start, its message queues, System V IPC and scheduling policies from python3.

`nix::ssh` starts sshd as root on 127.0.0.1 with privilege separation and the seccomp sandbox on, makes its keys itself, and logs in as `user`: it checks a command's output and exit status, a file copied with `scp`, that another key is refused, that the process facing the network is user 74 in `/var/empty` under a filter, and a shell on a pseudo-terminal, which a Python program types into (`tty`, `stty size` before and after the window changes, `^C`, `^Z` and `fg`). It prints the time of a login as `bench ssh_localhost_true`.

### A store test

A shell script `userspace/tests/store/<name>.sh` is the test `store::<name>`, run in the `store` boot, where nix manages the store of the ext4 root. It starts with `. /libexec/store/setup.sh`, which sets `PATH`, `BASH_PATH`, `COREUTILS_PATH` and `fail`, and the first time also loads what the host's nix knows of the store paths from `/nix/registration` into nix's database, makes them roots and writes `/etc/nix/nix.conf`. `import /libexec/store/run.nix` gives `run name script`, a derivation that bash builds with coreutils, so no test needs a compiler or the network. nix runs without its sandbox unless a test asks for it with `--option sandbox true`. `is what got wanted` fails with both values when they differ.

`store::evaluate` checks values, imports and an error; `store::build` nine derivations built four at a time, the modes, owners and mtimes of what they leave, a rebuild that does nothing, `--check` and a failure; `store::substitute` a binary cache served over loopback HTTP and one with damaged archives; `store::daemon` an ordinary user who builds through `nix-daemon`'s socket; `store::collect` garbage collection; `store::verify` the hash of every path that came with the disk. `store::sandbox` builds in nix's sandbox, and has builds that reach for a file, a store path, a server and a process of the machine fail there and succeed outside. `store::unshare` runs `unshare`, `nsenter` and `lsns` of util-linux, `store::landlock` its `setpriv` with rules for a few files, `store::bubblewrap` a box made by root and one by an ordinary user, `store::container` a rootless container of `runc`, `store::crun` containers of `crun` set up as podman does, on an overlay of three layers given other owners by ID-mapped mounts, with limits, a seccomp profile, hooks and a device filter, `store::writable` nix in a store that is an overlay over one that takes no writes, as NixOS's images have, `store::acl` `setfacl`, `getfacl`, `cp -a` and `mv` between the disk and a tmpfs and over an overlay of both, and `store::network` a network namespace that iproute2 joins to the machine with a `veth` pair. `store::router` has iproute2 build a router with two bridges, a VLAN and a rule of its own, and `store::tunnel` runs `wireguard-go` between two namespaces. `store::wireguard` has `ip` and `wg` join the kernel's WireGuard with itself and with `wireguard-go`, `wg syncconf` and `wg setconf` read back what `wg showconf` wrote, and `wg-quick` bring up a tunnel with a name server and a default route. They print the throughput of an `iperf3` stream each way, as `bench store_forwarded`, `bench store_tunnel`, `bench store_wireguard` and `bench store_wireguard_go` with their `_back`. `store::filter` puts a router between two hosts under rules of `nft`, then of `iptables`, checks what gets through, what is translated, which interfaces rules see of a packet that leaves and that both tools list what they were given, follows the changes with `nft monitor` and the connections with `conntrack`, loads a set of 50000 addresses, and prints the throughput through a ruleset with and without masquerading, as `bench store_filtered` and `bench store_masqueraded`. It also runs commands from ipset's own tests, restores a saved set and checks what a rule matches across a swap and what packets add. `store::bench_ipset` times `ipset restore` of 100000 addresses and counts the packets a rule matches during a UDP stream over loopback, with 100000 and 1000000 entries. `store::bench` prints the times of `nix --version`, of an evaluation, of ten builds and of none. After the boot, `store::fsck` has `e2fsck` look at the disk.

The dev shell names the store paths in `EPITAPH_STORE_X86_64` and `EPITAPH_STORE_AARCH64`, which are fetched as the nix boot's are. The disk is `build/<arch>/store.img`.

`store::liburing` runs liburing's own tests of `io_uring`, four at a time, each in a directory and a network of its own. `userspace/tests/liburing` builds them for both architectures from the version nixpkgs has, as a package that xtask adds to the disks, with `liburing-tests <name>...` to run them: a test fails when it exits with anything but 0 or 77, which says that it was skipped, or takes more than 15 seconds, and one that failed is tried once more alone, since some of them measure time. The script names those it leaves out, each with the reason; those that only take long are in `apps::liburing`.

`store::bridge_filter` puts two hosts on ports of a third namespace's bridge. It checks the listing and packet counts of a bridge rule, ingress and ARP drops, namespace and per-bridge switches, one visit to IP prerouting on local delivery, destination translation to the bridge and to another host with a cold neighbour cache, reply tracking, physical port matches and physical keys in ipset. `store::bridge_devices` checks the connection states and counts of a fragmented echo and its reply, egress on a list of devices, ingress by prefix across a rename, `dup`, `fwd` and IPv6 isolation. `store::bridge_tags` sends tagged and untagged traffic over the same ports and checks the VLAN switch and payload match. `store::bridge_namespaces` counts visits to IP prerouting on both sides of a namespace boundary over veth, macvlan and VLAN links. `store::bridge_wire` counts them on both ends of a veth pair that leads from a port of the bridge to an interface of the same namespace. It also exercises ipvlan on Linux. Epitaph has no ipvlan driver.

`store::bridge_tools` runs nixpkgs' `ebtables-nft` and `arptables-nft` on the same topology. `store::bridge_docker` writes out Docker's forwarding rules for two networks with inter-container communication disabled and checks isolation on both bridges, between them and with a user exception.

`cargo xtask bench store::bench_bridge --arch aarch64 --kernel both --rounds 7` counts frames received across a bridge during a three-second stream of 64-byte UDP messages. It times the bridge alone, ten iptables forwarding rules with `br_netfilter` enabled and ten native bridge rules, taking the median of seven boots. A comparison kernel without the bridge sysctls runs the first case alone.

`store::bench_tunnels` streams TCP and sends 64-byte datagrams through an `ipip`, a `gretap` and a `gre` tunnel behind UDP, beside the `veth` pair that they go over, and adds 500 and 2,000 tunnels in one batch each.

### The hello boot

`cargo xtask test hello --release` has nix build GNU hello from the derivation nixpkgs has for it: the stdenv unpacks the source, patches and runs `configure`, compiles, links, runs the package's own tests and installs, in some thousands of processes. `hello::build` passes when the program greets and the store path hashes to what the binary cache has for it, so every byte that the kernel moved on the way was right. It prints the time as `bench hello_build`. The boot takes two to four minutes, so it runs only when a filter names it.

`EPITAPH_HELLO_X86_64` and `EPITAPH_HELLO_AARCH64` name the derivations, which entering the dev shell instantiates. Building the disk, `build/<arch>/hello.img`, fetches what they are built from out of the binary cache.

### An apps test

A shell script `userspace/tests/apps/<name>.sh` is the test `apps::<name>`: a program that people run on servers, doing what it is for. It starts with `. /libexec/apps/setup.sh`, which sets `PATH` and `HOME` and gives `fail`, `until_ <command>`, which waits until a command succeeds, and `bench <name> <command>`, which prints its time. `cargo xtask test apps --release --kernel both` compares the two kernels. `apps::java` has eight threads make garbage under each of four collectors, which lean on `madvise`, guard pages and `membarrier`; `apps::node` serves and fetches over HTTP; `apps::valkey` and `apps::postgres` kill a server under load and look for what it had committed once it is back; `apps::git` commits, packs, checks and clones a repository; `apps::podman` runs containers on the overlay driver as root and as a user with subordinate ids, with crun and runc, builds an image, and uses volumes, limits, user namespaces, `exec`, `stop` and `commit`. On podman's default network it reaches the machine, another container, also by its name, and a machine beyond, and a published port from each side, with netavark's rules for nftables and for iptables. `apps::podman_start` prints the mean time of ten `podman run --rm` of a small image as `bench podman_run`. `apps::fio` has fio write and verify a file on the ext4 root, and read and write it with a queue of 32, through `io_uring`, with and without registered files and buffers, through `libaio` and with plain calls, and prints the rates of random 4 KiB `O_DIRECT` reads as `bench fio_...` lines. `apps::qemu_img` has QEMU's block layer write, read, convert and compare disk images through Linux's AIO and through `io_uring`.

The dev shell names the store paths in `EPITAPH_APPS_X86_64` and `EPITAPH_APPS_AARCH64`. With their closure they come to almost two gigabytes, so the disk, `build/<arch>/apps.img`, is built only when a filter names one of these tests.

### Reverse proxies

`apps::bench_proxy` measures what one CPU of a reverse proxy does, and runs only when a filter names it. It takes nginx, haproxy and every program of its disk whose name begins with `upstreamer`, one after the other, each with one worker on a CPU of its own. For answers of 1 KiB, 64 KiB and 1 MiB over HTTP/1.1, and of 1 KiB over HTTP/2 with TLS, it prints the requests a second and the time that the CPU spent on each, the kernel included, as `bench <proxy>_<size> ... req/s` and `bench <proxy>_<size>_cpu ... ns/req`. `direct_<size>` is the same load without a proxy. A line `idle` has the idle share of each CPU, which says who was the limit. A request that fails, an answer of another size and a body that is not the origin's fail the test.

```sh
EPITAPH_TIMEOUT_SCALE=4 nix develop -c cargo xtask bench apps::bench_proxy --kernel both --rounds 5
```

The dev shell names the proxies and `h2load`, which makes the requests, in `EPITAPH_PROXIES_X86_64` and `EPITAPH_PROXIES_AARCH64`. More store paths there are measured too:

```sh
nix develop -c sh -c 'EPITAPH_PROXIES_X86_64="$EPITAPH_PROXIES_X86_64 /nix/store/...-upstreamer" EPITAPH_TIMEOUT_SCALE=4 cargo xtask bench apps::bench_proxy --arch x86_64'
```

The origin is `userspace/tests/origin`, one thread that answers from memory and does little else, so that a CPU of it can feed a proxy on another. The proxy has CPU 1, the origin CPU 3 and the clients CPUs 0 and 2, all in one machine, so this says what loopback does and nothing of a network card.

For the card, the clients and the origin run on the host, on the other side of a tap device, and the machine has one CPU and nothing but the proxy on it. This takes a Linux host with KVM and `/dev/net/tun`, and `h2load`, `ip` and `python3` in the `PATH`:

```sh
EPITAPH_TIMEOUT_SCALE=4 unshare -rn userspace/tests/apps/lib/outside.py \
    cargo xtask bench apps::bench_proxy --kernel both --rounds 5 --cpus 1
```

`EPITAPH_TAP`, which `outside.py` sets, gives the machine a second virtio card on that device, with vhost. A run in which a request took 200 ms longer than most did, as after a packet that was lost, is repeated up to four times on either kernel, and a line `stalled <proxy>_<size> <runs>` says how often.

### Loop disks

`disk::mapped_direct` moves 1 MiB at once through mapped disks on the spare disk, which each kind of disk takes in parts of another size. `disk::mapper` makes, reloads, renames and removes disks with `dmsetup`, one of which fails or forgets writes and one logs them, and `disk::luks` makes LUKS1 and LUKS2 volumes with `cryptsetup`, damages their headers, and suspends, resumes and resizes one. In the `luks` crash workload, a volume holds the filesystem of the `loop` workload: the checker opens the volume that the other kernel made and was writing when the power went. `swap::encrypted` has a swap area on a `crypt` disk. `cargo xtask bench swap::crypt_timings` prints the throughput of a disk with and without `crypt` on it, for 4 KiB and 1 MiB at a time, one at a time and 32 at once. The `mapper` tests of `ktest` put tables on disks in memory that hold requests back, get lost or note what reaches them, among others while no memory is left for the contents of files, and look for round keys on the stack that made, used and dropped them. `cargo test -p aes` checks the instructions and the bitsliced code against FIPS 197, IEEE 1619 and each other, and `cargo test -p mapper` the tables and answers.

`disk::loop` checks the control and disk ioctls, sysfs and uevents. `disk::loop_parts` rereads a partition table and `disk::loop_direct` mixes cached and direct transfers. `disk::loop_errors` attaches the files of the spare disk that have a bad block, and that disk itself: reads of any size and writes of a part of a block fail where the file does and are right elsewhere, and an `fsync` says that the block was not written, on the loop disk and on a filesystem on it. `disk::loop_mount` makes ext4 filesystems in files on ext4 and tmpfs, mounts another image inside each, and checks them after unmount. `pressure::loop` writes to the inner and outer filesystems together. In the `loop` crash workload the writer reports a file after its inner `fsync`. The next boot replays both journals, checks the reported files and runs `e2fsck` on the unmounted image.

`apps::loop_io` uses fio with libaio and `O_DIRECT` on the disk, with a buffered 128 MiB file on ext4 underneath. Each combination of direction, sequential 128 KiB or random 4 KiB requests and queue depth 1 or 32 runs for two seconds. Run the two guests in turn with `--kernel both --release --jobs 1`. The numbers include the effect of the backing file's warm page cache.

### Linux Test Project

`apps::ltp` runs the syscall, PTY, watch queue and file locking lists of LTP
20260930. The syscall list includes pipes and System V IPC. Like the other
apps tests it runs only on request.

```sh
nix develop -c cargo xtask test apps::ltp --arch aarch64 --kernel both --release
EPITAPH_LTP="statx03 pipeio_1" nix develop -c cargo xtask test apps::ltp --arch aarch64 --kernel both --release
```

`userspace/tests/ltp` builds the programs and their helpers with the host's
clang and the target's glibc. The apps disk carries them as a Nix package.
`ltp-tests` reads names and arguments from the release lists. It runs four
cases at a time, each in its own directory and mount, IPC, UTS and PID
namespaces. Cases that use a loop disk take turns, since two concurrent
users of `LOOP_CTL_GET_FREE` can get the same number. Their images live on
the root disk and use ext4 with 4 KiB blocks unless the case specifies
another size. After four seconds it kills the namespace's init along with the
test's descendants, and names and detaches the loop device that a killed case
leaves. A line in the boot log under `build/test-logs` gives
the name, result, exit status and any diagnostic. Only exit zero passes.

`userspace/tests/apps/ltp.sh` lists exceptions by reason. The reference
machine is the aarch64 Linux guest. `EPITAPH_LTP` takes space-separated
names from the first column of the lists, including exceptions, so a case
can be checked on its own. Unknown names fail the run.

### xfstests

`xfstests::check` runs [xfstests](https://git.kernel.org/pub/scm/fs/xfs/xfstests-dev.git),
the tests that Linux's filesystem developers share, on ext4. It has a boot of
its own, `xfstests`, which runs only when it is named: a machine with 3 GiB of
memory, a small ext4 root with the suite and its tools from nixpkgs, and three
blank virtio disks that sparse files on the host hold. The suite keeps one
filesystem on the first (`TEST_DEV`, 6 GiB), makes a new one on the second for
most tests (`SCRATCH_DEV`, 8 GiB) and logs writes to the third
(`LOGWRITES_DEV`, 4 GiB).

nixpkgs builds the suite without liburing, and its programs then say that the
kernel has no `io_uring`. `userspace/tests/xfstests/uring.nix` builds the three
that use it, `feature`, `fsx` and `uring_read_fault`, and `check.sh` puts them in
the place of the suite's own.

```sh
nix develop -c cargo xtask test xfstests --arch x86_64 --kernel both
EPITAPH_XFSTESTS="generic/013 ext4/001" nix develop -c cargo xtask test xfstests --arch x86_64
EPITAPH_XFSTESTS="-g log" EPITAPH_XFSTESTS_MKFS="-b 1024" nix develop -c cargo xtask test xfstests --arch x86_64
```

`EPITAPH_XFSTESTS` holds the arguments of the suite's `check` and defaults to
`-g quick`. `EPITAPH_XFSTESTS_MKFS` and `EPITAPH_XFSTESTS_MOUNT` hold options for
`mkfs.ext4` and for `mount`. The disks also hold what a test finds missing: a
test that needs a feature the kernel does not have says `[not run]` and why,
which is no failure. generic/455, 457, 482 and 757 replay a log of writes onto a
thin volume, for which a plain one stands in on a kernel without the target
`thin-pool`. `userspace/tests/xfstests/lib/exclude` lists the tests that
a run of a group leaves out, each with the reason. A test that is named runs
even so.

`EPITAPH_XFSTESTS=short` is what CI runs on Epitaph: the quick group without the
tests and groups in `userspace/tests/xfstests/lib/not-short`, which gives the
reason for each. They take long, need what Epitaph lacks, or do not run on Linux
in this boot either. The others all have to run, so in `short` a test that says
`[not run]` fails the boot: a feature that no longer shows would otherwise take
its tests along unseen. A new version of the suite brings tests that have to
pass or go on the list, and a feature that Epitaph gains takes its tests off it.

Every line of `check` is in the boot's log after `xfstests:`, with the first
lines of the difference for a test that fails. After most tests `check` has
`e2fsck` look at the filesystems that it used. Each test runs in a control
group, through stand-ins for the commands of systemd that `check` uses, and
what is left of it ends with it. A test that takes more than two minutes is
killed and fails. The run stops at one that does not end even then, and shows
where its tasks wait. All tests together have 18 minutes, so the `auto` group
takes several runs with a part of its names each. `EPITAPH_TIMEOUT_SCALE` scales
both limits.

Results are worth comparing with the same version of Linux every time. The
dev shell's `EPITAPH_LINUX_X86_64` and `EPITAPH_LINUX_MODULES_X86_64` name its
kernel and modules; `nix develop -c env` with other store paths boots another
kernel, such as nixpkgs' `linuxPackages_6_18.kernel`.

### A debug test

A shell script `userspace/tests/debug/<name>.sh` is the test `debug::<name>`: a debugger or a tracer at work on a real program, with its own idea of what it sees. It starts with `. /libexec/debug/setup.sh`, which makes the scratch directory `$dir` and gives `fail`, `has <file> <pattern>...`, which fails unless the file has a line for each pattern, and `debug`, which is gdb without questions. Most scripts debug `/libexec/debug/target`, built from `userspace/tests/debug/src/target.rs` without optimization and with its debug information, so a backtrace names its functions, arguments and lines. `debug::gdb` stops at breakpoints, steps, calls a function, walks through shared libraries and threads and watches a variable, `debug::gdb_attach` takes hold of a running process and lets it go, `debug::gdb_core` opens a core file the kernel wrote, and `debug::strace` follows a pipeline, counts calls, traces through a filter and injects faults. After the boot, `debug::fsck` has `e2fsck` look at the disk.

The dev shell names the store paths in `EPITAPH_DEBUG_X86_64` and `EPITAPH_DEBUG_AARCH64`, and the disk is `build/<arch>/debug.img`.

QEMU hangs when an emulated CPU runs into a data watchpoint, whichever kernel the guest runs. xtask adds the word `emulated` to the kernel command line of every emulated machine, and `cases::trace::watchpoints_hang` and `debug::gdb` read it in `/proc/cmdline` and leave those parts out.

QEMU also misses a store to code that another emulated CPU is just translating, which then runs the old instructions until the next store to the page. `user::translator_code` gives its native programs the word `emulated` there, and those repeat the store that ends the loop of another thread.

### A firmware test

A shell script `userspace/tests/firmware/<name>.sh` is the test `firmware::<name>`, a Python program that takes `userspace/tests/firmware/lib/lib.py` from `/libexec/firmware`. That mounts efivarfs and has helpers to read, write and remove a variable. Each machine has a copy of OVMF's or AAVMF's variable store, most of which xtask fills beforehand, as the firmware writes only some KiB in a second under a hypervisor. QEMU gives Linux's `-kernel` to the firmware there, which starts it as it does any other.

`firmware::files` checks the contents, attributes, flags and errors of efivarfs, `firmware::threads` writes and reads from four threads beside programs that keep vector registers and memory busy, `firmware::programs` has `bootctl` and `efibootmgr` change what the firmware starts, `firmware::sysfs` reads `/sys/firmware/efi`, and `firmware::clock` reads and sets `/dev/rtc0` on `aarch64`, where only the firmware has a clock. `firmware::restart` leaves a variable. xtask then boots the machine once more with the same store, where that test looks for it. In this second boot `firmware::full` fills the store until it refuses more. The firmware takes minutes to clear a store as full as that when the machine starts, so there is no boot after it. The console of that boot is in the log that ends in `again.log`.

The kernel tests under `ktest::firmware` make the calls themselves. One points a call at an address that nothing is mapped at, and checks that the kernel survives and makes no other.

`console::firmware_reset` has the firmware reset the machine, with `reboot=efi`. `console::el2`, `console::no_clock`, `console::no_serial`, `console::sbsa` and `console::serial_and_screen` boot aarch64's kernel on machines that are not QEMU's usual `virt`: with the firmware at EL2, with a clock that nothing names, without a serial port, on `sbsa-ref`, and with a screen but no `console=`. No board of QEMU's has a 16550 in its SPCR table, or needs the ACPI reset register, so `ktest::aarch64` plays the registers of both in memory.

`console::dead_disk` restarts a machine with two disks, one of which takes longer for a flush than the 3 seconds that `epitaph.disk-patience=3` has the kernel wait. The log must name that disk, the machine must reset, and xtask reads from the image of the other disk what the guest wrote. `disks slow-flush` in a script gives its machine these disks. `ktest::disks::dead_disks_hold_nothing_up` has three silent disks share one limit, beside one that never stops and one that works.

`console::silent_disk` and `console::slow_disk` have two disks with an ext4 filesystem each, which `disks silent` and `disks slow` make, and write 24 MiB to the second one before a `systemctl reboot -f`, which leaves the unmounts to the last steps of PID 1. `epitaph.disk-patience=3` has PID 1 wait 3 seconds for a disk that gets nowhere. The silent one takes 8 MiB and then answers no write any more: PID 1 has to give it up, and not before those 3 seconds, and the first disk must be closed and have its file. The slow one takes 4 MiB in a second, 6 seconds for all of it, which is longer than that: it must not be given up, and have the whole file. `console::slow_journal` has a second disk that takes 2.5 MiB in a second and makes 2560 directories on it, which are 10 MiB in the journal and as much again at their places: that must not be given up either. Each script says with `least` how long the disk takes at the least, so none passes with a disk that was faster than PID 1 waits. `e2fsck` must find nothing to repair on the disk that works, nor on the slow ones.

`console::patience` leaves a process that needs 11 seconds after its `SIGTERM` to a `systemctl reboot -f`. PID 1 has to say after ten that it waits for it, and the process has to come to its end before the machine restarts.

`console::noruntime` boots with `efi=noruntime`, where there are no variables and no `/dev/rtc0`, and the time is still right.

The dev shell names the store paths in `EPITAPH_FIRMWARE_X86_64` and `EPITAPH_FIRMWARE_AARCH64`, and the disk is `build/<arch>/firmware.img`.

### A service manager test

`services::bus_private` uses two direct D-Bus connections to PID 1. The caller starts a service, reads its properties, signals it and tries to start a masked unit. The other peer sees the job finish and the service go away without subscribing. The test also checks that PID 1 closes passed descriptors and rejects a malformed frame, and that an ordinary user cannot connect.

`services::managed_oom` runs the test client inside `systemd-oomd.service` against `/run/systemd/io.systemd.ManagedOOM`, checks the initial `SubscribeManagedOOMCGroups` snapshot for a slice with `ManagedOOM*=` and `OOMRules=` settings, verifies updates as a service starts and stops, and checks that callers outside `systemd-oomd.service` receive `org.varlink.service.PermissionDenied` and that malformed, truncated or oversized frames close only their own connection.

`services::scope` and `services::scope_pidfd` start a scope in a transient slice with a child of the test client, once by PID and once by passing a pidfd over the private socket. They check the child's cgroup and the slice's memory limit, stop the scope and wait for the child's signal exit and `UnitRemoved`. `services::attach` also moves a second child into a subgroup of a delegated scope and checks that stopping it reaches both children.

`services::transient` starts a oneshot over the private socket, checks that the command saw its unit file and waits for `JobRemoved` with result `done`, then `UnitRemoved` and the file's removal. In `services::transient_slice` the command reports its own cgroup and the memory limit of the auxiliary slice made with it. `services::set_properties` changes a running service's `memory.max` over the same socket and checks that its PID stayed the same.

A shell script `userspace/tests/services/<name>.sh` is the test `services::<name>`. It runs as part of `tests.service` on the machine the manager runs, acts on the units of `userspace/tests/services/units` through `systemctl` and `journalctl`, and shares the functions of `userspace/tests/services/lib`. `/usr/lib/epitaph/peer`, from `userspace/tests/services/src/peer.rs`, is what the units run where a shell cannot play the service: it takes sockets, sends notifications and looks at its own credentials. `probe`, from `probe.rs` beside it, tries what a sandbox may forbid and prints what the kernel answered.

`as_service <settings> <script>` of `lib` runs the script in a service with those settings and prints what it said, so a test of the sandbox is a list of settings and what a service sees and may do under them: `services::files`, `temporary` and `root` are about files, `kernel` about `Protect*=` and `PrivateDevices=`, `namespaces` about the other `Private*=` settings and the namespaces a unit joins, `calls` about those that refuse system calls, `schedule` about policies and processors, and `dynamic` about `DynamicUser=`. `services::bench` times the start of a service with nginx's hardening and without.

`services::crowd`, `flood` and `asks` run `peer` as an ordinary user who holds more connections than there are, sends notifications without end, and asks about 31000 units that do not exist, while root starts and stops services and times the answers. After the flood the log still has to hold what the kernel said. `services::turnover` has transient services, scopes, mounts, instances and output streams come and go by the hundred, each with a name of its own, and compares the units there are and the manager's memory at rest. `peer turnover <kind> <rounds>` does so for longer, and from 1000 rounds on also fails if a round takes longer late than early. `services::left_behind` stops a unit with `KillMode=process` and expects its control group to go with the process that was left. `services::store_access` has a child of a service store a descriptor under `NotifyAccess=main` and `all`. The names of the two units in `services::dynamic_twins` lead to the same dynamic user. `services::adopted_main` kills a main process that the service named, once as an orphan, once as the child of a shell and once from a PID file, and expects a restart and a quick stop. `services::early_stop` checks that neither a failed `ExecStartPost=` nor a stop in the middle of `ExecReload=` runs `ExecStop=`. `services::accept` holds the one connection that `MaxConnections=` allows and expects the next one to be closed. `services::forking` has a daemon whose PID file comes a second after its first process has gone and then names another main process, and one without a PID file, whose main process is the only one that is left. `services::terminal` looks who owns the terminal of a service with `User=`, while it runs and after. It also leaves a virtual console in graphics mode with its keyboard off, and expects `TTYReset=` to undo that when a service on it starts and when it has ended.

`services::journal_reclaim` has the kernel drop its caches, as it does when memory is short, and then the journal's writer begin a new file. What a unit writes after that has to be in the files.

`services::journal_retry` leaves the journal's writer no descriptor for its next file. The writer has to end, and the next one has to put every line of a unit into the files, in order and without a record lost.

`services::credentials` loads credentials by name from the stores in their order of precedence and from the manager's own, renames them, loads a directory tree, lets the last setting of an ID win and falls back to `SetCredential=`. `services::credential_lifetime` changes the source and reads the original credential in a loop while post-start and reload commands run. It checks the stop command and removal of the directory for both `Type=simple` and `Type=exec`.

`services::sync` has a unit write 768 lines at once, to its own output, to syslog and to the journal's native socket. The unit asks for a sync right away and then looks for every line in the journal's files, eight times over. It then does so once with 6,144 lines, more than the manager holds for the writer and no more than the files in `/run` have room for.

`services::journal_burst` makes room in the journal's files and has a unit print more lines than its limit. As many have to be in the journal as the limit makes with that room.

`services::stalled` stops the journal's writer and later kills one with a full queue, while a service prints 8,000 long lines. The service has to wait, for at most five seconds at a time, and the manager has to start another service meanwhile. The files then have to say how much was lost, and the next sync has to fail once.

`nixos::journal_sender` writes from a service, from `logger` and from a unit of a user's own manager and has `journalctl` find each entry by its program, command line, slice, cgroup and invocation, and by what `LogExtraFields=` of the unit adds. A process that executes another program and one that moves to another unit have to show so in what they say a second later. `nixos::journal_unit` has `journalctl -u` show what PID 1 says of a unit that starts and fails. `nixos-systemd` expects the same of systemd and journald.

`services::tmpfiles_race` runs six `systemd-tmpfiles --create` on one configuration of 1200 directories, FIFOs, links and files at once and checks that all succeed.

`services::directories` starts a service with a `RuntimeDirectory=` 200 times while another program of the same user looks for a file in that directory. The program may find nothing there, but must never be refused. It also has a user put a link on the way to the directory of another service, which must not lead the manager to what it removes when that service stops. Nor may a link in a user's directory lead it to what it moves, gives to a user or makes when a service starts.

`services::deep` has a service nest 11,000 directories in its `RuntimeDirectory=` and 1,500 each in its own `/tmp` and `/var/tmp`. All of them have to go with it, and the manager has to go on, while its stack may grow to 1 MiB only.

`services::disk_links` checks all four persistent names of a GPT test ESP and their exact relative targets in the initramfs, before any udev runs. It skips on Linux, where udev names disks. `ktest::storage::disk_links` uses memory disks to check escaping, ext, FAT and swap metadata, GPT and DOS identifiers, duplicate names and removal after reassignment. `ktest::storage::nodes_made_by_a_driver` makes the node of a disk between the listing of all devices and the making of their nodes, as a driver does that finds the disk at that moment: every device must get its node, also beside one that has the name of another disk. `disk::disk_links` detaches and reattaches loop disks with GPT and DOS tables and checks the links across a rescan. `usb::hotplug` checks the label of a removable ext4 disk as it appears and disappears.

The simulated manager in `crates/unit/tests/all/transactions.rs` checks that a missing node waits for a path event with only its job timeout, that cancellation and timeout release the watch, and that udev readiness and wants apply even when the path and the database record arrive in different orders.

`user::automounts` is a daemon of its own for autofs and its visitors. It goes through which calls ask for the mount and which take the directory as it is, a mount that fails, one that is asked for by several at once, an idle one and one in use, also in a copied mount namespace, a pipe that is full, a visitor that is killed, and a daemon that ends and one that takes over. On Linux the module comes with the initramfs. `user::automount_names` does the same with the names of an indirect one: who asks for a missing name and who may make one, a symlink and directories instead of a mount, directories with mounts below a name that go together or one by one, who keeps them and who waits, names that are asked for side by side, the idle one of several and timeouts of single names. On Epitaph it also checks that one user with more requests than the daemon gets to see does not keep it from another.

`services::automount` checks the automount of an entry in `/etc/fstab` and those of unit files: which visit mounts it, that it goes away when idle and stays while in use, a failure and the next try, a stop, conditions, the mounts of a service, one that may only read below an automount, a working directory below one, and an unmount by somebody else. It skips on a Linux kernel that has autofs as a module.

`nixos::automount` and `nixos-systemd::automount` do the same with an entry of `/etc/fstab` on NixOS, once for each PID 1, with visits from a service and from its mount namespace.

`nixos::automount_daemon` and `nixos-systemd::automount_daemon` run the daemon of `services.autofs` with maps whose names show before a visit, whose names do not, and with a whole path, for bind mounts and a tmpfs. They check what mounts a name, what goes when idle, and that a daemon that is killed leaves its mounts to the next. `automount_trees`, on both as well, does that with a name that has mounts only below it, three deep, and compares `/proc/self/mountinfo` from before the start and after the stop.

`services::swap` gets a blank 16 MiB virtio disk at `/dev/vda`, and skips on a Linux kernel whose `virtio_blk` is a module, since the services initramfs carries no modules. It checks the error for a missing header, runs `mkswap`, starts and stops the unit and checks that PID 1 notices an external `swapon` and `swapoff`.

`services::udev` replaces a device record, checks that the new alias takes the place of the old and watches an unrelated record with inotify to catch a full rescan.

`services::pressure` checks each pressure watch mode and the encoded thresholds. An unprivileged service programs all three triggers under `ProtectControlGroups=yes` and checks the write restriction at the root of a private cgroup namespace. Two threads pinned to one CPU cause the CPU trigger to wake a poller.

`services::limits` compares the files of the cgroups with the units, `services::divided` has a service divide its group as a user, and `services::starve` runs services out of memory under each `OOMPolicy=`, forty of them at the same moment. `services::served` stops the server of a filesystem that has changes it was not told of, checks that `sync` and the manager go on, and leaves both there for the shutdown. `services::shutdown` is xtask's: it checks that two ordered units said on the console that they stopped in the reverse of their order. It also checks that two processes which `leftover.service` left for the end of the system said that they ended: a shell on a terminal by `SIGHUP`, as it ignores `SIGTERM`, and one that was suspended by `SIGTERM`. A program in `/etc/systemd/system-shutdown`, which is on a filesystem at `/nix`, has to say that it was told `poweroff`, and that two services still run: `survivor.service` has `SurviveFinalKillSignal=`, and the process of `marked.service` a name that begins with `@`.

What needs no kernel belongs in the host tests of the `unit` crate, `cargo test -p unit`: grammar, loading, transactions, the states of services, sockets, timers and paths, and the output of the tools. They drive the manager through the simulated world of `crates/unit/tests/all/common/world.rs`. The bus tests compare transient fragments and resource drop-ins with systemd's unit file syntax, exercise refusals and reloads, and keep units alive across process exits with references from different clients. Seeded random tests in `cargo test -p dbus --test random` and `cargo test -p unit --test all bus_random` exercise wire parsing, signatures, EXTERNAL authentication and method dispatch; set `EPITAPH_DBUS_CASES` to raise the per-test case count for longer runs and `EPITAPH_DBUS_SEED` to replay a single seed.

`cargo test -p unit --test all system_bus` replays the authentication and registration bytes recorded from dbus-broker on a NixOS guest under systemd. It also checks which calls wait for credentials, which job signals go to the bus, how activation fails during shutdown and what survives a disconnect.

### A NixOS test

`nixos::disk_links` waits for udev to settle on both kernels and compares every label, UUID, partition label and partition UUID link and its target with `udevadm info --query=symlink` for all block devices. It also checks the ownership records in `/run/udev/links`.

A shell script `userspace/tests/nixos/<name>.sh` is the test `nixos::<name>`, run by the `tests` service that `nixos/tests.nix` adds, with the system's own programs. What the tests need of the machine goes in `nixos/tests.nix`. `nixos::memory_limit` has a slice with `MemoryMax=1`, in which a service has to fail. `nixos::on_failure` counts how often the units of `OnFailure=` and `OnSuccess=` start for services that restart until their start limit. `nixos::restart_mode` compares what a direct and a usual restart mean for a unit that needs the service. `nixos::oomd` checks that `systemd-oomd.service` stays up on both kernels, runs `oomctl` and checks the journal for pressure watch errors. It also kills services and a scope as oomd does, with a count on the group and SIGKILL, and compares their results under each `OOMPolicy=`. Without `/proc/pressure` it checks that the unit was skipped. `nixos::closed_pipe` closes the pipe that `journalctl` writes to and compares its exit status with SIGPIPE ignored, as in a service, and with its default. `nixos::sandbox` compares the privileges, namespaces and files of nginx with its unit, and fails when a unit of the system names a setting as not applied that is not on its list; it passes under systemd too. `nixos::firewall` tries open and closed ports from a network namespace at the end of a `veth` pair, with both iptables and nftables. On compiled disks it also checks the input policy captured before the first unit, tests the boot firewall and reloads it while preserving an unrelated table. `nixos::firewall_fallback` boots a second copy with a conflicting nftables batch, checks local access and inbound filtering, then repairs and starts the firewall. `nixos::udev` looks for the links udev makes to the disk of the root, for the name it gives the network card, and for a device it failed at. After the boot, `nixos::fsck` has `e2fsck` look at the disk. `NIXOS_UNITS=$(nix build --no-link --print-out-paths .#nixos-aarch64)/etc/systemd/system cargo test -p unit --test nixos` loads every unit file of the system on the host; CI runs it for both arches.

`nixos::networkd` runs `systemd-networkd` under Epitaph's manager and under systemd. It configures the network card by DHCP and makes a pair of veth interfaces, a bridge, a VLAN on the bridge, static addresses of both families, a route and a rule. The other end of the pair answers from a network namespace. `networkctl` must describe all of it, a restart of the service must take no address away, and `networkctl reload` must apply a changed file.

`nixos::swap` checks that the file in `swapDevices` is active at boot with the configured priority. It compares the unit with `/proc/swaps`, stops it and starts it again. It does the same with a partition that has `randomEncryption`, on the volume that `cryptsetup` opens for it. Then it sets the volume up while `systemd-udevd` is stopped and has udev go through the device again, which takes away the link that the unit names. The area has to stay on and the unit active, and a stop has to turn the area off without the link. It also checks that udev's socket was open at boot before the service that opens the volume began.

`nixos::wireguard` starts the units of `networking.wireguard.interfaces`, reaches a peer in another network namespace by the route they add, and stops them again.

`nixos::device_units` checks that the root disk is plugged under its node, sysfs path and every link, and each network card under its sysfs name. A udev rule then tags a veth interface with an alias and a templated want and holds it back with `SYSTEMD_READY=0`. Once ready, the device and the alias are plugged and the wanted service runs, and when the interface goes, the names unplug and the service stops. `nixos::modules` checks the `uevent` files of built-in modules and the `version` of `configfs`, and that `modprobe@configfs.service` skips its start.

`nixos::disk_without_name` sets a mapped disk up while `systemd-udevd` is stopped, mounts a filesystem on it with a check before and a service after it, and has udev go through the device again, which takes its link away. The device, the check, the mount and the service have to stay up, and so when the link comes back. After `umount` without the link the device has to go down. Under systemd it does nothing, as systemd unmounts the filesystem. The host tests in `crates/unit/tests/all/disks.rs` also pull the disk out and give its number to another one.

`nixos::virtualization` and `nixos-systemd::virtualization` check that `systemd-detect-virt` and `ConditionVirtualization=` in a unit know the virtual machine.

`nixos::fstab_checks` checks that `/boot` was checked before its mount at boot. It then sets the dirty flag of the FAT volume, starts the check again and finds the flag cleared.

`nixos::fstab_options` adds entries for loop disks to `/etc/fstab`. One with `x-systemd.makefs` has its empty disk formatted once and keeps its files at the next mount. One with `x-systemd.growfs` fills its disk on Linux, and on Epitaph the unit that should grow it fails and the journal says why. An entry whose option cannot be carried out is named in the journal.

`nixos::run` uses nixpkgs' `systemd-run` to check the exit status of short and longer commands, collection after failure, input and output through pipes, a scope and the environment inherited from `systemctl set-environment`.

`nixos::transient_properties` uses the same client to pass an absolute credential source, a name from `/run/credstore` and an inline value to a service. The service reads all three from `$CREDENTIALS_DIRECTORY`. The test also checks a glob import under systemd and its rejection under Epitaph, then checks an environment file, the mode of a file created in a runtime directory and the process's open file limit.

`nixos::after_boot` restarts the compiled system's `epitaph-after-boot.service` with a directory in `/run` that triggers a failing command. It checks that the rest of the snippet and the following snippet both write their markers, that the service fails and that the journal names the failed snippet. It then removes the directory and restarts the service.

`nixos::mixed_activation` boots a separate compiled disk on each kernel, where a snippet reads a variable that only Bash sets. Two snippets share an unexported variable across agenix's generation setup. The guest checks the order of the markers and decryption, the ID assigned at boot on a secret and a tmpfiles directory, and the ordinary Home Manager service for a user with an extra entry. One snippet deliberately fails a command. The guest checks its continuation, the later marker, the manager warning and the groups in `/run/current-system/epitaph-activation-report`. `nixos::native_accounts` checks the same snippets as programs, with a single one in Bash between them, and that the console names only what was built for Bash. One program on that disk is damaged, and its script has to run instead. The original `nixos::activation` disk checks that the report lists no Bash group or stage 2 fallback, and watches for any Bash or Perl interpreter during activation. It also checks what nginx waits for under each [boot order](nixos.md#default-boot-ordering). `server-epitaph::activation` checks a snippet that runs as a program on the server.

`nixos::legacy_binsh` checks the mixed disk's pre-merge shell layout. It verifies the directory and mode of `/bin`, the exact target of `/bin/sh` and the native `binsh` entry in the activation report.

`nixos::iptables` shares the mixed disk. A socket listens before `firewall.service` starts. A network namespace checks that the fallback blocks traffic during startup, after a failed reload or start, and on a skipped retry. Stopping the active service must remove the fallback and allow a previously blocked connection. The test checks the policy captured before dispatch, the prefetch plan, successful retry and reload, and IPv4 and IPv6 connections through source, interface and timed `hash:net,iface` exceptions. A separate output rule rejects a user's connections with a TCP reset using owner, connection direction and a multiport range.

`nixos::iptables_batches` compares the scripts of `nixos/iptables_cases.py` as Bash and as service programs. Each script starts in two fresh network namespaces, and runs again on the tables it left. The output, the exit statuses, `iptables-save`, `ip6tables-save` and `nft list ruleset` must agree each time. Some scripts end with a rule that the kernel refuses, and the number of processes tells whether the batch was applied, refused or absent. The service `iptables-batch` checks that the service manager applies a batch as well. `nixos::iptables_firewalls` does the same with the stock firewall, with open ports and ranges, `rejectPackets`, `logRefusedPackets`, `pingLimit`, the forms of `checkReversePath`, NAT with forwarded ports and `extraCommands` with and without unknown ones. `nixos::iptables_random` does the same with random scripts, as many as it can start in 15 seconds. They use every option the compiler knows with valid and invalid values, and the exit status of each of their commands must be the one that the compiler expects. The arguments of `iptables-scripts` in `nixos/iptables-tests.nix` are the seed and the number of random scripts.

```sh
nix develop -c cargo xtask test nixos::iptables --arch aarch64 --kernel both
nix develop -c cargo xtask test nixos::mixed_activation --arch aarch64
nix develop -c cargo xtask test nixos nixos-systemd --arch aarch64 --jobs 3
```

The build of a compiled test machine runs `tests/nixos/test_snippets.py` with the build platform's shfmt. Other machines do not depend on these tests. It checks independent snippets, variable and function dependencies, the special parameter `$_`, and how far a shell must extend for unknown reads, writes and changes to the execution environment. `test_activation.py` runs the build of the manifest on small configurations and checks which groups get a program, the report and strict mode. The tests for rejected configurations set `boot.epitaph.compiled.strict = true;`.

`nixos::home_manager` and `nixos-systemd::home_manager` check the Home Manager links against the generation, including recursive and executable files, backups, hook output, the SSH directory, profile and GC root. They run bat and check that its cache stays in place. On the compiled disk, `homeAfterBoot` defers creation of `.ssh/control` to the user's service. The compiled disk also compares its installation with a fresh activation by Home Manager's own driver and checks that login has no ordering dependency on the unit. `nixos::home_mixed` and `nixos-systemd::home_mixed` look at a home with activation entries of its own before, between and behind Home Manager's. The entries record the shell's options, directory, variables and functions and which files are there. The test runs the boot's script and Home Manager's on an empty home, on an activated one and with an entry that fails, and compares the records and the homes. Only `~/.nix-profile`, while its profile does not exist, and `~/.nix-defexpr` with its two links may be missing after the boot's script. The test then calls `nix-env` as the user and compares the homes again, with nothing left out. On the compiled disk it does the same with a home that installs its packages itself and runs one of them. `nixos::switch_home` and `nixos-systemd::switch_home` change the home through a NixOS specialisation and check the regular service invocation, the removed directory and the single hook run. `nixos::switch_home_back` and `nixos-systemd::switch_home_back` switch back to the booted generation and check that the hook ran again. Each switch runs the stock activation, so each gets its own time limit.

`nixos::home_fallback` boots a compiled disk whose helper never ends. It checks that PID 1 kills it, names the user in the log and leaves the home to the regular service, which installs it.

`nixos::switch_scripts` switches to a specialisation with the same units and no programs for their scripts. It checks that `switch-to-configuration dry-activate` announces no stop, reload or restart and that nginx, sshd and two oneshots that remain active keep their processes and invocations. A script started after the switch runs in Bash. `nixos::switch_scripts_back` switches back, and the next start finds the program again. `server-epitaph::switch` does both with PostgreSQL and Headscale.

`nixos::switch_units` switches to a specialisation whose units and file systems differ, under Epitaph's manager and under systemd. Each service writes down which command of which generation is run for it: one that NixOS stops before the change and starts after it, one that it restarts, one that it reloads, one that it leaves alone, one that is gone and one that is new. The service of a socket has to wait for the next connection, a timer to have its new time, and a unit that fails to give the switch the status 4. A tmpfs is mounted again with a new size and keeps its files, one with another source loses them, and one mount, one automount and one new mount go and come. `nixos::switch_units_back` switches back and runs the same commands the other way around.

`python3 nixos/test_restarts.py` evaluates the units of three machines twice, with the modules as they are and with a copy that has a comment more in every script and builder. It fails if a unit that a switch would restart has another store path. It builds nothing. It also pins the builder of the systemd package, which most units name.

The activation crate tests the limits with helpers that never end, write without end or leave a process behind, and that the homes of other users are still installed. It also tests that deferred entries run in plan order after changed hooks and run again with the same generation even when no hook runs. The NixOS build checks the diagnostics for unknown and modified entries, the regular service fallback, invalid deferrals and ordering conflicts. It also checks that a late mount cannot hide the home, current-generation link, profile or bat cache.

```sh
nix develop -c cargo xtask test nixos::home_manager nixos-systemd::home_manager nixos::switch_home nixos-systemd::switch_home nixos::switch_home_back nixos-systemd::switch_home_back --release
```

`nixos::agenix` checks the secrets that the [agenix](nixos.md#agenix) module of both NixOS machines decrypts at boot with an X25519, a post-quantum and an SSH identity: the tmpfs and its options, the generation and its link, each secret's contents, mode, owner and link, and the password hash it gives a user in `/etc/shadow`. On the compiled disk it also checks the identity that `agenix-decrypt` made at the first boot under `/etc/age`, which the image lacks: the modes of the key and its public file, that `age-keygen -y` of the key gives the public file, and that running the helper again keeps both, and writes the same public file when it is gone. `nixos::switch` applies the running system again with `switch-to-configuration test`. It checks that agenix's own snippets moved the secrets to the next generation, checks for failed units and compares the invocation IDs of all previously active units except `local-fs.target` and `remote-fs.target`, which nixpkgs marks for a stop on every switch.

`nixos::sysinit_order` and `nixos-systemd::sysinit_order` check that no service with default dependencies started before `sysinit.target` was up.

`nixos::boot_times` cancels the start job of the tests' own unit, which is the last one of the boot, and compares the times of the boot with each other. `systemd-analyze` must then print them, the slowest units and the critical chain. A service and its slice with `Startup` limits must have those before the boot ends, the others after it, and those again once `shutdown.target` is started, which the test does without the jobs that stop the system.

`nixos::allowed_cpus` runs under both managers. It changes `AllowedCPUs=` of a service and of its slice while the service runs, and compares `systemctl show`, the files of the group and `Cpus_allowed_list` of the process each time.

`nixos::unit_properties` runs under Epitaph's manager and under systemd, and both have to give the same words: for how each unit file is enabled, for the users, addresses and timers of units it writes, for how `systemctl show` writes dates and spans, for how the commands of a service went, and for the environment and the sandbox of a service. The filter of core dumps has to reach the process, and a service without one has that of PID 1, which depends on how the kernel was built. `systemd-analyze security` has to come to the same score with both.

`nixos::clean` runs `systemctl clean` on a service with a dynamic user, directories of every kind and links between them, under Epitaph's manager and under systemd. Only what the call names may go, the targets of links must stay, and a unit that runs or has nothing to clean must be refused with systemd's words. With a `TimeoutCleanSec=` that is too short, `CleanResult` must say so. Epitaph's manager must also refuse to clean by way of a user's link.

`nixos::nested_directories` starts a service three times whose directories are one of its user's and one two levels below that, with a directory of root's between them. Then the service gets a dynamic user and loses it again, and must find its state each time. `nixos-systemd` expects the same of systemd.

`nixos::freeze` runs `systemctl freeze` and `thaw` on a service with a watchdog and on its slice, under Epitaph's manager and under systemd. What is frozen must not run and must outlive its watchdog's time, a stop, restart or start that would touch it must fail, and under Epitaph's manager a unit that is killed while frozen must start again afterwards. systemd leaves such a unit frozen and refuses the start. `console::frozen_shutdown`, which runs when a filter names `nixos-login`, powers a machine off with a frozen service and waits for what its handler of `SIGTERM` writes.

`nixos::exec_commands` runs units whose commands have each prefix, words with quotes and backslashes and each way to end, and compares what `systemctl show` and the bus say of every `Exec` property with what systemd says under `nixos-systemd`.

`nixos::unit_patterns` gives patterns to the verbs that start and stop units and to `reset-failed`, under both managers, and reads which units each stood for.

`nixos::dynamic_state` starts under both managers a service with `DynamicUser=` on state another number owns, and checks the number it runs as and who owns the state afterwards.

`nixos::analyze_security` has `systemd-analyze security` judge, under both managers, services with `DynamicUser=` that never ran or ran before, one by one and all of them together.

`nixos::unit_source` reads, under both managers, what `SourcePath=` of a template says of two instances on the bus and in `systemctl`, has the source change and vanish, and checks the source of a mount that only the kernel's table knows of.

`nixos::unit_watchdog` reads, under both managers, what the bus and `systemctl show` say of a watchdog when none runs, and `console::watchdog_properties` what they say while PID 1 renews the kernel's. The latter boots the `nixos-login` image, so it runs only when a filter names that.

`nixos::unit_accounting` reads what `systemctl show` says of the memory, the reads and writes and the traffic of a service, a socket and a timer under both managers, which have to name the same properties and write them alike.

`nixos::socket_counters` reads the connection counters of a socket that starts one service and of one that starts a service for each connection, of the journal's socket, and of a service and a timer, which have none, before and after a connection, under both managers.

`nixos::unit_conditions` reads what `systemctl show` and the bus say of the last check of the conditions and asserts of a service, a socket and a timer, and of units that one of them keeps from starting, under both managers, which have to agree on every value but the moments.

`nixos::unit_limits` reads what `systemctl show` says the processes of a service and a socket are given, their limits, streams and records, and how a service is started again, under both managers.

`nixos::kill_value` sends a signal with a value to a service under both managers and reads with `strace` what arrived.

`nixos::log_level` reads and sets the level with `systemctl log-level` under both managers and counts what the manager writes about a service at each.

`nixos::unit_messages` compares what the journal has of services, a socket and a target that start, end, fail and are skipped with systemd's words in their order, and finds the lines by `MESSAGE_ID=`, `JOB_RESULT=`, `UNIT_RESULT=`, `EXIT_STATUS=` and `INVOCATION_ID=`. `nixos-systemd` expects the same of systemd.

`nixos::removed_units` removes the files of units that run, failed or are referred to, reloads, and expects `systemctl list-units --all` to keep the same ones under both managers.

`nixos::wait` runs `systemctl start --wait` and `restart --wait` under both managers on units that end well and badly. The call has to stay until they are done and exit with how they went.

`nixos::list_jobs` starts services that have to wait for one another and reads from `systemctl list-jobs --after` and `--before`, under both managers, which job stands beside which.

`nixos::bus` checks that PID 1 owns `org.freedesktop.systemd1` on dbus-broker. It runs `hostnamectl hostname` and `timedatectl show -p CanNTP` to exercise activation and unit property reads. `nixos::bus_access` runs `busctl` as the test user, looks up nginx and checks that `StartUnit` returns `org.freedesktop.DBus.Error.AccessDenied`. The same user can read the state of a unit file but not mask a unit.

`nixos::bus_services` runs `timedatectl`, `hostnamectl` and `localectl`, whose daemons ask the manager about units and have it enable them. `nixos::bus_unit_files` makes the calls about unit files with `busctl` and compares the changes, the states and the errors with those of systemd. It also waits for the signal `UnitFilesChanged`. Both pass in the `nixos-systemd` boot too. `nixos::bus_slow_files` suspends the disk under a directory of units. A call that reads a file there has to wait until the disk goes on, while the manager answers others and restarts a unit. A client that leaves meanwhile must not keep the manager busy.

`nixos::machined` runs `machinectl list`, checks that `systemd-machined` is an active service of type `dbus` and gives the `mymachines` name service two seconds to answer a lookup for an unknown machine.

`nixos::nspawn` starts a container with `systemd-nspawn`, once with a scope that it asks for itself and once through `systemd-machined`. The scope has to name `systemd-nspawn` as its `Controller`, and a stop of the scope has to reach it as `RequestStop`, on which it ends the container.

`nixos::linger` enables lingering for `visitor` before any login, checks the runtime directory and the user manager, then disables lingering and waits for the manager to stop. `nixos::tmpfiles_user` compares the user configuration search order and specifiers with systemd's tmpfiles as the same user.

`nixos::pam` starts a confined service with `PAMName=` and `User=visitor`, checks that `pam_env` populates its environment, that `NoNewPrivileges`, `SystemCallFilter`, `CapabilityBoundingSet`, `ProtectSystem=strict`, and a clean descriptor table survive the handoff, that `(sd-pam)` runs as a `visitor`-owned child of `MainPID` in the unit's cgroup, that `/proc/<MainPID>/loginuid` gives the UID of `visitor`, and that `pam_exec` runs at session close when the unit stops.

Under systemd, `nixos-systemd::boot_waits` checks how long PID 1 takes to get to the generators and how long the mount of `/run/wrappers` waits after `local-fs-pre.target`. It allows for the speed of the machine by measuring how long the same boot spent running generators and loading units.

### Control group socket programs

`user::socket_programs` loads programs by hand on both kernels. It checks which ones are refused, hash maps and frozen arrays, and what programs do to a socket that is made, bound, connected, sent from and closed: refuse it with an error of their own, rewrite its address or grant a low port. It attaches them through links too, replaces the program of one, and removes the group of another. `services::socket_rules` gives services and a socket unit `SocketBindAllow=`, `SocketBindDeny=` and `RestrictNetworkInterfaces=` and changes them under a running service. `nixos::socket_rules` and `nixos-systemd::socket_rules` do the same with the programs of either service manager.

```sh
cargo xtask test user::socket_programs services::socket_rules --arch aarch64 --kernel both --jobs 3
cargo xtask test nixos::socket_rules nixos-systemd::socket_rules --arch aarch64 --release --jobs 2
```

### Control group IP programs

`user::ip_programs` loads the instructions of systemd 262.2, exercises the array and longest-prefix map commands, checks refusals and moves a process away from its sockets. It sends TCP, UDP and raw IP over both loopback families. On open sockets it changes parent attachments, deletes and restores a prefix, and resets a counter. Separate programs count attempts and accepted packets, including the retransmission after a TCP refusal. A program attached while a full receive buffer waits has to count the segment with which the read tells the writer of the room. One attached to a group without any meets the next segment of a connection that was open before, sent from another CPU. `user::veth` counts an exchange between network namespaces. Under systemd, `server::ip_accounting` gives a transient unit `IPAddressDeny=any`, `IPAddressAllow=localhost` and `IPAccounting=yes`. It checks the error on a connected UDP socket and all four counters for one byte echoed on loopback.

```sh
cargo xtask test user::ip_programs user::veth --arch aarch64 --kernel both --release --jobs 3
cargo xtask test server::ip_accounting --arch aarch64 --kernel both --root disk --release --jobs 1
cargo xtask bench user::bench_ip_programs --arch aarch64 --rounds 5
```

`user::request_bench` times a request of 1 KiB with a TCP connection of its own, whose two ends are on one CPU: on one CPU (`request_alone`) and on up to four at once (`request_together`). All the sockets belong to one group, so the difference shows what connections of different CPUs share.

The timing test runs only when named. It puts both endpoints in one group. Each sample sends and receives 8,000 32-byte datagrams on a connected socket (`udp`) and as many on an unconnected one (`send_to`). It transfers 32 MiB of TCP in 16 KiB writes, each read before the next. The three settings take turns going first over nine samples. Each boot reports median rates, nanoseconds per transfer and the median of the differences from the bare group within each sample. Separate loops report the packet and byte deltas of both hooks for UDP, one-way TCP and TCP request and reply, excluding TCP setup and close. The egress program's machine code size shows whether Linux compiled it. Run on an idle host.

### The installed machine

```sh
nix develop -c cargo xtask test nixos-installed-confirmed nixos-installed-failed nixos-installed-leave nixos-installed-hang nixos-installed-onward --kernel epitaph
```

Each of these boots takes a machine of its own, with an ESP and an ext4 root, through a part of [the life of an installation](installed.md), from the switch that installs Epitaph on. The firmware starts surtr in the boots of `confirmed`, `leave` and `onward`, and the systemd-boot of NixOS in those of `failed` and `hang`.

`boot::nixos-installed-confirmed` has what happens to boots that were confirmed, in 9 boots. NixOS installs Epitaph with `switch-to-configuration`, as `nixos-rebuild` does. Epitaph switches to a second generation, starts it and crashes once after it was confirmed. The watchdog has to be on after each confirmation, except in that generation, which turns it off. `system.autoUpgrade` to that generation has to switch without a restart, as the kernel is the same. The module's check has to fail while sshd is stopped by a signal and without a default route. The journal then has to have the last lines before the crash. Without sshd the machine has to restart by itself, which has to count like a crash. After another switch `systemctl kexec` starts the first generation without the firmware. That one switches back to the second, whose NixOS starts from the menu of surtr. A switch there has to lead back to Epitaph although a power cut left the temporary file of an unfinished `loader.conf`.

`boot::nixos-installed-failed` has boots of Epitaph that fail before they are confirmed, in 15 boots. After one good boot come generations whose init exits, whose kernel panics, whose `multi-user.target` never comes and whose missing filesystem ends in emergency mode, after each of which NixOS has to return. The entry of the first of them is started again with the file of its failed boot beside the new one, as if the power had gone in between. At the end systemd-boot cannot rename Epitaph's entry, as with firmware that cannot write to the ESP.

`boot::nixos-installed-leave` takes the module away from such a machine and brings it back, as a deployment and its rollback do. On a confirmed Epitaph it goes to a generation without the module and back with `test`, `switch` and `boot`. After each switch the services run, no unit failed, only the generation's own firewall is loaded, a login over SSH works and `loader.conf` prefers the right system. The machine then crashes without the module, and NixOS has to start and stay. A switch from NixOS brings Epitaph back. The last generations have another release of Epitaph. The first has to wait for the next boot while the running service manager stays, and `system.autoUpgrade` has to restart the machine for it. The init of the second hangs. The NixOS that ran last has to follow, whose generation is deleted from the profile before that.

`boot::nixos-installed-hang` has a machine hang whose watchdog is set to 30 seconds and whose `boot.epitaph.restarts` is 0, each time after its boot was confirmed. First the control group of PID 1 is frozen. Then every CPU stops with interrupts masked, one of them in a wait for a lock and the others in loops that never look at the time. Each time the machine has to reset by itself within a minute and NixOS has to answer. A boot between them that shuts down in order has to lead back to Epitaph.

`boot::nixos-installed-onward` has other kernels start under the services of a confirmed boot with `epitaph-next-kernel start`, in 5 boots. First it has to refuse, with the reason and with all units up after it: an entry whose generation does not run, a program in an SSH session that no kernel takes, and a file that is no kernel. Then somebody kills it while a unit stops. The change after that has to leave the main processes of sshd, nginx, dbus, dhcpcd, nscd and udev and an open SSH connection as they were, and `epitaph-confirm.service` has to confirm the new kernel. The machine crashes under the next one before that is confirmed, and the firmware has to start the same entry. Under the last one no check passes: the machine has to restart in order, and once the boot from the firmware has failed as well, NixOS has to answer. The host's report says for how long sshd was silent.

In all of them the host asks the machine's sshd for its greeting several times a second. It prints when the first answer came and the longest silence, which has a limit. After a boot that fails or hangs it also prints and limits the time to the reset and until NixOS answers.

`tests/nixos/installed.nix` has the generations and `tests/nixos/installed.sh` the steps, which run on both systems and check what started, what the other system left and what a switch changed. `crates/xtask/src/test/installed.rs` has the order of the boots. After each one the host checks the root with `e2fsck -fn`, on a copy whose journal was replayed if the boot crashed. The build also checks that a generation does not evaluate if its half for Epitaph does not, that the service that confirms a boot gets the number of `boot.epitaph.restarts` for 0, 1 and the default, and that both halves have one package set unless Epitaph's has an overlay of its own. `EPITAPH_PACKAGE=DIR` has the machine run a package that is there already, as `cargo xtask package ARCH DIR` or the flake's package `epitaph` makes it, instead of one built for the test. Every other test that boots the kernel of a plain build takes the kernel of that package, too.

### A server test

A shell script `userspace/tests/server/<name>.sh` is the test `server::<name>`. `nixos/server.nix` adds to the system of the `nixos` boot what a server runs, with systemd and all that asks it for things over D-Bus: logind, oomd, resolvconf, dhcpcd, timesyncd, dbus-broker, PostgreSQL, Prometheus with its exporters and the Alertmanager, Loki, Vector, Tailscale, Docker and Podman. `server::failed` names every unit that did not start, with the end of its journal. The others each put a service to its use: `server::session` logs in over SSH and looks for the session and the user's own systemd, `server::metrics` asks Prometheus for what the node exporter read of the kernel, `server::logs` follows a line from the journal through Vector into Loki and back, `server::docker` and `server::podman` run, connect and stop containers, `server::coredump` has systemd-coredump keep the core of a program that crashes and say where that was, and `server::network` checks what dhcpcd made of DHCP and of a router's advertisement.

`server::caddy` checks a TLS certificate against Caddy's local authority and reads the answer that Caddy proxies from nginx. `server::valkey` asks Valkey to rewrite its append-only file, changes a counter and deletes a key, then restarts the service and checks both keys. `server::discovery` starts a Docker client whose health check fails until the backend joins its bridge and answers by name. `server::tailscale` checks the queues of the TUN interface and `server::tailscale_userspace` starts another daemon with private devices, a separate control socket and no TUN interface.

`server::tailnet` joins the system daemon and a userspace daemon to Headscale over loopback with separate single-use keys. Headscale requires a nonempty DERP map, so its embedded server supplies the only region. The test waits for each node to see the other, checks both addresses on `tailscale0`, the IPv4 and IPv6 policy rules, table 52 and the iptables chains, then requires direct pongs both ways. It compares 384 KiB over each of two TCP connections. One reaches a loopback listener through the userspace daemon. The other starts through that daemon's SOCKS5 proxy and reaches a listener on the TUN address from the peer's address.

`server::restic` backs up a directory to an encrypted local repository, removes the files, then restores them elsewhere and checks the checksum, permissions, hard link and symbolic link.

`user::proc_tasks` checks the start times that crun reads to distinguish processes with the same PID. `user::proc_cpus_allowed` compares `Cpus_allowed` and `Cpus_allowed_list` of a thread and of its process with what `sched_setaffinity` left to each. `user::mounts` unmounts a bind mount while another thread reads the mount table, as can happen when Podman checks its overlay storage. `user::umount_readers` does so with a mount that has another one deep below it, with one whose peers are the masters of others, and beside a long table with one that moved since the reader began. `user::escaped_names` reads names with special bytes in files of `/proc`, each of which escapes other ones, and in those of the host name, `core_pattern` and an interface's `ifalias`, which escape none. `disk::raw_names` does so with the file of a loop device and the device of a mount. `user::sysfs_tree` compares what the files of each PCI function say with its configuration space, and follows the queues as a TUN interface gains and loses file descriptors. `user::socket_limits` checks the effect of the buffer limits that Caddy's service sets, and of the defaults for new sockets. `user::overcommit` checks the policy Valkey asks for. With `vm.overcommit_memory=0` a single request for more memory than the machine has fails unless it says `MAP_NORESERVE`, and with 1 none does. Epitaph refuses the 2 of Linux, which needs a count of what all programs asked for.

`server::metrics` also checks that Prometheus sees online processors, carrier changes, the cumulative fork count, open file descriptions and the clock source. The smaller tests `user::sysfs_tree`, `user::proc_forks` and `user::file_nr` read the kernel files directly.

The `server-epitaph` boot runs the same SSH session, Docker, Podman, metrics, coredump and log scripts with Epitaph as PID 1. Both boots run Podman as root and as an ordinary user in a PAM session with a delegated cgroup.

`server-epitaph::scopes` starts each engine's container in the host cgroup namespace so an exec can report its full path. It compares the scope's `ControlGroup`, the initial process's membership and the exec's, checks that the container cannot open a bind-mounted disk device, and waits for both the scope and its cgroup to disappear after a stop.

Both server boots check that Vector resumes at its saved cursor through a rotation and that Loki receives each test message once. The coredump test reads a full external dump and a small inline dump containing registers and ELF headers with `coredumpctl`, checks the ELF header and verifies how a removed external file is reported.

With `--keep` the journal of the machine stays on `build/test-runs/<boot>/`, and comparing Epitaph's with Linux's shows what a service of either did without.

### A test with mail servers

A shell script `userspace/tests/mail/<name>.sh` is the test `mail::<name>`, and `mail-epitaph::<name>` in the boot with Epitaph as PID 1. `nixos/mail.nix` has two mail servers on one machine that deliver to each other, `mx.one.test` and `mx.two.test`: Postfix twice, Dovecot, Rspamd with Valkey, and AdGuard Home for the names. Their addresses are on the loopback device and come from the ranges for documentation. The first boot makes an authority, the certificates and the DKIM keys. Both boots run only when a filter names them, and [CI](#lints-and-ci) names `mail-epitaph` for changes to what it relies on.

`receive` sends mail as the server that a domain names and as another one, and reads what Rspamd found out about both. `submission` logs in over 587 and 465, and has the other server check the signature. `imap` hears of a delivery with `IDLE` and works on a thousand messages from two sessions. `quota` fills a mailbox, and `sieve` uploads a script that sorts and answers. `queue` has a next hop that says nothing, then refuses, then takes mail, and sends 20 MB through both servers. `burst` sends 200 messages over 20 connections. `restarts` ends and reloads each service while mail comes in, and `sandbox` reads from `/proc` that the hardening of nixpkgs is in force. `bench` prints how many messages a second reach a maildir and how long a thousand take over IMAP.

`reset` has a boot of its own. It sends mail and notes on disk each message that the server answered with 250, and the host resets the machine in the middle: during a burst, during deliveries, or while a queue of 200 is delivered, whichever comes up. In the next boot `look.py` runs before the servers start and looks for each of those messages in the maildir and in what Postfix took into its queue, byte for byte. A message that nobody was told of may be there in part. Then `look.py` removes Dovecot's locks and indexes, which Dovecot does not sync, and the servers have to go on with the rest. `--repeat 10` tries more moments. The test cannot see that a flush of the disk is missing, because the host keeps in memory what the machine wrote without one; the [replay tests](#replay-tests) look at that.

#### Comparing the node exporter

Run `server::metrics` on both kernels. To compare the two copies of `/tmp/metrics`, drop comments, labels and values and count each sample name once.

```sh
awk -F'[ {]' '/^[a-zA-Z_:]/ { print $1 }' /tmp/metrics | sort -u
```

On four aarch64 CPUs the exporter reports 265 distinct `node_` names on Linux 7.3.9 and 254 on Epitaph. All 43 names outside `node_` match. No name occurs only on Epitaph. The 11 names present only on Linux come from these sources.

| Metric prefix | Names | What the exporter lacks on Epitaph |
| --- | ---: | --- |
| `node_memory_` | 9 | `Active`, `Inactive`, the anonymous and file parts of both, `Mapped`, `Mlocked` and `Unevictable`. These need page activity, map and lock counts for individual frames. |
| `node_pressure_irq_stalled_seconds_total` | 1 | IRQ stall time from `/proc/pressure/irq` |
| `node_kernel_hung_tasks_total` | 1 | Hung task detections from `/proc/sys/kernel/hung_task_detect_count` |

The comparison checks names. To check values, `user::vmstat` reserves memory and touches it, `user::cgroup_memory` provokes an OOM kill and the `diskstats` tests keep direct reads in flight on virtio-blk, SCSI and NVMe. `disk::write_bytes` dirties a file and cancels the write by truncation. `user::interrupts` checks timer and network activity. `user::ip_counters` sends IPv4 and IPv6 datagrams, `user::connections` forces a NAT collision, `user::socket_memory` queues and releases unread datagrams and `user::socket_filters` loses a SYN and checks the retransmission and timeout counts.

`Committed_AS` adds up the private mappings that can be written to, except for those with `MAP_NORESERVE`, and the shared pages that exist. Linux also counts mappings that could be written to before and shared ones that nobody touched yet. The sum changes with the mappings, so reading it costs the same however many there are. `ktest::user_mm::asked` compares it with a walk over them after each of 20,000 random changes, and a debug kernel does so when a program ends. `Percpu` covers each CPU's fixed block, also part of `VmallocUsed`. The heap has no separately reclaimable class. There is no huge page pool, SYN cookie generation or TCP receive memory reservation, so those events stay at zero. The load averages, context switches and running and blocked task counts still need scheduler accounting.

In the four-CPU `apps` boot, `htop`, `btop --force-utf`, `vmstat`, `iostat -x`, `sar -A 1 1`, `ss -s`, `nstat -az`, `free`, `numastat -m`, `lsof -p 1`, `iotop -b -n 1`, `pidstat -dru` and `atop -P CPU,DSK,MEM,NET 1 1` ran on both kernels. The interactive programs ran in a pseudoterminal. `iotop` can read the bytes in each thread's TASKSTATS record, but delay accounting is unavailable. Two commands worked only on Linux. `slabtop -o` needs per-cache object counts in `/proc/slabinfo`, and plain `numastat` needs the allocation counters in `/sys/devices/system/node/node0/numastat`.

### A disk test

`disk::small_blocks` formats a loop image with 1 KiB ext4 blocks, writes sparse and direct data, punches two blocks out of a page stores through a mapping across punched, zeroed and growing ranges, and checks the unmounted image with `e2fsck` before reading the data back. `disk::reused_blocks` gives the blocks of 400 directories to files and those of the files to directories, on the root and on loop images with 1 and 4 KiB blocks, with the caches dropped after each step or never, and checks names and data each time and the images with `e2fsck`. `disk::block_sizes` runs a random mix of reads, writes, mapped stores, truncates and `fallocate` calls, ranges taken out and put in among them, on loop images with 1, 2 and 4 KiB blocks against a model of the file, checks each image with `e2fsck` and compares the file once more. On a slow host it runs fewer of its 12 mixes, at least one for each block size. `disk::lost_inline` appends to a file in its inode while a disk of the device mapper refuses every free block: the file must not read as what one of them held, and must take the write once the disk does. `disk::unwritten_ends` writes past the end of a file and punches it, zeroes it or writes over it directly before writeback has it: the file must keep its new length over another mount, and give and take blocks up to it. `disk::shifted_stores` stores through a mapping while `fallocate` takes blocks out before the page or puts them in, and finds each store where it was made or where the change moved it. `disk::zeroed_range` zeroes a range larger than what is free while attributes take the free blocks, then fills the disk with another file and finds that neither file has blocks of the other. `disk::many_orphans` unlinks 1200 files that it holds open, each in an inode table block of its own on a loop image with a journal of 1024 blocks, closes them at once and goes on writing. `disk::few_inodes` makes and removes 2000 files one after the other on a loop image with 64 inodes, with `unlink`, `rmdir` and a rename over the file before, and none may fail for want of an inode, nor flush the disk but for a file that was open when it was removed. Once files take every inode, 200 more tries must fail without flushing the disk. `disk::listings_while_removing` reads a directory through two descriptors a few names at a time and removes names before and behind them: neither may list a name twice or miss one that stays, and a seek back to a position must give what is left of the names behind it. `disk::listings_beside_changes` lists directories of the disk, of a tmpfs and of an overlay a few names at a time while names are made, removed and renamed between the calls: each name that stays must be listed, and once. `disk::fat_listings` does the same for the root and other directories of a FAT volume while nothing changes: `.` and `..` come first and once, with the right inode numbers, each other name comes once, and a seek to the position after any of them gives what follows it. It begins listings at any number, has two threads share one, and lists ext4 names of one hash with room for one name. `disk::reused_inodes` has one inode left and gives it from a removed file with unwritten data to a new one, which must be whole on a copy of the disk made after its `fsync`. A file that is mapped must keep its inode, and threads that open files by name, handle and descriptor while they are removed, or give names to files of `O_TMPFILE`, must never find another file's data. `disk::removed_in_overlay` makes and removes files through an overlay whose upper layer has 64 inodes, which must not wait for commits. One that is open, there or in the upper layer, has a handle with `O_PATH`, has another name or was copied up must keep its inode and its data. `disk::block_maps` writes to, maps, truncates and punches the files that a filesystem had before `tune2fs -O extents`, adds names to its directories, and reads everything back after another mount. `disk::room_for_one` writes three quarters of a loop image, removes the file and writes it again beside a thread that calls `syncfs`: alone, and before two files at once that need its blocks. It does the first also beside one that freezes and thaws the filesystem. No write may find the disk full on Epitaph. Linux gives up once in a while, and there one round in ten may. `disk::removed_in_flight` stops a disk of the device mapper while a file is on its way there, and has a program remove the file and write another that needs its blocks. That one must find room once the disk refuses the data of the first, and end when it is killed, with the disk still stopped. On Linux it is the removal that waits, until the disk goes on. `disk::mounted_during_unmount` stops a disk of the device mapper while one program unmounts it, with ext4 and with FAT, and has another mount it. That one must wait, and find everything that was written once the disk goes on. It must end when it is killed and when the disk refuses what the unmount writes, and other disks must mount meanwhile. A mount on top of itself is refused, and must not keep the disk in use after the unmount. On Linux a killed mount ends with the unmount. `disk::umount_whole` mounts and unmounts an ext4 for three seconds while three threads read `/proc/self/mountinfo`: after each unmount the disk must open with `O_EXCL`, and its journal must need no recovery. `disk::lost_writes` writes to a block of the spare disk that fails, and every open file description must hear of it once, from `fsync`, `msync` or an `O_DSYNC` write. A file that the failed write made longer must keep that length over another mount. `disk::lost_syncfs` does so for `syncfs`: each open file of the filesystem must hear once that any file lost data. `disk::raw_disk_writes` writes to the bad block through the disk's own node, which must fail the next `fsync` of each open file of the disk, and counts the flushes of a loop device and of the spare disk for writes with `O_DSYNC`, `O_SYNC`, `RWF_DSYNC` and `RWF_SYNC`, through the page cache and past it, by `pwritev2` and in a ring: each must send one. `ktest::storage::ext4_failing_disk` has one reader and then eight at once read a page that a memory disk fails every time. `ktest::storage::ext4_sync_beside_commits` holds a memory disk in the middle of a commit: an `fsync` of a file in that transaction must wait, and an `fdatasync` of a file that is durable must not. An `fsync` after a commit that failed must fail too. `disk::failed_mount` checks that a mount that fails leaves the disk free to format. `disk::file_caps` puts capabilities that `setxattr` refuses on a program with `debugfs`, which must then fail to start. `disk::full_zero_range` zeroes a range on a disk without room for its holes, which must fail and keep what was written there. `disk::mount_options` mounts a filesystem that needs recovery with and without `noload`, makes files under `grpid`, and compares `statfs` under `bsddf` and `minixdf` with the count of `dumpe2fs`. `disk::recovered` mounts a filesystem whose journal needs a replay, once read-only and once to write: the first must become writable with a remount, the second after one to read-only, and `fstrim` must work on both. `disk::reserved_blocks` fills a disk as a user, with data, `fallocate` and directories, which must leave root its blocks. `disk::nowait_sync` writes with `RWF_NOWAIT` and `RWF_DSYNC` before the block bitmaps are in memory: the write is refused, nothing a reader saw may be lost, and the filesystem stays writable. `disk::fitrim` checks who may call `FITRIM` and with what, reads the blocks of a removed file from the disk after a trim, which must be zeros, trims while threads write, sync and read back files, and kills a trim under way. `disk::trim_loop` watches the file under a loop device shrink, with ext4 and FAT in it, after `fstrim` and after a commit with `-o discard`. `disk::setro` makes a disk with two partitions read-only with `blockdev --setro`, and one of them alone: writes and mounts to write must be refused, a mounted filesystem must go on, and one that needs recovery must be refused without `noload`. `disk::partition_numbers` reads the table of a loop disk ten times, whose two partitions must have the same few numbers each time. `disk::sync_flushes` counts the flushes of a loop device under FAT and under an overlay's upper layer: `fsync` of a file and of a directory, `syncfs`, `sync`, a remount to read-only and an unmount must each send one, except that Linux flushes for `fsync` alone on FAT. The unmount of a `volatile` overlay must send none. `disk::freeze` freezes a filesystem under four threads that make files, append, store through a mapping and write directly. None may get on and the loop device may get no write for longer than the commit interval, a copy of the image must need no recovery, and the threads must go on after the thaw. While threads wait to remove, rename and make names in the frozen filesystem, one of them through an overlay, names there must still be found and those of another filesystem changed. It freezes the filesystem beside remounts to read-only, after which the device may get no write either. It also unmounts a frozen filesystem and thaws it after another mount. `disk::filesystem_names` changes the label and the UUID of a mounted filesystem, and `dumpe2fs` must find them in the superblock and in a backup at once. Then both change side by side with commits, freezes and read-only remounts, up to a shutdown: the device must have each change whose call went well, and none while the filesystem is frozen or read-only. `disk::quotactl` checks the errors of `quotactl` and `quotactl_fd`. `disk::loop_on_vfat` zeroes a range of a loop device on a FAT filesystem and makes an ext4 filesystem on it. `disk::damaged_journal` has debugfs log a transaction on a loop image and damages its copy of a block: the mount must fail and name the journal block, and work again after `e2fsck`. `disk::access_times` checks when a read moves the access time: after a change, after a day, and never with `O_NOATIME` or the noatime flag; and that following a symlink or `readlink` moves that of the link by the same rule, but not on a mount that is read-only or `noatime`. A listing moves the time of the directory by that rule too, which `nodiratime` stops without stopping reads. It checks all three on the disk and on a tmpfs. On an overlay it checks that the time of the upper file moves, by the flags of the overlay's mount and not of the layer's, and that of a lower file does not. `disk::extent_queries` checks birth time, direct I/O alignment, FIEMAP and `FIBMAP` on a sparse file. `disk::synchronous_files` counts the flushes of the disk for each kind of change of files and directories with the flags `S` and `D` and of others, and on ext4 shuts a loop image down behind some of them, which the next mount must find. It also changes names in a synchronous directory with four threads while the filesystem is frozen and thawed 100 times. `disk::synchronous_mounts` does so for filesystems with the options `sync` and `dirsync`: the root, ext4 and FAT in loop devices, and an overlay, over remounts with `mount` and `fsconfig`. `disk::inode_flags` checks the inode ioctls and file attribute calls, and `disk::read_bytes` checks disk read accounting.

`disk::times_in_steps` looks at files and directories of the disk, of a tmpfs and of an overlay before and after each kind of change and wants later times each time, writes to files of two filesystems in turn and wants no later one with an earlier time, and wants files made one after the other to have one time now and then.

`disk::deep_links` resolves paths through 40 symlinks with targets of 4095 bytes, on the ext4 root and on a tmpfs: a chain in which each link is a directory on the way through the target of the one before it, and one in which each target ends in the next link. Both resolve by `open`, by `openat2` under each `RESOLVE_*` rule that lets them, and by `io_uring` in the submitting thread, in a worker and in a ring's polling thread, and one link more fails with `ELOOP` every way. `ktest::walk::links_take_no_stack` measures what such a walk takes of a kernel stack, as the bytes below the caller that it wrote over a pattern painted there first, and fails if 40 links take more than one. `ktest::walk::stack_used_counts` checks that measure on a frame of a known size.

A shell script `userspace/tests/disk/<name>.sh` or a Rust program `userspace/tests/disk/src/bin/<name>.rs` is the test `disk::<name>`, run in the `disk` boot from the ext4 root. A test whose outcome depends on the device the disk is on also belongs in `DEVICE_TESTS` of `crates/xtask/src/test/catalog.rs`, which the `scsi`, `sata` and `nvme` boots run as `scsi::<name>`, `sata::<name>` and `nvme::<name>`; such a test takes the disk's name from `/proc/mounts` and its logical block from `/etc/logical-block`. Every test but the benchmarks is either in `CAIRN_TESTS` there, and runs as `cairn::<name>` on a Cairn root too, or in `NOT_ON_CAIRN` with the reason, which a test of xtask checks. The programs share the content of `/fixtures/random` through the `disk` crate. A test reads what it checks from `/etc/fixtures` or names it as xtask writes it in `crates/xtask/src/disk.rs`. `disk::bench_read`, `disk::bench_faults`, `disk::bench_find`, `disk::bench_python` and `disk::random_reads` print `bench` lines like `nix::bench`, measured from a cold page cache, which they drop through `/proc/sys/vm/drop_caches`. `disk::bench_walks` times `stat` and `open` of a file eight directories down that the caches know, for the owner and for another user, and from up to four CPUs at once, as `user::call_bench` does on a tmpfs. `disk::bench_synced_writes` submits 32 writes with `O_DSYNC` through a ring and through `io_submit`, and prints how long the call took and when all were on the disk. `disk::bench_syncs_beside_names` times `fdatasync` after a write over other data, alone and beside threads that create and remove files, and `disk::bench_syncs_beside_stream` the `fsync` of small new files beside a thread that writes faster than the disk, with how fast that is meanwhile. `disk::bench_full` times writes that fail on a full ext4, with and without changes that wait for a commit. `disk::bench_faults` touches the pages of a mapping in order, in clusters and at random, with and without advice, and prints beside each time how many pages the disk read for a touch. `disk::bench_file_data` times reads and writes of 4 KiB and 1 MiB of cached pages, an overwrite with `fsync` and with `fdatasync`, reads of 128 MiB from the disk with and without `O_DIRECT`, and `copy_file_range` into a new file, over one and over 1 MiB of one that is open with `O_SYNC`, each in a thread with the name of the case, which a profile shows. `disk::bench_stores` times the first store to each page of a shared mapping, on ext4 and on a tmpfs, with and without a read before it, to dirty pages and to clean ones. `disk::bench_read` then times warm reads of the same file with `cat`, `dd bs=1M` and busybox `cat` (which uses `sendfile`), and `disk::bench_tmpfs` times `dd bs=1M` of 100 MiB in `/tmp`: into a new file, over it, into four files at once and out of one. Where the CPUs are emulated, a filter has to name `disk::bench_direct_reads`, `disk::bench_file_data`, `disk::bench_synced_writes`, `disk::bench_syncs_beside_names` and `disk::bench_syncs_beside_stream`, which would take the boot two minutes there.

A test that writes keeps what it wrote under `/written/<test>` with a `MANIFEST` for `disk::written`, using `disk::written` of the `disk` crate: a model of the files that `finish` checks from the page cache, syncs, drops the cache, checks again, and writes out. `disk::write_tree` makes thousands of files in nested directories and renames, links, removes and truncates them; `disk::write_data` writes a 24 MiB file and overwrites it, `fallocate`s, punches and zeroes, stores through a shared mapping and sets extended attributes; `disk::write_sync` writes through `O_SYNC`, `O_DSYNC` and `O_DIRECT`, checks `sync_file_range`, `syncfs` and the counts of `statfs`, and detaches a second mount of the root with `MNT_DETACH`. `disk::direct_io` checks that `O_DIRECT` calls off the sector fail with `EINVAL`, that direct reads and writes agree with the page cache both ways, that appends through several `O_APPEND` descriptors at once all land, and, from the counters of `/proc/diskstats`, that a direct write is on the disk when it returns and a direct read comes from it. `disk::sync_scope` checks from the same counters that `fsync` of a 4 KiB append leaves another file's 4 MiB of dirty data in memory, and that `fdatasync` after an overwrite in place writes the page without a journal commit, with a few tries for writeback the kernel starts on its own; that `fdatasync` after a direct overwrite flushes the disk, that `fsync` commits a mode changed before `drop_caches`, and that a file truncated, rewritten and closed reaches the disk within 2 seconds without an `fsync`. `disk::direct_aio` and `disk::uring` keep queues of `O_DIRECT` transfers going through AIO and `io_uring`, on registered files and buffers too, and end threads, programs and rings with some under way. `disk::uring` also appends blocks with writes that sync, each of which must be in the file once, and compares what `pwritev2` and a ring answer to a write with `RWF_NOWAIT`. `disk::direct_holes` writes that way to holes and preallocated blocks, next to readers, truncates and punched holes, after filling the disk's free blocks with a pattern that no file may show. `disk::nowait` checks that `RWF_NOWAIT` reads what is cached, fails for the rest but has the disk read it, and waits for a busy disk with `O_DIRECT`, `disk::cachestat` the counts of cached and dirty pages, and `disk::reopen` files and directories opened by handle. `disk::dirty_periods` sets how long pages may stay dirty: data must be on the disk soon with short periods, and must stay in memory for longer than the flusher takes to come by with a `vm.dirty_writeback_centisecs` of 0. `disk::range_writeback` checks with `cachestat` what `sync_file_range` writes and waits for: blocks far apart without what lies between them, pages whose writeback has just begun or not yet, beside threads that sync the same file, and a file beside another that is asked for without end. `disk::full_disk` fills the disk but for 28 MiB and writes a 10 MiB file over and over after a truncate or a removal, whose blocks no commit has freed yet, then writes until `ENOSPC`. `disk::copied_ranges` copies between two files with `copy_file_range` at offsets inside pages, both ways at the same time, to a file that turns `O_DIRECT` on and off meanwhile, and to a filesystem that has no room for all of it. `disk::largest_file` writes across the end of the largest file that ext4 takes, with 1 and 4 KiB blocks: into and past what is there, at the position, appending, directly and copied from another file. Each write must stop at that end and one that begins there fail, and `e2fsck` and another mount must find the file whole. A file that has the last of 2^32 blocks, which `debugfs` moves there, must be readable and removable. Linux takes it for damaged. `disk::kept_blocks` has an ordinary user take all but the blocks reserved for root, remove files and make directories of what they had. `disk::atomic_writes` compares what `RWF_ATOMIC` takes with what `statx` says, through `pwritev2`, AIO and `io_uring`, and while another thread moves the position of the file. `disk::disk_errors` reads and writes the bad blocks of the spare disk: the read of the bad block alone fails with `EIO`, the `fsync` after a write to the other fails, and both filesystems work on. `disk::read_ahead` sets the `read_ahead_kb` of the root's disk through sysfs and `BLKRASET`, and checks with `mincore` and `/proc/diskstats` that a read and a fault of a file and a read of the device bring in no more than it allows. `disk::write_over` writes over pages of which some are in memory, some are not and some are being read or dropped by others, also from memory that ends within the write. `disk::block_device` and `disk::block_ioctls` check the disk's name, numbers, sizes and blocks, writes to the device node that cover part of a logical block, and that a discarded range reads as zeros. `disk::write_meta` leaves inodes under `/meta` for `disk::metadata`. `disk::mount` remounts the root read-only and back. `disk::remount` checks that this fails with `EBUSY` while a removed file is open, and that a removed file leaves nothing on the disk once it succeeds, though another mount of the disk looked the file up before, or threads look it up and call `sync` meanwhile. `disk::running_from_disk`, like `user::running_program` on a tmpfs, checks every way to write a program that runs, by each of its names and after a `fork`, and that it can be written right after the last process that ran it was waited for. `disk::cgroup_cache` reads, maps and writes more of the disk than its group may keep in memory, where nothing may be killed. `disk::pages_scanned` compares what `memory.stat` and `/proc/vmstat` count of that reclaim, in the group, above it and beside it. `disk::bench_group_stream`, which runs only when named, times a page of a stream through a group that keeps little of it, and a page that `memory.reclaim` takes. `disk::group_reclaim` writes `memory.reclaim` of a group: the pages of a file that it wrote and removed go, and an empty file that somebody else removed does not have the filesystem commit.

The scripts of `userspace/tests/fsbench` are the tests of the `fsbench` boot and print `bench` lines: `fsbench::write_fsync` writes 256 MiB with `dd conv=fsync`, `fsbench::files` creates 10,000 files of 1 KiB and removes them with `rm -rf`, each through a `sync`, `fsbench::untar` unpacks the coreutils closure with busybox `tar` and syncs, and `fsbench::fsync_append` runs `/libexec/fsync_append`, which prints the median latency of `fsync` after a 4 KiB append, alone and while another file holds 64 MiB of dirty data. `fsbench::direct_reads` runs `/libexec/direct_reads`, which prints the rates of `O_DIRECT` reads of `/fixtures/random`: 1 MiB after another, and 4 KiB at random by one thread and by four. It also times random 4 KiB reads with Linux AIO at depths 1 and 32 and sequential 1 MiB direct writes to a new file, with the final sync outside the timing. Their sizes suit release kernels, so the boot runs only on request.

### VFAT

`cargo test -p fat` uses `mkfs.fat` and mtools to build FAT12, FAT16 and FAT32 images, works on them in memory and checks them with `fsck.fat -n`, `mdir` and `mcopy`. `trim.rs` discards the free clusters of one, and `rest.rs` goes on with volumes that were left at rest. It skips the interchange test when the tools are missing.

`cargo xtask test disk::vfat disk::vfat_host --arch aarch64 --release` boots both kernels with a separate GPT disk carrying a 64 MiB FAT32 EFI system partition. The guest mounts it at `/boot` with `umask=0077`, checks modes and filesystem counts, writes the loader configuration, replaces an entry, copies four MiB from the random fixture and unmounts it. The host extracts the partition, runs `fsck.fat -n` and compares the files read with mtools against the configuration text and the same sequence of random words.

`cargo xtask test nixos::bootctl --arch aarch64 --release` uses the NixOS filesystem declaration for `/boot`. The generation's `bootctl` installs systemd-boot without changing firmware variables and reads back its status. The test compares the installed executable with the firmware fallback copy.

### The ext4 crate

`cargo test -p ext4` tests the reader and the writer on the host, with e2fsprogs from the dev shell. `read.rs` and `mke2fs.rs` read crafted images and one mke2fs made, `features.rs` checks which features open, open only read-only or refuse, and `hostile.rs` damages images, which must give errors, never a panic, an overflow or an endless read. `write.rs` changes images mke2fs made, unmounts them and has `e2fsck -fn` find them clean; `rw/churn.rs` runs random operation sequences against a model of the tree. `split.rs` fills htree directories whose index is full at one, two and three levels, and empties their leaves and fills them again, and `failures.rs` makes every allocation and every read of each operation on names, attributes and blocks fail in turn: the tree and the free counts must be as before, `e2fsck -fn` clean, and the operation must work when it is tried again. `block_maps.rs` changes files and directories with direct and indirect blocks on a filesystem that got `extent` later. `crash.rs` records every write and flush of a workload and rebuilds the disk as a power cut would leave it at many points, each write since the last flush kept or lost at random; this writer's replay and e2fsck's must both leave a clean filesystem holding what the last finished commit made durable. `log.rs` checks the log this writer keeps: many committed transactions replayed with a torn one ignored, the log wrapping around a 1024-block journal between checkpoints, revoke records that keep old copies off reused blocks, and commits and checkpoints split around their I/O, each under power cuts. `shift.rs` takes ranges out of files and puts holes in at random, with power cuts, and on a full disk, where nothing may change. `trim.rs` discards free blocks on a device that fills what it discards with junk, among changes and commits, with failed discards, a damaged bitmap and power cuts. `journal.rs` replays logs that debugfs's journal writer made, compares them with e2fsck's replay, damages them on purpose, which must fail the mount or end the log as in jbd2, and releases an orphan file left the way Linux leaves it. `orphans.rs` mounts filesystems with more orphans than the journal has blocks, on the list and in the file, with the power going meanwhile. Journals Linux itself wrote are replayed by the `crash::linux-epitaph` boots.

### The random crate

`ktest::random::a_copy_of_the_machine` writes another ID to the page of QEMU's `vmgenid` device, which must start a generation. `cargo test -p random` checks ChaCha20 against RFC 8439 and BLAKE2s against RFC 7693, the assembly against a plain one-block ChaCha20, and the properties the kernel counts on: a key is replaced in the expansion it makes, bytes are wiped as they are taken, and the generators of two CPUs never agree. `ktest::random` repeats the first vectors on the kernel's own target and takes the seed away for a moment to see who waits. `user::vdso_getrandom` calls the vDSO's function itself, since musl does not, and `nix::getrandom` has glibc call it under a filter that refuses the system call.

An `aarch64` machine other than `ktest`'s may have no source of random bytes but time: without `RNDR` in its CPU its firmware has no seed either, and Epitaph seeds its pool from late sleeps. Linux, booted without firmware, gets a seed from QEMU's device tree there.

### The wireguard crate

`cargo test -p wireguard` tests the WireGuard protocol on the host. `transcript.rs` compares a handshake with a preshared key, its codes, a cookie and packets both ways, byte for byte, with what wireguard-go made of the same keys, random bytes and time. The other tests drive two ends in simulated time over a network that loses, repeats and reorders messages: `timing.rs` checks when an end speaks up by itself, `network.rs` that every packet comes at most once and that sessions recover, and `cookies.rs` what an end with too much to do asks for. `leaving.rs` has ends go on under another kernel at any moment, also while many threads take counters, and `forgotten.rs` checks that nothing of a session is left once it is forgotten. `hostile.rs` sends random and damaged messages; `WIREGUARD_CASES` raises their number from 3000. The tests of `turns.rs` and `share.rs` check in what order the work of many interfaces is done, and how much memory each user gets.

### The disk drivers

The `ktest::usb` tests run the xHCI driver on a controller and devices that a thread plays, whose registers are plain memory, for what QEMU's devices never do. `ktest::usb::keyboard` checks that a keyboard is found and that its reports arrive one after another in the same memory, `ktest::usb::hid_without_input` that the driver asks an interface for no report if nothing would take it, such as the media keys of a keyboard, and `ktest::usb::silent_device` that a device which never takes an address costs neither the controller nor the keyboard beside it, which works during the second try already, and that each command reaches the controller once. `ktest::usb::gone_in_setup` unplugs a device whose setup waits for an answer and expects the next one at that port without a wait for the first, but with the rest that its plug needs. `ktest::usb::loose_plug` has a plug come and go and looks for a second thread or a slot that is left. `ktest::usb::refused_thread` checks that a device waits for memory for its thread, and `ktest::usb::order_of_setups` that a device can wait for those found before it. `ktest::usb::numbers_by_port` has a keyboard answer late and checks that the one at the next port still has the higher event number. `ktest::usb::stop_before_start` checks that an endpoint which starts late is stopped all the same. `ktest::usb::stuck_disk` checks that a disk which never answers a read does not keep the keyboard beside it waiting. `ktest::usb::unready_slot` checks that a slot of a card reader which says for ever that it is becoming ready does not hide the next slot. `ktest::usb::dropped_report` checks that a report goes nowhere once its keyboard is let go. A command has 1 second there instead of 3, and a disk 1 second to become ready instead of 100.

`cargo test -p ata` checks disk and packet IDENTIFY pages, command encoding, queue depth, TRIM limits, pass-through restrictions and malformed error logs. `cargo test -p scsi -p nvme` feeds the parsers of both crates answers cut at every length and filled with random bytes, and the NVMe queue pair completions for slots that carry nothing; none may panic. `ktest::storage::unplugged_virtio` has a virtio device whose registers read as ones fail its reset in time and lose its access to memory. The `ktest::disks` tests have the drivers keep commands from their disks: one lost command is sent again after a reset and succeeds, and one that is lost every time fails with `EIO` and leaves the disk working. `ktest::disks::sata_bad_sectors` submits 32 reads at once. QEMU's `blkdebug` fails every fourth sector. The test checks each error and every byte of the 24 good sectors. The `ktest` kernel waits a quarter to half a second for a command instead of 30 seconds.

### The serial port

`cargo test -p tty` checks the order in which a serial line's queue gives output and messages, and what a terminal does whose line has such a queue. The `ktest::console` tests record what goes to the port. They have the driver lose transmit interrupts, fill the queue, and report with interrupts off, on a CPU that holds the port, while another CPU never lets go of it and while the port takes no bytes. `user::serial_output` stops the output and checks on both kernels what `write`, `poll`, `epoll`, `TIOCOUTQ`, `tcflush` and `tcdrain` make of it, and which waits a signal ends. `console::kernel_lines`, `console::panic_output` and `console::reset_output` check that lines of programs and the kernel come out whole and in order, and all of them before a panic and a reset.

A kernel with the `ktest` feature fails on purpose at the stage of the boot that `fail_at=` on its command line names, `platform`. `console::fail_early` has it do so before the clock runs and waits for the reset. With `hang_at=devices` it hangs before it reads the PCI table, and `console::hang_early` waits for the deadline of a boot on trial to end that. With `hang_at=locks` every CPU waits with its interrupts masked for a lock that is never free, for `console::hang_masked`. `console::provoke_crash` has the kernel panic through debugfs.

`cargo test -p unit watchdog` checks when PID 1 renews the watchdog, and `ktest::trial` when a deadline is over, on clocks of its own. `console::watchdog` writes to the kernel's file. `console::watchdog_hang` freezes the control group of PID 1, and `console::watchdog_end` does so after the units have stopped. Both wait for the reset. `epitaph.watchdog-grace=` shortens the half minute that the kernel grants once the deadline is over. `console::watchdog_trial` checks that PID 1 leaves the CPU alone during a trial and starts the watchdog once the boot is confirmed. `cargo test -p unit turns` checks how long PID 1 waits for its next deadline.

`user::console_bench` prints how long a `write` of 64 bytes and of 4 KiB to `/dev/console` takes, how long until `tcdrain` returns after 256 KiB, and how late a real-time thread on any CPU wakes with and without that output, which is about how long the kernel keeps interrupts or the CPU from it. It runs only when a filter names it:

```sh
nix develop -c cargo xtask bench user::console_bench
```

Two of its numbers differ from Linux's by a lot, and neither is a regression. A page of 4 KiB in lines of 64 bytes is 4,160 bytes with its carriage returns, more than the 4,096 that the terminal holds, so its `write` waits for the port. Through an emulated 16550 the median was 137 ms on Epitaph and 4 ms on Linux, but 256 KiB took 10.9 s and 9.9 s in all. Linux sends from its interrupt handler for as long as the port takes bytes, which such a port always does. A real-time thread on that CPU woke up to 9.4 s late there, and 13.5 ms late on Epitaph, where a thread sends.

### The host's console

`disk::host_console` has a virtio console whose other end is a socket of xtask. The test says on the serial port what the host is to do. The host pastes 64 KiB before anybody reads, sends back as much in pieces, goes away while the guest writes on, and comes back. The bytes must be the same in both directions, and a thread that polls must not wake up for a host that is gone. `console::host_console` boots Epitaph with `console=hvc0` and no serial port, and types into the shell there. `console::host_console_panic` has that kernel panic, whose report must be on that console.

`user::last_words` checks that the last messages are not lost when the machine goes off. It has a boot of its own, `boot::last_words`, with `console=hvc0` beside the serial port. The runner writes a hundred messages to `/dev/kmsg` and powers off without waiting. On a Linux host xtask stops the main thread of QEMU before that for half a second, so that the device takes nothing: four messages are in its queue then, and the thread that follows the log has yet to send the rest. The CPUs of the guest have threads of their own and run on. A guest that sends no more once it has asked for power off loses most of them. xtask reads what came from the log that QEMU keeps of the console.

QEMU takes what the guest sends even if nobody reads it, and drops what the socket has no room for. So the `ktest::hvc` tests play the device themselves, and leave its queue full: a writer waits and loses nothing, one that is not to wait gets `EAGAIN`, and `/dev/console` gives up after a second. The end of the machine sends the rest without an interrupt, and takes a second for a host that reads nothing or if the CPU has one of the locks already.

### A console test

A console script is `tests/console/<name>.expect` and reports `console::<name>`. It types into the serial console and waits for output:

```
# tests/console/shell.expect
boot default
expect # $
send echo hello-$((6*7))
expect ^hello-42$
```

| Directive | Meaning |
| --- | --- |
| `boot <image>` | Required, first: `ktest`, `user`, `nix`, `disk`, `scsi`, `sata`, `nvme`, `nixos-login` or `default` |
| `kernel <kernel>` | Run only on `epitaph` or `linux` |
| `arch <architecture>` | Run only on `x86_64` or `aarch64` |
| `options <text>` | Add to the kernel's command line. The script gets a boot of its own |
| `timeout <seconds>` | Time each later `expect` may wait; 20 by default. `timeout boot` is as long as the boot may take |
| `least <seconds>` | The next `expect` fails if its match comes more than a quarter of a second sooner than that, as xtask may have seen the line before it late |
| `expect <regex>` | Wait until the regex matches console output that no earlier `expect` consumed |
| `send <text>` | Type the text and a newline |
| `machine <name>` | Another board of QEMU's than the usual one, on aarch64 alone and in a boot of its own: `virt-el2`, whose firmware runs at EL2, `virt-unknown`, whose tables do not say that QEMU made them, `virt-screen`, which has a screen and no `console=` on the kernel's command line, or `sbsa-ref`, with the firmware that QEMU's own tests take. It needs `kernel epitaph` |
| `sendraw <text>` | Type the text alone |
| `report` | Look into the machine as for a hung boot, and add the report to the console output; needs `kernel epitaph` |
| `reset` | Last: wait for the machine to reset, before which it may print nothing more. With `options`, a `ktest` boot then needs no end of its suite |

Lines starting with `#` are comments. The regex is multi-line, so `^` and `$` match at line breaks. A regex that ends with a space and `$` matches at the end of the output, where a prompt is, also if lines of the kernel, `Epitaph …`, follow the prompt; with any other `$` at its end it waits for the newline, as a line may arrive in parts. `{place}` behind a function in a backtrace stands for ` at <file>:<line>:<column>`, and for nothing where the kernel has no line tables, as in a quick build. Carriage returns are dropped first. `send` and `sendraw` understand `\n`, `\r`, `\t`, `\\` and `\xNN`. An `expect` waits from the moment the step before it ended, so the first one of a boot includes firmware and kernel start. All scripts for one boot run in that boot, in name order but for the one that ends in `reset`, which is last, and each one starts reading where the previous one stopped. The kernel may panic in a script that ends in `reset` and in no other. A script that fails hands the console to the next one.

### The local console

```sh
cargo test -p keymap -p screen
cargo xtask test user::vt user::headless_vt store::kbd --jobs 2
cargo xtask test nixos::vt_login console::screen_panic --kernel epitaph --jobs 2
cargo xtask test user::console_throughput console::shell --arch aarch64 --jobs 1
```

`user::vt` checks cursor replies, screen dumps, keyboard modes, that the owner of a console without `CAP_SYS_TTY_CONFIG` cannot change the key tables that all consoles share, that `TIOCLINUX` answers a user only on the terminal of the own session, that a console goes on when the echo of its answers asks again, and a switch between two processes that signal each other through the kernel. QEMU sends a key over PS/2 on x86_64 and USB on aarch64. `store::kbd` runs `dumpkeys`, `loadkeys`, `chvt`, `fgconsole`, `deallocvt`, `openvt` and `setfont`. The Linux aarch64 guest has virtual consoles with `ramfb` but cannot load a console font. The Linux x86_64 guest and both Epitaph guests load and save one.

`user::headless_vt` checks the consoles of a machine without a screen, for which it boots one of its own, `boot::headless`: their names, text, size, switches and the lack of a font. The Linux x86_64 guest has no dummy console there, as it takes the memory at a VGA card's address for one, so the test compares size and font on aarch64 alone.

Name the two picture tests explicitly. `nixos::vt_login` checks that the boot starts the getty on tty1, gives the test user a password in the disposable guest, and types at tty1 through QEMU. It reads the login prompt, the output of `tty` and the tty2 prompt after Alt+F2 from pictures, then switches back. `nixos::vt_switch` runs with the others and checks that tty4 has no getty until a switch to it, and the same one after a second switch. `console::screen_panic` selects only `console=tty0`, reads the kernel's messages and shell prompt off the display, sends Alt+Print+C and reads the panic there too.

`user::console_throughput` times `cat` of 100,000,000 printable bytes to `/dev/tty0`, excluding file creation. In three four-CPU aarch64 boots with hardware virtualization, the median was 112 ms with an Epitaph development kernel and 1,009 ms with Linux. This measures the writer, including the terminal emulator. The Linux console need not paint a framebuffer. The median headless `boot::default` with `console::shell` took 246 ms on Epitaph. Three headless `console::memory_idle` boots with 512 MiB gave medians of 510,084 KiB free and 72,424 KiB touched.

### An exception test

Exception tests sit in `crates/xtask/src/commands/qemu/exception.rs` and `crates/xtask/src/platform/exception.rs`: add an `ExceptionKind` to `ALL`, the bytes to patch in per arch, and the report the kernel must print.

## Timeouts

A boot may run for 60 seconds, each of a crash test's two boots too, the `ktest` boot for 90, the `store` boot for 120, and the `disk`, `nixos`, `services` and `user` boots, which do the most, for 180. A userspace test may run for 10, one of the store's for 20, and a console may stay silent for 5 more than that while records are due, that of a `nixos` boot for 90. A machine has 20 seconds to power off once its suite has ended, and 60 under systemd or on either server because Loki takes about 40 seconds to stop. An `expect` waits 20 unless its script says otherwise. `EPITAPH_TIMEOUT_SCALE` multiplies all of them; CI sets it, because its hosts are slow and emulate `aarch64`.

`EPITAPH_SHARED_HOST=1` tells the tests that the host's cores are shared, as on a CI runner with fewer cores than the boots it runs at once have vCPUs. xtask then puts `/etc/test-shared-host` in the test images, and a test that compares wall-clock times, such as `user::smp_speedup`, skips with its measurements instead of failing (`cases::shared_host`). CI sets it.

## Lints and CI

```sh
nix develop -c cargo xtask lint    # the format, clippy on every target and feature, the workflows, the scripts
nix develop -c cargo xtask lint --quick
```

`cargo xtask lint` checks the kernel for each architecture with every set of features that it is built with, which are seven. With `--quick` it checks one without features and one with all of them. No condition in the kernel names two features, which a test of xtask makes sure of, so between them the two have every line that one of the seven has. Only code that nothing uses with a single one of the features escapes them.

`.github/workflows/check.yml` runs on every pull request. Its job `plan` says [which of the others](#which-checks-a-change-needs) the change needs, and they run side by side:

| Job | What it runs |
| --- | --- |
| `lint` | `cargo xtask lint`, with `--quick` unless the run is a [whole one](#which-checks-a-change-needs), and whether the lockfiles match the manifests |
| `unit tests (crates)`, `unit tests (services)` | `cargo xtask host --part crates` and `--part services` |
| `x86_64 (1/3)` and so on | `cargo xtask test --arch x86_64`, on the runner's CPUs through KVM, with the tests on Linux in a whole run or for a test that changed. The [mail servers](#a-test-with-mail-servers) are among them, and in a whole run the `short` tests of [xfstests](#xfstests). |
| `aarch64 (1/7)` and so on | Epitaph on emulated `aarch64` |
| `ktest on x86_64`, `ktest on aarch64` | The boots of the kernel with its own tests in it |
| `Translated shell commands on x86_64` | The host tests of the translator, `cargo test --example vectors` in `userspace/translator`, and `apps::commands` with foreign bash and coreutils |
| `Rust targets` | The `rust` boot on Epitaph for both architectures. The job builds the toolchain once and runs alongside the other QEMU jobs. |
| `host tests`, `qemu tests` | Nothing: they pass when every job above that the plan asks for did, and are what the branch rules ask for |
| `whole` | Nothing: it passes with the two above, and only a run of everything has it. A release looks for it |

### Which checks a change needs

`.github/scripts/plan.py` says which of these a run needs. The run of a pull request is of one of three levels:

| Level | When | What runs |
| --- | --- | --- |
| documents | Nothing changed but documents | The host tests that read one of them |
| pull request | Everything else but what follows | The lints, the host tests of the crates that changed and of all that depend on them, and the boots of the areas that changed |
| whole | The pull request raises the version, has the label `whole`, or changes a file that every boot hangs on, such as `flake.lock` or `check.yml`, or one that no area has. So does each run outside of a pull request | Everything |

`crates/xtask/src/test/areas.toml` has the areas: paths, or a crate with all that it is built from, and the boots that a change there needs, as filters of `cargo xtask test`. A file may be in several. The file of a test has that test run on both kernels, both machines and with one CPU, as far as it is there. The kernel and every crate in it take all suites of x86_64 that end within two minutes, and on emulated aarch64 the tests of the kernel, of registers and traps, and one crash. What of the kernel is for one architecture alone is in no kernel of the other, so it takes the boots of its own. A file of the kernel's own tests in `crates/kernel/src/test` takes the boots of the kernel that has them, as no other is built from it. The table says why for each area.

Suites that take long are divided between the pull request and the whole run, which has all that is in the table:

| Tests | In a pull request, if it changes what they test | Else only in a whole run | Why |
| --- | --- | --- | --- |
| `ktest` | On x86_64 with 4 CPUs and with one, on aarch64 with 4 | On aarch64 with one CPU | They are close to the code, and all of them take one boot |
| `user` | On x86_64 with 4 CPUs. With one CPU for locks, interrupts, time and the scheduler. On aarch64 those of registers, signals and traps, and all of them for the code of aarch64 alone | The rest with one CPU and on aarch64 | Little of the kernel depends on the machine or has a path for one CPU, and an emulated machine takes several times as long |
| Those that also run on Linux | The tests that change, and `user` for the modules that Linux gets | The rest on Linux | They say whether a test is right |
| `crash` | One of each kind on x86_64 and one on aarch64. On x86_64 all of Epitaph with itself for ext4, Cairn, overlays, the block layer and its caches | The others, among them the pairs with Linux | One of a kind finds what is plainly broken. Each further seed is one more draw of the moment at which the power goes |
| `kexec` | On x86_64. On aarch64 a few, for the code of aarch64 alone and for what one kernel leaves to the next | The rest on aarch64 | They find faults that no other test sees, and few of those depend on the machine |
| `services`, `nixos`, `store`, `swap`, `pressure`, `firmware` | On x86_64. On aarch64 `services` for the code of aarch64 alone, and `firmware` for that of the firmware | The rest on aarch64 | They are short on the CPUs of the runner and long on emulated ones |
| `mail-epitaph` | On x86_64 for ext4, the block layer, its caches, the VFS and the service manager | On x86_64 | Little else reaches what it tests |
| `xfstests` | On x86_64 if its script changes | On x86_64 | It takes four minutes in one piece, twice as long as a job of a pull request, and `disk`, `crash` and `user` test the same code |
| `nixos-login` | On x86_64 for its scripts, its module and what `cargo xtask run --nixos` makes a machine of | On x86_64 | Nothing else boots such a machine, and few changes reach it |
| `nixos-installed-*` | On x86_64 for the loader and the installed machine | On x86_64 | They are the longest boots, and too long for an emulated machine |
| `server-epitaph` | On x86_64 for the system and the scripts that it shares with `server`, on aarch64 a test of its own that changes | On aarch64 | It tests the system as a whole and no part of it alone |
| [Benches](#comparing-kernels) | Those that change | On x86_64, to see that they still run | Times say nothing on a runner that others share |

No whole run has `mail-epitaph::bench`. Of the other boots that run only when a filter names them, the checks have `rust` and `apps::commands`, and the nightly run has `server` on Linux.

If a pull request needs more than the plan gives it, give it the label `whole` and re-run all jobs of `check`: the plan reads the labels each time that it runs, and a push after that has everything as well.

A new directory needs an area or a place in one of the lists: `test_plan.py` fails for a file that has none, and until then a change to it is a whole run. A host test of xtask fails if a filter of the table names nothing, or if a boot of the catalog is in no whole run.

The plan divides the boots into jobs by the seconds in `crates/xtask/src/test/seconds.txt`: of 120 s in a pull request, but no more than eight, as GitHub runs 40 jobs of the account at a time. A job runs four machines at once, or three that are emulated. With a fourth of those the job ends an eighth sooner, but each takes up to a sixth longer, which its tests have to spare in their limits. The boots of the kernel with its own tests have a job for themselves. `python3 .github/scripts/plan.py` prints what a pull request of the files in the working tree would run, compared with `origin/main` or with the branch that follows it.

A pull request also has to raise the workspace version in `Cargo.toml` and `Cargo.lock`, unless it has the label `no-release`; `.github/workflows/version-check.yml` looks at that.

No job may take more than 25 minutes, which its `timeout-minutes` enforces, and the whole should take about five.

Nothing runs on `main` after a merge but [the caches](#what-the-jobs-compile) and a release. `.github/workflows/nightly.yml` runs at 03:00 in Brasília, in one run whose failure GitHub mails:

| Part | When it is due |
| --- | --- |
| Everything of `check.yml` | No whole run has passed for the files of `main`, neither in a pull request nor in another night |
| `Linux for aarch64` | The tests, xtask or the service manager changed. The tests on Linux say whether a test is right rather than whether Epitaph is |
| `Release kernel for x86_64` | Code changed. It boots the `user` and `disk` tests with the kernel of a release, which has neither debug assertions nor overflow checks |
| `Package from source for x86_64` | What the flake's package `epitaph` is built from changed |

`.github/scripts/nightly.py` compares with the last commit for which a part passed, so one that failed comes again the next night. A run that somebody starts by hand has all parts. In its summary is how far `crates/xtask/src/test/seconds.txt` is off from what the tests took, also if some of them failed.

GitHub runs 40 jobs of the repository at a time. To prove or measure something on its runners, copy `.github/proof.yml` to `.github/workflows/proof.yml` on a branch `proof/<name>` and push it; the branch may change the matrix, the steps, their environment and `timeout-minutes`, but not `concurrency`, `max-parallel` or `continue-on-error`. The runs of all these branches wait for each other, as do those of `check` that such a branch starts by hand, so both together take 22 runners at most. Once the results are written down, delete the runs and the branch: GitHub lists a workflow under its name for as long as one of its runs is there.

`.github/workflows/release.yml` runs after each merge and makes a release if the version in `Cargo.toml` has none. Its jobs follow each other, and one that fails leaves the release before it in place:

| Job | What it does |
|---|---|
| `A version without a release` | Ends the run if the version is released. |
| `Checks that passed for this tree` | Looks for a whole run of `check` that passed for the same files, which the pull request that raised the version mostly has, or the nightly run. If there is none it starts one on `main` and waits for it. If `main` has moved on by then, the release of this commit ends here without a failure, and that of the next merge goes on with the version it finds. It takes the files of a run from GitHub's API, and only runs for branches of this repository count. |
| `Package for x86_64`, `Package for aarch64` | Build the flake's package `epitaph`, each on a runner of its own architecture, upload it to the binary cache and pack the same files into an archive. |
| `Boots on x86_64`, `Boots on aarch64` | Fetch the package that [the module](installed.md) gives a machine, with building forbidden, and have the machines of [`boot::nixos-installed-*`](#the-installed-machine) and of one [crash test](#crash-tests) run it. `EPITAPH_PACKAGE` below [the installed machine](#the-installed-machine) does the same by hand. |
| `Image for x86_64`, `Image for aarch64` | Beside the boots, make [the image of a release](boot.md#the-image-of-a-release) from the archive. `apps/run/boot.py` serves it from the runner to the flake's `nix run`, which downloads and starts it, and uses the machine at a terminal. |
| `Tag and release` | Publishes the archives and the images with a tag at the merged commit. |
| `Delete the images of older releases` | Deletes the two images and their checksums from the releases before this one, as `nix run` takes those of the latest release alone. It deletes no file of another name, and none before this release is out with all four. No other job waits for it. |
| `Move stable` | Pins the package in the cache, where the three releases before it stay as well, and moves the branch `stable` forward to the commit. It leaves `stable` alone unless the repository's variable `MOVE_STABLE` is `true`. |

After a failure, run the failed jobs again, or merge a repair: the version has no release yet, so the next merge makes it. A run that comes late does not move `stable` back.

### What the jobs compile

`.github/workflows/boots.yml` has the jobs that boot the machines of one architecture. `build (ktest)` compiles [the products](#products) of the boots whose kernel has its own tests in it, and `build` those of all others. `build (kexec)` compiles the second kernel of the [`kexec` boot](#the-kexec-boot), if it is among them. Each hands them on as an artifact. The jobs that boot take them, run the `xtask` in them and have no compiler. `build` runs on an ARM runner for both architectures: that has four cores, where one for x86_64 has two with two threads each, and compiles a kernel in half the time. Machines of aarch64 boot on ARM runners as well, which emulate them faster. Those of x86_64 need the KVM of the others.

In a pull request everything is [a quick build](#quick-builds), and a whole run compiles without `--quick`. So a fault of such a build alone, or one that it hides, shows in the night or before a release.

`.github/actions/setup` installs Nix and a dev shell of the flake: `ci`, or one of two that hold less, `ci-unit` for the unit tests and `ci-boot` for the jobs that boot products. A step runs in it with `shell: /tmp/enter {0}`. The action brings back four kinds of entries from GitHub's cache, each for the runner's own architecture:

| Entry | What it holds |
| --- | --- |
| `shell-*` | The environment of a dev shell, and as a binary cache what cache.nixos.org has not of it. With it Nix evaluates nothing. It is keyed by the flake, its lockfile and the script. If there is none, or something of it cannot be fetched, Nix evaluates the flake |
| `packages-*` | The NixOS systems, the tests in C and the flake's inputs: as a binary cache what cache.nixos.org has not of them, and the store path of each system and test. `EPITAPH_FLAKE_PACKAGES` names the file with the paths, from which `cargo xtask` takes them. Nix evaluates one of the systems for two minutes and fetches it in three seconds. The entry is keyed by all files that they are made from, which `.github/actions/setup/packages` lists |
| `cargo-*` | The crates that a job builds. cargo takes a file that is newer than a build for a changed one, and a checkout makes every file new, so `sources` dates the files that are what they were for that build back to before it |
| `kernel-*` | What rustc knows of the kernels of [a quick build](#quick-builds) for an architecture: the usual one and the one with its own tests. Whole runs do without it. rustc compares what the files hold, not their times, and leaves it aside if the compiler or its options are others |

The packages are evaluated from a copy of the files in their key alone, so a file that is missing there fails that job. A whole run evaluates those for x86_64 from the repository as well, and fails if it finds another path. Those for aarch64 are made from the same files.

`.github/workflows/caches.yml` makes the entries, on `main` alone. It boots nothing and runs no test. Its first job compares what is kept with the commit, in a quarter of a minute. `.github/scripts/caches.py` says there which entries of the list in `.github/caches.toml` to make again:

| Entry | After a merge that changes something that is built | At 02:00 in Brasília |
| --- | --- | --- |
| `cargo-x86_64`, `cargo-aarch64` | If half of the code is stale | If any crate changed |
| The other `cargo-*` | Not at all | If any crate changed |
| `kernel-*` | If 200 lines of the kernel and the crates it is built from are others | If one line is |
| `shell-*`, `packages-*` | If there is none for the files in their keys | The same |

A crate is stale if it changed since the commit at the end of the entry's key, or anything that it is built from. A pull request compiles it again although it does not touch it. The code is measured in lines, without tests and without the kernel, which each job compiles anyway. A build that is missing, or from before a change to the flake, to the options of the compiler or to the workflow, helps nobody and is made at once. A run that somebody starts by hand makes everything.

Stale crates cost a pull request little. A kernel takes two and a half minutes, mostly of one CPU, and other crates compile beside it or in a few seconds before it: with all of them stale the machines of most pull requests start less than a minute later. To make both entries again takes two jobs eight minutes each. So one more crate is not worth it, and a change to `abi`, from which five sixths of the code are built, is. A replay of 193 merges and 293 runs of pull requests chose the limit: at half, a run ends 7 seconds later on average than with nothing stale. At 60% these are 12 seconds, and at 40% `main` compiles a sixth more to save one of them. The other builds have no such limit, as the lints and the host tests mostly end before the machines do. Only the night makes them again, before [the nightly run](#which-checks-a-change-needs).

The kernel is the last that the machines of a pull request wait for, and how much of it rustc compiles again depends on all that changed since the entry was made. On an ARM runner the kernel with its own tests takes about 150 seconds from nothing. With an entry from the commit before, it took 61 seconds for a change of one file, 79 and 94 for changes of 7 and 18 files, and 126 to 140 for changes of 32 to 55 files. An entry that is a large merge behind saves nothing. A replay of 59 merges chose the limit: at 200 lines an entry saves 63 seconds on average, and `main` makes it 30 times. If every change replaced it, it would save 68 seconds and be made 46 times. A job fetches the entry in four to six seconds. GitHub's ARM runners differ by up to twice in speed, so only times from one machine can be compared.

The crates are built from nothing, so that an entry holds nothing that is not in use and no mistake of an earlier build, and `.github/actions/save` deletes the entry that a new one replaces. No other run keeps anything: GitHub holds 10 GB for a repository, and the entries of a branch would push out those of `main`.

`.github/actions/setup` also turns `io_uring` off on the runner. QEMU 11.1.2 waits for its descriptors through `io_uring` if the host lets it, and then its main loop can miss the first request to a disk that a kernel has just set up, until something else wakes it a second later. On GitHub's runners that made 53 of 345 starts of one kernel by another a second slower, and none of 404 without `io_uring`. On another Linux host, `sysctl kernel.io_uring_disabled=2` does the same.
